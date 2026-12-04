package fortify

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"go.laravel.com/cache"
	"go.laravel.com/date"
)

// TwoFactorProvider generates two-factor secrets and checks the codes that
// users' authenticator apps show.
type TwoFactorProvider interface {
	// GenerateSecretKey returns a new secret of length characters.
	GenerateSecretKey(length int) (string, error)
	// QRCodeURL returns the otpauth:// URL that an authenticator app scans
	// to add the secret for holder, such as their email, at company.
	QRCodeURL(company, holder, secret string) string
	// Verify reports whether code is valid for secret now.
	Verify(ctx context.Context, secret, code string) (bool, error)
}

// TOTP is the [TwoFactorProvider] that Fortify uses by default: time-based
// one-time passwords (RFC 6238) of 6 digits, renewed every 30 seconds and
// signed with HMAC-SHA1, which every authenticator app supports. Secrets
// are base32, as Google Authenticator expects.
//
// Verify accepts each code once: a code that passed is refused again until
// it expires, so someone who sees a code being typed can't reuse it.
type TOTP struct {
	// Window is how many 30-second periods before and after the current one
	// a code may come from, for clocks that drift. Zero means 1; a negative
	// value accepts the current period only.
	Window int
}

const (
	totpPeriod = 30
	totpDigits = 6
	base32     = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
)

// GenerateSecretKey returns a random base32 secret of length characters, or
// 16 when length isn't positive.
func (TOTP) GenerateSecretKey(length int) (string, error) {
	if length <= 0 {
		length = 16
	}
	random := make([]byte, length)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}

	secret := make([]byte, length)
	for i, b := range random {
		secret[i] = base32[b&31]
	}

	return string(secret), nil
}

// QRCodeURL returns the otpauth:// URL of secret, labeled with company and
// holder.
func (TOTP) QRCodeURL(company, holder, secret string) string {
	query := url.Values{
		"secret":    {secret},
		"issuer":    {company},
		"algorithm": {"SHA1"},
		"digits":    {fmt.Sprint(totpDigits)},
		"period":    {fmt.Sprint(totpPeriod)},
	}

	return "otpauth://totp/" + rawURLEncode(company) + ":" + rawURLEncode(holder) + "?" + strings.ReplaceAll(query.Encode(), "+", "%20")
}

// rawURLEncode escapes text as PHP's rawurlencode does, as Fortify's labels
// are: everything but letters, digits, and -_.~ is escaped.
func rawURLEncode(text string) string {
	return strings.ReplaceAll(url.QueryEscape(text), "+", "%20")
}

// Code returns the code for secret at time at, as an authenticator app
// shows it. Tests use it to answer a two-factor challenge.
func (TOTP) Code(secret string, at time.Time) (string, error) {
	key, err := decodeBase32(secret)
	if err != nil {
		return "", err
	}

	return hotp(key, uint64(at.Unix()/totpPeriod)), nil
}

// Verify reports whether code is the code for secret in the current period,
// or one of Window periods around it, and hasn't passed before.
func (t TOTP) Verify(ctx context.Context, secret, code string) (bool, error) {
	code = strings.TrimSpace(code)
	if len(code) != totpDigits || strings.Trim(code, "0123456789") != "" {
		return false, nil
	}
	key, err := decodeBase32(secret)
	if err != nil {
		return false, err
	}

	window := t.Window
	switch {
	case window == 0:
		window = 1
	case window < 0:
		window = 0
	}

	store := cache.From(ctx)
	sum := sha256.Sum256([]byte(secret + "|" + code))
	used := "fortify.2fa_codes." + hex.EncodeToString(sum[:16])
	last, _, err := store.Get[int64](ctx, used)
	if err != nil {
		return false, err
	}

	now := date.Now(ctx).Unix() / totpPeriod
	for counter := now - int64(window); counter <= now+int64(window); counter++ {
		if counter <= last || !hmac.Equal([]byte(hotp(key, uint64(counter))), []byte(code)) {
			continue
		}
		ttl := time.Duration(2*window+1) * totpPeriod * time.Second
		if err := store.Put(ctx, used, counter, ttl); err != nil {
			return false, err
		}

		return true, nil
	}

	return false, nil
}

// hotp returns the HMAC-based one-time password for counter (RFC 4226).
func hotp(key []byte, counter uint64) string {
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(message[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff

	return fmt.Sprintf("%0*d", totpDigits, value%1_000_000)
}

// decodeBase32 decodes a secret leniently, as authenticator apps do: case,
// spaces, and padding don't matter, and a partial last byte is dropped.
func decodeBase32(secret string) ([]byte, error) {
	var (
		key    []byte
		buffer uint64
		bits   uint
	)
	for _, c := range strings.ToUpper(secret) {
		if c == ' ' || c == '=' || c == '-' {
			continue
		}
		value := strings.IndexRune(base32, c)
		if value < 0 {
			return nil, errors.New("fortify: the two-factor secret isn't base32")
		}
		buffer = buffer<<5 | uint64(value)
		bits += 5
		if bits >= 8 {
			bits -= 8
			key = append(key, byte(buffer>>bits))
		}
	}
	if len(key) == 0 {
		return nil, errors.New("fortify: the two-factor secret is empty")
	}

	return key, nil
}
