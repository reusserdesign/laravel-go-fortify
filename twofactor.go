package fortify

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json/v2"
	"errors"
	"net/http"
	"slices"
	"strings"
	"unicode"

	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/model"
	"go.laravel.com/rate"
	"go.laravel.com/urls"
	"go.laravel.com/validation"
	"go.laravel.com/web"
)

const (
	// loginIDKey and loginRememberKey are the session keys of a login that
	// waits for its two-factor challenge, as Fortify names them.
	loginIDKey       = "login.id"
	loginRememberKey = "login.remember"

	invalidCodeMessage         = "The provided two factor authentication code was invalid."
	invalidRecoveryCodeMessage = "The provided two factor recovery code was invalid."
	recoveryCodeCount          = 8
)

// HasEnabledTwoFactorAuthentication reports whether user has two-factor
// authentication on: they have a secret, and confirmed it when
// TwoFactorOptions.Confirm is set.
func (f *Fortify[U]) HasEnabledTwoFactorAuthentication(user *U) bool {
	if user == nil || !f.Enabled(TwoFactorAuthentication()) {
		return false
	}
	columns := fieldsOf(user)
	if _, ok := columns.text("TwoFactorSecret"); !ok {
		return false
	}

	return !f.ConfirmsTwoFactorAuthentication() || columns.set("TwoFactorConfirmedAt")
}

// TwoFactorSecret returns user's decrypted two-factor secret, or "" when they
// have none.
func (f *Fortify[U]) TwoFactorSecret(ctx context.Context, user *U) (string, error) {
	encrypted, ok := fieldsOf(user).text("TwoFactorSecret")
	if !ok {
		return "", nil
	}

	return f.decrypt(ctx, encrypted)
}

// RecoveryCodes returns user's decrypted recovery codes, or nil when they
// have none.
func (f *Fortify[U]) RecoveryCodes(ctx context.Context, user *U) ([]string, error) {
	encrypted, ok := fieldsOf(user).text("TwoFactorRecoveryCodes")
	if !ok {
		return nil, nil
	}
	decrypted, err := f.decrypt(ctx, encrypted)
	if err != nil {
		return nil, err
	}

	var codes []string
	if err := json.Unmarshal([]byte(decrypted), &codes); err != nil {
		return nil, err
	}

	return codes, nil
}

// TwoFactorQRCodeURL returns the otpauth:// URL that user's authenticator app
// scans, labeled with APP_NAME and the user's username, or "" when they have
// no secret.
func (f *Fortify[U]) TwoFactorQRCodeURL(ctx context.Context, user *U) (string, error) {
	secret, err := f.TwoFactorSecret(ctx, user)
	if err != nil || secret == "" {
		return "", err
	}

	return f.provider.QRCodeURL(config.From(ctx).App.Name, f.holder(user), secret), nil
}

// TwoFactorQRCodeSVG returns an SVG of the QR code of
// [Fortify.TwoFactorQRCodeURL], or "" when user has no secret.
func (f *Fortify[U]) TwoFactorQRCodeSVG(ctx context.Context, user *U) (string, error) {
	url, err := f.TwoFactorQRCodeURL(ctx, user)
	if err != nil || url == "" {
		return "", err
	}

	return QRCodeSVG(url)
}

// holder returns the user's username, such as their email, which labels
// their secret in authenticator apps.
func (f *Fortify[U]) holder(user *U) string {
	name := pascal(f.cfg.Username)
	if _, ok := fieldsOf(user).v.Type().FieldByName(name); !ok {
		return ""
	}
	holder, _ := fieldsOf(user).text(name)

	return holder
}

// EnableTwoFactorAuthentication gives user a new two-factor secret and
// recovery codes, unless they have a secret already and force is false. It
// dispatches [TwoFactorAuthenticationEnabled].
func (f *Fortify[U]) EnableTwoFactorAuthentication(ctx context.Context, user *U, force bool) error {
	if _, ok := fieldsOf(user).text("TwoFactorSecret"); ok && !force {
		return nil
	}

	secret, err := f.provider.GenerateSecretKey(f.twoFactorOptions().SecretLength)
	if err != nil {
		return err
	}
	encryptedSecret, err := f.encrypt(ctx, secret)
	if err != nil {
		return err
	}
	codes, err := f.encryptedRecoveryCodes(ctx)
	if err != nil {
		return err
	}

	if err := model.Update(ctx, user, db.Values{"two_factor_secret": encryptedSecret, "two_factor_recovery_codes": codes}); err != nil {
		return err
	}

	return event.Dispatch(ctx, TwoFactorAuthenticationEnabled[U]{User: user})
}

// ConfirmTwoFactorAuthentication confirms user's two-factor secret with a
// code from their authenticator app. A wrong code fails validation on the
// code field, in the "confirmTwoFactorAuthentication" error bag. It
// dispatches [TwoFactorAuthenticationConfirmed].
func (f *Fortify[U]) ConfirmTwoFactorAuthentication(ctx context.Context, user *U, code string) error {
	secret, err := f.TwoFactorSecret(ctx, user)
	if err != nil {
		return err
	}
	valid := false
	if secret != "" && code != "" {
		if valid, err = f.provider.Verify(ctx, secret, code); err != nil {
			return err
		}
	}
	if !valid {
		return &web.InputError{
			Fields: validation.Errors{{Field: "code", Messages: []string{invalidCodeMessage}}},
			Bag:    "confirmTwoFactorAuthentication",
		}
	}

	if err := model.Update(ctx, user, db.Values{"two_factor_confirmed_at": date.Now(ctx)}); err != nil {
		return err
	}

	return event.Dispatch(ctx, TwoFactorAuthenticationConfirmed[U]{User: user})
}

// DisableTwoFactorAuthentication removes user's two-factor secret, recovery
// codes, and confirmation. It dispatches [TwoFactorAuthenticationDisabled]
// when they had any.
func (f *Fortify[U]) DisableTwoFactorAuthentication(ctx context.Context, user *U) error {
	columns := fieldsOf(user)
	_, secret := columns.text("TwoFactorSecret")
	_, codes := columns.text("TwoFactorRecoveryCodes")
	confirmed := columns.set("TwoFactorConfirmedAt")
	if !secret && !codes && !confirmed {
		return nil
	}

	values := db.Values{"two_factor_secret": nil, "two_factor_recovery_codes": nil}
	if f.ConfirmsTwoFactorAuthentication() || confirmed {
		values["two_factor_confirmed_at"] = nil
	}
	if err := model.Update(ctx, user, values); err != nil {
		return err
	}

	return event.Dispatch(ctx, TwoFactorAuthenticationDisabled[U]{User: user})
}

// GenerateNewRecoveryCodes replaces user's recovery codes. It dispatches
// [RecoveryCodesGenerated].
func (f *Fortify[U]) GenerateNewRecoveryCodes(ctx context.Context, user *U) error {
	codes, err := f.encryptedRecoveryCodes(ctx)
	if err != nil {
		return err
	}
	if err := model.Update(ctx, user, db.Values{"two_factor_recovery_codes": codes}); err != nil {
		return err
	}

	return event.Dispatch(ctx, RecoveryCodesGenerated[U]{User: user})
}

// replaceRecoveryCode swaps the recovery code user just used for a new one.
// It dispatches [RecoveryCodeReplaced].
func (f *Fortify[U]) replaceRecoveryCode(ctx context.Context, user *U, code string) error {
	codes, err := f.RecoveryCodes(ctx, user)
	if err != nil {
		return err
	}
	for i := range codes {
		if codes[i] == code {
			codes[i] = f.recoveryCode()
		}
	}
	encrypted, err := f.encryptCodes(ctx, codes)
	if err != nil {
		return err
	}
	if err := model.Update(ctx, user, db.Values{"two_factor_recovery_codes": encrypted}); err != nil {
		return err
	}

	return event.Dispatch(ctx, RecoveryCodeReplaced[U]{User: user, Code: code})
}

func (f *Fortify[U]) encryptedRecoveryCodes(ctx context.Context) (string, error) {
	codes := make([]string, recoveryCodeCount)
	for i := range codes {
		codes[i] = f.recoveryCode()
	}

	return f.encryptCodes(ctx, codes)
}

func (f *Fortify[U]) encryptCodes(ctx context.Context, codes []string) (string, error) {
	encoded, err := json.Marshal(codes)
	if err != nil {
		return "", err
	}

	return f.encrypt(ctx, string(encoded))
}

// encrypt encrypts a two-factor secret or recovery codes with
// Config.Encrypter, or else the application's.
func (f *Fortify[U]) encrypt(ctx context.Context, value string) (string, error) {
	if f.cfg.Encrypter != nil {
		return f.cfg.Encrypter.EncryptString(value), nil
	}

	return crypt.EncryptString(ctx, value)
}

func (f *Fortify[U]) decrypt(ctx context.Context, payload string) (string, error) {
	if f.cfg.Encrypter != nil {
		return f.cfg.Encrypter.DecryptString(payload)
	}

	return crypt.DecryptString(ctx, payload)
}

// recoveryCode returns a new recovery code, such as "Gx8kQ2mPz1-aB3cD4eF5g".
func (f *Fortify[U]) recoveryCode() string {
	if f.cfg.GenerateRecoveryCode != nil {
		return f.cfg.GenerateRecoveryCode()
	}

	return randomString(10) + "-" + randomString(10)
}

// randomString returns n random letters and digits, as Laravel's
// Str::random.
func randomString(n int) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

	text := make([]byte, 0, n)
	var b [1]byte
	for len(text) < n {
		_, _ = rand.Read(b[:])
		// 248 is the largest multiple of 62 under 256, so each character
		// is equally likely.
		if b[0] < 248 {
			text = append(text, alphabet[b[0]%62])
		}
	}

	return string(text)
}

// pascal turns a column name, such as "email_address", into its field's
// name, EmailAddress.
func pascal(column string) string {
	var name strings.Builder
	for word := range strings.SplitSeq(column, "_") {
		if word == "" {
			continue
		}
		name.WriteRune(unicode.ToUpper(rune(word[0])))
		name.WriteString(word[1:])
	}

	return name.String()
}

// Handlers for the user's two-factor settings...

func (f *Fortify[U]) enableTwoFactor(r *web.Request) *web.Response {
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}
	if err := f.EnableTwoFactorAuthentication(r, r.User[U](), boolean(input["force"])); err != nil {
		return web.Fail(err)
	}

	return statusResponse(r, f.cfg.Responses.TwoFactorEnabled, StatusTwoFactorAuthenticationEnabled)
}

func (f *Fortify[U]) confirmTwoFactor(r *web.Request) *web.Response {
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}
	code, _ := input["code"].(string)
	if err := f.ConfirmTwoFactorAuthentication(r, r.User[U](), code); err != nil {
		return web.Fail(err)
	}

	return statusResponse(r, f.cfg.Responses.TwoFactorConfirmed, StatusTwoFactorAuthenticationConfirmed)
}

func (f *Fortify[U]) disableTwoFactor(r *web.Request) *web.Response {
	if err := f.DisableTwoFactorAuthentication(r, r.User[U]()); err != nil {
		return web.Fail(err)
	}

	return statusResponse(r, f.cfg.Responses.TwoFactorDisabled, StatusTwoFactorAuthenticationDisabled)
}

func (f *Fortify[U]) twoFactorQRCode(r *web.Request) *web.Response {
	user := r.User[U]()
	url, err := f.TwoFactorQRCodeURL(r, user)
	if err != nil {
		return web.Fail(err)
	}
	if url == "" {
		return web.JSON([]any{})
	}
	svg, err := QRCodeSVG(url)
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]string{"svg": svg, "url": url})
}

func (f *Fortify[U]) twoFactorSecretKey(r *web.Request) *web.Response {
	secret, err := f.TwoFactorSecret(r, r.User[U]())
	switch {
	case err != nil:
		return web.Fail(err)
	case secret == "":
		return web.Abortf(http.StatusNotFound, "Two factor authentication has not been enabled.")
	}

	return web.JSON(map[string]string{"secretKey": secret})
}

func (f *Fortify[U]) recoveryCodes(r *web.Request) *web.Response {
	user := r.User[U]()
	if _, ok := fieldsOf(user).text("TwoFactorSecret"); !ok {
		return web.JSON([]any{})
	}
	codes, err := f.RecoveryCodes(r, user)
	switch {
	case err != nil:
		return web.Fail(err)
	case codes == nil:
		return web.JSON([]any{})
	}

	return web.JSON(codes)
}

func (f *Fortify[U]) regenerateRecoveryCodes(r *web.Request) *web.Response {
	if err := f.GenerateNewRecoveryCodes(r, r.User[U]()); err != nil {
		return web.Fail(err)
	}

	return statusResponse(r, f.cfg.Responses.RecoveryCodesGenerated, StatusRecoveryCodesGenerated)
}

// The two-factor challenge...

// challengedUser returns the user whose login waits for its two-factor
// challenge, or nil.
func (f *Fortify[U]) challengedUser(r *web.Request) (*U, error) {
	id, ok := r.Session().Value[string](loginIDKey)
	if !ok || id == "" {
		return nil, nil
	}

	return f.users.Find(r, id)
}

// twoFactorChallenge shows the challenge page, or sends a visitor without a
// waiting login to log in.
func (f *Fortify[U]) twoFactorChallenge(r *web.Request) *web.Response {
	user, err := f.challengedUser(r)
	switch {
	case err != nil:
		return web.Fail(err)
	case user == nil && urls.Has(r, "login"):
		return web.RedirectRoute("login")
	case user == nil:
		return web.Redirect("/")
	}

	return f.cfg.Views.TwoFactorChallenge(r)
}

// twoFactorLogin logs in the waiting user with a code from their
// authenticator app, or one of their recovery codes.
func (f *Fortify[U]) twoFactorLogin(r *web.Request) *web.Response {
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}
	code, _ := input["code"].(string)
	recovery, _ := input["recovery_code"].(string)
	failed := func() *web.Response {
		if f.cfg.Responses.FailedTwoFactorLogin != nil {
			return f.cfg.Responses.FailedTwoFactorLogin(r)
		}
		if recovery != "" {
			return web.Invalid("recovery_code", invalidRecoveryCodeMessage)
		}

		return web.Invalid("code", invalidCodeMessage)
	}

	user, err := f.challengedUser(r)
	switch {
	case err != nil:
		return web.Fail(err)
	case user == nil:
		return failed()
	}

	session := r.Session()
	switch valid, err := f.validRecoveryCode(r, user, recovery); {
	case err != nil:
		return web.Fail(err)
	case valid != "":
		session.Forget(loginIDKey)
		if err := f.replaceRecoveryCode(r, user, valid); err != nil {
			return web.Fail(err)
		}
	default:
		ok, err := f.validCode(r, user, code)
		if err != nil {
			return web.Fail(err)
		}
		if !ok {
			if err := event.Dispatch(r, TwoFactorAuthenticationFailed[U]{User: user}); err != nil {
				return web.Fail(err)
			}

			return failed()
		}
		session.Forget(loginIDKey)
	}

	if err := event.Dispatch(r, ValidTwoFactorAuthenticationCodeProvided[U]{User: user}); err != nil {
		return web.Fail(err)
	}
	remember, _ := session.Pull[bool](loginRememberKey)
	if err := auth.Login(r, user, remember); err != nil {
		return web.Fail(err)
	}

	return f.twoFactorLoginResponse(r)
}

// validRecoveryCode returns the recovery code of user's that matches
// recovery, or "".
func (f *Fortify[U]) validRecoveryCode(ctx context.Context, user *U, recovery string) (string, error) {
	if recovery == "" {
		return "", nil
	}
	codes, err := f.RecoveryCodes(ctx, user)
	if err != nil {
		return "", err
	}
	i := slices.IndexFunc(codes, func(code string) bool {
		return subtle.ConstantTimeCompare([]byte(code), []byte(recovery)) == 1
	})
	if i < 0 {
		return "", nil
	}

	return codes[i], nil
}

// validCode reports whether code is valid for user's secret.
func (f *Fortify[U]) validCode(ctx context.Context, user *U, code string) (bool, error) {
	if code == "" {
		return false, nil
	}
	secret, err := f.TwoFactorSecret(ctx, user)
	if err != nil || secret == "" {
		return false, err
	}

	return f.provider.Verify(ctx, secret, code)
}

// twoFactorThrottle limits the attempts of each login that waits for its
// two-factor challenge.
type twoFactorThrottle struct {
	limit rate.Limit
}

func (m twoFactorThrottle) Handle(r *web.Request, next web.Next) *web.Response {
	id, _ := r.Session().Value[string](loginIDKey)
	_, err := rate.Attempt(r, "fortify.two-factor|"+id+"|"+r.IP(), m.limit)
	if tooMany, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
		return web.Fail(tooMany)
	}
	if err != nil {
		return web.Fail(err)
	}

	return next(r)
}
