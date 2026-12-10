package fortify_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/laraveltest"
	"go.laravel.com/schema"
	"go.laravel.com/web"

	fortify "github.com/reusserdesign/laravel-go-fortify"
)

func TestTOTPMatchesRFC6238(t *testing.T) {
	// The RFC's SHA-1 secret, "12345678901234567890", in base32.
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

	for at, want := range map[int64]string{
		59:          "287082",
		1111111109:  "081804",
		1111111111:  "050471",
		1234567890:  "005924",
		2000000000:  "279037",
		20000000000: "353130",
	} {
		got, err := fortify.TOTP{}.Code(secret, time.Unix(at, 0))
		if err != nil || got != want {
			t.Errorf("at %d: got %q (%v), want %q", at, got, err, want)
		}
	}
}

func TestSecretsAreBase32(t *testing.T) {
	for _, length := range []int{0, 16, 32} {
		secret, err := fortify.TOTP{}.GenerateSecretKey(length)
		if err != nil {
			t.Fatal(err)
		}
		if want := max(length, 16); len(secret) != want || strings.Trim(secret, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") != "" {
			t.Errorf("got %q, want %d base32 characters", secret, want)
		}
		if _, err := (fortify.TOTP{}).Code(secret, time.Now()); err != nil {
			t.Errorf("can't make a code for %q: %v", secret, err)
		}
	}
}

func TestQRCodeURLsLabelTheSecret(t *testing.T) {
	got := fortify.TOTP{}.QRCodeURL("Acme Inc", "taylor@laravel.com", "ABC")
	want := "otpauth://totp/Acme%20Inc:taylor%40laravel.com?algorithm=SHA1&digits=6&issuer=Acme%20Inc&period=30&secret=ABC"
	if got != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
}

// TestQRCodesScan renders the SVG and reads it back with zbarimg, when it and
// rsvg-convert are installed.
func TestQRCodesScan(t *testing.T) {
	rsvg, err1 := exec.LookPath("rsvg-convert")
	zbar, err2 := exec.LookPath("zbarimg")
	if err1 != nil || err2 != nil {
		t.Skip("needs rsvg-convert and zbarimg")
	}

	url := fortify.TOTP{}.QRCodeURL("Acme", "taylor@laravel.com", "JBSWY3DPEHPK3PXP")
	svg, err := fortify.QRCodeSVG(url)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "code.svg"), []byte(svg), 0o600); err != nil {
		t.Fatal(err)
	}
	// Scanners need a quiet zone, which a page gives the code with padding.
	png := filepath.Join(dir, "code.png")
	if out, err := exec.Command(rsvg, "--background-color=white", "--width=400", "--height=400", "--page-width=480", "--page-height=480", "--left=40", "--top=40", "-o", png, filepath.Join(dir, "code.svg")).CombinedOutput(); err != nil {
		t.Fatalf("rsvg-convert: %v: %s", err, out)
	}
	out, err := exec.Command(zbar, "--quiet", "--raw", png).Output()
	if err != nil {
		t.Fatalf("zbarimg: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != url {
		t.Fatalf("scanned %q, want %q", got, url)
	}
}

// Bare is a user type without the fields Fortify's features need.
type Bare struct {
	ID       int64
	Password string
}

func (b Bare) AuthIdentifier() string    { return strconv.FormatInt(b.ID, 10) }
func (b Bare) AuthPassword() string      { return b.Password }
func (b Bare) AuthRememberToken() string { return "" }

func TestUserTypesNeedTheFieldsOfTheirFeatures(t *testing.T) {
	_, err := laravel.New(laravel.Options{
		Config: laraveltest.Config(),
		Env:    config.NewEnv(nil),
		Packages: []laravel.Package{fortify.New(fortify.Config[Bare]{
			Features: []fortify.Feature{fortify.Registration(), fortify.ResetPasswords(), fortify.TwoFactorAuthentication()},
		})},
	})
	if err == nil {
		t.Fatal("the application started, want an error about the missing fields")
	}
	for _, want := range []string{"needs a Name field", "needs a TwoFactorSecret field", "to implement mail.Recipient"} {
		contains(t, err.Error(), want)
	}
}

func TestEmailVerificationServesFortifysUserType(t *testing.T) {
	_, err := laravel.New(laravel.Options{
		Config: laraveltest.Config(),
		Env:    config.NewEnv(nil),
		Packages: []laravel.Package{fortify.New(fortify.Config[Bare]{
			Features: []fortify.Feature{fortify.EmailVerification[User]()},
		})},
	})
	if err == nil {
		t.Fatal("the application started, want an error about the user type")
	}
	contains(t, err.Error(), "serves another user type")
}

func TestOnlyEnabledFeaturesHaveRoutes(t *testing.T) {
	client, f := newApp(t, fortify.Config[User]{Views: views()})
	createUser(t, client, "taylor@laravel.com", "password")

	client.Get("/register").AssertNotFound()
	client.Post("/forgot-password", form("email", "taylor@laravel.com")).AssertNotFound()
	client.Get("/two-factor-challenge").AssertNotFound()
	logIn(client, "taylor@laravel.com", "password")
	client.Put("/user/password", nil).AssertNotFound()

	if f.Enabled(fortify.Registration()) || f.HasProfileFeatures() {
		t.Fatal("features are on that the config didn't list")
	}
}

func TestPathsPrefixAndIgnoredViews(t *testing.T) {
	client, _ := newApp(t, fortify.Config[User]{
		Features: []fortify.Feature{fortify.Registration()},
		Prefix:   "/auth",
		Paths:    map[string]string{"login": "/sign-in"},
	})
	createUser(t, client, "taylor@laravel.com", "password")

	// Without views, only the actions are served.
	client.Get("/auth/sign-in").AssertMethodNotAllowed()
	client.Get("/auth/register").AssertMethodNotAllowed()
	client.PostJSON("/auth/sign-in", map[string]any{"email": "taylor@laravel.com", "password": "password"}).AssertOK()
}

func TestTheApplicationCanRegisterTheRoutes(t *testing.T) {
	client, _ := newApp(t, fortify.Config[User]{Views: views(), IgnoreRoutes: true})

	client.Get("/login").AssertNotFound()
}

func TestTheMigrationAddsTheTwoFactorColumns(t *testing.T) {
	client, _ := newApp(t, defaultConfig())
	ctx := client.Context()

	for _, column := range []string{"two_factor_secret", "two_factor_recovery_codes", "two_factor_confirmed_at"} {
		if !hasColumn(t, ctx, column) {
			t.Fatalf("users has no %s column", column)
		}
	}
	// Running it again on a migrated table changes nothing.
	if err := fortify.TwoFactorColumnsMigration.Run(ctx); err != nil {
		t.Fatal(err)
	}
}

func hasColumn(t *testing.T, ctx context.Context, column string) bool {
	t.Helper()

	has, err := schema.HasColumn(ctx, "users", column)
	if err != nil {
		t.Fatal(err)
	}

	return has
}

func TestFailureResponsesCanBeReplaced(t *testing.T) {
	cfg := defaultConfig()
	cfg.Responses.Lockout = func(r *web.Request, retryAfter time.Duration) *web.Response {
		return web.Text("locked for " + retryAfter.Round(time.Second).String()).WithStatus(429)
	}
	cfg.Responses.FailedPasswordConfirmation = func(r *web.Request) *web.Response { return web.Text("nope").WithStatus(403) }
	cfg.Responses.FailedPasswordReset = func(r *web.Request) *web.Response { return web.Text("expired").WithStatus(410) }
	cfg.Responses.FailedTwoFactorLogin = func(r *web.Request) *web.Response { return web.Text("bad code").WithStatus(401) }
	client, _ := newApp(t, cfg)
	createUser(t, client, "taylor@laravel.com", "password")

	client.Post("/reset-password", form("token", "wrong", "email", "taylor@laravel.com", "password", "new-password", "password_confirmation", "new-password")).
		AssertStatus(410).AssertSee("expired")
	client.Post("/two-factor-challenge", form("code", "123456")).AssertStatus(401).AssertSee("bad code")

	logIn(client, "taylor@laravel.com", "password")
	client.Post("/user/confirm-password", form("password", "wrong")).AssertStatus(403).AssertSee("nope")
	client.Post("/logout", nil)

	for range 5 {
		client.Post("/login", form("email", "taylor@laravel.com", "password", "wrong"))
	}
	client.Post("/login", form("email", "taylor@laravel.com", "password", "password")).AssertStatus(429).AssertSee("locked for 12s")
}

func TestTheEncrypterCanBeReplaced(t *testing.T) {
	encrypter, err := crypt.New(crypt.GenerateKey(crypt.AES256CBC), crypt.AES256CBC)
	if err != nil {
		t.Fatal(err)
	}
	cfg := defaultConfig()
	cfg.Encrypter = encrypter
	client, f := newApp(t, cfg)
	user := enableTwoFactor(t, client, f, createUser(t, client, "taylor@laravel.com", "password"))

	if _, err := encrypter.DecryptString(*user.TwoFactorSecret); err != nil {
		t.Fatalf("the secret isn't encrypted with the configured encrypter: %v", err)
	}
	if _, err := crypt.DecryptString(client.Context(), *user.TwoFactorSecret); err == nil {
		t.Fatal("the application's key decrypts the secret")
	}
}
