package fortify_test

import (
	"encoding/json/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/eventtest"
	"go.laravel.com/laraveltest"

	fortify "github.com/reusserdesign/laravel-go-fortify"
)

// enableTwoFactor logs the user in, confirms their password, and turns on
// and confirms two-factor authentication, as a settings page would.
func enableTwoFactor(t *testing.T, client *laraveltest.Client, f *fortify.Fortify[User], user User) User {
	t.Helper()

	logIn(client, user.Email, "password")
	client.From("/settings").Post("/user/confirm-password", form("password", "password"))
	client.From("/settings").Post("/user/two-factor-authentication", nil).
		AssertRedirect("/settings").
		AssertSessionHas("status", fortify.StatusTwoFactorAuthenticationEnabled)
	user = fresh(t, client, user)
	client.From("/settings").Post("/user/confirmed-two-factor-authentication", form("code", code(t, client, f, user, client.Now()))).
		AssertRedirect("/settings").
		AssertSessionHas("status", fortify.StatusTwoFactorAuthenticationConfirmed)
	client.Post("/logout", nil)

	return fresh(t, client, user)
}

func TestManagingTwoFactorNeedsAConfirmedPassword(t *testing.T) {
	client, _ := newApp(t, defaultConfig())
	user := createUser(t, client, "taylor@laravel.com", "password")
	logIn(client, user.Email, "password")

	client.WithoutRedirects().Post("/user/two-factor-authentication", nil).AssertRedirect("/user/confirm-password")
	client.PostJSON("/user/two-factor-authentication", nil).AssertStatus(423).AssertJSONPath("message", "Password confirmation required.")

	client.PostJSON("/user/confirm-password", map[string]any{"password": "wrong"}).
		AssertUnprocessable().
		AssertJSONPath("errors.password.0", "The provided password was incorrect.")
	client.PostJSON("/user/confirm-password", map[string]any{"password": "password"}).AssertCreated()
	client.PostJSON("/user/two-factor-authentication", nil).AssertOK()
}

func TestUsersEnableAndConfirmTwoFactorAuthentication(t *testing.T) {
	client, f := newApp(t, defaultConfig())
	user := createUser(t, client, "taylor@laravel.com", "password")
	events := eventtest.New(client)

	logIn(client, user.Email, "password")
	client.PostJSON("/user/confirm-password", map[string]any{"password": "password"}).AssertCreated()

	client.GetJSON("/user/two-factor-qr-code").AssertOK().AssertExactJSON([]any{})
	client.GetJSON("/user/two-factor-secret-key").AssertNotFound().AssertJSONPath("message", "Two factor authentication has not been enabled.")
	client.GetJSON("/user/two-factor-recovery-codes").AssertOK().AssertExactJSON([]any{})

	client.PostJSON("/user/two-factor-authentication", nil).AssertOK()
	events.AssertDispatched[fortify.TwoFactorAuthenticationEnabled[User]]()
	user = fresh(t, client, user)
	if user.TwoFactorSecret == nil || user.TwoFactorRecoveryCodes == nil || user.TwoFactorConfirmedAt != nil {
		t.Fatalf("got secret %v, codes %v, confirmed %v; want a secret and codes, unconfirmed", user.TwoFactorSecret, user.TwoFactorRecoveryCodes, user.TwoFactorConfirmedAt)
	}
	if f.HasEnabledTwoFactorAuthentication(&user) {
		t.Fatal("two-factor authentication is on before the user confirmed it")
	}

	secret := client.GetJSON("/user/two-factor-secret-key").AssertOK()
	var key struct {
		SecretKey string `json:"secretKey"`
	}
	if err := json.Unmarshal([]byte(secret.Body), &key); err != nil || len(key.SecretKey) != 16 {
		t.Fatalf("got secret key %q (%v), want 16 characters", key.SecretKey, err)
	}

	qr := client.GetJSON("/user/two-factor-qr-code").AssertOK()
	var qrCode struct {
		SVG string `json:"svg"`
		URL string `json:"url"`
	}
	if err := json.Unmarshal([]byte(qr.Body), &qrCode); err != nil {
		t.Fatal(err)
	}
	contains(t, qrCode.SVG, "<svg")
	contains(t, qrCode.URL, "otpauth://totp/Acme:taylor%40laravel.com?")
	contains(t, qrCode.URL, "secret="+key.SecretKey)

	codes := client.GetJSON("/user/two-factor-recovery-codes").AssertOK().AssertJSONCount("", 8)
	contains(t, codes.Body, "-")

	// Enabling again keeps the secret, unless forced.
	client.PostJSON("/user/two-factor-authentication", nil).AssertOK()
	if again := fresh(t, client, user); *again.TwoFactorSecret != *user.TwoFactorSecret {
		t.Fatal("enabling again replaced the secret")
	}
	client.PostJSON("/user/two-factor-authentication", map[string]any{"force": true}).AssertOK()
	user = fresh(t, client, user)

	client.From("/settings").Post("/user/confirmed-two-factor-authentication", form("code", "000000")).
		AssertRedirect("/settings").
		AssertInvalidMessageIn("confirmTwoFactorAuthentication", "code", "The provided two factor authentication code was invalid.")
	client.PostJSON("/user/confirmed-two-factor-authentication", map[string]any{"code": code(t, client, f, user, client.Now())}).AssertOK()
	events.AssertDispatched[fortify.TwoFactorAuthenticationConfirmed[User]]()

	user = fresh(t, client, user)
	if !f.HasEnabledTwoFactorAuthentication(&user) {
		t.Fatal("two-factor authentication is off after the user confirmed it")
	}
}

func TestUsersWithTwoFactorPassAChallengeToLogIn(t *testing.T) {
	client, f := newApp(t, defaultConfig())
	user := enableTwoFactor(t, client, f, createUser(t, client, "taylor@laravel.com", "password"))
	events := eventtest.New(client)

	client.Get("/two-factor-challenge").AssertSee("login")

	client.WithoutRedirects().Post("/login", form("email", user.Email, "password", "password", "remember", "on")).
		AssertRedirect("/two-factor-challenge").
		AssertGuest().
		AssertSessionHas("login.id", "1")
	events.AssertDispatched[fortify.TwoFactorAuthenticationChallenged[User]]()
	client.Get("/two-factor-challenge").AssertOK().AssertSee("two-factor-challenge")

	client.From("/two-factor-challenge").Post("/two-factor-challenge", form("code", "123456")).
		AssertRedirect("/two-factor-challenge").
		AssertInvalidMessage("code", "The provided two factor authentication code was invalid.").
		AssertGuest()
	events.AssertDispatched[fortify.TwoFactorAuthenticationFailed[User]]()

	// The code that confirmed two-factor authentication can't be used again.
	client.Travel(31 * time.Second)
	client.Post("/two-factor-challenge", form("code", code(t, client, f, user, client.Now()))).
		AssertRedirect("/dashboard").
		AssertAuthenticated().
		AssertCookiePresent("remember_web")
	events.AssertDispatched[fortify.ValidTwoFactorAuthenticationCodeProvided[User]]()

	client.Post("/logout", nil)
	client.Get("/two-factor-challenge").AssertSee("login")
}

func TestACodeWorksOnce(t *testing.T) {
	client, f := newApp(t, defaultConfig())
	user := enableTwoFactor(t, client, f, createUser(t, client, "taylor@laravel.com", "password"))
	client.Travel(31 * time.Second)
	current := code(t, client, f, user, client.Now())

	client.PostJSON("/login", map[string]any{"email": user.Email, "password": "password"}).AssertExactJSON(map[string]any{"two_factor": true})
	client.PostJSON("/two-factor-challenge", map[string]any{"code": current}).AssertNoContent()
	client.Post("/logout", nil)

	client.PostJSON("/login", map[string]any{"email": user.Email, "password": "password"}).AssertExactJSON(map[string]any{"two_factor": true})
	client.PostJSON("/two-factor-challenge", map[string]any{"code": current}).
		AssertUnprocessable().
		AssertJSONPath("errors.code.0", "The provided two factor authentication code was invalid.")
}

func TestRecoveryCodesLogInOnceEach(t *testing.T) {
	client, f := newApp(t, defaultConfig())
	user := enableTwoFactor(t, client, f, createUser(t, client, "taylor@laravel.com", "password"))
	events := eventtest.New(client)
	codes, err := f.RecoveryCodes(client.Context(), &user)
	if err != nil || len(codes) != 8 {
		t.Fatalf("got %d recovery codes (%v), want 8", len(codes), err)
	}

	client.Post("/login", form("email", user.Email, "password", "password"))
	client.From("/two-factor-challenge").Post("/two-factor-challenge", form("recovery_code", "nope-nope")).
		AssertInvalidMessage("recovery_code", "The provided two factor recovery code was invalid.")
	client.Post("/two-factor-challenge", form("recovery_code", codes[3])).AssertRedirect("/dashboard").AssertAuthenticated()
	events.AssertDispatched(func(e fortify.RecoveryCodeReplaced[User]) bool { return e.Code == codes[3] })

	user = fresh(t, client, user)
	now, err := f.RecoveryCodes(client.Context(), &user)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(now, codes[3]) || len(now) != 8 || now[0] != codes[0] {
		t.Fatalf("got codes %v after using %s, want it replaced and the rest kept", now, codes[3])
	}
	client.Post("/logout", nil)

	client.Post("/login", form("email", user.Email, "password", "password"))
	client.Post("/two-factor-challenge", form("recovery_code", codes[3])).AssertInvalid("recovery_code").AssertGuest()
}

func TestRecoveryCodesRegenerate(t *testing.T) {
	client, f := newApp(t, defaultConfig())
	user := enableTwoFactor(t, client, f, createUser(t, client, "taylor@laravel.com", "password"))
	before, _ := f.RecoveryCodes(client.Context(), &user)

	client.Post("/login", form("email", user.Email, "password", "password"))
	client.Travel(31 * time.Second)
	client.Post("/two-factor-challenge", form("code", code(t, client, f, user, client.Now()))).AssertAuthenticated()
	client.PostJSON("/user/confirm-password", map[string]any{"password": "password"})
	client.From("/settings").Post("/user/two-factor-recovery-codes", nil).
		AssertRedirect("/settings").
		AssertSessionHas("status", fortify.StatusRecoveryCodesGenerated)

	user = fresh(t, client, user)
	after, _ := f.RecoveryCodes(client.Context(), &user)
	if len(after) != 8 || slices.Equal(before, after) {
		t.Fatalf("got codes %v, want 8 new ones", after)
	}
}

func TestUsersDisableTwoFactorAuthentication(t *testing.T) {
	client, f := newApp(t, defaultConfig())
	user := enableTwoFactor(t, client, f, createUser(t, client, "taylor@laravel.com", "password"))
	events := eventtest.New(client)

	client.Post("/login", form("email", user.Email, "password", "password"))
	client.Travel(31 * time.Second)
	client.Post("/two-factor-challenge", form("code", code(t, client, f, user, client.Now()))).AssertAuthenticated()
	client.PostJSON("/user/confirm-password", map[string]any{"password": "password"})
	client.WithHeader("Accept", "application/json").Delete("/user/two-factor-authentication").AssertOK()
	events.AssertDispatched[fortify.TwoFactorAuthenticationDisabled[User]]()

	user = fresh(t, client, user)
	if user.TwoFactorSecret != nil || user.TwoFactorRecoveryCodes != nil || user.TwoFactorConfirmedAt != nil {
		t.Fatal("disabling left two-factor columns set")
	}
	client.Post("/logout", nil)
	logIn(client, user.Email, "password")
}

func TestUnconfirmedTwoFactorDoesntChallengeWhenConfirmationIsOn(t *testing.T) {
	client, _ := newApp(t, defaultConfig())
	user := createUser(t, client, "taylor@laravel.com", "password")
	logIn(client, user.Email, "password")
	client.PostJSON("/user/confirm-password", map[string]any{"password": "password"})
	client.PostJSON("/user/two-factor-authentication", nil).AssertOK()
	client.Post("/logout", nil)

	logIn(client, user.Email, "password")
}

func TestWithoutConfirmationTwoFactorAppliesOnceEnabled(t *testing.T) {
	cfg := defaultConfig()
	cfg.Features = []fortify.Feature{fortify.TwoFactorAuthentication()}
	client, _ := newApp(t, cfg)
	user := createUser(t, client, "taylor@laravel.com", "password")
	logIn(client, user.Email, "password")

	// Without ConfirmPassword, managing two-factor needs no confirmation.
	client.PostJSON("/user/two-factor-authentication", nil).AssertOK()
	client.Post("/logout", nil)

	client.WithoutRedirects().Post("/login", form("email", user.Email, "password", "password")).AssertRedirect("/two-factor-challenge")
}

func TestTwoFactorChallengesAreThrottled(t *testing.T) {
	client, f := newApp(t, defaultConfig())
	user := enableTwoFactor(t, client, f, createUser(t, client, "taylor@laravel.com", "password"))

	client.PostJSON("/login", map[string]any{"email": user.Email, "password": "password"})
	for range 5 {
		client.PostJSON("/two-factor-challenge", map[string]any{"code": "000000"}).AssertUnprocessable()
	}
	client.PostJSON("/two-factor-challenge", map[string]any{"code": "000000"}).AssertTooManyRequests()
}

func TestRecoveryCodesCanBeGeneratedByTheApplication(t *testing.T) {
	cfg := defaultConfig()
	cfg.GenerateRecoveryCode = func() string { return "ABC-123" }
	client, f := newApp(t, cfg)
	user := enableTwoFactor(t, client, f, createUser(t, client, "taylor@laravel.com", "password"))

	codes, err := f.RecoveryCodes(client.Context(), &user)
	if err != nil || strings.Join(codes, ",") != strings.Repeat("ABC-123,", 7)+"ABC-123" {
		t.Fatalf("got %v (%v)", codes, err)
	}
}
