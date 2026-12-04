package fortify_test

import (
	"strings"
	"testing"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/eventtest"
	"go.laravel.com/mailtest"
	"go.laravel.com/web"

	fortify "github.com/reusserdesign/laravel-go-fortify"
)

func TestUsersResetTheirPassword(t *testing.T) {
	client, _ := newApp(t, defaultConfig())
	emails := mailtest.New(client)
	events := eventtest.New(client)
	user := createUser(t, client, "taylor@laravel.com", "password")

	client.Get("/forgot-password").AssertOK().AssertSee("forgot-password")
	client.From("/forgot-password").Post("/forgot-password", form("email", "Taylor@Laravel.com")).
		AssertRedirect("/forgot-password").
		AssertSessionHas("status", "We have emailed your password reset link.")
	client.PostJSON("/forgot-password", map[string]any{"email": "nobody@laravel.com"}).
		AssertOK().
		AssertJSONPath("message", "We have emailed your password reset link.")
	client.PostJSON("/forgot-password", map[string]any{"email": "nope"}).
		AssertJSONPath("errors.email.0", "The email field must be a valid email address.")

	sent := emails.Queued[auth.ResetPasswordEmail]()
	if len(sent) != 1 {
		t.Fatalf("queued %d reset emails, want 1", len(sent))
	}
	link := pathOf(t, sent[0].Mailable.URL)
	token := strings.TrimPrefix(strings.Split(link, "?")[0], "/reset-password/")
	client.Get(link).AssertOK().AssertSee("reset-password token=" + token + " email=taylor@laravel.com")

	client.From(link).Post("/reset-password", form("token", token, "email", user.Email, "password", "new-password", "password_confirmation", "other")).
		AssertInvalid("password")
	client.From(link).Post("/reset-password", form("token", "wrong", "email", user.Email, "password", "new-password", "password_confirmation", "new-password")).
		AssertInvalidMessage("email", "This password reset token is invalid.")
	client.WithoutRedirects().Post("/reset-password", form("token", token, "email", user.Email, "password", "new-password", "password_confirmation", "new-password")).
		AssertRedirect("/login").
		AssertSessionHas("status", "Your password has been reset.")
	events.AssertDispatched[fortify.PasswordReset[User]]()

	logIn(client, user.Email, "new-password")
}

func TestUsersUpdateTheirPassword(t *testing.T) {
	client, _ := newApp(t, defaultConfig())
	events := eventtest.New(client)
	user := createUser(t, client, "taylor@laravel.com", "password")
	logIn(client, user.Email, "password")

	client.From("/settings").Put("/user/password", form("current_password", "wrong", "password", "new-password", "password_confirmation", "new-password")).
		AssertRedirect("/settings").
		AssertInvalidMessageIn("updatePassword", "current_password", "The provided password does not match your current password.")
	client.From("/settings").Put("/user/password", form("current_password", "password", "password", "new-password", "password_confirmation", "new-password")).
		AssertRedirect("/settings").
		AssertSessionHas("status", fortify.StatusPasswordUpdated).
		AssertAuthenticated()
	events.AssertDispatched[fortify.PasswordUpdatedViaController[User]]()

	client.Post("/logout", nil)
	logIn(client, user.Email, "new-password")
}

func TestPasswordConfirmationLastsTheTimeout(t *testing.T) {
	cfg := defaultConfig()
	cfg.PasswordTimeout = 10 * time.Minute
	client, _ := newApp(t, cfg)
	user := createUser(t, client, "taylor@laravel.com", "password")
	logIn(client, user.Email, "password")

	client.GetJSON("/user/confirmed-password-status").AssertExactJSON(map[string]any{"confirmed": false})
	client.WithoutRedirects().Get("/billing").AssertRedirect("/user/confirm-password")
	client.Get("/user/confirm-password").AssertOK().AssertSee("confirm-password")

	client.From("/user/confirm-password").Post("/user/confirm-password", form("password", "wrong")).
		AssertInvalidMessage("password", "The provided password was incorrect.")
	client.WithoutRedirects().Post("/user/confirm-password", form("password", "password")).AssertRedirect("http://example.com/billing")

	client.Get("/billing").AssertOK().AssertSee("billing")
	client.GetJSON("/user/confirmed-password-status").
		AssertExactJSON(map[string]any{"confirmed": true}).
		AssertHeader("X-Retry-After", "0")
	client.GetJSON("/user/confirmed-password-status?seconds=0").AssertExactJSON(map[string]any{"confirmed": false})

	client.Travel(10*time.Minute + time.Second)
	client.GetJSON("/user/confirmed-password-status").AssertExactJSON(map[string]any{"confirmed": false})
	client.GetJSON("/billing").AssertStatus(423)
}

func TestConfirmPasswordsUsingReplacesTheCheck(t *testing.T) {
	cfg := defaultConfig()
	cfg.ConfirmPasswordsUsing = func(_ *web.Request, _ *User, password string) (bool, error) {
		return password == "sesame", nil
	}
	client, _ := newApp(t, cfg)
	user := createUser(t, client, "taylor@laravel.com", "password")
	logIn(client, user.Email, "password")

	client.PostJSON("/user/confirm-password", map[string]any{"password": "password"}).AssertUnprocessable()
	client.PostJSON("/user/confirm-password", map[string]any{"password": "sesame"}).AssertCreated()
}
