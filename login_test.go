package fortify_test

import (
	"testing"

	"go.laravel.com/eventtest"
	"go.laravel.com/web"

	fortify "github.com/reusserdesign/laravel-go-fortify"
)

func TestUsersLogInAndOut(t *testing.T) {
	client, _ := newApp(t, defaultConfig())
	createUser(t, client, "taylor@laravel.com", "password")

	client.Get("/login").AssertOK().AssertSee("login")
	client.Post("/login", form("email", "taylor@laravel.com", "password", "password")).
		AssertRedirect("/dashboard").
		AssertAuthenticated()
	client.Get("/dashboard").AssertOK().AssertSee("Hello, Taylor")
	client.Get("/login").AssertRedirect("/dashboard")

	client.Post("/logout", nil).AssertRedirect("/").AssertGuest()
	client.Get("/dashboard").AssertRedirect("/login")
}

func TestALoginReturnsToTheIntendedPage(t *testing.T) {
	client, _ := newApp(t, defaultConfig())
	createUser(t, client, "taylor@laravel.com", "password")

	client.Get("/billing").AssertRedirect("/login")
	client.WithoutRedirects().Post("/login", form("email", "taylor@laravel.com", "password", "password")).
		AssertRedirect("http://example.com/billing")
}

func TestAJSONLoginSaysWhetherItNeedsTwoFactor(t *testing.T) {
	client, _ := newApp(t, defaultConfig())
	createUser(t, client, "taylor@laravel.com", "password")

	client.PostJSON("/login", map[string]any{"email": "taylor@laravel.com", "password": "password"}).
		AssertOK().
		AssertExactJSON(map[string]any{"two_factor": false})
	client.WithHeader("Accept", "application/json").Post("/logout", nil).AssertNoContent()
}

func TestWrongCredentialsFailOnTheUsername(t *testing.T) {
	client, _ := newApp(t, defaultConfig())
	createUser(t, client, "taylor@laravel.com", "password")
	events := eventtest.New(client)

	client.From("/login").Post("/login", form("email", "taylor@laravel.com", "password", "wrong")).
		AssertRedirect("/login").
		AssertInvalidMessage("email", "These credentials do not match our records.").
		AssertGuest()
	events.AssertDispatched(func(e fortify.Failed[User]) bool { return e.Username == "taylor@laravel.com" })

	client.PostJSON("/login", map[string]any{"email": "", "password": 5}).
		AssertUnprocessable().
		AssertJSONPath("errors.email.0", "The email field is required.").
		AssertJSONPath("errors.password.0", "The password field must be a string.")
}

func TestUsernamesAreLowercased(t *testing.T) {
	client, _ := newApp(t, defaultConfig())
	createUser(t, client, "taylor@laravel.com", "password")

	logIn(client, "Taylor@Laravel.com", "password")
}

func TestUsernamesKeepTheirCaseWhenAsked(t *testing.T) {
	cfg := defaultConfig()
	cfg.KeepUsernameCase = true
	client, _ := newApp(t, cfg)
	createUser(t, client, "taylor@laravel.com", "password")

	client.Post("/login", form("email", "Taylor@Laravel.com", "password", "password")).AssertInvalid("email")
}

func TestFailedLoginsLockTheUsernameOut(t *testing.T) {
	client, _ := newApp(t, defaultConfig())
	createUser(t, client, "taylor@laravel.com", "password")
	events := eventtest.New(client)

	for range 5 {
		client.PostJSON("/login", map[string]any{"email": "taylor@laravel.com", "password": "wrong"}).AssertUnprocessable()
	}

	res := client.PostJSON("/login", map[string]any{"email": "taylor@laravel.com", "password": "password"}).
		AssertTooManyRequests().
		AssertHeaderPresent("Retry-After")
	contains(t, res.Body, `"errors":{"email":["Too many login attempts. Please try again in `)
	events.AssertDispatched(func(e fortify.Lockout) bool { return e.Username == "taylor@laravel.com" })

	client.From("/login").Post("/login", form("email", "taylor@laravel.com", "password", "password")).
		AssertRedirect("/login").
		AssertInvalid("email").
		AssertGuest()

	// Another username isn't locked out.
	createUser(t, client, "abigail@laravel.com", "password")
	logIn(client, "abigail@laravel.com", "password")
}

func TestASuccessfulLoginClearsFailedAttempts(t *testing.T) {
	client, _ := newApp(t, defaultConfig())
	createUser(t, client, "taylor@laravel.com", "password")

	for range 4 {
		client.Post("/login", form("email", "taylor@laravel.com", "password", "wrong")).AssertInvalid("email")
	}
	logIn(client, "taylor@laravel.com", "password")
	client.Post("/logout", nil)

	for range 4 {
		client.Post("/login", form("email", "taylor@laravel.com", "password", "wrong")).AssertInvalid("email")
	}
	logIn(client, "taylor@laravel.com", "password")
}

func TestAuthenticateUsingReplacesTheCredentialsCheck(t *testing.T) {
	cfg := defaultConfig()
	cfg.AuthenticateUsing = func(r *web.Request, credentials *fortify.Credentials) (*User, error) {
		if credentials.Password != "letmein" {
			return nil, nil
		}

		return &User{ID: 1, Name: "Taylor"}, nil
	}
	client, _ := newApp(t, cfg)
	createUser(t, client, "taylor@laravel.com", "password")

	client.Post("/login", form("email", "taylor@laravel.com", "password", "password")).AssertInvalid("email")
	logIn(client, "anyone", "letmein")
}

func TestAuthenticateThroughReplacesThePipeline(t *testing.T) {
	var f *fortify.Fortify[User]
	cfg := defaultConfig()
	cfg.AuthenticateThrough = func(r *web.Request) []web.Middleware {
		return []web.Middleware{
			web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
				if fortify.CredentialsFrom(r).Username == "blocked@laravel.com" {
					return web.Invalid("email", "This account is blocked.")
				}

				return next(r)
			}),
			f.AttemptToAuthenticate(),
		}
	}
	client, app := newApp(t, cfg)
	f = app
	createUser(t, client, "taylor@laravel.com", "password")
	createUser(t, client, "blocked@laravel.com", "password")

	client.Post("/login", form("email", "blocked@laravel.com", "password", "password")).AssertInvalidMessage("email", "This account is blocked.")
	logIn(client, "taylor@laravel.com", "password")
}

func TestResponsesCanBeReplaced(t *testing.T) {
	cfg := defaultConfig()
	cfg.Responses.Login = func(r *web.Request) *web.Response { return web.Redirect("/welcome") }
	cfg.Redirects.Logout = "/goodbye"
	client, _ := newApp(t, cfg)
	createUser(t, client, "taylor@laravel.com", "password")

	client.Post("/login", form("email", "taylor@laravel.com", "password", "password")).AssertRedirect("/welcome")
	client.Post("/logout", nil).AssertRedirect("/goodbye")
}
