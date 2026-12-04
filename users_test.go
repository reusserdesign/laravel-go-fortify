package fortify_test

import (
	"testing"

	"go.laravel.com/auth"
	"go.laravel.com/eventtest"
	"go.laravel.com/mailtest"
	"go.laravel.com/model"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	fortify "github.com/reusserdesign/laravel-go-fortify"
)

func TestUsersRegister(t *testing.T) {
	client, _ := newApp(t, defaultConfig())
	events := eventtest.New(client)
	emails := mailtest.New(client)

	client.Get("/register").AssertOK().AssertSee("register")
	client.From("/register").Post("/register", form("name", "Taylor", "email", "nope", "password", "password", "password_confirmation", "other")).
		AssertRedirect("/register").
		AssertInvalid("email", "password").
		AssertGuest()

	client.Post("/register", form("name", "Taylor", "email", "Taylor@Laravel.com", "password", "password", "password_confirmation", "password")).
		AssertRedirect("/dashboard").
		AssertAuthenticated()
	client.AssertDatabaseHas("users", map[string]any{"name": "Taylor", "email": "taylor@laravel.com"})
	events.AssertDispatched(func(e fortify.Registered[User]) bool { return e.User.Email == "taylor@laravel.com" })
	emails.AssertQueued[auth.VerificationEmail]()

	client.Post("/logout", nil)
	client.From("/register").Post("/register", form("name", "Taylor", "email", "taylor@laravel.com", "password", "password", "password_confirmation", "password")).
		AssertInvalidMessage("email", "The email has already been taken.")
}

func TestAJSONRegistrationAnswersCreated(t *testing.T) {
	client, _ := newApp(t, defaultConfig())

	client.PostJSON("/register", map[string]any{"name": "Taylor", "email": "taylor@laravel.com", "password": "password", "password_confirmation": "password"}).
		AssertCreated()
}

func TestCreateUserReplacesTheRegistrationAction(t *testing.T) {
	cfg := defaultConfig()
	cfg.Features = []fortify.Feature{fortify.Registration()}
	cfg.CreateUser = func(r *web.Request) (*User, error) {
		var form struct {
			Email string `json:"email"`
		}
		if err := r.ValidateInto(&form, rule.Field(&form.Email, rule.Required, rule.EndsWith("@laravel.com"))); err != nil {
			return nil, err
		}
		user := User{Name: "Invited", Email: form.Email, Password: "!"}

		return &user, model.Create(r, &user)
	}
	client, _ := newApp(t, cfg)

	client.Post("/register", form("email", "taylor@example.com")).AssertInvalid("email")
	client.Post("/register", form("email", "taylor@laravel.com")).AssertRedirect("/dashboard").AssertAuthenticated()
	client.AssertDatabaseHas("users", map[string]any{"name": "Invited"})
}

func TestUsersUpdateTheirProfile(t *testing.T) {
	client, _ := newApp(t, defaultConfig())
	emails := mailtest.New(client)
	user := createUser(t, client, "taylor@laravel.com", "password")
	createUser(t, client, "abigail@laravel.com", "password")
	logIn(client, user.Email, "password")

	client.From("/settings").Put("/user/profile-information", form("name", "", "email", "abigail@laravel.com")).
		AssertRedirect("/settings").
		AssertInvalidIn("updateProfileInformation", "name", "email")

	// The same email keeps the user verified.
	client.From("/settings").Put("/user/profile-information", form("name", "Taylor Otwell", "email", "taylor@laravel.com")).
		AssertRedirect("/settings").
		AssertSessionHas("status", fortify.StatusProfileInformationUpdated)
	if user = fresh(t, client, user); user.Name != "Taylor Otwell" || user.EmailVerifiedAt == nil {
		t.Fatalf("got %+v, want the new name and a verified email", user)
	}
	emails.AssertNotSent[auth.VerificationEmail]()

	// A new email must be verified again.
	client.WithHeader("Accept", "application/json").Put("/user/profile-information", form("name", "Taylor", "email", "Otwell@Laravel.com")).AssertOK()
	if user = fresh(t, client, user); user.Email != "otwell@laravel.com" || user.EmailVerifiedAt != nil {
		t.Fatalf("got %+v, want the new email, unverified", user)
	}
	emails.AssertQueued[auth.VerificationEmail]()
}

func TestUsersVerifyTheirEmail(t *testing.T) {
	client, _ := newApp(t, defaultConfig())
	emails := mailtest.New(client)
	events := eventtest.New(client)
	client.Post("/register", form("name", "Taylor", "email", "taylor@laravel.com", "password", "password", "password_confirmation", "password"))

	client.Get("/email/verify").AssertOK().AssertSee("verify-email")
	client.From("/email/verify").Post("/email/verification-notification", nil).
		AssertRedirect("/email/verify").
		AssertSessionHas("status", fortify.StatusVerificationLinkSent)
	client.WithHeader("Accept", "application/json").Post("/email/verification-notification", nil).AssertStatus(202)

	sent := emails.Queued[auth.VerificationEmail]()
	if len(sent) != 3 {
		t.Fatalf("queued %d verification emails, want 3", len(sent))
	}
	client.WithoutRedirects().Get(pathOf(t, sent[2].Mailable.URL)).AssertRedirect("/dashboard?verified=1")
	events.AssertDispatchedTimes[fortify.Verified[User]](1)

	// Verified users go on.
	client.WithoutRedirects().Get(pathOf(t, sent[1].Mailable.URL)).AssertRedirect("/dashboard?verified=1")
	events.AssertDispatchedTimes[fortify.Verified[User]](1)
	client.WithoutRedirects().Get("/email/verify").AssertRedirect("/dashboard")
	client.WithHeader("Accept", "application/json").Post("/email/verification-notification", nil).AssertNoContent()
}
