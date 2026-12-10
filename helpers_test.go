package fortify_test

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mail"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	fortify "github.com/reusserdesign/laravel-go-fortify"
)

type User struct {
	ID                     int64      `json:"id"`
	Name                   string     `json:"name"`
	Email                  string     `json:"email"`
	EmailVerifiedAt        *time.Time `json:"email_verified_at"`
	Password               string     `json:"-"`
	RememberToken          *string    `json:"-"`
	TwoFactorSecret        *string    `json:"-"`
	TwoFactorRecoveryCodes *string    `json:"-"`
	TwoFactorConfirmedAt   *time.Time `json:"two_factor_confirmed_at"`
	CreatedAt              time.Time  `json:"created_at"`
	UpdatedAt              time.Time  `json:"updated_at"`
}

func (u User) AuthIdentifier() string {
	return strconv.FormatInt(u.ID, 10)
}

func (u User) AuthPassword() string {
	return u.Password
}

func (u User) AuthRememberToken() string {
	if u.RememberToken == nil {
		return ""
	}

	return *u.RememberToken
}

func (u User) HasVerifiedEmail() bool {
	return u.EmailVerifiedAt != nil
}

func (u User) EmailForVerification() string {
	return u.Email
}

func (u User) MailAddress() mail.Address {
	return mail.Address{Name: u.Name, Email: u.Email}
}

func createUsersTable(ctx context.Context) error {
	return db.From(ctx).Schema().Create(ctx, "users", func(table *db.Blueprint) {
		table.ID()
		table.String("name")
		table.String("email").Unique()
		table.Timestamp("email_verified_at").Nullable()
		table.String("password")
		table.RememberToken()
		table.Timestamps()
	})
}

// allFeatures are every feature, with two-factor authentication confirmed
// and behind password confirmation, as Fortify's published config has them.
func allFeatures() []fortify.Feature {
	return []fortify.Feature{
		fortify.Registration(),
		fortify.ResetPasswords(),
		fortify.EmailVerification[User](),
		fortify.UpdateProfileInformation(),
		fortify.UpdatePasswords(),
		fortify.TwoFactorAuthentication(fortify.TwoFactorOptions{Confirm: true, ConfirmPassword: true}),
	}
}

// page renders a view as its name, so tests can see which one rendered.
func page(name string) web.Handler {
	return func(r *web.Request) *web.Response {
		p := fortify.PageOf(r)

		return web.Text(name + " token=" + p.Token + " email=" + p.Email + " status=" + p.Status)
	}
}

func views() fortify.Views {
	return fortify.Views{
		Login:              page("login"),
		Register:           page("register"),
		ForgotPassword:     page("forgot-password"),
		ResetPassword:      page("reset-password"),
		VerifyEmail:        page("verify-email"),
		ConfirmPassword:    page("confirm-password"),
		TwoFactorChallenge: page("two-factor-challenge"),
	}
}

func defaultConfig() fortify.Config[User] {
	return fortify.Config[User]{Features: allFeatures(), Views: views()}
}

// newApp returns a client of an application with Fortify for cfg, a
// dashboard, and a page behind password confirmation.
func newApp(t testing.TB, cfg fortify.Config[User], with ...laraveltest.Option) (*laraveltest.Client, *fortify.Fortify[User]) {
	t.Helper()

	f := fortify.New(cfg)
	options := laraveltest.Config()
	options.Database.URL = "sqlite::memory:"
	options.Hashing.Rounds = hash.MinRounds
	options.App.Name = "Acme"

	// The User model has the two-factor columns, which Fortify adds only
	// when two-factor authentication is on.
	migrations := []db.Migration{{Name: "0001_01_01_000000_create_users_table", Run: createUsersTable}}
	if !f.Enabled(fortify.TwoFactorAuthentication()) {
		migrations = append(migrations, fortify.TwoFactorColumnsMigration)
	}

	client := laraveltest.New(t, laravel.Options{
		Config:     options,
		Drivers:    []db.Driver{sqlite.Driver},
		Migrations: migrations,
		Packages:   []laravel.Package{f},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(auth.Session[User]{})
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Middleware(auth.Authenticate{}).Group(func(route *routing.Router) {
					route.Get("/dashboard", func(r *web.Request) *web.Response {
						return web.Text("Hello, " + r.User[User]().Name)
					}).Name("dashboard")
					route.Get("/billing", func(r *web.Request) *web.Response {
						return web.Text("billing")
					}).Middleware(f.RequirePassword())
				})
			},
		},
	}, append([]laraveltest.Option{laraveltest.RefreshDatabase}, with...)...)

	return client, f
}

func createUser(t testing.TB, client *laraveltest.Client, email, password string) User {
	t.Helper()

	hashed, err := hash.Hasher{Rounds: hash.MinRounds}.Make(password)
	if err != nil {
		t.Fatal(err)
	}
	now := date.Now(client.Context())
	user := User{Name: "Taylor", Email: email, Password: hashed, EmailVerifiedAt: &now}
	if err := model.Create(client.Context(), &user); err != nil {
		t.Fatal(err)
	}

	return user
}

func fresh(t testing.TB, client *laraveltest.Client, user User) User {
	t.Helper()

	found, err := model.Find[User](client.Context(), user.ID)
	if err != nil {
		t.Fatal(err)
	}

	return found
}

func form(pairs ...string) url.Values {
	values := url.Values{}
	for i := 0; i+1 < len(pairs); i += 2 {
		values.Set(pairs[i], pairs[i+1])
	}

	return values
}

func logIn(client *laraveltest.Client, email, password string) {
	client.Post("/login", form("email", email, "password", password)).AssertRedirect("/dashboard")
}

// code returns the current code of user's two-factor secret.
func code(t testing.TB, client *laraveltest.Client, f *fortify.Fortify[User], user User, at time.Time) string {
	t.Helper()

	secret, err := f.TwoFactorSecret(client.Context(), &user)
	if err != nil || secret == "" {
		t.Fatalf("the user has no two-factor secret: %v", err)
	}
	code, err := fortify.TOTP{}.Code(secret, at)
	if err != nil {
		t.Fatal(err)
	}

	return code
}

func pathOf(t testing.TB, link string) string {
	t.Helper()

	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}

	return parsed.RequestURI()
}

func contains(t testing.TB, got, want string) {
	t.Helper()

	if !strings.Contains(got, want) {
		t.Fatalf("got %q, want it to contain %q", got, want)
	}
}
