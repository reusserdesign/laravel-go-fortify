// Package fortify is a frontend-agnostic authentication backend for Laravel
// for Go applications. It registers the routes and handlers that login,
// registration, password resets, email verification, profile and password
// updates, password confirmation, and two-factor authentication need, while
// your application provides the pages.
//
// It is a port of laravel/fortify. Install it with your user model as the
// type parameter:
//
//	var Auth = fortify.New(fortify.Config[models.User]{
//		Features: []fortify.Feature{
//			fortify.Registration(),
//			fortify.ResetPasswords(),
//			fortify.EmailVerification[models.User](),
//			fortify.UpdateProfileInformation(),
//			fortify.UpdatePasswords(),
//			fortify.TwoFactorAuthentication(fortify.TwoFactorOptions{
//				Confirm:         true,
//				ConfirmPassword: true,
//			}),
//		},
//		Views: fortify.InertiaPages("auth/"),
//	})
//
//	Packages: []laravel.Package{Auth},
//
// Fortify builds on the framework's own authentication: the auth.Session
// middleware must run on the web group for the same user type, and password
// reset links and email verification links come from package auth.
package fortify

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/hash"
	"go.laravel.com/mail"
	"go.laravel.com/rate"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	passkeys "github.com/WendellAdriel/laravel-go-passkeys"
)

// Status values that Fortify flashes to the session under "status" after a
// successful browser request, so a page can show a message.
const (
	StatusPasswordUpdated                  = "password-updated"
	StatusProfileInformationUpdated        = "profile-information-updated"
	StatusRecoveryCodesGenerated           = "recovery-codes-generated"
	StatusTwoFactorAuthenticationConfirmed = "two-factor-authentication-confirmed"
	StatusTwoFactorAuthenticationDisabled  = "two-factor-authentication-disabled"
	StatusTwoFactorAuthenticationEnabled   = "two-factor-authentication-enabled"
	StatusVerificationLinkSent             = "verification-link-sent"
)

// defaultPasswordTimeout is how long a confirmed password stays confirmed,
// as Laravel's auth.password_timeout.
const defaultPasswordTimeout = 3 * time.Hour

// Config is Fortify's configuration for users of type U. Every field is
// optional except Features, which names what Fortify serves.
type Config[U auth.Authenticatable] struct {
	// Features are the optional features to serve. Login, logout, and
	// password confirmation are always served.
	Features []Feature

	// Username is the input field and column users log in with. It must
	// match auth.Session's Username. Empty means "email".
	Username string
	// Email is the input field that password reset requests send. Empty
	// means "email".
	Email string
	// KeepUsernameCase stops Fortify from lowercasing the username (and the
	// email of password reset requests) before it uses them.
	KeepUsernameCase bool

	// Home is where users go after logging in, registering, and the other
	// redirects that Redirects leaves empty. Empty means the route named
	// "dashboard", else the route named "home", else "/".
	Home string
	// Redirects override Home for each kind of redirect.
	Redirects Redirects

	// Prefix is prepended to every route's path, such as "/auth".
	Prefix string
	// Domain serves the routes on one host only, such as "accounts.example.com".
	Domain string
	// Middleware runs on every Fortify route, after the web group.
	Middleware []web.Middleware
	// AuthMiddleware lets only logged-in users reach the routes that need
	// one. Empty means auth.Authenticate.
	AuthMiddleware web.Middleware
	// Paths override route paths by route name, such as
	// {"login": "/sign-in"}. A name that a GET and a POST route share, such
	// as "login", changes both.
	Paths map[string]string
	// IgnoreRoutes stops Fortify from registering its routes, so the
	// application can register them itself with [Fortify.Routes].
	IgnoreRoutes bool

	// Views render the pages. Fortify registers the GET route of each view
	// that is set. Leave them all empty for a single-page application that
	// renders its own pages.
	Views Views
	// Responses replace the responses Fortify sends after a successful
	// action.
	Responses Responses

	// Users finds the user that a two-factor challenge is for. Set it to
	// the auth.Users you registered in laravel.Options.Users, if any. Empty
	// means auth.ModelUsers by Username.
	Users auth.Users[U]

	// CreateUser validates the registration form and creates the user.
	// Empty means a user with a name, an email, and a password, validated
	// as Fortify's CreateNewUser action does.
	CreateUser func(r *web.Request) (*U, error)
	// UpdateProfile validates and saves the profile form for user. Empty
	// means the user's name and email, validated in the
	// "updateProfileInformation" error bag as Fortify's
	// UpdateUserProfileInformation action does.
	UpdateProfile func(r *web.Request, user *U) error
	// UpdatePassword validates and saves the password form for user. Empty
	// means checking current_password and saving password, validated in the
	// "updatePassword" error bag as Fortify's UpdateUserPassword action does.
	UpdatePassword func(r *web.Request, user *U) error
	// PasswordRules validate new passwords on registration, password
	// resets, and password updates. Empty means rule.Required,
	// rule.Password, hash.Password, and rule.Confirmed.
	PasswordRules []validation.Rule

	// ResetPasswordEmail sends a password reset link to user. Empty means
	// queuing auth.ResetPasswordEmail to the user, whose pointer must then
	// implement mail.Recipient.
	ResetPasswordEmail func(ctx context.Context, user *U, link string) error
	// VerificationEmail sends an email verification link to user. Empty
	// means queuing auth.VerificationEmail to the user, whose pointer must
	// then implement mail.Recipient.
	VerificationEmail func(ctx context.Context, user *U, link string) error

	// AuthenticateUsing replaces the check of the login form's credentials.
	// Return nil, nil when they don't match.
	AuthenticateUsing func(r *web.Request, credentials *Credentials) (*U, error)
	// AuthenticateThrough replaces the login pipeline. Each step is a
	// middleware, such as [Fortify.EnsureLoginIsNotThrottled]; the last
	// step's next sends the login response.
	AuthenticateThrough func(r *web.Request) []web.Middleware
	// ConfirmPasswordsUsing replaces the check of the password that a user
	// confirms.
	ConfirmPasswordsUsing func(r *web.Request, user *U, password string) (bool, error)

	// TwoFactorProvider generates and checks two-factor secrets and codes.
	// Empty means [TOTP].
	TwoFactorProvider TwoFactorProvider
	// Encrypter encrypts two-factor secrets and recovery codes, as
	// Fortify::encryptUsing. Empty means the application's, from APP_KEY.
	Encrypter *crypt.Encrypter
	// GenerateRecoveryCode returns a new recovery code. Empty means two
	// groups of ten random letters and digits.
	GenerateRecoveryCode func() string

	// LoginLimit is how many failed logins a username may have from one IP
	// address before it's locked out. Zero means 5 a minute.
	LoginLimit rate.Limit
	// TwoFactorLimit is how many two-factor challenge attempts one login
	// may make. Zero means 5 a minute.
	TwoFactorLimit rate.Limit
	// PasskeyLimit is how many requests each client may make to the passkey
	// routes. Zero means 10 a minute.
	PasskeyLimit rate.Limit
	// ConfigurePasskeys changes the passkeys package's settings after
	// Fortify sets them, such as AuthorizeLogin or the relying party.
	ConfigurePasskeys func(cfg *passkeys.Config[U])
	// VerificationLimit is how many verification emails and links a user
	// may request. Zero means 6 a minute.
	VerificationLimit rate.Limit
	// PasswordTimeout is how long a confirmed password stays confirmed.
	// Zero means 3 hours, Laravel's default.
	PasswordTimeout time.Duration

	// SkipMigrations stops Fortify from registering the migration that adds
	// the two-factor columns to the users table, such as when the
	// application's own migrations add them.
	SkipMigrations bool
}

// Redirects are where users go after each kind of action. Empty fields use
// Config.Home.
type Redirects struct {
	// Login is where users go after logging in, unless they were on their
	// way to another page.
	Login string
	// Logout is where users go after logging out. Empty means "/".
	Logout string
	// Register is where users go after registering.
	Register string
	// PasswordReset is where users go after resetting their password. Empty
	// means the route named "login" when the Login view is set.
	PasswordReset string
	// EmailVerification is where users go after verifying their email.
	EmailVerification string
	// PasswordConfirmation is where users go after confirming their
	// password, unless they were on their way to another page.
	PasswordConfirmation string
}

// Fortify is the package for users of type U. Install it with
// laravel.Options.Packages.
type Fortify[U auth.Authenticatable] struct {
	cfg      Config[U]
	features map[string]Feature
	users    auth.Users[U]
	provider TwoFactorProvider
	passkeys *passkeys.Passkeys[U]
}

// New returns the package for cfg.
func New[U auth.Authenticatable](cfg Config[U]) *Fortify[U] {
	f := &Fortify[U]{cfg: cfg}
	f.configure()

	return f
}

func (f *Fortify[U]) configure() {
	f.cfg.Username = cmp.Or(f.cfg.Username, "email")
	f.cfg.Email = cmp.Or(f.cfg.Email, "email")
	f.features = map[string]Feature{}
	for _, feature := range f.cfg.Features {
		f.features[feature.name] = feature
	}
	f.users = f.cfg.Users
	if f.users == nil {
		f.users = auth.ModelUsers[U]{Username: f.cfg.Username}
	}
	f.provider = f.cfg.TwoFactorProvider
	if f.provider == nil {
		f.provider = TOTP{Window: f.features[twoFactorAuthentication].twoFactor.Window}
	}
	if len(f.cfg.PasswordRules) == 0 {
		f.cfg.PasswordRules = []validation.Rule{rule.Required, rule.Password, hash.Password, rule.Confirmed}
	}
	if f.cfg.LoginLimit == (rate.Limit{}) {
		f.cfg.LoginLimit = rate.PerMinute(5)
	}
	if f.cfg.TwoFactorLimit == (rate.Limit{}) {
		f.cfg.TwoFactorLimit = rate.PerMinute(5)
	}
	if f.cfg.PasskeyLimit == (rate.Limit{}) {
		f.cfg.PasskeyLimit = rate.PerMinute(10)
	}
	if f.cfg.AuthMiddleware == nil {
		f.cfg.AuthMiddleware = auth.Authenticate{}
	}
	if f.Enabled(Passkeys()) {
		f.passkeys = f.newPasskeys()
	}
	if f.cfg.VerificationLimit == (rate.Limit{}) {
		f.cfg.VerificationLimit = rate.PerMinute(6)
	}
	if f.cfg.PasswordTimeout == 0 {
		f.cfg.PasswordTimeout = defaultPasswordTimeout
	}
}

// Register installs the package in an application.
func (f *Fortify[U]) Register(app *laravel.Registrar) error {
	if err := f.check(); err != nil {
		return err
	}

	if f.Enabled(TwoFactorAuthentication()) && !f.cfg.SkipMigrations {
		app.Migrations(TwoFactorColumnsMigration)
	}
	if f.passkeys != nil {
		if err := f.passkeys.Register(app); err != nil {
			return err
		}
	}
	if !f.cfg.IgnoreRoutes {
		app.Web(func(route *routing.Router, _ *config.Config) {
			f.Routes(route)
		})
	}

	return nil
}

// check reports a user type that lacks the fields the enabled features
// need, so the application stops at startup instead of on a request.
func (f *Fortify[U]) check() error {
	t := reflect.TypeFor[U]()
	if t.Kind() != reflect.Struct {
		return fmt.Errorf("fortify: the user type must be a struct, but %s is a %s", t, t.Kind())
	}

	var problems []error
	need := func(why string, names ...string) {
		for _, name := range names {
			if _, ok := t.FieldByName(name); !ok {
				problems = append(problems, fmt.Errorf("fortify: %s needs a %s field on %s", why, name, t))
			}
		}
	}

	need("logging in", "ID", "Password")
	if f.Enabled(Registration()) && f.cfg.CreateUser == nil {
		need("registering users without Config.CreateUser", "Name", "Email")
	}
	if f.Enabled(UpdateProfileInformation()) && f.cfg.UpdateProfile == nil {
		need("updating profiles without Config.UpdateProfile", "Name", "Email")
	}
	if f.enabled(emailVerification) {
		if v := f.verification(); v.user != t {
			problems = append(problems, fmt.Errorf("fortify: EmailVerification[%s] serves another user type than Fortify's %s", v.user, t))
		}
		if _, ok := t.FieldByName("EmailVerified"); !ok {
			need("email verification", "EmailVerifiedAt")
		}
	}
	recipient := reflect.TypeFor[mail.Recipient]()
	if f.Enabled(ResetPasswords()) && f.cfg.ResetPasswordEmail == nil && !reflect.PointerTo(t).Implements(recipient) {
		problems = append(problems, fmt.Errorf("fortify: sending password reset links without Config.ResetPasswordEmail needs *%s to implement mail.Recipient: add a MailAddress method", t))
	}
	if f.enabled(emailVerification) && f.cfg.VerificationEmail == nil && !reflect.PointerTo(t).Implements(recipient) {
		problems = append(problems, fmt.Errorf("fortify: sending verification links without Config.VerificationEmail needs *%s to implement mail.Recipient: add a MailAddress method", t))
	}
	if f.Enabled(TwoFactorAuthentication()) {
		need("two-factor authentication", "TwoFactorSecret", "TwoFactorRecoveryCodes", "TwoFactorConfirmedAt")
	}

	return errors.Join(problems...)
}

// Enabled reports whether feature is one of the features Fortify serves.
// Pages use it to show the forms of enabled features only:
//
//	if Auth.Enabled(fortify.TwoFactorAuthentication()) {
//		// ...
//	}
func (f *Fortify[U]) Enabled(feature Feature) bool {
	return f.enabled(feature.name)
}

// enabled reports whether the feature named name is on.
func (f *Fortify[U]) enabled(name string) bool {
	_, ok := f.features[name]

	return ok
}

// ConfirmsTwoFactorAuthentication reports whether a user must confirm
// two-factor authentication with a code before it applies to their logins.
func (f *Fortify[U]) ConfirmsTwoFactorAuthentication() bool {
	return f.twoFactorOptions().Confirm
}

// HasProfileFeatures reports whether any feature that manages the user's
// profile is enabled.
func (f *Fortify[U]) HasProfileFeatures() bool {
	return slices.ContainsFunc([]Feature{UpdateProfileInformation(), UpdatePasswords(), TwoFactorAuthentication(), Passkeys()}, f.Enabled)
}

// HasSecurityFeatures reports whether any feature that secures the account
// is enabled: password updates, two-factor authentication, or passkeys.
func (f *Fortify[U]) HasSecurityFeatures() bool {
	return slices.ContainsFunc([]Feature{UpdatePasswords(), TwoFactorAuthentication(), Passkeys()}, f.Enabled)
}

// CanUpdateProfileInformation reports whether users may update their profile.
func (f *Fortify[U]) CanUpdateProfileInformation() bool {
	return f.Enabled(UpdateProfileInformation())
}

// CanUpdatePasswords reports whether users may change their password.
func (f *Fortify[U]) CanUpdatePasswords() bool {
	return f.Enabled(UpdatePasswords())
}

// CanManageTwoFactorAuthentication reports whether users may manage
// two-factor authentication.
func (f *Fortify[U]) CanManageTwoFactorAuthentication() bool {
	return f.Enabled(TwoFactorAuthentication())
}

// CanManagePasskeys reports whether users may manage passkeys.
func (f *Fortify[U]) CanManagePasskeys() bool {
	return f.Enabled(Passkeys())
}

func (f *Fortify[U]) twoFactorOptions() TwoFactorOptions {
	return f.features[twoFactorAuthentication].twoFactor
}
