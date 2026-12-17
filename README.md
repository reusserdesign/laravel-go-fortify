# laravel-go-fortify

A frontend-agnostic authentication backend for [Laravel for Go](https://go.laravel.com) applications. It registers the routes and handlers for login, registration, password resets, email verification, profile and password updates, password confirmation and two-factor authentication. Your application provides the pages.

It is a port of [`laravel/fortify`](https://github.com/laravel/fortify), written the Go way. It keeps Fortify's routes, route names, features, events, session keys and JSON responses, so a frontend that talks to Fortify's endpoints works against it. See [Compared with laravel/fortify](#compared-with-laravelfortify).

- Login with throttling, "remember me" and lowercased usernames, and a replaceable login pipeline.
- Registration, password reset links, email verification, profile and password updates.
- Password confirmation, with a `RequirePassword` middleware for your own routes.
- Two-factor authentication with TOTP codes (RFC 6238), a QR code SVG, recovery codes and optional confirmation.
- Passkeys for the `@laravel/passkeys` client, through [laravel-go-passkeys](https://github.com/WendellAdriel/laravel-go-passkeys), as Fortify uses `laravel/passkeys`.
- Views for Go templates or Inertia, or none for a single-page application.

## Install

```sh
go get github.com/reusserdesign/laravel-go-fortify
```

It needs `go.laravel.com` v0.4.0 and Go 1.27.5. It also depends on `rsc.io/qr` to draw QR codes, and on `github.com/WendellAdriel/laravel-go-passkeys` (with `go-webauthn`) for passkeys.

## Set up

Fortify builds on the framework's own authentication, so `auth.Session` must run on the web group for your user type. Your user model implements `auth.Authenticatable`, and `auth.MustVerifyEmail` too when you turn on `EmailVerification`, which takes the same type: `fortify.EmailVerification[models.User]()`. Create the package with your user model as the type parameter, and list it in `bootstrap/app.go`:

```go
package bootstrap

import (
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"

	fortify "github.com/reusserdesign/laravel-go-fortify"

	"app/models"
)

var Auth = fortify.New(fortify.Config[models.User]{
	Features: []fortify.Feature{
		fortify.Registration(),
		fortify.ResetPasswords(),
		fortify.EmailVerification[models.User](),
		fortify.UpdateProfileInformation(),
		fortify.UpdatePasswords(),
		fortify.TwoFactorAuthentication(fortify.TwoFactorOptions{
			Confirm:         true,
			ConfirmPassword: true,
		}),
		fortify.Passkeys(),
	},
	Views: fortify.InertiaPages("auth/"),
})

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{Auth},
		Middleware: func(m *laravel.Middleware, cfg *config.Config) {
			m.Web.Append(auth.Session[models.User]{})
		},
		// ...
	}
}
```

With two-factor authentication on, add three fields to your user. Fortify registers a migration that adds their columns to the `users` table:

```go
type User struct {
	// ...
	TwoFactorSecret        *string    `json:"-"`
	TwoFactorRecoveryCodes *string    `json:"-"`
	TwoFactorConfirmedAt   *time.Time `json:"two_factor_confirmed_at"`
}
```

The secret and the recovery codes are encrypted with `APP_KEY`. Password reset links and verification links are queued to the user, so `*User` needs a `MailAddress` method, as the framework's password reset guide describes. To send your own emails instead, set `ResetPasswordEmail` and `VerificationEmail`.

The application stops at startup when the user type lacks a field that an enabled feature needs.

## Routes

These are Fortify's routes. A feature's routes exist only when it is on, and a GET page route exists only when its view is set.

| Method | Path | Name | Feature |
| --- | --- | --- | --- |
| GET | `/login` | `login` | view |
| POST | `/login` | `login.store` | |
| POST | `/logout` | `logout` | |
| GET | `/forgot-password` | `password.request` | ResetPasswords, view |
| GET | `/reset-password/{token}` | `password.reset` | ResetPasswords, view |
| POST | `/forgot-password` | `password.email` | ResetPasswords |
| POST | `/reset-password` | `password.update` | ResetPasswords |
| GET | `/register` | `register` | Registration, view |
| POST | `/register` | `register.store` | Registration |
| GET | `/email/verify` | `verification.notice` | EmailVerification, view |
| GET | `/email/verify/{id}/{hash}` | `verification.verify` | EmailVerification |
| POST | `/email/verification-notification` | `verification.send` | EmailVerification |
| PUT | `/user/profile-information` | `user-profile-information.update` | UpdateProfileInformation |
| PUT | `/user/password` | `user-password.update` | UpdatePasswords |
| GET | `/user/confirm-password` | `password.confirm` | view |
| GET | `/user/confirmed-password-status` | `password.confirmation` | |
| POST | `/user/confirm-password` | `password.confirm.store` | |
| GET | `/two-factor-challenge` | `two-factor.login` | TwoFactorAuthentication, view |
| POST | `/two-factor-challenge` | `two-factor.login.store` | TwoFactorAuthentication |
| POST | `/user/two-factor-authentication` | `two-factor.enable` | TwoFactorAuthentication |
| POST | `/user/confirmed-two-factor-authentication` | `two-factor.confirm` | TwoFactorAuthentication |
| DELETE | `/user/two-factor-authentication` | `two-factor.disable` | TwoFactorAuthentication |
| GET | `/user/two-factor-qr-code` | `two-factor.qr-code` | TwoFactorAuthentication |
| GET | `/user/two-factor-secret-key` | `two-factor.secret-key` | TwoFactorAuthentication |
| GET | `/user/two-factor-recovery-codes` | `two-factor.recovery-codes` | TwoFactorAuthentication |
| POST | `/user/two-factor-recovery-codes` | `two-factor.regenerate-recovery-codes` | TwoFactorAuthentication |
| GET | `/passkeys/login/options` | `passkey.login-options` | Passkeys |
| POST | `/passkeys/login` | `passkey.login` | Passkeys |
| GET | `/passkeys/confirm/options` | `passkey.confirm-options` | Passkeys |
| POST | `/passkeys/confirm` | `passkey.confirm` | Passkeys |
| GET | `/user/passkeys/options` | `passkey.registration-options` | Passkeys |
| POST | `/user/passkeys` | `passkey.store` | Passkeys |
| DELETE | `/user/passkeys/{passkey}` | `passkey.destroy` | Passkeys |

Change paths with `Paths` (`{"login": "/sign-in"}`), and add `Prefix`, `Domain` or `Middleware` for every route. `AuthMiddleware` replaces `auth.Authenticate` on the routes for logged-in users. The passkey routes keep their paths. To register the routes yourself, set `IgnoreRoutes` and call `Auth.Routes(route)` in your own group.

A request whose `Accept` header prefers JSON gets Fortify's JSON answers, such as `{"two_factor": true}` from a login that needs a code. A browser gets redirects, with Fortify's status in the session's `status` flash, such as `two-factor-authentication-enabled` (see the `Status*` constants).

## Views

`Views` has one `web.Handler` for each page: `Login`, `Register`, `ForgotPassword`, `ResetPassword`, `VerifyEmail`, `ConfirmPassword` and `TwoFactorChallenge`. Helpers build them:

- `fortify.InertiaPages("auth/")` renders the Inertia pages `auth/login`, `auth/register`, `auth/forgot-password`, `auth/reset-password`, `auth/verify-email`, `auth/confirm-password` and `auth/two-factor-challenge`, with the props `token`, `email` and `status`.
- `fortify.ViewPrefix("auth.")` renders the templates `auth.login` and the others, with a `fortify.Page` (`.Token`, `.Email`, `.Status`) as data.
- `fortify.Inertia(component)` and `fortify.View(name)` build one page. Any handler works, such as one that passes props of your own.

Leave `Views` empty for a single-page application. Your frontend then needs its own routes named `login` and `password.reset`, which the framework uses for redirects and reset links.

## Actions

Each action has a default that matches the stub Fortify publishes into a Laravel app. Replace any of them in `Config`:

```go
fortify.Config[models.User]{
	CreateUser: func(r *web.Request) (*models.User, error) {
		form, err := r.Validate[registrations.SignUp]()
		if err != nil {
			return nil, err
		}
		// ...
	},
	UpdateProfile:  func(r *web.Request, user *models.User) error { /* ... */ },
	UpdatePassword: func(r *web.Request, user *models.User) error { /* ... */ },
	PasswordRules:  []validation.Rule{rule.Required, rule.Password.Min(12).Symbols(), hash.Password, rule.Confirmed},
}
```

- **CreateUser** validates `name`, `email` and `password` and creates the user. Fortify then dispatches `Registered`, sends a verification link when `EmailVerification` is on, and logs the user in.
- **UpdateProfile** validates `name` and `email` in the `updateProfileInformation` error bag. A changed email must be verified again when `EmailVerification` is on.
- **UpdatePassword** checks `current_password` and saves `password`, in the `updatePassword` error bag. This logs the user out on their other devices.
- **PasswordRules** apply to registration, resets and password updates. Fortify's `Rules\Password` maps to the framework's `rule.Password`.

To change the login, use `AuthenticateUsing` (check the credentials yourself), or `AuthenticateThrough` (replace the pipeline). The pipeline's steps are middleware: `EnsureLoginIsNotThrottled`, `CanonicalizeUsername`, `RedirectIfTwoFactorAuthenticatable`, `AttemptToAuthenticate` and `PrepareAuthenticatedSession`. They read the form with `fortify.CredentialsFrom(r)`. `ConfirmPasswordsUsing` replaces the password confirmation check, and `ResetPasswordEmail` and `VerificationEmail` send your own mailables.

## Responses and redirects

Users go to `Home` after logging in, registering and verifying, or else to the route named `dashboard` or `home`, or `/`. `Redirects` sets each one apart (`Login`, `Logout`, `Register`, `PasswordReset`, `EmailVerification`, `PasswordConfirmation`). To send something else, set a field of `Responses`, such as `Responses.Login`. Failures can be replaced too: `Lockout`, `FailedTwoFactorLogin`, `FailedPasswordConfirmation` and `FailedPasswordReset`.

## Two-factor authentication

The default provider, `fortify.TOTP`, makes 6-digit codes every 30 seconds with HMAC-SHA1. Every authenticator app supports this. A code is accepted from one period before or after the current one (`TwoFactorOptions.Window`), and only once. A set `TwoFactorProvider` replaces it.

- `Confirm` makes users confirm a code before two-factor authentication applies to their logins.
- `ConfirmPassword` puts the management routes behind `RequirePassword`.
- `SecretLength` sets the secret's length (default 16).

Pages read a user's state with `Auth.HasEnabledTwoFactorAuthentication(user)`, `Auth.TwoFactorQRCodeSVG(ctx, user)`, `Auth.TwoFactorQRCodeURL(ctx, user)` and `Auth.RecoveryCodes(ctx, user)`. The actions are methods too, such as `Auth.DisableTwoFactorAuthentication(ctx, user)` for an admin page. Generate a code in tests with `fortify.TOTP{}.Code(secret, client.Now())`.

## Passkeys

`fortify.Passkeys()` serves the routes that the [`@laravel/passkeys`](https://www.npmjs.com/package/@laravel/passkeys) client calls, with the WebAuthn ceremonies of [laravel-go-passkeys](https://github.com/WendellAdriel/laravel-go-passkeys), the Go port of `laravel/passkeys`. Fortify sets it up as PHP Fortify sets up `laravel/passkeys`:

- Fortify mounts the routes in its own group, under its `Prefix`, `Domain` and `Middleware`.
- Adding and deleting a passkey needs a confirmed password, unless `fortify.Passkeys(fortify.PasskeyOptions{WithoutPasswordConfirmation: true})`. A passkey confirmation counts as a password confirmation, and the reverse, as both use Laravel's `auth.password_confirmed_at`.
- The routes are throttled to `PasskeyLimit` (default 10 a minute).
- A passkey login is allowed only for a user that `Config.Users` finds, so accounts your users provider leaves out, such as suspended ones, can't log in with a passkey either.
- A passkey login goes to the page the user wanted, or else `Redirects.Login`.

The passkeys package reads `APP_URL` for the relying party, and registers the `passkeys` table's migration. Change its settings, such as `AuthorizeLogin`, with `ConfigurePasskeys`. List a user's passkeys with `Auth.Passkeys().List(ctx, user)`. Pages check features with `Auth.CanManagePasskeys()`, `CanManageTwoFactorAuthentication()`, `CanUpdatePasswords()`, `CanUpdateProfileInformation()`, `HasProfileFeatures()` and `HasSecurityFeatures()`.

## Password confirmation

`Auth.RequirePassword()` sends users who haven't confirmed their password in `PasswordTimeout` (default 3 hours) to `password.confirm`, and back once they confirm. A JSON request gets `423`. Use it on your own sensitive routes:

```go
route.Middleware(auth.Authenticate{}, bootstrap.Auth.RequirePassword()).Delete("/user", users.Destroy)
```

## Throttling

| Setting | Default | Counts |
| --- | --- | --- |
| `LoginLimit` | 5 a minute | Failed logins per username and IP address. A success clears them. |
| `TwoFactorLimit` | 5 a minute | Attempts per waiting login. |
| `VerificationLimit` | 6 a minute | Verification emails and verification links per user. |

## Events

Listen with `event.Listen` and your user type, such as `fortify.Registered[models.User]`. The events are `Registered`, `Verified`, `PasswordReset`, `PasswordUpdatedViaController`, `Failed`, `Lockout`, `TwoFactorAuthenticationChallenged`, `TwoFactorAuthenticationEnabled`, `TwoFactorAuthenticationConfirmed`, `TwoFactorAuthenticationDisabled`, `TwoFactorAuthenticationFailed`, `ValidTwoFactorAuthenticationCodeProvided`, `RecoveryCodesGenerated` and `RecoveryCodeReplaced`.

## Compared with laravel/fortify

The same:

- The features, routes, route names, paths, middleware, error bags, status values and JSON responses.
- The login pipeline and its steps, `authenticateUsing`, `authenticateThrough` and `confirmPasswordsUsing`.
- Replaceable actions, responses, views, redirects and the recovery code generator.
- Two-factor authentication: Google Authenticator-compatible secrets and URLs, an SVG QR code in Fortify's colors, 8 encrypted recovery codes, confirmation, one-time codes and the `login.id` / `login.remember` session keys. `Encrypter` replaces `Fortify::encryptUsing`.
- Passkeys through the Go port of `laravel/passkeys`, with Fortify's routes, password confirmation and throttling.
- The two-factor columns migration, under Fortify's migration name.

Different:

- Configuration is a `Config` struct, not `config/fortify.php` and service container bindings. The defaults of the published action stubs are built in, so there is no `fortify:install`.
- Login, reset tokens, signed verification links and "remember me" come from the framework's `auth` package, which logs users out on other devices when their password changes.
- Failed logins are counted per username and IP with a token bucket, so a locked-out user regains one attempt every 12 seconds rather than waiting out a full minute. A browser that is locked out is redirected back with the error. JSON gets `429`.
- A reset link request never says whether the email has an account.
- Password confirmation lasts 3 hours, Laravel's `auth.password_timeout` default.
- Passkey routes can't be renamed with `Paths`.

## License

MIT. See [LICENSE](LICENSE).
