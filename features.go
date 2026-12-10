package fortify

import (
	"context"
	"reflect"

	"go.laravel.com/auth"
	"go.laravel.com/web"
)

const (
	registration             = "registration"
	resetPasswords           = "reset-passwords"
	emailVerification        = "email-verification"
	updateProfileInformation = "update-profile-information"
	updatePasswords          = "update-passwords"
	twoFactorAuthentication  = "two-factor-authentication"
	passkeysFeature          = "passkeys"
)

// A Feature is an optional part of Fortify, listed in Config.Features.
type Feature struct {
	name         string
	twoFactor    TwoFactorOptions
	passkeys     PasskeyOptions
	verification *verification
}

// String returns the feature's name, such as "two-factor-authentication".
func (f Feature) String() string {
	return f.name
}

// TwoFactorOptions configure [TwoFactorAuthentication].
type TwoFactorOptions struct {
	// Confirm makes users confirm two-factor authentication with a code
	// from their app before it applies to their logins.
	Confirm bool
	// ConfirmPassword makes users confirm their password before they
	// manage two-factor authentication.
	ConfirmPassword bool
	// Window is how many 30-second periods before and after the current one
	// a code may come from, for clocks that drift. Zero means 1; a negative
	// value accepts the current period only.
	Window int
	// SecretLength is the length of new secrets, in base32 characters. Zero
	// means 16.
	SecretLength int
}

// Registration serves the registration routes.
func Registration() Feature { return Feature{name: registration} }

// ResetPasswords serves the routes that send password reset links and reset
// passwords.
func ResetPasswords() Feature { return Feature{name: resetPasswords} }

// EmailVerification serves the email verification routes, and sends new
// users a verification link. U is the user type Fortify serves, which must
// implement auth.MustVerifyEmail for this feature only:
//
//	fortify.EmailVerification[models.User]()
func EmailVerification[U auth.MustVerifyEmail]() Feature {
	return Feature{name: emailVerification, verification: &verification{
		user: reflect.TypeFor[U](),
		verified: func(user any) bool {
			return (*user.(*U)).HasVerifiedEmail()
		},
		verify: func(r *web.Request) (any, error) {
			user, err := auth.VerifyEmail[U](r)
			if err != nil {
				return nil, err
			}

			return user, nil
		},
		send: func(r *web.Request, user any, send func(ctx context.Context, link string) error) error {
			return auth.SendVerificationLinkWith(r, user.(*U), func(ctx context.Context, _ *U, link string) error {
				return send(ctx, link)
			})
		},
	}}
}

// verification holds email verification's calls into package auth, which
// need a user type that implements auth.MustVerifyEmail. [EmailVerification]
// makes them for its type argument, so Fortify itself needs only
// auth.Authenticatable, as Laravel's Fortify needs MustVerifyEmail only with
// the feature on. Each takes or returns a *U as any.
type verification struct {
	user     reflect.Type
	verified func(user any) bool
	verify   func(r *web.Request) (any, error)
	send     func(r *web.Request, user any, send func(ctx context.Context, link string) error) error
}

// UpdateProfileInformation serves the route that updates the user's profile.
func UpdateProfileInformation() Feature { return Feature{name: updateProfileInformation} }

// UpdatePasswords serves the route that changes the user's password.
func UpdatePasswords() Feature { return Feature{name: updatePasswords} }

// TwoFactorAuthentication serves the routes that manage two-factor
// authentication, and challenges users who have it on when they log in.
// Pass no options for Fortify's defaults, or one TwoFactorOptions.
func TwoFactorAuthentication(options ...TwoFactorOptions) Feature {
	f := Feature{name: twoFactorAuthentication}
	if len(options) > 0 {
		f.twoFactor = options[0]
	}

	return f
}

// PasskeyOptions configure [Passkeys].
type PasskeyOptions struct {
	// WithoutPasswordConfirmation lets users add and delete passkeys
	// without confirming their password (or a passkey) first. Fortify asks
	// for a confirmation by default.
	WithoutPasswordConfirmation bool
}

// Passkeys serves the routes that the @laravel/passkeys client calls: users
// log in with a passkey instead of a password, confirm with one, and add and
// delete theirs. The WebAuthn ceremonies come from
// github.com/WendellAdriel/laravel-go-passkeys, the Go port of
// laravel/passkeys, as Laravel's Fortify uses laravel/passkeys. Pass no
// options for Fortify's defaults, or one PasskeyOptions.
func Passkeys(options ...PasskeyOptions) Feature {
	f := Feature{name: passkeysFeature}
	if len(options) > 0 {
		f.passkeys = options[0]
	}

	return f
}
