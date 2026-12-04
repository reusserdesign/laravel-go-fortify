package fortify

// Fortify dispatches these events with event.Dispatch. Listen for them with
// event.Listen and your user type:
//
//	event.Listen(func(ctx context.Context, e fortify.Registered[models.User]) error {
//		return mail.To(e.User).Queue(ctx, mails.Welcome{Name: e.User.Name})
//	})

// Registered is dispatched when a user registers.
type Registered[U any] struct {
	User *U
}

// Verified is dispatched when a user verifies their email address.
type Verified[U any] struct {
	User *U
}

// PasswordReset is dispatched when a user resets their password.
type PasswordReset[U any] struct {
	User *U
}

// PasswordUpdatedViaController is dispatched when a user changes their
// password on the password update route.
type PasswordUpdatedViaController[U any] struct {
	User *U
}

// Failed is dispatched when a login's credentials don't match. User is the
// user the username belongs to, or nil.
type Failed[U any] struct {
	User     *U
	Username string
}

// Lockout is dispatched when a login is refused because the username has
// failed too many times from the IP address.
type Lockout struct {
	Username string
	IP       string
}

// TwoFactorAuthenticationChallenged is dispatched when a user with two-factor
// authentication logs in with their password, before they enter a code.
type TwoFactorAuthenticationChallenged[U any] struct {
	User *U
}

// TwoFactorAuthenticationEnabled is dispatched when a user turns on
// two-factor authentication.
type TwoFactorAuthenticationEnabled[U any] struct {
	User *U
}

// TwoFactorAuthenticationConfirmed is dispatched when a user confirms
// two-factor authentication with a code.
type TwoFactorAuthenticationConfirmed[U any] struct {
	User *U
}

// TwoFactorAuthenticationDisabled is dispatched when a user turns off
// two-factor authentication.
type TwoFactorAuthenticationDisabled[U any] struct {
	User *U
}

// TwoFactorAuthenticationFailed is dispatched when a two-factor challenge
// gets a wrong code.
type TwoFactorAuthenticationFailed[U any] struct {
	User *U
}

// ValidTwoFactorAuthenticationCodeProvided is dispatched when a two-factor
// challenge gets a valid code or recovery code.
type ValidTwoFactorAuthenticationCodeProvided[U any] struct {
	User *U
}

// RecoveryCodesGenerated is dispatched when a user gets new recovery codes.
type RecoveryCodesGenerated[U any] struct {
	User *U
}

// RecoveryCodeReplaced is dispatched when a user logs in with a recovery
// code, which a new code replaces.
type RecoveryCodeReplaced[U any] struct {
	User *U
	Code string
}
