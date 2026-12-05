package fortify

import (
	"cmp"

	"go.laravel.com/auth"
	"go.laravel.com/middleware"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

// Routes registers Fortify's routes on route. Register calls it on the web
// group, unless Config.IgnoreRoutes is set, in which case call it yourself,
// such as inside a group of your own:
//
//	route.Middleware(tenancy.Identify{}).Group(Auth.Routes)
//
// The routes, their names, and their default paths are Fortify's.
func (f *Fortify[U]) Routes(route *routing.Router) {
	if f.cfg.Domain != "" {
		route = route.Domain(f.cfg.Domain)
	}
	if f.cfg.Prefix != "" {
		route = route.Prefix(f.cfg.Prefix)
	}
	if len(f.cfg.Middleware) > 0 {
		route = route.Middleware(f.cfg.Middleware...)
	}

	route.Group(f.routes)
}

func (f *Fortify[U]) routes(route *routing.Router) {
	views := f.cfg.Views
	guest := auth.RedirectIfAuthenticated{}
	authenticated := f.cfg.AuthMiddleware

	// Authentication...
	if views.Login != nil {
		route.Get(f.path("login", "/login"), views.Login).Middleware(guest).Name("login")
	}
	route.Post(f.path("login", "/login"), f.login).Middleware(guest).Name("login.store")
	route.Post(f.path("logout", "/logout"), f.logout).Middleware(authenticated).Name("logout")

	// Password reset...
	if f.Enabled(ResetPasswords()) {
		if views.ForgotPassword != nil {
			route.Get(f.path("password.request", "/forgot-password"), views.ForgotPassword).Middleware(guest).Name("password.request")
		}
		if views.ResetPassword != nil {
			route.Get(f.path("password.reset", "/reset-password/{token}"), views.ResetPassword).Middleware(guest).Name("password.reset")
		}
		route.Post(f.path("password.email", "/forgot-password"), f.sendPasswordResetLink).Middleware(guest).Name("password.email")
		route.Post(f.path("password.update", "/reset-password"), f.resetPassword).Middleware(guest).Name("password.update")
	}

	// Registration...
	if f.Enabled(Registration()) {
		if views.Register != nil {
			route.Get(f.path("register", "/register"), views.Register).Middleware(guest).Name("register")
		}
		route.Post(f.path("register", "/register"), f.register).Middleware(guest).Name("register.store")
	}

	// Email verification...
	if f.Enabled(EmailVerification()) {
		if views.VerifyEmail != nil {
			route.Get(f.path("verification.notice", "/email/verify"), f.verificationNotice).Middleware(authenticated).Name("verification.notice")
		}
		route.Get(f.path("verification.verify", "/email/verify/{id}/{hash}"), f.verifyEmail).
			Middleware(authenticated, f.throttle("fortify-verification-verify")).
			Name("verification.verify")
		route.Post(f.path("verification.send", "/email/verification-notification"), f.sendVerificationLink).
			Middleware(authenticated, f.throttle("fortify-verification-send")).
			Name("verification.send")
	}

	// Profile information...
	if f.Enabled(UpdateProfileInformation()) {
		route.Put(f.path("user-profile-information.update", "/user/profile-information"), f.updateProfileInformation).
			Middleware(authenticated).
			Name("user-profile-information.update")
	}

	// Passwords...
	if f.Enabled(UpdatePasswords()) {
		route.Put(f.path("user-password.update", "/user/password"), f.updatePassword).Middleware(authenticated).Name("user-password.update")
	}

	// Password confirmation...
	if views.ConfirmPassword != nil {
		route.Get(f.path("password.confirm", "/user/confirm-password"), views.ConfirmPassword).Middleware(authenticated).Name("password.confirm")
	}
	route.Get(f.path("password.confirmation", "/user/confirmed-password-status"), f.confirmedPasswordStatus).
		Middleware(authenticated).
		Name("password.confirmation")
	route.Post(f.path("password.confirm", "/user/confirm-password"), f.confirmPassword).Middleware(authenticated).Name("password.confirm.store")

	// Two-factor authentication...
	if f.Enabled(TwoFactorAuthentication()) {
		if views.TwoFactorChallenge != nil {
			route.Get(f.path("two-factor.login", "/two-factor-challenge"), f.twoFactorChallenge).Middleware(guest).Name("two-factor.login")
		}
		route.Post(f.path("two-factor.login", "/two-factor-challenge"), f.twoFactorLogin).
			Middleware(guest, twoFactorThrottle{limit: f.cfg.TwoFactorLimit}).
			Name("two-factor.login.store")

		manage := []web.Middleware{authenticated}
		if f.twoFactorOptions().ConfirmPassword {
			manage = append(manage, f.RequirePassword())
		}
		route.Post(f.path("two-factor.enable", "/user/two-factor-authentication"), f.enableTwoFactor).Middleware(manage...).Name("two-factor.enable")
		route.Post(f.path("two-factor.confirm", "/user/confirmed-two-factor-authentication"), f.confirmTwoFactor).Middleware(manage...).Name("two-factor.confirm")
		route.Delete(f.path("two-factor.disable", "/user/two-factor-authentication"), f.disableTwoFactor).Middleware(manage...).Name("two-factor.disable")
		route.Get(f.path("two-factor.qr-code", "/user/two-factor-qr-code"), f.twoFactorQRCode).Middleware(manage...).Name("two-factor.qr-code")
		route.Get(f.path("two-factor.secret-key", "/user/two-factor-secret-key"), f.twoFactorSecretKey).Middleware(manage...).Name("two-factor.secret-key")
		route.Get(f.path("two-factor.recovery-codes", "/user/two-factor-recovery-codes"), f.recoveryCodes).Middleware(manage...).Name("two-factor.recovery-codes")
		route.Post(f.path("two-factor.recovery-codes", "/user/two-factor-recovery-codes"), f.regenerateRecoveryCodes).
			Middleware(manage...).
			Name("two-factor.regenerate-recovery-codes")
	}

	// Passkeys...
	if f.passkeys != nil {
		f.passkeys.Routes(route)
	}
}

// path returns the path Config.Paths gives the route named name, or else
// fallback.
func (f *Fortify[U]) path(name, fallback string) string {
	return cmp.Or(f.cfg.Paths[name], fallback)
}

// throttle limits verification emails and links per user, each route in its
// own bucket.
func (f *Fortify[U]) throttle(bucket string) web.Middleware {
	return middleware.Throttle{Limit: f.cfg.VerificationLimit, Bucket: bucket}
}
