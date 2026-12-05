package fortify

import (
	"cmp"
	"net/http"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// Responses replace the response Fortify sends after a successful action.
// Each one left empty sends Fortify's: JSON for a request whose Accept
// header prefers it, and otherwise a redirect.
type Responses struct {
	// Login answers a login without a two-factor challenge. Fortify's sends
	// {"two_factor": false}, or redirects to the page the user wanted, or
	// else Redirects.Login.
	Login web.Handler
	// TwoFactorLogin answers a passed two-factor challenge. Fortify's sends
	// 204, or redirects as Login does.
	TwoFactorLogin web.Handler
	// Logout answers a logout. Fortify's sends 204, or redirects to
	// Redirects.Logout.
	Logout web.Handler
	// Register answers a registration. Fortify's sends 201, or redirects to
	// Redirects.Register.
	Register web.Handler
	// PasswordReset answers a password reset. Fortify's sends a message, or
	// redirects to Redirects.PasswordReset with the message as the status.
	PasswordReset web.Handler
	// PasswordResetLinkSent answers a request for a reset link. Fortify's
	// sends a message, or redirects back with the message as the status.
	PasswordResetLinkSent web.Handler
	// PasswordUpdated answers a password update. Fortify's sends 200, or
	// redirects back with the status "password-updated".
	PasswordUpdated web.Handler
	// ProfileInformationUpdated answers a profile update. Fortify's sends
	// 200, or redirects back with the status "profile-information-updated".
	ProfileInformationUpdated web.Handler
	// VerifyEmail answers a verification link. Fortify's sends 204, or
	// redirects to the page the user wanted, or else
	// Redirects.EmailVerification with ?verified=1.
	VerifyEmail web.Handler
	// VerificationLinkSent answers a request for a new verification link.
	// Fortify's sends 202, or redirects back with the status
	// "verification-link-sent".
	VerificationLinkSent web.Handler
	// PasswordConfirmed answers a confirmed password. Fortify's sends 201,
	// or redirects to the page the user wanted, or else
	// Redirects.PasswordConfirmation.
	PasswordConfirmed web.Handler
	// TwoFactorEnabled answers enabling two-factor authentication. Fortify's
	// sends 200, or redirects back with the status
	// "two-factor-authentication-enabled".
	TwoFactorEnabled web.Handler
	// TwoFactorConfirmed answers confirming two-factor authentication.
	// Fortify's sends 200, or redirects back with the status
	// "two-factor-authentication-confirmed".
	TwoFactorConfirmed web.Handler
	// TwoFactorDisabled answers disabling two-factor authentication.
	// Fortify's sends 200, or redirects back with the status
	// "two-factor-authentication-disabled".
	TwoFactorDisabled web.Handler
	// RecoveryCodesGenerated answers new recovery codes. Fortify's sends
	// 200, or redirects back with the status "recovery-codes-generated".
	RecoveryCodesGenerated web.Handler

	// Lockout answers a login refused for too many failures, which may be
	// retried after retryAfter. Fortify's sends 429 with the error on the
	// username for JSON, or redirects back with it.
	Lockout func(r *web.Request, retryAfter time.Duration) *web.Response
	// FailedTwoFactorLogin answers a wrong two-factor code or recovery
	// code. Fortify's fails validation on the code or recovery_code field.
	FailedTwoFactorLogin web.Handler
	// FailedPasswordConfirmation answers a wrong password confirmation.
	// Fortify's fails validation on the password field.
	FailedPasswordConfirmation web.Handler
	// FailedPasswordReset answers an invalid or expired reset token.
	// Fortify's fails validation on the email field.
	FailedPasswordReset web.Handler
}

// respond sends custom's response when the application set one, or else
// Fortify's standard one.
func respond(r *web.Request, custom web.Handler, standard func() *web.Response) *web.Response {
	if custom != nil {
		return custom(r)
	}

	return standard()
}

// empty is a JSON response with no body, as Laravel's new JsonResponse(”, status).
func empty(status int) *web.Response {
	return web.NoContent().WithStatus(status)
}

// back redirects back, flashing status.
func back(status string) *web.Response {
	return web.Back().With("status", status)
}

// home returns Config.Home, or else the URL of the route named "dashboard"
// or "home", or else "/".
func (f *Fortify[U]) home(r *web.Request) string {
	if f.cfg.Home != "" {
		return f.cfg.Home
	}
	for _, name := range []string{"dashboard", "home"} {
		if !urls.Has(r, name) {
			continue
		}
		if url, err := urls.Route(r, name); err == nil {
			return url
		}
	}

	return "/"
}

// redirect returns where a redirect goes: the configured place, or else
// fallback, or else home.
func (f *Fortify[U]) redirect(r *web.Request, configured, fallback string) string {
	if place := cmp.Or(configured, fallback); place != "" {
		return place
	}

	return f.home(r)
}

func (f *Fortify[U]) loginResponse(r *web.Request) *web.Response {
	return respond(r, f.cfg.Responses.Login, func() *web.Response {
		if r.WantsJSON() {
			return web.JSON(map[string]bool{"two_factor": false})
		}

		return auth.RedirectIntended(f.redirect(r, f.cfg.Redirects.Login, ""))
	})
}

func (f *Fortify[U]) twoFactorLoginResponse(r *web.Request) *web.Response {
	return respond(r, f.cfg.Responses.TwoFactorLogin, func() *web.Response {
		if r.WantsJSON() {
			return empty(http.StatusNoContent)
		}

		return auth.RedirectIntended(f.redirect(r, f.cfg.Redirects.Login, ""))
	})
}

func (f *Fortify[U]) logoutResponse(r *web.Request) *web.Response {
	return respond(r, f.cfg.Responses.Logout, func() *web.Response {
		if r.WantsJSON() {
			return empty(http.StatusNoContent)
		}

		return web.Redirect(cmp.Or(f.cfg.Redirects.Logout, "/"))
	})
}

func (f *Fortify[U]) registerResponse(r *web.Request) *web.Response {
	return respond(r, f.cfg.Responses.Register, func() *web.Response {
		if r.WantsJSON() {
			return empty(http.StatusCreated)
		}

		return auth.RedirectIntended(f.redirect(r, f.cfg.Redirects.Register, ""))
	})
}

func (f *Fortify[U]) passwordResetResponse(r *web.Request) *web.Response {
	return respond(r, f.cfg.Responses.PasswordReset, func() *web.Response {
		if r.WantsJSON() {
			return web.JSON(map[string]string{"message": passwordResetMessage})
		}

		fallback := ""
		if f.cfg.Views.Login != nil {
			if url, err := urls.Route(r, "login"); err == nil {
				fallback = url
			}
		}

		return web.Redirect(f.redirect(r, f.cfg.Redirects.PasswordReset, fallback)).With("status", passwordResetMessage)
	})
}

func (f *Fortify[U]) passwordResetLinkSentResponse(r *web.Request) *web.Response {
	return respond(r, f.cfg.Responses.PasswordResetLinkSent, func() *web.Response {
		if r.WantsJSON() {
			return web.JSON(map[string]string{"message": resetLinkSentMessage})
		}

		return back(resetLinkSentMessage)
	})
}

func (f *Fortify[U]) verifyEmailResponse(r *web.Request) *web.Response {
	return respond(r, f.cfg.Responses.VerifyEmail, func() *web.Response {
		if r.WantsJSON() {
			return empty(http.StatusNoContent)
		}

		return auth.RedirectIntended(f.redirect(r, f.cfg.Redirects.EmailVerification, "") + "?verified=1")
	})
}

func (f *Fortify[U]) passwordConfirmedResponse(r *web.Request) *web.Response {
	return respond(r, f.cfg.Responses.PasswordConfirmed, func() *web.Response {
		if r.WantsJSON() {
			return empty(http.StatusCreated)
		}

		return auth.RedirectIntended(f.redirect(r, f.cfg.Redirects.PasswordConfirmation, ""))
	})
}

// statusResponse sends custom's response, or else 200 for JSON, or a
// redirect back that flashes status.
func statusResponse(r *web.Request, custom web.Handler, status string) *web.Response {
	return respond(r, custom, func() *web.Response {
		if r.WantsJSON() {
			return empty(http.StatusOK)
		}

		return back(status)
	})
}
