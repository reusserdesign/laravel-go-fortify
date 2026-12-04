package fortify

import (
	"go.laravel.com/inertia"
	"go.laravel.com/web"
)

// Views render Fortify's pages. Fortify registers the GET route of each one
// that is set, with Fortify's route name, so links and redirects find it.
type Views struct {
	// Login renders the login form, at /login, named "login".
	Login web.Handler
	// Register renders the registration form, at /register, named
	// "register".
	Register web.Handler
	// ForgotPassword renders the form that asks for a reset link, at
	// /forgot-password, named "password.request".
	ForgotPassword web.Handler
	// ResetPassword renders the form that sets a new password, at
	// /reset-password/{token}, named "password.reset". Reset links point
	// here, with the email in the query string.
	ResetPassword web.Handler
	// VerifyEmail renders the page that asks the user to verify their
	// email, at /email/verify, named "verification.notice". Fortify sends
	// users who verified to their home instead.
	VerifyEmail web.Handler
	// ConfirmPassword renders the form that confirms the user's password,
	// at /user/confirm-password, named "password.confirm".
	ConfirmPassword web.Handler
	// TwoFactorChallenge renders the form that asks for a two-factor code,
	// at /two-factor-challenge, named "two-factor.login". Fortify sends
	// visitors without a waiting login to the login page instead.
	TwoFactorChallenge web.Handler
}

// Page is the data that [View] gives a template, and [Inertia] gives a
// page as props.
type Page struct {
	// Token is the reset token of the reset password page.
	Token string `json:"token,omitempty"`
	// Email is the email address of the reset password page.
	Email string `json:"email,omitempty"`
	// Status is the status the previous request flashed, such as
	// "verification-link-sent".
	Status string `json:"status,omitempty"`
}

// PageOf returns the page data of r.
func PageOf(r *web.Request) Page {
	page := Page{Token: r.PathValue("token"), Email: r.URL.Query().Get("email")}
	if r.HasSession() {
		page.Status, _ = r.Session().Value[string]("status")
	}

	return page
}

// View returns a handler that renders the template named name with
// [PageOf] as its data, such as View("auth.login") for
// resources/views/auth/login.html.
func View(name string) web.Handler {
	return func(r *web.Request) *web.Response {
		return web.View(name, PageOf(r))
	}
}

// Inertia returns a handler that renders the Inertia page component with
// [PageOf] as its props: token, email, and status.
func Inertia(component string) web.Handler {
	return func(r *web.Request) *web.Response {
		page := PageOf(r)
		props := inertia.Props{}
		for key, value := range map[string]string{"token": page.Token, "email": page.Email, "status": page.Status} {
			if value != "" {
				props[key] = value
			}
		}

		return inertia.Render(component, props)
	}
}

// ViewPrefix returns Views that render templates whose names start with
// prefix, as Fortify::viewPrefix does: ViewPrefix("auth.") renders
// auth.login, auth.register, auth.forgot-password, auth.reset-password,
// auth.verify-email, auth.confirm-password, and auth.two-factor-challenge.
func ViewPrefix(prefix string) Views {
	return pages(prefix, View)
}

// InertiaPages returns Views that render Inertia page components whose names
// start with prefix: InertiaPages("auth/") renders auth/login,
// auth/register, auth/forgot-password, auth/reset-password,
// auth/verify-email, auth/confirm-password, and auth/two-factor-challenge.
func InertiaPages(prefix string) Views {
	return pages(prefix, Inertia)
}

func pages(prefix string, render func(name string) web.Handler) Views {
	return Views{
		Login:              render(prefix + "login"),
		Register:           render(prefix + "register"),
		ForgotPassword:     render(prefix + "forgot-password"),
		ResetPassword:      render(prefix + "reset-password"),
		VerifyEmail:        render(prefix + "verify-email"),
		ConfirmPassword:    render(prefix + "confirm-password"),
		TwoFactorChallenge: render(prefix + "two-factor-challenge"),
	}
}
