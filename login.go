package fortify

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"go.laravel.com/auth"
	"go.laravel.com/event"
	"go.laravel.com/rate"
	"go.laravel.com/urls"
	"go.laravel.com/validation"
	"go.laravel.com/web"
)

const (
	failedMessage  = "These credentials do not match our records."
	lockoutMessage = "Too many login attempts. Please try again in :seconds seconds."
)

// Credentials are what the login form sent. The login pipeline's steps read
// them with [CredentialsFrom].
type Credentials struct {
	// Username is the value of the Config.Username field, such as the email
	// address.
	Username string
	// Password is the password the form sent.
	Password string
	// Remember reports whether the user asked to stay logged in.
	Remember bool

	// user is the user an earlier step found the credentials match, as a
	// *U, so a later step needn't check the password again.
	user any
}

type credentialsKey struct{}

// CredentialsFrom returns the credentials of the login that ctx is serving,
// or nil outside the login pipeline. Steps may change them, such as to
// normalize the username.
func CredentialsFrom(ctx context.Context) *Credentials {
	credentials, _ := ctx.Value(credentialsKey{}).(*Credentials)

	return credentials
}

// login runs the login pipeline: by default, throttling, lowercasing the
// username, the two-factor challenge, and the login itself.
func (f *Fortify[U]) login(r *web.Request) *web.Response {
	credentials, err := f.readCredentials(r)
	if err != nil {
		return web.Fail(err)
	}
	r = r.WithContext(context.WithValue(r.Context(), credentialsKey{}, credentials))

	return web.Handler(f.loginResponse).Through(f.pipeline(r)...)(r)
}

func (f *Fortify[U]) pipeline(r *web.Request) []web.Middleware {
	if f.cfg.AuthenticateThrough != nil {
		return f.cfg.AuthenticateThrough(r)
	}

	steps := []web.Middleware{f.EnsureLoginIsNotThrottled()}
	if !f.cfg.KeepUsernameCase {
		steps = append(steps, f.CanonicalizeUsername())
	}
	if f.Enabled(TwoFactorAuthentication()) {
		steps = append(steps, f.RedirectIfTwoFactorAuthenticatable())
	}

	return append(steps, f.AttemptToAuthenticate(), f.PrepareAuthenticatedSession())
}

// readCredentials validates the login form: the username and the password
// are required strings.
func (f *Fortify[U]) readCredentials(r *web.Request) (*Credentials, error) {
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return nil, err
	}

	var invalid validation.Errors
	text := func(field string) string {
		switch value := input[field].(type) {
		case string:
			if strings.TrimSpace(value) != "" {
				return value
			}
		case nil:
		default:
			invalid.Add(field, fmt.Sprintf("The %s field must be a string.", label(field)))

			return ""
		}
		invalid.Add(field, fmt.Sprintf("The %s field is required.", label(field)))

		return ""
	}

	credentials := &Credentials{
		Username: text(f.cfg.Username),
		Password: text("password"),
		Remember: boolean(input["remember"]),
	}
	if len(invalid) > 0 {
		return nil, &web.InputError{Fields: invalid}
	}

	return credentials, nil
}

// EnsureLoginIsNotThrottled is the login pipeline's step that refuses a
// login whose username has failed Config.LoginLimit times from the request's
// IP address. It dispatches [Lockout].
func (f *Fortify[U]) EnsureLoginIsNotThrottled() web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		credentials := CredentialsFrom(r)
		_, err := rate.Check(r, f.throttleKey(r, credentials), f.cfg.LoginLimit)
		tooMany, locked := errors.AsType[*rate.TooManyAttemptsError](err)
		switch {
		case locked:
			if err := event.Dispatch(r, Lockout{Username: credentials.Username, IP: r.IP()}); err != nil {
				return web.Fail(err)
			}

			return f.lockoutResponse(r, tooMany)
		case err != nil:
			return web.Fail(err)
		}

		return next(r)
	})
}

// CanonicalizeUsername is the login pipeline's step that lowercases the
// username.
func (f *Fortify[U]) CanonicalizeUsername() web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		credentials := CredentialsFrom(r)
		credentials.Username = strings.ToLower(credentials.Username)

		return next(r)
	})
}

// RedirectIfTwoFactorAuthenticatable is the login pipeline's step that checks
// the credentials and, when the user has two-factor authentication on,
// remembers them in the session and sends them to the two-factor challenge
// instead of logging them in. It dispatches
// [TwoFactorAuthenticationChallenged].
func (f *Fortify[U]) RedirectIfTwoFactorAuthenticatable() web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		credentials := CredentialsFrom(r)
		user, res := f.validateCredentials(r, credentials)
		if res != nil {
			return res
		}
		if !f.HasEnabledTwoFactorAuthentication(user) {
			credentials.user = user

			return next(r)
		}

		session := r.Session()
		session.Put(loginIDKey, fieldsOf(user).id())
		session.Put(loginRememberKey, credentials.Remember)
		if err := event.Dispatch(r, TwoFactorAuthenticationChallenged[U]{User: user}); err != nil {
			return web.Fail(err)
		}

		if r.WantsJSON() || !urls.Has(r, "two-factor.login") {
			return web.JSON(map[string]bool{"two_factor": true})
		}

		return web.RedirectRoute("two-factor.login")
	})
}

// AttemptToAuthenticate is the login pipeline's step that logs the user in,
// after checking the credentials unless an earlier step did.
func (f *Fortify[U]) AttemptToAuthenticate() web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		credentials := CredentialsFrom(r)
		user, _ := credentials.user.(*U)
		if user == nil {
			var res *web.Response
			if user, res = f.validateCredentials(r, credentials); res != nil {
				return res
			}
		}

		if err := auth.Login(r, user, credentials.Remember); err != nil {
			return web.Fail(err)
		}

		return next(r)
	})
}

// PrepareAuthenticatedSession is the login pipeline's step that gives the
// session a new ID and clears the username's failed logins.
func (f *Fortify[U]) PrepareAuthenticatedSession() web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		if r.HasSession() {
			r.Session().Regenerate()
		}
		if err := rate.Clear(r, f.throttleKey(r, CredentialsFrom(r))); err != nil {
			return web.Fail(err)
		}

		return next(r)
	})
}

// validateCredentials returns the user the credentials belong to, or a
// failed response. A failure counts against the login limit and dispatches
// [Failed].
func (f *Fortify[U]) validateCredentials(r *web.Request, credentials *Credentials) (*U, *web.Response) {
	var (
		user *U
		err  error
	)
	if f.cfg.AuthenticateUsing != nil {
		user, err = f.cfg.AuthenticateUsing(r, credentials)
	} else {
		user, err = auth.Validate[U](r, credentials.Username, credentials.Password)
	}
	if err != nil {
		return nil, web.Fail(err)
	}
	if user != nil {
		return user, nil
	}

	if err := event.Dispatch(r, Failed[U]{Username: credentials.Username}); err != nil {
		return nil, web.Fail(err)
	}
	if err := rate.Hit(r, f.throttleKey(r, credentials), f.cfg.LoginLimit); err != nil {
		return nil, web.Fail(err)
	}

	return nil, web.Invalid(f.cfg.Username, failedMessage)
}

// throttleKey counts a username's failed logins from one IP address.
func (f *Fortify[U]) throttleKey(r *web.Request, credentials *Credentials) string {
	return "fortify.login|" + strings.ToLower(credentials.Username) + "|" + r.IP()
}

// lockoutResponse refuses a throttled login: 429 with the message on the
// username field for JSON, or a redirect back with the error.
func (f *Fortify[U]) lockoutResponse(r *web.Request, tooMany *rate.TooManyAttemptsError) *web.Response {
	if f.cfg.Responses.Lockout != nil {
		return f.cfg.Responses.Lockout(r, tooMany.RetryAfter)
	}
	invalid := tooMany.On(f.cfg.Username, lockoutMessage)
	if !r.ExpectsJSON() {
		return web.Fail(invalid)
	}

	message := invalid.Fields[0].Messages[0]
	res := web.JSON(map[string]any{
		"message": message,
		"errors":  map[string][]string{f.cfg.Username: {message}},
	}).WithStatus(http.StatusTooManyRequests)
	for key, values := range tooMany.Header() {
		res.Header[key] = values
	}

	return res
}

// logout logs the user out of the session and every remembered device.
func (f *Fortify[U]) logout(r *web.Request) *web.Response {
	if err := auth.Logout(r); err != nil {
		return web.Fail(err)
	}

	return f.logoutResponse(r)
}

// label returns a field's name as validation messages show it.
func label(field string) string {
	return strings.ReplaceAll(field, "_", " ")
}

// boolean reads a checkbox or JSON boolean as Laravel's $request->boolean.
func boolean(value any) bool {
	switch value := value.(type) {
	case bool:
		return value
	case string:
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "1", "true", "on", "yes":
			return true
		}
	case float64:
		return value == 1
	case int64:
		return value == 1
	}

	return false
}
