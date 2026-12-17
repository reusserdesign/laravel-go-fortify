package fortify

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/event"
	laravelmail "go.laravel.com/mail"
	"go.laravel.com/urls"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"
)

const (
	// PasswordConfirmedAtKey is the session key of when the user last
	// confirmed their password, in Unix seconds, as Laravel names it.
	PasswordConfirmedAtKey = "auth.password_confirmed_at"

	resetLinkSentMessage    = "We have emailed your password reset link."
	passwordResetMessage    = "Your password has been reset."
	wrongPasswordMessage    = "The provided password was incorrect."
	wrongCurrentPassword    = "The provided password does not match your current password."
	confirmationRequiredMsg = "Password confirmation required."
	// intendedKey is the session key that auth.RedirectIntended reads.
	intendedKey = "url.intended"
)

// sendPasswordResetLink emails the user a password reset link. The answer is
// the same whether or not the email has an account.
func (f *Fortify[U]) sendPasswordResetLink(r *web.Request) *web.Response {
	f.lowercase(r, f.cfg.Email)
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}
	var invalid validation.Errors
	email := emailField(&invalid, f.cfg.Email, input[f.cfg.Email])
	if len(invalid) > 0 {
		return web.Fail(&web.InputError{Fields: invalid})
	}

	if err := auth.SendResetLinkWith(r, email, f.sendResetEmail); err != nil {
		return web.Fail(err)
	}

	return f.passwordResetLinkSentResponse(r)
}

func (f *Fortify[U]) sendResetEmail(ctx context.Context, user *U, link string) error {
	if f.cfg.ResetPasswordEmail != nil {
		return f.cfg.ResetPasswordEmail(ctx, user, link)
	}

	return laravelmail.To(any(user).(laravelmail.Recipient)).Queue(ctx, auth.ResetPasswordEmail{URL: link})
}

// resetPassword sets a new password with the token from a reset link.
func (f *Fortify[U]) resetPassword(r *web.Request) *web.Response {
	f.lowercase(r, f.cfg.Email)
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}

	var form struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	err = r.ValidateInto(&form,
		rule.Field(&form.Token, rule.Required),
		rule.Field(&form.Password, f.cfg.PasswordRules...),
	)
	invalid, err := inputErrors(err)
	if err != nil {
		return web.Fail(err)
	}
	email := emailField(&invalid, f.cfg.Email, input[f.cfg.Email])
	if len(invalid) > 0 {
		return web.Fail(&web.InputError{Fields: invalid})
	}

	user, err := auth.ResetPassword[U](r, email, form.Token, form.Password)
	if _, invalid := errors.AsType[*web.InputError](err); invalid && f.cfg.Responses.FailedPasswordReset != nil {
		return f.cfg.Responses.FailedPasswordReset(r)
	}
	if err != nil {
		return web.Fail(err)
	}
	if err := event.Dispatch(r, PasswordReset[U]{User: user}); err != nil {
		return web.Fail(err)
	}

	return f.passwordResetResponse(r)
}

// updatePassword changes the logged-in user's password.
func (f *Fortify[U]) updatePassword(r *web.Request) *web.Response {
	update := f.cfg.UpdatePassword
	if update == nil {
		update = f.defaultUpdatePassword
	}
	if err := update(r, r.User[U]()); err != nil {
		return web.Fail(err)
	}
	if err := event.Dispatch(r, PasswordUpdatedViaController[U]{User: r.User[U]()}); err != nil {
		return web.Fail(err)
	}

	return statusResponse(r, f.cfg.Responses.PasswordUpdated, StatusPasswordUpdated)
}

// defaultUpdatePassword checks the current password and saves the new one,
// as Fortify's UpdateUserPassword action does. Changing the password logs
// the user out of their other devices.
func (f *Fortify[U]) defaultUpdatePassword(r *web.Request, _ *U) error {
	var form struct {
		CurrentPassword string `json:"current_password"`
		Password        string `json:"password"`
	}
	err := r.ValidateIntoBag("updatePassword", &form,
		rule.Field(&form.CurrentPassword, rule.Required, auth.CurrentPassword.Message(wrongCurrentPassword)),
		rule.Field(&form.Password, f.cfg.PasswordRules...),
	)
	if err != nil {
		return err
	}

	return auth.UpdatePassword(r, form.Password)
}

// confirmPassword records that the user just confirmed their password.
func (f *Fortify[U]) confirmPassword(r *web.Request) *web.Response {
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}
	password, _ := input["password"].(string)

	confirmed := false
	if f.cfg.ConfirmPasswordsUsing != nil {
		confirmed, err = f.cfg.ConfirmPasswordsUsing(r, r.User[U](), password)
		if err != nil {
			return web.Fail(err)
		}
	} else {
		confirmed = password != "" && auth.CheckPassword(r, password)
	}
	if !confirmed {
		return respond(r, f.cfg.Responses.FailedPasswordConfirmation, func() *web.Response {
			return web.Invalid("password", wrongPasswordMessage)
		})
	}

	r.Session().Put(PasswordConfirmedAtKey, date.Now(r).Unix())

	return f.passwordConfirmedResponse(r)
}

// confirmedPasswordStatus tells a page whether the user confirmed their
// password within the timeout, or within ?seconds= seconds.
func (f *Fortify[U]) confirmedPasswordStatus(r *web.Request) *web.Response {
	last, _ := r.Session().Value[int64](PasswordConfirmedAtKey)
	elapsed := date.Now(r).Unix() - last

	timeout := int64(f.cfg.PasswordTimeout / time.Second)
	if seconds, err := strconv.ParseInt(r.URL.Query().Get("seconds"), 10, 64); err == nil {
		timeout = seconds
	}

	confirmed := elapsed < timeout
	res := web.JSON(map[string]bool{"confirmed": confirmed})
	if confirmed {
		res.Header.Set("X-Retry-After", strconv.FormatInt(elapsed, 10))
	}

	return res
}

// RequirePassword returns the middleware that makes users confirm their
// password before they reach a route, with Config.PasswordTimeout.
func (f *Fortify[U]) RequirePassword() RequirePassword {
	return RequirePassword{Timeout: f.cfg.PasswordTimeout}
}

// RequirePassword is a middleware that sends users who haven't confirmed
// their password within Timeout to the route named "password.confirm", and
// back once they do. A request that expects JSON, or an application without
// that route, gets 423 Locked instead. Put it after auth.Authenticate:
//
//	route.Middleware(auth.Authenticate{}, Auth.RequirePassword()).
//		Delete("/user", users.Destroy)
type RequirePassword struct {
	// Timeout is how long a confirmed password stays confirmed. Zero means
	// 3 hours, Laravel's default.
	Timeout time.Duration
}

// Handle calls next when the password was confirmed recently enough.
func (m RequirePassword) Handle(r *web.Request, next web.Next) *web.Response {
	timeout := cmp.Or(m.Timeout, defaultPasswordTimeout)
	if last, ok := r.Session().Value[int64](PasswordConfirmedAtKey); ok && date.Now(r).Unix()-last < int64(timeout/time.Second) {
		return next(r)
	}

	if r.ExpectsJSON() || !urls.Has(r, "password.confirm") {
		return web.JSON(map[string]string{"message": confirmationRequiredMsg}).WithStatus(http.StatusLocked)
	}
	if r.Method == http.MethodGet {
		r.Session().Put(intendedKey, r.FullURL())
	}

	return web.RedirectRoute("password.confirm")
}

// lowercase lowercases the input field, unless Config.KeepUsernameCase is
// set.
func (f *Fortify[U]) lowercase(r *web.Request, field string) {
	if f.cfg.KeepUsernameCase {
		return
	}
	r.Transform(func(key string, value any) any {
		if text, ok := value.(string); ok && key == field {
			return strings.ToLower(text)
		}

		return value
	})
}

// emailField returns a required email address field's value, adding its
// errors to invalid.
func emailField(invalid *validation.Errors, field string, value any) string {
	email, ok := value.(string)
	switch {
	case value != nil && !ok:
		invalid.Add(field, fmt.Sprintf("The %s field must be a string.", label(field)))
	case strings.TrimSpace(email) == "":
		invalid.Add(field, fmt.Sprintf("The %s field is required.", label(field)))
	case !validEmail(email):
		invalid.Add(field, fmt.Sprintf("The %s field must be a valid email address.", label(field)))
	}

	return email
}

func validEmail(email string) bool {
	address, err := mail.ParseAddress(email)

	return err == nil && address.Address == email
}

// inputErrors returns the fields of a validation failure, or the error when
// it's another kind.
func inputErrors(err error) (validation.Errors, error) {
	if err == nil {
		return nil, nil
	}
	if invalid, ok := errors.AsType[*web.InputError](err); ok {
		return invalid.Fields, nil
	}

	return nil, err
}
