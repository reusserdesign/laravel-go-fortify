package fortify

import (
	"context"
	"net/http"
	"reflect"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/hash"
	laravelmail "go.laravel.com/mail"
	"go.laravel.com/model"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"
)

// register creates a user, logs them in, and sends them a verification link
// when email verification is on.
func (f *Fortify[U]) register(r *web.Request) *web.Response {
	f.lowercase(r, f.cfg.Username)
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}

	create := f.cfg.CreateUser
	if create == nil {
		create = f.defaultCreateUser
	}
	user, err := create(r)
	if err != nil {
		return web.Fail(err)
	}

	if err := event.Dispatch(r, Registered[U]{User: user}); err != nil {
		return web.Fail(err)
	}
	if f.enabled(emailVerification) {
		if err := f.sendVerificationLinkTo(r, user); err != nil {
			return web.Fail(err)
		}
	}
	if err := auth.Login(r, user, boolean(input["remember"])); err != nil {
		return web.Fail(err)
	}

	return f.registerResponse(r)
}

// defaultCreateUser validates a name, an email, and a password, and creates
// the user, as Fortify's CreateNewUser action does.
func (f *Fortify[U]) defaultCreateUser(r *web.Request) (*U, error) {
	var form struct {
		Name     string `json:"name"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	err := r.ValidateInto(&form,
		rule.Field(&form.Name, rule.Required, rule.Max(255)),
		rule.Field(&form.Email, rule.Required, rule.Email, rule.Max(255), model.Unique[U]("email")),
		rule.Field(&form.Password, f.cfg.PasswordRules...),
	)
	if err != nil {
		return nil, err
	}

	hashed, err := hash.Make(r, form.Password)
	if err != nil {
		return nil, err
	}
	user := new(U)
	fields := fieldsOf(user)
	fields.setText("Name", form.Name)
	fields.setText("Email", form.Email)
	fields.setText("Password", hashed)
	if err := model.Create(r, user); err != nil {
		return nil, err
	}

	return user, nil
}

// updateProfileInformation saves the logged-in user's profile.
func (f *Fortify[U]) updateProfileInformation(r *web.Request) *web.Response {
	f.lowercase(r, f.cfg.Username)

	update := f.cfg.UpdateProfile
	if update == nil {
		update = f.defaultUpdateProfile
	}
	if err := update(r, r.User[U]()); err != nil {
		return web.Fail(err)
	}

	return statusResponse(r, f.cfg.Responses.ProfileInformationUpdated, StatusProfileInformationUpdated)
}

// defaultUpdateProfile validates and saves the user's name and email, as
// Fortify's UpdateUserProfileInformation action does. A new email address
// must be verified again when email verification is on.
func (f *Fortify[U]) defaultUpdateProfile(r *web.Request, user *U) error {
	var form struct {
		Name  string `json:"name"`
		Email string `json:"email"`
	}
	err := r.ValidateIntoBag("updateProfileInformation", &form,
		rule.Field(&form.Name, rule.Required, rule.Max(255)),
		rule.Field(&form.Email, rule.Required, rule.Email, rule.Max(255), model.Unique[U]("email").Ignore(user)),
	)
	if err != nil {
		return err
	}

	values := db.Values{"name": form.Name, "email": form.Email}
	email, _ := fieldsOf(user).text("Email")
	reverify := form.Email != email && f.enabled(emailVerification)
	if reverify {
		if _, ok := reflect.TypeFor[U]().FieldByName("EmailVerifiedAt"); ok {
			values["email_verified_at"] = nil
		} else {
			values["email_verified"] = false
		}
	}
	if err := model.Update(r, user, values); err != nil {
		return err
	}
	if reverify {
		return f.sendVerificationLinkTo(r, user)
	}

	return nil
}

// verificationNotice shows the page that asks the user to verify their
// email, or sends a verified user on.
func (f *Fortify[U]) verificationNotice(r *web.Request) *web.Response {
	if f.emailVerified(r.User[U]()) {
		return auth.RedirectIntended(f.redirect(r, f.cfg.Redirects.EmailVerification, ""))
	}

	return f.cfg.Views.VerifyEmail(r)
}

// sendVerificationLink sends the user a new verification link.
func (f *Fortify[U]) sendVerificationLink(r *web.Request) *web.Response {
	user := r.User[U]()
	if f.emailVerified(user) {
		if r.WantsJSON() {
			return empty(http.StatusNoContent)
		}

		return auth.RedirectIntended(f.redirect(r, f.cfg.Redirects.EmailVerification, ""))
	}
	if err := f.sendVerificationLinkTo(r, user); err != nil {
		return web.Fail(err)
	}

	return respond(r, f.cfg.Responses.VerificationLinkSent, func() *web.Response {
		if r.WantsJSON() {
			return empty(http.StatusAccepted)
		}

		return back(StatusVerificationLinkSent)
	})
}

// verifyEmail verifies the email of the user who opened a verification
// link. It dispatches [Verified] the first time.
func (f *Fortify[U]) verifyEmail(r *web.Request) *web.Response {
	verified := f.emailVerified(r.User[U]())
	verifiedUser, err := f.verification().verify(r)
	if err != nil {
		return web.Fail(err)
	}
	user := verifiedUser.(*U)
	if !verified {
		if err := event.Dispatch(r, Verified[U]{User: user}); err != nil {
			return web.Fail(err)
		}
	}

	return f.verifyEmailResponse(r)
}

// verification returns the calls of the EmailVerification feature, which
// is on wherever Fortify calls it.
func (f *Fortify[U]) verification() *verification {
	return f.features[emailVerification].verification
}

// emailVerified reports whether user verified their email, as
// auth.MustVerifyEmail says.
func (f *Fortify[U]) emailVerified(user *U) bool {
	return f.verification().verified(user)
}

func (f *Fortify[U]) sendVerificationLinkTo(r *web.Request, user *U) error {
	return f.verification().send(r, user, func(ctx context.Context, link string) error {
		if f.cfg.VerificationEmail != nil {
			return f.cfg.VerificationEmail(ctx, user, link)
		}

		return laravelmail.To(any(user).(laravelmail.Recipient)).Queue(ctx, auth.VerificationEmail{URL: link})
	})
}
