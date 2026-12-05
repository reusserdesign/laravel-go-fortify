package fortify

import (
	passkeys "github.com/WendellAdriel/laravel-go-passkeys"
	"go.laravel.com/middleware"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// newPasskeys returns the passkeys package configured as Fortify configures
// laravel/passkeys: Fortify serves the routes in its own group, management
// needs a confirmed password unless PasskeyOptions say otherwise, the routes
// share the passkeys throttle, a login is allowed only for a user that
// Config.Users finds, and it goes where Fortify's logins go.
func (f *Fortify[U]) newPasskeys() *passkeys.Passkeys[U] {
	return passkeys.New(func(cfg *passkeys.Config[U]) {
		cfg.Routes = false
		cfg.Throttle = middleware.Throttle{Limit: f.cfg.PasskeyLimit, Bucket: "fortify-passkeys"}
		cfg.ManagementMiddleware = nil
		if !f.features[passkeysFeature].passkeys.WithoutPasswordConfirmation {
			cfg.ManagementMiddleware = []web.Middleware{f.RequirePassword()}
		}
		// Like a password login, a passkey login finds the user through
		// Config.Users, so an application that leaves some accounts out,
		// such as suspended ones, keeps them out here too.
		cfg.AuthorizeLogin = func(r *web.Request, user *U, _ *passkeys.Passkey) bool {
			found, err := f.users.Find(r, fieldsOf(user).id())
			if err != nil {
				r.Report(err)
			}

			return err == nil && found != nil
		}
		cfg.LoginResponse = func(r *web.Request, _ *U) *web.Response {
			to := urls.To(r, f.redirect(r, f.cfg.Redirects.Login, ""))
			if intended, ok := r.Session().Pull[string](intendedKey); ok && intended != "" {
				to = intended
			}
			if r.WantsJSON() {
				return web.JSON(map[string]string{"redirect": to})
			}

			return web.Redirect(to)
		}
		if f.cfg.ConfigurePasskeys != nil {
			f.cfg.ConfigurePasskeys(cfg)
		}
	})
}

// Passkeys returns the passkeys package that serves the Passkeys feature, to
// list or delete a user's passkeys, or nil when the feature is off:
//
//	list, err := Auth.Passkeys().List(r, r.User[models.User]())
func (f *Fortify[U]) Passkeys() *passkeys.Passkeys[U] {
	return f.passkeys
}
