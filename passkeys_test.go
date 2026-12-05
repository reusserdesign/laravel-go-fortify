package fortify_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json/v2"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	passkeys "github.com/WendellAdriel/laravel-go-passkeys"
	fortify "github.com/reusserdesign/laravel-go-fortify"
)

// authenticator is a software passkey authenticator for https://example.test,
// which answers WebAuthn options as a browser's passkey prompt does.
type authenticator struct {
	t          testing.TB
	id         []byte
	key        *ecdsa.PrivateKey
	userHandle []byte
	counter    uint32
}

const origin = "https://example.test"

// atExampleTest serves the application at origin, the passkeys' relying party.
var atExampleTest = laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
	options.Config.App.URL = origin
})

func newAuthenticator(t testing.TB) *authenticator {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)

	return &authenticator{t: t, id: id, key: key}
}

// options reads the WebAuthn options out of a passkey options response.
func (a *authenticator) options(res *webtest.Response) (challenge, userID string) {
	a.t.Helper()

	var body struct {
		Options struct {
			Challenge string `json:"challenge"`
			User      struct {
				ID string `json:"id"`
			} `json:"user"`
		} `json:"options"`
	}
	if err := json.Unmarshal([]byte(res.Body), &body); err != nil {
		a.t.Fatalf("the options aren't JSON: %v: %s", err, res.Body)
	}

	return body.Options.Challenge, body.Options.User.ID
}

// create answers creation options with a new passkey, as
// navigator.credentials.create does.
func (a *authenticator) create(res *webtest.Response) map[string]any {
	challenge, userID := a.options(res)
	a.userHandle = a.decode(userID)

	point, err := a.key.PublicKey.Bytes()
	a.must(err)
	cose, err := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: point[1:33], -3: point[33:]})
	a.must(err)
	attested := binary.BigEndian.AppendUint16(make([]byte, 16), uint16(len(a.id)))
	attested = append(append(attested, a.id...), cose...)
	object, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": a.authData(0x45, attested)})
	a.must(err)

	return a.credential(map[string]any{
		"clientDataJSON":    a.clientData("webauthn.create", challenge),
		"attestationObject": encode(object),
		"transports":        []string{"internal"},
	})
}

// sign answers request options with the passkey, as navigator.credentials.get
// does.
func (a *authenticator) sign(res *webtest.Response) map[string]any {
	challenge, _ := a.options(res)
	a.counter++
	authData := a.authData(0x05, nil)
	clientData := a.clientData("webauthn.get", challenge)
	hash := sha256.Sum256(a.decode(clientData))
	digest := sha256.Sum256(append(authData, hash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	a.must(err)

	return a.credential(map[string]any{
		"clientDataJSON":    clientData,
		"authenticatorData": encode(authData),
		"signature":         encode(signature),
		"userHandle":        encode(a.userHandle),
	})
}

func (a *authenticator) authData(flags byte, attested []byte) []byte {
	rpIDHash := sha256.Sum256([]byte("example.test"))
	data := binary.BigEndian.AppendUint32(append(rpIDHash[:], flags), a.counter)

	return append(data, attested...)
}

func (a *authenticator) clientData(kind, challenge string) string {
	data, err := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false})
	a.must(err)

	return encode(data)
}

func (a *authenticator) credential(response map[string]any) map[string]any {
	return map[string]any{
		"id":                     encode(a.id),
		"rawId":                  encode(a.id),
		"type":                   "public-key",
		"response":               response,
		"clientExtensionResults": map[string]any{},
	}
}

func (a *authenticator) decode(text string) []byte {
	a.t.Helper()
	data, err := base64.RawURLEncoding.DecodeString(text)
	a.must(err)

	return data
}

func (a *authenticator) must(err error) {
	a.t.Helper()
	if err != nil {
		a.t.Fatal(err)
	}
}

func encode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func passkeyConfig(options ...fortify.PasskeyOptions) fortify.Config[User] {
	cfg := defaultConfig()
	cfg.Features = append(cfg.Features, fortify.Passkeys(options...))

	return cfg
}

func TestUsersAddAPasskeyAndLogInWithIt(t *testing.T) {
	client, f := newApp(t, passkeyConfig(), atExampleTest)
	user := createUser(t, client, "taylor@laravel.com", "password")
	key := newAuthenticator(t)
	logIn(client, user.Email, "password")

	// Adding a passkey needs a confirmed password, as Fortify's default.
	client.GetJSON("/user/passkeys/options").AssertStatus(423)
	client.PostJSON("/user/confirm-password", map[string]any{"password": "password"}).AssertCreated()

	options := client.GetJSON("/user/passkeys/options").AssertOK()
	client.PostJSON("/user/passkeys", map[string]any{"name": "MacBook Pro", "credential": key.create(options)}).AssertSuccessful()

	list, err := f.Passkeys().List(client.Context(), &user)
	if err != nil || len(list) != 1 || list[0].Name != "MacBook Pro" {
		t.Fatalf("got passkeys %+v (%v), want the MacBook Pro", list, err)
	}
	client.Post("/logout", nil)

	options = client.GetJSON("/passkeys/login/options").AssertOK()
	client.PostJSON("/passkeys/login", map[string]any{"credential": key.sign(options)}).
		AssertOK().
		AssertJSONPath("redirect", "http://example.com/dashboard").
		AssertAuthenticated()
	client.Get("/dashboard").AssertOK().AssertSee("Hello, Taylor")
	client.GetJSON("/passkeys/login/options").AssertRedirect("/dashboard")
}

func TestAPasskeyConfirmsThePassword(t *testing.T) {
	client, _ := newApp(t, passkeyConfig(fortify.PasskeyOptions{WithoutPasswordConfirmation: true}), atExampleTest)
	user := createUser(t, client, "taylor@laravel.com", "password")
	key := newAuthenticator(t)
	logIn(client, user.Email, "password")

	// Without confirmation, adding a passkey needs none.
	options := client.GetJSON("/user/passkeys/options").AssertOK()
	client.PostJSON("/user/passkeys", map[string]any{"name": "Phone", "credential": key.create(options)}).AssertSuccessful()

	client.GetJSON("/user/confirmed-password-status").AssertExactJSON(map[string]any{"confirmed": false})
	options = client.GetJSON("/passkeys/confirm/options").AssertOK()
	client.PostJSON("/passkeys/confirm", map[string]any{"credential": key.sign(options)}).AssertOK()
	client.GetJSON("/user/confirmed-password-status").AssertExactJSON(map[string]any{"confirmed": true})
	client.Get("/billing").AssertOK()
}

func TestPasskeyRoutesFollowFortify(t *testing.T) {
	cfg := passkeyConfig()
	cfg.Prefix = "/auth"
	cfg.ConfigurePasskeys = func(c *passkeys.Config[User]) {
		c.LoginResponse = func(r *web.Request, _ *User) *web.Response { return web.Text("custom") }
	}
	client, f := newApp(t, cfg, atExampleTest)

	client.GetJSON("/passkeys/login/options").AssertNotFound()
	client.GetJSON("/auth/passkeys/login/options").AssertOK().AssertJSONPath("options.rpId", "example.test")
	client.GetJSON("/auth/passkeys/confirm/options").AssertUnauthorized()
	if f.Passkeys().Config().LoginResponse == nil {
		t.Fatal("ConfigurePasskeys didn't change the settings")
	}
	if !f.CanManagePasskeys() || !f.HasSecurityFeatures() || !f.HasProfileFeatures() {
		t.Fatal("the passkeys feature isn't reported")
	}
}

func TestPasskeysAreOffUnlessListed(t *testing.T) {
	client, f := newApp(t, defaultConfig())

	client.GetJSON("/passkeys/login/options").AssertNotFound()
	if f.Passkeys() != nil || f.CanManagePasskeys() {
		t.Fatal("passkeys are on")
	}
}

// suspended leaves out users named Suspended, as an application's Users that
// excludes suspended accounts does.
type suspended struct {
	auth.ModelUsers[User]
}

func (suspended) Find(ctx context.Context, id string) (*User, error) {
	user, err := model.Query[User]().Where("name", "!=", "Suspended").Find(ctx, id)

	return auth.Found(&user, err)
}

func TestPasskeyLoginsUseTheApplicationsUsers(t *testing.T) {
	cfg := passkeyConfig(fortify.PasskeyOptions{WithoutPasswordConfirmation: true})
	cfg.Users = suspended{}
	client, _ := newApp(t, cfg, atExampleTest)
	user := createUser(t, client, "taylor@laravel.com", "password")
	key := newAuthenticator(t)

	logIn(client, user.Email, "password")
	options := client.GetJSON("/user/passkeys/options").AssertOK()
	client.PostJSON("/user/passkeys", map[string]any{"name": "Phone", "credential": key.create(options)}).AssertSuccessful()
	client.Post("/logout", nil)

	if err := model.Update(client.Context(), &user, db.Values{"name": "Suspended"}); err != nil {
		t.Fatal(err)
	}
	options = client.GetJSON("/passkeys/login/options").AssertOK()
	client.PostJSON("/passkeys/login", map[string]any{"credential": key.sign(options)}).
		AssertUnprocessable().
		AssertJSONPath("errors.credential.0", "Unable to sign in with this account.").
		AssertGuest()
}
