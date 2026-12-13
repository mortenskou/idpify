package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/store"
	"github.com/mortenskou/idpify/internal/totp"
)

// ---- helpers ----

// signIn logs a user in with a password in a fresh browser and returns the
// browser and the session's CSRF token.
func (e *env) signIn(user, pw string) (*browser, string) {
	e.t.Helper()
	b := e.browser()
	_, body := b.follow(b.get("/account"))
	res, body := b.follow(b.password(body, user, pw))
	if res.StatusCode != 200 {
		e.t.Fatalf("sign in as %s: %d", user, res.StatusCode)
	}
	return b, match(e.t, reCSRF, body)
}

// signedIn reports whether the browser still has a valid session.
func (b *browser) signedIn() bool {
	res, _ := b.get("/account")
	return res.StatusCode == 200
}

// holdsSession reports whether the browser's cookie names a live session,
// without making a request (a request to /account would start a new login
// flow and replace the one under test).
func (b *browser) holdsSession() bool {
	u, _ := url.Parse(b.e.ts.URL)
	for _, c := range b.c.Jar.Cookies(u) {
		if c.Name == sessionCookie {
			_, ok := b.e.srv.sessions.get(c.Value)
			return ok
		}
	}
	return false
}

// canLogIn reports whether a password login produces a session.
func (e *env) canLogIn(user, pw string) bool {
	b := e.browser()
	_, body := b.follow(b.get("/account"))
	b.follow(b.password(body, user, pw))
	return b.signedIn()
}

func (e *env) user(name string) *store.User {
	e.t.Helper()
	u, err := e.srv.store.UserByUsername(name)
	if err != nil {
		e.t.Fatalf("user %s: %v", name, err)
	}
	return u
}

// wantStatus fails unless the response has the given status. For 4xx pages
// it also checks that the body mentions want (when non-empty).
func wantStatus(t *testing.T, what string, res *http.Response, body string, status int, want string) {
	t.Helper()
	if res.StatusCode != status {
		t.Fatalf("%s: got %d, want %d", what, res.StatusCode, status)
	}
	if want != "" && !strings.Contains(body, want) {
		t.Fatalf("%s: body does not mention %q:\n%s", what, want, body)
	}
}

// wantRedirect fails unless the response is a 303 to the given location.
func wantRedirect(t *testing.T, what string, res *http.Response, loc string) {
	t.Helper()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != loc {
		t.Fatalf("%s: got %d -> %q, want 303 -> %q", what, res.StatusCode, res.Header.Get("Location"), loc)
	}
}

// newSoftKey makes a software authenticator bound to this IdP's RP.
func (e *env) newSoftKey(credID string) *softKey {
	pk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &softKey{key: pk, id: []byte(credID), rpID: e.srv.rp.ID, origin: e.srv.rp.Origins[0]}
}

// registerKey registers a new software passkey for the signed-in browser's
// user through the account page.
func (b *browser) registerKey(csrf, credID string) *softKey {
	t := b.e.t
	t.Helper()
	k := b.e.newSoftKey(credID)
	st, opts := b.postJSON("/account/passkeys/begin", nil, csrf)
	if st != 200 {
		t.Fatalf("passkey begin %d %v", st, opts)
	}
	st, out := b.postJSON("/account/passkeys/finish", map[string]any{"credential": k.create(opts)}, csrf)
	if st != 200 {
		t.Fatalf("passkey finish %d %v", st, out)
	}
	return k
}

// addPasskey is registerKey returning the stored credential ID.
func (b *browser) addPasskey(csrf, credID string) string {
	b.e.t.Helper()
	b.registerKey(csrf, credID)
	return base64.RawURLEncoding.EncodeToString([]byte(credID))
}

func passkeyIDs(u *store.User) string {
	var ids []string
	for _, p := range u.Passkeys {
		ids = append(ids, p.ID)
	}
	return strings.Join(ids, ",")
}

// ---- account (self-service) ----

func TestAccountPassword(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, csrf := e.signIn("alice", "alice-pass")
	form := func(cur, nw, confirm string) url.Values {
		return url.Values{"csrf": {csrf}, "current": {cur}, "new": {nw}, "confirm": {confirm}}
	}

	// Not signed in.
	res, _ := e.browser().post("/account/password", form("alice-pass", "new-password", "new-password"))
	// Spec: web-ui / Not signed in
	wantStatus(t, "anonymous", res, "", 401, "")
	// Missing and wrong CSRF token.
	noCSRF := form("alice-pass", "new-password", "new-password")
	noCSRF.Del("csrf")
	res, _ = b.post("/account/password", noCSRF)
	wantStatus(t, "missing CSRF", res, "", 403, "")
	noCSRF.Set("csrf", "wrong")
	res, _ = b.post("/account/password", noCSRF)
	// Spec: web-ui / Missing or wrong CSRF token
	wantStatus(t, "wrong CSRF", res, "", 403, "")

	res, body := b.post("/account/password", form("not-it", "new-password", "new-password"))
	// Spec: web-ui / Wrong current password
	wantStatus(t, "wrong current", res, body, 400, "Current password is incorrect")
	res, body = b.post("/account/password", form("alice-pass", "short", "short"))
	// Spec: web-ui / Too short or not matching
	wantStatus(t, "short", res, body, 400, "at least 8 characters")
	res, body = b.post("/account/password", form("alice-pass", "new-password", "other-password"))
	wantStatus(t, "mismatch", res, body, 400, "match")
	if !e.canLogIn("alice", "alice-pass") {
		t.Fatal("password changed by a rejected request")
	}

	res, _ = b.post("/account/password", form("alice-pass", "new-password", "new-password"))
	// Spec: web-ui / Password changed
	wantRedirect(t, "change", res, "/account?msg=password")
	if _, body = b.follow(res, ""); !strings.Contains(body, "Password changed.") {
		t.Fatal("no confirmation shown")
	}
	if e.canLogIn("alice", "alice-pass") {
		t.Fatal("old password still works")
	}
	if !e.canLogIn("alice", "new-password") {
		t.Fatal("new password does not work")
	}

	// The config-managed admin can't change its password here.
	a, acsrf := e.signIn("admin", "admin-pass")
	res, body = a.post("/account/password", url.Values{"csrf": {acsrf}, "current": {"admin-pass"}, "new": {"new-password"}, "confirm": {"new-password"}})
	// Spec: web-ui / Config-managed admin
	wantStatus(t, "managed admin", res, body, 400, "managed in the config file")
	if !e.canLogIn("admin", "admin-pass") {
		t.Fatal("managed admin password changed")
	}
}

func TestAccountTOTP(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, csrf := e.signIn("alice", "alice-pass")

	// Confirming before the setup page was opened just sends you there.
	res, _ := b.post("/account/totp", url.Values{"csrf": {csrf}, "code": {"123456"}})
	// Spec: web-ui / Confirm before setup
	wantRedirect(t, "confirm without setup", res, "/account/totp")

	_, body := b.get("/account/totp")
	secret := match(t, reSecret, body)
	if _, body = b.get("/account/totp"); match(t, reSecret, body) != secret {
		t.Fatal("secret changed on reload")
	}
	code, _ := totp.Code(secret, time.Now())

	res, _ = b.post("/account/totp", url.Values{"code": {code}})
	wantStatus(t, "missing CSRF", res, "", 403, "")
	res, body = b.post("/account/totp", url.Values{"csrf": {csrf}, "code": {"000000"}})
	// Spec: web-ui / Invalid code
	wantStatus(t, "bad code", res, body, 400, "not valid")
	if e.user("alice").TOTPEnabled {
		t.Fatal("TOTP enabled by a rejected request")
	}

	res, _ = b.post("/account/totp", url.Values{"csrf": {csrf}, "code": {code}})
	// Spec: web-ui / Authenticator enabled
	wantRedirect(t, "confirm", res, "/account?msg=totp-on")
	if u := e.user("alice"); !u.TOTPEnabled || u.TOTPSecret != secret {
		t.Fatalf("TOTP not saved: %+v", u)
	}

	// A new login now asks for the code, and the enrollment code can't be replayed.
	b2 := e.browser()
	_, body = b2.follow(b2.get("/account"))
	_, body = b2.follow(b2.password(body, "alice", "alice-pass"))
	if !strings.Contains(body, "authenticator app") {
		t.Fatalf("expected MFA page:\n%s", body)
	}
	res, _ = b2.post("/login/totp", url.Values{"flow": {match(t, reFlow, body)}, "code": {code}})
	// Spec: web-ui / Confirming code replayed at sign-in
	wantStatus(t, "replayed enrollment code", res, "", 401, "")

	// Disable.
	res, _ = b.post("/account/totp/disable", url.Values{})
	wantStatus(t, "disable without CSRF", res, "", 403, "")
	if !e.user("alice").TOTPEnabled {
		t.Fatal("TOTP disabled without CSRF")
	}
	res, _ = b.post("/account/totp/disable", url.Values{"csrf": {csrf}})
	// Spec: web-ui / Authenticator removed
	wantRedirect(t, "disable", res, "/account?msg=totp-off")
	if u := e.user("alice"); u.TOTPEnabled || u.TOTPSecret != "" {
		t.Fatalf("TOTP not removed: %+v", u)
	}
	if !e.canLogIn("alice", "alice-pass") {
		t.Fatal("password-only login fails after removing TOTP")
	}
}

func TestAccountPasskeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, csrf := e.signIn("alice", "alice-pass")

	// Spec: web-ui / Finish without begin, or malformed
	// Finish without begin, and a malformed body.
	if st, out := b.postJSON("/account/passkeys/finish", map[string]any{"credential": map[string]any{}}, csrf); st != 400 || !strings.Contains(out["error"].(string), "No registration in progress") {
		t.Fatalf("finish without begin: %d %v", st, out)
	}
	if st, _ := b.postJSON("/account/passkeys/finish", "not an object", csrf); st != 400 {
		t.Fatalf("malformed finish: %d", st)
	}
	// Spec: web-ui / Failed registration uses up the challenge
	// A registration that fails verification consumes the challenge.
	b.postJSON("/account/passkeys/begin", nil, csrf)
	if st, _ := b.postJSON("/account/passkeys/finish", map[string]any{"credential": map[string]any{"id": "x"}}, csrf); st != 400 {
		t.Fatalf("invalid credential accepted: %d", st)
	}
	if len(e.user("alice").Passkeys) != 0 {
		t.Fatal("invalid credential stored")
	}

	// Spec: web-ui / Passkey added
	id1 := b.addPasskey(csrf, "alice-key-1")
	id2 := b.addPasskey(csrf, "alice-key-2")
	if got := passkeyIDs(e.user("alice")); got != id1+","+id2 {
		t.Fatalf("passkeys %q", got)
	}

	res, _ := b.post("/account/passkeys/"+id1+"/delete", url.Values{})
	wantStatus(t, "delete without CSRF", res, "", 403, "")
	// Another user can't remove alice's passkey.
	a, acsrf := e.signIn("admin", "admin-pass")
	res, _ = a.post("/account/passkeys/"+id1+"/delete", url.Values{"csrf": {acsrf}})
	// Spec: web-ui / Another user's passkey
	wantStatus(t, "other user's delete", res, "", 404, "")
	res, _ = b.post("/account/passkeys/no-such-passkey/delete", url.Values{"csrf": {csrf}})
	wantStatus(t, "delete of a passkey no one has", res, "", 404, "")
	if got := passkeyIDs(e.user("alice")); got != id1+","+id2 || len(e.user("admin").Passkeys) != 0 {
		t.Fatalf("passkeys after refused deletes %q", got)
	}

	res, _ = b.post("/account/passkeys/"+id1+"/delete", url.Values{"csrf": {csrf}})
	// Spec: web-ui / Passkey removed
	wantRedirect(t, "delete", res, "/account?msg=passkey-removed")
	if got := passkeyIDs(e.user("alice")); got != id2 {
		t.Fatalf("passkeys after delete %q", got)
	}
}

// ---- admin: users ----

func TestAdminUsers(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	admin := e.user("admin")
	post := func(path string, f url.Values) (*http.Response, string) {
		f.Set("csrf", csrf)
		return a.post(path, f)
	}

	// Create.
	res, _ := post("/admin/users/new", url.Values{"username": {"carol"}, "password": {"carol-pass"}, "email": {"carol@x.test"}})
	carol := e.user("carol")
	// Spec: web-ui / User created
	wantRedirect(t, "create", res, "/admin/users/"+carol.ID+"?msg=created")
	res, body := post("/admin/users/new", url.Values{"username": {"Carol"}, "password": {"x"}})
	// Spec: web-ui / Duplicate or blank username
	wantStatus(t, "duplicate", res, body, 400, "already exists")
	res, body = post("/admin/users/new", url.Values{"username": {""}, "password": {"x"}})
	wantStatus(t, "no username", res, body, 400, "username is required")
	res, body = post("/admin/users/new", url.Values{"username": {"dave"}, "claims": {"[1,2]"}})
	// Spec: web-ui / Invalid claims or TOTP secret
	wantStatus(t, "bad claims", res, body, 400, "Custom claims must be a JSON object")
	res, body = post("/admin/users/new", url.Values{"username": {"dave"}, "totp_secret": {"not base32!"}})
	wantStatus(t, "bad TOTP seed", res, body, 400, "")
	if _, err := e.srv.store.UserByUsername("dave"); err == nil {
		t.Fatal("user created by a rejected request")
	}

	// Edit: profile, MFA requirement, fixed TOTP seed, password reset.
	res, _ = post("/admin/users/"+carol.ID, url.Values{"username": {"carol"}, "email": {"c@x.test"}, "name": {"Carol C"},
		"groups": {"ops, eng"}, "claims": {`{"tier":"gold"}`}, "mfa_required": {"on"}, "totp_secret": {bobSeed}, "password": {"carol-new-pass"}})
	// Spec: web-ui / User edited
	wantRedirect(t, "edit", res, "/admin/users/"+carol.ID+"?msg=saved")
	carol = e.user("carol")
	if carol.Email != "c@x.test" || carol.Name != "Carol C" || strings.Join(carol.Groups, ",") != "ops,eng" || carol.Claims["tier"] != "gold" ||
		carol.MFA != store.MFARequired || !carol.TOTPEnabled || carol.TOTPSecret != bobSeed {
		t.Fatalf("edit not applied: %+v", carol)
	}
	if !store.CheckPassword(carol.PasswordHash, "carol-new-pass") || store.CheckPassword(carol.PasswordHash, "carol-pass") {
		t.Fatal("password reset not applied")
	}
	// Renaming onto an existing user is refused.
	res, body = post("/admin/users/"+carol.ID, url.Values{"username": {"alice"}})
	// Spec: web-ui / Duplicate or blank username
	wantStatus(t, "rename onto existing", res, body, 400, "already exists")
	// So is blanking the username.
	res, body = post("/admin/users/"+carol.ID, url.Values{"username": {"  "}, "email": {"blank@x.test"}})
	wantStatus(t, "blank username", res, body, 400, "username is required")
	if u, _ := e.srv.store.User(carol.ID); u.Username != "carol" || u.Email != "c@x.test" {
		t.Fatalf("blank username edit applied: %+v", u)
	}
	res, body = post("/admin/users/nope", url.Values{"username": {"x"}})
	// Spec: web-ui / Unknown user
	wantStatus(t, "edit unknown", res, body, 400, "")
	res, _ = a.get("/admin/users/nope")
	wantStatus(t, "view unknown", res, "", 404, "")

	// The config-managed admin: profile is editable, identity and password are not.
	res, body = post("/admin/users/"+admin.ID, url.Values{"username": {"root"}, "password": {"hacked-pass"}})
	// Spec: web-ui / Password change refused
	wantStatus(t, "managed password", res, body, 400, "set in the config file")
	res, _ = post("/admin/users/"+admin.ID, url.Values{"username": {"root"}, "email": {"new@x.test"}, "disabled": {"on"}})
	// Spec: web-ui / Profile edited
	wantRedirect(t, "managed profile", res, "/admin/users/"+admin.ID+"?msg=saved")
	if u := e.user("admin"); u.Email != "new@x.test" || !u.Admin || u.Disabled || !store.CheckPassword(u.PasswordHash, "admin-pass") {
		t.Fatalf("managed admin changed: %+v", u)
	}

	// Reset MFA clears TOTP and passkeys.
	al, alcsrf := e.signIn("alice", "alice-pass")
	al.addPasskey(alcsrf, "alice-key-1")
	pk2 := al.addPasskey(alcsrf, "alice-key-2")
	alice := e.user("alice")
	res, _ = a.post("/admin/users/"+alice.ID+"/passkeys/"+alice.Passkeys[0].ID+"/delete", url.Values{})
	wantStatus(t, "passkey delete without CSRF", res, "", 403, "")
	res, _ = post("/admin/users/"+alice.ID+"/passkeys/"+alice.Passkeys[0].ID+"/delete", url.Values{})
	// Spec: web-ui / Passkey removed by an administrator
	wantRedirect(t, "passkey delete", res, "/admin/users/"+alice.ID+"?msg=passkey-removed")
	if got := passkeyIDs(e.user("alice")); got != pk2 {
		t.Fatalf("passkeys after admin delete %q", got)
	}
	// Spec: web-ui / Passkey or user that does not exist
	for what, path := range map[string]string{
		"passkey already removed": "/admin/users/" + alice.ID + "/passkeys/" + alice.Passkeys[0].ID + "/delete",
		"passkey no one has":      "/admin/users/" + alice.ID + "/passkeys/no-such-passkey/delete",
		"unknown user":            "/admin/users/no-such-user/passkeys/" + pk2 + "/delete",
	} {
		res, _ = post(path, url.Values{})
		wantStatus(t, what, res, "", 404, "")
	}
	if got := passkeyIDs(e.user("alice")); got != pk2 {
		t.Fatalf("passkeys after refused admin deletes %q", got)
	}
	res, _ = a.post("/admin/users/"+carol.ID+"/reset-mfa", url.Values{})
	wantStatus(t, "reset without CSRF", res, "", 403, "")
	res, _ = post("/admin/users/"+alice.ID+"/reset-mfa", url.Values{})
	// Spec: web-ui / MFA reset
	wantRedirect(t, "reset alice", res, "/admin/users/"+alice.ID+"?msg=mfa-reset")
	res, _ = post("/admin/users/"+carol.ID+"/reset-mfa", url.Values{})
	wantRedirect(t, "reset carol", res, "/admin/users/"+carol.ID+"?msg=mfa-reset")
	if u := e.user("alice"); len(u.Passkeys) != 0 {
		t.Fatalf("alice passkeys not reset: %+v", u.Passkeys)
	}
	if u := e.user("carol"); u.TOTPEnabled || u.TOTPSecret != "" || u.MFA != store.MFARequired {
		t.Fatalf("carol TOTP not reset: %+v", u)
	}
	res, body = post("/admin/users/nope/reset-mfa", url.Values{})
	// Spec: web-ui / Reset for an unknown user
	wantStatus(t, "reset unknown", res, body, 400, "")

	// Disabling blocks login.
	res, _ = post("/admin/users/"+carol.ID, url.Values{"username": {"carol"}, "disabled": {"on"}})
	// Spec: web-ui / Disabled user
	wantRedirect(t, "disable", res, "/admin/users/"+carol.ID+"?msg=saved")
	if !e.user("carol").Disabled || e.canLogIn("carol", "carol-new-pass") {
		t.Fatal("disabled user can log in")
	}

	// A non-admin can't use any of this, even with their own valid CSRF token.
	for _, p := range []string{"/admin/users/new", "/admin/users/" + carol.ID, "/admin/users/" + carol.ID + "/delete", "/admin/users/" + carol.ID + "/reset-mfa"} {
		res, _ = al.post(p, url.Values{"csrf": {alcsrf}, "username": {"mallory"}, "password": {"mallory-pass"}, "admin": {"on"}})
		// Spec: web-ui / Non-admin
		wantStatus(t, "non-admin "+p, res, "", 403, "")
	}
	if _, err := e.srv.store.UserByUsername("mallory"); err == nil || e.user("carol").Username != "carol" {
		t.Fatal("non-admin changed users")
	}

	// Delete.
	res, _ = a.post("/admin/users/"+alice.ID+"/delete", url.Values{})
	// Spec: web-ui / Missing CSRF token (admin)
	wantStatus(t, "delete without CSRF", res, "", 403, "")
	res, body = post("/admin/users/"+admin.ID+"/delete", url.Values{})
	// Spec: web-ui / Deleting yourself or an unknown user
	wantStatus(t, "delete self", res, body, 400, "your own account")
	res, body = post("/admin/users/nope/delete", url.Values{})
	wantStatus(t, "delete unknown", res, body, 400, "")
	if !al.signedIn() {
		t.Fatal("alice lost her session early")
	}
	res, _ = post("/admin/users/"+alice.ID+"/delete", url.Values{})
	// Spec: web-ui / User deleted
	wantRedirect(t, "delete", res, "/admin/users?msg=deleted")
	if _, err := e.srv.store.UserByUsername("alice"); err == nil {
		t.Fatal("alice not deleted")
	}
	if al.signedIn() {
		t.Fatal("deleted user's session still valid")
	}
	if e.canLogIn("alice", "alice-pass") {
		t.Fatal("deleted user can log in")
	}
}

// A second (non-managed) admin can't demote themselves or delete the
// config-managed admin.
func TestAdminSecondAdminLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	res, _ := a.post("/admin/users/new", url.Values{"csrf": {csrf}, "username": {"carol"}, "password": {"carol-pass"}, "admin": {"on"}})
	wantStatus(t, "create admin", res, "", 303, "")
	carol, admin := e.user("carol"), e.user("admin")
	if !carol.Admin {
		t.Fatal("carol is not an admin")
	}

	c, ccsrf := e.signIn("carol", "carol-pass")
	res, body := c.post("/admin/users/"+carol.ID, url.Values{"csrf": {ccsrf}, "username": {"carol"}})
	// Spec: web-ui / Removing your own admin right
	wantStatus(t, "self demotion", res, body, 400, "your own admin access")
	if !e.user("carol").Admin {
		t.Fatal("carol demoted herself")
	}
	res, body = c.post("/admin/users/"+admin.ID+"/delete", url.Values{"csrf": {ccsrf}})
	// Spec: web-ui / Delete refused
	wantStatus(t, "delete managed admin", res, body, 400, "cannot be deleted")
	if _, err := e.srv.store.User(admin.ID); err != nil {
		t.Fatal("managed admin deleted")
	}
	// The managed admin can demote carol; her session then loses admin access.
	res, _ = a.post("/admin/users/"+carol.ID, url.Values{"csrf": {csrf}, "username": {"carol"}})
	wantStatus(t, "demote carol", res, "", 303, "")
	res, _ = c.get("/admin/users")
	// Spec: web-ui / Admin right removed during a session
	wantStatus(t, "demoted admin", res, "", 403, "")
}

// ---- admin: OIDC clients ----

func TestAdminClients(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	post := func(path string, f url.Values) (*http.Response, string) {
		f.Set("csrf", csrf)
		return a.post(path, f)
	}
	clientCreds := func(id, secret string) int {
		st, _ := e.token(url.Values{"grant_type": {"client_credentials"}}, id, secret)
		return st
	}

	// Create a confidential client: a secret is generated.
	res, _ := post("/admin/clients/new", url.Values{"client_id": {"new-app"}, "name": {"New app"},
		"redirect_uris": {"http://new.test/cb\nhttp://new.test/cb2"}, "post_logout_redirect_uris": {"http://new.test/"}, "mfa": {"required"}})
	// Spec: web-ui / Confidential client created
	wantRedirect(t, "create", res, "/admin/clients/new-app?msg=created")
	c, err := e.srv.store.Client("new-app")
	if err != nil || c.Secret == "" || c.Public || len(c.RedirectURIs) != 2 || c.MFA != store.MFARequired || c.Name != "New app" {
		t.Fatalf("created client %+v %v", c, err)
	}
	if st := clientCreds("new-app", c.Secret); st != 200 {
		t.Fatalf("new client can't get a token: %d", st)
	}
	_, body := a.get("/admin/clients/new-app")
	if !strings.Contains(body, c.Secret) {
		t.Fatal("client page does not show the secret")
	}

	res, body = post("/admin/clients/new", url.Values{"client_id": {"new-app"}, "redirect_uris": {"http://x.test/cb"}})
	wantStatus(t, "duplicate", res, body, 400, "already exists")
	res, body = post("/admin/clients/new", url.Values{"client_id": {""}, "redirect_uris": {"http://x.test/cb"}})
	// Spec: web-ui / Invalid client
	wantStatus(t, "no client_id", res, body, 400, "client_id is required")
	res, body = post("/admin/clients/new", url.Values{"client_id": {"c2"}})
	wantStatus(t, "no redirect URI", res, body, 400, "At least one redirect URI")
	res, body = post("/admin/clients/new", url.Values{"client_id": {"c2"}, "redirect_uris": {"not-absolute"}})
	wantStatus(t, "relative redirect URI", res, body, 400, "not a valid absolute URI")
	res, body = post("/admin/clients/new", url.Values{"client_id": {"c2"}, "redirect_uris": {"http://x.test/cb#frag"}})
	wantStatus(t, "fragment in redirect URI", res, body, 400, "not a valid absolute URI")
	res, body = post("/admin/clients/new", url.Values{"client_id": {"c2"}, "redirect_uris": {"http://x.test/cb"}, "post_logout_redirect_uris": {"nope"}})
	wantStatus(t, "bad post-logout URI", res, body, 400, "not a valid absolute URI")
	if _, err := e.srv.store.Client("c2"); err == nil {
		t.Fatal("client created by a rejected request")
	}
	res, _ = post("/admin/clients/nope", url.Values{"redirect_uris": {"http://x.test/cb"}})
	// Spec: web-ui / Unknown client
	wantStatus(t, "edit unknown", res, "", 404, "")
	res, _ = a.get("/admin/clients/nope")
	wantStatus(t, "view unknown", res, "", 404, "")

	// Editing keeps the ID and secret, whatever the form says.
	res, _ = post("/admin/clients/new-app", url.Values{"client_id": {"renamed"}, "redirect_uris": {"http://new.test/cb"}, "mfa": {"none"}})
	// Spec: web-ui / Client edited
	wantRedirect(t, "edit", res, "/admin/clients/new-app?msg=saved")
	c2, _ := e.srv.store.Client("new-app")
	if c2.Secret != c.Secret || len(c2.RedirectURIs) != 1 || c2.MFA != store.MFANone {
		t.Fatalf("edited client %+v", c2)
	}
	if _, err := e.srv.store.Client("renamed"); err == nil {
		t.Fatal("client ID changed by edit")
	}

	// Rotate the secret.
	res, _ = a.post("/admin/clients/new-app/rotate", url.Values{})
	wantStatus(t, "rotate without CSRF", res, "", 403, "")
	if c3, _ := e.srv.store.Client("new-app"); c3.Secret != c.Secret {
		t.Fatal("secret rotated without CSRF")
	}
	res, _ = post("/admin/clients/new-app/rotate", url.Values{})
	// Spec: web-ui / Secret rotated
	wantRedirect(t, "rotate", res, "/admin/clients/new-app?msg=rotated")
	c3, _ := e.srv.store.Client("new-app")
	if c3.Secret == "" || c3.Secret == c.Secret {
		t.Fatal("secret not rotated")
	}
	if st := clientCreds("new-app", c.Secret); st != 401 {
		t.Fatalf("old secret still accepted: %d", st)
	}
	if st := clientCreds("new-app", c3.Secret); st != 200 {
		t.Fatalf("new secret rejected: %d", st)
	}
	res, body = post("/admin/clients/spa/rotate", url.Values{})
	// Spec: web-ui / Rotation not possible
	wantStatus(t, "rotate public client", res, body, 400, "Only confidential clients")
	res, body = post("/admin/clients/nope/rotate", url.Values{})
	wantStatus(t, "rotate unknown", res, body, 400, "")

	// Switching to public drops the secret.
	res, _ = post("/admin/clients/new-app", url.Values{"redirect_uris": {"http://new.test/cb"}, "public": {"on"}})
	// Spec: web-ui / Switched to public
	wantRedirect(t, "make public", res, "/admin/clients/new-app?msg=saved")
	if c4, _ := e.srv.store.Client("new-app"); !c4.Public || c4.Secret != "" {
		t.Fatalf("public client %+v", c4)
	}
	if st := clientCreds("new-app", c3.Secret); st == 200 {
		t.Fatal("public client's old secret still gets tokens")
	}

	// Delete.
	res, _ = a.post("/admin/clients/new-app/delete", url.Values{})
	wantStatus(t, "delete without CSRF", res, "", 403, "")
	if _, err := e.srv.store.Client("new-app"); err != nil {
		t.Fatal("client deleted without CSRF")
	}
	res, _ = post("/admin/clients/new-app/delete", url.Values{})
	// Spec: web-ui / Client deleted
	wantRedirect(t, "delete", res, "/admin/clients?msg=deleted")
	if _, err := e.srv.store.Client("new-app"); err == nil {
		t.Fatal("client not deleted")
	}
	// Spec: web-ui / Unknown client
	before := len(e.srv.store.Clients())
	for _, id := range []string{"new-app", "no-such-client"} {
		res, _ = post("/admin/clients/"+id+"/delete", url.Values{})
		wantStatus(t, "delete of unknown client "+id, res, "", 404, "")
	}
	if len(e.srv.store.Clients()) != before {
		t.Fatal("deleting an unknown client changed the clients")
	}
	res, _ = a.get("/authorize?client_id=new-app&response_type=code&scope=openid&redirect_uri=" + url.QueryEscape("http://new.test/cb"))
	if res.StatusCode != 400 {
		t.Fatalf("deleted client still accepted at /authorize: %d", res.StatusCode)
	}

	// Non-admins are refused.
	al, alcsrf := e.signIn("alice", "alice-pass")
	for _, p := range []string{"/admin/clients/new", "/admin/clients/web", "/admin/clients/web/rotate", "/admin/clients/web/delete"} {
		res, _ = al.post(p, url.Values{"csrf": {alcsrf}, "client_id": {"evil"}, "redirect_uris": {"http://evil.test/cb"}})
		wantStatus(t, "non-admin "+p, res, "", 403, "")
	}
	if w, err := e.srv.store.Client("web"); err != nil || w.Secret != "web-secret" || w.RedirectURIs[0] != "http://app.test/cb" {
		t.Fatalf("non-admin changed a client: %+v %v", w, err)
	}
}

// ---- admin: SAML service providers ----

func TestAdminServiceProviders(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	post := func(path string, f url.Values) (*http.Response, string) {
		f.Set("csrf", csrf)
		return a.post(path, f)
	}
	_, certPEM := spKeyPair(t)
	const entity = "http://new-sp.test/metadata"

	// Create from the form.
	res, _ := post("/admin/sps/new", url.Values{"entity_id": {entity}, "name": {"New SP"},
		"acs_urls": {"http://new-sp.test/acs\nhttp://new-sp.test/acs2"}, "nameid_format": {"persistent"}, "mfa": {"required"},
		"sign_response": {"on"}, "certificate": {certPEM}, "require_signed_requests": {"on"},
		"slo_url": {"http://new-sp.test/slo"}, "slo_binding": {"post"},
		"encrypt_assertions": {"on"}, "encryption_method": {"aes128-cbc"}, "key_transport": {"rsa-oaep"}, "fault": {"expired"}})
	// Spec: web-ui / Service provider created
	wantRedirect(t, "create", res, "/admin/sps/"+store.SPKey(entity)+"?msg=created")
	sp, err := e.srv.store.SP(entity)
	if err != nil {
		t.Fatal(err)
	}
	if sp.Name != "New SP" || len(sp.ACSURLs) != 2 || sp.MFA != store.MFARequired || !sp.SignResponse || !sp.RequireSignedRequests ||
		sp.SLOURL != "http://new-sp.test/slo" || !sp.EncryptAssertions || sp.Fault != "expired" || strings.TrimSpace(sp.Certificate) != strings.TrimSpace(certPEM) {
		t.Fatalf("created SP %+v", sp)
	}
	if enc, err := spEncryption(sp); err != nil || enc == nil {
		t.Fatalf("stored SP has unusable encryption settings: %v", err)
	}
	if res, _ := a.get("/admin/sps/" + sp.Key()); res.StatusCode != 200 {
		t.Fatalf("SP page %d", res.StatusCode)
	}

	// Validation.
	bad := func(what, want string, f url.Values) {
		t.Helper()
		if f.Get("entity_id") == "" && f.Get("metadata") == "" {
			f.Set("entity_id", "http://bad.test/metadata")
		}
		res, body := post("/admin/sps/new", f)
		// Spec: web-ui / Invalid service provider
		// Spec: web-ui / Invalid metadata
		wantStatus(t, what, res, body, 400, want)
	}
	bad("duplicate", "already exists", url.Values{"entity_id": {entity}, "acs_urls": {"http://x.test/acs"}})
	bad("no ACS", "At least one Assertion Consumer Service URL", url.Values{})
	bad("bad certificate", "Certificate:", url.Values{"acs_urls": {"http://x.test/acs"}, "certificate": {"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"}})
	bad("bad encryption certificate", "Encryption certificate:", url.Values{"acs_urls": {"http://x.test/acs"}, "encryption_certificate": {"garbage"}})
	bad("encryption without certificate", "no encryption certificate", url.Values{"acs_urls": {"http://x.test/acs"}, "encrypt_assertions": {"on"}})
	bad("relative SLO URL", "Single Logout URL must be an absolute URL", url.Values{"acs_urls": {"http://x.test/acs"}, "slo_url": {"/slo"}})
	bad("metadata with DTD", "DTDs are not allowed", url.Values{"metadata": {`<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><EntityDescriptor/>`}})
	bad("metadata not XML", "invalid metadata", url.Values{"metadata": {"this is not xml <"}})
	bad("metadata without SP", "no entityID or SPSSODescriptor", url.Values{"metadata": {`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="http://md.test"/>`}})
	res, body := post("/admin/sps/new", url.Values{"entity_id": {""}, "acs_urls": {"http://x.test/acs"}})
	wantStatus(t, "no entity ID", res, body, 400, "entity ID is required")
	if _, err := e.srv.store.SP("http://bad.test/metadata"); err == nil {
		t.Fatal("SP created by a rejected request")
	}

	// Create by pasting metadata.
	block, _ := pem.Decode([]byte(certPEM))
	certB64 := base64.StdEncoding.EncodeToString(block.Bytes)
	_, encPEM := spKeyPair(t)
	encBlock, _ := pem.Decode([]byte(encPEM))
	md := `<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="http://md-sp.test/metadata">
  <md:SPSSODescriptor AuthnRequestsSigned="true" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + certB64 + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + base64.StdEncoding.EncodeToString(encBlock.Bytes) + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="http://md-sp.test/slo-post"/>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://md-sp.test/slo"/>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact" Location="http://md-sp.test/artifact" index="0"/>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="http://md-sp.test/acs" index="1"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>`
	res, _ = post("/admin/sps/new", url.Values{"metadata": {md}, "name": {"From metadata"}, "mfa": {"optional"}})
	// Spec: web-ui / Created from metadata
	wantRedirect(t, "create from metadata", res, "/admin/sps/"+store.SPKey("http://md-sp.test/metadata")+"?msg=created")
	msp, err := e.srv.store.SP("http://md-sp.test/metadata")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(msp.ACSURLs, ",") != "http://md-sp.test/acs" || !msp.RequireSignedRequests || msp.SLOURL != "http://md-sp.test/slo" ||
		strings.TrimSpace(msp.Certificate) != strings.TrimSpace(certPEM) || strings.TrimSpace(msp.EncryptionCertificate) != strings.TrimSpace(encPEM) ||
		msp.Name != "From metadata" {
		t.Fatalf("SP from metadata %+v", msp)
	}
	if want := normalizeNameIDFormat("persistent"); msp.NameIDFormat != want {
		t.Fatalf("NameID format %q, want %q", msp.NameIDFormat, want)
	}

	// Metadata whose only logout endpoint is HTTP-POST selects the POST binding.
	postOnly := strings.NewReplacer("http://md-sp.test/metadata", "http://post-sp.test/metadata",
		`<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://md-sp.test/slo"/>`, "").Replace(md)
	res, _ = post("/admin/sps/new", url.Values{"metadata": {postOnly}})
	// Spec: web-ui / POST-only logout endpoint
	wantRedirect(t, "create from POST-only metadata", res, "/admin/sps/"+store.SPKey("http://post-sp.test/metadata")+"?msg=created")
	if psp, err := e.srv.store.SP("http://post-sp.test/metadata"); err != nil || psp.SLOURL != "http://md-sp.test/slo-post" || psp.SLOBinding != "post" {
		t.Fatalf("SP from POST-only metadata: %+v %v", psp, err)
	}
	if msp.SLOBinding != "redirect" {
		t.Fatalf("SLO binding from metadata with both endpoints: %q", msp.SLOBinding)
	}

	// Edit, including a change of entity ID.
	const renamed = "http://renamed-sp.test/metadata"
	res, _ = post("/admin/sps/"+sp.Key(), url.Values{"entity_id": {renamed}, "acs_urls": {"http://new-sp.test/acs"}, "mfa": {"none"}})
	// Spec: web-ui / Entity ID changed
	wantRedirect(t, "edit", res, "/admin/sps/"+store.SPKey(renamed)+"?msg=saved")
	if _, err := e.srv.store.SP(entity); err == nil {
		t.Fatal("old entity ID still present after rename")
	}
	rsp, err := e.srv.store.SP(renamed)
	if err != nil || len(rsp.ACSURLs) != 1 || rsp.SignResponse || rsp.EncryptAssertions || rsp.Fault != "" || rsp.MFA != store.MFANone {
		t.Fatalf("renamed SP %+v %v", rsp, err)
	}
	res, body = post("/admin/sps/"+rsp.Key(), url.Values{"entity_id": {"http://sp.test/metadata"}, "acs_urls": {"http://x.test/acs"}})
	wantStatus(t, "rename onto existing", res, body, 400, "already exists")
	res, _ = post("/admin/sps/"+store.SPKey("http://nope.test"), url.Values{"entity_id": {"http://nope.test"}, "acs_urls": {"http://x.test/acs"}})
	wantStatus(t, "edit unknown", res, "", 404, "")
	res, _ = a.get("/admin/sps/!!not-base64!!")
	// Spec: web-ui / Unknown service provider
	wantStatus(t, "view bad key", res, "", 404, "")

	// Delete.
	res, _ = a.post("/admin/sps/"+rsp.Key()+"/delete", url.Values{})
	wantStatus(t, "delete without CSRF", res, "", 403, "")
	if _, err := e.srv.store.SP(renamed); err != nil {
		t.Fatal("SP deleted without CSRF")
	}
	res, _ = post("/admin/sps/"+rsp.Key()+"/delete", url.Values{})
	// Spec: web-ui / Service provider deleted
	wantRedirect(t, "delete", res, "/admin/sps?msg=deleted")
	if _, err := e.srv.store.SP(renamed); err == nil {
		t.Fatal("SP not deleted")
	}
	// Spec: web-ui / Deleting an unknown service provider
	spsBefore := len(e.srv.store.SPs())
	for what, key := range map[string]string{"unknown": store.SPKey("http://nope.test"), "already deleted": rsp.Key(), "undecodable": "!!!"} {
		res, _ = post("/admin/sps/"+key+"/delete", url.Values{})
		wantStatus(t, "delete of "+what+" key", res, "", 404, "")
	}
	if len(e.srv.store.SPs()) != spsBefore {
		t.Fatal("deleting an unknown service provider changed the service providers")
	}

	// Non-admins are refused.
	al, alcsrf := e.signIn("alice", "alice-pass")
	seeded := store.SPKey("http://sp.test/metadata")
	for _, p := range []string{"/admin/sps/new", "/admin/sps/" + seeded, "/admin/sps/" + seeded + "/delete"} {
		res, _ = al.post(p, url.Values{"csrf": {alcsrf}, "entity_id": {"http://evil.test"}, "acs_urls": {"http://evil.test/acs"}})
		wantStatus(t, "non-admin "+p, res, "", 403, "")
	}
	if s, err := e.srv.store.SP("http://sp.test/metadata"); err != nil || s.ACSURLs[0] != "http://sp.test/acs" {
		t.Fatalf("non-admin changed an SP: %+v %v", s, err)
	}
	if _, err := e.srv.store.SP("http://evil.test"); err == nil {
		t.Fatal("non-admin created an SP")
	}
}

// ---- admin: sessions ----

func TestAdminSessionRevoke(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	al, alcsrf := e.signIn("alice", "alice-pass")
	alice, admin := e.user("alice"), e.user("admin")
	handles := map[string]string{}
	e.srv.sessions.each(func(_ string, x *Session) { handles[x.UserID] = x.Handle })
	aliceRevoke := "/admin/sessions/" + handles[alice.ID] + "/revoke"

	// Spec: web-ui / Session list
	// The list offers to revoke alice's session but not the admin's own.
	_, body := a.get("/admin/sessions")
	if !strings.Contains(body, aliceRevoke) || strings.Contains(body, "/admin/sessions/"+handles[admin.ID]+"/revoke") {
		t.Fatalf("session list:\n%s", body)
	}

	res, _ := a.post(aliceRevoke, url.Values{})
	wantStatus(t, "revoke without CSRF", res, "", 403, "")
	res, _ = al.post("/admin/sessions/"+handles[admin.ID]+"/revoke", url.Values{"csrf": {alcsrf}})
	wantStatus(t, "non-admin revoke", res, "", 403, "")
	if !al.signedIn() || !a.signedIn() {
		t.Fatal("session revoked by a rejected request")
	}

	res, _ = a.post("/admin/sessions/no-such-handle/revoke", url.Values{"csrf": {csrf}})
	// Spec: web-ui / Unknown handle
	wantStatus(t, "revoke unknown", res, "", 404, "")
	if !al.signedIn() || !a.signedIn() {
		t.Fatal("unknown handle revoked a session")
	}

	res, _ = a.post(aliceRevoke, url.Values{"csrf": {csrf}})
	// Spec: web-ui / Session revoked
	wantRedirect(t, "revoke", res, "/admin/sessions?msg=revoked")
	if al.signedIn() {
		t.Fatal("revoked session still valid")
	}
	if !a.signedIn() {
		t.Fatal("admin lost their own session")
	}
	// Spec: web-ui / Unknown handle
	res, _ = a.post(aliceRevoke, url.Values{"csrf": {csrf}})
	wantStatus(t, "revoke of a session that has already ended", res, "", 404, "")
	// A revoked session's CSRF token is useless.
	res, _ = al.post("/account/password", url.Values{"csrf": {alcsrf}, "current": {"alice-pass"}, "new": {"new-password"}, "confirm": {"new-password"}})
	wantStatus(t, "post with revoked session", res, "", 401, "")
}
