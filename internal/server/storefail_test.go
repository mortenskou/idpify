package server

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// What the server does while the store file cannot be written (openspec
// change fix-store-failed-writes): a change that fails leaves nothing behind,
// and a second factor whose use cannot be recorded is not accepted.

// onDiskEnv starts a server with on-disk storage and returns a func that
// makes every store write fail until the func it returns is called.
func onDiskEnv(t *testing.T) (*env, func() (unblock func())) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	e := newEnvCfg(t, func(c *config.Config) { c.InMemory, c.DataDir = false, dir })
	tmp := filepath.Join(dir, "store.json.tmp")
	return e, func() func() {
		t.Helper()
		// A directory where the temporary file goes makes the write fail.
		if err := os.Mkdir(tmp, 0o700); err != nil {
			t.Fatal(err)
		}
		return func() {
			t.Helper()
			if err := os.Remove(tmp); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Spec: operation / Admin UI reports a failed save
func TestAdminUIReportsFailedSave(t *testing.T) {
	t.Parallel()
	e, block := onDiskEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	form := url.Values{"csrf": {csrf}, "username": {"carol"}, "password": {"carol-pass"}}

	unblock := block()
	res, body := a.post("/admin/users/new", form)
	wantStatus(t, "create while the store cannot be written", res, body, 400, "store.json.tmp")
	if _, body = a.get("/admin/users"); strings.Contains(body, "carol") {
		t.Fatal("user whose creation failed is in the user list")
	}
	if e.canLogIn("carol", "carol-pass") {
		t.Fatal("user whose creation failed can sign in")
	}
	// The same for an edit and a delete of an existing user.
	alice := e.user("alice")
	res, _ = a.post("/admin/users/"+alice.ID, url.Values{"csrf": {csrf}, "username": {"alice"}, "disabled": {"on"}})
	if res.StatusCode != 400 || e.user("alice").Disabled || !e.canLogIn("alice", "alice-pass") {
		t.Fatalf("failed disable: status %d, disabled=%v", res.StatusCode, e.user("alice").Disabled)
	}
	res, _ = a.post("/admin/users/"+alice.ID+"/delete", url.Values{"csrf": {csrf}})
	if res.StatusCode != 400 || e.user("alice").ID != alice.ID {
		t.Fatalf("failed delete: status %d", res.StatusCode)
	}

	unblock()
	res, _ = a.post("/admin/users/new", form)
	wantRedirect(t, "create once the store can be written", res, "/admin/users/"+e.user("carol").ID+"?msg=created")
	if !e.canLogIn("carol", "carol-pass") {
		t.Fatal("user created after recovery cannot sign in")
	}
}

// Spec: sign-in / Use cannot be recorded (TOTP)
func TestTOTPNotAcceptedWhenUseCannotBeRecorded(t *testing.T) {
	t.Parallel()
	e, block := onDiskEnv(t)
	password := func(b *browser, flow string) {
		t.Helper()
		res, _ := b.post("/login", url.Values{"flow": {flow}, "username": {"bob"}, "password": {"bob-pass"}})
		wantRedirect(t, "bob's password", res, "/login/mfa")
	}
	b, flow := e.startLogin("/account")
	password(b, flow)
	code := bobCode()
	stepBefore := e.user("bob").TOTPLastStep

	unblock := block()
	res, body := b.post("/login/totp", url.Values{"flow": {flow}, "code": {code}})
	wantStatus(t, "valid code while the store cannot be written", res, body, 500, "")
	if b.holdsSession() {
		t.Fatal("signed in although the code's use could not be recorded")
	}
	if e.user("bob").TOTPLastStep != stepBefore {
		t.Fatal("time step recorded in memory although it could not be saved")
	}

	// Nothing was used up: the same code works once the store can be written,
	// and then cannot be used again.
	unblock()
	res, _ = b.follow(b.post("/login/totp", url.Values{"flow": {flow}, "code": {code}}))
	if res.StatusCode != 200 || !b.holdsSession() {
		t.Fatalf("same code after recovery: %d", res.StatusCode)
	}
	b2, flow2 := e.startLogin("/account")
	password(b2, flow2)
	res, _ = b2.post("/login/totp", url.Values{"flow": {flow2}, "code": {code}})
	// Spec: sign-in / Use recorded (TOTP)
	wantStatus(t, "code replayed after it was recorded", res, "", 401, "")
}

// Spec: sign-in / Use cannot be recorded (passkey)
func TestPasskeyNotAcceptedWhenUseCannotBeRecorded(t *testing.T) {
	t.Parallel()
	e, block := onDiskEnv(t)
	a, csrf := e.signIn("alice", "alice-pass")
	k := a.registerKey(csrf, "alice-key")
	finish := func(b *browser, flow string) (int, map[string]any) {
		t.Helper()
		st, opts := b.postJSON("/login/passkey/begin", map[string]string{"flow": flow}, "")
		if st != 200 {
			t.Fatalf("passkey begin: %d %v", st, opts)
		}
		return b.postJSON("/login/passkey/finish", map[string]any{"flow": flow, "credential": k.get(opts)}, "")
	}

	b, flow := e.startLogin("/account")
	countBefore := e.user("alice").Passkeys[0].SignCount
	unblock := block()
	st, out := finish(b, flow)
	if st != 401 || out["error"] == nil || out["redirect"] != nil {
		t.Fatalf("passkey sign-in while the store cannot be written: %d %v", st, out)
	}
	if b.holdsSession() {
		t.Fatal("signed in although the passkey's use could not be recorded")
	}
	if got := e.user("alice").Passkeys[0].SignCount; got != countBefore {
		t.Fatalf("signature counter %d recorded in memory although it could not be saved (was %d)", got, countBefore)
	}

	unblock()
	st, out = finish(b, flow)
	if st != 200 {
		t.Fatalf("passkey sign-in after recovery: %d %v", st, out)
	}
	// Spec: sign-in / Use recorded (passkey)
	if got := e.user("alice").Passkeys[0].SignCount; got != k.count {
		t.Fatalf("stored signature counter %d, want %d", got, k.count)
	}
}

// Spec: operation / Account action that cannot be saved
func TestAccountActionNotReportedDoneWhenNotSaved(t *testing.T) {
	t.Parallel()
	e, block := onDiskEnv(t)
	b, csrf := e.signIn("alice", "alice-pass")
	// The passkey first: registering it gives the session a second factor,
	// which changing the authenticator afterwards needs.
	id := b.addPasskey(csrf, "alice-key")
	e.enableTOTP("alice")

	unblock := block()
	res, body := b.post("/account/totp/disable", url.Values{"csrf": {csrf}})
	wantStatus(t, "authenticator off while the store cannot be written", res, body, 500, "")
	res, body = b.post("/account/passkeys/"+id+"/delete", url.Values{"csrf": {csrf}})
	wantStatus(t, "passkey removal while the store cannot be written", res, body, 500, "")
	if u := e.user("alice"); !u.TOTPEnabled || passkeyIDs(u) != id {
		t.Fatalf("changed although nothing could be saved: totp=%v passkeys=%q", u.TOTPEnabled, passkeyIDs(u))
	}

	unblock()
	res, _ = b.post("/account/totp/disable", url.Values{"csrf": {csrf}})
	// Spec: operation / Action saved
	wantRedirect(t, "authenticator off", res, "/account?msg=totp-off")
	res, _ = b.post("/account/passkeys/"+id+"/delete", url.Values{"csrf": {csrf}})
	wantRedirect(t, "passkey removal", res, "/account?msg=passkey-removed")
	if u := e.user("alice"); u.TOTPEnabled || len(u.Passkeys) != 0 {
		t.Fatalf("not changed after recovery: %+v", u)
	}
}

// Spec: operation / Admin action that cannot be saved
func TestAdminActionNotReportedDoneWhenNotSaved(t *testing.T) {
	t.Parallel()
	e, block := onDiskEnv(t)
	al, alcsrf := e.signIn("alice", "alice-pass")
	pk := al.addPasskey(alcsrf, "alice-key")
	alice := e.user("alice")
	a, csrf := e.signIn("admin", "admin-pass")
	post := func(path string) (*http.Response, string) { return a.post(path, url.Values{"csrf": {csrf}}) }
	clientCreds := func(secret string) int {
		st, _ := e.token(url.Values{"grant_type": {"client_credentials"}}, "web", secret)
		return st
	}
	actions := []struct{ what, path, done string }{
		{"rotate secret", "/admin/clients/web/rotate", "/admin/clients/web?msg=rotated"},
		{"remove passkey", "/admin/users/" + alice.ID + "/passkeys/" + pk + "/delete", "/admin/users/" + alice.ID + "?msg=passkey-removed"},
		{"delete client", "/admin/clients/spa/delete", "/admin/clients?msg=deleted"},
		{"delete service provider", "/admin/sps/" + store.SPKey(spEntity) + "/delete", "/admin/sps?msg=deleted"},
	}

	unblock := block()
	for _, x := range actions {
		res, body := post(x.path)
		wantStatus(t, x.what+" while the store cannot be written", res, body, 500, "")
	}
	if _, err := e.srv.store.Client("spa"); err != nil {
		t.Error("client gone although its deletion could not be saved")
	}
	if _, err := e.srv.store.SP(spEntity); err != nil {
		t.Error("service provider gone although its deletion could not be saved")
	}
	if st := clientCreds("web-secret"); st != 200 {
		t.Errorf("old secret after a rotation that could not be saved: %d", st)
	}
	if got := passkeyIDs(e.user("alice")); got != pk {
		t.Errorf("passkeys after a removal that could not be saved: %q", got)
	}

	unblock()
	for _, x := range actions {
		res, _ := post(x.path)
		wantRedirect(t, x.what+" once the store can be written", res, x.done)
	}
	if st := clientCreds("web-secret"); st != 401 {
		t.Errorf("old secret after rotation: %d", st)
	}
}
