package server

import (
	"net/url"
	"testing"
)

// A password change ends the user's other sessions (openspec change
// password-change-sessions).

// Spec: sessions-and-logout / The user changes the password
func TestPasswordChangeEndsOtherSessions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	other, _ := e.signIn("alice", "alice-pass")
	b, csrf := e.signIn("alice", "alice-pass")
	bob := e.bobSession()
	res, _ := b.post("/account/password", url.Values{"csrf": {csrf}, "current": {"alice-pass"}, "new": {"new-password"}, "confirm": {"new-password"}})
	wantRedirect(t, "password change", res, "/account?msg=password")
	if !b.signedIn() {
		t.Fatal("the browser that changed the password was signed out")
	}
	if other.signedIn() {
		t.Fatal("another session of the user survived the password change")
	}
	if !bob.signedIn() {
		t.Fatal("another user's session ended")
	}
}

// Spec: sessions-and-logout / An administrator sets the password
func TestAdminPasswordEndsSessions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")
	a, csrf := e.signIn("admin", "admin-pass")
	alice := e.user("alice")
	res, _ := a.post("/admin/users/"+alice.ID, url.Values{"csrf": {csrf}, "username": {"alice"}, "email": {alice.Email}, "name": {alice.Name},
		"groups": {"eng"}, "claims": {`{"dept": "R&D"}`}, "password": {"admin-set-pass"}})
	wantRedirect(t, "admin save", res, "/admin/users/"+alice.ID+"?msg=saved")
	if b.signedIn() {
		t.Fatal("the user's session survived the administrator's password change")
	}
	if !a.signedIn() {
		t.Fatal("the administrator was signed out")
	}
	// Saving without a password ends nothing.
	b, _ = e.signIn("alice", "admin-set-pass")
	res, _ = a.post("/admin/users/"+alice.ID, url.Values{"csrf": {csrf}, "username": {"alice"}, "email": {alice.Email}, "name": {"Alice L"},
		"groups": {"eng"}, "claims": {`{"dept": "R&D"}`}})
	wantRedirect(t, "admin save without a password", res, "/admin/users/"+alice.ID+"?msg=saved")
	if !b.signedIn() {
		t.Fatal("a save without a password ended the session")
	}
}

// Spec: sessions-and-logout / The test API sets the password
func TestTestAPIPasswordEndsSessions(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	b, _ := e.signIn("alice", "alice-pass")
	e.testUserPatch("alice", `{"password": "api-set-pass"}`)
	if b.signedIn() {
		t.Fatal("the user's session survived the test API's password change")
	}
}

// Spec: sessions-and-logout / The configuration changes the password
func TestStartPasswordChangeEndsSessions(t *testing.T) {
	t.Parallel()
	e, _ := persistEnv(t, withOverwrite)
	e.signIn("alice", "alice-pass")
	e.bobSession()
	e.mustRestart(setUserPassword("alice", "file-set-pass"))
	if n := e.liveSessions("alice"); n != 0 {
		t.Fatalf("%d sessions of alice after a start that changed her password", n)
	}
	if n := e.liveSessions("bob"); n != 1 {
		t.Fatalf("bob has %d sessions after the start, want 1", n)
	}
}
