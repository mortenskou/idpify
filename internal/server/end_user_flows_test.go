package server

import (
	"net/url"
	"testing"
)

// Changing a user's password, revoking all of their sessions, resetting
// their second factors or disabling them ends their unfinished sign-ins
// (openspec change end-user-flows).

// bobHalfway starts a sign-in of bob that has proved the password and
// waits for the second factor; it returns the browser and the flow ID.
func (e *env) bobHalfway() (*browser, string) {
	e.t.Helper()
	b := e.browser()
	_, body := b.follow(b.get("/account"))
	_, body = b.follow(b.password(body, "bob", "bob-pass"))
	return b, match(e.t, reFlow, body)
}

// Spec: sign-in / Unfinished sign-ins end with the user's credentials
func TestUnfinishedSignInEnds(t *testing.T) {
	t.Parallel()
	for name, act := range map[string]func(e *env){
		"password change on the account page": func(e *env) {
			b := e.bobSession()
			csrf := match(t, reCSRF, func() string { _, body := b.get("/account"); return body }())
			res, _ := b.post("/account/password", url.Values{"csrf": {csrf}, "current": {"bob-pass"}, "new": {"new-password"}, "confirm": {"new-password"}})
			wantRedirect(t, "password change", res, "/account?msg=password")
		},
		"password set by the test API": func(e *env) {
			if st, body := e.testAPICall("PATCH", "/test/users/bob", apiKey, `{"password": "new-password"}`); st != 200 {
				t.Fatalf("test API: %d %s", st, body)
			}
		},
		"all sessions revoked": func(e *env) {
			if st, body := e.testAPI("/test/users/bob/revoke-sessions", apiKey, ""); st != 200 {
				t.Fatalf("revoke: %d %s", st, body)
			}
		},
		"user disabled and enabled again": func(e *env) {
			for _, body := range []string{`{"disabled": true}`, `{"disabled": false}`} {
				if st, out := e.testAPICall("PATCH", "/test/users/bob", apiKey, body); st != 200 {
					t.Fatalf("test API %s: %d %s", body, st, out)
				}
			}
		},
		"second factors reset": func(e *env) {
			a, csrf := e.signIn("admin", "admin-pass")
			res, _ := a.post("/admin/users/"+e.user("bob").ID+"/reset-mfa", url.Values{"csrf": {csrf}})
			wantRedirect(t, "reset", res, "/admin/users/"+e.user("bob").ID+"?msg=mfa-reset")
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnvCfg(t, withAPI)
			_, id := e.bobHalfway()
			act(e)
			if _, ok := e.srv.flows.get(id); ok {
				t.Fatal("the unfinished sign-in survived")
			}
		})
	}
	// Another user's sign-in is kept.
	e := newEnvCfg(t, withAPI)
	_, id := e.bobHalfway()
	if st, body := e.testAPI("/test/users/alice/revoke-sessions", apiKey, ""); st != 200 {
		t.Fatalf("revoke alice: %d %s", st, body)
	}
	if _, ok := e.srv.flows.get(id); !ok {
		t.Fatal("bob's sign-in ended with alice's sessions")
	}
}
