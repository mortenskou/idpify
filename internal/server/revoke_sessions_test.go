package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// Revoking all of a user's sessions, and the SOAP logout of a disabled or
// deleted user's sessions (openspec change revoke-user-sessions).

func TestDisableUserSOAPLogout(t *testing.T) {
	t.Parallel()
	t.Run("disabled by an administrator", func(t *testing.T) {
		t.Parallel()
		e := newEnvCfg(t, withAPI)
		front := newSOAPSP(t, "http://front-d.test/metadata") // records anything sent to its front-channel URL
		e.addSAMLSP(front.entity, func(sp *store.ServiceProvider) { sp.SLOURL = front.ts.URL + "/slo" })
		p := newSOAPSP(t, "http://soap-d.test/metadata")
		e.addSOAPSP(p, nil)
		b, idx := e.samlSignIn(front.entity, p.entity)
		// Spec: saml / Disabled user's sessions reach a SOAP provider
		e.adminSetDisabled("alice", true)
		if b.holdsSession() {
			t.Fatal("session still exists")
		}
		if r := p.request(e); r.NameID.Value != "alice@x.test" || len(r.SessionIndexes) != 1 || r.SessionIndexes[0] != idx {
			t.Fatalf("LogoutRequest %+v", r)
		}
		if n := len(front.received()); n != 0 {
			t.Fatalf("front-channel provider contacted %d times", n)
		}
	})
	t.Run("deleted through the test API", func(t *testing.T) {
		t.Parallel()
		e := newEnvCfg(t, withAPI)
		p := newSOAPSP(t, "http://soap-x.test/metadata")
		e.addSOAPSP(p, nil)
		b, idx := e.samlSignIn(p.entity)
		// Spec: saml / Deleted user's sessions reach a SOAP provider
		e.testUserDelete("alice")
		if b.holdsSession() {
			t.Fatal("session still exists")
		}
		if r := p.request(e); r.NameID.Value != "alice@x.test" || len(r.SessionIndexes) != 1 || r.SessionIndexes[0] != idx {
			t.Fatalf("LogoutRequest %+v", r)
		}
	})
	t.Run("unreachable provider", func(t *testing.T) {
		t.Parallel()
		e := newEnvCfg(t, withAPI)
		closed := httptest.NewServer(http.NotFoundHandler())
		closed.Close()
		const entity = "http://soap-down-d.test/metadata"
		e.addSAMLSP(entity, func(sp *store.ServiceProvider) { sp.SLOSOAPURL = closed.URL + "/slo/soap" })
		b, _ := e.samlSignIn(entity)
		// Spec: saml / Unreachable SOAP provider when disabling
		e.testUserPatch("alice", `{"disabled": true}`)
		if !e.user("alice").Disabled {
			t.Fatal("alice is not disabled")
		}
		if b.holdsSession() {
			t.Fatal("session still exists")
		}
	})
}

// revokeSessions revokes all sessions of user name through the test API and
// returns the decoded answer; it fails the test unless the answer is 200.
func (e *env) revokeSessions(name string) map[string]any {
	e.t.Helper()
	st, out := e.testAPICall("POST", "/test/users/"+name+"/revoke-sessions", apiKey, "")
	if st != 200 {
		e.t.Fatalf("revoke %s's sessions: %d %s", name, st, out)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		e.t.Fatalf("revoke %s's sessions: %v\n%s", name, err, out)
	}
	return m
}

// Spec: oidc / Revoked under each profile
// Spec: oidc / Other users keep their tokens
func TestRevokedSessionsRefreshPerProfile(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		env   func(t *testing.T) *env
		scope string
	}{
		{"none", func(t *testing.T) *env { return newEnvCfg(t, withAPI) }, "openid offline_access"},
		{"entra", func(t *testing.T) *env { return entraRefreshEnv(t, withAPI) }, "openid offline_access"},
		{"okta", func(t *testing.T) *env { return newOkta(t, oktaBlock, nil) }, "openid offline_access"},
		{"auth0", func(t *testing.T) *env { return newAuth0(t, auth0Block, nil) }, "openid offline_access"},
		{"google", func(t *testing.T) *env { return newGoogle(t, googleBlock, nil) }, "openid offline_access"},
		{"cognito", func(t *testing.T) *env { return newCognito(t, nil) }, "openid"},
		{"firebase", func(t *testing.T) *env { return newFirebase(t, firebaseWith(`"toolkit_client": "spa"`), nil) }, "openid offline_access"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := tc.env(t)
			alice, _ := e.testToken("web", "alice", tc.scope)["refresh_token"].(string)
			bob, _ := e.testToken("web", "bob", tc.scope)["refresh_token"].(string)
			if alice == "" || bob == "" {
				t.Fatal("no refresh token")
			}
			e.revokeSessions("alice")
			e.testUserPatch("alice", `{"disabled": true}`)
			e.testUserPatch("alice", `{"disabled": false}`)
			e.wantInvalidGrant("revoked, disabled and enabled again", alice)
			if st, out := e.refreshWith(bob); st != 200 {
				t.Fatalf("bob's refresh: %d %v", st, out)
			}
		})
	}
}

// Spec: oidc / Entra error code
func TestEntraRevokedSessionsRefresh(t *testing.T) {
	t.Parallel()
	e := entraRefreshEnv(t, withAPI)
	_, tok := e.codeFlow(tenantAuthorize, tenantToken, "openid offline_access")
	rt := tok["refresh_token"].(string)
	e.revokeSessions("alice")
	st, out := e.refreshScoped(tenantToken, rt, "", "web", "web-secret")
	wantEntraError(t, "revoked", st, out, "invalid_grant", 50173)
}

// Spec: oidc / Firebase Secure Token path
func TestToolkitRevokedSessionsRefresh(t *testing.T) {
	t.Parallel()
	e := newToolkit(t, "", nil)
	rt := e.signedIn("alice@example.com", "alice-pass")["refreshToken"].(string)
	e.revokeSessions("alice")
	if st, _, out := e.toolkit(secureToken, "grant_type=refresh_token&refresh_token="+rt, nil); st != 400 || toolkitError(out) != "TOKEN_EXPIRED" {
		t.Fatalf("revoked: %d %v", st, out)
	}
}

// wantRecipients fails unless answer's member (backchannel or soap) lists
// exactly confirmed and unconfirmed, as arrays (never null).
func wantRecipients(t *testing.T, answer map[string]any, member string, confirmed, unconfirmed []string) {
	t.Helper()
	obj, ok := answer[member].(map[string]any)
	if !ok {
		t.Fatalf("%s: not an object in %v", member, answer)
	}
	for name, want := range map[string][]string{"confirmed": confirmed, "unconfirmed": unconfirmed} {
		got, ok := obj[name].([]any)
		if !ok {
			t.Fatalf("%s.%s: not an array in %v", member, name, answer)
		}
		var names []string
		for _, g := range got {
			names = append(names, g.(string))
		}
		if !slices.Equal(names, want) {
			t.Fatalf("%s.%s = %v, want %v", member, name, names, want)
		}
	}
}

// wantCounts fails unless the answer has the given counts.
func wantCounts(t *testing.T, answer map[string]any, sessions, refresh, access float64) {
	t.Helper()
	if answer["sessions"] != sessions || answer["refresh_tokens"] != refresh || answer["access_tokens"] != access {
		t.Fatalf("counts in %v, want %v %v %v", answer, sessions, refresh, access)
	}
}

func TestTestAPIRevokeSessions(t *testing.T) {
	t.Parallel()
	t.Run("revoked", func(t *testing.T) {
		t.Parallel()
		web := newBCLApp(t)
		e := bclEnv(t, web, nil, withAPI)
		b, tok := e.webTokens(with(webQuery, "scope", "openid offline_access"))
		rt := tok["refresh_token"].(string)
		// Spec: operation / Sessions revoked without a browser
		out := e.revokeSessions("alice")
		if out["id"] != e.user("alice").ID || out["username"] != "alice" {
			t.Fatalf("answer %v", out)
		}
		wantCounts(t, out, 1, 1, 0)
		wantRecipients(t, out, "backchannel", []string{"web"}, nil)
		wantRecipients(t, out, "soap", nil, nil)
		web.token(t)
		if b.holdsSession() {
			t.Fatal("alice's session still exists")
		}
		e.wantInvalidGrant("after the revocation", rt)
	})
	t.Run("nothing to revoke", func(t *testing.T) {
		t.Parallel()
		e := newEnvCfg(t, withAPI)
		// Spec: operation / Nothing to revoke
		out := e.revokeSessions("bob")
		wantCounts(t, out, 0, 0, 0)
		wantRecipients(t, out, "backchannel", nil, nil)
		wantRecipients(t, out, "soap", nil, nil)
	})
	t.Run("key", func(t *testing.T) {
		t.Parallel()
		e := newEnvCfg(t, withAPI)
		b, _ := e.signIn("alice", "alice-pass")
		// Spec: operation / Missing or wrong key
		for _, key := range []string{"", "wrong-key"} {
			if st, out := e.testAPICall("POST", "/test/users/alice/revoke-sessions", key, ""); st != 401 {
				t.Fatalf("key %q: %d %s", key, st, out)
			}
		}
		if !b.holdsSession() {
			t.Fatal("alice was signed out")
		}
	})
	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		e := newEnvCfg(t, withAPI)
		b, tok := e.webTokens(with(webQuery, "scope", "openid offline_access"))
		// Spec: operation / Refused requests
		if st, out := e.testAPICall("POST", "/test/users/nobody/revoke-sessions", apiKey, ""); st != 404 {
			t.Fatalf("unknown user: %d %s", st, out)
		}
		if st, out := e.testAPICall("POST", "/test/users/alice/revoke-sessions", apiKey, `{"all": true}`); st != 400 {
			t.Fatalf("body with a member: %d %s", st, out)
		}
		if !b.holdsSession() {
			t.Fatal("alice was signed out")
		}
		if st, out := e.refreshWith(tok["refresh_token"].(string)); st != 200 {
			t.Fatalf("alice's refresh token: %d %v", st, out)
		}
	})
	t.Run("empty object", func(t *testing.T) {
		t.Parallel()
		e := newEnvCfg(t, withAPI)
		if st, out := e.testAPICall("POST", "/test/users/alice/revoke-sessions", apiKey, `{}`); st != 200 {
			t.Fatalf("body {}: %d %s", st, out)
		}
	})
	t.Run("API off", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		// Spec: operation / API off
		if st, out := e.testAPICall("POST", "/test/users/alice/revoke-sessions", apiKey, ""); st != 404 {
			t.Fatalf("API off: %d %s", st, out)
		}
	})
}

func TestRevokeSessionsBackchannel(t *testing.T) {
	t.Parallel()
	t.Run("two sessions", func(t *testing.T) {
		t.Parallel()
		web := newBCLApp(t)
		e := bclEnv(t, web, nil, withAPI)
		b1, h1 := e.aliceAtWeb()
		b2, _ := e.signIn("alice", "alice-pass")
		b2.code(webQuery)
		out := e.revokeSessions("alice")
		wantCounts(t, out, 2, 0, 0)
		wantRecipients(t, out, "backchannel", []string{"web"}, nil)
		if n := len(web.received()); n != 2 {
			t.Fatalf("web received %d logout tokens, want 2", n)
		}
		sids := map[any]bool{}
		for _, r := range web.received() {
			sids[payload(t, r.Token)["sid"]] = true
		}
		if len(sids) != 2 || !sids[h1] {
			t.Fatalf("logout tokens for sessions %v", sids)
		}
		if b1.holdsSession() || b2.holdsSession() {
			t.Fatal("a session still exists")
		}
	})
	t.Run("unreachable client", func(t *testing.T) {
		t.Parallel()
		web := newBCLApp(t)
		e := bclEnv(t, web, nil, withAPI)
		b, _ := e.aliceAtWeb()
		web.ts.Close()
		// Spec: sessions-and-logout / Unreachable client during a revocation of all sessions
		out := e.revokeSessions("alice")
		wantRecipients(t, out, "backchannel", nil, []string{"web"})
		if b.holdsSession() {
			t.Fatal("alice's session still exists")
		}
	})
}

func TestRevokeSessionsSOAP(t *testing.T) {
	t.Parallel()
	t.Run("reaches a SOAP provider", func(t *testing.T) {
		t.Parallel()
		e := newEnvCfg(t, withAPI)
		front := newSOAPSP(t, "http://front-r.test/metadata")
		e.addSAMLSP(front.entity, func(sp *store.ServiceProvider) { sp.SLOURL = front.ts.URL + "/slo" })
		p := newSOAPSP(t, "http://soap-all.test/metadata")
		e.addSOAPSP(p, nil)
		b, idx := e.samlSignIn(front.entity, p.entity)
		// Spec: saml / Revoking all of a user's sessions reaches a SOAP provider
		out := e.revokeSessions("alice")
		if r := p.request(e); r.NameID.Value != "alice@x.test" || len(r.SessionIndexes) != 1 || r.SessionIndexes[0] != idx {
			t.Fatalf("LogoutRequest %+v", r)
		}
		if n := len(front.received()); n != 0 {
			t.Fatalf("front-channel provider contacted %d times", n)
		}
		wantRecipients(t, out, "soap", []string{p.entity}, nil)
		if b.holdsSession() {
			t.Fatal("alice's session still exists")
		}
	})
	t.Run("unreachable provider", func(t *testing.T) {
		t.Parallel()
		e := newEnvCfg(t, withAPI)
		closed := httptest.NewServer(http.NotFoundHandler())
		closed.Close()
		const entity = "http://soap-down-all.test/metadata"
		e.addSAMLSP(entity, func(sp *store.ServiceProvider) { sp.SLOSOAPURL = closed.URL + "/slo/soap" })
		b, _ := e.samlSignIn(entity)
		out := e.revokeSessions("alice")
		wantRecipients(t, out, "soap", nil, []string{entity})
		if b.holdsSession() {
			t.Fatal("alice's session still exists")
		}
	})
}

func TestRevokedSessionsIntrospection(t *testing.T) {
	t.Parallel()
	t.Run("google", func(t *testing.T) {
		t.Parallel()
		e := newGoogle(t, googleBlock, nil)
		tok := e.testToken("web", "alice", "openid offline_access")
		rt, at := tok["refresh_token"].(string), tok["access_token"].(string)
		if out := e.introspect(at); out["active"] != true {
			t.Fatalf("live opaque access token: %v", out)
		}
		out := e.revokeSessions("alice")
		wantCounts(t, out, 0, 1, 1)
		// Spec: oidc / Tokens of a user whose sessions were revoked
		e.wantInactive("refresh token, revoked", rt)
		e.wantInactive("opaque access token, revoked", at)
		e.testUserPatch("alice", `{"disabled": true}`)
		e.testUserPatch("alice", `{"disabled": false}`)
		e.wantInactive("refresh token, disabled and enabled again", rt)
		e.wantInactive("opaque access token, disabled and enabled again", at)
	})
	t.Run("entra", func(t *testing.T) {
		t.Parallel()
		e := entraRefreshEnv(t, withAPI)
		rt := e.testToken("web", "alice", "openid offline_access")["refresh_token"].(string)
		e.revokeSessions("alice")
		// Spec: oidc / Under a profile that keeps a re-enabled user's refresh tokens
		e.wantInactive("refresh token, revoked", rt)
	})
}

// Spec: sessions-and-logout / User's sessions revoked before a restart
func TestPersistRevokedSessions(t *testing.T) {
	t.Parallel()
	e, _ := persistEnv(t, func(c *config.Config) { withTenant(c); withAPI(c) })
	b, tok := e.webTokens(with(webQuery, "scope", "openid offline_access"))
	rt := tok["refresh_token"].(string)
	e.revokeSessions("alice")
	e.crashRestart(nil)
	e.testUserPatch("alice", `{"disabled": true}`)
	e.testUserPatch("alice", `{"disabled": false}`)
	if b.holdsSession() || b.signedIn() {
		t.Fatal("alice's browser is signed in after the restart")
	}
	e.wantInvalidGrant("revoked before a restart", rt)
}

// adminRevokeSessions posts the user page's "Revoke all sessions" for the
// user with the given ID from the admin's browser a.
func adminRevokeSessions(a *browser, csrf, id string) (*http.Response, string) {
	return a.post("/admin/users/"+id+"/revoke-sessions", url.Values{"csrf": {csrf}})
}

func TestAdminRevokeUserSessions(t *testing.T) {
	t.Parallel()
	t.Run("sessions and tokens", func(t *testing.T) {
		t.Parallel()
		web := newBCLApp(t)
		e := bclEnv(t, web, nil)
		b1, tok := e.webTokens(with(webQuery, "scope", "openid offline_access"))
		b2, _ := e.signIn("alice", "alice-pass")
		b2.code(webQuery)
		web.set(func(a *bclApp) { a.reqs = nil })
		a, csrf := e.signIn("admin", "admin-pass")
		id := e.user("alice").ID
		res, _ := adminRevokeSessions(a, csrf, id)
		// Spec: web-ui / Sessions and tokens revoked
		wantRedirect(t, "revoke", res, "/admin/users/"+id+"?msg=sessions-revoked&sessions=2&refresh=1&access=0")
		// Spec: sessions-and-logout / All of a user's sessions revoked
		if n := len(web.received()); n != 2 {
			t.Fatalf("web received %d logout tokens, want 2", n)
		}
		_, body := a.get(res.Header.Get("Location"))
		if !strings.Contains(body, "Ended 2 sessions, revoked 1 refresh token and 0 access tokens.") {
			t.Fatalf("no message with the counts:\n%s", body)
		}
		if b1.holdsSession() || b2.holdsSession() {
			t.Fatal("a session of alice still exists")
		}
		e.wantInvalidGrant("after the revocation", tok["refresh_token"].(string))
		if !a.holdsSession() {
			t.Fatal("the administrator was signed out")
		}
	})
	t.Run("disabled user under Entra", func(t *testing.T) {
		t.Parallel()
		e := entraRefreshEnv(t, withAPI)
		rt := e.testToken("web", "alice", "openid offline_access")["refresh_token"].(string)
		e.adminSetDisabled("alice", true)
		a, csrf := e.signIn("admin", "admin-pass")
		id := e.user("alice").ID
		res, _ := adminRevokeSessions(a, csrf, id)
		// Spec: web-ui / Disabled user under a profile that keeps refresh tokens
		wantRedirect(t, "revoke", res, "/admin/users/"+id+"?msg=sessions-revoked&sessions=0&refresh=1&access=0")
		e.adminSetDisabled("alice", false)
		e.wantInvalidGrant("revoked, enabled again", rt)
	})
	t.Run("own user", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		a1, csrf := e.signIn("admin", "admin-pass")
		a2, _ := e.signIn("admin", "admin-pass")
		res, body := adminRevokeSessions(a1, csrf, e.user("admin").ID)
		// Spec: web-ui / Administrator's own user
		if res.StatusCode != 200 || !strings.Contains(body, "signed out") {
			t.Fatalf("own user: %d\n%s", res.StatusCode, body)
		}
		if a1.holdsSession() || a2.holdsSession() {
			t.Fatal("an administrator session still exists")
		}
	})
	t.Run("unknown user", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		b, _ := e.signIn("alice", "alice-pass")
		a, csrf := e.signIn("admin", "admin-pass")
		res, _ := adminRevokeSessions(a, csrf, "no-such-user")
		// Spec: web-ui / Unknown user
		if res.StatusCode != 404 {
			t.Fatalf("unknown user: %d", res.StatusCode)
		}
		if !b.holdsSession() || !a.holdsSession() {
			t.Fatal("a session ended")
		}
	})
	t.Run("unreachable SOAP provider", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		closed := httptest.NewServer(http.NotFoundHandler())
		closed.Close()
		const entity = "http://soap-down-admin.test/metadata"
		e.addSAMLSP(entity, func(sp *store.ServiceProvider) { sp.SLOSOAPURL = closed.URL + "/slo/soap" })
		b, _ := e.samlSignIn(entity)
		a, csrf := e.signIn("admin", "admin-pass")
		id := e.user("alice").ID
		res, _ := adminRevokeSessions(a, csrf, id)
		// Spec: saml / Unreachable SOAP provider during a revocation of all sessions
		wantRedirect(t, "revoke", res, "/admin/users/"+id+"?msg=sessions-revoked-unconfirmed&sessions=1&refresh=0&access=0")
		if b.holdsSession() {
			t.Fatal("alice's session still exists")
		}
		_, body := a.get(res.Header.Get("Location"))
		if !strings.Contains(body, "Ended 1 session, revoked 0 refresh tokens and 0 access tokens, but an app or SAML provider did not confirm the logout.") {
			t.Fatalf("no warning:\n%s", body)
		}
	})
}

// Spec: web-ui / Missing CSRF token (admin users)
func TestAdminRevokeUserSessionsCSRF(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, tok := e.webTokens(with(webQuery, "scope", "openid offline_access"))
	a, _ := e.signIn("admin", "admin-pass")
	res, _ := a.post("/admin/users/"+e.user("alice").ID+"/revoke-sessions", url.Values{})
	if res.StatusCode != 403 {
		t.Fatalf("without the CSRF token: %d", res.StatusCode)
	}
	if !b.holdsSession() {
		t.Fatal("alice was signed out")
	}
	if st, out := e.refreshWith(tok["refresh_token"].(string)); st != 200 {
		t.Fatalf("alice's refresh token: %d %v", st, out)
	}
}

// bobTwoFactors signs bob in with his password and a code in a fresh
// browser and returns it with the account page's CSRF token.
func (e *env) bobTwoFactors() (*browser, string) {
	e.t.Helper()
	b := e.browser()
	_, body := b.follow(b.get("/account"))
	_, body = b.follow(b.password(body, "bob", "bob-pass"))
	res, body := b.follow(b.post("/login/totp", url.Values{"flow": {match(e.t, reFlow, body)}, "code": {bobCode()}}))
	if res.StatusCode != 200 || !b.holdsSession() {
		e.t.Fatalf("bob's sign-in with two factors: %d", res.StatusCode)
	}
	return b, match(e.t, reCSRF, body)
}

func signOutEverywhere(b *browser, csrf string) (*http.Response, string) {
	return b.post("/account/sign-out-everywhere", url.Values{"csrf": {csrf}})
}

func TestAccountSignOutEverywhere(t *testing.T) {
	t.Parallel()
	t.Run("signed out everywhere", func(t *testing.T) {
		t.Parallel()
		web := newBCLApp(t)
		e := bclEnv(t, web, nil)
		b1, tok := e.webTokens(with(webQuery, "scope", "openid offline_access"))
		b2, _ := e.signIn("alice", "alice-pass")
		b2.code(webQuery)
		web.set(func(a *bclApp) { a.reqs = nil })
		_, body := b1.get("/account")
		res, body := signOutEverywhere(b1, match(t, reCSRF, body))
		// Spec: web-ui / Signed out everywhere
		if res.StatusCode != 200 || !strings.Contains(body, "signed out") {
			t.Fatalf("sign out everywhere: %d\n%s", res.StatusCode, body)
		}
		if b1.holdsSession() || b2.holdsSession() {
			t.Fatal("a session of alice still exists")
		}
		if n := len(web.received()); n != 2 {
			t.Fatalf("web received %d logout tokens, want 2", n)
		}
		e.wantInvalidGrant("after signing out everywhere", tok["refresh_token"].(string))
	})
	t.Run("two-factor session", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		b, csrf := e.bobTwoFactors()
		res, body := signOutEverywhere(b, csrf)
		// Spec: web-ui / Two-factor session
		if res.StatusCode != 200 || !strings.Contains(body, "signed out") {
			t.Fatalf("sign out everywhere: %d\n%s", res.StatusCode, body)
		}
		if b.holdsSession() {
			t.Fatal("bob's session still exists")
		}
	})
}

// bobPasswordOnly signs bob in with only his password through a client
// whose MFA policy is none (bob's own policy set to optional first), so the
// session's amr is pwd although he has an authenticator app.
func (e *env) bobPasswordOnly() (*browser, string) {
	e.t.Helper()
	if _, err := e.srv.store.UpdateUser(e.user("bob").ID, func(u *store.User) error { u.MFA = store.MFAOptional; return nil }); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.srv.store.Client("nomfa"); err != nil {
		if err := e.srv.store.PutClient(&store.Client{ID: "nomfa", Secret: "s", RedirectURIs: []string{"http://nomfa.test/cb"}, MFA: store.MFANone}, true); err != nil {
			e.t.Fatal(err)
		}
	}
	q := url.Values{"client_id": {"nomfa"}, "redirect_uri": {"http://nomfa.test/cb"}, "response_type": {"code"}, "scope": {"openid"}}
	b, flow := e.startLogin("/authorize?" + q.Encode())
	res, _ := b.follow(b.password(`name="flow" value="`+flow+`"`, "bob", "bob-pass"))
	if loc := res.Header.Get("Location"); !strings.HasPrefix(loc, "http://nomfa.test/cb") {
		e.t.Fatalf("bob's sign-in through nomfa: %d %s", res.StatusCode, loc)
	}
	if u := e.user("bob"); !u.TOTPEnabled {
		e.t.Fatal("bob has no authenticator app")
	}
	_, body := b.get("/account")
	return b, match(e.t, reCSRF, body)
}

// Spec: web-ui / Single-factor session with a second factor
func TestAccountSignOutEverywhereStepUp(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b1, csrf := e.bobPasswordOnly()
	b2, _ := e.bobPasswordOnly()
	res, _ := signOutEverywhere(b1, csrf)
	wantRedirect(t, "single-factor session", res, "/login/mfa")
	if !b1.holdsSession() || !b2.holdsSession() {
		t.Fatal("a session of bob ended")
	}
	_, body := b1.get("/login/mfa")
	res, _ = b1.post("/login/totp", url.Values{"flow": {match(t, reFlow, body)}, "code": {bobCode()}})
	wantRedirect(t, "after the step-up", res, "/account")
	if !b1.holdsSession() || !b2.holdsSession() {
		t.Fatal("a session of bob ended after the step-up")
	}
}

// Spec: web-ui / Missing CSRF token or no session
func TestAccountSignOutEverywhereGuards(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b1, _ := e.signIn("alice", "alice-pass")
	b2, _ := e.signIn("alice", "alice-pass")
	if res, _ := b1.post("/account/sign-out-everywhere", url.Values{}); res.StatusCode != 403 {
		t.Fatalf("without the CSRF token: %d", res.StatusCode)
	}
	if res, _ := e.browser().post("/account/sign-out-everywhere", url.Values{}); res.StatusCode != 401 {
		t.Fatalf("without a session: %d", res.StatusCode)
	}
	if !b1.signedIn() || !b2.signedIn() {
		t.Fatal("a session of alice ended")
	}
}
