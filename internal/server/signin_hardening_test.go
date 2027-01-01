package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
	"github.com/mortenskou/idpify/internal/totp"
)

// flowAMR returns the methods of an attempt, or nil when it is gone.
func (e *env) flowAMR(id string) []string {
	var amr []string
	e.srv.flows.update(id, func(x *Flow) { amr = slices.Clone(x.AMR) })
	return amr
}

// flowUser returns the account an attempt is bound to.
func (e *env) flowUser(id string) string {
	var u string
	e.srv.flows.update(id, func(x *Flow) { u = x.UserID })
	return u
}

func TestAttemptOneAccount(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, csrf := e.signIn("alice", "alice-pass")
	aliceKey := b.registerKey(csrf, "alice-key")
	aliceKey.noUV = true
	e.enableTOTP("alice")

	// Alice's passkey without user verification, then bob's password.
	b, flow := e.startLogin("/authorize?" + webQuery.Encode())
	_, opts := b.postJSON("/login/passkey/begin", map[string]string{"flow": flow}, "")
	st, out := b.postJSON("/login/passkey/finish", map[string]any{"flow": flow, "credential": aliceKey.get(opts)}, "")
	if st != 200 || out["redirect"] != "/login/mfa" {
		t.Fatalf("alice's passkey: %d %v", st, out)
	}
	res, body := b.post("/login", url.Values{"flow": {flow}, "username": {"bob"}, "password": {"bob-pass"}})
	// Spec: sign-in / Password of another account after a passkey
	wantStatus(t, "bob's password on alice's attempt", res, body, 401, "another account")
	if b.holdsSession() {
		t.Fatal("a session was created")
	}
	if got := e.flowUser(flow); got != e.user("alice").ID || strings.Join(e.flowAMR(flow), ",") != "hwk" {
		t.Fatalf("attempt changed: user %q amr %v", got, e.flowAMR(flow))
	}

	// A passkey and another account's password at once: the password step
	// binds the attempt while the passkey step is being verified.
	b, flow = e.startLogin("/login")
	_, opts = b.postJSON("/login/passkey/begin", map[string]string{"flow": flow}, "")
	e.srv.setHooks(func(h *testHooks) {
		h.passkeyVerified = func() {
			e.srv.setHooks(func(h *testHooks) { h.passkeyVerified = nil })
			if res, _ := b.post("/login", url.Values{"flow": {flow}, "username": {"bob"}, "password": {"bob-pass"}}); res.StatusCode != 303 {
				t.Errorf("bob's password: %d", res.StatusCode)
			}
		}
	})
	st, out = b.postJSON("/login/passkey/finish", map[string]any{"flow": flow, "credential": aliceKey.get(opts)}, "")
	// Spec: sign-in / Password and passkey of different accounts at once
	wantJSONError(t, "passkey racing another account's password", st, out, 401, "different account")
	if amr := e.flowAMR(flow); strings.Join(amr, ",") != "pwd" || e.flowUser(flow) != e.user("bob").ID {
		t.Fatalf("attempt: user %q amr %v", e.flowUser(flow), amr)
	}
	if b.holdsSession() {
		t.Fatal("a session was created")
	}

	// The same account twice in one attempt.
	b, flow = e.startLogin("/login")
	res, _ = b.post("/login", url.Values{"flow": {flow}, "username": {"bob"}, "password": {"bob-pass"}})
	wantRedirect(t, "bob's password", res, "/login/mfa")
	res, _ = b.post("/login", url.Values{"flow": {flow}, "username": {"bob"}, "password": {"bob-pass"}})
	// Spec: sign-in / Same account twice
	wantRedirect(t, "bob's password again", res, "/login/mfa")
	res, _ = b.post("/login/totp", url.Values{"flow": {flow}, "code": {bobCode()}})
	if res.StatusCode != 303 || !b.holdsSession() {
		t.Fatalf("bob's code: %d", res.StatusCode)
	}
	for _, s := range e.sessionsOf("bob") {
		if strings.Join(s.AMR, ",") != "pwd,otp,mfa" {
			t.Fatalf("bob's session amr %v", s.AMR)
		}
	}
}

// sessionsOf lists a user's live sessions.
func (e *env) sessionsOf(username string) []*Session {
	id := e.user(username).ID
	var out []*Session
	e.srv.sessions.each(func(_ string, s *Session) {
		if s.UserID == id {
			out = append(out, s)
		}
	})
	return out
}

func TestStepUpEndsWithSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	mfaQuery := "/authorize?" + with(webQuery, "acr_values", "mfa").Encode()

	// alice without a second factor: the step-up offers enrollment.
	b, _ := e.signIn("alice", "alice-pass")
	res, body := b.follow(b.get(mfaQuery))
	if res.StatusCode != 200 || !strings.Contains(body, "/login/enroll/totp") {
		t.Fatalf("step-up enrollment page: %d", res.StatusCode)
	}
	flow, secret := match(t, reFlow, body), match(t, reSecret, body)
	e.srv.revokeAllSessions(context.Background(), e.user("alice").ID)
	code, _ := totp.Code(secret, time.Now())
	res, body = b.post("/login/enroll/totp", url.Values{"flow": {flow}, "code": {code}})
	// Spec: sign-in / Step-up after the session was revoked
	wantStatus(t, "enrollment after revocation", res, body, 400, expiredMsg)
	if e.user("alice").TOTPEnabled || b.holdsSession() {
		t.Fatalf("enrolled %v, session %v", e.user("alice").TOTPEnabled, b.holdsSession())
	}

	// alice with an authenticator app added after a password-only sign-in:
	// the step-up asks for a code.
	stepUp := func() (*browser, string) {
		t.Helper()
		e.srv.store.UpdateUser(e.user("alice").ID, func(u *store.User) error { u.TOTPEnabled, u.TOTPLastStep = false, 0; return nil })
		b, _ := e.signIn("alice", "alice-pass")
		e.enableTOTP("alice")
		res, body := b.follow(b.get(mfaQuery))
		if res.StatusCode != 200 || !strings.Contains(body, `action="/login/totp"`) {
			t.Fatalf("step-up code page: %d\n%s", res.StatusCode, body)
		}
		return b, match(t, reFlow, body)
	}
	b, flow = stepUp()
	// Signed out from another browser holding the same session cookie
	// (the attempt's own browser would also lose its attempt cookie).
	other := e.browser()
	u, _ := url.Parse(e.ts.URL)
	for _, c := range b.c.Jar.Cookies(u) {
		if c.Name == sessionCookie {
			other.c.Jar.SetCookies(u, []*http.Cookie{c})
		}
	}
	if res, _ := other.signOut("/logout"); res.StatusCode >= 400 {
		t.Fatalf("logout: %d", res.StatusCode)
	}
	res, body = b.post("/login/totp", url.Values{"flow": {flow}, "code": {bobCode()}})
	// Spec: sign-in / Step-up after signing out
	wantStatus(t, "code after signing out", res, body, 400, expiredMsg)
	if b.holdsSession() {
		t.Fatal("a session was created")
	}

	b, flow = stepUp()
	res, _ = b.post("/login/totp", url.Values{"flow": {flow}, "code": {bobCode()}})
	res, _ = b.follow(res, "")
	// Spec: sign-in / Step-up while the session lives
	if cb := callbackParams(t, res); cb.Get("code") == "" {
		t.Fatalf("no code: %s", res.Header.Get("Location"))
	}
	for _, s := range e.sessionsOf("alice") {
		if strings.Join(s.AMR, ",") != "pwd,otp,mfa" {
			t.Fatalf("alice's session amr %v", s.AMR)
		}
	}
}

// bobAfterPassword starts an attempt and passes bob's password, returning
// the browser and the attempt identifier.
func (e *env) bobAfterPassword() (*browser, string) {
	e.t.Helper()
	b, flow := e.startLogin("/authorize?" + webQuery.Encode())
	res, _ := b.post("/login", url.Values{"flow": {flow}, "username": {"bob"}, "password": {"bob-pass"}})
	wantRedirect(e.t, "bob's password", res, "/login/mfa")
	return b, flow
}

// racingCodes posts code from two attempts of bob, the second while the
// first is between checking the code and recording it, and returns both
// statuses (first, second).
func (e *env) racingCodes(code string) (first, second int) {
	e.t.Helper()
	b1, f1 := e.bobAfterPassword()
	b2, f2 := e.bobAfterPassword()
	e.srv.setHooks(func(h *testHooks) {
		h.beforeTOTPRecord = func() {
			e.srv.setHooks(func(h *testHooks) { h.beforeTOTPRecord = nil })
			res, _ := b2.post("/login/totp", url.Values{"flow": {f2}, "code": {code}})
			second = res.StatusCode
		}
	})
	res, _ := b1.post("/login/totp", url.Values{"flow": {f1}, "code": {code}})
	return res.StatusCode, second
}

func TestTOTPConcurrentReplay(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, second := e.racingCodes(bobCode())
	// Spec: sign-in / Same code from two attempts at once
	if first != 401 || second != 303 || len(e.sessionsOf("bob")) != 1 {
		t.Fatalf("first %d, second %d, %d sessions; want 401, 303 and one session", first, second, len(e.sessionsOf("bob")))
	}

	e = newEnvCfg(t, func(c *config.Config) { c.TestMode.MagicOTP = "000000" })
	first, second = e.racingCodes("000000")
	// Spec: sign-in / Fixed test code twice at once
	if first != 303 || second != 303 {
		t.Fatalf("fixed code: %d, %d", first, second)
	}
}

func TestToolkitFinalizeConcurrentReplay(t *testing.T) {
	t.Parallel()
	e := newToolkit(t, "", totpAlice)
	p1, enrollment := e.pendingSignIn("alice@example.com", "alice-pass")
	p2, _ := e.pendingSignIn("alice@example.com", "alice-pass")
	now := time.Now()
	code := codeAt(now)
	var second int
	var secondOut map[string]any
	e.srv.setHooks(func(h *testHooks) {
		h.beforeTOTPRecord = func() {
			e.srv.setHooks(func(h *testHooks) { h.beforeTOTPRecord = nil })
			second, _, secondOut = e.toolkit(toolkitFinalize, finalizeBody(p2, enrollment, code), nil)
		}
	})
	first, _, firstOut := e.toolkit(toolkitFinalize, finalizeBody(p1, enrollment, code), nil)
	// Spec: emulation-profiles / Same code at the finalize path twice at once
	if first != 400 || toolkitError(firstOut) != "INVALID_CODE" || firstOut["idToken"] != nil || second != 200 || secondOut["idToken"] == nil {
		t.Fatalf("first %d %v, second %d %v", first, firstOut, second, secondOut)
	}
	st, _, out := e.toolkit(toolkitFinalize, finalizeBody(p1, enrollment, codeAt(now.Add(30*time.Second))), nil)
	// Spec: emulation-profiles / Next code after a concurrent refusal
	if st != 200 || out["idToken"] == nil {
		t.Fatalf("next code: %d %v", st, out)
	}
}

// duringGrant runs revoke when the next token request has taken (or read)
// its grant, and lets the request go on once revoke has finished or, with
// the revocation waiting for the request, after a short while. It returns
// a wait for revoke's end.
func (e *env) duringGrant(revoke func()) (wait func()) {
	done := make(chan struct{})
	e.srv.setHooks(func(h *testHooks) {
		h.afterGrantTaken = func() {
			e.srv.setHooks(func(h *testHooks) { h.afterGrantTaken = nil })
			go func() { defer close(done); revoke() }()
			select {
			case <-done:
			case <-time.After(200 * time.Millisecond):
			}
		}
	})
	return func() {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			e.t.Fatal("the revocation did not finish")
		}
	}
}

func TestRefreshRacingRevocation(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	rt := e.testToken("web", "alice", "openid offline_access")["refresh_token"].(string)
	wait := e.duringGrant(func() { e.srv.revokeAllSessions(context.Background(), e.user("alice").ID) })
	st, out := e.refreshWith(rt)
	wait()
	next, _ := out["refresh_token"].(string)
	if st != 200 || next == "" {
		t.Fatalf("refresh: %d %v", st, out)
	}
	// Spec: oidc / Refresh while all sessions are revoked
	e.wantInvalidGrant("refresh token from a refresh racing the revocation", next)

	// Consent withdrawn on the account page during a refresh.
	e = newEnvCfg(t, func(c *config.Config) { withAPI(c); c.Clients[0].Consent = true })
	if _, err := e.srv.store.UpdateUser(e.user("alice").ID, func(u *store.User) error {
		u.Consents = map[string]store.Consent{"web": {Scopes: []string{"openid", "offline_access"}, GrantedAt: time.Now()}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	b, csrf := e.signIn("alice", "alice-pass")
	rt = e.testToken("web", "alice", "openid offline_access")["refresh_token"].(string)
	wait = e.duringGrant(func() {
		if res, _ := b.post("/account/consents/delete", url.Values{"csrf": {csrf}, "client_id": {"web"}}); res.StatusCode != 303 {
			t.Errorf("withdraw consent: %d", res.StatusCode)
		}
	})
	st, out = e.refreshWith(rt)
	wait()
	next, _ = out["refresh_token"].(string)
	if st != 200 || next == "" {
		t.Fatalf("refresh: %d %v", st, out)
	}
	// Spec: oidc / Refresh while consent is withdrawn
	e.wantInvalidGrant("refresh token from a refresh racing the withdrawal", next)

	// Nothing in flight.
	e = newEnvCfg(t, withAPI)
	rt = e.testToken("web", "alice", "openid offline_access")["refresh_token"].(string)
	e.srv.revokeAllSessions(context.Background(), e.user("alice").ID)
	// Spec: oidc / Revocation with nothing in flight
	e.wantInvalidGrant("refresh after the revocation", rt)
}

func TestGoogleRevokeRacingRefresh(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleBlock, nil)
	rt := e.testToken("web", "alice", "openid offline_access")["refresh_token"].(string)
	wait := e.duringGrant(func() {
		if st, _, out := e.call("POST", "/revoke", url.Values{"token": {rt}}, nil); st != 200 {
			t.Errorf("revoke: %d %v", st, out)
		}
	})
	st, out := e.refreshWith(rt)
	wait()
	at, _ := out["access_token"].(string)
	if st != 200 || at == "" {
		t.Fatalf("refresh: %d %v", st, out)
	}
	st, h, _ := e.call("GET", "/v1/userinfo", nil, bearer(at))
	// Spec: emulation-profiles / Refresh while the grant is revoked
	wantInvalidToken(t, "access token of a refresh racing the revocation", st, h)
	// Spec: emulation-profiles / Refresh after the grant was revoked
	e.wantInvalidGrant("refresh after the revocation", rt)
}

func TestConsentWithdrawalEndsApprovals(t *testing.T) {
	t.Parallel()
	scope := "openid offline_access"
	e := newEnvCfg(t, func(c *config.Config) {
		withCIBA(c)
		c.DeviceFlow.Enabled = true
		for i := range c.Clients {
			c.Clients[i].Consent = true
		}
	})
	agreed := map[string]store.Consent{}
	for _, id := range []string{"web", "cli", "bank"} {
		agreed[id] = store.Consent{Scopes: strings.Fields(scope), GrantedAt: time.Now()}
	}
	if _, err := e.srv.store.UpdateUser(e.user("alice").ID, func(u *store.User) error { u.Consents = agreed; return nil }); err != nil {
		t.Fatal(err)
	}
	b, csrf := e.signIn("alice", "alice-pass")
	withdraw := func(id string) {
		t.Helper()
		if res, _ := b.post("/account/consents/delete", url.Values{"csrf": {csrf}, "client_id": {id}}); res.StatusCode != 303 {
			t.Fatalf("withdraw %s: %d", id, res.StatusCode)
		}
	}
	q := with(webQuery, "scope", scope)
	webCode, stays := b.code(q), b.code(q)
	device := e.deviceCode(scope)["device_code"].(string)
	e.approveDirect(device)
	authReq := e.cibaStart(scope)
	e.cibaApproveDirect(authReq)

	// Spec: oidc / Another app's code stays
	withdraw("bank")
	if st, out := e.token(webCodeForm(stays), "web", "web-secret"); st != 200 || out["refresh_token"] == nil {
		t.Fatalf("web's code after withdrawing bank: %d %v", st, out)
	}
	st, out := e.cibaPoll(authReq)
	// Spec: oidc / Approved CIBA request after withdrawal
	wantOAuthError(t, "CIBA after withdrawal", st, out, 400, "access_denied")

	withdraw("web")
	st, out = e.token(webCodeForm(webCode), "web", "web-secret")
	// Spec: oidc / Unredeemed code after withdrawal
	wantOAuthError(t, "code after withdrawal", st, out, 400, "invalid_grant")

	withdraw("cli")
	st, out = e.poll(device)
	// Spec: oidc / Approved device code after withdrawal
	wantOAuthError(t, "device code after withdrawal", st, out, 400, "access_denied")
}

func TestIntrospectDisabledUserAccessToken(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	at := e.testToken("web", "alice", "openid")["access_token"].(string)
	setDisabled := func(v bool) {
		t.Helper()
		if _, err := e.srv.store.UpdateUser(e.user("alice").ID, func(u *store.User) error { u.Disabled = v; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	setDisabled(true)
	// Spec: oidc / JWT access token of a disabled user
	e.wantInactive("access token of a disabled user", at)
	setDisabled(false)
	if out := e.introspect(at); out["active"] != true {
		t.Fatalf("access token of an enabled user again: %v", out)
	}
	if err := e.srv.store.DeleteUser(e.user("alice").ID); err != nil {
		t.Fatal(err)
	}
	// Spec: oidc / JWT access token of a deleted user
	e.wantInactive("access token of a deleted user", at)

	st, tok := e.token(url.Values{"grant_type": {"client_credentials"}}, "web", "web-secret")
	if st != 200 {
		t.Fatalf("client credentials: %d %v", st, tok)
	}
	// Spec: oidc / Token issued to an app
	if out := e.introspect(tok["access_token"].(string)); out["active"] != true {
		t.Fatalf("app token: %v", out)
	}
}

func TestAuth0RBACForAPIScopes(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Block, auth0RBAC(true))
	scopeOf := func(user, pass, scope string) (aud any, sc string) {
		t.Helper()
		at := e.claimsOf(e.auth0Flow(user, pass, url.Values{"scope": {scope}}), "access_token")
		sc, _ = at["scope"].(string)
		return at["aud"], sc
	}
	aud, sc := scopeOf("bob", "bob-pass", "openid api://api/.default")
	// Spec: emulation-profiles / API scope without a role
	if !strings.Contains(jsonOf(aud), `"api"`) || strings.Contains(sc, "messages") {
		t.Errorf("bob: aud %v, scope %q", aud, sc)
	}
	_, sc = scopeOf("alice", "alice-pass", "openid api://api/read:messages api://api/write:messages")
	// Spec: emulation-profiles / API scope with a role
	if sc != "read:messages" {
		t.Errorf("alice: scope %q", sc)
	}
	_, sc = scopeOf("bob", "bob-pass", "openid api://api2/.default")
	// Spec: emulation-profiles / API without rbac
	if sc != "read" {
		t.Errorf("api2: scope %q", sc)
	}
}

// cancel posts the browser's attempt identifier (its idpify_flow cookie)
// to the cancel endpoint, as the pages' cancel forms do.
func (b *browser) cancel() (*http.Response, string) {
	b.e.t.Helper()
	form := url.Values{}
	u, _ := url.Parse(b.e.ts.URL)
	for _, c := range b.c.Jar.Cookies(u) {
		if c.Name == flowCookie {
			form.Set("flow", c.Value)
		}
	}
	return b.post("/login/cancel", form)
}

func TestLoginCancelCSRF(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	finishes := func(b *browser, flow string) {
		t.Helper()
		res, _ := b.post("/login", url.Values{"flow": {flow}, "username": {"alice"}, "password": {"alice-pass"}})
		res, _ = b.follow(res, "")
		if cb := callbackParams(t, res); cb.Get("code") == "" {
			t.Fatalf("the attempt did not complete: %s", res.Header.Get("Location"))
		}
	}
	for _, flowField := range []string{"", "wrong"} {
		b, flow := e.startLogin("/authorize?" + webQuery.Encode())
		form := url.Values{}
		if flowField != "" {
			form.Set("flow", flowField)
		}
		res, body := b.post("/login/cancel", form)
		// Spec: sign-in / Cancel without the attempt identifier
		if res.StatusCode != 400 || strings.Contains(res.Header.Get("Location"), "app.test") || strings.Contains(res.Header.Get("Set-Cookie"), flowCookie) {
			t.Fatalf("cancel with flow %q: %d %v\n%s", flowField, res.StatusCode, res.Header, body)
		}
		finishes(b, flow)
	}
	b, flow := e.startLogin("/authorize?" + webQuery.Encode())
	res, _ := b.get("/login/cancel")
	// Spec: sign-in / Cancel by a cross-site link
	if res.StatusCode != 405 {
		t.Fatalf("GET cancel: %d %v", res.StatusCode, res.Header)
	}
	finishes(b, flow)
}

func TestResumeRemovedRedirectURI(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	setURIs := func(uris ...string) {
		t.Helper()
		c, err := e.srv.store.Client("web")
		if err != nil {
			t.Fatal(err)
		}
		c.RedirectURIs = uris
		if err := e.srv.store.PutClient(c, false); err != nil {
			t.Fatal(err)
		}
	}
	codesOfWeb := func() int {
		n := 0
		e.srv.codes.each(func(_ string, g *codeGrant) {
			if g.ClientID == "web" {
				n++
			}
		})
		return n
	}

	b, flow := e.startLogin("/authorize?" + webQuery.Encode())
	setURIs("http://app.test/other")
	res, body := b.follow(b.post("/login", url.Values{"flow": {flow}, "username": {"alice"}, "password": {"alice-pass"}}))
	// Spec: oidc / Redirect URI removed while the request waited
	wantStatus(t, "sign-in after the redirect URI was removed", res, body, 400, "no longer registered")
	if n := codesOfWeb(); n != 0 {
		t.Fatalf("%d codes stored", n)
	}

	setURIs("http://app.test/cb")
	b, _ = e.startLogin("/authorize?" + webQuery.Encode())
	setURIs("http://app.test/other")
	res, body = b.cancel()
	// Spec: oidc / Cancel after the redirect URI was removed
	if res.StatusCode != 400 || strings.Contains(res.Header.Get("Location"), "app.test/cb") {
		t.Fatalf("cancel: %d %s\n%s", res.StatusCode, res.Header.Get("Location"), body)
	}

	setURIs("http://app.test/cb")
	b, flow = e.startLogin("/authorize?" + webQuery.Encode())
	setURIs("http://app.test/cb", "http://app.test/other")
	res, _ = b.follow(b.post("/login", url.Values{"flow": {flow}, "username": {"alice"}, "password": {"alice-pass"}}))
	// Spec: oidc / Redirect URI still registered
	if cb := callbackParams(t, res); cb.Get("code") == "" || !strings.HasPrefix(res.Header.Get("Location"), "http://app.test/cb?") {
		t.Fatalf("callback: %s", res.Header.Get("Location"))
	}
}

// slowRegistrationPUT starts a PUT of body to a registration whose body
// arrives only after during has run: the handler has then checked the
// token and is reading the body. It returns the answer's status.
func (e *env) slowRegistrationPUT(id, token, body string, during func()) int {
	e.t.Helper()
	pr, pw := io.Pipe()
	req := httptest.NewRequest(http.MethodPut, "/register/"+id, pr)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { defer close(done); e.srv.Handler().ServeHTTP(rec, req) }()
	if _, err := pw.Write([]byte(body[:1])); err != nil { // returns once the handler reads the body
		e.t.Fatal(err)
	}
	during()
	pw.Write([]byte(body[1:]))
	pw.Close()
	<-done
	return rec.Code
}

func TestRegistrationUpdateKeepsAdminChanges(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	register := func() (id, token string) {
		t.Helper()
		st, out := e.regCall("POST", "/register", "", `{"redirect_uris": ["http://app.test/cb"]}`)
		if st != 201 {
			t.Fatalf("register: %d %v", st, out)
		}
		return out["client_id"].(string), out["registration_access_token"].(string)
	}
	id, token := register()
	st := e.slowRegistrationPUT(id, token, `{"redirect_uris": ["http://app.test/new"]}`, func() {
		c, _ := e.srv.store.Client(id)
		c.MFA, c.TokenExchange = store.MFARequired, true
		if err := e.srv.store.PutClient(c, false); err != nil {
			t.Fatal(err)
		}
	})
	c, _ := e.srv.store.Client(id)
	// Spec: oauth-clients / Administrator's change during a slow update
	if st != 200 || len(c.RedirectURIs) != 1 || c.RedirectURIs[0] != "http://app.test/new" || c.MFA != store.MFARequired || !c.TokenExchange {
		t.Fatalf("update: %d, stored %+v", st, c)
	}

	id, token = register()
	st = e.slowRegistrationPUT(id, token, `{"redirect_uris": ["http://app.test/new"]}`, func() {
		if err := e.srv.store.DeleteClient(id); err != nil {
			t.Fatal(err)
		}
	})
	_, err := e.srv.store.Client(id)
	// Spec: oauth-clients / Client deleted during a slow update
	if st != 401 || err == nil {
		t.Fatalf("update of a deleted client: %d, lookup %v", st, err)
	}
}

func TestSOAPUnsignedRefused(t *testing.T) {
	t.Parallel()
	// Without a registered certificate, and with one but signatures not
	// required: an unsigned request ends nothing.
	for _, withCert := range []bool{false, true} {
		e := newEnv(t)
		if withCert {
			_, certPEM := spKeyPair(t)
			e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.Certificate = certPEM })
		}
		b, _ := e.samlSignIn(spEntity)
		env, id := spSOAPRequest(t, spEntity, "alice@x.test", "", nil, nil)
		// Spec: saml / Unsigned SOAP request when not required
		wantRequestDenied(t, "unsigned", e.postSOAP(nil, env), id)
		if !b.holdsSession() {
			t.Fatalf("certificate %v: the session ended", withCert)
		}
	}
	e := newEnv(t)
	key, der := e.soapKey()
	b, idx := e.samlSignIn(spEntity)
	env, id := spSOAPRequest(t, spEntity, "alice@x.test", idx, key, der)
	// Spec: saml / Signed SOAP request when not required
	wantSOAPSuccess(t, "signed, not required", e.postSOAP(nil, env), id, false)
	if b.holdsSession() {
		t.Fatal("session still exists")
	}
}
