package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
	"github.com/mortenskou/idpify/internal/totp"
)

// ---- client setting and discovery ----

// Spec: sessions-and-logout / Set in the configuration (back-channel)
func TestBackchannelSetInConfig(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		c.Clients[0].BackchannelLogoutURI = "http://app.test/bcl"
		c.Clients[0].BackchannelLogoutSessionRequired = true
	})
	a, _ := e.signIn("admin", "admin-pass")
	res, body := a.get("/admin/clients/web")
	if res.StatusCode != 200 || !strings.Contains(body, `name="backchannel_logout_uri" value="http://app.test/bcl"`) ||
		!strings.Contains(body, `name="backchannel_logout_session_required" checked`) {
		t.Fatalf("client page: %d\n%s", res.StatusCode, body)
	}
}

// Spec: sessions-and-logout / Set through registration (back-channel)
func TestBackchannelSetThroughRegistration(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://app.test/cb"],"backchannel_logout_uri":"http://app.test/bcl","backchannel_logout_session_required":true}`)
	if st != http.StatusCreated || out["backchannel_logout_uri"] != "http://app.test/bcl" || out["backchannel_logout_session_required"] != true {
		t.Fatalf("register: %d %v", st, out)
	}
	tok, uri := out["registration_access_token"].(string), out["registration_client_uri"].(string)
	st, out = e.regCall("GET", uri, tok, "")
	if st != 200 || out["backchannel_logout_uri"] != "http://app.test/bcl" || out["backchannel_logout_session_required"] != true {
		t.Fatalf("read: %d %v", st, out)
	}
	c, err := e.srv.store.Client(out["client_id"].(string))
	if err != nil || c.BackchannelLogoutURI != "http://app.test/bcl" || !c.BackchannelLogoutSessionRequired {
		t.Fatalf("stored: %+v %v", c, err)
	}
	// An update without the fields removes them, like other metadata.
	st, out = e.regCall("PUT", uri, tok, `{"redirect_uris":["http://app.test/cb"]}`)
	if _, has := out["backchannel_logout_uri"]; st != 200 || has || out["backchannel_logout_session_required"] == true {
		t.Fatalf("update: %d %v", st, out)
	}
}

// Spec: sessions-and-logout / Invalid URI (back-channel)
func TestBackchannelInvalidURI(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	n := len(e.srv.store.Clients())
	bad := []string{"/bcl", "ftp://app.test/bcl", "http://app.test/bcl#x"}
	for _, u := range bad {
		body := `{"redirect_uris":["http://app.test/cb"],"backchannel_logout_uri":"` + u + `"}`
		if st, out := e.regCall("POST", "/register", "", body); st != http.StatusBadRequest || out["error"] != "invalid_client_metadata" {
			t.Errorf("register %s: %d %v", u, st, out)
		}
	}
	if st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://app.test/cb"],"backchannel_logout_uri":7}`); st != 400 || out["error"] != "invalid_client_metadata" {
		t.Errorf("register non-string: %d %v", st, out)
	}
	if st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://app.test/cb"],"backchannel_logout_session_required":"yes"}`); st != 400 || out["error"] != "invalid_client_metadata" {
		t.Errorf("register non-boolean: %d %v", st, out)
	}
	if len(e.srv.store.Clients()) != n {
		t.Fatal("invalid registration created a client")
	}

	a, csrf := e.signIn("admin", "admin-pass")
	for _, u := range bad {
		form := url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "mfa": {"optional"}, "backchannel_logout_uri": {u}}
		res, body := a.post("/admin/clients/web", form)
		wantStatus(t, "admin form "+u, res, body, 400, "Back-channel logout URI")
		form.Set("client_id", "new-client")
		res, body = a.post("/admin/clients/new", form)
		wantStatus(t, "admin new "+u, res, body, 400, "Back-channel logout URI")
	}
	if c, _ := e.srv.store.Client("web"); c.BackchannelLogoutURI != "" {
		t.Fatalf("invalid URI saved: %+v", c)
	}
	if _, err := e.srv.store.Client("new-client"); err == nil {
		t.Fatal("client with an invalid URI created")
	}
	// A valid one is saved, with the checkbox.
	res, _ := a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "mfa": {"optional"},
		"backchannel_logout_uri": {"https://app.test/bcl"}, "backchannel_logout_session_required": {"on"}})
	wantRedirect(t, "admin save", res, "/admin/clients/web?msg=saved")
	if c, _ := e.srv.store.Client("web"); c.BackchannelLogoutURI != "https://app.test/bcl" || !c.BackchannelLogoutSessionRequired {
		t.Fatalf("saved: %+v", c)
	}
}

// Spec: sessions-and-logout / Advertised in discovery (back-channel)
func TestBackchannelAdvertised(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withTenant)
	for _, p := range []string{"/.well-known/openid-configuration", "/" + tenant + "/v2.0/.well-known/openid-configuration"} {
		d := e.discovery(p)
		if d["backchannel_logout_supported"] != true || d["backchannel_logout_session_supported"] != true {
			b, _ := json.Marshal(d)
			t.Fatalf("%s: %s", p, b)
		}
	}
}

// ---- recording app endpoint ----

// bclRequest is one request an app's back-channel logout URI received.
type bclRequest struct {
	Method, ContentType, Token string
	Header                     http.Header
}

// bclApp is an app's back-channel logout endpoint that records what it
// receives and answers with a chosen status, after an optional delay.
type bclApp struct {
	ts       *httptest.Server
	mu       sync.Mutex
	reqs     []bclRequest
	status   int
	delay    time.Duration
	redirect string // answer 302 to this URL instead
}

func newBCLApp(t *testing.T) *bclApp {
	t.Helper()
	a := &bclApp{status: 200}
	a.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		a.mu.Lock()
		a.reqs = append(a.reqs, bclRequest{r.Method, r.Header.Get("Content-Type"), r.PostForm.Get("logout_token"), r.Header.Clone()})
		status, delay, redirect := a.status, a.delay, a.redirect
		a.mu.Unlock()
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
			}
		}
		if redirect != "" {
			http.Redirect(w, r, redirect, http.StatusFound)
			return
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(a.ts.Close)
	return a
}

func (a *bclApp) uri() string { return a.ts.URL + "/bcl" }

// set changes how the app answers.
func (a *bclApp) set(f func(a *bclApp)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f(a)
}

// received returns the requests so far.
func (a *bclApp) received() []bclRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]bclRequest(nil), a.reqs...)
}

// token returns the only logout token received, failing otherwise.
func (a *bclApp) token(t *testing.T) string {
	t.Helper()
	r := a.received()
	if len(r) != 1 {
		t.Fatalf("app received %d requests, want 1: %+v", len(r), r)
	}
	if r[0].Method != "POST" || r[0].ContentType != "application/x-www-form-urlencoded" || r[0].Token == "" {
		t.Fatalf("app received %+v", r[0])
	}
	return r[0].Token
}

// bclEnv starts the IdP with web and api (a second confidential client)
// using the given apps' URIs; a nil app leaves that client without one.
func bclEnv(t *testing.T, web, api *bclApp, more ...func(*config.Config)) *env {
	t.Helper()
	return newEnvCfg(t, func(c *config.Config) {
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "api", ClientSecret: "api-secret", Name: "API app",
			RedirectURIs: []string{"http://api.test/cb"}})
		for i := range c.Clients {
			switch {
			case c.Clients[i].ClientID == "web" && web != nil:
				c.Clients[i].BackchannelLogoutURI = web.uri()
			case c.Clients[i].ClientID == "api" && api != nil:
				c.Clients[i].BackchannelLogoutURI = api.uri()
			}
		}
		for _, m := range more {
			m(c)
		}
	})
}

var apiQuery = url.Values{"client_id": {"api"}, "redirect_uri": {"http://api.test/cb"}, "response_type": {"code"}, "scope": {"openid"}}

// ---- notifying on logout ----

// Spec: sessions-and-logout / Logout at the identity provider (back-channel)
func TestBackchannelLogoutAtIdP(t *testing.T) {
	t.Parallel()
	web, api := newBCLApp(t), newBCLApp(t)
	e := bclEnv(t, web, api)
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	b.code(apiQuery)
	if len(web.received())+len(api.received()) != 0 {
		t.Fatal("logout token sent before logout")
	}
	res, _ := b.signOut("/logout")
	if res.StatusCode != 200 {
		t.Fatalf("logout: %d", res.StatusCode)
	}
	web.token(t)
	api.token(t)
	if b.holdsSession() {
		t.Fatal("session still exists")
	}
}

// Spec: sessions-and-logout / Client not used in the session (back-channel)
func TestBackchannelClientNotUsed(t *testing.T) {
	t.Parallel()
	web, other := newBCLApp(t), newBCLApp(t)
	e := bclEnv(t, web, other)
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	b.signOut("/logout")
	web.token(t)
	if r := other.received(); len(r) != 0 {
		t.Fatalf("client not used in the session was called: %+v", r)
	}
	// A client without a URI is skipped; the other is still told.
	web2 := newBCLApp(t)
	e = bclEnv(t, web2, nil)
	b, _ = e.signIn("alice", "alice-pass")
	b.code(webQuery)
	b.code(apiQuery)
	if res, _ := b.signOut("/logout"); res.StatusCode != 200 {
		t.Fatalf("logout: %d", res.StatusCode)
	}
	web2.token(t)
}

// ---- the logout token ----

// header decodes a JWT's header without checking anything.
func header(t *testing.T, tok string) map[string]any {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[0])
	if err != nil {
		t.Fatal(err)
	}
	h := map[string]any{}
	json.Unmarshal(b, &h)
	return h
}

// verifiesWithJWKS reports whether tok verifies with a key published in the
// JWKS, checked with crypto/rsa rather than our own verifier.
func (e *env) verifiesWithJWKS(tok string) bool {
	_, keys := e.publishedKeys()
	for _, k := range keys {
		if verifiesWith(tok, k) {
			return true
		}
	}
	return false
}

// Spec: sessions-and-logout / Logout token claims
func TestLogoutTokenClaims(t *testing.T) {
	t.Parallel()
	web := newBCLApp(t)
	e := bclEnv(t, web, nil)
	b, tok := e.webTokens(with(webQuery, "nonce", "n-1"))
	id := payload(t, tok["id_token"].(string))
	before := time.Now().Unix()
	b.signOut("/logout")
	lt := web.token(t)
	if !e.verifiesWithJWKS(lt) {
		t.Fatal("logout token does not verify with the JWKS key")
	}
	if h := header(t, lt); h["typ"] != "logout+jwt" || h["alg"] != "RS256" {
		t.Fatalf("header %v", h)
	}
	c := payload(t, lt)
	if c["iss"] != id["iss"] || c["aud"] != "web" || c["sub"] != id["sub"] || c["sid"] == nil || c["sid"] != id["sid"] {
		t.Fatalf("claims %v, ID token %v", c, id)
	}
	ev, _ := c["events"].(map[string]any)
	if v, ok := ev["http://schemas.openid.net/event/backchannel-logout"].(map[string]any); !ok || len(v) != 0 || len(ev) != 1 {
		t.Fatalf("events %v", c["events"])
	}
	iat, _ := c["iat"].(float64)
	exp, _ := c["exp"].(float64)
	if int64(iat) < before-1 || exp <= iat || exp-iat > 120 {
		t.Fatalf("iat %v exp %v", c["iat"], c["exp"])
	}
	if jti, _ := c["jti"].(string); jti == "" {
		t.Fatalf("no jti: %v", c)
	}
	if _, has := c["nonce"]; has {
		t.Fatalf("nonce in logout token: %v", c)
	}
}

// Spec: sessions-and-logout / Each client gets its own token
func TestLogoutTokenPerClient(t *testing.T) {
	t.Parallel()
	web, api := newBCLApp(t), newBCLApp(t)
	e := bclEnv(t, web, api)
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	b.code(apiQuery)
	b.signOut("/logout")
	w, a := payload(t, web.token(t)), payload(t, api.token(t))
	if w["aud"] != "web" || a["aud"] != "api" || w["jti"] == nil || w["jti"] == a["jti"] || w["sid"] != a["sid"] {
		t.Fatalf("web %v, api %v", w, a)
	}
}

// Spec: sessions-and-logout / Tenant issuer (back-channel)
func TestLogoutTokenTenantIssuer(t *testing.T) {
	t.Parallel()
	web := newBCLApp(t)
	e := bclEnv(t, web, nil, withTenant)
	b, _ := e.webTokens(webQuery)
	// The tenant's end-session endpoint notifies like /logout.
	if res, _ := b.get("/" + tenant + "/oauth2/v2.0/logout"); res.StatusCode != 200 {
		t.Fatalf("tenant logout: %d", res.StatusCode)
	}
	if c := payload(t, web.token(t)); c["iss"] != e.ts.URL+"/"+tenant+"/v2.0" {
		t.Fatalf("iss %v", c["iss"])
	}
}

// ---- reporting ----

func listed(body, badge, name string) bool {
	return strings.Contains(body, badge+"</span> <code>"+name+"</code>")
}

// Spec: sessions-and-logout / Client confirms
func TestBackchannelClientConfirms(t *testing.T) {
	t.Parallel()
	web := newBCLApp(t)
	e := bclEnv(t, web, nil)
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	res, body := b.signOut("/logout")
	if res.StatusCode != 200 || !listed(body, "Signed out", "web") || listed(body, "Not confirmed", "web") {
		t.Fatalf("logout page: %d\n%s", res.StatusCode, body)
	}
}

// Spec: sessions-and-logout / Client does not confirm
func TestBackchannelClientDoesNotConfirm(t *testing.T) {
	t.Parallel()
	target := newBCLApp(t)
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	for _, tc := range []struct {
		name  string
		setup func(a *bclApp) string // returns the URI to use
	}{
		{"500", func(a *bclApp) string { a.set(func(a *bclApp) { a.status = 500 }); return a.uri() }},
		{"redirect", func(a *bclApp) string { a.set(func(a *bclApp) { a.redirect = target.uri() }); return a.uri() }},
		{"not reachable", func(a *bclApp) string { return closed.URL + "/bcl" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := newBCLApp(t)
			uri := tc.setup(app)
			e := newEnvCfg(t, func(c *config.Config) { c.Clients[0].BackchannelLogoutURI = uri })
			b, _ := e.signIn("alice", "alice-pass")
			b.code(webQuery)
			res, body := b.signOut("/logout")
			if res.StatusCode != 200 || !listed(body, "Not confirmed", "web") || listed(body, "Signed out", "web") {
				t.Fatalf("logout page: %d\n%s", res.StatusCode, body)
			}
			if b.holdsSession() || b.signedIn() {
				t.Fatal("session still exists")
			}
			if tc.name != "not reachable" {
				app.token(t) // called exactly once
			}
			if r := target.received(); len(r) != 0 {
				t.Fatalf("redirect followed: %+v", r)
			}
		})
	}
}

// Spec: sessions-and-logout / Client too slow
func TestBackchannelClientTooSlow(t *testing.T) {
	// Not parallel: asserts wall-clock bounds that CPU load from parallel tests could break.
	web := newBCLApp(t)
	web.set(func(a *bclApp) { a.delay = 3 * time.Second })
	e := bclEnv(t, web, nil)
	e.srv.bclTimeout.Store(int64(200 * time.Millisecond))
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	start := time.Now()
	res, body := b.signOut("/logout")
	took := time.Since(start)
	if res.StatusCode != 200 || !listed(body, "Not confirmed", "web") {
		t.Fatalf("logout page: %d\n%s", res.StatusCode, body)
	}
	if took < 200*time.Millisecond || took > 2*time.Second {
		t.Fatalf("logout took %v with a 200ms timeout", took)
	}
	web.token(t)
}

// ---- other ways a session ends ----

// aliceAtWeb signs alice in to web in a fresh browser and returns it with
// her session's public handle.
func (e *env) aliceAtWeb() (*browser, string) {
	e.t.Helper()
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	h := ""
	e.srv.sessions.each(func(_ string, x *Session) {
		if x.UserID == e.user("alice").ID {
			h = x.Handle
		}
	})
	return b, h
}

// Spec: sessions-and-logout / Administrator revokes the session
func TestBackchannelAdminRevoke(t *testing.T) {
	t.Parallel()
	web := newBCLApp(t)
	e := bclEnv(t, web, nil)
	b, handle := e.aliceAtWeb()
	a, csrf := e.signIn("admin", "admin-pass")
	res, _ := a.post("/admin/sessions/"+handle+"/revoke", url.Values{"csrf": {csrf}})
	wantRedirect(t, "revoke", res, "/admin/sessions?msg=revoked")
	if c := payload(t, web.token(t)); c["sid"] != handle {
		t.Fatalf("sid %v, want %s", c["sid"], handle)
	}
	if b.holdsSession() {
		t.Fatal("session still exists")
	}
}

// Spec: sessions-and-logout / Revocation not confirmed
func TestBackchannelRevocationNotConfirmed(t *testing.T) {
	t.Parallel()
	web := newBCLApp(t)
	web.set(func(a *bclApp) { a.status = 500 })
	e := bclEnv(t, web, nil)
	b, handle := e.aliceAtWeb()
	a, csrf := e.signIn("admin", "admin-pass")
	res, _ := a.post("/admin/sessions/"+handle+"/revoke", url.Values{"csrf": {csrf}})
	wantRedirect(t, "revoke", res, "/admin/sessions?msg=revoked-unconfirmed")
	if b.holdsSession() {
		t.Fatal("session still exists")
	}
	web.token(t)
	_, body := a.get("/admin/sessions?msg=revoked-unconfirmed")
	if !strings.Contains(body, "did not confirm the back-channel logout") {
		t.Fatalf("no message for an unconfirmed revocation:\n%s", body)
	}
}

// Spec: sessions-and-logout / User disabled or deleted
func TestBackchannelUserDisabledOrDeleted(t *testing.T) {
	t.Parallel()
	web := newBCLApp(t)
	e := bclEnv(t, web, nil)
	a, csrf := e.signIn("admin", "admin-pass")
	alice := e.user("alice")

	// Saving the user without disabling ends nothing.
	b, handle := e.aliceAtWeb()
	res, _ := a.post("/admin/users/"+alice.ID, url.Values{"csrf": {csrf}, "username": {"alice"}, "email": {"alice@x.test"}})
	wantRedirect(t, "save", res, "/admin/users/"+alice.ID+"?msg=saved")
	if len(web.received()) != 0 || !b.holdsSession() {
		t.Fatal("saving an enabled user ended the session")
	}
	res, _ = a.post("/admin/users/"+alice.ID, url.Values{"csrf": {csrf}, "username": {"alice"}, "email": {"alice@x.test"}, "disabled": {"on"}})
	wantRedirect(t, "disable", res, "/admin/users/"+alice.ID+"?msg=saved")
	if c := payload(t, web.token(t)); c["sid"] != handle || c["sub"] != alice.ID {
		t.Fatalf("logout token %v", c)
	}
	if b.holdsSession() {
		t.Fatal("disabled user's session still exists")
	}

	// Deleting the user, in a fresh server.
	web2 := newBCLApp(t)
	e = bclEnv(t, web2, nil)
	a, csrf = e.signIn("admin", "admin-pass")
	b, handle = e.aliceAtWeb()
	res, _ = a.post("/admin/users/"+e.user("alice").ID+"/delete", url.Values{"csrf": {csrf}})
	wantRedirect(t, "delete", res, "/admin/users?msg=deleted")
	if c := payload(t, web2.token(t)); c["sid"] != handle {
		t.Fatalf("logout token %v", c)
	}
	if b.holdsSession() {
		t.Fatal("deleted user's session still exists")
	}
}

// samlAndWeb signs alice in to the seeded SAML provider (with an SLO URL)
// and to web, and returns the SessionIndex the SP was given.
func (e *env) samlAndWeb() string {
	e.t.Helper()
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.SLOURL = "http://sp.test/slo" })
	b, _ := e.signIn("alice", "alice-pass")
	_, body := b.follow(b.get("/saml/idp-init?sp=" + url.QueryEscape(spEntity)))
	_, xml, _ := samlResponse(e.t, body)
	b.code(webQuery)
	return regexp.MustCompile(`SessionIndex="([^"]+)"`).FindStringSubmatch(xml)[1]
}

// spLogout sends the SP's LogoutRequest for alice's session from a browser
// without cookies and returns the decoded LogoutResponse.
func (e *env) spLogout(idx string) string {
	e.t.Helper()
	lr := `<samlp:LogoutRequest ` + samlNS + ` ID="_lr" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>` + spEntity +
		`</saml:Issuer><saml:NameID>alice@x.test</saml:NameID><samlp:SessionIndex>` + idx + `</samlp:SessionIndex></samlp:LogoutRequest>`
	res, _ := e.browser().get("/saml/slo?" + url.Values{"SAMLRequest": {deflateB64(lr)}}.Encode())
	loc, _ := url.Parse(res.Header.Get("Location"))
	data, err := saml.DecodeRedirect(loc.Query().Get("SAMLResponse"))
	if res.StatusCode != http.StatusSeeOther || err != nil {
		e.t.Fatalf("LogoutRequest: %d %v", res.StatusCode, err)
	}
	if r, err := saml.ParseLogoutResponse(data); err != nil || r.Status.Code.Value != saml.StatusSuccess {
		e.t.Fatalf("LogoutResponse %v %s", err, data)
	}
	return string(data)
}

// Spec: sessions-and-logout / Logout started by a SAML provider (back-channel)
func TestBackchannelSAMLInitiated(t *testing.T) {
	t.Parallel()
	web := newBCLApp(t)
	e := bclEnv(t, web, nil)
	resp := e.spLogout(e.samlAndWeb())
	web.token(t)
	if strings.Contains(resp, saml.StatusPartialLogout) {
		t.Fatalf("PartialLogout although web confirmed: %s", resp)
	}
}

// Spec: sessions-and-logout / Partial logout reported to a SAML provider
func TestBackchannelPartialLogoutToSAML(t *testing.T) {
	t.Parallel()
	web := newBCLApp(t)
	web.set(func(a *bclApp) { a.status = 500 })
	e := bclEnv(t, web, nil)
	resp := e.spLogout(e.samlAndWeb())
	web.token(t)
	if !strings.Contains(resp, saml.StatusPartialLogout) {
		t.Fatalf("no PartialLogout: %s", resp)
	}
}

// Spec: sessions-and-logout / Reset sends nothing
func TestBackchannelResetSendsNothing(t *testing.T) {
	t.Parallel()
	web := newBCLApp(t)
	e := bclEnv(t, web, nil, withAPI)
	b, _ := e.aliceAtWeb()
	if st, body := e.testAPI("/test/reset", apiKey, ""); st != 204 {
		t.Fatalf("reset: %d %s", st, body)
	}
	if b.holdsSession() {
		t.Fatal("session survived the reset")
	}
	if r := web.received(); len(r) != 0 {
		t.Fatalf("reset sent a logout token: %+v", r)
	}
}

// ---- faults ----

// logoutTokenWithFault signs alice in to web with the given fault and
// returns the logout token web receives when she logs out, with the ID
// token's claims (unchecked).
func logoutTokenWithFault(t *testing.T, fault string) (e *env, lt string, id map[string]any) {
	t.Helper()
	web := newBCLApp(t)
	e = bclEnv(t, web, nil)
	e.setClientFault("web", fault)
	b, tok := e.webTokens(with(webQuery, "nonce", "n-1"))
	b.signOut("/logout")
	return e, web.token(t), payload(t, tok["id_token"].(string))
}

// Spec: sessions-and-logout / Broken logout tokens
func TestLogoutTokenFaults(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		fault string
		check func(e *env, lt string, c map[string]any) bool
	}{
		{"logout_expired", func(e *env, lt string, c map[string]any) bool {
			exp, _ := c["exp"].(float64)
			return e.verifiesWithJWKS(lt) && int64(exp) < time.Now().Unix()
		}},
		{"logout_wrong_audience", func(e *env, lt string, c map[string]any) bool {
			return e.verifiesWithJWKS(lt) && c["aud"] != "web" && c["aud"] != nil
		}},
		{"logout_wrong_issuer", func(e *env, lt string, c map[string]any) bool {
			return e.verifiesWithJWKS(lt) && c["iss"] != e.ts.URL && c["iss"] != nil
		}},
		{"logout_bad_signature", func(e *env, lt string, c map[string]any) bool {
			return !e.verifiesWithJWKS(lt) && c["aud"] == "web" && c["iss"] == e.ts.URL
		}},
		{"logout_nonce", func(e *env, lt string, c map[string]any) bool {
			_, has := c["nonce"]
			return e.verifiesWithJWKS(lt) && has
		}},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			e, lt, _ := logoutTokenWithFault(t, tc.fault)
			if c := payload(t, lt); !tc.check(e, lt, c) {
				t.Fatalf("logout token not broken as %s: %v", tc.fault, c)
			}
			// The admin form offers the fault.
			a, _ := e.signIn("admin", "admin-pass")
			if _, body := a.get("/admin/clients/web"); !strings.Contains(body, `<option value="`+tc.fault+`" selected>`) {
				t.Fatalf("admin form does not offer %s", tc.fault)
			}
		})
	}
}

// Spec: sessions-and-logout / Sign-in tokens unaffected
func TestLogoutFaultLeavesSignInTokens(t *testing.T) {
	t.Parallel()
	for _, fault := range []string{"logout_expired", "logout_wrong_audience", "logout_wrong_issuer", "logout_bad_signature", "logout_nonce"} {
		t.Run(fault, func(t *testing.T) {
			e := bclEnv(t, newBCLApp(t), nil)
			e.setClientFault("web", fault)
			_, tok := e.webTokens(with(webQuery, "nonce", "n-1"))
			e.idClaims(tok["id_token"].(string)) // verifies and is not expired
			id := payload(t, tok["id_token"].(string))
			iat, _ := id["iat"].(float64)
			exp, _ := id["exp"].(float64)
			if id["iss"] != e.ts.URL || id["aud"] != "web" || id["nonce"] != "n-1" || time.Duration(exp-iat)*time.Second != e.srv.cfg.Tokens.IDTokenTTL.Duration {
				t.Fatalf("ID token %v", id)
			}
			at := e.idClaims(tok["access_token"].(string))
			if at["iss"] != e.ts.URL || at["aud"] != "web" {
				t.Fatalf("access token %v", at)
			}
		})
	}
}

// Spec: sessions-and-logout / Token faults leave logout tokens alone
func TestTokenFaultsLeaveLogoutTokens(t *testing.T) {
	t.Parallel()
	for _, fault := range []string{"bad_signature", "expired", "wrong_audience", "wrong_issuer", "missing_nonce", "wrong_nonce", "unknown_kid"} {
		t.Run(fault, func(t *testing.T) {
			e, lt, id := logoutTokenWithFault(t, fault)
			c := payload(t, lt)
			exp, _ := c["exp"].(float64)
			if !e.verifiesWithJWKS(lt) || c["aud"] != "web" || c["iss"] != e.ts.URL || int64(exp) <= time.Now().Unix() || c["sid"] != id["sid"] {
				t.Fatalf("logout token changed by %s: %v", fault, c)
			}
			kids, _ := e.publishedKeys()
			if !slices.Contains(kids, jwtKID(t, lt)) {
				t.Fatalf("logout token kid %s not published", jwtKID(t, lt))
			}
		})
	}
}

// sessionValue returns the browser's session cookie value.
func (b *browser) sessionValue() string {
	u, _ := url.Parse(b.e.ts.URL)
	for _, c := range b.c.Jar.Cookies(u) {
		if c.Name == sessionCookie {
			return c.Value
		}
	}
	return ""
}

// Spec: sessions-and-logout / Step-up keeps the apps
func TestStepUpKeepsApps(t *testing.T) {
	t.Parallel()
	web, api := newBCLApp(t), newBCLApp(t)
	e := bclEnv(t, web, api)
	b, _ := e.signIn("alice", "alice-pass")
	_, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {b.code(apiQuery)},
		"redirect_uri": {"http://api.test/cb"}}, "api", "api-secret")
	sid := e.idClaims(tok["id_token"].(string))["sid"]
	before := b.sessionValue()

	// web asks for MFA: alice enrols TOTP in the step-up.
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"},
		"scope": {"openid"}, "acr_values": {"mfa"}}
	_, body := b.follow(b.get("/authorize?" + q.Encode()))
	code, _ := totp.Code(match(t, reSecret, body), time.Now())
	res, _ := b.follow(b.post("/login/enroll/totp", url.Values{"flow": {match(t, reFlow, body)}, "code": {code}}))
	callbackParams(t, res)
	if after := b.sessionValue(); after == "" || after == before {
		t.Fatal("the session cookie was not replaced")
	}
	if _, ok := e.srv.sessions.get(before); ok {
		t.Fatal("the cookie from before the step-up still works")
	}

	if res, _ := b.signOut("/logout"); res.StatusCode != 200 {
		t.Fatalf("logout: %d", res.StatusCode)
	}
	claims := e.idClaims(api.token(t))
	if claims["sid"] != sid {
		t.Errorf("logout token sid %v, want %v", claims["sid"], sid)
	}
}

// Spec: sessions-and-logout / Another user starts fresh
func TestOtherUserStartsFresh(t *testing.T) {
	t.Parallel()
	api := newBCLApp(t)
	e := bclEnv(t, nil, api)
	b, _ := e.signIn("alice", "alice-pass")
	b.code(apiQuery)
	// bob signs in in the same browser.
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"},
		"scope": {"openid"}, "prompt": {"login"}}
	_, body := b.follow(b.get("/authorize?" + q.Encode()))
	_, body = b.follow(b.password(body, "bob", "bob-pass"))
	code, _ := totp.Code(bobSeed, time.Now())
	res, _ := b.follow(b.post("/login/totp", url.Values{"flow": {match(t, reFlow, body)}, "code": {code}}))
	callbackParams(t, res)
	if res, _ := b.signOut("/logout"); res.StatusCode != 200 {
		t.Fatalf("logout: %d", res.StatusCode)
	}
	if n := len(api.received()); n != 0 {
		t.Errorf("alice's app got %d logout requests after bob's sign-out", n)
	}
}
