package server

import (
	"encoding/json"
	"html"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
)

// ---- client setting and discovery ----

// Spec: sessions-and-logout / Set in the configuration (front-channel)
func TestFrontchannelSetInConfig(t *testing.T) {
	e := newEnvCfg(t, func(c *config.Config) {
		c.Clients[0].FrontchannelLogoutURI = "http://app.test/fcl?x=1"
		c.Clients[0].FrontchannelLogoutSessionRequired = true
	})
	a, _ := e.signIn("admin", "admin-pass")
	res, body := a.get("/admin/clients/web")
	if res.StatusCode != 200 || !strings.Contains(body, `name="frontchannel_logout_uri" value="http://app.test/fcl?x=1"`) ||
		!strings.Contains(body, `name="frontchannel_logout_session_required" checked`) {
		t.Fatalf("client page: %d\n%s", res.StatusCode, body)
	}
}

// Spec: sessions-and-logout / Set through registration (front-channel)
func TestFrontchannelSetThroughRegistration(t *testing.T) {
	e := newEnvCfg(t, withRegistration)
	st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://app.test/cb"],"frontchannel_logout_uri":"https://app.test/fcl","frontchannel_logout_session_required":true}`)
	if st != http.StatusCreated || out["frontchannel_logout_uri"] != "https://app.test/fcl" || out["frontchannel_logout_session_required"] != true {
		t.Fatalf("register: %d %v", st, out)
	}
	tok, uri := out["registration_access_token"].(string), out["registration_client_uri"].(string)
	st, out = e.regCall("GET", uri, tok, "")
	if st != 200 || out["frontchannel_logout_uri"] != "https://app.test/fcl" || out["frontchannel_logout_session_required"] != true {
		t.Fatalf("read: %d %v", st, out)
	}
	c, err := e.srv.store.Client(out["client_id"].(string))
	if err != nil || c.FrontchannelLogoutURI != "https://app.test/fcl" || !c.FrontchannelLogoutSessionRequired {
		t.Fatalf("stored: %+v %v", c, err)
	}
	// An update without the fields removes them, like other metadata.
	st, out = e.regCall("PUT", uri, tok, `{"redirect_uris":["http://app.test/cb"]}`)
	if _, has := out["frontchannel_logout_uri"]; st != 200 || has || out["frontchannel_logout_session_required"] == true {
		t.Fatalf("update: %d %v", st, out)
	}
}

// Spec: sessions-and-logout / Invalid URI (front-channel)
func TestFrontchannelInvalidURI(t *testing.T) {
	e := newEnvCfg(t, withRegistration)
	n := len(e.srv.store.Clients())
	bad := []string{"/fcl", "ftp://app.test/fcl", "http://app.test/fcl#x", "http://user:pw@app.test/fcl", "http://app.test;script-src/fcl",
		"http://app.test%3Bscript-src/fcl", "http://app.test,evil.test/fcl"}
	for _, u := range bad {
		body, _ := json.Marshal(map[string]any{"redirect_uris": []string{"http://app.test/cb"}, "frontchannel_logout_uri": u})
		if st, out := e.regCall("POST", "/register", "", string(body)); st != http.StatusBadRequest || out["error"] != "invalid_client_metadata" {
			t.Errorf("register %s: %d %v", u, st, out)
		}
	}
	if st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://app.test/cb"],"frontchannel_logout_uri":7}`); st != 400 || out["error"] != "invalid_client_metadata" {
		t.Errorf("register non-string: %d %v", st, out)
	}
	if st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://app.test/cb"],"frontchannel_logout_session_required":"yes"}`); st != 400 || out["error"] != "invalid_client_metadata" {
		t.Errorf("register non-boolean: %d %v", st, out)
	}
	if len(e.srv.store.Clients()) != n {
		t.Fatal("invalid registration created a client")
	}

	a, csrf := e.signIn("admin", "admin-pass")
	for _, u := range bad {
		form := url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "mfa": {"optional"}, "frontchannel_logout_uri": {u}}
		res, body := a.post("/admin/clients/web", form)
		wantStatus(t, "admin form "+u, res, body, 400, "Front-channel logout URI")
		form.Set("client_id", "new-client")
		res, body = a.post("/admin/clients/new", form)
		wantStatus(t, "admin new "+u, res, body, 400, "Front-channel logout URI")
	}
	if c, _ := e.srv.store.Client("web"); c.FrontchannelLogoutURI != "" {
		t.Fatalf("invalid URI saved: %+v", c)
	}
	if _, err := e.srv.store.Client("new-client"); err == nil {
		t.Fatal("client with an invalid URI created")
	}
	// A valid one is saved, with the checkbox.
	res, _ := a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "mfa": {"optional"},
		"frontchannel_logout_uri": {"https://app.test:8443/fcl"}, "frontchannel_logout_session_required": {"on"}})
	wantRedirect(t, "admin save", res, "/admin/clients/web?msg=saved")
	if c, _ := e.srv.store.Client("web"); c.FrontchannelLogoutURI != "https://app.test:8443/fcl" || !c.FrontchannelLogoutSessionRequired {
		t.Fatalf("saved: %+v", c)
	}
}

// Spec: sessions-and-logout / Advertised in discovery (front-channel)
func TestFrontchannelAdvertised(t *testing.T) {
	e := newEnvCfg(t, withTenant)
	for _, p := range []string{"/.well-known/openid-configuration", "/" + tenant + "/v2.0/.well-known/openid-configuration"} {
		d := e.discovery(p)
		if d["frontchannel_logout_supported"] != true || d["frontchannel_logout_session_supported"] != true {
			b, _ := json.Marshal(d)
			t.Fatalf("%s: %s", p, b)
		}
	}
}

// ---- frames on the signed-out page ----

// fclFrame is an iframe on a page, with its attributes unescaped.
type fclFrame map[string]string

var (
	reIframe    = regexp.MustCompile(`<iframe\b[^>]*>`)
	reFrameAttr = regexp.MustCompile(`\s([a-z-]+)(?:="([^"]*)")?`)
)

// frames returns the page's iframes.
func frames(body string) []fclFrame {
	var out []fclFrame
	for _, tag := range reIframe.FindAllString(body, -1) {
		f := fclFrame{}
		for _, m := range reFrameAttr.FindAllStringSubmatch(strings.TrimPrefix(tag, "<iframe"), -1) {
			f[m[1]] = html.UnescapeString(m[2])
		}
		out = append(out, f)
	}
	return out
}

// srcs returns the frames' src attributes, sorted.
func srcs(fs []fclFrame) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f["src"])
	}
	slices.Sort(out)
	return out
}

var (
	app2Query  = url.Values{"client_id": {"app2"}, "redirect_uri": {"http://app2.test/cb"}, "response_type": {"code"}, "scope": {"openid"}}
	otherQuery = url.Values{"client_id": {"other"}, "redirect_uri": {"http://other.test/cb"}, "response_type": {"code"}, "scope": {"openid"}}
)

// fclEnv starts the IdP with clients web, app2 and other, giving each named
// in uris that front-channel logout URI.
func fclEnv(t *testing.T, uris map[string]string, more ...func(*config.Config)) *env {
	t.Helper()
	return newEnvCfg(t, func(c *config.Config) {
		c.Clients = append(c.Clients,
			config.ClientSeed{ClientID: "app2", ClientSecret: "app2-secret", RedirectURIs: []string{"http://app2.test/cb"}},
			config.ClientSeed{ClientID: "other", ClientSecret: "other-secret", RedirectURIs: []string{"http://other.test/cb"}})
		for i := range c.Clients {
			if u, ok := uris[c.Clients[i].ClientID]; ok {
				c.Clients[i].FrontchannelLogoutURI = u
			}
		}
		for _, m := range more {
			m(c)
		}
	})
}

// hasFrameSrc reports whether a response's policy has a frame-src.
func hasFrameSrc(res *http.Response) bool {
	return strings.Contains(res.Header.Get("Content-Security-Policy"), "frame-src")
}

// Spec: sessions-and-logout / Logout at the identity provider (front-channel)
func TestFrontchannelLogoutAtIdP(t *testing.T) {
	e := fclEnv(t, map[string]string{"web": "http://app.test/fcl", "app2": "https://app2.test/logout?from=idp"})
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	b.code(app2Query)
	res, body := b.signOut("/logout")
	fs := frames(body)
	if res.StatusCode != 200 || len(fs) != 2 {
		t.Fatalf("logout: %d, %d frames\n%s", res.StatusCode, len(fs), body)
	}
	if got := srcs(fs); !slices.Equal(got, []string{"http://app.test/fcl", "https://app2.test/logout?from=idp"}) {
		t.Fatalf("frame URLs %v", got)
	}
	for _, f := range fs {
		if _, has := f["sandbox"]; !has || f["sandbox"] != "allow-scripts allow-same-origin" ||
			!slices.Contains(strings.Fields(f["class"]), "app-frontchannel") {
			t.Fatalf("frame %v", f)
		}
	}
	if !listed(body, "Notified", "web") || !listed(body, "Notified", "app2") {
		t.Fatalf("clients not listed as notified:\n%s", body)
	}
	if b.holdsSession() {
		t.Fatal("session still exists")
	}
}

// Spec: sessions-and-logout / Client not used in the session (front-channel)
func TestFrontchannelClientNotUsed(t *testing.T) {
	e := fclEnv(t, map[string]string{"web": "http://app.test/fcl", "other": "http://other.test/fcl"})
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	b.code(app2Query) // used, but without a URI
	_, body := b.signOut("/logout")
	if got := srcs(frames(body)); !slices.Equal(got, []string{"http://app.test/fcl"}) {
		t.Fatalf("frame URLs %v\n%s", got, body)
	}
	if listed(body, "Notified", "other") || listed(body, "Notified", "app2") {
		t.Fatalf("client without a frame listed as notified:\n%s", body)
	}
}

// Spec: sessions-and-logout / No browser
func TestFrontchannelNoBrowser(t *testing.T) {
	e := fclEnv(t, map[string]string{"web": "http://app.test/fcl"})
	b, handle := e.aliceAtWeb()
	a, csrf := e.signIn("admin", "admin-pass")
	res, body := a.post("/admin/sessions/"+handle+"/revoke", url.Values{"csrf": {csrf}})
	wantRedirect(t, "revoke", res, "/admin/sessions?msg=revoked")
	if len(frames(body)) != 0 || hasFrameSrc(res) {
		t.Fatalf("revoke answer has frames: %v\n%s", res.Header, body)
	}
	res, body = a.get(res.Header.Get("Location"))
	if res.StatusCode != 200 || len(frames(body)) != 0 || hasFrameSrc(res) {
		t.Fatalf("admin page after revoke: %d %v\n%s", res.StatusCode, res.Header, body)
	}
	if b.holdsSession() {
		t.Fatal("session still exists")
	}
}

// Spec: sessions-and-logout / Logout without a session (front-channel)
func TestFrontchannelLogoutWithoutSession(t *testing.T) {
	e := fclEnv(t, map[string]string{"web": "http://app.test/fcl"})
	res, body := e.browser().signOut("/logout")
	if res.StatusCode != 200 || len(frames(body)) != 0 || hasFrameSrc(res) {
		t.Fatalf("logout without a session: %d %v\n%s", res.StatusCode, res.Header, body)
	}
}

// ---- the frame URL ----

// frameQuery returns the query of the page's only frame.
func frameQuery(t *testing.T, body string) url.Values {
	t.Helper()
	fs := frames(body)
	if len(fs) != 1 {
		t.Fatalf("%d frames, want 1\n%s", len(fs), body)
	}
	u, err := url.Parse(fs[0]["src"])
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}

func withSession(id string) func(*config.Config) {
	return func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == id {
				c.Clients[i].FrontchannelLogoutSessionRequired = true
			}
		}
	}
}

// Spec: sessions-and-logout / Session required
func TestFrontchannelSessionRequired(t *testing.T) {
	e := fclEnv(t, map[string]string{"web": "http://app.test/fcl?x=1"}, withSession("web"))
	b, tok := e.webTokens(webQuery)
	id := payload(t, tok["id_token"].(string))
	_, body := b.signOut("/logout")
	q := frameQuery(t, body)
	if q.Get("x") != "1" || q.Get("iss") != e.srv.oidcIssuer || q.Get("iss") != id["iss"] || q.Get("sid") == "" || q.Get("sid") != id["sid"] {
		t.Fatalf("frame query %v, ID token %v", q, id)
	}
	if fs := frames(body); !strings.HasPrefix(fs[0]["src"], "http://app.test/fcl?") {
		t.Fatalf("frame URL %s", fs[0]["src"])
	}
}

// Spec: sessions-and-logout / Tenant issuer (front-channel)
func TestFrontchannelTenantIssuer(t *testing.T) {
	e := fclEnv(t, map[string]string{"web": "http://app.test/fcl"}, withSession("web"), withTenant)
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	res, body := b.get("/" + tenant + "/oauth2/v2.0/logout")
	if q := frameQuery(t, body); res.StatusCode != 200 || q.Get("iss") != e.ts.URL+"/"+tenant+"/v2.0" {
		t.Fatalf("logout: %d, frame query %v", res.StatusCode, q)
	}
}

// Spec: sessions-and-logout / Session not required
func TestFrontchannelSessionNotRequired(t *testing.T) {
	e := fclEnv(t, map[string]string{"web": "http://app.test/fcl"})
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	_, body := b.signOut("/logout")
	if fs := frames(body); len(fs) != 1 || fs[0]["src"] != "http://app.test/fcl" {
		t.Fatalf("frames %v", fs)
	}
}

// ---- content security policy ----

// directives splits a policy into its directives, keyed by name.
func directives(csp string) map[string]string {
	out := map[string]string{}
	for _, d := range strings.Split(csp, ";") {
		f := strings.Fields(d)
		if len(f) > 0 {
			out[f[0]] = strings.Join(f[1:], " ")
		}
	}
	return out
}

// noInlineCode fails when a page has an inline script, style or event
// handler (as the web-ui check does for every page).
func noInlineCode(t *testing.T, name, body string) {
	t.Helper()
	if strings.Contains(body, ` style="`) || strings.Contains(body, "<style") || regexp.MustCompile(`\son[a-z]+="`).MatchString(body) {
		t.Errorf("%s has an inline style or event handler", name)
	}
	for _, tag := range reScriptTag.FindAllString(body, -1) {
		if !strings.Contains(tag, ` src="/static/`) {
			t.Errorf("%s has an inline script: %s", name, tag)
		}
	}
}

// Spec: sessions-and-logout / Policy with frames
func TestFrontchannelPolicyWithFrames(t *testing.T) {
	e := fclEnv(t, map[string]string{"web": "http://app.test:8081/fcl", "app2": "https://other.test/fcl", "other": "HTTP://App.Test:8081/second"})
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	b.code(app2Query)
	b.code(otherQuery) // the same origin as web, in other letter case
	res, body := b.signOut("/logout")
	csp := res.Header.Get("Content-Security-Policy")
	d := directives(csp)
	if len(frames(body)) != 3 || d["frame-src"] != "http://app.test:8081 https://other.test" {
		t.Fatalf("policy %q with %d frames", csp, len(frames(body)))
	}
	if d["script-src"] != "'self'" || d["style-src"] != "'self'" || d["frame-ancestors"] != "'none'" || strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("policy %q", csp)
	}
	noInlineCode(t, "signed-out page with frames", body)

	// Without frame-src, the policy is the one every other page has.
	login, _ := e.browser().get("/login")
	delete(d, "frame-src")
	if want := directives(login.Header.Get("Content-Security-Policy")); !maps.Equal(d, want) {
		t.Fatalf("policy without frame-src %v, login page's %v", d, want)
	}
}

// Spec: sessions-and-logout / Other pages unchanged
func TestFrontchannelOtherPagesUnchanged(t *testing.T) {
	e := fclEnv(t, map[string]string{"web": "http://app.test/fcl"})
	b := e.browser()
	res, _ := b.get("/login")
	if hasFrameSrc(res) {
		t.Fatalf("login page: %v", res.Header)
	}
	b, _ = e.signIn("alice", "alice-pass")
	b.code(app2Query) // a client without a front-channel URI
	res, _ = b.get("/account")
	if res.StatusCode != 200 || hasFrameSrc(res) {
		t.Fatalf("account page: %d %v", res.StatusCode, res.Header)
	}
	res, body := b.signOut("/logout")
	if res.StatusCode != 200 || len(frames(body)) != 0 || hasFrameSrc(res) {
		t.Fatalf("signed-out page without frames: %d %v", res.StatusCode, res.Header)
	}
}

// Spec: sessions-and-logout / Invalid URI (front-channel)
// A URI that got into the store without the checks (an edited data file)
// gets no frame and cannot change the policy.
func TestFrontchannelPolicyInjection(t *testing.T) {
	for _, uri := range []string{
		"http://app.test;script-src/fcl", "http://app.test%3Bscript-src%20'unsafe-inline'/fcl", "http://app.test,evil.test/fcl",
		`http://app.test%22/fcl`, "http://app.test%20https:/fcl", "http://*/fcl", "http://user:pw@app.test/fcl",
	} {
		e := fclEnv(t, nil)
		c, _ := e.srv.store.Client("web")
		c.FrontchannelLogoutURI = uri
		if err := e.srv.store.PutClient(c, false); err != nil {
			t.Fatal(err)
		}
		b, _ := e.signIn("alice", "alice-pass")
		b.code(webQuery)
		res, body := b.signOut("/logout")
		if csp := res.Header.Get("Content-Security-Policy"); res.StatusCode != 200 || len(frames(body)) != 0 || hasFrameSrc(res) ||
			strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "evil") {
			t.Errorf("%s: %d, policy %q, frames %v", uri, res.StatusCode, csp, frames(body))
		}
	}
}

// ---- continuing after the frames ----

var reContinue = regexp.MustCompile(`<a [^>]*href="(/logout/continue\?state=[^"]+)"[^>]*>`)

// continueLink returns the page's continue link, failing without one.
func continueLink(t *testing.T, body string) string {
	t.Helper()
	m := reContinue.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no continue link\n%s", body)
	}
	if !strings.Contains(m[0], "ma-btn--primary") || !strings.Contains(body, ">Continue</a>") {
		t.Fatalf("continue link %s", m[0])
	}
	return html.UnescapeString(m[1])
}

// Spec: sessions-and-logout / Post-logout redirect
func TestFrontchannelPostLogoutRedirect(t *testing.T) {
	e := fclEnv(t, map[string]string{"web": "http://app.test/fcl"})
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	res, body := b.signOut("/logout?" + url.Values{"client_id": {"web"}, "post_logout_redirect_uri": {"http://app.test/"}, "state": {"s1"}}.Encode())
	if res.StatusCode != 200 || res.Header.Get("Location") != "" || len(frames(body)) != 1 || !hasFrameSrc(res) || !listed(body, "Notified", "web") {
		t.Fatalf("logout: %d %v\n%s", res.StatusCode, res.Header, body)
	}
	if b.holdsSession() {
		t.Fatal("session still exists while the frames load")
	}
	noInlineCode(t, "frames page", body)
	link := continueLink(t, body)
	if !strings.Contains(body, `data-logout-continue`) {
		t.Fatalf("no data-logout-continue for app.js\n%s", body)
	}
	res, _ = b.get(link)
	wantRedirect(t, "continue", res, "http://app.test/?state=s1")
}

// Spec: sessions-and-logout / Logout started by a SAML provider (front-channel)
func TestFrontchannelSAMLInitiated(t *testing.T) {
	e := fclEnv(t, map[string]string{"web": "http://app.test/fcl"})
	idx := e.samlAndWeb()
	lr := `<samlp:LogoutRequest ` + samlNS + ` ID="_lr" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>` + spEntity +
		`</saml:Issuer><saml:NameID>alice@x.test</saml:NameID><samlp:SessionIndex>` + idx + `</samlp:SessionIndex></samlp:LogoutRequest>`
	sp := e.browser() // the SP's cross-site request: no cookies
	res, body := sp.get("/saml/slo?" + url.Values{"SAMLRequest": {deflateB64(lr)}, "RelayState": {"rs"}}.Encode())
	if res.StatusCode != 200 || len(frames(body)) != 1 || frames(body)[0]["src"] != "http://app.test/fcl" {
		t.Fatalf("LogoutRequest: %d %v\n%s", res.StatusCode, res.Header, body)
	}
	res, _ = sp.get(continueLink(t, body))
	loc, _ := url.Parse(res.Header.Get("Location"))
	if res.StatusCode != http.StatusSeeOther || loc.Host != "sp.test" || loc.Query().Get("RelayState") != "rs" {
		t.Fatalf("continue: %d %s", res.StatusCode, loc)
	}
	data, err := saml.DecodeRedirect(loc.Query().Get("SAMLResponse"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := saml.ParseLogoutResponse(data)
	if err != nil || r.InResponseTo != "_lr" || r.Status.Code.Value != saml.StatusSuccess || strings.Contains(string(data), saml.StatusPartialLogout) {
		t.Fatalf("LogoutResponse %v %s", err, data)
	}
}

// Spec: sessions-and-logout / Continue link used twice or invented
func TestFrontchannelContinueTwiceOrInvented(t *testing.T) {
	e := fclEnv(t, map[string]string{"web": "http://app.test/fcl"})
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	_, body := b.signOut("/logout?" + url.Values{"client_id": {"web"}, "post_logout_redirect_uri": {"http://app.test/"}}.Encode())
	link := continueLink(t, body)
	// A LogoutResponse naming the waiting state can't finish it either.
	state := strings.TrimPrefix(link, "/logout/continue?state=")
	lresp := `<samlp:LogoutResponse ` + samlNS + ` ID="_r" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" InResponseTo=""><saml:Issuer>` + spEntity +
		`</saml:Issuer><samlp:Status><samlp:StatusCode Value="` + saml.StatusSuccess + `"/></samlp:Status></samlp:LogoutResponse>`
	if res, _ := b.get("/saml/slo?" + url.Values{"SAMLResponse": {deflateB64(lresp)}, "RelayState": {state}}.Encode()); res.StatusCode != 200 || res.Header.Get("Location") != "" {
		t.Fatalf("LogoutResponse for the waiting state: %d %v", res.StatusCode, res.Header)
	}
	res, _ := b.get(link)
	wantRedirect(t, "first use", res, "http://app.test/")
	for _, u := range []string{link, "/logout/continue?state=made-up", "/logout/continue"} {
		res, body := b.get(u)
		if res.StatusCode != 400 || res.Header.Get("Location") != "" || !strings.Contains(body, "already finished or expired") {
			t.Errorf("%s: %d %v\n%s", u, res.StatusCode, res.Header, body)
		}
	}

	// A logout still visiting SAML providers can't be skipped to its end.
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.SLOURL = "http://sp.test/slo" })
	b, _ = e.signIn("alice", "alice-pass")
	b.follow(b.get("/saml/idp-init?sp=" + url.QueryEscape(spEntity)))
	b.code(webQuery)
	res, _ = b.signOut("/logout")
	loc, _ := url.Parse(res.Header.Get("Location"))
	if res.StatusCode != http.StatusSeeOther || loc.Host != "sp.test" {
		t.Fatalf("logout with a SAML provider: %d %s", res.StatusCode, loc)
	}
	relay := loc.Query().Get("RelayState")
	if res, _ := b.get("/logout/continue?state=" + url.QueryEscape(relay)); res.StatusCode != 400 || res.Header.Get("Location") != "" {
		t.Fatalf("continue during the SAML visits: %d %v", res.StatusCode, res.Header)
	}
	if _, ok := e.srv.logouts.get(relay); !ok {
		t.Fatal("refused continue ended the logout in progress")
	}
}

// Spec: sessions-and-logout / No frames, no extra page
func TestFrontchannelNoFramesNoExtraPage(t *testing.T) {
	e := fclEnv(t, map[string]string{"app2": "http://app2.test/fcl"}) // not used below
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	res, _ := b.signOut("/logout?" + url.Values{"client_id": {"web"}, "post_logout_redirect_uri": {"http://app.test/"}}.Encode())
	wantRedirect(t, "logout", res, "http://app.test/")
	if hasFrameSrc(res) {
		t.Fatalf("redirect with frame-src: %v", res.Header)
	}
}

// ---- with back-channel logout ----

// Spec: sessions-and-logout / Both URIs
func TestFrontchannelAndBackchannel(t *testing.T) {
	bcl := newBCLApp(t)
	e := fclEnv(t, map[string]string{"web": "http://app.test/fcl"}, func(c *config.Config) { c.Clients[0].BackchannelLogoutURI = bcl.uri() })
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	res, body := b.signOut("/logout")
	bcl.token(t) // received before the answer arrived
	if res.StatusCode != 200 || srcs(frames(body))[0] != "http://app.test/fcl" || len(frames(body)) != 1 ||
		!listed(body, "Signed out", "web") || !listed(body, "Notified", "web") {
		t.Fatalf("logout: %d\n%s", res.StatusCode, body)
	}
}

// Spec: sessions-and-logout / Back-channel failure next to a frame
func TestFrontchannelNextToBackchannelFailure(t *testing.T) {
	api := newBCLApp(t)
	api.set(func(a *bclApp) { a.status = 500 })
	e := fclEnv(t, map[string]string{"web": "http://app.test/fcl"}, func(c *config.Config) {
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "api", ClientSecret: "api-secret", RedirectURIs: []string{"http://api.test/cb"},
			BackchannelLogoutURI: api.uri()})
	})
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	b.code(apiQuery)
	res, body := b.signOut("/logout")
	api.token(t)
	if res.StatusCode != 200 || !listed(body, "Not confirmed", "api") || !listed(body, "Notified", "web") || listed(body, "Notified", "api") ||
		!slices.Equal(srcs(frames(body)), []string{"http://app.test/fcl"}) {
		t.Fatalf("logout: %d\n%s", res.StatusCode, body)
	}
}

// ---- faults ----

// Spec: sessions-and-logout / Broken frame URLs
func TestFrontchannelFaults(t *testing.T) {
	e := fclEnv(t, map[string]string{"web": "http://app.test/fcl", "app2": "http://app2.test/fcl"}, func(c *config.Config) {
		for i := range c.Clients {
			switch c.Clients[i].ClientID {
			case "web":
				c.Clients[i].Fault = faultFrontchannelWrongIss
			case "app2":
				c.Clients[i].Fault = faultFrontchannelWrongSid
			}
		}
	})
	b, handle := e.aliceAtWeb()
	b.code(app2Query)
	_, body := b.signOut("/logout")
	got := map[string]url.Values{}
	for _, f := range frames(body) {
		u, _ := url.Parse(f["src"])
		got[u.Host] = u.Query()
	}
	web, app2 := got["app.test"], got["app2.test"]
	if web.Get("iss") != e.srv.oidcIssuer+"/wrong-issuer" || web.Get("sid") != handle {
		t.Fatalf("web's frame query %v, session %s", web, handle)
	}
	if app2.Get("iss") != e.srv.oidcIssuer || app2.Get("sid") == "" || app2.Get("sid") == handle {
		t.Fatalf("app2's frame query %v, session %s", app2, handle)
	}
	if _, ok := e.srv.sessions.get(app2.Get("sid")); ok {
		t.Fatal("wrong sid names a session")
	}
	e.srv.sessions.each(func(_ string, x *Session) {
		if x.Handle == app2.Get("sid") {
			t.Fatal("wrong sid is a session's handle")
		}
	})
}

// Spec: sessions-and-logout / Sign-in unaffected
func TestFrontchannelFaultLeavesSignIn(t *testing.T) {
	e := fclEnv(t, map[string]string{"web": "http://app.test/fcl"}, withSession("web"), func(c *config.Config) { c.Clients[0].Fault = faultFrontchannelWrongSid })
	b, tok := e.webTokens(with(webQuery, "nonce", "n-1"))
	id := e.idClaims(tok["id_token"].(string))
	if id == nil || id["aud"] != "web" || id["nonce"] != "n-1" || id["iss"] != e.srv.oidcIssuer {
		t.Fatalf("ID token %v", id)
	}
	var handle string
	e.srv.sessions.each(func(_ string, x *Session) { handle = x.Handle })
	if id["sid"] != handle {
		t.Fatalf("sid %v, session %s", id["sid"], handle)
	}
	// The frame then carries a sid of no session.
	_, body := b.signOut("/logout")
	if q := frameQuery(t, body); q.Get("sid") == handle || q.Get("sid") == "" {
		t.Fatalf("frame query %v", q)
	}
}

// Spec: sessions-and-logout / Logout at the identity provider (front-channel)
// A logout that ends on the error page (post-logout URI not registered)
// shows the frames there.
func TestFrontchannelOnErrorPage(t *testing.T) {
	e := fclEnv(t, map[string]string{"web": "http://app.test/fcl"})
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	res, body := b.signOut("/logout?" + url.Values{"client_id": {"web"}, "post_logout_redirect_uri": {"http://evil.test/"}}.Encode())
	if res.StatusCode != 400 || res.Header.Get("Location") != "" || !slices.Equal(srcs(frames(body)), []string{"http://app.test/fcl"}) ||
		directives(res.Header.Get("Content-Security-Policy"))["frame-src"] != "http://app.test" || !listed(body, "Notified", "web") {
		t.Fatalf("logout: %d %v\n%s", res.StatusCode, res.Header, body)
	}
	if b.holdsSession() {
		t.Fatal("session still exists")
	}
}
