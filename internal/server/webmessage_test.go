package server

import (
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// The Auth0 profile's web message response mode (openspec change
// auth0-web-message). As in the spec, the public client spa has the
// redirect URI https://app.test/callback and allows the origin
// https://app.test.

// wmSpa makes the public client spa the spec's: its redirect URI, its
// allowed origin, and no MFA requirement.
func wmSpa(c *config.Config) {
	for i := range c.Clients {
		if c.Clients[i].ClientID == "spa" {
			c.Clients[i].RedirectURIs = []string{"https://app.test/callback"}
			c.Clients[i].AllowedOrigins = []string{"https://app.test"}
			c.Clients[i].MFA = ""
		}
	}
}

// newWebMessage is a server with the Auth0 profile, the spec's clients and
// spa as wmSpa makes it; mutate runs after that.
func newWebMessage(t *testing.T, mutate func(*config.Config)) *env {
	t.Helper()
	return newAuth0(t, auth0Block, func(c *config.Config) {
		wmSpa(c)
		if mutate != nil {
			mutate(c)
		}
	})
}

// wmQuery is a code-flow web-message request of spa with PKCE and state.
func wmQuery(state string) url.Values {
	_, ch := pkce()
	return url.Values{"client_id": {"spa"}, "redirect_uri": {"https://app.test/callback"}, "response_type": {"code"},
		"scope": {"openid"}, "code_challenge": {ch}, "code_challenge_method": {"S256"}, "state": {state}, "nonce": {"n"},
		"response_mode": {"web_message"}}
}

var (
	reWMForm   = regexp.MustCompile(`<form[^>]*\bdata-web-message\b[^>]*>`)
	reWMOrigin = regexp.MustCompile(`data-target-origin="([^"]*)"`)
	reWMField  = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)
)

// isWebMessage reports whether body is the web-message page.
func isWebMessage(body string) bool { return reWMForm.MatchString(body) }

// readWebMessage reads the web-message page: its target origin and fields. It
// fails the test when res is not that page.
func readWebMessage(t *testing.T, res *http.Response, body string) (string, url.Values) {
	t.Helper()
	form := reWMForm.FindString(body)
	if res.StatusCode != 200 || form == "" {
		t.Fatalf("not the web-message page: %d %s\n%s", res.StatusCode, res.Header.Get("Location"), body)
	}
	origin := match(t, reWMOrigin, form)
	fields := url.Values{}
	for _, m := range reWMField.FindAllStringSubmatch(body, -1) {
		fields.Add(html.UnescapeString(m[1]), html.UnescapeString(m[2]))
	}
	return origin, fields
}

// redeemSpa redeems a code of spa at /oauth/token with the PKCE verifier.
func (e *env) redeemSpa(code, redirectURI string) (int, map[string]any) {
	e.t.Helper()
	v, _ := pkce()
	return e.tokenAt("/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {redirectURI}, "client_id": {"spa"}, "code_verifier": {v}}, "", "")
}

func TestAuth0WebMessageCode(t *testing.T) {
	t.Parallel()
	e := newWebMessage(t, nil)

	// Spec: emulation-profiles / Code by web message
	b := e.browser()
	_, body := b.follow(b.get("/authorize?" + wmQuery("s1").Encode()))
	res, body := b.follow(b.password(body, "alice", "alice-pass"))
	origin, f := readWebMessage(t, res, body)
	if origin != "https://app.test" || f.Get("code") == "" || f.Get("state") != "s1" || f.Get("iss") != e.auth0Iss() {
		t.Fatalf("web-message page: origin %q fields %v", origin, f)
	}
	if strings.Contains(body, "<script>") || !strings.Contains(body, `<script src="/static/app.js" defer></script>`) {
		t.Error("the web-message page has inline script or does not load app.js")
	}
	if st, tok := e.redeemSpa(f.Get("code"), "https://app.test/callback"); st != 200 || tok["access_token"] == nil {
		t.Fatalf("redeeming the code: %d %v", st, tok)
	}
	if st, out := e.redeemSpa(f.Get("code"), "https://app.test/callback"); st != 400 || out["error"] != "invalid_grant" {
		t.Errorf("the code redeemed twice: %d %v", st, out)
	}

	// Spec: emulation-profiles / Discovery lists the mode
	modes, _ := e.discovery("/.well-known/openid-configuration")["response_modes_supported"].([]any)
	for _, m := range []string{"query", "fragment", "form_post", "web_message"} {
		if !slices.Contains(modes, any(m)) {
			t.Errorf("response_modes_supported %v lacks %s", modes, m)
		}
	}
}

func TestAuth0WebMessageWithoutProfile(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / Without the profile (Auth0)
	e := newEnvCfg(t, wmSpa)
	res, body := e.browser().get("/authorize?" + wmQuery("s1").Encode())
	if isWebMessage(body) {
		t.Fatal("a web-message page without the profile")
	}
	cb := callbackParams(t, res)
	if !strings.HasPrefix(res.Header.Get("Location"), "https://app.test/callback?") || cb.Get("error") != "invalid_request" || cb.Has("code") {
		t.Errorf("web_message without the profile: %s", res.Header.Get("Location"))
	}
	modes, _ := e.discovery("/.well-known/openid-configuration")["response_modes_supported"].([]any)
	if slices.Contains(modes, any("web_message")) {
		t.Errorf("response_modes_supported %v lists web_message without the profile", modes)
	}
}

// wantUnframable fails the test unless the response forbids framing.
func wantUnframable(t *testing.T, what string, res *http.Response) {
	t.Helper()
	if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") || res.Header.Get("X-Frame-Options") != "DENY" {
		t.Errorf("%s may be framed: CSP %q, X-Frame-Options %q", what, csp, res.Header.Get("X-Frame-Options"))
	}
}

// codesIssued counts the authorization codes e holds.
func (e *env) codesIssued() int {
	n := 0
	e.srv.codes.each(func(string, *codeGrant) { n++ })
	return n
}

func TestAuth0WebMessageOrigin(t *testing.T) {
	t.Parallel()

	// Spec: emulation-profiles / Target is the redirect URI's origin
	e := newWebMessage(t, func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "spa" {
				c.Clients[i].RedirectURIs = []string{"https://App.test:443/callback", "http://localhost:5173/cb"}
				c.Clients[i].AllowedOrigins = []string{"https://app.test", "http://localhost:5173"}
			}
		}
	})
	b := e.browserSignedIn("alice", "alice-pass")
	for uri, want := range map[string]string{"https://App.test:443/callback": "https://app.test", "http://localhost:5173/cb": "http://localhost:5173"} {
		res, body := b.get("/authorize?" + with(wmQuery("s1"), "redirect_uri", uri).Encode())
		origin, f := readWebMessage(t, res, body)
		if origin != want || f.Get("code") == "" {
			t.Errorf("redirect URI %s: target origin %q, fields %v", uri, origin, f)
		}
	}

	// Spec: emulation-profiles / Origin not among the allowed origins
	e = newWebMessage(t, func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "spa" {
				c.Clients[i].AllowedOrigins = nil
			}
		}
	})
	b = e.browserSignedIn("alice", "alice-pass")
	res, body := b.get("/authorize?" + with(wmQuery("s1"), "prompt", "none").Encode())
	if res.StatusCode != 400 || isWebMessage(body) || !strings.Contains(body, "https://app.test") || !strings.Contains(body, "allowed_origins") {
		t.Errorf("origin not allowed: %d\n%s", res.StatusCode, body)
	}
	wantUnframable(t, "the error page for an origin not allowed", res)
	if n := e.codesIssued(); n != 0 {
		t.Errorf("%d codes issued for an origin not allowed", n)
	}

	// Spec: emulation-profiles / Custom-scheme redirect URI
	e = newWebMessage(t, func(c *config.Config) {
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "native", Public: true, RedirectURIs: []string{"com.example.app:/cb"}})
	})
	res, body = e.browserSignedIn("alice", "alice-pass").get("/authorize?" + with(wmQuery("s1"), "client_id", "native", "redirect_uri", "com.example.app:/cb").Encode())
	cb := callbackParams(t, res)
	if isWebMessage(body) || !strings.HasPrefix(res.Header.Get("Location"), "com.example.app:/cb?") || cb.Get("error") != "invalid_request" || cb.Has("code") {
		t.Errorf("custom-scheme redirect URI: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
}

// wantFramableBy fails the test unless the response may be framed by
// origin alone, under the rest of the base policy.
func wantFramableBy(t *testing.T, what string, res *http.Response, origin string) {
	t.Helper()
	h := res.Header
	csp := h.Get("Content-Security-Policy")
	var ancestors []string
	for _, d := range strings.Split(csp, ";") {
		if f := strings.Fields(d); len(f) > 0 && f[0] == "frame-ancestors" {
			ancestors = append(ancestors, strings.Join(f[1:], " "))
		}
	}
	if len(ancestors) != 1 || ancestors[0] != origin || !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "style-src 'self'") ||
		strings.Contains(csp, "unsafe-inline") || h.Get("X-Frame-Options") != "" || h.Get("X-Content-Type-Options") != "nosniff" ||
		h.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("%s: want framable by %s only; CSP %q, headers %v", what, origin, csp, h)
	}
}

func TestAuth0WebMessageSilent(t *testing.T) {
	t.Parallel()
	e := newWebMessage(t, nil)
	silent := func(state string) url.Values { return with(wmQuery(state), "prompt", "none") }

	// Spec: emulation-profiles / Silent success
	b := e.browserSignedIn("alice", "alice-pass")
	res, body := b.get("/authorize?" + silent("s2").Encode())
	_, f := readWebMessage(t, res, body)
	if f.Get("state") != "s2" || f.Get("code") == "" {
		t.Fatalf("silent success: %v", f)
	}
	wantFramableBy(t, "silent success", res, "https://app.test")
	if st, tok := e.redeemSpa(f.Get("code"), "https://app.test/callback"); st != 200 {
		t.Errorf("redeeming the silent code: %d %v", st, tok)
	}

	// Spec: operation / Web-message page framable by its target only
	res, body = b.get("/authorize?" + silent("s2").Encode())
	readWebMessage(t, res, body)
	wantFramableBy(t, "web-message page", res, "https://app.test")
	res, body = b.get("/authorize?" + with(silent("s2"), "response_mode", "form_post").Encode())
	if res.StatusCode != 200 || !strings.Contains(body, "data-autosubmit") {
		t.Fatalf("form_post: %d", res.StatusCode)
	}
	wantUnframable(t, "the form_post page", res)

	// Spec: emulation-profiles / Silent errors
	consentFor := func(on bool) {
		c, _ := e.srv.store.Client("spa")
		c.Consent = on
		if err := e.srv.store.PutClient(c, false); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		what, want string
		b          *browser
		q          url.Values
	}{
		{"no session", "login_required", e.browser(), silent("s3")},
		{"single-factor session, acr_values=mfa", "interaction_required", b, with(silent("s3"), "acr_values", "mfa")},
		{"consent not given", "consent_required", b, silent("s3")},
	}
	for _, c := range cases {
		consentFor(c.want == "consent_required")
		res, body := c.b.get("/authorize?" + c.q.Encode())
		_, f := readWebMessage(t, res, body)
		if f.Get("error") != c.want || f.Get("state") != "s3" || f.Has("code") {
			t.Errorf("%s: fields %v, want error %s", c.what, f, c.want)
		}
		wantFramableBy(t, c.what, res, "https://app.test")
	}
	if u := e.user("alice"); len(u.Consents) != 0 {
		t.Errorf("consent stored by prompt=none: %v", u.Consents)
	}
	consentFor(false)

	// Spec: emulation-profiles / Other responses stay unframable
	nb := e.browser()
	res, body = nb.get("/authorize?" + wmQuery("s4").Encode())
	if res.StatusCode != http.StatusSeeOther && res.StatusCode != http.StatusFound || isWebMessage(body) {
		t.Errorf("web-message request without a session: %d", res.StatusCode)
	}
	wantUnframable(t, "the redirect to sign-in", res)
	res, body = nb.follow(res, body)
	if !reFlow.MatchString(body) || isWebMessage(body) {
		t.Fatalf("not the sign-in page: %d", res.StatusCode)
	}
	wantUnframable(t, "the sign-in page", res)
	res, body = nb.get("/authorize?" + with(wmQuery("s4"), "client_id", "unknown").Encode())
	if res.StatusCode != 400 || isWebMessage(body) {
		t.Errorf("unknown client: %d", res.StatusCode)
	}
	wantUnframable(t, "the error page for an unknown client", res)
}

// A redirect URI with characters that would break the header still gives
// one well-formed frame-ancestors source: only the scheme, host and port
// reach the policy.
func TestAuth0WebMessageOriginInHeader(t *testing.T) {
	t.Parallel()
	uris := map[string]string{
		"https://app.test/cb%3Bx;y%20script-src%20*": "https://app.test",
		"http://[::1]:5173/cb":                       "http://[::1]:5173",
		"https://APP.test:8443/cb?a=';'":             "https://app.test:8443",
	}
	e := newWebMessage(t, func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "spa" {
				c.Clients[i].RedirectURIs = nil
				for u := range uris {
					c.Clients[i].RedirectURIs = append(c.Clients[i].RedirectURIs, u)
				}
				c.Clients[i].AllowedOrigins = []string{"https://app.test", "http://[::1]:5173", "https://app.test:8443"}
			}
		}
	})
	b := e.browserSignedIn("alice", "alice-pass")
	for uri, want := range uris {
		res, body := b.get("/authorize?" + with(wmQuery("s5"), "redirect_uri", uri, "prompt", "none").Encode())
		origin, _ := readWebMessage(t, res, body)
		if origin != want {
			t.Errorf("%s: target origin %q, want %q", uri, origin, want)
		}
		wantFramableBy(t, uri, res, want)
		if csp := res.Header.Get("Content-Security-Policy"); strings.Count(csp, ";") != strings.Count(basePolicy, ";") || strings.Contains(csp, "*") {
			t.Errorf("%s: policy %q", uri, csp)
		}
	}
}

// signInCookies signs user in through /login and returns the cookies set
// when the sign-in starts and when it completes, by name. It reads
// Set-Cookie, so it works with an https issuer on the plain-http test
// server (whose cookie jar keeps Secure cookies to itself).
func (e *env) signInCookies(user, pass string) (start, done map[string]*http.Cookie) {
	e.t.Helper()
	b := e.browser()
	start, done = map[string]*http.Cookie{}, map[string]*http.Cookie{}
	res, body := b.get("/login")
	for i := 0; ; i++ {
		for _, c := range res.Cookies() {
			start[c.Name] = c
		}
		if i == 5 || res.StatusCode < 300 || res.StatusCode >= 400 {
			break
		}
		res, body = b.get(res.Header.Get("Location"))
	}
	res, _ = b.password(body, user, pass)
	for _, c := range res.Cookies() {
		done[c.Name] = c
	}
	if start[flowCookie] == nil || done[sessionCookie] == nil || done[sessionCookie].Value == "" || done[flowCookie] == nil {
		e.t.Fatalf("cookies: at the start %v, at the end %v", start, res.Cookies())
	}
	return start, done
}

// getWithSession GETs path with the session cookie sess set by hand.
func (e *env) getWithSession(path string, sess *http.Cookie) (*http.Response, string) {
	e.t.Helper()
	req, _ := http.NewRequest("GET", e.ts.URL+path, nil)
	req.AddCookie(&http.Cookie{Name: sess.Name, Value: sess.Value})
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res, string(body)
}

// withHTTPS sets an https issuer.
func withHTTPS(c *config.Config) { c.Issuer = "https://idp.test" }

func TestAuth0SessionCookie(t *testing.T) {
	t.Parallel()

	// Spec: emulation-profiles / Cookie over https
	_, cs := newWebMessage(t, withHTTPS).signInCookies("alice", "alice-pass")
	if c := cs[sessionCookie]; !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteNoneMode || c.Path != "/" || c.MaxAge != 0 {
		t.Errorf("session cookie over https: %+v", c)
	}
	if c := cs[flowCookie]; c.MaxAge >= 0 {
		t.Errorf("flow cookie not cleared: %+v", c)
	}

	// Spec: emulation-profiles / Cookie and note over http
	var log syncBuffer
	e := newEnvLog(t, auth0Block, func(c *config.Config) { auth0Clients(c); wmSpa(c) }, slog.New(slog.NewTextHandler(&log, nil)))
	if !strings.Contains(log.String(), "silent authentication across sites needs an https issuer") {
		t.Errorf("startup log over http:\n%s", log.String())
	}
	if _, cs := e.signInCookies("alice", "alice-pass"); cs[sessionCookie].SameSite != http.SameSiteLaxMode || cs[sessionCookie].Secure {
		t.Errorf("session cookie over http: %+v", cs[sessionCookie])
	}
	_, body := e.browserSignedIn("admin", "admin-pass").get("/admin")
	if !strings.Contains(body, "Session cookie") || !strings.Contains(body, "SameSite=Lax") ||
		!strings.Contains(body, "silent authentication across sites needs an https issuer") {
		t.Error("the overview over http does not show the session cookie with the note")
	}
	// Over https the overview shows the attribute without the note, and the
	// log says nothing.
	var quiet syncBuffer
	e = newEnvLog(t, auth0Block, func(c *config.Config) { auth0Clients(c); withHTTPS(c) }, slog.New(slog.NewTextHandler(&quiet, nil)))
	if strings.Contains(quiet.String(), "silent authentication") {
		t.Errorf("startup log over https:\n%s", quiet.String())
	}
	_, admin := e.signInCookies("admin", "admin-pass")
	if _, body := e.getWithSession("/admin", admin[sessionCookie]); !strings.Contains(body, "SameSite=None") || strings.Contains(body, "needs an https issuer") {
		t.Errorf("the overview over https:\n%s", body)
	}
}

func TestSessionCookieSameSiteByProfile(t *testing.T) {
	t.Parallel()
	// Spec: sessions-and-logout / Only the Auth0 profile over https relaxes SameSite
	for _, tc := range []struct {
		block string
		want  http.SameSite
	}{{"", http.SameSiteLaxMode}, {oktaBlock, http.SameSiteLaxMode}, {auth0Block, http.SameSiteNoneMode}} {
		start, done := newEnvJSON(t, tc.block, withHTTPS).signInCookies("alice", "alice-pass")
		if c := start[flowCookie]; c.SameSite != http.SameSiteLaxMode || !c.Secure || !c.HttpOnly {
			t.Errorf("profile %q: flow cookie %+v", tc.block, c)
		}
		if c := done[sessionCookie]; c.SameSite != tc.want || !c.Secure || !c.HttpOnly {
			t.Errorf("profile %q: session cookie %+v", tc.block, c)
		}
	}
}

func TestAuth0CrossSitePostRefused(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / Cross-site form post refused
	e := newWebMessage(t, withHTTPS)
	_, cs := e.signInCookies("alice", "alice-pass")
	sess := cs[sessionCookie]
	if sess.SameSite != http.SameSiteNoneMode {
		t.Fatalf("the session cookie is not sent cross-site: %+v", sess)
	}
	before := e.user("alice").PasswordHash
	form := url.Values{"current": {"alice-pass"}, "new": {"evil-pass-1"}, "confirm": {"evil-pass-1"}}
	req, _ := http.NewRequest("POST", e.ts.URL+"/account/password", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.AddCookie(&http.Cookie{Name: sess.Name, Value: sess.Value})
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden || e.user("alice").PasswordHash != before {
		t.Errorf("cross-site post without a CSRF token: %d, password changed: %v", res.StatusCode, e.user("alice").PasswordHash != before)
	}
	// The same session with its token is accepted, so the refusal above is
	// the CSRF check and not a missing session.
	_, body := e.getWithSession("/account", sess)
	form.Set("csrf", match(t, reCSRF, body))
	req, _ = http.NewRequest("POST", e.ts.URL+"/account/password", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: sess.Name, Value: sess.Value})
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if res, err = noFollow.Do(req); err != nil || res.StatusCode != http.StatusSeeOther || e.user("alice").PasswordHash == before {
		t.Fatalf("same-site post with the token: %v %v", res, err)
	}
	res.Body.Close()
}

// TestWebMessageScript checks what the browser runs, statically: the page
// gives app.js the target origin and the fields, and app.js posts them to
// the opener, else the parent, at exactly that origin. The browser run is
// recorded in the change's verification task.
//
// Spec: emulation-profiles / Message posted in a browser
// Spec: emulation-profiles / Opener on another origin
// Spec: emulation-profiles / Silent authentication in a hidden frame
// Spec: emulation-profiles / Silent authentication from another site
func TestWebMessageScript(t *testing.T) {
	t.Parallel()
	raw, err := webFS.ReadFile("web/static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(raw)
	start := strings.Index(js, "data-web-message")
	if start < 0 {
		t.Fatal("app.js has no web-message handler")
	}
	end := strings.Index(js[start:], "\n\n")
	if end < 0 {
		end = len(js) - start
	}
	h := js[start : start+end]
	for _, want := range []string{`type: "authorization_response"`, "response", "window.opener", "window.parent",
		"dataset.targetOrigin", ".postMessage(", "!target.closed", "!== window"} {
		if !strings.Contains(h, want) {
			t.Errorf("the web-message handler lacks %s:\n%s", want, h)
		}
	}
	for _, bad := range []string{`"*"`, `'*'`, "innerHTML", "eval(", "Function("} {
		if strings.Contains(h, bad) {
			t.Errorf("the web-message handler has %s", bad)
		}
	}
	if !regexp.MustCompile(`\.postMessage\(\s*\{[^}]*type: "authorization_response"[^}]*response[^}]*\}\s*,\s*origin\s*\)`).MatchString(h) {
		t.Errorf("postMessage is not called with the message and the page's origin:\n%s", h)
	}

	// The page loads app.js and holds the target and the fields.
	e := newWebMessage(t, withHTTPS)
	_, cs := e.signInCookies("alice", "alice-pass")
	if c := cs[sessionCookie]; c.SameSite != http.SameSiteNoneMode || !c.Secure {
		t.Errorf("session cookie for silent authentication from another site: %+v", c)
	}
	_, body := e.getWithSession("/authorize?"+with(wmQuery("s2"), "prompt", "none").Encode(), cs[sessionCookie])
	if !strings.Contains(body, `<script src="/static/app.js" defer></script>`) || !strings.Contains(body, `data-target-origin="https://app.test"`) ||
		!strings.Contains(body, `name="state" value="s2"`) || !strings.Contains(body, `name="code"`) {
		t.Errorf("web-message page:\n%s", body)
	}
}
