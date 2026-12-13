package server

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// consentFor turns on consent for the configured client id.
func consentFor(id string) func(*config.Config) {
	return func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == id {
				c.Clients[i].Consent = true
			}
		}
	}
}

func TestConsentSeeding(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{config.SeedCreate, config.SeedOverwrite} {
		start := restarts(t, mode)
		e := start(consentFor("web"))
		if web, _ := e.srv.store.Client("web"); !web.Consent {
			t.Fatalf("%s: web does not ask for consent", mode)
		}
		if spa, _ := e.srv.store.Client("spa"); spa.Consent {
			t.Fatalf("%s: spa asks for consent", mode)
		}
		alice := e.user("alice")
		if _, err := e.srv.store.UpdateUser(alice.ID, func(u *store.User) error {
			u.Consents = map[string]store.Consent{"web": {Scopes: []string{"openid"}, GrantedAt: time.Now()}}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		e.srv.Close()
		e = start()
		web, _ := e.srv.store.Client("web")
		if want := mode == config.SeedCreate; web.Consent != want {
			t.Fatalf("%s: consent after a restart without it: %v", mode, web.Consent)
		}
		// User consents are not in the configuration, so both modes keep them.
		if got := e.user("alice").Consents["web"].Scopes; len(got) != 1 || got[0] != "openid" {
			t.Fatalf("%s: alice's consent after a restart: %v", mode, got)
		}
	}
}

var reConsentReq = regexp.MustCompile(`name="req" value="([^"]+)"`)

// webScopes is an authorization request from client web with these scopes.
func webScopes(scope string, kv ...string) url.Values {
	return with(with(webQuery, "scope", scope, "state", "s1"), kv...)
}

// consentPage sends an authorization request in a signed-in browser and
// expects the consent page. It returns the page and its form values.
func (b *browser) consentPage(q url.Values) (string, url.Values) {
	b.e.t.Helper()
	res, body := b.follow(b.get("/authorize?" + q.Encode()))
	if res.StatusCode != 200 || !strings.Contains(body, `action="/consent"`) {
		b.e.t.Fatalf("expected the consent page, got %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	return body, url.Values{"csrf": {match(b.e.t, reField2("csrf"), body)}, "req": {match(b.e.t, reConsentReq, body)}}
}

func reField2(name string) *regexp.Regexp {
	return regexp.MustCompile(`name="` + name + `" value="([^"]+)"`)
}

// answer posts a decision ("allow" or "decline") on the consent page.
func (b *browser) answer(form url.Values, decision string) (*http.Response, string) {
	b.e.t.Helper()
	f := url.Values{"decision": {decision}}
	for k, v := range form {
		f[k] = v
	}
	return b.post("/consent", f)
}

// allow agrees on the consent page for q and returns the code.
func (b *browser) allow(q url.Values) string {
	b.e.t.Helper()
	_, form := b.consentPage(q)
	res, _ := b.answer(form, "allow")
	code := callbackParams(b.e.t, res).Get("code")
	if code == "" {
		b.e.t.Fatalf("no code after Allow: %s", res.Header.Get("Location"))
	}
	return code
}

func (e *env) consentScopes(user, client string) []string {
	e.t.Helper()
	c, ok := e.user(user).Consents[client]
	if !ok {
		return nil
	}
	out := slices.Clone(c.Scopes)
	slices.Sort(out)
	return out
}

func TestConsentGiven(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, consentFor("web"))
	b, _ := e.signIn("alice", "alice-pass")
	body, form := b.consentPage(webScopes("openid email"))
	// Spec: oidc / Consent given
	if !strings.Contains(body, "Sign you in") || !strings.Contains(body, "Your email address") || !strings.Contains(body, ">web<") {
		t.Fatalf("consent page does not name the app and scopes:\n%s", body)
	}
	res, _ := b.answer(form, "allow")
	cb := callbackParams(t, res)
	if cb.Get("code") == "" || cb.Get("state") != "s1" {
		t.Fatalf("callback after Allow: %v", cb)
	}
	if got := e.consentScopes("alice", "web"); !slices.Equal(got, []string{"email", "openid"}) {
		t.Fatalf("stored consent: %v", got)
	}
}

func TestConsentDeclined(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, consentFor("web"))
	b, _ := e.signIn("alice", "alice-pass")
	_, form := b.consentPage(webScopes("openid email"))
	// Spec: oidc / Consent declined (consent)
	res, _ := b.answer(form, "decline")
	cb := callbackParams(t, res)
	if cb.Get("error") != "access_denied" || cb.Get("state") != "s1" || cb.Get("iss") != e.ts.URL || cb.Get("code") != "" {
		t.Fatalf("callback after Decline: %v", cb)
	}
	// The same by form post.
	_, form = b.consentPage(webScopes("openid", "response_mode", "form_post"))
	res, body := b.answer(form, "decline")
	if res.StatusCode != 200 || !strings.Contains(body, `action="http://app.test/cb"`) ||
		!strings.Contains(body, `name="error" value="access_denied"`) || !strings.Contains(body, `name="state" value="s1"`) {
		t.Fatalf("form post after Decline: %d\n%s", res.StatusCode, body)
	}
	if e.user("alice").Consents != nil {
		t.Fatal("a declined consent was stored")
	}
}

func TestConsentNeedsCSRF(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, consentFor("web"))
	b, _ := e.signIn("alice", "alice-pass")
	_, otherCSRF := e.signIn("admin", "admin-pass")
	_, form := b.consentPage(webScopes("openid"))
	// Spec: oidc / Missing CSRF token
	for _, csrf := range []string{"", otherCSRF} {
		f := url.Values{"req": form["req"], "csrf": {csrf}}
		res, _ := b.answer(f, "allow")
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("Allow with csrf %q: %d %s", csrf, res.StatusCode, res.Header.Get("Location"))
		}
	}
	if e.user("alice").Consents != nil {
		t.Fatal("consent stored without a CSRF token")
	}
}

func TestClientWithoutConsent(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")
	// Spec: oidc / Client without consent
	res, _ := b.follow(b.get("/authorize?" + webScopes("openid email").Encode()))
	if callbackParams(t, res).Get("code") == "" {
		t.Fatal("no code for a client that does not ask for consent")
	}
}

// agree stores a consent for alice and client web with these scopes.
func (e *env) agree(user, client string, scopes ...string) {
	e.t.Helper()
	if _, err := e.srv.store.UpdateUser(e.user(user).ID, func(u *store.User) error {
		u.Consents = map[string]store.Consent{client: {Scopes: scopes, GrantedAt: time.Now()}}
		return nil
	}); err != nil {
		e.t.Fatal(err)
	}
}

func TestConsentRemembered(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, consentFor("web"))
	b, _ := e.signIn("alice", "alice-pass")

	// Spec: oidc / Covered scopes
	e.agree("alice", "web", "openid", "email")
	res, _ := b.follow(b.get("/authorize?" + webScopes("openid").Encode()))
	if callbackParams(t, res).Get("code") == "" {
		t.Fatalf("covered scopes asked again: %d %s", res.StatusCode, res.Header.Get("Location"))
	}

	// Spec: oidc / New scope
	e.agree("alice", "web", "openid")
	b.allow(webScopes("openid profile"))
	if got := e.consentScopes("alice", "web"); !slices.Equal(got, []string{"openid", "profile"}) {
		t.Fatalf("consent after a new scope: %v", got)
	}

	// Spec: oidc / prompt=consent
	e.agree("alice", "web", "openid")
	b.consentPage(webScopes("openid", "prompt", "consent"))
}

func TestPromptNoneConsentNeeded(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, consentFor("web"))
	b, _ := e.signIn("alice", "alice-pass")
	// Spec: oidc / Consent needed (authorize)
	res, _ := b.get("/authorize?" + webScopes("openid", "prompt", "none").Encode())
	if cb := callbackParams(t, res); cb.Get("error") != "consent_required" || cb.Get("state") != "s1" {
		t.Fatalf("prompt=none needing consent: %v", cb)
	}
	if e.user("alice").Consents != nil {
		t.Fatal("prompt=none stored a consent")
	}
}

const withdrawWeb = `<input type="hidden" name="client_id" value="web">`

func TestConsentWithdrawn(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, consentFor("web"))
	b, csrf := e.signIn("alice", "alice-pass")
	code := b.allow(webScopes("openid offline_access"))
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	rt, _ := tok["refresh_token"].(string)
	if st != 200 || rt == "" {
		t.Fatalf("token: %d %v", st, tok)
	}
	if _, page := b.get("/account"); !strings.Contains(page, withdrawWeb) || !strings.Contains(page, "offline_access") {
		t.Fatal("the account page does not list web")
	}

	// Spec: oidc / Consent withdrawn
	res, _ := b.post("/account/consents/delete", url.Values{"csrf": {csrf}, "client_id": {"web"}})
	wantRedirect(t, "withdraw", res, "/account?msg=consent-removed")
	if _, page := b.get("/account"); strings.Contains(page, withdrawWeb) {
		t.Fatal("the account page still lists web")
	}
	if st, out := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "web", "web-secret"); st != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("refresh token after withdrawal: %d %v", st, out)
	}
	b.consentPage(webScopes("openid"))

	// Withdrawing consent for a middle tier also ends the refresh tokens of
	// its on-behalf-of grants (openspec change obo-refresh-tokens).
	x := exchangeEnv(t, consentFor("api-a"))
	xb, xcsrf := x.signIn("alice", "alice-pass")
	xb.allow(url.Values{"client_id": {"api-a"}, "redirect_uri": {"http://api-a.test/cb"}, "response_type": {"code"}, "scope": {"api://api-b/read offline_access"}, "state": {"s"}})
	oboRT := x.oboRefresh()
	res, _ = xb.post("/account/consents/delete", url.Values{"csrf": {xcsrf}, "client_id": {"api-a"}})
	wantRedirect(t, "withdraw api-a", res, "/account?msg=consent-removed")
	if st, out := x.exchange(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {oboRT}}); st != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("on-behalf-of refresh token after withdrawal: %d %v", st, out)
	}

	// Withdrawing what is not there is a 404.
	res, _ = b.post("/account/consents/delete", url.Values{"csrf": {csrf}, "client_id": {"web"}})
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("withdrawing a missing consent: %d", res.StatusCode)
	}
}

func TestConsentWithdrawalNeedsCSRF(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, consentFor("web"))
	b, _ := e.signIn("alice", "alice-pass")
	e.agree("alice", "web", "openid")
	// Spec: oidc / Withdrawal without CSRF token
	res, _ := b.post("/account/consents/delete", url.Values{"client_id": {"web"}})
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("withdrawal without a CSRF token: %d", res.StatusCode)
	}
	if got := e.consentScopes("alice", "web"); !slices.Equal(got, []string{"openid"}) {
		t.Fatalf("consent after a refused withdrawal: %v", got)
	}
}

func TestConsentRemovedWithClient(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	res, _ := a.post("/admin/clients/new", url.Values{"csrf": {csrf}, "client_id": {"made"}, "redirect_uris": {"http://made.test/cb"}, "consent": {"on"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("create client: %d", res.StatusCode)
	}
	e.agree("alice", "made", "openid")
	res, _ = a.post("/admin/clients/made/delete", url.Values{"csrf": {csrf}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete client: %d", res.StatusCode)
	}
	// Spec: oidc / Client deleted
	if _, ok := e.user("alice").Consents["made"]; ok {
		t.Fatal("alice still has a consent for the deleted client")
	}
}

func TestPasswordGrantConsent(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { c.TestMode.PasswordGrant = true; consentFor("web")(c) })
	grant := url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"alice-pass"}, "scope": {"openid"}}
	// Spec: oidc / Consent needed (token)
	st, out := e.token(grant, "web", "web-secret")
	if desc, _ := out["error_description"].(string); st != 400 || out["error"] != "invalid_grant" || !strings.Contains(desc, "consent") {
		t.Fatalf("password grant without consent: %d %v", st, out)
	}
	b, _ := e.signIn("alice", "alice-pass")
	b.allow(webScopes("openid"))
	if st, out = e.token(grant, "web", "web-secret"); st != 200 {
		t.Fatalf("password grant after consent: %d %v", st, out)
	}
}

func TestRegisteredClientAsksConsent(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	id := e.registerDemo()["client_id"].(string)
	b, _ := e.signIn("alice", "alice-pass")
	// Spec: oidc / Registered client asks
	body, _ := b.consentPage(url.Values{"client_id": {id}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid"}})
	if !strings.Contains(body, "Demo") {
		t.Fatal("the consent page does not name the registered app")
	}
}

func TestTestAPISkipsConsent(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withAPI(c); consentFor("web")(c) })
	// Spec: oidc / Test API skips consent
	st, body := e.testAPI("/test/token", apiKey, `{"client_id": "web", "username": "alice"}`)
	if st != 200 || !strings.Contains(body, "id_token") {
		t.Fatalf("test API token for a consent client: %d %s", st, body)
	}
}

func TestAdminConsentSetting(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	_, form := a.get("/admin/clients/web")
	if !strings.Contains(form, `name="consent"`) {
		t.Fatal("the client form has no consent setting")
	}
	// Spec: web-ui / Consent setting
	res, _ := a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "name": {"Web"}, "redirect_uris": {"http://app.test/cb"},
		"post_logout_redirect_uris": {"http://app.test/"}, "mfa": {"optional"}, "consent": {"on"}})
	wantRedirect(t, "save web", res, "/admin/clients/web?msg=saved")
	if web, _ := e.srv.store.Client("web"); !web.Consent {
		t.Fatal("the consent setting was not stored")
	}
	if _, page := a.get("/admin/clients/web"); !strings.Contains(page, `name="consent" checked`) {
		t.Fatal("the stored setting is not shown")
	}
	b, _ := e.signIn("alice", "alice-pass")
	b.consentPage(webScopes("openid"))
}
