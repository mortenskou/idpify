package server

import (
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// Partial consent (openspec change partial-consent).

func TestGrantedScope(t *testing.T) {
	cases := []struct {
		name, requested string
		form            url.Values
		want            string
		ok              bool
	}{
		{"older form grants all", "openid profile email", url.Values{"decision": {"allow"}}, "openid profile email", true},
		{"chosen subset in request order", "openid profile email groups", url.Values{"scope_choice": {"1"}, "scope": {"groups", "profile"}}, "openid profile groups", true},
		{"openid always kept", "openid email", url.Values{"scope_choice": {"1"}}, "openid", true},
		{"openid kept even if posted", "openid email", url.Values{"scope_choice": {"1"}, "scope": {"openid"}}, "openid", true},
		{"unrequested values dropped", "openid email", url.Values{"scope_choice": {"1"}, "scope": {"email", "groups", "offline_access"}}, "openid email", true},
		{"openid not added when not requested", "profile email", url.Values{"scope_choice": {"1"}, "scope": {"openid", "email"}}, "email", true},
		{"nothing left", "profile email", url.Values{"scope_choice": {"1"}}, "", false},
		// A request without a scope has nothing to refuse: Allow stays Allow.
		{"empty request, older form", "", url.Values{"decision": {"allow"}}, "", true},
		{"empty request, with a choice", "", url.Values{"scope_choice": {"1"}, "scope": {"email"}}, "", true},
		{"nothing left, only unrequested posted", "profile", url.Values{"scope_choice": {"1"}, "scope": {"email"}}, "", false},
		{"API scopes", "openid api://api-b/read api://api-b/write", url.Values{"scope_choice": {"1"}, "scope": {"api://api-b/read"}}, "openid api://api-b/read", true},
	}
	for _, c := range cases {
		got, ok := grantedScope(c.requested, c.form, nil)
		if got != c.want || ok != c.ok {
			t.Errorf("%s: grantedScope(%q, %v) = %q, %v; want %q, %v", c.name, c.requested, c.form, got, ok, c.want, c.ok)
		}
	}
}

func TestConsentAfterAnswer(t *testing.T) {
	cases := []struct {
		name               string
		stored             []string
		requested, granted string
		want               []string
	}{
		{"nothing stored", nil, "openid email", "openid email", []string{"openid", "email"}},
		{"all granted adds", []string{"openid"}, "openid profile", "openid profile", []string{"openid", "profile"}},
		{"unchecked removed, others kept", []string{"openid", "email", "groups"}, "openid email profile", "openid profile", []string{"openid", "groups", "profile"}},
		{"stored order kept", []string{"openid", "groups"}, "openid", "openid", []string{"openid", "groups"}},
	}
	for _, c := range cases {
		got := consentAfterAnswer(slices.Clone(c.stored), c.requested, c.granted)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v; want %v", c.name, got, c.want)
		}
	}
}

// choose posts Allow on a consent page with the scope choice field and the
// checked scopes.
func (b *browser) choose(form url.Values, scopes ...string) (*http.Response, string) {
	b.e.t.Helper()
	f := with(form, "scope_choice", "1")
	f["scope"] = scopes
	return b.answer(f, "allow")
}

// redeemWeb redeems a code for client web.
func (e *env) redeemWeb(code string) map[string]any {
	e.t.Helper()
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		e.t.Fatalf("redeem: %d %v", st, tok)
	}
	return tok
}

// codeFrom returns the code in the redirect to the client.
func codeFrom(t *testing.T, res *http.Response) string {
	t.Helper()
	code := callbackParams(t, res).Get("code")
	if code == "" {
		t.Fatalf("no code: %s", res.Header.Get("Location"))
	}
	return code
}

// Spec: oidc / Older form without a choice
func TestConsentOlderForm(t *testing.T) {
	e := newEnvCfg(t, consentFor("web"))
	b, _ := e.signIn("alice", "alice-pass")
	_, form := b.consentPage(webScopes("openid profile email"))
	res, _ := b.post("/consent", url.Values{"csrf": form["csrf"], "req": form["req"], "decision": {"allow"}})
	if tok := e.redeemWeb(codeFrom(t, res)); tok["scope"] != "openid profile email" {
		t.Fatalf("scope after an older form: %v", tok["scope"])
	}
}

var reScopeBox = regexp.MustCompile(`<input type="checkbox" name="scope" value="([^"]+)"( checked)?>`)

// scopeBoxes returns the scope checkboxes on a page, with whether each is
// checked.
func scopeBoxes(page string) map[string]bool {
	out := map[string]bool{}
	for _, m := range reScopeBox.FindAllStringSubmatch(page, -1) {
		out[m[1]] = m[2] != ""
	}
	return out
}

// Spec: oidc / Page with choices
func TestConsentPageWithChoices(t *testing.T) {
	e := newEnvCfg(t, consentFor("web"))
	b, _ := e.signIn("alice", "alice-pass")
	body, _ := b.consentPage(webScopes("openid profile email"))
	boxes := scopeBoxes(body)
	if !maps.Equal(boxes, map[string]bool{"profile": true, "email": true}) {
		t.Fatalf("checkboxes: %v\n%s", boxes, body)
	}
	if !strings.Contains(body, "Sign you in") || !strings.Contains(body, `name="scope_choice"`) {
		t.Fatalf("no fixed sign-in row or no scope choice field:\n%s", body)
	}
}

// Spec: oidc / Some scopes allowed
func TestConsentSomeScopesAllowed(t *testing.T) {
	e := newEnvCfg(t, consentFor("web"))
	b, _ := e.signIn("alice", "alice-pass")
	_, form := b.consentPage(webScopes("openid profile email"))
	res, _ := b.choose(form, "profile")
	if cb := callbackParams(t, res); cb.Get("state") != "s1" {
		t.Fatalf("callback: %v", cb)
	}
	tok := e.redeemWeb(codeFrom(t, res))
	if tok["scope"] != "openid profile" {
		t.Fatalf("token response scope: %v", tok["scope"])
	}
	c := e.idClaims(tok["id_token"].(string))
	if c["preferred_username"] != "alice" || c["email"] != nil {
		t.Fatalf("ID token claims: %v", c)
	}
	if st, info := e.userinfo(tok["access_token"].(string)); st != 200 || info["email"] != nil || info["preferred_username"] != "alice" {
		t.Fatalf("userinfo: %d %v", st, info)
	}
	if at := e.idClaims(tok["access_token"].(string)); at["scope"] != "openid profile" {
		t.Fatalf("access token scope: %v", at["scope"])
	}
	if got := e.consentScopes("alice", "web"); !slices.Equal(got, []string{"openid", "profile"}) {
		t.Fatalf("stored consent: %v", got)
	}
}

// Spec: oidc / Tampered form
func TestConsentTamperedForm(t *testing.T) {
	e := newEnvCfg(t, consentFor("web"))
	b, _ := e.signIn("alice", "alice-pass")
	_, form := b.consentPage(webScopes("openid email"))
	res, _ := b.choose(form, "email", "groups")
	if tok := e.redeemWeb(codeFrom(t, res)); tok["scope"] != "openid email" {
		t.Fatalf("token response scope: %v", tok["scope"])
	}
	if got := e.consentScopes("alice", "web"); !slices.Equal(got, []string{"email", "openid"}) {
		t.Fatalf("stored consent: %v", got)
	}
}

// Spec: oidc / Missing CSRF token with a choice
func TestConsentChoiceNeedsCSRF(t *testing.T) {
	e := newEnvCfg(t, consentFor("web"))
	b, _ := e.signIn("alice", "alice-pass")
	_, otherCSRF := e.signIn("admin", "admin-pass")
	_, form := b.consentPage(webScopes("openid email"))
	for _, csrf := range []string{"", otherCSRF} {
		f := url.Values{"req": form["req"]}
		if csrf != "" {
			f.Set("csrf", csrf)
		}
		res, _ := b.choose(f, "email")
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("Allow with a choice and csrf %q: %d %s", csrf, res.StatusCode, res.Header.Get("Location"))
		}
	}
	if e.user("alice").Consents != nil {
		t.Fatal("consent stored without a CSRF token")
	}
}

// Spec: oidc / Unchecked scope removed
func TestConsentUncheckedScopeRemoved(t *testing.T) {
	e := newEnvCfg(t, consentFor("web"))
	b, _ := e.signIn("alice", "alice-pass")
	e.agree("alice", "web", "openid", "email", "groups")
	_, form := b.consentPage(webScopes("openid email profile", "prompt", "consent"))
	res, _ := b.choose(form, "profile")
	codeFrom(t, res)
	if got := e.consentScopes("alice", "web"); !slices.Equal(got, []string{"groups", "openid", "profile"}) {
		t.Fatalf("stored consent: %v", got)
	}
}

// Spec: oidc / Declined scope asked again
func TestConsentDeclinedScopeAskedAgain(t *testing.T) {
	e := newEnvCfg(t, consentFor("web"))
	b, _ := e.signIn("alice", "alice-pass")
	_, form := b.consentPage(webScopes("openid email"))
	res, _ := b.choose(form)
	codeFrom(t, res)
	b.consentPage(webScopes("openid email"))
}

// Spec: oidc / Nothing allowed
func TestConsentNothingAllowed(t *testing.T) {
	e := newEnvCfg(t, consentFor("web"))
	b, _ := e.signIn("alice", "alice-pass")
	_, form := b.consentPage(webScopes("profile email"))
	res, _ := b.choose(form)
	cb := callbackParams(t, res)
	if cb.Get("error") != "access_denied" || cb.Get("state") != "s1" || cb.Get("iss") != e.ts.URL || cb.Get("code") != "" {
		t.Fatalf("callback after allowing nothing: %v", cb)
	}
	if e.user("alice").Consents != nil {
		t.Fatal("a consent was stored for nothing")
	}
}

// Spec: oidc / Only openid allowed
func TestConsentOnlyOpenID(t *testing.T) {
	e := newEnvCfg(t, consentFor("web"))
	b, _ := e.signIn("alice", "alice-pass")
	_, form := b.consentPage(webScopes("openid email"))
	res, _ := b.choose(form)
	if tok := e.redeemWeb(codeFrom(t, res)); tok["scope"] != "openid" {
		t.Fatalf("token response scope: %v", tok["scope"])
	}
}

// Spec: oidc / API scope not granted
func TestConsentAPIScopeNotGranted(t *testing.T) {
	e := newEnvCfg(t, func(c *config.Config) { withAPIs(c); consentFor("web")(c) })
	b, _ := e.signIn("alice", "alice-pass")
	body, form := b.consentPage(webScopes("openid api://api-b/read api://api-b/write"))
	if !strings.Contains(body, "Use api-b: read") || !strings.Contains(body, "Use api-b: write") {
		t.Fatalf("API scopes are not described by API name:\n%s", body)
	}
	res, _ := b.choose(form, "api://api-b/read")
	tok := e.redeemWeb(codeFrom(t, res))
	if tok["scope"] != "openid api://api-b/read" {
		t.Fatalf("token response scope: %v", tok["scope"])
	}
	if at := e.idClaims(tok["access_token"].(string)); at["aud"] != "api-b" || at["scope"] != "read" {
		t.Fatalf("access token: %v", at)
	}
}

// Spec: oidc / No API scope left
func TestConsentNoAPIScopeLeft(t *testing.T) {
	e := newEnvCfg(t, func(c *config.Config) { withAPIs(c); consentFor("web")(c) })
	b, _ := e.signIn("alice", "alice-pass")
	_, form := b.consentPage(webScopes("openid api://api-b/read"))
	res, _ := b.choose(form)
	tok := e.redeemWeb(codeFrom(t, res))
	if tok["scope"] != "openid" {
		t.Fatalf("token response scope: %v", tok["scope"])
	}
	if at := e.idClaims(tok["access_token"].(string)); at["aud"] != "web" {
		t.Fatalf("access token: %v", at)
	}
}

// Spec: oidc / Refresh stays within the granted scope
func TestConsentRefreshWithinGrant(t *testing.T) {
	e := newEnvCfg(t, consentFor("web"))
	b, _ := e.signIn("alice", "alice-pass")
	// Spec changed: refresh tokens need offline_access, so the request asks
	// for it and alice keeps it checked.
	_, form := b.consentPage(webScopes("openid profile email offline_access"))
	res, _ := b.choose(form, "profile", "offline_access")
	tok := e.redeemWeb(codeFrom(t, res))
	rt, _ := tok["refresh_token"].(string)
	st, out := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "scope": {"openid email"}}, "web", "web-secret")
	wantOAuthError(t, "refresh widening the grant", st, out, 400, "invalid_scope")
	// Without a scope, the refresh gets the granted scope.
	_, form = b.consentPage(webScopes("openid profile email offline_access", "prompt", "consent"))
	res, _ = b.choose(form, "profile", "offline_access")
	rt, _ = e.redeemWeb(codeFrom(t, res))["refresh_token"].(string)
	st, out = e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "web", "web-secret")
	if st != 200 || out["scope"] != "openid profile offline_access" || e.idClaims(out["id_token"].(string))["email"] != nil {
		t.Fatalf("refresh: %d %v", st, out)
	}
}

// The Entra profile's scp follows the granted API scopes.
func TestConsentPartialEntraScp(t *testing.T) {
	e := newEnvCfg(t, func(c *config.Config) { withTenant(c); withAPIs(c); consentFor("web")(c) })
	b, _ := e.signIn("alice", "alice-pass")
	q := webScopes("openid api://api-b/read api://api-b/write")
	res, body := b.follow(b.get("/" + tenant + "/oauth2/v2.0/authorize?" + q.Encode()))
	if res.StatusCode != 200 || !strings.Contains(body, `action="/consent"`) {
		t.Fatalf("expected the consent page: %d", res.StatusCode)
	}
	form := url.Values{"csrf": {match(t, reField2("csrf"), body)}, "req": {match(t, reConsentReq, body)}}
	res, _ = b.choose(form, "api://api-b/write")
	st, tok := e.tokenAt("/"+tenant+"/oauth2/v2.0/token", url.Values{"grant_type": {"authorization_code"}, "code": {codeFrom(t, res)},
		"redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 || tok["scope"] != "openid api://api-b/write" {
		t.Fatalf("token: %d %v", st, tok)
	}
	if at := e.idClaims(tok["access_token"].(string)); at["aud"] != "api-b" || at["scp"] != "write" || at["scope"] != "write" {
		t.Fatalf("access token: %v", at)
	}
}

// Implicit and hybrid responses carry the granted scope.
func TestConsentPartialImplicitHybrid(t *testing.T) {
	e := newEnvCfg(t, func(c *config.Config) { implicitSPA(true, true)(c); consentFor("spa")(c) })
	b, _ := e.signIn("alice", "alice-pass")
	for _, rt := range []string{"id_token token", "code id_token token"} {
		q := with(implicitQuery, "response_type", rt, "scope", "openid profile email", "prompt", "consent",
			"code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method", "S256")
		_, form := b.consentPage(q)
		res, _ := b.choose(form, "email")
		f := fragmentParams(t, res)
		if f.Get("scope") != "openid email" {
			t.Fatalf("%s: scope %q", rt, f.Get("scope"))
		}
		if c := e.idClaims(f.Get("id_token")); c["email"] != "alice@x.test" || c["preferred_username"] != nil {
			t.Fatalf("%s: ID token %v", rt, c)
		}
		if at := e.idClaims(f.Get("access_token")); at["scope"] != "openid email" {
			t.Fatalf("%s: access token %v", rt, at)
		}
	}
}

func TestDescribeAPIScopes(t *testing.T) {
	e := newEnvCfg(t, withAPIs)
	got := e.srv.describeScopes("openid email api-b/.default api://api-b/read api://nobody/read", []string{"openid"})
	want := []consentScope{
		{"openid", "Sign you in", "openid", true},
		{"email", "Your email address", "email", false},
		{"api-b/.default", "Use api-b", "api-b/.default", false},
		{"api://api-b/read", "Use api-b: read", "api://api-b/read", false},
		{"api://nobody/read", "api://nobody/read", "", false},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
}

// chooseOnDevice posts Allow on the device confirmation page with the scope
// choice field and the checked scopes.
func (b *browser) chooseOnDevice(page, csrf string, scopes ...string) *http.Response {
	b.e.t.Helper()
	form := url.Values{"req": {match(b.e.t, reReq, page)}, "decision": {"allow"}, "csrf": {csrf}, "scope_choice": {"1"}, "scope": scopes}
	res, _ := b.post("/device/confirm", form)
	return res
}

// Spec: oidc / Device with some scopes
func TestConsentDeviceSomeScopes(t *testing.T) {
	e := newEnvCfg(t, withDeviceClient(func(c *config.ClientSeed) { c.Consent = true }))
	out := e.deviceCode("openid email offline_access")
	b, page, csrf := e.toConfirmation(out["user_code"].(string))
	if boxes := scopeBoxes(page); !maps.Equal(boxes, map[string]bool{"email": true, "offline_access": true}) {
		t.Fatalf("checkboxes: %v\n%s", boxes, page)
	}
	if res := b.chooseOnDevice(page, csrf, "offline_access"); res.StatusCode != 200 {
		t.Fatalf("allow: %d", res.StatusCode)
	}
	st, tok := e.poll(out["device_code"].(string))
	if st != 200 || tok["scope"] != "openid offline_access" {
		t.Fatalf("poll: %d %v", st, tok)
	}
	if c := e.idClaims(tok["id_token"].(string)); c["email"] != nil {
		t.Fatalf("ID token: %v", c)
	}
	if got := e.consentScopes("alice", "cli"); !slices.Equal(got, []string{"offline_access", "openid"}) {
		t.Fatalf("stored consent: %v", got)
	}
}

// Spec: oidc / Device with nothing allowed
func TestConsentDeviceNothingAllowed(t *testing.T) {
	e := newEnvCfg(t, withDeviceClient(func(c *config.ClientSeed) { c.Consent = true }))
	out := e.deviceCode("profile")
	b, page, csrf := e.toConfirmation(out["user_code"].(string))
	if res := b.chooseOnDevice(page, csrf); res.StatusCode != 200 {
		t.Fatalf("allow: %d", res.StatusCode)
	}
	st, tok := e.poll(out["device_code"].(string))
	wantOAuthError(t, "poll after allowing nothing", st, tok, 400, "access_denied")
	if e.user("alice").Consents != nil {
		t.Fatal("a consent was stored for nothing")
	}
}

// Spec: oidc / Password grant after a partial consent
func TestConsentPasswordGrantAfterPartial(t *testing.T) {
	e := newEnvCfg(t, func(c *config.Config) { c.TestMode.PasswordGrant = true; consentFor("web")(c) })
	b, _ := e.signIn("alice", "alice-pass")
	_, form := b.consentPage(webScopes("openid email"))
	res, _ := b.choose(form)
	codeFrom(t, res)
	grant := url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"alice-pass"}, "scope": {"openid email"}}
	st, out := e.token(grant, "web", "web-secret")
	if desc, _ := out["error_description"].(string); st != 400 || out["error"] != "invalid_grant" || !strings.Contains(desc, "consent") {
		t.Fatalf("password grant for an unchecked scope: %d %v", st, out)
	}
	grant.Set("scope", "openid")
	if st, out = e.token(grant, "web", "web-secret"); st != 200 || out["scope"] != "openid" {
		t.Fatalf("password grant for the granted scope: %d %v", st, out)
	}
}

// Spec: oidc / Token exchange after a partial consent
func TestConsentExchangeAfterPartial(t *testing.T) {
	e := exchangeEnv(t, consentFor("api-a"))
	b, _ := e.signIn("alice", "alice-pass")
	q := url.Values{"client_id": {"api-a"}, "redirect_uri": {"http://api-a.test/cb"}, "response_type": {"code"},
		"scope": {"api://api-b/read api://api-b/write"}, "state": {"s"}}
	_, form := b.consentPage(q)
	res, _ := b.choose(form, "api://api-b/read")
	codeFrom(t, res)
	tok := e.subjectToken()
	st, out := e.exchange(rfc8693(tok, "scope", "api://api-b/read api://api-b/write"))
	if st != 400 || out["error"] != "invalid_grant" || out["suberror"] != "consent_required" {
		t.Fatalf("exchange for an unchecked scope: %d %v", st, out)
	}
	if st, out := e.exchange(rfc8693(tok)); st != 200 {
		t.Fatalf("exchange for the granted scope: %d %v", st, out)
	}
}
