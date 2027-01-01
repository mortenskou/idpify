package server

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// The claims request parameter, OIDC Core 5.5 (openspec change
// claims-parameter).

// claimsQuery is webQuery with scope and claims.
func claimsQuery(scope, claims string) url.Values {
	return with(webQuery, "scope", scope, "claims", claims)
}

// userinfoOf is the userinfo answer for the access token.
func (e *env) userinfoOf(tok string) map[string]any {
	e.t.Helper()
	st, _, body := e.userinfoRaw("/userinfo", tok)
	if st != 200 {
		e.t.Fatalf("userinfo: %d %s", st, body)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		e.t.Fatal(err)
	}
	return m
}

// Spec: oidc / Claim in the ID token without its scope
func TestClaimsIDToken(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, tok := e.webTokens(claimsQuery("openid", `{"id_token":{"email":null}}`))
	if got := e.idClaims(tok["id_token"].(string))["email"]; got != "alice@x.test" {
		t.Errorf("ID token email %v", got)
	}
	if got, ok := e.userinfoOf(tok["access_token"].(string))["email"]; ok {
		t.Errorf("userinfo email %v", got)
	}
}

// Spec: oidc / Claims at userinfo without their scope
func TestClaimsUserinfo(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, tok := e.webTokens(claimsQuery("openid", `{"userinfo":{"name":null,"email":null}}`))
	ui := e.userinfoOf(tok["access_token"].(string))
	if ui["email"] != "alice@x.test" || ui["name"] == nil {
		t.Errorf("userinfo %v", ui)
	}
	id := e.idClaims(tok["id_token"].(string))
	if id["email"] != nil || id["name"] != nil {
		t.Errorf("ID token %v", id)
	}
}

// Spec: oidc / Claims in a request object and a pushed request
func TestClaimsRequestObjectAndPAR(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	e := newEnvCfg(t, keyClient("api", k))
	b, _ := e.signIn("alice", "alice-pass")
	obj := e.requestObject(k, "api", "claims", map[string]any{"id_token": map[string]any{"email": nil}})
	res, _ := b.follow(b.get("/authorize?" + url.Values{"client_id": {"api"}, "request": {obj}}.Encode()))
	cb := callbackParams(t, res)
	st, tok := e.token(withAssertion(codeForm("api", cb.Get("code")), e.assertion(k, "api")), "", "")
	if st != 200 || e.idClaims(tok["id_token"].(string))["email"] != "alice@x.test" {
		t.Errorf("request object: %d %v", st, tok)
	}

	uri := e.pushed(with(webPush, "claims", `{"id_token":{"email":null}}`))
	code := b.code(url.Values{"client_id": {"web"}, "request_uri": {uri}})
	st, tok = e.token(webCodeForm(code), "web", "web-secret")
	if st != 200 || e.idClaims(tok["id_token"].(string))["email"] != "alice@x.test" {
		t.Errorf("pushed request: %d %v", st, tok)
	}
}

// Spec: oidc / Unknown claims ignored
func TestClaimsUnknownIgnored(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, tok := e.webTokens(claimsQuery("openid", `{"id_token":{"shoe_size":{"essential":true}}}`))
	if got, ok := e.idClaims(tok["id_token"].(string))["shoe_size"]; ok {
		t.Errorf("shoe_size %v", got)
	}
}

// Spec: oidc / Malformed claims refused
func TestClaimsMalformed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")
	for _, c := range []string{`not json`, `{"id_token":[]}`, `{"id_token":{"email":{"essential":"yes"}}}`} {
		res, _ := b.follow(b.get("/authorize?" + claimsQuery("openid", c).Encode()))
		if cb := callbackParams(t, res); cb.Get("error") != "invalid_request" {
			t.Errorf("%s: callback %v", c, cb)
		}
	}
}

// Spec: oidc / Refreshed ID token keeps requested claims
func TestClaimsRefresh(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, tok := e.webTokens(claimsQuery("openid offline_access", `{"id_token":{"email":null}}`))
	st, out := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}}, "web", "web-secret")
	if st != 200 || e.idClaims(out["id_token"].(string))["email"] != "alice@x.test" {
		t.Errorf("refresh: %d %v", st, out)
	}
}

// aliceWithTOTP gives alice bob's TOTP seed and sets web's MFA policy to
// none, so only the request decides whether she is asked for it.
func (e *env) aliceWithTOTP() {
	e.t.Helper()
	if _, err := e.srv.store.UpdateClient("web", func(c *store.Client) error {
		c.MFA = store.MFANone
		return nil
	}); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.srv.store.UpdateUser(e.user("alice").ID, func(u *store.User) error {
		u.TOTPSecret, u.TOTPEnabled = bobSeed, true
		return nil
	}); err != nil {
		e.t.Fatal(err)
	}
}

// Spec: oidc / Essential acr requires a second factor
func TestClaimsEssentialACR(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.aliceWithTOTP()
	b, flow := e.startLogin("/authorize?" + claimsQuery("openid", `{"id_token":{"acr":{"essential":true,"values":["mfa"]}}}`).Encode())
	res, _ := b.password(`name="flow" value="`+flow+`"`, "alice", "alice-pass")
	wantRedirect(t, "password", res, "/login/mfa")
	res, _ = b.follow(b.post("/login/totp", url.Values{"flow": {flow}, "code": {bobCode()}}))
	st, tok := e.token(webCodeForm(callbackParams(t, res).Get("code")), "web", "web-secret")
	if st != 200 || e.idClaims(tok["id_token"].(string))["acr"] != "mfa" {
		t.Fatalf("token: %d %v", st, tok)
	}
}

// Spec: oidc / Voluntary acr leaves the sign-in alone
func TestClaimsVoluntaryACR(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.aliceWithTOTP()
	b, flow := e.startLogin("/authorize?" + claimsQuery("openid", `{"id_token":{"acr":{"values":["mfa"]}}}`).Encode())
	res, _ := b.follow(b.password(`name="flow" value="`+flow+`"`, "alice", "alice-pass"))
	if cb := callbackParams(t, res); cb.Get("code") == "" {
		t.Fatalf("callback %v", cb)
	}
}

// Spec: oidc / Essential acr that cannot be met
func TestClaimsACRUnmet(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	res, _ := b.follow(b.get("/authorize?" + claimsQuery("openid", `{"id_token":{"acr":{"essential":true,"values":["urn:gold"]}}}`).Encode()))
	if cb := callbackParams(t, res); cb.Get("error") != "access_denied" {
		t.Fatalf("callback %v", cb)
	}
}

// Spec: oidc / Requested subject is another user
func TestClaimsSubjectMismatch(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")
	bob := e.srv.subjectOf(e.user("bob").ID)
	res, _ := b.follow(b.get("/authorize?" + claimsQuery("openid", `{"id_token":{"sub":{"value":"`+bob+`"}}}`).Encode()))
	if cb := callbackParams(t, res); cb.Get("error") != "access_denied" || cb.Get("code") != "" {
		t.Fatalf("callback %v", cb)
	}
	alice := e.srv.subjectOf(e.user("alice").ID)
	res, _ = b.follow(b.get("/authorize?" + claimsQuery("openid", `{"id_token":{"sub":{"value":"`+alice+`"}}}`).Encode()))
	if cb := callbackParams(t, res); cb.Get("code") == "" {
		t.Fatalf("own subject: callback %v", cb)
	}
}

// Spec: oidc / Extra claim on the consent page
func TestClaimsConsent(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, consentFor("web"))
	b, _ := e.signIn("alice", "alice-pass")
	q := with(webScopes("openid"), "claims", `{"id_token":{"email":null}}`)
	body, form := b.consentPage(q)
	if !strings.Contains(body, `value="claim:email"`) || !strings.Contains(body, "Your email address") {
		t.Fatalf("consent page does not list the email claim:\n%s", body)
	}
	form.Set("scope_choice", "1")
	form["scope"] = []string{"claim:email"}
	res, _ := b.answer(form, "allow")
	st, tok := e.token(webCodeForm(callbackParams(t, res).Get("code")), "web", "web-secret")
	if st != 200 || e.idClaims(tok["id_token"].(string))["email"] != "alice@x.test" {
		t.Fatalf("token: %d %v", st, tok)
	}
	if got := e.consentScopes("alice", "web"); !slices.Equal(got, []string{"claim:email", "openid"}) {
		t.Errorf("stored consent %v", got)
	}
	// Agreed once: no page the second time.
	code := b.code(q)
	st, tok = e.token(webCodeForm(code), "web", "web-secret")
	if st != 200 || e.idClaims(tok["id_token"].(string))["email"] != "alice@x.test" {
		t.Fatalf("second token: %d %v", st, tok)
	}
}

// Spec: oidc / Extra claim declined
func TestClaimsConsentDeclined(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, consentFor("web"))
	b, _ := e.signIn("alice", "alice-pass")
	_, form := b.consentPage(with(webScopes("openid"), "claims", `{"id_token":{"email":null},"userinfo":{"name":null}}`))
	form.Set("scope_choice", "1")
	form["scope"] = []string{"claim:name"}
	res, _ := b.answer(form, "allow")
	st, tok := e.token(webCodeForm(callbackParams(t, res).Get("code")), "web", "web-secret")
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	if got, ok := e.idClaims(tok["id_token"].(string))["email"]; ok {
		t.Errorf("declined email in the ID token: %v", got)
	}
	if ui := e.userinfoOf(tok["access_token"].(string)); ui["name"] == nil {
		t.Errorf("granted name missing at userinfo: %v", ui)
	}
	if got := e.consentScopes("alice", "web"); !slices.Equal(got, []string{"claim:name", "openid"}) {
		t.Errorf("stored consent %v", got)
	}
}

// Spec: oidc / Claims kept within the scopes
func TestClaimsScopesReach(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if _, err := e.srv.store.UpdateClient("web", func(c *store.Client) error {
		c.ClaimsParameter = store.ClaimsWithinScopes
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	b, _ := e.signIn("alice", "alice-pass")
	st, tok := e.token(webCodeForm(b.code(claimsQuery("openid", `{"id_token":{"email":null}}`))), "web", "web-secret")
	if got, ok := e.idClaims(tok["id_token"].(string))["email"]; st != 200 || ok {
		t.Errorf("email beyond the scope: %d %v", st, got)
	}
	st, tok = e.token(webCodeForm(b.code(claimsQuery("openid email", `{"userinfo":{"email":null}}`))), "web", "web-secret")
	if ui := e.userinfoOf(tok["access_token"].(string)); st != 200 || ui["email"] != "alice@x.test" {
		t.Errorf("email within the scope: %d %v", st, ui)
	}
}

// Spec: oidc / Unknown reach refused
func TestClaimsReachRefused(t *testing.T) {
	t.Parallel()
	_, err := config.Parse("config.json", []byte(`{"issuer": "http://idp.test", "in_memory": true, "admin": {"username": "admin", "password": "admin-pass"},
	  "clients": [{"client_id": "web", "redirect_uris": ["http://app.test/cb"], "client_secret": "s", "claims_parameter": "all"}]}`))
	wantErr(t, "config", err, "claims_parameter")
	for _, v := range []string{"claims", "scopes", ""} {
		if _, err := config.Parse("config.json", []byte(`{"issuer": "http://idp.test", "in_memory": true, "admin": {"username": "admin", "password": "admin-pass"},
	  "clients": [{"client_id": "web", "redirect_uris": ["http://app.test/cb"], "client_secret": "s", "claims_parameter": "`+v+`"}]}`)); err != nil {
			t.Errorf("config %q: %v", v, err)
		}
	}

	e := newEnvCfg(t, withAPI)
	a, csrf := e.signIn("admin", "admin-pass")
	res, body := a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "mfa": {"optional"}, "claims_parameter": {"all"}})
	if res.StatusCode != 400 || !strings.Contains(body, "claims_parameter") {
		t.Errorf("admin form: %d", res.StatusCode)
	}
	res, _ = a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "mfa": {"optional"}, "claims_parameter": {"scopes"}})
	wantRedirect(t, "admin form scopes", res, "/admin/clients/web?msg=saved")
	if c, _ := e.srv.store.Client("web"); c.ClaimsParameter != store.ClaimsWithinScopes {
		t.Errorf("stored %q", c.ClaimsParameter)
	}
	st, out := e.testAPICall("PATCH", "/test/clients/web", apiKey, `{"claims_parameter": "all"}`)
	if st != 400 || !strings.Contains(out, "claims_parameter") {
		t.Errorf("test API: %d %s", st, out)
	}
	st, out = e.testAPICall("PATCH", "/test/clients/web", apiKey, `{"claims_parameter": "claims"}`)
	if c, _ := e.srv.store.Client("web"); st != 204 || c.ClaimsParameter != "" {
		t.Errorf("test API claims: %d %s, stored %q", st, out, c.ClaimsParameter)
	}
}

// Spec: oidc / Discovery advertises the claims parameter
func TestClaimsDiscovery(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if d := e.discovery("/.well-known/openid-configuration"); d["claims_parameter_supported"] != true {
		t.Errorf("claims_parameter_supported %v", d["claims_parameter_supported"])
	}
}

// Spec: oidc / Provider paths ignore the claims parameter
func TestClaimsProviderIgnored(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withTenant)
	if d := e.discovery("/" + tenant + "/v2.0/.well-known/openid-configuration"); d["claims_parameter_supported"] != false {
		t.Errorf("tenant discovery claims_parameter_supported %v", d["claims_parameter_supported"])
	}
	b, _ := e.signIn("alice", "alice-pass")
	res, _ := b.follow(b.get(tenantAuthorize + "?" + claimsQuery("openid", `{"id_token":{"email":null}}`).Encode()))
	code := callbackParams(t, res).Get("code")
	st, tok := e.tokenAt("/"+tenant+"/oauth2/v2.0/token", webCodeForm(code), "web", "web-secret")
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	if got, ok := e.idClaims(tok["id_token"].(string))["email"]; ok {
		t.Errorf("email at the tenant path: %v", got)
	}
	// Malformed claims are not read there either.
	res, _ = b.follow(b.get(tenantAuthorize + "?" + claimsQuery("openid", `not json`).Encode()))
	if cb := callbackParams(t, res); cb.Get("code") == "" {
		t.Errorf("malformed claims at the tenant path: %v", cb)
	}
}

// Spec: oidc / Claims with text after the object refused
func TestClaimsTrailingText(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, consentFor("web"))
	b, _ := e.signIn("alice", "alice-pass")
	for _, c := range []string{`{"id_token":{"email":null}}}`, `{"id_token":{"email":null}}]`, `{"id_token":{"email":null}} {}`} {
		res, body := b.follow(b.get("/authorize?" + with(webScopes("openid"), "claims", c).Encode()))
		if strings.Contains(body, `value="claim:email"`) {
			t.Errorf("%s: consent page shown", c)
			continue
		}
		if cb := callbackParams(t, res); cb.Get("error") != "invalid_request" {
			t.Errorf("%s: callback %v", c, cb)
		}
	}
	body, _ := b.consentPage(with(webScopes("openid"), "claims", `{"id_token":{"email":null}} `))
	// Spec: oidc / Claims with trailing white space accepted
	if !strings.Contains(body, `value="claim:email"`) {
		t.Errorf("trailing space: consent page without the email claim:\n%s", body)
	}
}

func TestNarrowClaimsUnreadable(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{`{"id_token":{"email":null}}}`, `not json`} {
		if got := narrowClaims(raw, "openid", nil); strings.Contains(got, "email") {
			t.Errorf("narrowClaims(%q) = %q keeps the unchecked claim", raw, got)
		}
	}
}
