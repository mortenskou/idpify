package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// Azure AD B2C (openspec change b2c-profile). The tenant is contosob2c with
// tenant ID b2cTenant and the policies B2C_1_signin and B2C_1A_custom; the
// API client api exposes read.

const (
	b2cTenant = "8a7f1c2e-4a0b-4d9c-8e3a-1234567890ab"
	b2cDomain = "/contosob2c.onmicrosoft.com"
)

// b2cWith chooses the B2C profile with these further members of
// emulate.b2c.
func b2cWith(settings string) string {
	if settings != "" {
		settings = ", " + settings
	}
	return `"emulate": {"profile": "b2c", "b2c": {"tenant": "contosob2c", "tenant_id": "` + b2cTenant +
		`", "policies": ["B2C_1_signin", "B2C_1A_custom"]` + settings + `}},`
}

// newB2C is a server with the B2C profile, the test API and the API
// client api.
func newB2C(t *testing.T, settings string, mutate func(*config.Config)) *env {
	t.Helper()
	return newEnvJSON(t, b2cWith(settings), func(c *config.Config) {
		withAPI(c)
		c.TestMode.PasswordGrant = true
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "api", ClientSecret: "api-secret",
			RedirectURIs: []string{"http://api.test/cb"}, APIScopes: []string{"read"}})
		if mutate != nil {
			mutate(c)
		}
	})
}

// b2cIss is the B2C issuer of e.
func b2cIss(e *env) string { return e.ts.URL + "/" + b2cTenant + "/v2.0/" }

// postAt posts form to path with HTTP Basic when user is set, and returns
// the status and the JSON answer.
func (e *env) postAt(path string, form url.Values, user, pass string) (int, map[string]any) {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	out := map[string]any{}
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

// b2cQuery is an authorization request of web.
func b2cQuery(scope string, kv ...string) url.Values {
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"},
		"scope": {"openid " + scope}, "state": {"s1"}, "nonce": {"n1"}}
	for i := 0; i < len(kv); i += 2 {
		q.Set(kv[i], kv[i+1])
	}
	return q
}

// b2cCode signs alice in at the authorization path (which carries the
// policy) and returns the code.
func (e *env) b2cCode(b *browser, authorize string, q url.Values) string {
	e.t.Helper()
	sep := "?"
	if strings.Contains(authorize, "?") {
		sep = "&"
	}
	res, _ := b.follow(b.get(authorize + sep + q.Encode()))
	cb := callbackParams(e.t, res)
	if cb.Get("code") == "" {
		e.t.Fatalf("no code from %s: %v", authorize, cb)
	}
	return cb.Get("code")
}

func b2cCodeForm(code string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://app.test/cb"}}
}

// Spec: emulation-profiles / B2C discovery per policy
func TestB2CDiscovery(t *testing.T) {
	t.Parallel()
	e := newB2C(t, "", nil)
	for path, policy := range map[string]string{
		b2cDomain + "/b2c_1_signin/v2.0/.well-known/openid-configuration":          "b2c_1_signin",
		b2cDomain + "/B2C_1_signin/v2.0/.well-known/openid-configuration":          "B2C_1_signin",
		"/" + b2cTenant + "/v2.0/.well-known/openid-configuration?p=B2C_1A_CUSTOM": "B2C_1A_custom",
	} {
		st, _, d := e.getJSON(path)
		if st != 200 || d["issuer"] != b2cIss(e) {
			t.Errorf("%s: %d issuer %v", path, st, d["issuer"])
			continue
		}
		seg := strings.SplitN(strings.TrimPrefix(path, "/"), "/", 2)[0]
		base := e.ts.URL + "/" + seg + "/" + policy
		for k, want := range map[string]string{
			"authorization_endpoint": base + "/oauth2/v2.0/authorize",
			"token_endpoint":         base + "/oauth2/v2.0/token",
			"end_session_endpoint":   base + "/oauth2/v2.0/logout",
			"jwks_uri":               base + "/discovery/v2.0/keys",
		} {
			if d[k] != want {
				t.Errorf("%s: %s = %v, want %s", path, k, d[k], want)
			}
		}
		st, _, keys := e.getJSON(strings.TrimPrefix(d["jwks_uri"].(string), e.ts.URL))
		if st != 200 || keys["keys"] == nil {
			t.Errorf("%s: keys %d", path, st)
		}
	}
}

// Spec: emulation-profiles / Unknown B2C policy
func TestB2CUnknownPolicy(t *testing.T) {
	t.Parallel()
	e := newB2C(t, "", nil)
	b := e.browser()
	q := b2cQuery("").Encode()
	if res, _ := b.get(b2cDomain + "/B2C_1_other/oauth2/v2.0/authorize?" + q); res.StatusCode != 404 {
		t.Errorf("unknown policy path: %d", res.StatusCode)
	}
	res, _ := b.get(b2cDomain + "/oauth2/v2.0/authorize?p=B2C_1_other&" + q)
	if res.StatusCode != 400 {
		t.Errorf("unknown p: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if res, _ := b.get(b2cDomain + "/oauth2/v2.0/authorize?" + q); res.StatusCode != 400 {
		t.Errorf("no p: %d", res.StatusCode)
	}
	if st, _, _ := e.getJSON(b2cDomain + "/v2.0/.well-known/openid-configuration?p=B2C_1_other"); st != 404 && st != 400 {
		t.Errorf("unknown p discovery: %d", st)
	}
}

// Spec: emulation-profiles / B2C code flow
func TestB2CCodeFlow(t *testing.T) {
	t.Parallel()
	e := newB2C(t, "", func(c *config.Config) { c.Users[0].Name = "Alice Example" })
	b, _ := e.signIn("alice", "alice-pass")
	authz := b2cDomain + "/B2C_1_signin/oauth2/v2.0/authorize"
	code := e.b2cCode(b, authz, b2cQuery("offline_access"))
	st, tok := e.postAt(b2cDomain+"/B2C_1_signin/oauth2/v2.0/token", b2cCodeForm(code), "web", "web-secret")
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	c := e.idClaims(tok["id_token"].(string))
	if c["iss"] != b2cIss(e) || c["tfp"] != "B2C_1_signin" || c["ver"] != "1.0" || c["sub"] == nil || c["sub"] != c["oid"] || c["nonce"] != "n1" {
		t.Errorf("ID token claims %v", c)
	}
	if got, _ := json.Marshal(c["emails"]); string(got) != `["alice@x.test"]` || c["name"] != "Alice Example" || c["given_name"] != "Alice" || c["family_name"] != "Example" {
		t.Errorf("profile claims %v", c)
	}
	for _, k := range []string{"email", "preferred_username", "groups", "acr"} {
		if _, ok := c[k]; ok {
			t.Errorf("ID token has %s", k)
		}
	}
	for _, k := range []string{"not_before", "expires_on", "id_token_expires_in", "refresh_token_expires_in", "refresh_token"} {
		if _, ok := tok[k]; !ok {
			t.Errorf("token response lacks %s: %v", k, tok)
		}
	}
	if u, err := e.srv.userBySubject(c["sub"].(string)); err != nil || u.Username != "alice" {
		t.Errorf("user of the subject: %v %v", u, err)
	}
}

// Spec: emulation-profiles / B2C API scope
func TestB2CAPIScope(t *testing.T) {
	t.Parallel()
	e := newB2C(t, "", nil)
	b, _ := e.signIn("alice", "alice-pass")
	authz := b2cDomain + "/oauth2/v2.0/authorize?p=B2C_1_signin"
	code := e.b2cCode(b, authz, b2cQuery("https://contosob2c.onmicrosoft.com/api/read"))
	st, tok := e.postAt(b2cDomain+"/B2C_1_signin/oauth2/v2.0/token", b2cCodeForm(code), "web", "web-secret")
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	at := e.idClaims(tok["access_token"].(string))
	if at["aud"] != "api" || at["scp"] != "read" || at["azp"] != "web" || at["tfp"] != "B2C_1_signin" {
		t.Errorf("access token %v", at)
	}
	res, _ := b.get(authz + "&" + b2cQuery("https://contosob2c.onmicrosoft.com/api/write").Encode())
	if cb := callbackParams(t, res); cb.Get("error") != "invalid_scope" {
		t.Errorf("unexposed scope: %v", cb)
	}
	// Client credentials with the API's .default.
	st, tok = e.postAt(b2cDomain+"/B2C_1_signin/oauth2/v2.0/token", url.Values{"grant_type": {"client_credentials"},
		"scope": {"https://contosob2c.onmicrosoft.com/api/.default"}}, "web", "web-secret")
	if st != 200 || e.idClaims(tok["access_token"].(string))["aud"] != "api" {
		t.Errorf("client credentials: %d %v", st, tok)
	}
}

// Spec: emulation-profiles / Code redeemed at its policy
// Spec: emulation-profiles / Code redeemed at another policy
func TestB2CPolicyBinding(t *testing.T) {
	t.Parallel()
	e := newB2C(t, "", nil)
	b, _ := e.signIn("alice", "alice-pass")
	authz := b2cDomain + "/B2C_1_signin/oauth2/v2.0/authorize"
	code := e.b2cCode(b, authz, b2cQuery("offline_access"))
	st, tok := e.postAt(b2cDomain+"/oauth2/v2.0/token?p=b2c_1_signin", b2cCodeForm(code), "web", "web-secret")
	if st != 200 {
		t.Fatalf("own policy: %d %v", st, tok)
	}
	refusedAt := func(what string, form url.Values) {
		t.Helper()
		st, out := e.postAt(b2cDomain+"/B2C_1A_custom/oauth2/v2.0/token", form, "web", "web-secret")
		if d, _ := out["error_description"].(string); st != 400 || out["error"] != "invalid_grant" || !strings.HasPrefix(d, "AADB2C90088: ") {
			t.Errorf("%s at another policy: %d %v", what, st, out)
		}
	}
	code = e.b2cCode(b, authz, b2cQuery(""))
	refusedAt("code", b2cCodeForm(code))
	if st, _ := e.postAt(b2cDomain+"/B2C_1_signin/oauth2/v2.0/token", b2cCodeForm(code), "web", "web-secret"); st != 400 {
		t.Errorf("code after the refusal: %d", st)
	}
	refusedAt("refresh token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}})
	// A code from IdPify's own /authorize names no policy.
	res, _ := b.follow(b.get("/authorize?" + b2cQuery("").Encode()))
	refusedAt("root code", b2cCodeForm(callbackParams(t, res).Get("code")))
}

// b2cDescribed reports whether an AADB2C error description has the code
// and B2C's correlation and timestamp lines.
func b2cDescribed(out map[string]any, code string) bool {
	d, _ := out["error_description"].(string)
	return strings.HasPrefix(d, "AADB2C"+code+": ") && strings.Contains(d, "\r\nCorrelation ID: ") && strings.Contains(d, "\r\nTimestamp: ")
}

// Spec: emulation-profiles / Grants B2C lacks
func TestB2CGrantsLacking(t *testing.T) {
	t.Parallel()
	e := newB2C(t, "", nil)
	pw := url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"alice-pass"}, "scope": {"openid"}}
	st, out := e.postAt(b2cDomain+"/B2C_1_signin/oauth2/v2.0/token", pw, "web", "web-secret")
	if st != 400 || out["error"] != "unsupported_grant_type" || !b2cDescribed(out, "90086") {
		t.Errorf("password grant at the policy: %d %v", st, out)
	}
	if st, out := e.token(pw, "web", "web-secret"); st != 200 {
		t.Errorf("password grant at /token: %d %v", st, out)
	}
}

// Spec: emulation-profiles / B2C cancelled sign-in
func TestB2CCancel(t *testing.T) {
	t.Parallel()
	e := newB2C(t, "", nil)
	b, _ := e.startLogin(b2cDomain + "/B2C_1_signin/oauth2/v2.0/authorize?" + b2cQuery("").Encode())
	res, _ := b.cancel()
	cb := callbackParams(t, res)
	if cb.Get("error") != "access_denied" || !strings.HasPrefix(cb.Get("error_description"), "AADB2C90091: ") || cb.Get("state") != "s1" {
		t.Errorf("callback %v", cb)
	}
}

// Spec: emulation-profiles / B2C client refused
func TestB2CClientRefused(t *testing.T) {
	t.Parallel()
	e := newB2C(t, "", nil)
	b, _ := e.signIn("alice", "alice-pass")
	code := e.b2cCode(b, b2cDomain+"/B2C_1_signin/oauth2/v2.0/authorize", b2cQuery(""))
	st, out := e.postAt(b2cDomain+"/B2C_1_signin/oauth2/v2.0/token", b2cCodeForm(code), "web", "wrong")
	if st != 401 || out["error"] != "invalid_client" || !b2cDescribed(out, "90081") {
		t.Errorf("wrong secret: %d %v", st, out)
	}
	if st, _ := e.postAt(b2cDomain+"/B2C_1_signin/oauth2/v2.0/token", b2cCodeForm(code), "web", "web-secret"); st != 200 {
		t.Errorf("code after the refusal: %d", st)
	}
}

// b2cFaulty is a B2C server whose client web has the fault.
func b2cFaulty(t *testing.T, fault string) *env {
	return newB2C(t, "", func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "web" {
				c.Clients[i].Fault = fault
			}
		}
	})
}

// b2cIDToken signs alice in at B2C_1_signin and returns the ID token's
// claims.
func (e *env) b2cIDToken() map[string]any {
	e.t.Helper()
	b, _ := e.signIn("alice", "alice-pass")
	code := e.b2cCode(b, b2cDomain+"/B2C_1_signin/oauth2/v2.0/authorize", b2cQuery(""))
	st, tok := e.postAt(b2cDomain+"/B2C_1_signin/oauth2/v2.0/token", b2cCodeForm(code), "web", "web-secret")
	if st != 200 {
		e.t.Fatalf("token: %d %v", st, tok)
	}
	return e.idClaims(tok["id_token"].(string))
}

// Spec: emulation-profiles / Wrong policy claim
func TestB2CWrongPolicy(t *testing.T) {
	t.Parallel()
	if c := b2cFaulty(t, "b2c_wrong_policy").b2cIDToken(); c["tfp"] != "B2C_1_wrong_policy" {
		t.Errorf("claims %v", c)
	}
}

// Spec: emulation-profiles / Policy in acr
func TestB2CACRPolicy(t *testing.T) {
	t.Parallel()
	c := b2cFaulty(t, "b2c_acr_policy").b2cIDToken()
	if _, has := c["tfp"]; c["acr"] != "B2C_1_signin" || has {
		t.Errorf("claims %v", c)
	}
	// The setting gives the same form without the fault.
	if c := newB2C(t, `"policy_claim": "acr"`, nil).b2cIDToken(); c["acr"] != "B2C_1_signin" {
		t.Errorf("policy_claim acr: %v", c)
	}
}

// Spec: emulation-profiles / B2C sign-out
func TestB2CLogout(t *testing.T) {
	t.Parallel()
	e := newB2C(t, "", nil)
	b, _ := e.signIn("alice", "alice-pass")
	logout := b2cDomain + "/B2C_1_signin/oauth2/v2.0/logout?"
	res, _ := b.get(logout + url.Values{"post_logout_redirect_uri": {"http://evil.test/"}}.Encode())
	if loc := res.Header.Get("Location"); strings.HasPrefix(loc, "http://evil.test") || res.StatusCode != 400 {
		t.Errorf("unregistered: %d %s", res.StatusCode, loc)
	}
	res, _ = b.follow(b.get(logout + url.Values{"post_logout_redirect_uri": {"http://app.test/"}, "client_id": {"web"}}.Encode()))
	if loc := res.Header.Get("Location"); !strings.HasPrefix(loc, "http://app.test/") {
		t.Errorf("registered: %d %s", res.StatusCode, loc)
	}
	if res, _ := b.get("/account"); res.StatusCode == 200 {
		t.Error("the session did not end")
	}
}

// Spec: emulation-profiles / B2C overview
func TestB2COverview(t *testing.T) {
	t.Parallel()
	e := newB2C(t, "", nil)
	_, body := e.browserSignedIn("admin", "admin-pass").get("/admin")
	if m := instanceRow.FindStringSubmatch(body); m == nil || strings.TrimSpace(m[1]) != "Azure AD B2C" {
		t.Errorf("Instance card row: %v", m)
	}
	for _, want := range []string{"<code>" + b2cIss(e) + "</code>", "<code>" + e.ts.URL + b2cDomain + "/B2C_1_signin/v2.0/.well-known/openid-configuration</code>"} {
		if !strings.Contains(body, want) {
			t.Errorf("overview lacks %s", want)
		}
	}
}
