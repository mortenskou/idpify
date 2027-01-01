package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
)

// Entra ID compatibility (openspec change entra-compatibility).

const tenant = "6f1c2e4a-0b9d-4c3e-8a7f-123456789abc"

func withTenant(c *config.Config) { c.Entra.TenantID = tenant }

// tokenAt posts a token request to path with HTTP Basic client
// authentication.
func (e *env) tokenAt(path string, form url.Values, user, pass string) (int, map[string]any) {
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

// codeFlow signs alice in to the web client through authorizePath and
// redeems the code at tokenPath. It returns the callback's parameters and
// the token response.
func (e *env) codeFlow(authorizePath, tokenPath, scope string) (url.Values, map[string]any) {
	e.t.Helper()
	b := e.browser()
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"},
		"scope": {scope}, "state": {"s"}, "nonce": {"n"}}
	_, body := b.follow(b.get(authorizePath + "?" + q.Encode()))
	res, _ := b.follow(b.password(body, "alice", "alice-pass"))
	cb := callbackParams(e.t, res)
	st, tok := e.tokenAt(tokenPath, url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")},
		"redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		e.t.Fatalf("token at %s: %d %v", tokenPath, st, tok)
	}
	return cb, tok
}

func (e *env) userinfo(accessToken string) (int, map[string]any) {
	e.t.Helper()
	req, _ := http.NewRequest("GET", e.ts.URL+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	out := map[string]any{}
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func (e *env) discovery(path string) map[string]any {
	e.t.Helper()
	res, body := e.browser().get(path)
	if res.StatusCode != 200 {
		e.t.Fatalf("%s: %d", path, res.StatusCode)
	}
	out := map[string]any{}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		e.t.Fatal(err)
	}
	return out
}

func TestEntraIssuer(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withTenant)
	want := e.ts.URL + "/" + tenant + "/v2.0"

	// Spec: emulation-profiles / Tokens carry the tenant issuer
	cb, tok := e.codeFlow("/authorize", "/token", "openid profile")
	if cb.Get("iss") != want {
		t.Fatalf("callback iss %q, want %q", cb.Get("iss"), want)
	}
	if iss := e.idClaims(tok["id_token"].(string))["iss"]; iss != want {
		t.Fatalf("ID token iss %v", iss)
	}
	if iss := e.idClaims(tok["access_token"].(string))["iss"]; iss != want {
		t.Fatalf("access token iss %v", iss)
	}
	if st, info := e.userinfo(tok["access_token"].(string)); st != 200 || info["sub"] != e.user("alice").ID {
		t.Fatalf("userinfo: %d %v", st, info)
	}

	// Spec: emulation-profiles / Token with the plain issuer refused (Entra)
	now := time.Now()
	plain, err := e.srv.keys().set.SignAlg(jose.RS256, map[string]any{"iss": e.ts.URL, "sub": e.user("alice").ID, "aud": "web", "client_id": "web",
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix(), "scope": "openid"}, "at+jwt")
	if err != nil {
		t.Fatal(err)
	}
	if st, info := e.userinfo(plain); st != 401 || info["error"] != "invalid_token" {
		t.Fatalf("token with the plain issuer: %d %v", st, info)
	}

	// Spec: oidc / Root discovery with a tenant
	d := e.discovery("/.well-known/openid-configuration")
	if d["issuer"] != want || d["token_endpoint"] != e.ts.URL+"/token" || d["jwks_uri"] != e.ts.URL+"/jwks" {
		t.Fatalf("root discovery: issuer %v, token %v", d["issuer"], d["token_endpoint"])
	}

	// Spec: emulation-profiles / SAML entity ID unchanged (Entra)
	if _, body := e.browser().get("/saml/metadata"); !strings.Contains(body, `entityID="`+e.ts.URL+`"`) {
		t.Fatal("SAML entity ID is not the configured issuer")
	}
}

// Spec: emulation-profiles / No tenant ID
func TestEntraOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, tok := e.codeFlow("/authorize", "/token", "openid profile")
	c := e.idClaims(tok["id_token"].(string))
	if c["iss"] != e.ts.URL || c["oid"] != nil || c["tid"] != nil {
		t.Fatalf("claims without a tenant: %v", c)
	}
	if res, _ := e.browser().get("/" + tenant + "/v2.0/.well-known/openid-configuration"); res.StatusCode != 404 {
		t.Fatalf("tenant discovery without a tenant: %d", res.StatusCode)
	}
}

func TestEntraEndpoints(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withTenant)
	base := e.ts.URL

	// Spec: emulation-profiles / Tenant discovery
	root := e.discovery("/.well-known/openid-configuration")
	d := e.discovery("/" + tenant + "/v2.0/.well-known/openid-configuration")
	want := map[string]string{
		"issuer":                 base + "/" + tenant + "/v2.0",
		"authorization_endpoint": base + "/" + tenant + "/oauth2/v2.0/authorize",
		"token_endpoint":         base + "/" + tenant + "/oauth2/v2.0/token",
		"end_session_endpoint":   base + "/" + tenant + "/oauth2/v2.0/logout",
		"jwks_uri":               base + "/" + tenant + "/discovery/v2.0/keys",
	}
	for k, v := range want {
		if d[k] != v {
			t.Errorf("tenant discovery %s = %v, want %s", k, d[k], v)
		}
	}
	// Members Entra's discovery does not have (Grants and discovery as
	// Entra's) must be absent; every other one equals the root's.
	entraLacks := []string{"grant_types_supported", "introspection_endpoint", "revocation_endpoint", "registration_endpoint",
		"pushed_authorization_request_endpoint", "require_pushed_authorization_requests", "backchannel_authentication_endpoint",
		"backchannel_token_delivery_modes_supported", "backchannel_user_code_parameter_supported", "dpop_signing_alg_values_supported",
		"authorization_signing_alg_values_supported", "userinfo_signing_alg_values_supported",
		"id_token_encryption_alg_values_supported", "id_token_encryption_enc_values_supported", "require_request_uri_registration"}
	for k, v := range root {
		if k == "request_uri_parameter_supported" || k == "claims_parameter_supported" {
			// Entra takes only its pushed request URIs, and its paths
			// ignore the claims parameter.
			if d[k] != false {
				t.Errorf("tenant discovery %s = %v", k, d[k])
			}
			continue
		}
		if k == "response_modes_supported" {
			// Entra has no JARM.
			if got := mustJSON(d[k]); got != `["query","fragment","form_post"]` {
				t.Errorf("tenant discovery %s = %s", k, got)
			}
			continue
		}
		if slices.Contains(entraLacks, k) {
			if _, has := d[k]; has {
				t.Errorf("tenant discovery has %s", k)
			}
			continue
		}
		if _, changed := want[k]; !changed {
			if a, b := mustJSON(v), mustJSON(d[k]); a != b {
				t.Errorf("tenant discovery %s = %s, root has %s", k, b, a)
			}
		}
	}

	// Spec: emulation-profiles / Multi-tenant discovery
	for _, alias := range []string{"common", "organizations"} {
		d := e.discovery("/" + alias + "/v2.0/.well-known/openid-configuration")
		if d["issuer"] != base+"/{tenantid}/v2.0" || d["token_endpoint"] != base+"/"+alias+"/oauth2/v2.0/token" ||
			d["jwks_uri"] != base+"/"+alias+"/discovery/v2.0/keys" {
			t.Errorf("%s discovery: %v", alias, d)
		}
	}

	// Spec: emulation-profiles / Code flow through tenant endpoints
	_, tok := e.codeFlow("/"+tenant+"/oauth2/v2.0/authorize", "/common/oauth2/v2.0/token", "openid")
	res, keys := e.browser().get("/" + tenant + "/discovery/v2.0/keys")
	_, rootKeys := e.browser().get("/jwks")
	if res.StatusCode != 200 || keys != rootKeys {
		t.Fatalf("tenant key set: %d", res.StatusCode)
	}
	if c := e.idClaims(tok["id_token"].(string)); c["iss"] != want["issuer"] {
		t.Fatalf("ID token from tenant endpoints: %v", c["iss"])
	}
	// Logout at the tenant path behaves like /logout.
	b, _ := e.signIn("alice", "alice-pass")
	if res, _ := b.get("/" + tenant + "/oauth2/v2.0/logout"); res.StatusCode >= 400 || b.signedIn() {
		t.Fatalf("tenant logout: %d, still signed in %v", res.StatusCode, b.signedIn())
	}

	// Spec: emulation-profiles / Unknown tenant
	other := "0b5e6a3c-1d2f-4e5a-9b8c-7d6e5f4a3b2c"
	for _, p := range []string{"/consumers/v2.0/.well-known/openid-configuration", "/" + other + "/v2.0/.well-known/openid-configuration",
		"/consumers/oauth2/v2.0/authorize", "/" + other + "/discovery/v2.0/keys", "/COMMON/v2.0/.well-known/openid-configuration"} {
		if res, _ := e.browser().get(p); res.StatusCode != 404 {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
	if st, _ := e.tokenAt("/consumers/oauth2/v2.0/token", url.Values{"grant_type": {"client_credentials"}}, "web", "web-secret"); st != 404 {
		t.Errorf("token at an unknown tenant: %d", st)
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestEntraClaims(t *testing.T) {
	t.Parallel()
	const guid = "0b5e6a3c-1d2f-4e5a-9b8c-7d6e5f4a3b2c"
	// Spec: emulation-profiles / User with a GUID ID
	e := newEnvCfg(t, func(c *config.Config) { withTenant(c); c.Users[0].ID = strings.ToUpper(guid) })
	_, tok := e.codeFlow("/authorize", "/token", "openid profile")
	id, at := e.idClaims(tok["id_token"].(string)), e.idClaims(tok["access_token"].(string))
	_, info := e.userinfo(tok["access_token"].(string))
	for name, c := range map[string]map[string]any{"ID token": id, "access token": at, "userinfo": info} {
		if c["oid"] != guid || c["tid"] != tenant {
			t.Errorf("%s: oid %v, tid %v", name, c["oid"], c["tid"])
		}
	}
	if id["ver"] != "2.0" || at["ver"] != "2.0" {
		t.Errorf("ver: %v %v", id["ver"], at["ver"])
	}

	// Spec: emulation-profiles / Derived object ID is stable
	fixed := func(c *config.Config) { withTenant(c); c.Users[0].ID, c.Users[1].ID = "alice-1", "bob-1" }
	var oids []any
	for i := 0; i < 2; i++ {
		e := newEnvCfg(t, fixed)
		_, tok := e.codeFlow("/authorize", "/token", "openid")
		oids = append(oids, e.idClaims(tok["id_token"].(string))["oid"])
	}
	if oids[0] != "61932ebc-c00d-5149-aa41-a82009d94e3d" || oids[1] != oids[0] {
		t.Fatalf("derived oids %v", oids)
	}
	if objectID(tenant, "bob-1") == oids[0] {
		t.Fatal("bob-1 has alice-1's oid")
	}

	// Spec: emulation-profiles / App-only token
	st, cc := e.tokenAt("/token", url.Values{"grant_type": {"client_credentials"}}, "web", "web-secret")
	app := e.idClaims(cc["access_token"].(string))
	if st != 200 || app["tid"] != tenant || app["ver"] != "2.0" || app["idtyp"] != "app" || app["oid"] != objectID(tenant, "web") {
		t.Fatalf("app-only token: %d %v", st, app)
	}

	// Spec: emulation-profiles / Custom claim does not override (Entra)
	e = newEnvCfg(t, func(c *config.Config) {
		withTenant(c)
		c.Users[0].Claims = map[string]any{"oid": "x", "tid": "y", "ver": "1.0"}
	})
	_, tok = e.codeFlow("/authorize", "/token", "openid")
	id = e.idClaims(tok["id_token"].(string))
	if id["oid"] != objectID(tenant, e.user("alice").ID) || id["tid"] != tenant || id["ver"] != "2.0" {
		t.Fatalf("custom claims override Entra claims: %v", id)
	}
}

// samlAttributesFor signs alice in and returns the attributes of an
// assertion for the default service provider.
func (e *env) samlAttributesFor() map[string]string {
	e.t.Helper()
	b, _ := e.signIn("alice", "alice-pass")
	_, body := b.follow(b.get("/saml/sso?" + url.Values{"SAMLRequest": {deflateB64(authnRequest("_e1", "", ""))}}.Encode()))
	_, xml, _ := samlResponse(e.t, body)
	return samlAttrs(xml)
}

func TestEntraSAMLAttributes(t *testing.T) {
	t.Parallel()
	roles := func(c *config.Config) { c.Users[0].Claims = map[string]any{"dept": "R&D", "roles": []any{"Admin"}} }
	// Spec: emulation-profiles / Entra attributes
	e := newEnvCfg(t, func(c *config.Config) { withTenant(c); roles(c) })
	attrs := e.samlAttributesFor()
	alice := e.user("alice")
	for name, want := range map[string]string{
		"http://schemas.microsoft.com/identity/claims/objectidentifier":      objectID(tenant, alice.ID),
		"http://schemas.microsoft.com/identity/claims/tenantid":              tenant,
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name":         "alice",
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress": "alice@x.test",
		"http://schemas.microsoft.com/identity/claims/displayname":           "Alice",
		"http://schemas.microsoft.com/ws/2008/06/identity/claims/groups":     "eng",
		"http://schemas.microsoft.com/ws/2008/06/identity/claims/role":       "Admin",
		"uid":   alice.ID,
		"email": "alice@x.test",
	} {
		if attrs[name] != want {
			t.Errorf("attribute %s = %q, want %q", name, attrs[name], want)
		}
	}

	// Spec: emulation-profiles / No tenant, no Entra attributes
	for name := range newEnvCfg(t, roles).samlAttributesFor() {
		if strings.HasPrefix(name, "http://schemas.microsoft.com/") || strings.HasPrefix(name, "http://schemas.xmlsoap.org/") {
			t.Errorf("attribute %s without a tenant", name)
		}
	}
}

// The admin overview shows the issuer tokens carry and the authority to
// configure in Entra libraries.
func TestEntraAdminOverview(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withTenant)
	a, _ := e.signIn("admin", "admin-pass")
	_, body := a.get("/admin")
	for _, want := range []string{"<code>" + e.ts.URL + "/" + tenant + "/v2.0</code>", "Entra authority", "<code>" + e.ts.URL + "/" + tenant + "</code>"} {
		if !strings.Contains(body, want) {
			t.Errorf("overview lacks %s", want)
		}
	}
	_, body = newEnv(t).browserSignedIn("admin", "admin-pass").get("/admin")
	if strings.Contains(body, "Entra authority") {
		t.Error("overview shows an Entra authority without a tenant")
	}
}

func (e *env) browserSignedIn(user, pass string) *browser {
	b, _ := e.signIn(user, pass)
	return b
}

func TestEntraUserRealm(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / Managed realm
	e := newEnvCfg(t, withTenant)
	var bodies []string
	for _, u := range []string{"alice", "nobody@x.test"} {
		res, err := http.Get(e.ts.URL + "/common/userrealm/" + url.PathEscape(u) + "?api-version=1.0")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		var out map[string]any
		if res.StatusCode != 200 || json.Unmarshal(b, &out) != nil || out["account_type"] != "Managed" {
			t.Fatalf("realm for %s: %d %s", u, res.StatusCode, b)
		}
		bodies = append(bodies, string(b))
	}
	if bodies[0] != bodies[1] {
		t.Fatalf("realm answers differ: %s / %s", bodies[0], bodies[1])
	}

	// Spec: emulation-profiles / No realm without a tenant
	res, err := http.Get(newEnv(t).ts.URL + "/common/userrealm/alice")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Fatalf("realm without a tenant: %d", res.StatusCode)
	}
}

// Spec: oidc / Entra API token
func TestEntraAPIToken(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withTenant(c); withAPIs(c) })
	base := "/" + tenant + "/oauth2/v2.0"
	_, tok := e.codeFlow(base+"/authorize", base+"/token", "openid api://api-b/read")
	at := e.idClaims(tok["access_token"].(string))
	if at["aud"] != "api-b" || at["scp"] != "read" || at["scope"] != "read" || at["azp"] != "web" || at["tid"] != tenant ||
		at["oid"] != objectID(tenant, e.user("alice").ID) {
		t.Fatalf("access token %v", at)
	}
	// An app-only token for an API carries neither scp nor azp.
	st, out := e.tokenAt(base+"/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"api://api-b/.default"}}, "web", "web-secret")
	if st != 200 {
		t.Fatalf("client credentials: %d %v", st, out)
	}
	if app := e.idClaims(out["access_token"].(string)); app["aud"] != "api-b" || app["scp"] != nil || app["azp"] != nil || app["idtyp"] != "app" {
		t.Fatalf("app-only API token %v", app)
	}
}

// Spec: oidc / No scp without a tenant
func TestNoScpWithoutTenant(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPIs)
	_, tok := e.codeFlow("/authorize", "/token", "openid api://api-b/read")
	if at := e.idClaims(tok["access_token"].(string)); at["aud"] != "api-b" || at["scp"] != nil || at["azp"] != nil {
		t.Fatalf("access token %v", at)
	}
}
