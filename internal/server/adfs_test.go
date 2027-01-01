package server

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
)

// AD FS (openspec change adfs-profile). The domain is contoso.com; the API
// client api exposes read, and other is a second app.

const adfsBlock = `"emulate": {"profile": "adfs", "adfs": {"domain": "contoso.com"}},`

// newADFS is a server with the AD FS profile, the test API, the password
// grant, the API client api and a second client other.
func newADFS(t *testing.T, mutate func(*config.Config)) *env {
	t.Helper()
	return newEnvJSON(t, adfsBlock, func(c *config.Config) {
		withAPI(c)
		c.TestMode.PasswordGrant = true
		c.DeviceFlow.Enabled = true
		c.Clients = append(c.Clients,
			config.ClientSeed{ClientID: "api", ClientSecret: "api-secret", RedirectURIs: []string{"http://api.test/cb"},
				APIScopes: []string{"read"}, TokenExchange: true},
			config.ClientSeed{ClientID: "other", ClientSecret: "other-secret", RedirectURIs: []string{"http://other.test/cb"}})
		if mutate != nil {
			mutate(c)
		}
	})
}

// adfsIss and adfsAccessIss are the ID token and access token issuers of
// e.
func adfsIss(e *env) string { return e.ts.URL + "/adfs" }
func adfsAccessIss(e *env) string {
	u, _ := url.Parse(e.ts.URL)
	return "http://" + u.Hostname() + "/adfs/services/trust"
}

// adfsTokens signs alice in to client at AD FS's authorization path with
// the scope and further parameters, and redeems the code at its token path.
func (e *env) adfsTokens(b *browser, client, secret, redirect, scope string, kv ...string) map[string]any {
	e.t.Helper()
	q := url.Values{"client_id": {client}, "redirect_uri": {redirect}, "response_type": {"code"},
		"scope": {scope}, "state": {"s1"}, "nonce": {"n1"}}
	for i := 0; i < len(kv); i += 2 {
		q.Set(kv[i], kv[i+1])
	}
	code := e.b2cCode(b, "/adfs/oauth2/authorize/", q)
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect}}
	for i := 0; i < len(kv); i += 2 {
		if kv[i] == "resource" {
			form.Set("resource", kv[i+1])
		}
	}
	st, tok := e.postAt("/adfs/oauth2/token/", form, client, secret)
	if st != 200 {
		e.t.Fatalf("token: %d %v", st, tok)
	}
	return tok
}

// adfsWeb signs alice in to web with the scope.
func (e *env) adfsWeb(scope string, kv ...string) (id, access map[string]any, tok map[string]any) {
	e.t.Helper()
	b, _ := e.signIn("alice", "alice-pass")
	tok = e.adfsTokens(b, "web", "web-secret", "http://app.test/cb", scope, kv...)
	return e.idClaims(tok["id_token"].(string)), jwtClaimsOf(e.t, tok["access_token"].(string)), tok
}

// Spec: emulation-profiles / AD FS discovery
func TestADFSDiscovery(t *testing.T) {
	t.Parallel()
	e := newADFS(t, nil)
	st, _, d := e.getJSON("/adfs/.well-known/openid-configuration")
	if st != 200 {
		t.Fatalf("discovery: %d", st)
	}
	for k, want := range map[string]any{
		"issuer":                        adfsIss(e),
		"authorization_endpoint":        e.ts.URL + "/adfs/oauth2/authorize/",
		"token_endpoint":                e.ts.URL + "/adfs/oauth2/token/",
		"jwks_uri":                      e.ts.URL + "/adfs/discovery/keys",
		"userinfo_endpoint":             e.ts.URL + "/adfs/userinfo",
		"end_session_endpoint":          e.ts.URL + "/adfs/oauth2/logout",
		"device_authorization_endpoint": e.ts.URL + "/adfs/oauth2/devicecode",
		"access_token_issuer":           adfsAccessIss(e),
		"microsoft_multi_refresh_token": true,
	} {
		if d[k] != want {
			t.Errorf("%s = %v, want %v", k, d[k], want)
		}
	}
	if s, _ := d["subject_types_supported"].([]any); len(s) != 1 || s[0] != "pairwise" {
		t.Errorf("subject_types_supported %v", d["subject_types_supported"])
	}
	if c, ok := d["capabilities"].([]any); !ok || len(c) != 0 {
		t.Errorf("capabilities %v", d["capabilities"])
	}
	for _, k := range []string{"introspection_endpoint", "revocation_endpoint", "registration_endpoint", "pushed_authorization_request_endpoint", "dpop_signing_alg_values_supported"} {
		if _, ok := d[k]; ok {
			t.Errorf("discovery has %s", k)
		}
	}
	if st, _, keys := e.getJSON("/adfs/discovery/keys"); st != 200 || keys["keys"] == nil {
		t.Errorf("keys: %d", st)
	}
}

// Spec: emulation-profiles / AD FS paths absent without the profile
func TestADFSPathsWithoutProfile(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if st, _, _ := e.getJSON("/adfs/.well-known/openid-configuration"); st != 404 {
		t.Errorf("discovery without the profile: %d", st)
	}
}

// Spec: emulation-profiles / AD FS ID and access tokens
func TestADFSTokens(t *testing.T) {
	t.Parallel()
	e := newADFS(t, nil)
	id, at, _ := e.adfsWeb("openid")
	if id["iss"] != adfsIss(e) || id["upn"] != "alice@contoso.com" || id["unique_name"] != `CONTOSO\alice` || id["sid"] == nil {
		t.Errorf("ID token %v", id)
	}
	for _, k := range []string{"email", "name", "preferred_username", "groups", "acr", "amr"} {
		if _, ok := id[k]; ok {
			t.Errorf("ID token has %s: %v", k, id[k])
		}
	}
	if at["iss"] != adfsAccessIss(e) || at["apptype"] != "Confidential" || at["appid"] != "web" || at["ver"] != "1.0" ||
		at["group"] != "eng" || at["upn"] != "alice@contoso.com" || at["email"] != "alice@x.test" || at["aud"] != "urn:microsoft:userinfo" {
		t.Errorf("access token %v", at)
	}
	if a, _ := at["authmethod"].(string); !strings.HasPrefix(a, "urn:oasis:names:tc:SAML:2.0:ac:classes:") {
		t.Errorf("authmethod %v", at["authmethod"])
	}
}

// Spec: emulation-profiles / AD FS pairwise subject
func TestADFSPairwise(t *testing.T) {
	t.Parallel()
	e := newADFS(t, nil)
	b, _ := e.signIn("alice", "alice-pass")
	sub := func(client, secret, redirect string) any {
		tok := e.adfsTokens(b, client, secret, redirect, "openid")
		return e.idClaims(tok["id_token"].(string))["sub"]
	}
	web, other := sub("web", "web-secret", "http://app.test/cb"), sub("other", "other-secret", "http://other.test/cb")
	if web == nil || web == other || web == "alice" {
		t.Errorf("sub for web %v, for other %v", web, other)
	}
	if again := sub("web", "web-secret", "http://app.test/cb"); again != web {
		t.Errorf("sub for web again %v, was %v", again, web)
	}
}

// Spec: emulation-profiles / AD FS allatclaims
func TestADFSAllAtClaims(t *testing.T) {
	t.Parallel()
	id, _, _ := newADFS(t, nil).adfsWeb("openid allatclaims")
	if id["email"] != "alice@x.test" || id["group"] != "eng" {
		t.Errorf("ID token %v", id)
	}
}

// Spec: emulation-profiles / AD FS resource parameter
func TestADFSResource(t *testing.T) {
	t.Parallel()
	_, at, tok := newADFS(t, nil).adfsWeb("openid", "resource", "api")
	if at["aud"] != "api" || tok["resource"] != "api" {
		t.Errorf("access token aud %v, response resource %v", at["aud"], tok["resource"])
	}
}

// adfsUserinfo sends the access token to /adfs/userinfo.
func (e *env) adfsUserinfo(token string) (int, map[string]any) {
	e.t.Helper()
	req, _ := http.NewRequest("GET", e.ts.URL+"/adfs/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	out := map[string]any{}
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

// Spec: emulation-profiles / AD FS userinfo audience
func TestADFSUserinfo(t *testing.T) {
	t.Parallel()
	e := newADFS(t, nil)
	id, _, tok := e.adfsWeb("openid")
	st, out := e.adfsUserinfo(tok["access_token"].(string))
	if st != 200 || len(out) != 1 || out["sub"] != id["sub"] {
		t.Errorf("userinfo: %d %v, ID token sub %v", st, out, id["sub"])
	}
	_, _, api := e.adfsWeb("openid", "resource", "api")
	st, out = e.adfsUserinfo(api["access_token"].(string))
	if d, _ := out["error_description"].(string); st != 401 || out["error"] != "invalid_token" || !strings.HasPrefix(d, "MSIS9921: ") {
		t.Errorf("userinfo with an API token: %d %v", st, out)
	}
}

// Spec: emulation-profiles / AD FS multi-resource refresh
func TestADFSMultiResourceRefresh(t *testing.T) {
	t.Parallel()
	e := newADFS(t, nil)
	_, at, tok := e.adfsWeb("openid offline_access")
	rt, _ := tok["refresh_token"].(string)
	if at["aud"] != adfsUserinfoAudience || rt == "" || tok["refresh_token_expires_in"] == nil {
		t.Fatalf("first tokens: aud %v, response %v", at["aud"], tok)
	}
	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "resource": {"api"}}
	st, out := e.postAt("/adfs/oauth2/token", refresh, "web", "web-secret")
	if st != 200 || jwtClaimsOf(t, out["access_token"].(string))["aud"] != "api" || out["resource"] != "api" {
		t.Fatalf("refresh for api: %d %v", st, out)
	}
	if st, out := e.postAt("/adfs/oauth2/token", refresh, "web", "web-secret"); st != 200 {
		t.Errorf("the same refresh token again: %d %v", st, out)
	}
}

// Spec: emulation-profiles / AD FS password grant
func TestADFSPasswordGrant(t *testing.T) {
	t.Parallel()
	e := newADFS(t, nil)
	st, out := e.postAt("/adfs/oauth2/token", url.Values{"grant_type": {"password"}, "username": {"alice"},
		"password": {"alice-pass"}, "scope": {"openid"}}, "web", "web-secret")
	if st != 200 || e.idClaims(out["id_token"].(string))["iss"] != adfsIss(e) {
		t.Errorf("password grant: %d %v", st, out)
	}
}

// Spec: emulation-profiles / AD FS grant refused
func TestADFSGrantRefused(t *testing.T) {
	t.Parallel()
	e := newADFS(t, func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "api" {
				c.Clients[i].TokenExchange = true
			}
		}
	})
	sub := e.apiTestToken("web", "alice", "openid api://api/read")["access_token"].(string)
	form := url.Values{"grant_type": {tokenExchangeGrant}, "subject_token": {sub}, "subject_token_type": {accessTokenType}, "scope": {"api://api/read"}}
	if st, out := e.postAt("/adfs/oauth2/token", form, "api", "api-secret"); st != 400 || out["error"] != "unsupported_grant_type" {
		t.Errorf("token exchange at AD FS: %d %v", st, out)
	}
	if st, out := e.postAt("/token", form, "api", "api-secret"); st != 200 {
		t.Errorf("token exchange at /token: %d %v", st, out)
	}
}

// Spec: emulation-profiles / AD FS client authentication refused
func TestADFSClientRefused(t *testing.T) {
	t.Parallel()
	e := newADFS(t, nil)
	st, out := e.postAt("/adfs/oauth2/token/", url.Values{"grant_type": {"client_credentials"}}, "web", "wrong")
	if d, _ := out["error_description"].(string); st != 401 || out["error"] != "invalid_client" || !strings.HasPrefix(d, "MSIS9622: Client authentication failed.") {
		t.Errorf("wrong secret: %d %v", st, out)
	}
}

// Spec: emulation-profiles / AD FS device code as code
func TestADFSDeviceCodeParam(t *testing.T) {
	t.Parallel()
	e := newADFS(t, withDevice)
	st, dev := e.postAt("/adfs/oauth2/devicecode", url.Values{"client_id": {"cli"}, "scope": {"openid"}}, "", "")
	if st != 200 {
		t.Fatalf("device authorization: %d %v", st, dev)
	}
	code := dev["device_code"].(string)
	e.approveDirect(code)
	st, out := e.postAt("/adfs/oauth2/token", url.Values{"grant_type": {deviceGrantType}, "client_id": {"cli"}, "code": {code}}, "", "")
	if st != 200 || out["access_token"] == nil {
		t.Errorf("device code as code: %d %v", st, out)
	}
}

// Spec: emulation-profiles / AD FS sign-out to a redirect URI
func TestADFSLogoutRedirectURI(t *testing.T) {
	t.Parallel()
	e := newADFS(t, nil)
	b, _ := e.signIn("alice", "alice-pass")
	tok := e.adfsTokens(b, "web", "web-secret", "http://app.test/cb", "openid")
	res, _ := b.follow(b.get("/adfs/oauth2/logout?" + url.Values{"post_logout_redirect_uri": {"http://app.test/cb"},
		"id_token_hint": {tok["id_token"].(string)}}.Encode()))
	if loc := res.Header.Get("Location"); !strings.HasPrefix(loc, "http://app.test/cb") {
		t.Errorf("redirect URI as post-logout URI: %d %s", res.StatusCode, loc)
	}
	if res, _ := b.get("/account"); res.StatusCode == 200 {
		t.Error("the session did not end")
	}
}

// Spec: emulation-profiles / AD FS sign-out to an unregistered URI
func TestADFSLogoutUnregistered(t *testing.T) {
	t.Parallel()
	e := newADFS(t, nil)
	b, _ := e.signIn("alice", "alice-pass")
	tok := e.adfsTokens(b, "web", "web-secret", "http://app.test/cb", "openid")
	for _, uri := range []string{"https://evil.test/", "http://app.test/cb/../x", "http://other.test/cb"} {
		res, _ := b.follow(b.get("/adfs/oauth2/logout?" + url.Values{"post_logout_redirect_uri": {uri},
			"id_token_hint": {tok["id_token"].(string)}}.Encode()))
		if loc := res.Header.Get("Location"); loc != "" && !strings.HasPrefix(loc, "/") {
			t.Errorf("%s: redirected to %s", uri, loc)
		}
	}
}

// Spec: emulation-profiles / AD FS SAML sign-in
func TestADFSSAML(t *testing.T) {
	t.Parallel()
	e := newADFS(t, nil)
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.SignResponse = true })
	_, resp := e.kcSAMLSignIn("/adfs/ls/")
	issuers := reSAMLIssuer.FindAllStringSubmatch(resp, -1)
	if len(issuers) != 2 || issuers[0][1] != adfsAccessIss(e) || issuers[1][1] != adfsAccessIss(e) {
		t.Errorf("issuers %v, want %s twice", issuers, adfsAccessIss(e))
	}
	if err := saml.VerifyXMLSignature([]byte(resp), e.idpCert()); err != nil {
		t.Errorf("signature: %v", err)
	}
	for _, want := range []string{
		`Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"`, `>alice@contoso.com<`,
		`Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"`,
		`Name="http://schemas.xmlsoap.org/claims/Group"`,
	} {
		if !strings.Contains(resp, want) {
			t.Errorf("assertion lacks %s", want)
		}
	}
	if out := os.Getenv("SAML_E2E_OUT"); out != "" {
		os.WriteFile(out, []byte(resp), 0o644)
	}
	res, body := e.browser().get("/FederationMetadata/2007-06/FederationMetadata.xml")
	if res.StatusCode != 200 || !strings.Contains(body, `entityID="`+adfsAccessIss(e)+`"`) {
		t.Errorf("federation metadata: %d\n%s", res.StatusCode, body)
	}
}

// Spec: emulation-profiles / AD FS SAML tampered request
func TestADFSSAMLTampered(t *testing.T) {
	t.Parallel()
	e := newADFS(t, nil)
	key, certPEM := spKeyPair(t)
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.Certificate, sp.RequireSignedRequests = certPEM, true })
	q := "SAMLRequest=" + url.QueryEscape(deflateB64(authnRequest("_t1", "", ""))) + "&SigAlg=" + url.QueryEscape(saml.AlgRSASHA256)
	d := sha256.Sum256([]byte(q))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, d[:])
	if res, body := e.browser().get("/adfs/ls/?" + q + "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(sig))); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("signed request: %d %s", res.StatusCode, body)
	}
	sig[5] ^= 1
	if res, _ := e.browser().get("/adfs/ls/?" + q + "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(sig))); res.StatusCode != 400 {
		t.Errorf("tampered signature: %d", res.StatusCode)
	}
}

// adfsFaulty is an AD FS server whose client web has the fault.
func adfsFaulty(t *testing.T, fault string) *env {
	return newADFS(t, func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "web" {
				c.Clients[i].Fault = fault
			}
		}
	})
}

func TestADFSFaults(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / AD FS access issuer fault
	e := adfsFaulty(t, "adfs_access_issuer")
	if _, at, _ := e.adfsWeb("openid"); at["iss"] != adfsIss(e) {
		t.Errorf("access token iss %v", at["iss"])
	}
	// Spec: emulation-profiles / AD FS no UPN fault
	id, at, _ := adfsFaulty(t, "adfs_no_upn").adfsWeb("openid allatclaims")
	if id["upn"] != nil || at["upn"] != nil {
		t.Errorf("upn: ID token %v, access token %v", id["upn"], at["upn"])
	}
}

func TestADFSOverview(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / AD FS overview rows
	e := newADFS(t, nil)
	_, body := e.browserSignedIn("admin", "admin-pass").get("/admin")
	if m := instanceRow.FindStringSubmatch(body); m == nil || strings.TrimSpace(m[1]) != "AD FS" {
		t.Errorf("Instance card row: %v", m)
	}
	for _, want := range []string{"<code>" + adfsAccessIss(e) + "</code>", "<code>" + e.ts.URL + "/FederationMetadata/2007-06/FederationMetadata.xml</code>"} {
		if !strings.Contains(body, want) {
			t.Errorf("overview lacks %s", want)
		}
	}
	// Spec: emulation-profiles / AD FS overview without the profile
	plain := newEnv(t)
	if _, body := plain.browserSignedIn("admin", "admin-pass").get("/admin"); strings.Contains(body, "/adfs/services/trust") {
		t.Error("overview without the profile names an AD FS issuer")
	}
}
