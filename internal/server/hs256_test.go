package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

// withWebSecret gives the configured client web hsSecret, long enough for
// HS256, and withWebHS256 also enables HS256 and sets web's ID tokens to it.
func withWebSecret(c *config.Config) {
	for i := range c.Clients {
		if c.Clients[i].ClientID == "web" {
			c.Clients[i].ClientSecret = hsSecret
		}
	}
}

func withWebHS256(c *config.Config) {
	withWebSecret(c)
	c.Signing.Algorithms = append(c.Signing.Algorithms, "HS256")
	withClientAlgs("web", "HS256", "")(c)
}

// hsTokens runs the code flow for web with hsSecret and returns the token
// response.
func (e *env) hsTokens() map[string]any {
	e.t.Helper()
	b, _ := e.signIn("alice", "alice-pass")
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {b.code(with(webQuery, "nonce", "n1"))}, "redirect_uri": {"http://app.test/cb"}}, "web", hsSecret)
	if st != 200 {
		e.t.Fatalf("token: %d %v", st, tok)
	}
	return tok
}

// macMatches reports whether tok's signature is HMAC-SHA256 of its first
// two parts keyed with key, computed here with crypto/hmac.
func macMatches(tok string, key []byte) bool {
	p := strings.Split(tok, ".")
	if len(p) != 3 {
		return false
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(p[0] + "." + p[1]))
	return hmac.Equal([]byte(base64.RawURLEncoding.EncodeToString(m.Sum(nil))), []byte(p[2]))
}

// wantHS256 checks that tok is an HS256 JWT with typ and no kid, MACed
// with hsSecret.
func wantHS256(t *testing.T, name, tok, typ string) {
	t.Helper()
	h := jwtHeader(t, tok)
	if h["alg"] != "HS256" || h["typ"] != typ {
		t.Errorf("%s: header %v", name, h)
	}
	if _, ok := h["kid"]; ok {
		t.Errorf("%s: kid in an HS256 token: %v", name, h)
	}
	if !macMatches(tok, []byte(hsSecret)) {
		t.Errorf("%s: HMAC keyed with the client secret does not match", name)
	}
}

// Spec: signing-keys / HS256 ID token in the code flow
func TestHS256IDTokenCodeFlow(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withWebHS256)
	tok := e.hsTokens()
	id, at := tok["id_token"].(string), tok["access_token"].(string)
	wantHS256(t, "ID token", id, "JWT")
	c := payload(t, id)
	sum := sha256.Sum256([]byte(at))
	if c["iss"] != e.ts.URL || c["aud"] != "web" || c["nonce"] != "n1" || c["at_hash"] != base64.RawURLEncoding.EncodeToString(sum[:16]) {
		t.Errorf("claims %v", c)
	}
	e.wantSignedBy("access token", at, "RS256")
}

// Spec: signing-keys / HS256 ID token from the implicit flow
func TestHS256IDTokenImplicit(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withWebHS256, func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "web" {
				c.Clients[i].ImplicitIDToken = true
			}
		}
	}))
	b := e.browser()
	q := with(implicitQuery, "client_id", "web", "redirect_uri", "http://app.test/cb")
	_, body := b.follow(b.get("/authorize?" + q.Encode()))
	res, _ := b.follow(b.password(body, "alice", "alice-pass"))
	id := fragmentParams(t, res).Get("id_token")
	wantHS256(t, "implicit ID token", id, "JWT")
}

// Spec: signing-keys / HS256 logout token
func TestHS256LogoutToken(t *testing.T) {
	t.Parallel()
	web := newBCLApp(t)
	e := bclEnv(t, web, nil, withWebHS256)
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	b.signOut("/logout")
	wantHS256(t, "logout token", web.token(t), "logout+jwt")
}

// Spec: signing-keys / HS256 enabled publishes no key
func TestHS256PublishesNoKey(t *testing.T) {
	t.Parallel()
	e, dir := diskEnv(t, withAlgs("RS256", "HS256"))
	keys := e.jwksKeys()
	if len(keys) != 1 || keys[0]["alg"] != "RS256" {
		t.Fatalf("keys %v", keys)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range entries {
		if strings.Contains(strings.ToLower(f.Name()), "hs256") {
			t.Errorf("key file %s", f.Name())
		}
	}
	if ks := e.srv.keys(); len(ks.others) != 0 {
		t.Errorf("key snapshot holds %v", ks.others)
	}
}

// Spec: signing-keys / HS256 in discovery
func TestHS256InDiscovery(t *testing.T) {
	t.Parallel()
	for name, f := range map[string]func(*config.Config){
		"none":  withAlgs("RS256", "HS256"),
		"auth0": chain(withAlgs("HS256"), func(c *config.Config) { c.Emulate.Profile = config.ProfileAuth0 }),
	} {
		e := newEnvCfg(t, f)
		d := e.discovery("/.well-known/openid-configuration")
		if got := jsonOf(d["id_token_signing_alg_values_supported"]); got != `["RS256","HS256"]` {
			t.Errorf("%s: id_token_signing_alg_values_supported %s", name, got)
		}
		for k, v := range d {
			if k != "id_token_signing_alg_values_supported" && k != "token_endpoint_auth_signing_alg_values_supported" && strings.Contains(jsonOf(v), `"HS256"`) {
				t.Errorf("%s: %s lists HS256: %s", name, k, jsonOf(v))
			}
		}
	}
}

// Spec: signing-keys / HS256 not in discovery
func TestHS256NotInDiscovery(t *testing.T) {
	t.Parallel()
	for name, f := range map[string]func(*config.Config){
		"not enabled": nil,
		"okta":        chain(withAlgs("HS256"), func(c *config.Config) { c.Emulate.Profile = config.ProfileOkta }),
	} {
		e := newEnvCfg(t, f)
		if got := jsonOf(e.discovery("/.well-known/openid-configuration")["id_token_signing_alg_values_supported"]); strings.Contains(got, "HS256") {
			t.Errorf("%s: id_token_signing_alg_values_supported %s", name, got)
		}
	}
}

// testIDToken asks /test/token for client's ID token for alice.
func (e *env) testIDToken(client string) string {
	e.t.Helper()
	st, body := e.testAPI("/test/token", apiKey, `{"client_id": "`+client+`", "username": "alice"}`)
	var tok map[string]any
	if st != 200 || json.Unmarshal([]byte(body), &tok) != nil {
		e.t.Fatalf("/test/token for %s: %d %s", client, st, body)
	}
	return tok["id_token"].(string)
}

// Spec: signing-keys / HS256 registered client
func TestHS256Registration(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withRegistration, withAPI, withAlgs("HS256")))
	st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://app.test/cb"],"id_token_signed_response_alg":"HS256"}`)
	secret, _ := out["client_secret"].(string)
	if st != 201 || out["id_token_signed_response_alg"] != "HS256" || len(secret) < 32 {
		t.Fatalf("register: %d %v", st, out)
	}
	id := e.testIDToken(out["client_id"].(string))
	if h := jwtHeader(t, id); h["alg"] != "HS256" || !macMatches(id, []byte(secret)) {
		t.Errorf("registered client's ID token: header %v, MAC with its secret %v", h, macMatches(id, []byte(secret)))
	}
	// Public and key-based registrations have no secret to key it with.
	n := len(e.srv.store.Clients())
	for _, m := range []string{`"token_endpoint_auth_method":"none"`, `"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://keys.app.test/jwks"`} {
		st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://app.test/cb"],"id_token_signed_response_alg":"HS256",`+m+`}`)
		if st != 400 || out["error"] != "invalid_client_metadata" || !containsStr(out["error_description"], "client secret") {
			t.Errorf("%s: %d %v", m, st, out)
		}
	}
	if len(e.srv.store.Clients()) != n {
		t.Error("a refused registration created a client")
	}
}

// Spec: signing-keys / HS256 not enabled
// (registration and the form; the configuration's half is in internal/config)
func TestHS256NotEnabledForm(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://app.test/cb"],"id_token_signed_response_alg":"HS256"}`)
	if st != 400 || out["error"] != "invalid_client_metadata" {
		t.Errorf("register: %d %v", st, out)
	}
	a, csrf := e.signIn("admin", "admin-pass")
	res, body := a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "id_token_signed_response_alg": {"HS256"}})
	if c, _ := e.srv.store.Client("web"); res.StatusCode != 400 || c.IDTokenAlg != "" || !strings.Contains(body, "RS256") {
		t.Fatalf("form: %d %+v", res.StatusCode, c)
	}
}

// Spec: signing-keys / Public client in the admin form
func TestHS256PublicClientForm(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAPI, withAlgs("HS256")))
	a, csrf := e.signIn("admin", "admin-pass")
	res, body := a.post("/admin/clients/new", url.Values{"csrf": {csrf}, "client_id": {"pub"}, "type": {"public"}, "redirect_uris": {"http://pub.test/cb"},
		"id_token_signed_response_alg": {"HS256"}})
	if res.StatusCode != 400 || !strings.Contains(body, "client secret") {
		t.Fatalf("form: %d %s", res.StatusCode, body)
	}
	if _, err := e.srv.store.Client("pub"); err == nil {
		t.Fatal("the client was saved")
	}
	st, body := e.testAPICall("PATCH", "/test/clients/spa", apiKey, `{"id_token_signed_response_alg": "HS256"}`)
	if c, _ := e.srv.store.Client("spa"); st != 400 || !strings.Contains(body, "client secret") || c.IDTokenAlg != "" {
		t.Fatalf("test API: %d %s %+v", st, body, c)
	}
}

// Spec: signing-keys / Short secret in the admin form
func TestHS256ShortSecretForm(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAPI, withAlgs("HS256")))
	// The test API keeps the secret, so a short one is refused.
	st, body := e.testAPICall("PATCH", "/test/clients/web", apiKey, `{"id_token_signed_response_alg": "HS256"}`)
	if c, _ := e.srv.store.Client("web"); st != 400 || !strings.Contains(body, "32") || c.IDTokenAlg != "" {
		t.Fatalf("test API with a short secret: %d %s %+v", st, body, c)
	}
	a, csrf := e.signIn("admin", "admin-pass")
	res, body := a.follow(a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "id_token_signed_response_alg": {"HS256"}}))
	c, _ := e.srv.store.Client("web")
	if res.StatusCode != 200 || c.IDTokenAlg != "HS256" || len(c.Secret) < 32 || c.Secret == "web-secret" {
		t.Fatalf("form: %d %+v", res.StatusCode, c)
	}
	if !strings.Contains(body, c.Secret) {
		t.Error("the page does not show the new secret")
	}
}

// Spec: signing-keys / Access token algorithm
func TestHS256AccessTokenForm(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAPI, withWebSecret, withAlgs("HS256")))
	a, csrf := e.signIn("admin", "admin-pass")
	_, page := a.get("/admin/clients/web")
	at := page[strings.Index(page, `name="access_token_signed_response_alg"`):]
	at = at[:strings.Index(at, "</select>")]
	id := page[strings.Index(page, `name="id_token_signed_response_alg"`):]
	id = id[:strings.Index(id, "</select>")]
	if strings.Contains(at, "HS256") || !strings.Contains(id, `value="HS256"`) {
		t.Errorf("selects: ID token %s / access token %s", id, at)
	}
	res, body := a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "access_token_signed_response_alg": {"HS256"}})
	if c, _ := e.srv.store.Client("web"); res.StatusCode != 400 || !strings.Contains(body, "access tokens cannot be HS256") || c.AccessTokenAlg != "" {
		t.Fatalf("form: %d %+v", res.StatusCode, c)
	}
	st, body := e.testAPICall("PATCH", "/test/clients/web", apiKey, `{"access_token_signed_response_alg": "HS256"}`)
	if st != 400 || !strings.Contains(body, "access tokens cannot be HS256") {
		t.Fatalf("test API: %d %s", st, body)
	}
}

// Spec: signing-keys / Profile without HS256
// (the form; the configuration's half is in internal/config)
func TestHS256ProfileForm(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withTenant, withWebSecret, withAlgs("HS256")))
	a, csrf := e.signIn("admin", "admin-pass")
	res, body := a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "id_token_signed_response_alg": {"HS256"}})
	if c, _ := e.srv.store.Client("web"); res.StatusCode != 400 || !strings.Contains(body, "Entra does not sign ID tokens with HS256") || c.IDTokenAlg != "" {
		t.Fatalf("form: %d %+v", res.StatusCode, c)
	}
}

// Spec: signing-keys / Stored client loses its secret
func TestHS256StoredClientWithoutSecret(t *testing.T) {
	t.Parallel()
	e, _ := diskEnv(t, withWebHS256)
	if _, err := e.srv.store.UpdateClient("web", func(c *store.Client) error { c.Secret = ""; return nil }); err != nil {
		t.Fatal(err)
	}
	err := e.restart(nil)
	if err == nil || !strings.Contains(err.Error(), `"web"`) || !strings.Contains(err.Error(), "32") {
		t.Fatalf("startup error %v", err)
	}
}

// Spec: signing-keys / Fault set through the test API
func TestHS256SecretFaultTestAPI(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAPI, withWebSecret))
	if st, body := e.testAPICall("PATCH", "/test/clients/web", apiKey, `{"fault": "alg_hs256_secret"}`); st != 204 {
		t.Fatalf("patch: %d %s", st, body)
	}
	wantHS256(t, "ID token", e.hsTokens()["id_token"].(string), "JWT")
}

// Spec: signing-keys / Fault without a secret
// Spec: signing-keys / Fault on an HS256 client
// (the form and the test API; the configuration's half is in internal/config)
func TestHS256SecretFaultRefused(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAPI, withWebHS256))
	for _, c := range []struct{ client, want string }{{"spa", "client secret"}, {"web", "already HS256"}} {
		st, body := e.testAPICall("PATCH", "/test/clients/"+c.client, apiKey, `{"fault": "alg_hs256_secret"}`)
		if got, _ := e.srv.store.Client(c.client); st != 400 || !strings.Contains(body, c.want) || got.Fault != "" {
			t.Errorf("test API %s: %d %s", c.client, st, body)
		}
	}
	a, csrf := e.signIn("admin", "admin-pass")
	res, body := a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"},
		"id_token_signed_response_alg": {"HS256"}, "fault": {"alg_hs256_secret"}})
	if res.StatusCode != 400 || !strings.Contains(body, "already HS256") {
		t.Errorf("form: %d", res.StatusCode)
	}
	res, body = a.post("/admin/clients/new", url.Values{"csrf": {csrf}, "client_id": {"pub"}, "type": {"public"}, "redirect_uris": {"http://pub.test/cb"},
		"fault": {"alg_hs256_secret"}})
	if res.StatusCode != 400 || !strings.Contains(body, "client secret") {
		t.Errorf("form, public client: %d", res.StatusCode)
	}
}

// Spec: signing-keys / Tokens keyed with the client secret
func TestHS256SecretFault(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withWebSecret)
	plain, tok := e.faultTokens("web", hsSecret, "alg_hs256_secret")
	for _, name := range []string{"id_token", "access_token"} {
		got := tok[name].(string)
		typ := "JWT"
		if name == "access_token" {
			typ = "at+jwt"
		}
		wantHS256(t, name, got, typ)
		e.wantSameClaims(name, got, plain[name].(string))
	}
	st, out := e.userinfo(tok["access_token"].(string))
	wantOAuthError(t, "userinfo", st, out, 401, "invalid_token")
}

// Spec: signing-keys / Wrong algorithm for an HS256 client
func TestHS256WrongAlgFault(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withWebHS256)
	_, tok := e.faultTokens("web", hsSecret, "wrong_alg")
	id := tok["id_token"].(string)
	if h := jwtHeader(t, id); h["alg"] != "RS256" || h["kid"] != e.jwkByAlg("RS256")["kid"] {
		t.Fatalf("header %v", h)
	}
	e.wantSignedBy("ID token", id, "RS256")
}

// Spec: signing-keys / Bad signature on an HS256 ID token
func TestHS256BadSignatureFault(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withWebHS256)
	_, tok := e.faultTokens("web", hsSecret, "bad_signature")
	id := tok["id_token"].(string)
	if h := jwtHeader(t, id); h["alg"] != "HS256" || macMatches(id, []byte(hsSecret)) {
		t.Fatalf("header %v, MAC matches %v", h, macMatches(id, []byte(hsSecret)))
	}
}

// Spec: signing-keys / Unknown key ID on an HS256 ID token
func TestHS256UnknownKIDFault(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withWebHS256)
	_, tok := e.faultTokens("web", hsSecret, "unknown_kid")
	id := tok["id_token"].(string)
	h := jwtHeader(t, id)
	kid, _ := h["kid"].(string)
	for _, k := range e.jwksKeys() {
		if k["kid"] == kid {
			kid = ""
		}
	}
	if h["alg"] != "HS256" || kid == "" || !macMatches(id, []byte(hsSecret)) {
		t.Fatalf("header %v, MAC matches %v", h, macMatches(id, []byte(hsSecret)))
	}
}

// withBankHS256 turns CIBA on, with bank set to HS256 ID tokens and keyed
// with hsSecret.
func withBankHS256(c *config.Config) {
	withCIBA(c)
	c.Signing.Algorithms = append(c.Signing.Algorithms, "HS256")
	for i := range c.Clients {
		if c.Clients[i].ClientID == "bank" {
			c.Clients[i].ClientSecret, c.Clients[i].IDTokenAlg = hsSecret, "HS256"
		}
	}
}

// hsIDTokenFor is an expired HS256 ID token for username addressed to aud,
// keyed with key, as a client set to HS256 would have received it.
func (e *env) hsIDTokenFor(username, aud string, key []byte) string {
	e.t.Helper()
	now := time.Now()
	tok, err := jose.SignSecret(map[string]any{"iss": e.srv.oidcIssuer, "sub": e.user(username).ID, "aud": aud,
		"iat": now.Add(-2 * time.Hour).Unix(), "exp": now.Add(-time.Hour).Unix(), "auth_time": now.Add(-2 * time.Hour).Unix()}, "JWT", "", key)
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

// Spec: signing-keys / HS256 ID token hint at sign-out
func TestHS256HintAtSignOut(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withWebHS256)
	b, _ := e.signIn("alice", "alice-pass")
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {b.code(webQuery)}, "redirect_uri": {"http://app.test/cb"}}, "web", hsSecret)
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	res, _ := b.signOut("/logout?" + url.Values{"id_token_hint": {tok["id_token"].(string)}, "post_logout_redirect_uri": {"http://app.test/"}}.Encode())
	if loc := res.Header.Get("Location"); res.StatusCode != 303 || loc != "http://app.test/" {
		t.Fatalf("logout: %d to %q", res.StatusCode, loc)
	}
	if res, _ := b.get("/account"); res.StatusCode != 303 && res.StatusCode != 302 {
		t.Errorf("still signed in: %d", res.StatusCode)
	}
}

// Spec: signing-keys / HS256 ID token hint keyed with the public key
func TestHS256HintForged(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withWebHS256, withCIBA))
	pemKey := e.rsaPEMFromJWKS()
	now := time.Now()
	claims := map[string]any{"iss": e.srv.oidcIssuer, "sub": e.user("alice").ID, "aud": "web", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
	byPEM, _ := jose.SignHMAC(claims, "JWT", "", pemKey)
	byOther, _ := jose.SignSecret(claims, "JWT", "", []byte("bank-secret"))
	for name, hint := range map[string]string{"public key": byPEM, "other client's secret": byOther} {
		b, _ := e.signIn("alice", "alice-pass")
		res, body := b.signOut("/logout?" + url.Values{"id_token_hint": {hint}, "post_logout_redirect_uri": {"http://app.test/"}}.Encode())
		if res.Header.Get("Location") == "http://app.test/" || !strings.Contains(body, "not registered") {
			t.Errorf("%s: %d to %q", name, res.StatusCode, res.Header.Get("Location"))
		}
	}
}

// Spec: signing-keys / HS256 ID token hint at CIBA
func TestHS256HintAtCIBA(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withBankHS256)
	st, out := e.bcAuthorize("bank", hsSecret, "scope", "openid", "id_token_hint", e.hsIDTokenFor("alice", "bank", []byte(hsSecret)))
	if st != 200 || out["auth_req_id"] == nil {
		t.Fatalf("HS256 hint: %d %v", st, out)
	}
	req, ok := e.srv.ciba.get(out["auth_req_id"].(string))
	if !ok || req.UserID != e.user("alice").ID {
		t.Fatalf("request %+v", req)
	}
}

// Spec: signing-keys / HS256 ID token hint for a client set to RS256
func TestHS256HintFaultToken(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAPI, withCIBA, func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "bank" {
				c.Clients[i].ClientSecret, c.Clients[i].Fault = hsSecret, "alg_hs256_secret"
			}
		}
	}))
	hint := e.testIDToken("bank")
	if !macMatches(hint, []byte(hsSecret)) {
		t.Fatalf("not a fault token: %v", jwtHeader(t, hint))
	}
	n := cacheLen(e.srv.ciba)
	if st, out := e.bcAuthorize("bank", hsSecret, "scope", "openid", "id_token_hint", hint); st != 400 {
		t.Fatalf("fault token as hint: %d %v", st, out)
	}
	if cacheLen(e.srv.ciba) != n {
		t.Error("a request was created")
	}
}

// Spec: signing-keys / HS256 ID token hint after the client changes
func TestHS256HintAfterClientChange(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withBankHS256)
	hint := e.hsIDTokenFor("alice", "bank", []byte(hsSecret))
	if _, err := e.srv.store.UpdateClient("bank", func(c *store.Client) error { c.IDTokenAlg = ""; return nil }); err != nil {
		t.Fatal(err)
	}
	n := cacheLen(e.srv.ciba)
	if st, out := e.bcAuthorize("bank", hsSecret, "scope", "openid", "id_token_hint", hint); st != 400 {
		t.Fatalf("hint after the change: %d %v", st, out)
	}
	if cacheLen(e.srv.ciba) != n {
		t.Error("a request was created")
	}
}

// Spec: signing-keys / HMAC access token refused
func TestHS256NotAnAccessToken(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withWebHS256)
	tok := e.hsTokens()
	forged, err := jose.SignSecret(payload(t, tok["access_token"].(string)), "at+jwt", "", []byte(hsSecret))
	if err != nil {
		t.Fatal(err)
	}
	for name, at := range map[string]string{"ID token": tok["id_token"].(string), "HS256 access token": forged} {
		st, out := e.userinfo(at)
		wantOAuthError(t, name+" at userinfo", st, out, 401, "invalid_token")
		if st, _, out := e.call("POST", "/introspect", url.Values{"token": {at}}, basic("web", hsSecret)); st != 200 || out["active"] != false {
			t.Errorf("%s at introspection: %v", name, out)
		}
	}
}

// cacheLen counts a cache's live entries.
func cacheLen[T any](c *cache[T]) int {
	n := 0
	c.each(func(string, T) { n++ })
	return n
}

// Spec: signing-keys / HS256 under Auth0
func TestHS256Auth0(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Block, withWebHS256)
	b := e.browser()
	cb := e.auth0Authorize(b, "alice", "alice-pass", url.Values{"scope": {"openid"}})
	st, tok := e.tokenAt("/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")},
		"redirect_uri": {"https://app.test/callback"}}, "web", hsSecret)
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	id := tok["id_token"].(string)
	wantHS256(t, "Auth0 ID token", id, "JWT")
	// Auth0's logout reads the HS256 hint with web's secret.
	res, _ := b.get("/oidc/logout?" + url.Values{"id_token_hint": {id}, "post_logout_redirect_uri": {"https://app.test/"}}.Encode())
	if res.Header.Get("Location") != "https://app.test/" || b.signedIn() {
		t.Errorf("Auth0 logout with the HS256 hint: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
}
