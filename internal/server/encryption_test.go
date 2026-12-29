package server

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
)

// Signed userinfo and encrypted ID tokens (openspec change
// signed-userinfo-encrypted-id-tokens).

// encJWK is k's public key as an encryption key (use enc).
func (k *clientKey) encJWK() map[string]any {
	m := k.jwk()
	m["use"] = "enc"
	return m
}

func keySet(keys ...map[string]any) json.RawMessage {
	b, _ := json.Marshal(map[string]any{"keys": keys})
	return b
}

// setClient changes client id's seed entry.
func setClient(id string, f func(*config.ClientSeed)) func(*config.Config) {
	return func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == id {
				f(&c.Clients[i])
				return
			}
		}
		panic("no client " + id)
	}
}

// encWeb gives client web the encryption key k and ID token encryption
// with alg and enc (enc empty for the default).
func encWeb(k *clientKey, alg, enc string) func(*config.Config) {
	return setClient("web", func(c *config.ClientSeed) {
		c.JWKS = keySet(k.encJWK())
		c.IDTokenEncAlg, c.IDTokenEncEnc = alg, enc
	})
}

// decryptIDToken decrypts an encrypted ID token with k, checks the header,
// and returns the inner signed token's verified claims.
func (e *env) decryptIDToken(tok string, k *clientKey, alg, enc string) map[string]any {
	e.t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 5 {
		e.t.Fatalf("ID token has %d parts, want 5", len(parts))
	}
	hb, _ := jwtB64.DecodeString(parts[0])
	var h map[string]any
	json.Unmarshal(hb, &h)
	if h["alg"] != alg || h["enc"] != enc || h["cty"] != "JWT" || h["kid"] != k.kid {
		e.t.Fatalf("JWE header %v", h)
	}
	inner, err := jose.DecryptJWE(tok, k.rsa)
	if err != nil {
		e.t.Fatalf("decrypt: %v", err)
	}
	return e.idClaims(string(inner))
}

var jwtB64 = base64.RawURLEncoding

func rsaPrivatePEM(k *rsa.PrivateKey) string {
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// Spec: oidc / Encrypted ID token
func TestEncryptedIDToken(t *testing.T) {
	t.Parallel()
	k := rsaKey("e1")
	e := newEnvCfg(t, encWeb(k, "RSA-OAEP-256", ""))
	_, tok := e.webTokens(with(webQuery, "nonce", "n1"))
	c := e.decryptIDToken(tok["id_token"].(string), k, "RSA-OAEP-256", "A128CBC-HS256")
	if c["aud"] != "web" || c["nonce"] != "n1" || c["at_hash"] != jose.HalfHash(jose.RS256, tok["access_token"].(string)) {
		t.Fatalf("inner claims %v", c)
	}
	// The access token is not encrypted.
	if strings.Count(tok["access_token"].(string), ".") != 2 {
		t.Fatal("access token encrypted")
	}
}

// Spec: oidc / Every content encryption
func TestEncryptedIDTokenEveryEnc(t *testing.T) {
	t.Parallel()
	k := rsaKey("e1")
	for _, alg := range jose.JWEAlgs {
		for _, enc := range jose.JWEEncs {
			e := newEnvCfg(t, encWeb(k, alg, enc))
			_, tok := e.webTokens(webQuery)
			id := tok["id_token"].(string)
			if c := e.decryptIDToken(id, k, alg, enc); c["aud"] != "web" {
				t.Fatalf("%s %s: %v", alg, enc, c)
			}
			parts := strings.Split(id, ".")
			for _, i := range []int{3, 4} {
				p := slices.Clone(parts)
				b, _ := jwtB64.DecodeString(p[i])
				b[len(b)/2] ^= 1
				p[i] = jwtB64.EncodeToString(b)
				if _, err := jose.DecryptJWE(strings.Join(p, "."), k.rsa); err == nil {
					t.Fatalf("%s %s: changed part %d decrypts", alg, enc, i)
				}
			}
			if dir := os.Getenv("JWT_ALG_OUT"); dir != "" {
				writeEncArtifact(t, dir, alg+"_"+enc, id, k, e)
			}
		}
	}
}

// writeEncArtifact writes an encrypted ID token, the private key and the
// server's JWKS for tools/crosscheck.
func writeEncArtifact(t *testing.T, dir, name, tok string, k *clientKey, e *env) {
	t.Helper()
	d := filepath.Join(dir, "jwe")
	os.MkdirAll(d, 0o755)
	res, err := http.Get(e.ts.URL + "/jwks")
	if err != nil {
		t.Fatal(err)
	}
	jwks, _ := io.ReadAll(res.Body)
	res.Body.Close()
	b, _ := json.Marshal(map[string]any{"token": tok, "key": rsaPrivatePEM(k.rsa), "jwks": json.RawMessage(jwks), "aud": "web"})
	os.WriteFile(filepath.Join(d, name+".json"), b, 0o644)
}

// Spec: oidc / Encrypted ID token from the authorization endpoint
func TestEncryptedIDTokenImplicit(t *testing.T) {
	t.Parallel()
	k := rsaKey("e1")
	e := newEnvCfg(t, chain(implicitSPA(true, false), setClient("spa", func(c *config.ClientSeed) {
		c.JWKS = keySet(k.encJWK())
		c.IDTokenEncAlg = "RSA-OAEP"
	})))
	b, _ := e.signIn("alice", "alice-pass")
	f := implicitFragment(t, b, implicitQuery)
	inner, err := jose.DecryptJWE(f.Get("id_token"), k.rsa)
	if err != nil {
		t.Fatalf("fragment id_token: %v", err)
	}
	if c := e.idClaims(string(inner)); c["nonce"] != "n1" || c["aud"] != "spa" {
		t.Fatalf("inner claims %v", c)
	}
}

// Spec: oidc / Encryption key from a URL
func TestEncryptedIDTokenKeyFromURL(t *testing.T) {
	t.Parallel()
	k := rsaKey("e1")
	ks := newKeyServer(t, keySet(k.encJWK()))
	down := newKeyServer(t, []byte(`{}`))
	down.set(func(s *keyServer) { s.status = 500 })
	sig := rsaKey("s1")
	nokey := newKeyServer(t, jwksOf(sig))
	e := newEnvCfg(t, chain(setClient("web", func(c *config.ClientSeed) {
		c.JWKSURI = ks.url()
		c.IDTokenEncAlg = "RSA-OAEP"
	}), func(c *config.Config) {
		for _, x := range []struct{ id, uri string }{{"down", down.url()}, {"nokey", nokey.url()}} {
			c.Clients = append(c.Clients, config.ClientSeed{ClientID: x.id, Name: x.id, ClientSecret: x.id + "-secret",
				RedirectURIs: []string{"http://" + x.id + ".test/cb"}, JWKSURI: x.uri, IDTokenEncAlg: "RSA-OAEP"})
		}
	}))
	_, tok := e.webTokens(webQuery)
	if c := e.decryptIDToken(tok["id_token"].(string), k, "RSA-OAEP", "A128CBC-HS256"); c["aud"] != "web" {
		t.Fatalf("claims %v", c)
	}
	for _, id := range []string{"down", "nokey"} {
		b, _ := e.signIn("alice", "alice-pass")
		code := b.code(keyClientQuery(id))
		st, out := e.token(codeForm(id, code), id, id+"-secret")
		if st != 500 || out["error"] != "server_error" || out["id_token"] != nil || out["access_token"] != nil {
			t.Fatalf("%s: %d %v", id, st, out)
		}
		desc, _ := out["error_description"].(string)
		if id == "down" && desc != errJWKSFetch {
			t.Fatalf("%s: description %q", id, desc)
		}
		if id == "nokey" && !strings.Contains(desc, "use enc") {
			t.Fatalf("%s: description %q", id, desc)
		}
	}
}

// Spec: oauth-clients / Encryption key refused for an assertion
func TestEncryptionKeyNotForAssertions(t *testing.T) {
	t.Parallel()
	s1, e1 := rsaKey("s1"), rsaKey("e1")
	e := newEnvCfg(t, func(c *config.Config) {
		keyClient("api", s1)(c)
		c.Clients[len(c.Clients)-1].JWKS = keySet(s1.jwk(), e1.encJWK())
	})
	code := e.apiCode("api")
	byEnc := &clientKey{kid: "e1", rsa: e1.rsa}
	noKid := &clientKey{rsa: e1.rsa}
	for _, k := range []*clientKey{byEnc, noKid} {
		st, out := e.token(withAssertion(codeForm("api", code), e.assertion(k, "api")), "", "")
		wantOAuthError(t, "assertion by the encryption key", st, out, 401, "invalid_client")
	}
	if st, out := e.token(withAssertion(codeForm("api", code), e.assertion(s1, "api")), "", ""); st != 200 {
		t.Fatalf("signature key: %d %v", st, out)
	}
}

// userinfoRaw sends tok to path and returns the status, content type and body.
func (e *env) userinfoRaw(path, tok string) (int, string, string) {
	e.t.Helper()
	req, _ := http.NewRequest("GET", e.ts.URL+path, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header.Get("Content-Type"), string(b)
}

func withUserinfoAlg(id, alg string) func(*config.Config) {
	return setClient(id, func(c *config.ClientSeed) { c.UserinfoAlg = alg })
}

// Spec: oidc / Signed userinfo
func TestSignedUserinfo(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAlgs("ES256"), withUserinfoAlg("web", "ES256")))
	_, tok := e.webTokens(webQuery)
	st, ct, body := e.userinfoRaw("/userinfo", tok["access_token"].(string))
	if st != 200 || ct != "application/jwt" {
		t.Fatalf("userinfo %d %q", st, ct)
	}
	h, c, err := e.srv.keys().set.Verify(body)
	if err != nil || h.Alg != "ES256" || h.Kid != e.srv.keys().set.Others["ES256"].Current.KID {
		t.Fatalf("userinfo JWT %+v %v", h, err)
	}
	if c["iss"] != e.srv.oidcIssuer || c["aud"] != "web" || c["sub"] == nil || c["email"] != "alice@x.test" {
		t.Fatalf("claims %v", c)
	}
	if dir := os.Getenv("JWT_ALG_OUT"); dir != "" {
		res, _ := http.Get(e.ts.URL + "/jwks")
		jwks, _ := io.ReadAll(res.Body)
		res.Body.Close()
		os.MkdirAll(filepath.Join(dir, "jwe"), 0o755)
		b, _ := json.Marshal(map[string]any{"token": body, "jwks": json.RawMessage(jwks), "aud": "web"})
		os.WriteFile(filepath.Join(dir, "jwe", "userinfo.json"), b, 0o644)
	}
}

// Spec: oidc / JSON without the setting
func TestUserinfoJSONWithoutSetting(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, tok := e.webTokens(webQuery)
	st, ct, body := e.userinfoRaw("/userinfo", tok["access_token"].(string))
	if st != 200 || !strings.HasPrefix(ct, "application/json") || !strings.HasPrefix(body, "{") {
		t.Fatalf("userinfo %d %q %s", st, ct, body)
	}
}

// Spec: oidc / Listed in discovery
func TestDiscoveryEncryption(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAlgs("ES256"))
	d := e.discovery("/.well-known/openid-configuration")
	want := map[string][]any{
		"userinfo_signing_alg_values_supported":    {"RS256", "ES256"},
		"id_token_encryption_alg_values_supported": {"RSA-OAEP", "RSA-OAEP-256"},
		"id_token_encryption_enc_values_supported": {"A128CBC-HS256", "A256CBC-HS512", "A128GCM", "A256GCM"},
	}
	for k, v := range want {
		got, _ := d[k].([]any)
		if !slices.Equal(got, v) {
			t.Errorf("%s = %v, want %v", k, d[k], v)
		}
	}
}

// Spec: oidc / Entra tenant paths
func TestEncryptionNotAtProviderPaths(t *testing.T) {
	t.Parallel()
	k := rsaKey("e1")
	e := newEnvCfg(t, chain(withTenant, encWeb(k, "RSA-OAEP", ""), withUserinfoAlg("web", "RS256")))
	base := "/" + tenant + "/oauth2/v2.0"
	_, tok := e.codeFlow(base+"/authorize", base+"/token", "openid profile")
	if n := strings.Count(tok["id_token"].(string), "."); n != 2 {
		t.Fatalf("tenant ID token has %d dots", n+1)
	}
	d := e.discovery("/" + tenant + "/v2.0/.well-known/openid-configuration")
	for _, m := range []string{"userinfo_signing_alg_values_supported", "id_token_encryption_alg_values_supported", "id_token_encryption_enc_values_supported"} {
		if _, ok := d[m]; ok {
			t.Errorf("tenant discovery has %s", m)
		}
	}
	// The root paths still encrypt.
	_, tok = e.webTokens(webQuery)
	if strings.Count(tok["id_token"].(string), ".") != 4 {
		t.Fatal("root ID token not encrypted")
	}
	// Entra's userinfo is Microsoft Graph, outside IdPify: Okta's path.
	o := newOkta(t, oktaWith(""), withUserinfoAlg("web", "RS256"))
	otok := o.oktaFlow(oktaDefault, "bob", "bob-pass", "openid profile")
	st, ct, _ := o.userinfoRaw(oktaDefault+"/v1/userinfo", otok["access_token"].(string))
	if st != 200 || !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Okta userinfo %d %q", st, ct)
	}
	if _, _, body := o.userinfoRaw("/userinfo", otok["access_token"].(string)); strings.Count(body, ".") != 2 {
		t.Fatalf("root userinfo under Okta is not a JWT: %s", body)
	}
}

// Spec: fault-injection / Broken encryption
func TestEncryptionFaults(t *testing.T) {
	t.Parallel()
	k := rsaKey("e1")
	e := newEnvCfg(t, encWeb(k, "RSA-OAEP", ""))
	e.setClientFault("web", "id_token_unencrypted")
	_, tok := e.webTokens(webQuery)
	if c := e.idClaims(tok["id_token"].(string)); c["aud"] != "web" {
		t.Fatalf("unencrypted: %v", c)
	}
	e.setClientFault("web", "id_token_wrong_key")
	_, tok = e.webTokens(webQuery)
	id := tok["id_token"].(string)
	hb, _ := jwtB64.DecodeString(strings.Split(id, ".")[0])
	var h map[string]any
	json.Unmarshal(hb, &h)
	if strings.Count(id, ".") != 4 || h["kid"] != "e1" {
		t.Fatalf("wrong key token %v", h)
	}
	if _, err := jose.DecryptJWE(id, k.rsa); err == nil {
		t.Fatal("wrong-key token decrypts with the client's key")
	}
	if dir := os.Getenv("JWT_ALG_OUT"); dir != "" {
		writeEncArtifact(t, dir, "wrong_key", id, k, e)
	}
}

// Spec: fault-injection / Broken signed userinfo
func TestSignedUserinfoFaults(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withUserinfoAlg("web", "RS256"))
	e.setClientFault("web", "userinfo_unsigned")
	_, tok := e.webTokens(webQuery)
	st, out := e.userinfo(tok["access_token"].(string))
	if st != 200 || out["email"] != "alice@x.test" {
		t.Fatalf("unsigned: %d %v", st, out)
	}
	e.setClientFault("web", "userinfo_bad_signature")
	st, ct, body := e.userinfoRaw("/userinfo", tok["access_token"].(string))
	if st != 200 || ct != "application/jwt" {
		t.Fatalf("bad signature: %d %q", st, ct)
	}
	if _, _, err := e.srv.keys().set.Verify(body); err == nil {
		t.Fatal("bad-signature userinfo verifies")
	}
}

// Spec: oidc / Userinfo algorithm refused
// (the admin form and registration; the configuration's half is in
// internal/config)
func TestUserinfoAlgRefused(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	a, csrf := e.signIn("admin", "admin-pass")
	res, body := a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "userinfo_signed_response_alg": {"ES256"}})
	if c, _ := e.srv.store.Client("web"); res.StatusCode != 400 || !strings.Contains(body, "ES256") || c.UserinfoAlg != "" {
		t.Fatalf("admin form: %d %+v", res.StatusCode, c)
	}
	n := len(e.srv.store.Clients())
	st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://app.test/cb"],"userinfo_signed_response_alg":"ES256"}`)
	if st != 400 || out["error"] != "invalid_client_metadata" || len(e.srv.store.Clients()) != n {
		t.Fatalf("registration: %d %v", st, out)
	}
}

// Spec: oidc / Encryption settings refused
// (registration; the configuration's half is in internal/config)
func TestEncryptionSettingsRefusedAtRegistration(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	sig := rsaKey("s1")
	jwks, _ := json.Marshal(map[string]any{"keys": []any{sig.jwk()}})
	enc, _ := json.Marshal(map[string]any{"keys": []any{rsaKey("e1").encJWK()}})
	for _, body := range []string{
		`{"redirect_uris":["http://app.test/cb"],"jwks":` + string(enc) + `,"id_token_encrypted_response_enc":"A128GCM"}`,
		`{"redirect_uris":["http://app.test/cb"],"jwks":` + string(enc) + `,"id_token_encrypted_response_alg":"RSA1_5"}`,
		`{"redirect_uris":["http://app.test/cb"],"jwks":` + string(enc) + `,"id_token_encrypted_response_alg":"ECDH-ES"}`,
		`{"redirect_uris":["http://app.test/cb"],"jwks":` + string(enc) + `,"id_token_encrypted_response_alg":"RSA-OAEP","id_token_encrypted_response_enc":"A192GCM"}`,
		`{"redirect_uris":["http://app.test/cb"],"jwks":` + string(jwks) + `,"id_token_encrypted_response_alg":"RSA-OAEP"}`,
	} {
		if st, out := e.regCall("POST", "/register", "", body); st != 400 || out["error"] != "invalid_client_metadata" {
			t.Errorf("%s: %d %v", body, st, out)
		}
	}
}

// The settings are stored and shown by registration, the admin form and
// the test API.
func TestEncryptionSettingsEverywhere(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withRegistration, withAPI, withAlgs("PS256")))
	enc, _ := json.Marshal(map[string]any{"keys": []any{rsaKey("e1").encJWK()}})
	st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://app.test/cb"],"jwks":`+string(enc)+`,"id_token_encrypted_response_alg":"RSA-OAEP","userinfo_signed_response_alg":"PS256"}`)
	if st != 201 || out["id_token_encrypted_response_alg"] != "RSA-OAEP" || out["id_token_encrypted_response_enc"] != "A128CBC-HS256" || out["userinfo_signed_response_alg"] != "PS256" {
		t.Fatalf("registration: %d %v", st, out)
	}
	if c, _ := e.srv.store.Client(out["client_id"].(string)); c.IDTokenEncAlg != "RSA-OAEP" || c.UserinfoAlg != "PS256" {
		t.Fatalf("stored %+v", c)
	}
	a, csrf := e.signIn("admin", "admin-pass")
	_, page := a.get("/admin/clients/web")
	for _, n := range []string{"userinfo_signed_response_alg", "id_token_encrypted_response_alg", "id_token_encrypted_response_enc"} {
		if !strings.Contains(page, `name="`+n+`"`) {
			t.Fatalf("the client form has no %s", n)
		}
	}
	res, body := a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "jwks": {string(enc)},
		"id_token_encrypted_response_alg": {"RSA-OAEP-256"}, "id_token_encrypted_response_enc": {"A256GCM"}, "userinfo_signed_response_alg": {"PS256"}})
	if c, _ := e.srv.store.Client("web"); res.StatusCode != 303 || c.IDTokenEncAlg != "RSA-OAEP-256" || c.IDTokenEncEnc != "A256GCM" || c.UserinfoAlg != "PS256" {
		t.Fatalf("admin form save: %d %+v\n%s", res.StatusCode, c, body)
	}
	res, _ = a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "id_token_encrypted_response_alg": {"RSA-OAEP"}})
	if res.StatusCode != 400 {
		t.Fatalf("admin form without an encryption key: %d", res.StatusCode)
	}
	if st, out := e.testAPICall("PATCH", "/test/clients/web", apiKey, `{"userinfo_signed_response_alg":"RS256","id_token_encrypted_response_alg":""}`); st != 204 {
		t.Fatalf("test API: %d %v", st, out)
	}
	if c, _ := e.srv.store.Client("web"); c.UserinfoAlg != "RS256" || c.IDTokenEncAlg != "" || c.IDTokenEncEnc != "" {
		t.Fatalf("after test API %+v", c)
	}
}
