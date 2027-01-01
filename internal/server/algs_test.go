package server

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"maps"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
)

// withAlgs enables signing algorithms besides RS256.
func withAlgs(algs ...string) func(*config.Config) {
	return func(c *config.Config) { c.Signing.Algorithms = algs }
}

// chain runs several config mutations in order.
func chain(fs ...func(*config.Config)) func(*config.Config) {
	return func(c *config.Config) {
		for _, f := range fs {
			if f != nil {
				f(c)
			}
		}
	}
}

// jwksKeys fetches /jwks and returns its keys as JSON objects.
func (e *env) jwksKeys() []map[string]any {
	e.t.Helper()
	res, err := e.ts.Client().Get(e.ts.URL + "/jwks") // trusts a TLS test server too
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.NewDecoder(res.Body).Decode(&set); err != nil {
		e.t.Fatal(err)
	}
	return set.Keys
}

// jwkByAlg returns the first key of the JWKS with the given alg.
func (e *env) jwkByAlg(alg string) map[string]any {
	e.t.Helper()
	for _, k := range e.jwksKeys() {
		if k["alg"] == alg {
			return k
		}
	}
	e.t.Fatalf("no %s key in the JWKS", alg)
	return nil
}

func b64member(t *testing.T, k map[string]any, name string) []byte {
	t.Helper()
	s, _ := k[name].(string)
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || s == "" {
		t.Fatalf("JWK member %s = %q", name, s)
	}
	return b
}

// jwkPublic rebuilds a public key from a JWK's public members with the
// standard library only.
func jwkPublic(t *testing.T, k map[string]any) crypto.PublicKey {
	t.Helper()
	switch k["kty"] {
	case "RSA":
		return &rsa.PublicKey{N: new(big.Int).SetBytes(b64member(t, k, "n")), E: int(new(big.Int).SetBytes(b64member(t, k, "e")).Int64())}
	case "EC":
		x, y := b64member(t, k, "x"), b64member(t, k, "y")
		curve, size := elliptic.P256(), 32
		if k["crv"] == "P-384" {
			curve, size = elliptic.P384(), 48
		} else if k["crv"] != "P-256" {
			t.Fatalf("EC JWK %v", k)
		}
		if len(x) != size || len(y) != size {
			t.Fatalf("EC JWK %v", k)
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, append(append([]byte{4}, x...), y...))
		if err != nil {
			t.Fatal(err)
		}
		return pub
	case "OKP":
		x := b64member(t, k, "x")
		if k["crv"] != "Ed25519" || len(x) != ed25519.PublicKeySize {
			t.Fatalf("OKP JWK %v", k)
		}
		return ed25519.PublicKey(x)
	}
	t.Fatalf("JWK kty %v", k["kty"])
	return nil
}

// verifyJWS checks a compact JWS with alg and pub with the standard
// library: RS256, RS384 and RS512 PKCS#1 v1.5, PS256 PSS with a 32-byte
// salt, ES256 and ES384 over the raw r||s of the curve's size, EdDSA with
// Ed25519 over the signing input.
func verifyJWS(tok, alg string, pub crypto.PublicKey) bool {
	p := strings.Split(tok, ".")
	if len(p) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(p[2])
	if err != nil {
		return false
	}
	in := []byte(p[0] + "." + p[1])
	sum := sha256.Sum256(in)
	s384, s512 := sha512.Sum384(in), sha512.Sum512(in)
	switch k := pub.(type) {
	case *rsa.PublicKey:
		switch alg {
		case "RS256":
			return rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], sig) == nil
		case "RS384":
			return rsa.VerifyPKCS1v15(k, crypto.SHA384, s384[:], sig) == nil
		case "RS512":
			return rsa.VerifyPKCS1v15(k, crypto.SHA512, s512[:], sig) == nil
		case "PS256":
			return rsa.VerifyPSS(k, crypto.SHA256, sum[:], sig, &rsa.PSSOptions{SaltLength: 32}) == nil
		}
	case *ecdsa.PublicKey:
		if alg == "ES256" && k.Curve == elliptic.P256() && len(sig) == 64 {
			return ecdsa.Verify(k, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
		}
		if alg == "ES384" && k.Curve == elliptic.P384() && len(sig) == 96 {
			return ecdsa.Verify(k, s384[:], new(big.Int).SetBytes(sig[:48]), new(big.Int).SetBytes(sig[48:]))
		}
	case ed25519.PublicKey:
		return alg == "EdDSA" && ed25519.Verify(k, in, sig)
	}
	return false
}

// jwtHeader decodes a JWT's header.
func jwtHeader(t *testing.T, tok string) map[string]any {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[0])
	if err != nil {
		t.Fatal(err)
	}
	h := map[string]any{}
	if err := json.Unmarshal(b, &h); err != nil {
		t.Fatal(err)
	}
	return h
}

// wantSignedBy checks that tok has alg and the kid of the JWKS key of that
// alg, and verifies with it.
func (e *env) wantSignedBy(what, tok, alg string) {
	e.t.Helper()
	k := e.jwkByAlg(alg)
	h := jwtHeader(e.t, tok)
	if h["alg"] != alg || h["kid"] != k["kid"] {
		e.t.Errorf("%s: header %v, want alg %s and kid %v", what, h, alg, k["kid"])
	}
	if !verifyJWS(tok, alg, jwkPublic(e.t, k)) {
		e.t.Errorf("%s: does not verify with the published %s key", what, alg)
	}
}

func writeKeyPEM(t *testing.T, key any, typ string) string {
	t.Helper()
	var der []byte
	var err error
	switch typ {
	case "PRIVATE KEY":
		der, err = x509.MarshalPKCS8PrivateKey(key)
	case "EC PRIVATE KEY":
		der, err = x509.MarshalECPrivateKey(key.(*ecdsa.PrivateKey))
	case "RSA PRIVATE KEY":
		der = x509.MarshalPKCS1PrivateKey(key.(*rsa.PrivateKey))
	}
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Spec: signing-keys / Extra algorithms enabled
func TestExtraAlgorithmsEnabled(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAlgs("RS256", "ES256", "PS256"))
	keys := e.jwksKeys()
	if len(keys) != 3 {
		t.Fatalf("%d keys: %v", len(keys), keys)
	}
	kids := map[any]bool{}
	for i, want := range []struct{ alg, kty string }{{"RS256", "RSA"}, {"PS256", "RSA"}, {"ES256", "EC"}} {
		k := keys[i]
		if k["alg"] != want.alg || k["kty"] != want.kty || k["use"] != "sig" || k["kid"] == "" || kids[k["kid"]] {
			t.Errorf("key %d: %v, want %s %s", i, k, want.alg, want.kty)
		}
		kids[k["kid"]] = true
	}
	if keys[0]["n"] == keys[1]["n"] {
		t.Error("PS256 shares the RS256 modulus")
	}
	if keys[2]["crv"] != "P-256" {
		t.Errorf("EC key %v", keys[2])
	}
}

// Spec: signing-keys / Default
func TestDefaultAlgorithmsOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	keys := e.jwksKeys()
	if len(keys) != 1 || keys[0]["alg"] != "RS256" {
		t.Fatalf("keys %v", keys)
	}
}

// Spec: oidc / Key set with an EC key
func TestJWKSWithECKey(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAlgs("ES256"))
	keys := e.jwksKeys()
	if len(keys) != 2 || keys[0]["alg"] != "RS256" {
		t.Fatalf("keys %v", keys)
	}
	k := keys[1]
	if k["kty"] != "EC" || k["crv"] != "P-256" || k["alg"] != "ES256" || k["use"] != "sig" {
		t.Fatalf("EC key %v", k)
	}
	if len(b64member(t, k, "x")) != 32 || len(b64member(t, k, "y")) != 32 {
		t.Fatalf("coordinates %v", k)
	}
	for _, m := range []string{"d", "p", "q", "dp", "dq", "qi", "k"} {
		if _, ok := k[m]; ok {
			t.Errorf("private member %s", m)
		}
	}
}

// Spec: signing-keys / Configured keys
func TestConfiguredAlgorithmKeys(t *testing.T) {
	t.Parallel()
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecPath := writeKeyPEM(t, ek, "PRIVATE KEY")
	e := newEnvCfg(t, chain(withAlgs("ES256"), func(c *config.Config) { c.Signing.Keys = map[string]string{"ES256": ecPath} }))
	first := e.jwkByAlg("ES256")
	e.mustRestart(nil)
	second := e.jwkByAlg("ES256")
	for _, m := range []string{"kid", "x", "y"} {
		if first[m] != second[m] {
			t.Errorf("%s changed across a restart: %v -> %v", m, first[m], second[m])
		}
	}
	if !jwkPublic(t, first).(*ecdsa.PublicKey).Equal(&ek.PublicKey) {
		t.Error("the published key is not the configured one")
	}
	// On disk too, nothing is written for a configured key; SEC 1 and
	// PKCS#1 files are accepted.
	sec1 := writeKeyPEM(t, ek, "EC PRIVATE KEY")
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	pkcs1 := writeKeyPEM(t, rk, "RSA PRIVATE KEY")
	d, dir := diskEnv(t, chain(withAlgs("ES256", "PS256"), func(c *config.Config) {
		c.Signing.Keys = map[string]string{"ES256": sec1, "PS256": pkcs1}
	}))
	d.mustRestart(nil)
	if !jwkPublic(t, d.jwkByAlg("PS256")).(*rsa.PublicKey).Equal(&rk.PublicKey) || len(d.jwksKeys()) != 3 {
		t.Error("the configured PS256 key is not used after a restart")
	}
	for _, f := range []string{"signing_key_es256.pem", "signing_key_ps256.pem", "signing_key_es256_previous.pem", "signing_key_ps256_previous.pem"} {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Errorf("%s written for a configured key: %v", f, err)
		}
	}
}

// Spec: signing-keys / Configured key of the wrong type
// (the key files; the configuration's half is in internal/config)
func TestConfiguredAlgorithmKeyWrongType(t *testing.T) {
	t.Parallel()
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, edk, _ := ed25519.GenerateKey(rand.Reader)
	notPEM := filepath.Join(t.TempDir(), "not.pem")
	os.WriteFile(notPEM, []byte("garbage"), 0o600)
	for _, c := range []struct{ name, alg, path string }{
		{"RSA key for ES256", "ES256", writeKeyPEM(t, rk, "PRIVATE KEY")},
		{"P-384 key for ES256", "ES256", writeKeyPEM(t, p384, "PRIVATE KEY")},
		{"1024-bit key for PS256", "PS256", writeKeyPEM(t, small, "PRIVATE KEY")},
		{"EC key for PS256", "PS256", writeKeyPEM(t, p256, "PRIVATE KEY")},
		{"P-256 key for ES384", "ES384", writeKeyPEM(t, p256, "PRIVATE KEY")},
		{"P-256 SEC 1 key for ES384", "ES384", writeKeyPEM(t, p256, "EC PRIVATE KEY")},
		{"RSA key for EdDSA", "EdDSA", writeKeyPEM(t, rk, "PRIVATE KEY")},
		{"P-384 key for EdDSA", "EdDSA", writeKeyPEM(t, p384, "PRIVATE KEY")},
		{"Ed25519 key for RS384", "RS384", writeKeyPEM(t, edk, "PRIVATE KEY")},
		{"1024-bit key for RS512", "RS512", writeKeyPEM(t, small, "PRIVATE KEY")},
		{"missing file", "ES256", filepath.Join(t.TempDir(), "missing.pem")},
		{"not PEM", "PS256", notPEM},
	} {
		_, err := tryNew(t, func(cfg *config.Config) {
			cfg.Signing.Algorithms = []string{"ES256", "PS256", "RS384", "RS512", "ES384", "EdDSA"}
			cfg.Signing.Keys = map[string]string{c.alg: c.path}
		})
		if err == nil || !strings.Contains(err.Error(), c.alg) || !strings.Contains(err.Error(), c.path) {
			t.Errorf("%s: error %v, want one naming %s and %s", c.name, err, c.alg, c.path)
		}
	}
}

// Spec: signing-keys / Generated keys survive a restart
func TestGeneratedAlgorithmKeysSurviveRestart(t *testing.T) {
	t.Parallel()
	e, dir := diskEnv(t, withAlgs("ES256", "PS256"))
	before := e.jwksKeys()
	if len(before) != 3 {
		t.Fatalf("keys %v", before)
	}
	for _, f := range []string{"signing_key_es256.pem", "signing_key_ps256.pem"} {
		if fi, err := os.Stat(filepath.Join(dir, f)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, fi, err)
		}
	}
	e.mustRestart(nil)
	after := e.jwksKeys()
	if len(after) != 3 {
		t.Fatalf("keys after restart %v", after)
	}
	for i := range before {
		if before[i]["kid"] != after[i]["kid"] || before[i]["alg"] != after[i]["alg"] {
			t.Errorf("key %d: %v -> %v", i, before[i], after[i])
		}
	}
	// Without the algorithms the files stay and are not loaded.
	e.mustRestart(func(c *config.Config) { c.Signing.Algorithms = nil })
	if keys := e.jwksKeys(); len(keys) != 1 {
		t.Fatalf("keys without extra algorithms %v", keys)
	}
	if _, err := os.Stat(filepath.Join(dir, "signing_key_es256.pem")); err != nil {
		t.Fatalf("ES256 file removed: %v", err)
	}
	e.mustRestart(nil)
	if keys := e.jwksKeys(); len(keys) != 3 || keys[2]["kid"] != before[2]["kid"] {
		t.Fatalf("keys after turning ES256 on again %v", keys)
	}
}

// withClientAlgs sets a configured client's algorithm settings.
func withClientAlgs(id, idTokenAlg, accessTokenAlg string) func(*config.Config) {
	return func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == id {
				c.Clients[i].IDTokenAlg, c.Clients[i].AccessTokenAlg = idTokenAlg, accessTokenAlg
				return
			}
		}
		panic("no client " + id)
	}
}

// Spec: signing-keys / ID token algorithm in the configuration
func TestIDTokenAlgorithmInConfig(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAlgs("ES256"), withClientAlgs("web", "ES256", "")))
	_, tok := e.codeFlow("/authorize", "/token", "openid profile")
	e.wantSignedBy("ID token", tok["id_token"].(string), "ES256")
	e.wantSignedBy("access token", tok["access_token"].(string), "RS256")
}

// Spec: oidc / at_hash with another ID token algorithm
func TestAtHashWithES256IDToken(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAlgs("ES256"), withClientAlgs("web", "ES256", "")))
	_, tok := e.codeFlow("/authorize", "/token", "openid")
	id, at := tok["id_token"].(string), tok["access_token"].(string)
	if jwtHeader(t, id)["alg"] != "ES256" {
		t.Fatalf("ID token header %v", jwtHeader(t, id))
	}
	sum := sha256.Sum256([]byte(at))
	if want := base64.RawURLEncoding.EncodeToString(sum[:16]); payload(t, id)["at_hash"] != want {
		t.Fatalf("at_hash %v, want %s", payload(t, id)["at_hash"], want)
	}
}

// Spec: oidc / Default algorithm
func TestDefaultTokenAlgorithm(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAlgs("ES256", "PS256"))
	_, tok := e.codeFlow("/authorize", "/token", "openid")
	if h := jwtHeader(t, tok["access_token"].(string)); h["alg"] != "RS256" || h["typ"] != "at+jwt" {
		t.Fatalf("access token header %v", h)
	}
	e.wantSignedBy("ID token", tok["id_token"].(string), "RS256")
}

// Spec: oidc / Extra signing algorithms listed
func TestDiscoveryListsAlgorithms(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAlgs("ES256", "PS256"), withTenant))
	for _, p := range []string{"/.well-known/openid-configuration", "/" + tenant + "/v2.0/.well-known/openid-configuration"} {
		got, _ := json.Marshal(e.discovery(p)["id_token_signing_alg_values_supported"])
		if string(got) != `["RS256","PS256","ES256"]` {
			t.Errorf("%s: %s", p, got)
		}
	}
}

// Spec: oidc / Independent verification of PS256 and ES256
func TestIndependentVerificationPS256ES256(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAlgs("PS256", "ES256"), withClientAlgs("web", "ES256", "PS256")))
	_, tok := e.codeFlow("/authorize", "/token", "openid")
	e.wantSignedBy("ID token", tok["id_token"].(string), "ES256")
	e.wantSignedBy("access token", tok["access_token"].(string), "PS256")
}

// Spec: signing-keys / Registration
func TestRegistrationIDTokenAlgorithm(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withRegistration, withAlgs("PS256")))
	reg := func(alg string) (int, map[string]any) {
		return e.regCall("POST", "/register", "", `{"redirect_uris":["http://app.test/cb"],"id_token_signed_response_alg":"`+alg+`"}`)
	}
	st, out := reg("PS256")
	if st != 201 || out["id_token_signed_response_alg"] != "PS256" {
		t.Fatalf("PS256: %d %v", st, out)
	}
	if c, err := e.srv.store.Client(out["client_id"].(string)); err != nil || c.IDTokenAlg != "PS256" {
		t.Fatalf("stored %+v %v", c, err)
	}
	n := len(e.srv.store.Clients())
	for _, alg := range []string{"ES256", "none", "HS256"} {
		st, out := reg(alg)
		if st != 400 || out["error"] != "invalid_client_metadata" || !containsStr(out["error_description"], "RS256, PS256") {
			t.Errorf("%s: %d %v", alg, st, out)
		}
	}
	if len(e.srv.store.Clients()) != n {
		t.Error("a refused registration created a client")
	}
	// Without the member the default is returned.
	if st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://app.test/cb"]}`); st != 201 || out["id_token_signed_response_alg"] != "RS256" {
		t.Fatalf("default: %d %v", st, out)
	}
}

// Spec: signing-keys / Algorithm not enabled
// (the admin form; the configuration's half is in internal/config)
func TestAdminFormAlgorithmNotEnabled(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	res, body := a.post("/admin/clients/new", url.Values{"csrf": {csrf}, "client_id": {"svc"}, "redirect_uris": {"http://svc.test/cb"},
		"access_token_signed_response_alg": {"PS256"}})
	if res.StatusCode != 400 || !strings.Contains(body, "PS256") || !strings.Contains(body, "RS256") {
		t.Fatalf("save: %d %s", res.StatusCode, body)
	}
	if _, err := e.srv.store.Client("svc"); err == nil {
		t.Fatal("the client was saved")
	}
	res, _ = a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "id_token_signed_response_alg": {"ES256"}})
	if c, _ := e.srv.store.Client("web"); res.StatusCode != 400 || c.IDTokenAlg != "" {
		t.Fatalf("edit: %d %+v", res.StatusCode, c)
	}
	// With the algorithms on, the form offers and saves them.
	e2 := newEnvCfg(t, withAlgs("ES256", "PS256"))
	a, csrf = e2.signIn("admin", "admin-pass")
	_, page := a.get("/admin/clients/web")
	for _, want := range []string{`name="id_token_signed_response_alg"`, `name="access_token_signed_response_alg"`, `value="ES256"`, `value="PS256"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the form has no %s", want)
		}
	}
	res, _ = a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"},
		"id_token_signed_response_alg": {"ES256"}, "access_token_signed_response_alg": {"PS256"}})
	if c, _ := e2.srv.store.Client("web"); res.StatusCode != 303 && res.StatusCode != 302 || c.IDTokenAlg != "ES256" || c.AccessTokenAlg != "PS256" {
		t.Fatalf("save with algorithms on: %d %+v", res.StatusCode, c)
	}
	res, _ = a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"},
		"id_token_signed_response_alg": {"RS256"}, "access_token_signed_response_alg": {""}})
	if c, _ := e2.srv.store.Client("web"); c.IDTokenAlg != "" || c.AccessTokenAlg != "" {
		t.Fatalf("RS256 not stored as the default: %d %+v", res.StatusCode, c)
	}
}

// Spec: signing-keys / Stored client after an algorithm is turned off
func TestStoredClientAlgorithmTurnedOff(t *testing.T) {
	t.Parallel()
	e, _ := diskEnv(t, withAlgs("ES256"))
	a, csrf := e.signIn("admin", "admin-pass")
	res, _ := a.post("/admin/clients/new", url.Values{"csrf": {csrf}, "client_id": {"ec-app"}, "redirect_uris": {"http://ec.test/cb"},
		"id_token_signed_response_alg": {"ES256"}})
	if res.StatusCode != 303 && res.StatusCode != 302 {
		t.Fatalf("save: %d", res.StatusCode)
	}
	err := e.restart(func(c *config.Config) { c.Signing.Algorithms = nil })
	if err == nil || !strings.Contains(err.Error(), `"ec-app"`) || !strings.Contains(err.Error(), "ES256") ||
		!strings.Contains(err.Error(), "signing.algorithms") || !strings.Contains(err.Error(), "change the client") {
		t.Fatalf("startup error %v", err)
	}
}

// Spec: signing-keys / Token for an API
func TestAccessTokenForAPIFollowsAPI(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAPIs, withAlgs("ES256"), withClientAlgs("api-b", "", "ES256")))
	_, tok := e.codeFlow("/authorize", "/token", "openid api://api-b/read")
	e.wantSignedBy("access token", tok["access_token"].(string), "ES256")
	e.wantSignedBy("ID token", tok["id_token"].(string), "RS256")
	if payload(t, tok["access_token"].(string))["aud"] != "api-b" {
		t.Fatalf("aud %v", payload(t, tok["access_token"].(string))["aud"])
	}
	// The requesting client's own setting does not apply to an API's token.
	e2 := newEnvCfg(t, chain(withAPIs, withAlgs("ES256", "PS256"), withClientAlgs("api-b", "", "ES256"), withClientAlgs("web", "", "PS256")))
	_, tok = e2.codeFlow("/authorize", "/token", "openid api://api-b/read")
	e2.wantSignedBy("access token for api-b", tok["access_token"].(string), "ES256")
	_, tok = e2.codeFlow("/authorize", "/token", "openid")
	e2.wantSignedBy("access token for web", tok["access_token"].(string), "PS256")
}

// Spec: signing-keys / Token for the client itself
func TestAccessTokenForClientItself(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAPIs, withAPI, withAlgs("PS256"), func(c *config.Config) {
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "svc", ClientSecret: "svc-secret", RedirectURIs: []string{"http://svc.test/cb"}, AccessTokenAlg: "PS256"})
	}))
	st, ps := e.token(url.Values{"grant_type": {"client_credentials"}}, "svc", "svc-secret")
	if st != 200 {
		t.Fatalf("svc: %d %v", st, ps)
	}
	psTok := ps["access_token"].(string)
	e.wantSignedBy("svc access token", psTok, "PS256")
	_, rs := e.token(url.Values{"grant_type": {"client_credentials"}}, "web", "web-secret")
	rsTok := rs["access_token"].(string)
	e.wantSignedBy("web access token", rsTok, "RS256")
	// Userinfo, introspection and the token endpoint (as a subject token)
	// treat both alike.
	stPS, outPS := e.userinfo(psTok)
	stRS, outRS := e.userinfo(rsTok)
	if stPS != stRS || outPS["error"] != outRS["error"] {
		t.Errorf("userinfo: PS256 %d %v, RS256 %d %v", stPS, outPS, stRS, outRS)
	}
	if a, b := e.introspect(psTok), e.introspect(rsTok); a["active"] != true || b["active"] != true || a["client_id"] != "svc" {
		t.Errorf("introspection: PS256 %v, RS256 %v", a, b)
	}
	stPS, outPS = e.exchange(rfc8693(psTok))
	stRS, outRS = e.exchange(rfc8693(rsTok))
	if stPS != stRS || outPS["error"] != outRS["error"] {
		t.Errorf("token exchange: PS256 %d %v, RS256 %d %v", stPS, outPS, stRS, outRS)
	}
	// A user's PS256 access token works at userinfo like any other.
	e2 := newEnvCfg(t, chain(withAlgs("PS256"), withClientAlgs("web", "", "PS256")))
	_, tok := e2.codeFlow("/authorize", "/token", "openid")
	if st, out := e2.userinfo(tok["access_token"].(string)); st != 200 || out["sub"] == nil {
		t.Errorf("userinfo with a user's PS256 token: %d %v", st, out)
	}
}

// Spec: signing-keys / ES256 logout token
func TestLogoutTokenES256(t *testing.T) {
	t.Parallel()
	web := newBCLApp(t)
	e := bclEnv(t, web, nil, withAlgs("ES256"), withClientAlgs("web", "ES256", ""))
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	b.signOut("/logout")
	tok := web.token(t)
	e.wantSignedBy("logout token", tok, "ES256")
	if h := jwtHeader(t, tok); h["typ"] != "logout+jwt" {
		t.Errorf("header %v", h)
	}
}

// Spec: signing-keys / Default logout token
func TestLogoutTokenDefaultAlgorithm(t *testing.T) {
	t.Parallel()
	web := newBCLApp(t)
	e := bclEnv(t, web, nil, withAlgs("ES256", "PS256"), withClientAlgs("web", "", "PS256"))
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	b.signOut("/logout")
	e.wantSignedBy("logout token", web.token(t), "RS256")
}

// Spec: signing-keys / Every algorithm accepted
func TestOwnEndpointsAcceptEveryAlgorithm(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAPI, withAlgs("PS256", "ES256"), func(c *config.Config) {
		for _, a := range []string{"RS256", "PS256", "ES256"} {
			id := "c-" + strings.ToLower(a)
			c.Clients = append(c.Clients, config.ClientSeed{ClientID: id, ClientSecret: id + "-secret", RedirectURIs: []string{"http://" + id + ".test/cb"}, AccessTokenAlg: a})
		}
	}))
	for _, a := range []string{"RS256", "PS256", "ES256"} {
		id := "c-" + strings.ToLower(a)
		tok := e.apiTestTokenAlg(id, "alice")
		e.wantSignedBy(id, tok, a)
		if st, out := e.userinfo(tok); st != 200 || out["sub"] != e.user("alice").ID {
			t.Errorf("%s userinfo: %d %v", a, st, out)
		}
		if out := e.introspect(tok); out["active"] != true {
			t.Errorf("%s introspection: %v", a, out)
		}
	}
}

// apiTestTokenAlg is apiTestToken's access token, with the test API on.
func (e *env) apiTestTokenAlg(client, user string) string {
	e.t.Helper()
	st, raw := e.testAPI("/test/token", apiKey, `{"client_id": "`+client+`", "username": "`+user+`", "scope": "openid"}`)
	out := map[string]any{}
	json.Unmarshal([]byte(raw), &out)
	if st != 200 {
		e.t.Fatalf("test token for %s: %d %s", client, st, raw)
	}
	return out["access_token"].(string)
}

// resignAs signs tok's header typ and claims again with the server's
// current RS256 key under its kid, but with the header alg alg.
func (e *env) resignAs(tok, alg string) string {
	e.t.Helper()
	cur := e.srv.keys().current.signer
	forged := &jose.Signer{Key: cur.Key, Alg: alg, KID: cur.KID}
	out, err := forged.Sign(payload(e.t, tok), jwtHeader(e.t, tok)["typ"].(string))
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

// Spec: signing-keys / Algorithm that does not match the key
func TestOwnEndpointsRefuseAlgorithmMismatch(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t, withAlgs("PS256"))
	// Userinfo and introspection.
	_, tok := e.webTokens(webQuery)
	at := tok["access_token"].(string)
	forged := e.resignAs(at, "PS256")
	if h := jwtHeader(t, forged); h["kid"] != e.jwkByAlg("RS256")["kid"] || !verifyJWS(forged, "PS256", jwkPublic(t, e.jwkByAlg("RS256"))) {
		t.Fatalf("the forged token is not a valid PSS signature by the RS256 key: %v", h)
	}
	if st, _ := e.userinfo(at); st != 200 {
		t.Fatalf("genuine token: %d", st)
	}
	st, out := e.userinfo(forged)
	wantOAuthError(t, "userinfo", st, out, 401, "invalid_token")
	if out := e.introspect(forged); len(out) != 1 || out["active"] != false {
		t.Errorf("introspection: %v", out)
	}
	// Token exchange.
	subject := e.subjectToken()
	if st, out := e.exchange(rfc8693(subject)); st != 200 {
		t.Fatalf("genuine subject token: %d %v", st, out)
	}
	if st, out := e.exchange(rfc8693(e.resignAs(subject, "PS256"))); st == 200 {
		t.Errorf("token exchange accepted the forged subject token: %v", out)
	}
	// The ID token hint at logout: a genuine hint names the client and the
	// browser is sent back; a forged one does not.
	logout := func(hint string) int {
		b, _ := e.signIn("alice", "alice-pass")
		res, _ := b.signOut("/logout?" + url.Values{"id_token_hint": {hint}, "post_logout_redirect_uri": {"http://app.test/"}}.Encode())
		return res.StatusCode
	}
	id := tok["id_token"].(string)
	if st := logout(id); st != 302 && st != 303 {
		t.Fatalf("genuine hint: %d", st)
	}
	if st := logout(e.resignAs(id, "PS256")); st != 400 {
		t.Errorf("forged hint: %d, want 400", st)
	}
}

// algKeyIDs is the answer's keys member: algorithm -> current, previous.
func algKeyIDs(t *testing.T, out map[string]any) map[string]map[string]any {
	t.Helper()
	raw, ok := out["keys"].(map[string]any)
	if !ok {
		t.Fatalf("no keys member in %v", out)
	}
	m := map[string]map[string]any{}
	for alg, v := range raw {
		m[alg] = v.(map[string]any)
	}
	return m
}

func kidsOf(keys []map[string]any) []string {
	var out []string
	for _, k := range keys {
		out = append(out, k["kid"].(string))
	}
	return out
}

// Spec: signing-keys / Rotate with three algorithms
func TestRotateThreeAlgorithms(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAPI, withAlgs("RS256", "PS256", "ES256")))
	before := e.jwksKeys()
	out := e.keysCall("rotate")
	ids := algKeyIDs(t, out)
	after := e.jwksKeys()
	if len(after) != 6 {
		t.Fatalf("%d keys after rotation", len(after))
	}
	for i, alg := range []string{"RS256", "PS256", "ES256"} {
		if after[i]["alg"] != alg || after[i+3]["alg"] != alg {
			t.Errorf("JWKS order: %v", kidsOf(after))
		}
		if ids[alg]["current"] != after[i]["kid"] || ids[alg]["previous"] != before[i]["kid"] || after[i+3]["kid"] != before[i]["kid"] || after[i]["kid"] == before[i]["kid"] {
			t.Errorf("%s: answer %v, JWKS before %v after %v", alg, ids[alg], kidsOf(before), kidsOf(after))
		}
	}
	if out["current"] != ids["RS256"]["current"] || out["previous"] != ids["RS256"]["previous"] {
		t.Errorf("current/previous %v %v, RS256 %v", out["current"], out["previous"], ids["RS256"])
	}
	// Only enabled algorithms are listed.
	if d := newEnvCfg(t, withAPI); len(algKeyIDs(t, d.keysCall("rotate"))) != 1 {
		t.Error("keys lists algorithms that are not enabled")
	}
}

// Spec: signing-keys / Retire with three algorithms
func TestRetireThreeAlgorithms(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAPI, withAlgs("RS256", "PS256", "ES256")))
	e.keysCall("rotate")
	cur := kidsOf(e.jwksKeys())[:3]
	out := e.keysCall("retire")
	if got := kidsOf(e.jwksKeys()); strings.Join(got, ",") != strings.Join(cur, ",") {
		t.Fatalf("after retire %v, want %v", got, cur)
	}
	for alg, v := range algKeyIDs(t, out) {
		if _, ok := v["previous"]; ok {
			t.Errorf("%s still has a previous key: %v", alg, v)
		}
	}
}

// Spec: signing-keys / Rotation that cannot be saved (algorithms)
func TestRotationCannotBeSavedTwoAlgorithms(t *testing.T) {
	t.Parallel()
	e, dir := diskEnv(t, chain(withAlgs("ES256"), withClientAlgs("web", "ES256", "")))
	before := kidsOf(e.jwksKeys())
	files := map[string][]byte{}
	entries, _ := os.ReadDir(dir)
	for _, en := range entries {
		if strings.HasPrefix(en.Name(), "signing_") {
			files[en.Name()], _ = os.ReadFile(filepath.Join(dir, en.Name()))
		}
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	if st, body := e.testAPI("/test/keys/rotate", apiKey, ""); st != 500 || !strings.Contains(body, "server_error") {
		t.Fatalf("rotate: %d %s", st, body)
	}
	if after := kidsOf(e.jwksKeys()); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Fatalf("JWKS changed: %v -> %v", before, after)
	}
	_, tok := e.codeFlow("/authorize", "/token", "openid")
	e.wantSignedBy("ID token", tok["id_token"].(string), "ES256")
	e.wantSignedBy("access token", tok["access_token"].(string), "RS256")
	os.Chmod(dir, 0o700)
	for name, b := range files {
		if now, _ := os.ReadFile(filepath.Join(dir, name)); string(now) != string(b) {
			t.Errorf("%s changed", name)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "signing_key_es256_previous.pem")); !os.IsNotExist(err) {
		t.Errorf("previous ES256 key written: %v", err)
	}
}

// Spec: signing-keys / Rotation with ES256
func TestRotationWithES256(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAPI, withAlgs("ES256"), withClientAlgs("web", "ES256", "")))
	e1 := e.jwkByAlg("ES256")["kid"]
	e.keysCall("rotate")
	var es []map[string]any
	for _, k := range e.jwksKeys() {
		if k["alg"] == "ES256" {
			es = append(es, k)
		}
	}
	if len(es) != 2 || es[1]["kid"] != e1 || es[0]["kid"] == e1 {
		t.Fatalf("ES256 keys after rotation %v, E1 %v", kidsOf(es), e1)
	}
	_, tok := e.codeFlow("/authorize", "/token", "openid")
	id := tok["id_token"].(string)
	if jwtHeader(t, id)["kid"] != es[0]["kid"] || !verifyJWS(id, "ES256", jwkPublic(t, es[0])) {
		t.Fatalf("ID token %v not signed with E2", jwtHeader(t, id))
	}
	if verifyJWS(id, "ES256", jwkPublic(t, es[1])) {
		t.Fatal("ID token verifies with E1")
	}
}

// Rotation of several algorithms persists, and configured keys rotate
// only until the next start, like a configured RS256 key.
func TestRotationAlgorithmsPersist(t *testing.T) {
	t.Parallel()
	e, dir := diskEnv(t, withAlgs("ES256", "PS256"))
	e.keysCall("rotate")
	before := kidsOf(e.jwksKeys())
	for _, f := range []string{"signing_key_es256_previous.pem", "signing_key_ps256_previous.pem"} {
		if fi, err := os.Stat(filepath.Join(dir, f)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, fi, err)
		}
	}
	e.mustRestart(nil)
	if after := kidsOf(e.jwksKeys()); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Fatalf("after restart %v, before %v", after, before)
	}
	e.keysCall("retire")
	for _, f := range []string{"signing_key_es256_previous.pem", "signing_key_ps256_previous.pem"} {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Errorf("%s not removed: %v", f, err)
		}
	}
	e.mustRestart(nil)
	if after := kidsOf(e.jwksKeys()); strings.Join(after, ",") != strings.Join(before[:3], ",") {
		t.Fatalf("after retire and restart %v, want %v", after, before[:3])
	}

	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecPath := writeKeyPEM(t, ek, "PRIVATE KEY")
	d, ddir := diskEnv(t, chain(withAlgs("ES256"), func(c *config.Config) { c.Signing.Keys = map[string]string{"ES256": ecPath} }))
	d.keysCall("rotate")
	keys := d.jwksKeys()
	if len(keys) != 4 || !jwkPublic(t, keys[3]).(*ecdsa.PublicKey).Equal(&ek.PublicKey) {
		t.Fatalf("the configured ES256 key is not the previous key after a rotation: %v", kidsOf(keys))
	}
	if _, err := os.Stat(filepath.Join(ddir, "signing_key_es256.pem")); !os.IsNotExist(err) {
		t.Errorf("a configured key's rotation was written: %v", err)
	}
	// After a restart the configured key is the only ES256 key again (the
	// generated RS256 key's rotation was saved and stays).
	d.mustRestart(nil)
	var es []map[string]any
	for _, k := range d.jwksKeys() {
		if k["alg"] == "ES256" {
			es = append(es, k)
		}
	}
	if len(es) != 1 || !jwkPublic(t, es[0]).(*ecdsa.PublicKey).Equal(&ek.PublicKey) {
		t.Fatalf("ES256 keys after restart: %v", kidsOf(es))
	}
}

// The admin overview lists the key IDs per algorithm.
func TestAdminKeyCardPerAlgorithm(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAlgs("ES256", "PS256"))
	b, csrf := e.signIn("admin", "admin-pass")
	b.post("/admin/keys/rotate", url.Values{"csrf": {csrf}})
	_, page := b.get("/admin")
	keys := e.jwksKeys()
	for _, alg := range []string{"RS256", "PS256", "ES256"} {
		if !strings.Contains(page, ">"+alg+"<") {
			t.Errorf("overview does not name %s", alg)
		}
	}
	for _, k := range kidsOf(keys) {
		if !strings.Contains(page, k) {
			t.Errorf("overview lacks key %s", k)
		}
	}
}

// Spec: signing-keys / SAML with extra algorithms
func TestSAMLWithExtraAlgorithms(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAlgs("RS256", "ES256", "PS256"))
	certs := e.metadataCerts()
	if len(certs) != 1 {
		t.Fatalf("%d signing certificates", len(certs))
	}
	rsPub := jwkPublic(t, e.jwkByAlg("RS256")).(*rsa.PublicKey)
	if pub, ok := certs[0].PublicKey.(*rsa.PublicKey); !ok || !pub.Equal(rsPub) {
		t.Fatal("the metadata certificate is not the RS256 key's")
	}
	b, _ := e.signIn("alice", "alice-pass")
	res, body := b.follow(b.get(ssoURL(authnRequest("_algs1", "", ""), "")))
	if res.StatusCode != 200 {
		t.Fatalf("SSO: %d", res.StatusCode)
	}
	_, resp, _ := samlResponse(t, body)
	a := reAssertion.FindString(resp)
	if !strings.Contains(a, `Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"`) {
		t.Fatal("the assertion is not signed with rsa-sha256")
	}
	if err := saml.VerifyXMLSignature([]byte(a), certs[0]); err != nil {
		t.Fatalf("assertion: %v", err)
	}
}

// Spec: signing-keys / Rotation and SAML
func TestRotationAndSAML(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAPI, withAlgs("ES256")))
	old := e.metadataCerts()
	e.keysCall("rotate")
	certs := e.metadataCerts()
	rs := e.srv.keys()
	if len(certs) != 2 || !bytes.Equal(certs[0].Raw, rs.current.certDER) || !bytes.Equal(certs[1].Raw, rs.previous[0].certDER) || !certs[1].Equal(old[0]) {
		t.Fatalf("metadata certificates after rotation: %d", len(certs))
	}
}

// rsaPEMFromJWKS builds the PEM of the RS256 public key from the JWKS's n
// and e, as a library converting the JWK would: a PKIX PUBLIC KEY block.
func (e *env) rsaPEMFromJWKS() []byte {
	e.t.Helper()
	der, err := x509.MarshalPKIXPublicKey(jwkPublic(e.t, e.jwkByAlg("RS256")))
	if err != nil {
		e.t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// faultTokens returns the tokens web gets without a fault and with fault.
func (e *env) faultTokens(client, secret, fault string) (plain, faulty map[string]any) {
	e.t.Helper()
	get := func() map[string]any {
		b, _ := e.signIn("alice", "alice-pass")
		q := with(webQuery, "client_id", client)
		st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {b.code(q)}, "redirect_uri": {"http://app.test/cb"}}, client, secret)
		if st != 200 {
			e.t.Fatalf("token: %d %v", st, tok)
		}
		return tok
	}
	plain = get()
	e.setClientFault(client, fault)
	faulty = get()
	e.setClientFault(client, "")
	return plain, faulty
}

func (e *env) wantSameClaims(name, a, b string) {
	e.t.Helper()
	if x, y := stableClaims(payload(e.t, a)), stableClaims(payload(e.t, b)); !maps.Equal(x, y) {
		e.t.Errorf("%s claims differ:\n%v\n%v", name, x, y)
	}
}

// Spec: signing-keys / Unsigned tokens
func TestAlgNoneFault(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	plain, tok := e.faultTokens("web", "web-secret", "alg_none")
	for _, name := range []string{"id_token", "access_token"} {
		got := tok[name].(string)
		h, parts := jwtHeader(t, got), strings.Split(got, ".")
		if h["alg"] != "none" || len(parts) != 3 || parts[2] != "" {
			t.Errorf("%s: header %v, %d parts, signature %q", name, h, len(parts), parts[len(parts)-1])
		}
		if _, ok := h["kid"]; ok {
			t.Errorf("%s: kid in an unsigned token", name)
		}
		e.wantSameClaims(name, got, plain[name].(string))
	}
	sum := sha256.Sum256([]byte(tok["access_token"].(string)))
	if payload(t, tok["id_token"].(string))["at_hash"] != base64.RawURLEncoding.EncodeToString(sum[:16]) {
		t.Error("at_hash does not match the access token the client got")
	}
	st, out := e.userinfo(tok["access_token"].(string))
	wantOAuthError(t, "userinfo", st, out, 401, "invalid_token")
}

// Spec: signing-keys / Key confusion
func TestAlgHS256Fault(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	plain, tok := e.faultTokens("web", "web-secret", "alg_hs256")
	key := e.rsaPEMFromJWKS()
	if !strings.HasPrefix(string(key), "-----BEGIN PUBLIC KEY-----\n") || !strings.HasSuffix(string(key), "-----END PUBLIC KEY-----\n") {
		t.Fatalf("PEM %q", key)
	}
	for _, name := range []string{"id_token", "access_token"} {
		got := tok[name].(string)
		h, parts := jwtHeader(t, got), strings.Split(got, ".")
		if h["alg"] != "HS256" || h["kid"] != e.jwkByAlg("RS256")["kid"] {
			t.Errorf("%s: header %v", name, h)
		}
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(parts[0] + "." + parts[1]))
		if base64.RawURLEncoding.EncodeToString(mac.Sum(nil)) != parts[2] {
			t.Errorf("%s: HMAC with the PEM does not match", name)
		}
		e.wantSameClaims(name, got, plain[name].(string))
	}
	st, out := e.userinfo(tok["access_token"].(string))
	wantOAuthError(t, "userinfo", st, out, 401, "invalid_token")
	if out := e.introspect(tok["access_token"].(string)); out["active"] != false {
		t.Errorf("introspection %v", out)
	}
}

// Spec: signing-keys / Algorithm other than the client's
func TestWrongAlgFault(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAlgs("ES256", "PS256"), func(c *config.Config) {
		c.Clients = append(c.Clients,
			config.ClientSeed{ClientID: "ec", ClientSecret: "ec-secret", RedirectURIs: []string{"http://app.test/cb"}, IDTokenAlg: "ES256", AccessTokenAlg: "ES256"},
			config.ClientSeed{ClientID: "ps", ClientSecret: "ps-secret", RedirectURIs: []string{"http://app.test/cb"}, IDTokenAlg: "PS256", AccessTokenAlg: "PS256"})
	}))
	rs, ps := e.jwkByAlg("RS256"), e.jwkByAlg("PS256")
	plain, tok := e.faultTokens("web", "web-secret", "wrong_alg")
	for _, name := range []string{"id_token", "access_token"} {
		got := tok[name].(string)
		if h := jwtHeader(t, got); h["alg"] != "PS256" || h["kid"] != rs["kid"] || !verifyJWS(got, "PS256", jwkPublic(t, rs)) {
			t.Errorf("web %s: header %v, or no PSS signature by the RS256 key", name, h)
		}
		e.wantSameClaims("web "+name, got, plain[name].(string))
	}
	st, out := e.userinfo(tok["access_token"].(string))
	wantOAuthError(t, "userinfo", st, out, 401, "invalid_token")

	plain, tok = e.faultTokens("ec", "ec-secret", "wrong_alg")
	id := tok["id_token"].(string)
	if h := jwtHeader(t, id); h["alg"] != "RS256" || h["kid"] != rs["kid"] || !verifyJWS(id, "RS256", jwkPublic(t, rs)) {
		t.Errorf("ec ID token: header %v, or no RS256 signature by the RS256 key", h)
	}
	e.wantSameClaims("ec id_token", id, plain["id_token"].(string))
	// Its access token must be refused by userinfo too, so it is not a
	// plain RS256 token: a PSS signature by the RS256 key.
	at := tok["access_token"].(string)
	if h := jwtHeader(t, at); h["alg"] == "ES256" || !verifyJWS(at, h["alg"].(string), jwkPublic(t, rs)) {
		t.Errorf("ec access token: header %v", h)
	}
	st, out = e.userinfo(at)
	wantOAuthError(t, "userinfo (ec)", st, out, 401, "invalid_token")

	_, tok = e.faultTokens("ps", "ps-secret", "wrong_alg")
	for _, name := range []string{"id_token", "access_token"} {
		got := tok[name].(string)
		if h := jwtHeader(t, got); h["alg"] != "RS256" || h["kid"] != ps["kid"] || !verifyJWS(got, "RS256", jwkPublic(t, ps)) {
			t.Errorf("ps %s: header %v, or no RS256 signature by the PS256 key", name, h)
		}
	}
	st, out = e.userinfo(tok["access_token"].(string))
	wantOAuthError(t, "userinfo (ps)", st, out, 401, "invalid_token")
}

// The admin form offers the three faults, and the other key faults keep
// working with every algorithm.
func TestAlgFaultsOfferedAndKeyFaultsPerAlgorithm(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAlgs("ES256", "PS256"), withClientAlgs("web", "ES256", "PS256")))
	b, _ := e.signIn("admin", "admin-pass")
	_, page := b.get("/admin/clients/web")
	for _, f := range []string{"alg_none", "alg_hs256", "wrong_alg"} {
		if !strings.Contains(page, `value="`+f+`"`) {
			t.Errorf("the admin form does not offer %s", f)
		}
	}
	plain, tok := e.faultTokens("web", "web-secret", "unknown_kid")
	kids := kidsOf(e.jwksKeys())
	for name, alg := range map[string]string{"id_token": "ES256", "access_token": "PS256"} {
		got := tok[name].(string)
		h := jwtHeader(t, got)
		if h["alg"] != alg || slices.Contains(kids, h["kid"].(string)) || !verifyJWS(got, alg, jwkPublic(t, e.jwkByAlg(alg))) {
			t.Errorf("unknown_kid %s: header %v", name, h)
		}
		e.wantSameClaims(name, got, plain[name].(string))
	}
	_, tok = e.faultTokens("web", "web-secret", "bad_signature")
	for name, alg := range map[string]string{"id_token": "ES256", "access_token": "PS256"} {
		got := tok[name].(string)
		if h := jwtHeader(t, got); h["alg"] != alg || verifyJWS(got, alg, jwkPublic(t, e.jwkByAlg(alg))) {
			t.Errorf("bad_signature %s: header %v, or the signature verifies", name, h)
		}
	}
}

// TestWriteServerAlgCrossCheck writes the JWKS and tokens the server issues
// with PS256, ES256 and HS256 enabled (an HS256 client's ID and logout
// tokens), and the four algorithm fault tokens, to $JWT_ALG_OUT/server for
// tools/crosscheck.
func TestWriteServerAlgCrossCheck(t *testing.T) {
	t.Parallel()
	dir := os.Getenv("JWT_ALG_OUT")
	if dir == "" {
		t.Skip("JWT_ALG_OUT not set")
	}
	dir = filepath.Join(dir, "server")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	e := newEnvCfg(t, chain(withAlgs("PS256", "ES256", "HS256", "RS384", "RS512", "ES384", "EdDSA"), func(c *config.Config) {
		c.Clients = append(c.Clients,
			config.ClientSeed{ClientID: "ec", ClientSecret: "ec-secret", RedirectURIs: []string{"http://app.test/cb"}, IDTokenAlg: "ES256", AccessTokenAlg: "PS256"},
			config.ClientSeed{ClientID: "hs", ClientSecret: hsSecret, RedirectURIs: []string{"http://app.test/cb"}, IDTokenAlg: "HS256"},
			// The added algorithms, each as an ID token and an access token
			// algorithm.
			config.ClientSeed{ClientID: "r3", ClientSecret: "r3-secret", RedirectURIs: []string{"http://app.test/cb"}, IDTokenAlg: "RS384", AccessTokenAlg: "RS512"},
			config.ClientSeed{ClientID: "r5", ClientSecret: "r5-secret", RedirectURIs: []string{"http://app.test/cb"}, IDTokenAlg: "RS512", AccessTokenAlg: "RS384"},
			config.ClientSeed{ClientID: "e3", ClientSecret: "e3-secret", RedirectURIs: []string{"http://app.test/cb"}, IDTokenAlg: "ES384", AccessTokenAlg: "EdDSA"},
			config.ClientSeed{ClientID: "ed", ClientSecret: "ed-secret", RedirectURIs: []string{"http://app.test/cb"}, IDTokenAlg: "EdDSA", AccessTokenAlg: "ES384"})
	}))
	type entry struct {
		Name, Client, Fault, Token string
		ClientAlg                  string `json:"client_alg"`
		// Secret is the client's secret, for HS256 tokens keyed with it.
		Secret string `json:"secret,omitempty"`
	}
	var out []entry
	add := func(client, fault string, tok map[string]any, idAlg, atAlg string) {
		out = append(out, entry{Name: "id_token", Client: client, Fault: fault, Token: tok["id_token"].(string), ClientAlg: idAlg},
			entry{Name: "access_token", Client: client, Fault: fault, Token: tok["access_token"].(string), ClientAlg: atAlg})
	}
	plain, faulty := e.faultTokens("web", "web-secret", "alg_none")
	add("web", "", plain, "RS256", "RS256")
	add("web", "alg_none", faulty, "RS256", "RS256")
	_, faulty = e.faultTokens("web", "web-secret", "alg_hs256")
	add("web", "alg_hs256", faulty, "RS256", "RS256")
	_, faulty = e.faultTokens("web", "web-secret", "wrong_alg")
	add("web", "wrong_alg", faulty, "RS256", "RS256")
	plain, faulty = e.faultTokens("ec", "ec-secret", "wrong_alg")
	add("ec", "", plain, "ES256", "PS256")
	add("ec", "wrong_alg", faulty, "ES256", "PS256")
	// HS256: a client set to it, its logout token, and the
	// alg_hs256_secret fault on an RS256 client.
	plain, _ = e.faultTokens("hs", hsSecret, "")
	add("hs", "", plain, "HS256", "RS256")
	_, faulty = e.faultTokens("web", "web-secret", "alg_hs256_secret")
	add("web", "alg_hs256_secret", faulty, "RS256", "RS256")
	for i := len(out) - 4; i < len(out); i++ {
		out[i].Secret = map[string]string{"hs": hsSecret, "web": "web-secret"}[out[i].Client]
	}
	hs, _ := e.srv.store.Client("hs")
	lt, err := e.srv.logoutToken(e.srv.keys(), hs, &Session{UserID: e.user("alice").ID, Handle: "sid-1"})
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, entry{Name: "logout_token", Client: "hs", Token: lt, ClientAlg: "HS256", Secret: hsSecret})
	// Spec: signing-keys / Independent verification of the added algorithms
	added := map[string][2]string{"r3": {"RS384", "RS512"}, "r5": {"RS512", "RS384"}, "e3": {"ES384", "EdDSA"}, "ed": {"EdDSA", "ES384"}}
	for _, id := range []string{"r3", "r5", "e3", "ed"} {
		plain, faulty := e.faultTokens(id, id+"-secret", "wrong_alg")
		add(id, "", plain, added[id][0], added[id][1])
		if id == "r3" || id == "ed" {
			add(id, "wrong_alg", faulty, added[id][0], added[id][1])
		}
		c, _ := e.srv.store.Client(id)
		lt, err := e.srv.logoutToken(e.srv.keys(), c, &Session{UserID: e.user("alice").ID, Handle: "sid-" + id})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, entry{Name: "logout_token", Client: id, Token: lt, ClientAlg: added[id][0]})
	}
	// JARM response JWTs: RS256 and ES256, and the two faults a verifier
	// must catch by the signature alone.
	type jarmEntry struct {
		Client, Fault, Alg, Token, Issuer string
	}
	var jarm []jarmEntry
	br, _ := e.signIn("alice", "alice-pass")
	for _, j := range []struct{ client, fault, alg string }{
		{"web", "", "RS256"}, {"ec", "", "ES256"}, {"ed", "", "EdDSA"}, {"web", "jarm_bad_signature", "RS256"}, {"web", "jarm_alg_none", "RS256"},
	} {
		if _, err := e.srv.store.UpdateClient(j.client, func(c *store.Client) error {
			c.AuthorizationAlg, c.Fault = normalizeAlg(j.alg), j.fault
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		c, _ := e.srv.store.Client(j.client)
		q := url.Values{"client_id": {j.client}, "redirect_uri": {c.RedirectURIs[0]}, "response_type": {"code"}, "scope": {"openid"},
			"response_mode": {"query.jwt"}, "state": {"s1"}}
		res, _ := br.follow(br.get("/authorize?" + q.Encode()))
		jarm = append(jarm, jarmEntry{Client: j.client, Fault: j.fault, Alg: j.alg, Token: queryResponse(t, res), Issuer: e.ts.URL})
	}
	b, _ := json.MarshalIndent(map[string]any{"keys": e.jwksKeys()}, "", "  ")
	os.WriteFile(filepath.Join(dir, "jwks.json"), b, 0o644)
	b, _ = json.MarshalIndent(out, "", "  ")
	os.WriteFile(filepath.Join(dir, "tokens.json"), b, 0o644)
	b, _ = json.MarshalIndent(jarm, "", "  ")
	os.WriteFile(filepath.Join(dir, "jarm.json"), b, 0o644)
}

// Spec: signing-keys / Retire after a restart with a configured RS256 key
// Spec: signing-keys / Nothing left to retire
func TestRetireAfterRestartConfiguredRS256(t *testing.T) {
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPath, certPath := writeSigningFiles(t, t.TempDir(), key, key, false)
	e, dir := diskEnv(t, chain(withAlgs("PS256", "ES256"), withClientAlgs("web", "PS256", "PS256"), func(c *config.Config) {
		c.Signing.Key, c.Signing.Certificate = keyPath, certPath
	}))
	_, tok := e.webTokens(webQuery)
	at := tok["access_token"].(string)
	e.wantSignedBy("access token", at, "PS256")
	e.keysCall("rotate")
	e.mustRestart(nil)
	// After the restart the configured RS256 key has no previous key, the
	// generated PS256 and ES256 keys still have theirs.
	if keys := e.jwksKeys(); len(keys) != 5 {
		t.Fatalf("keys after the restart: %v", kidsOf(keys))
	}
	if st, out := e.userinfo(at); st != 200 {
		t.Fatalf("token of the previous PS256 key before retiring: %d %v", st, out)
	}
	cur := kidsOf(e.jwksKeys())[:3]
	out := e.keysCall("retire")
	if _, ok := out["previous"]; ok {
		t.Errorf("answer names an RS256 previous key: %v", out)
	}
	for alg, v := range algKeyIDs(t, out) {
		if _, ok := v["previous"]; ok {
			t.Errorf("%s still has a previous key: %v", alg, v)
		}
	}
	if got := kidsOf(e.jwksKeys()); strings.Join(got, ",") != strings.Join(cur, ",") {
		t.Fatalf("after retire %v, want %v", got, cur)
	}
	for _, f := range []string{"signing_key_ps256_previous.pem", "signing_key_es256_previous.pem"} {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Errorf("%s not removed: %v", f, err)
		}
	}
	st, uo := e.userinfo(at)
	wantOAuthError(t, "token of the retired PS256 key", st, uo, 401, "invalid_token")

	// Nothing left to retire: the call succeeds and changes nothing.
	if st, body := e.testAPI("/test/keys/retire", apiKey, ""); st != 200 {
		t.Fatalf("second retire: %d %s", st, body)
	}
	if got := kidsOf(e.jwksKeys()); strings.Join(got, ",") != strings.Join(cur, ",") {
		t.Fatalf("after a second retire %v, want %v", got, cur)
	}
}
