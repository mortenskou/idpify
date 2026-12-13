package server

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/saml"
)

// publishedKeys fetches /jwks and returns the keys in order, rebuilt from n
// and e without the jose package.
func (e *env) publishedKeys() (kids []string, keys []*rsa.PublicKey) {
	e.t.Helper()
	res, err := http.Get(e.ts.URL + "/jwks")
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	var set struct {
		Keys []struct{ Kid, N, E string } `json:"keys"`
	}
	if err := json.NewDecoder(res.Body).Decode(&set); err != nil {
		e.t.Fatal(err)
	}
	for _, k := range set.Keys {
		n, _ := base64.RawURLEncoding.DecodeString(k.N)
		eb, _ := base64.RawURLEncoding.DecodeString(k.E)
		kids = append(kids, k.Kid)
		keys = append(keys, &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(eb).Int64())})
	}
	return kids, keys
}

// jwtKID returns a JWT's header kid.
func jwtKID(t *testing.T, tok string) string {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[0])
	if err != nil {
		t.Fatal(err)
	}
	var h struct{ Kid string }
	json.Unmarshal(b, &h)
	return h.Kid
}

// verifiesWith reports whether a JWT's RS256 signature verifies with key.
func verifiesWith(tok string, key *rsa.PublicKey) bool {
	p := strings.Split(tok, ".")
	if len(p) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(p[2])
	if err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(p[0] + "." + p[1]))
	return rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig) == nil
}

// keysCall posts to /test/keys/<op> with the API key and returns the JSON.
func (e *env) keysCall(op string) map[string]any {
	e.t.Helper()
	st, body := e.testAPI("/test/keys/"+op, apiKey, "")
	if st != 200 {
		e.t.Fatalf("%s: %d %s", op, st, body)
	}
	out := map[string]any{}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		e.t.Fatalf("%s: %v %s", op, err, body)
	}
	return out
}

// Spec: signing-keys / Rotate through the API
func TestRotateThroughAPI(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	before, _ := e.publishedKeys()
	out := e.keysCall("rotate")
	after, _ := e.publishedKeys()
	if len(before) != 1 || len(after) != 2 || out["current"] != after[0] || out["previous"] != before[0] || after[1] != before[0] || after[0] == before[0] {
		t.Fatalf("before %v, after %v, answer %v", before, after, out)
	}
}

// Spec: signing-keys / Wrong API key
func TestRotateWrongAPIKey(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	before, _ := e.publishedKeys()
	for _, key := range []string{"", "another-key-0123456789"} {
		if st, _ := e.testAPI("/test/keys/rotate", key, ""); st != 401 {
			t.Fatalf("key %q: %d", key, st)
		}
	}
	if after, _ := e.publishedKeys(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Fatalf("JWKS changed: %v -> %v", before, after)
	}
}

// Spec: signing-keys / API off
func TestRotateAPIOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, op := range []string{"rotate", "retire"} {
		if st, _ := e.testAPI("/test/keys/"+op, apiKey, ""); st != 404 {
			t.Fatalf("%s: %d", op, st)
		}
	}
}

// Spec: signing-keys / Rotation
func TestRotationSignsWithNewKey(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	k1, _ := e.publishedKeys()
	e.keysCall("rotate")
	kids, keys := e.publishedKeys()
	if len(kids) != 2 || kids[1] != k1[0] || kids[0] == kids[1] {
		t.Fatalf("JWKS after rotation: %v (was %v)", kids, k1)
	}
	_, tok := e.codeFlow("/authorize", "/token", "openid")
	id := tok["id_token"].(string)
	if jwtKID(t, id) != kids[0] || !verifiesWith(id, keys[0]) || verifiesWith(id, keys[1]) {
		t.Fatalf("ID token kid %s, want %s, signed with the new key", jwtKID(t, id), kids[0])
	}
	if at := tok["access_token"].(string); jwtKID(t, at) != kids[0] || !verifiesWith(at, keys[0]) {
		t.Fatal("access token not signed with the new key")
	}
}

// Spec: signing-keys / Second rotation drops the oldest key
func TestSecondRotationDropsOldest(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	k1, _ := e.publishedKeys()
	e.keysCall("rotate")
	k2, _ := e.publishedKeys()
	e.keysCall("rotate")
	k3, _ := e.publishedKeys()
	if len(k3) != 2 || k3[1] != k2[0] || k3[0] == k2[0] || k3[0] == k1[0] || k3[1] == k1[0] {
		t.Fatalf("keys: %v then %v then %v", k1, k2, k3)
	}
}

// Spec: signing-keys / Retire
func TestRetirePreviousKey(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	e.keysCall("rotate")
	k, _ := e.publishedKeys()
	out := e.keysCall("retire")
	after, _ := e.publishedKeys()
	if len(after) != 1 || after[0] != k[0] || out["current"] != k[0] || out["previous"] != nil {
		t.Fatalf("after retire: %v, answer %v", after, out)
	}
}

// Spec: signing-keys / Nothing to retire
func TestRetireNothing(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	before, _ := e.publishedKeys()
	out := e.keysCall("retire")
	after, _ := e.publishedKeys()
	if len(after) != 1 || after[0] != before[0] || out["current"] != before[0] {
		t.Fatalf("before %v after %v answer %v", before, after, out)
	}
}

// introspect posts a token to /introspect as client web.
func (e *env) introspect(token string) map[string]any {
	e.t.Helper()
	st, _, out := e.call("POST", "/introspect", url.Values{"token": {token}}, basic("web", "web-secret"))
	if st != 200 {
		e.t.Fatalf("introspect: %d %v", st, out)
	}
	return out
}

// Spec: signing-keys / Old token during the overlap
func TestOldTokenDuringOverlap(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	_, tok := e.webTokens(webQuery)
	at := tok["access_token"].(string)
	e.keysCall("rotate")
	if st, out := e.userinfo(at); st != 200 {
		t.Fatalf("userinfo: %d %v", st, out)
	}
	if out := e.introspect(at); out["active"] != true {
		t.Fatalf("introspect: %v", out)
	}
}

// Spec: signing-keys / Token of a retired key
func TestTokenOfRetiredKey(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	_, tok := e.webTokens(webQuery)
	at := tok["access_token"].(string)
	e.keysCall("rotate")
	e.keysCall("retire")
	st, out := e.userinfo(at)
	wantOAuthError(t, "userinfo", st, out, 401, "invalid_token")
	if out := e.introspect(at); len(out) != 1 || out["active"] != false {
		t.Fatalf("introspect: %v", out)
	}
}

// Spec: signing-keys / Foreign key with a published kid
func TestForeignKeyWithPublishedKID(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	k1, _ := e.publishedKeys()
	_, tok := e.webTokens(webQuery)
	_, claims, err := e.srv.keys().set.Verify(tok["access_token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	e.keysCall("rotate")
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	forged, err := (&jose.Signer{Key: other, KID: k1[0]}).Sign(claims, "at+jwt")
	if err != nil {
		t.Fatal(err)
	}
	st, out := e.userinfo(forged)
	wantOAuthError(t, "userinfo", st, out, 401, "invalid_token")
}

// metadataCerts returns the signing certificates in the SAML metadata, in
// order, read with encoding/xml by namespace.
func (e *env) metadataCerts() []*x509.Certificate {
	e.t.Helper()
	_, md := e.browser().get("/saml/metadata")
	var doc struct {
		IDP struct {
			Keys []struct {
				Use  string `xml:"use,attr"`
				Cert string `xml:"http://www.w3.org/2000/09/xmldsig# KeyInfo>X509Data>X509Certificate"`
			} `xml:"urn:oasis:names:tc:SAML:2.0:metadata KeyDescriptor"`
		} `xml:"urn:oasis:names:tc:SAML:2.0:metadata IDPSSODescriptor"`
	}
	if err := xml.Unmarshal([]byte(md), &doc); err != nil {
		e.t.Fatalf("metadata: %v\n%s", err, md)
	}
	var certs []*x509.Certificate
	for _, k := range doc.IDP.Keys {
		if k.Use != "signing" {
			e.t.Fatalf("KeyDescriptor use %q", k.Use)
		}
		der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k.Cert))
		if err != nil {
			e.t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			e.t.Fatal(err)
		}
		certs = append(certs, c)
	}
	return certs
}

// Spec: signing-keys / SAML metadata lists both certificates
func TestSAMLMetadataAfterRotation(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	before := e.metadataCerts()
	e.keysCall("rotate")
	certs := e.metadataCerts()
	if len(before) != 1 || len(certs) != 2 || !certs[1].Equal(before[0]) || certs[0].Equal(before[0]) {
		t.Fatalf("metadata certificates: %d before, %d after", len(before), len(certs))
	}
	if !bytes.Equal(certs[0].Raw, e.srv.keys().current.certDER) {
		t.Fatal("the first certificate is not the current key's")
	}
	b, _ := e.signIn("alice", "alice-pass")
	res, body := b.follow(b.get(ssoURL(authnRequest("_rot1", "", ""), "")))
	if res.StatusCode != 200 {
		t.Fatalf("SSO: %d", res.StatusCode)
	}
	_, resp, _ := samlResponse(t, body)
	if dir := os.Getenv("SAML_ROT_OUT"); dir != "" { // for tools/crosscheck
		_, md := e.browser().get("/saml/metadata")
		os.WriteFile(filepath.Join(dir, "metadata.xml"), []byte(md), 0o644)
		os.WriteFile(filepath.Join(dir, "response.xml"), []byte(resp), 0o644)
	}
	a := reAssertion.FindString(resp)
	if err := saml.VerifyXMLSignature([]byte(a), certs[0]); err != nil {
		t.Fatalf("assertion with the new certificate: %v", err)
	}
	if err := saml.VerifyXMLSignature([]byte(a), certs[1]); err == nil {
		t.Fatal("assertion verifies with the old certificate")
	}
}

// diskEnv is an env with on-disk storage in its own data directory and the
// test API on.
func diskEnv(t *testing.T, more func(*config.Config)) (*env, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	e := newEnvCfg(t, func(c *config.Config) {
		withAPI(c)
		c.InMemory, c.DataDir = false, dir
		if more != nil {
			more(c)
		}
	})
	return e, dir
}

// Spec: signing-keys / Restart after rotation on disk
func TestRotationSurvivesRestart(t *testing.T) {
	t.Parallel()
	e, dir := diskEnv(t, nil)
	e.keysCall("rotate")
	before, _ := e.publishedKeys()
	for _, f := range []string{"signing_key_previous.pem", "signing_cert_previous.pem"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	if fi, err := os.Stat(filepath.Join(dir, "signing_key_previous.pem")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("previous key file mode: %v %v", fi.Mode(), err)
	}
	e.mustRestart(nil)
	after, keys := e.publishedKeys()
	if strings.Join(after, ",") != strings.Join(before, ",") || len(after) != 2 {
		t.Fatalf("keys before restart %v, after %v", before, after)
	}
	_, tok := e.token(url.Values{"grant_type": {"client_credentials"}}, "web", "web-secret")
	if at := tok["access_token"].(string); jwtKID(t, at) != after[0] || !verifiesWith(at, keys[0]) {
		t.Fatal("not signed with the current key after the restart")
	}
	// Retiring removes the files, and a restart then has one key.
	e.keysCall("retire")
	if _, err := os.Stat(filepath.Join(dir, "signing_key_previous.pem")); !os.IsNotExist(err) {
		t.Fatalf("previous key file still there: %v", err)
	}
	e.mustRestart(nil)
	if k, _ := e.publishedKeys(); len(k) != 1 || k[0] != after[0] {
		t.Fatalf("after retire and restart: %v", k)
	}
}

// Spec: signing-keys / Configured key after rotation
func TestConfiguredKeyAfterRotation(t *testing.T) {
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPath, certPath := writeSigningFiles(t, t.TempDir(), key, key, false)
	e, dir := diskEnv(t, func(c *config.Config) { c.Signing.Key, c.Signing.Certificate = keyPath, certPath })
	configured, _ := e.publishedKeys()
	out := e.keysCall("rotate")
	if out["previous"] != configured[0] {
		t.Fatalf("rotation of the configured key: %v", out)
	}
	e.mustRestart(nil)
	if k, _ := e.publishedKeys(); len(k) != 1 || k[0] != configured[0] {
		t.Fatalf("after restart: %v, want only the configured key %v", k, configured)
	}
	entries, _ := os.ReadDir(dir)
	for _, en := range entries {
		if strings.HasPrefix(en.Name(), "signing_") {
			t.Fatalf("%s written to the data directory", en.Name())
		}
	}
}

// Spec: signing-keys / Damaged previous key
func TestDamagedPreviousKey(t *testing.T) {
	t.Parallel()
	e, dir := diskEnv(t, nil)
	path := filepath.Join(dir, "signing_key_previous.pem")
	junk := []byte("-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n")
	if err := os.WriteFile(path, junk, 0o600); err != nil {
		t.Fatal(err)
	}
	err := e.restart(nil)
	if err == nil || !strings.Contains(err.Error(), "signing_key_previous.pem") {
		t.Fatalf("startup error %v, want one naming the file", err)
	}
	if b, _ := os.ReadFile(path); !bytes.Equal(b, junk) {
		t.Fatal("the damaged file was changed")
	}
}

// Spec: signing-keys / Rotation that cannot be saved (rotation)
func TestRotationCannotBeSaved(t *testing.T) {
	t.Parallel()
	e, dir := diskEnv(t, nil)
	before, keys := e.publishedKeys()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	st, body := e.testAPI("/test/keys/rotate", apiKey, "")
	if st != 500 || !strings.Contains(body, "server_error") {
		t.Fatalf("rotate: %d %s", st, body)
	}
	if after, _ := e.publishedKeys(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Fatalf("JWKS changed: %v -> %v", before, after)
	}
	_, tok := e.token(url.Values{"grant_type": {"client_credentials"}}, "web", "web-secret")
	if at := tok["access_token"].(string); jwtKID(t, at) != before[0] || !verifiesWith(at, keys[0]) {
		t.Fatal("tokens not signed with the old key")
	}
}

// Spec: signing-keys / Rotate in the admin UI
func TestRotateInAdminUI(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k1, _ := e.publishedKeys()
	b, csrf := e.signIn("admin", "admin-pass")
	_, page := b.get("/admin")
	for _, want := range []string{k1[0], `action="/admin/keys/rotate"`, `data-confirm=`} {
		if !strings.Contains(page, want) {
			t.Fatalf("overview lacks %q", want)
		}
	}
	if strings.Contains(page, `action="/admin/keys/retire"`) {
		t.Fatal("retire offered without a previous key")
	}
	res, _ := b.post("/admin/keys/rotate", url.Values{"csrf": {csrf}})
	if res.StatusCode != 303 || res.Header.Get("Location") != "/admin?msg=key-rotated" {
		t.Fatalf("rotate: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	keys, _ := e.publishedKeys()
	if len(keys) != 2 || keys[1] != k1[0] {
		t.Fatalf("JWKS after rotation: %v", keys)
	}
	_, page = b.get("/admin?msg=key-rotated")
	cur, prev := strings.Index(page, keys[0]), strings.Index(page, keys[1])
	if !strings.Contains(page, "Signing key rotated") || cur < 0 || prev < 0 || cur > prev || !strings.Contains(page, `action="/admin/keys/retire"`) {
		t.Fatalf("overview after rotation lacks the message, the keys in order or the retire form")
	}
	res, _ = b.post("/admin/keys/retire", url.Values{"csrf": {csrf}})
	if res.StatusCode != 303 || res.Header.Get("Location") != "/admin?msg=key-retired" {
		t.Fatalf("retire: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if k, _ := e.publishedKeys(); len(k) != 1 || k[0] != keys[0] {
		t.Fatalf("JWKS after retire: %v", k)
	}
}

// Spec: signing-keys / Missing CSRF token
func TestRotateAdminCSRF(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	before, _ := e.publishedKeys()
	b, _ := e.signIn("admin", "admin-pass")
	for _, op := range []string{"rotate", "retire"} {
		res, _ := b.post("/admin/keys/"+op, url.Values{})
		wantStatus(t, op+" without CSRF", res, "", 403, "")
	}
	alice, csrf := e.signIn("alice", "alice-pass")
	res, _ := alice.post("/admin/keys/rotate", url.Values{"csrf": {csrf}})
	wantStatus(t, "rotate as non-admin", res, "", 403, "")
	if after, _ := e.publishedKeys(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Fatalf("JWKS changed: %v -> %v", before, after)
	}
}

// stableClaims drops the claims that differ between two issues anyway.
func stableClaims(c map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range c {
		switch k {
		case "iat", "exp", "nbf", "auth_time", "at_hash", "jti", "sid", "uti":
		default:
			out[k] = fmt.Sprint(v)
		}
	}
	return out
}

// payload decodes a JWT's claims without checking anything.
func payload(t *testing.T, tok string) map[string]any {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	c := map[string]any{}
	json.Unmarshal(b, &c)
	return c
}

// Spec: signing-keys / Token with an unknown kid
func TestUnknownKIDFault(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, plain := e.webTokens(webQuery)
	e.setClientFault("web", "unknown_kid")
	_, tok := e.webTokens(webQuery)
	kids, keys := e.publishedKeys()
	for _, name := range []string{"id_token", "access_token"} {
		got := tok[name].(string)
		kid := jwtKID(t, got)
		if kid == "" || slices.Contains(kids, kid) {
			t.Errorf("%s kid %q, published %v", name, kid, kids)
		}
		if !verifiesWith(got, keys[0]) {
			t.Errorf("%s does not verify with the current key", name)
		}
		a, b := stableClaims(payload(t, got)), stableClaims(payload(t, plain[name].(string)))
		if !maps.Equal(a, b) {
			t.Errorf("%s claims differ:\n%v\n%v", name, a, b)
		}
	}
	// The admin form offers the fault.
	b, _ := e.signIn("admin", "admin-pass")
	if _, page := b.get("/admin/clients/web"); !strings.Contains(page, `value="unknown_kid"`) {
		t.Error("the admin form does not offer unknown_kid")
	}
}

// Spec: signing-keys / Own endpoints refuse it
func TestUnknownKIDRefusedByOwnEndpoints(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.setClientFault("web", "unknown_kid")
	_, tok := e.webTokens(webQuery)
	st, out := e.userinfo(tok["access_token"].(string))
	wantOAuthError(t, "userinfo", st, out, 401, "invalid_token")
}
