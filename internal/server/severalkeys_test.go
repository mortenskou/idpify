package server

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/saml"
)

// Several previous keys (openspec change several-previous-keys).

func withPreviousKeys(n int) func(*config.Config) {
	return func(c *config.Config) { c.Signing.PreviousKeys = &n }
}

// userinfoStatus sends tok to userinfo and returns the status.
func (e *env) userinfoStatus(tok string) int {
	e.t.Helper()
	req, _ := http.NewRequest("GET", e.ts.URL+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

func TestThreePreviousKeys(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAPI, withAlgs("ES256"), withPreviousKeys(3)))
	_, first := e.webTokens(webQuery)
	k1 := jwtKID(t, first["access_token"].(string))
	var kids []string // RS256 key IDs, oldest first
	var out map[string]any
	for range 4 {
		out = e.keysCall("rotate")
		kids = append(kids, out["previous"].(string))
	}
	kids = append(kids, out["current"].(string))
	// Spec: signing-keys / Three previous keys
	if kids[0] != k1 || fmt.Sprint(out["older"]) != fmt.Sprint([]any{kids[2], kids[1]}) {
		t.Fatalf("answer %v, keys %v", out, kids)
	}
	es := out["keys"].(map[string]any)["ES256"].(map[string]any)
	if es["previous"] == nil || len(es["older"].([]any)) != 2 {
		t.Fatalf("ES256 keys %v", es)
	}
	published := kidsOf(e.jwksKeys())
	want := []string{kids[4], es["current"].(string), kids[3], es["previous"].(string), kids[2], es["older"].([]any)[0].(string), kids[1], es["older"].([]any)[1].(string)}
	if fmt.Sprint(published) != fmt.Sprint(want) {
		t.Fatalf("JWKS %v, want %v", published, want)
	}
	if st := e.userinfoStatus(first["access_token"].(string)); st != 401 {
		t.Fatalf("token of the dropped key: %d", st)
	}
}

func TestRetireAllPreviousKeys(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAPI, withPreviousKeys(3)))
	for range 3 {
		e.keysCall("rotate")
	}
	out := e.keysCall("retire")
	// Spec: signing-keys / Retire all previous keys
	if out["previous"] != nil || out["older"] != nil || len(e.jwksKeys()) != 1 {
		t.Fatalf("after retiring: %v, %d keys", out, len(e.jwksKeys()))
	}
}

func TestOlderKeysStillWork(t *testing.T) {
	t.Parallel()
	e, b, spKey, _, idx := sloEnv(t, withPreviousKeys(3))
	old := e.idpCert()
	_, tok := e.webTokens(webQuery)
	for range 2 {
		if _, err := e.srv.rotateKeys(); err != nil {
			t.Fatal(err)
		}
	}
	// Spec: signing-keys / Older keys still work
	if st := e.userinfoStatus(tok["access_token"].(string)); st != 200 {
		t.Fatalf("token of the oldest previous key: %d", st)
	}
	certs := e.metadataCerts()
	if len(certs) != 3 || !bytes.Equal(certs[0].Raw, e.srv.keys().current.certDER) || !certs[2].Equal(old) {
		t.Fatalf("%d metadata certificates", len(certs))
	}
	q := signedQuery(t, "SAMLRequest", spLogoutRequest("_elr9", encryptIDTo(t, aliceNameID, old, saml.KeyRSAOAEPMGF1P), idx), "", spKey)
	if res, body := e.browser().get("/saml/slo?" + q); res.StatusCode != 303 || b.signedIn() {
		t.Fatalf("logout encrypted to the oldest key: %d %s", res.StatusCode, body)
	}
}

func TestAdminCardListsPreviousKeys(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAlgs("ES256"), withPreviousKeys(3)))
	b, csrf := e.signIn("admin", "admin-pass")
	for range 2 {
		b.post("/admin/keys/rotate", url.Values{"csrf": {csrf}})
	}
	_, page := b.get("/admin")
	// Spec: signing-keys / Admin overview lists them
	keys := kidsOf(e.jwksKeys())
	if len(keys) != 6 {
		t.Fatalf("%d published keys", len(keys))
	}
	for _, k := range keys {
		if !strings.Contains(page, k) {
			t.Errorf("overview lacks key %s", k)
		}
	}
}

func TestRestartKeepsPreviousKeys(t *testing.T) {
	t.Parallel()
	e, dir := diskEnv(t, chain(withAlgs("ES256"), withPreviousKeys(3)))
	for range 3 {
		e.keysCall("rotate")
	}
	before := kidsOf(e.jwksKeys())
	if len(before) != 8 {
		t.Fatalf("%d keys before the restart", len(before))
	}
	for _, f := range []string{"signing_key_previous_3.pem", "signing_cert_previous_3.pem", "signing_key_es256_previous_3.pem"} {
		if fi, err := os.Stat(filepath.Join(dir, f)); err != nil || strings.Contains(f, "key") && fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v", f, err)
		}
	}
	// Spec: signing-keys / Restart keeps the previous keys
	e.mustRestart(nil)
	if after := kidsOf(e.jwksKeys()); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Fatalf("after the restart %v, before %v", after, before)
	}
	e.mustRestart(func(c *config.Config) { c.Signing.PreviousKeys = nil })
	if after := kidsOf(e.jwksKeys()); fmt.Sprint(after) != fmt.Sprint(before[:4]) {
		t.Fatalf("with one previous key %v, want %v", after, before[:4])
	}
	for _, f := range []string{"signing_key_previous_2.pem", "signing_cert_previous_2.pem", "signing_key_previous_3.pem", "signing_key_es256_previous_2.pem"} {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Errorf("%s still there: %v", f, err)
		}
	}
}

func TestEachPreviousKeyRetiresOnItsOwn(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withRotation(24*time.Hour, 36*time.Hour), withPreviousKeys(2)))
	clk := e.clock()
	k0, _ := e.publishedKeys()
	clk.add(24 * time.Hour)
	e.srv.rotationTick()
	k1, _ := e.publishedKeys()
	clk.add(24 * time.Hour)
	e.srv.rotationTick()
	// Spec: signing-keys / Each previous key retires on its own schedule
	if k, _ := e.publishedKeys(); len(k) != 3 || k[1] != k1[0] || k[2] != k0[0] {
		t.Fatalf("after the second rotation %v", k)
	}
	if out := e.keysAnswerNow(); out["previous_retires"] == nil {
		t.Fatalf("no retirement time: %v", out)
	}
	clk.add(12 * time.Hour)
	e.srv.rotationTick()
	if k, _ := e.publishedKeys(); len(k) != 2 || k[1] != k1[0] {
		t.Fatalf("12 hours later %v, want the current key and %v", k, k1[0])
	}
}

// keysAnswerNow is the test API's key answer for the current keys.
func (e *env) keysAnswerNow() map[string]any { return e.srv.keyAnswer(e.srv.keys()) }

// TestSAMLMetadataSeveralKeys writes the metadata with three signing
// certificates and an assertion for tools/crosscheck (SAML_ROT_OUT), which
// checks that the assertion verifies with the first only.
func TestSAMLMetadataSeveralKeys(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAPI, withPreviousKeys(3)))
	e.keysCall("rotate")
	e.keysCall("rotate")
	certs := e.metadataCerts()
	if len(certs) != 3 || !bytes.Equal(certs[0].Raw, e.srv.keys().current.certDER) {
		t.Fatalf("%d metadata certificates", len(certs))
	}
	b, _ := e.signIn("alice", "alice-pass")
	res, body := b.follow(b.get(ssoURL(authnRequest("_rot3", "", ""), "")))
	if res.StatusCode != 200 {
		t.Fatalf("SSO: %d", res.StatusCode)
	}
	_, resp, _ := samlResponse(t, body)
	a := reAssertion.FindString(resp)
	for i, c := range certs {
		if err := saml.VerifyXMLSignature([]byte(a), c); (err == nil) != (i == 0) {
			t.Fatalf("certificate %d: %v", i, err)
		}
	}
	if dir := os.Getenv("SAML_ROT_OUT"); dir != "" {
		_, md := e.browser().get("/saml/metadata")
		os.WriteFile(filepath.Join(dir, "metadata3.xml"), []byte(md), 0o644)
		os.WriteFile(filepath.Join(dir, "response3.xml"), []byte(resp), 0o644)
	}
}
