package server

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
)

// addedAlgs are the algorithms this change adds, in publishing order.
var addedAlgs = []string{"RS384", "RS512", "ES384", "EdDSA"}

// Spec: signing-keys / Added algorithms enabled
func TestAddedAlgorithmsEnabled(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAlgs("EdDSA", "ES384", "RS512", "RS384"))
	keys := e.jwksKeys()
	want := []struct{ alg, kty string }{{"RS256", "RSA"}, {"RS384", "RSA"}, {"RS512", "RSA"}, {"ES384", "EC"}, {"EdDSA", "OKP"}}
	if len(keys) != len(want) {
		t.Fatalf("%d keys: %v", len(keys), keys)
	}
	kids, moduli := map[any]bool{}, map[any]bool{}
	for i, w := range want {
		k := keys[i]
		if k["alg"] != w.alg || k["kty"] != w.kty || k["use"] != "sig" || k["kid"] == "" || kids[k["kid"]] {
			t.Errorf("key %d: %v, want %s %s", i, k, w.alg, w.kty)
		}
		kids[k["kid"]] = true
		for _, m := range []string{"d", "p", "q", "dp", "dq", "qi", "k"} {
			if _, ok := k[m]; ok {
				t.Errorf("%s: private member %s", w.alg, m)
			}
		}
		switch w.kty {
		case "RSA":
			if moduli[k["n"]] {
				t.Errorf("%s shares a modulus", w.alg)
			}
			moduli[k["n"]] = true
		case "EC":
			if k["crv"] != "P-384" || len(b64member(t, k, "x")) != 48 || len(b64member(t, k, "y")) != 48 {
				t.Errorf("ES384 key %v", k)
			}
		case "OKP":
			if k["crv"] != "Ed25519" || len(b64member(t, k, "x")) != 32 {
				t.Errorf("EdDSA key %v", k)
			}
			if _, ok := k["y"]; ok {
				t.Errorf("EdDSA key with y: %v", k)
			}
		}
	}
}

// Spec: signing-keys / Added algorithms' keys survive a restart
func TestAddedAlgorithmKeysSurviveRestart(t *testing.T) {
	t.Parallel()
	e, dir := diskEnv(t, withAlgs("ES384", "EdDSA", "RS512"))
	before := e.jwksKeys()
	if len(before) != 4 {
		t.Fatalf("keys %v", before)
	}
	for _, f := range []string{"signing_key_es384.pem", "signing_key_eddsa.pem", "signing_key_rs512.pem"} {
		if fi, err := os.Stat(filepath.Join(dir, f)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, fi, err)
		}
	}
	e.mustRestart(nil)
	after := e.jwksKeys()
	if len(after) != 4 {
		t.Fatalf("keys after restart %v", after)
	}
	for i := range before {
		if before[i]["kid"] != after[i]["kid"] || before[i]["x"] != after[i]["x"] || before[i]["n"] != after[i]["n"] {
			t.Errorf("key %d: %v -> %v", i, before[i], after[i])
		}
	}
}

// Spec: signing-keys / Configured keys of the added algorithms
func TestConfiguredAddedAlgorithmKeys(t *testing.T) {
	t.Parallel()
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	edPub, edk, _ := ed25519.GenerateKey(rand.Reader)
	pPath, edPath := writeKeyPEM(t, p384, "PRIVATE KEY"), writeKeyPEM(t, edk, "PRIVATE KEY")
	sec1 := writeKeyPEM(t, p384, "EC PRIVATE KEY")
	cfg := chain(withAlgs("ES384", "EdDSA"), func(c *config.Config) { c.Signing.Keys = map[string]string{"ES384": pPath, "EdDSA": edPath} })
	e := newEnvCfg(t, cfg)
	first := []map[string]any{e.jwkByAlg("ES384"), e.jwkByAlg("EdDSA")}
	e.mustRestart(func(c *config.Config) { c.Signing.Keys["ES384"] = sec1 })
	second := []map[string]any{e.jwkByAlg("ES384"), e.jwkByAlg("EdDSA")}
	for i := range first {
		for _, m := range []string{"kid", "x", "y"} {
			if first[i][m] != second[i][m] {
				t.Errorf("%v: %s changed across a restart: %v -> %v", first[i]["alg"], m, first[i][m], second[i][m])
			}
		}
	}
	if !jwkPublic(t, first[0]).(*ecdsa.PublicKey).Equal(&p384.PublicKey) {
		t.Error("the published ES384 key is not the configured one")
	}
	if !jwkPublic(t, first[1]).(ed25519.PublicKey).Equal(edPub) {
		t.Error("the published EdDSA key is not the configured one")
	}
}

// halfHashAlg is at_hash and c_hash for an ID token algorithm, computed
// here with crypto/sha512: the left half of SHA-384 for RS384 and ES384, of
// SHA-512 for RS512 and EdDSA.
func halfHashAlg(alg, v string) string {
	if alg == "RS384" || alg == "ES384" {
		sum := sha512.Sum384([]byte(v))
		return base64.RawURLEncoding.EncodeToString(sum[:24])
	}
	sum := sha512.Sum512([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:32])
}

// Spec: signing-keys / SHA-384 and SHA-512 hashes
func TestTokenHashesAddedAlgorithms(t *testing.T) {
	t.Parallel()
	for _, alg := range []string{"RS384", "RS512", "EdDSA"} {
		e := newEnvCfg(t, chain(implicitSPA(true, true), withAlgs("RS384", "RS512", "EdDSA"), withClientAlgs("spa", alg, "")))
		b, _ := e.signIn("alice", "alice-pass")
		_, challenge := pkce()
		f := implicitFragment(t, b, with(implicitQuery, "response_type", "code id_token token", "scope", "openid",
			"code_challenge", challenge, "code_challenge_method", "S256"))
		id := f.Get("id_token")
		e.wantSignedBy(alg+" ID token", id, alg)
		c := payload(t, id)
		if c["at_hash"] != halfHashAlg(alg, f.Get("access_token")) || c["c_hash"] != halfHashAlg(alg, f.Get("code")) {
			t.Errorf("%s: at_hash %v c_hash %v, want %s and %s", alg, c["at_hash"], c["c_hash"],
				halfHashAlg(alg, f.Get("access_token")), halfHashAlg(alg, f.Get("code")))
		}
	}
}

// Spec: signing-keys / Wrong hash with another algorithm
func TestWrongHashAddedAlgorithm(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAlgs("ES384"), withClientAlgs("web", "ES384", "")))
	e.setClientFault("web", faultWrongHash)
	_, tok := e.webTokens(webQuery)
	id := tok["id_token"].(string)
	e.wantSignedBy("ES384 ID token", id, "ES384")
	got, _ := payload(t, id)["at_hash"].(string)
	if len(got) != 32 || got == halfHashAlg("ES384", tok["access_token"].(string)) {
		t.Fatalf("wrong_hash with ES384: at_hash %q", got)
	}
}

// Spec: signing-keys / Added algorithms at userinfo and introspection
func TestAddedAlgorithmsAtOwnEndpoints(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAPI, withAlgs(addedAlgs...), func(c *config.Config) {
		for _, a := range addedAlgs {
			id := "c-" + strings.ToLower(a)
			c.Clients = append(c.Clients, config.ClientSeed{ClientID: id, ClientSecret: id + "-secret", RedirectURIs: []string{"http://" + id + ".test/cb"}, AccessTokenAlg: a})
		}
	}))
	for _, a := range addedAlgs {
		id := "c-" + strings.ToLower(a)
		tok := e.apiTestTokenAlg(id, "alice")
		e.wantSignedBy(id, tok, a)
		if st, out := e.userinfo(tok); st != 200 || out["sub"] != e.user("alice").ID {
			t.Errorf("%s userinfo: %d %v", a, st, out)
		}
		if out := e.introspect(tok); out["active"] != true {
			t.Errorf("%s introspection: %v", a, out)
		}
		bad := jose.Tamper(tok)
		if st, out := e.userinfo(bad); st != 401 || out["error"] != "invalid_token" {
			t.Errorf("%s tampered userinfo: %d %v", a, st, out)
		}
		if out := e.introspect(bad); out["active"] != false {
			t.Errorf("%s tampered introspection: %v", a, out)
		}
	}
}

// Spec: signing-keys / Wrong algorithm for the added algorithms
func TestWrongAlgFaultAddedAlgorithms(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAlgs(addedAlgs...), func(c *config.Config) {
		for _, a := range addedAlgs {
			id := "c-" + strings.ToLower(a)
			c.Clients = append(c.Clients, config.ClientSeed{ClientID: id, ClientSecret: id + "-secret", RedirectURIs: []string{"http://app.test/cb"}, IDTokenAlg: a, AccessTokenAlg: a})
		}
	}))
	rs := e.jwkByAlg("RS256")
	// RS384 and RS512: an RS256 signature by the client's own key under its
	// kid, ID and access token alike; userinfo refuses the access token.
	for _, a := range []string{"RS384", "RS512"} {
		id := "c-" + strings.ToLower(a)
		own := e.jwkByAlg(a)
		plain, tok := e.faultTokens(id, id+"-secret", "wrong_alg")
		for _, name := range []string{"id_token", "access_token"} {
			got := tok[name].(string)
			if h := jwtHeader(t, got); h["alg"] != "RS256" || h["kid"] != own["kid"] || !verifyJWS(got, "RS256", jwkPublic(t, own)) {
				t.Errorf("%s %s: header %v, or no RS256 signature by the %s key", id, name, h, a)
			}
			e.wantSameClaims(id+" "+name, got, plain[name].(string))
		}
		st, out := e.userinfo(tok["access_token"].(string))
		wantOAuthError(t, id+" userinfo", st, out, 401, "invalid_token")
	}
	// ES384 and EdDSA: as ES256, an ordinary RS256 ID token and an access
	// token that is not a valid RS256 token (PSS by the RS256 key).
	for _, a := range []string{"ES384", "EdDSA"} {
		id := "c-" + strings.ToLower(a)
		plain, tok := e.faultTokens(id, id+"-secret", "wrong_alg")
		idt := tok["id_token"].(string)
		if h := jwtHeader(t, idt); h["alg"] != "RS256" || h["kid"] != rs["kid"] || !verifyJWS(idt, "RS256", jwkPublic(t, rs)) {
			t.Errorf("%s ID token: header %v, or no RS256 signature by the RS256 key", id, h)
		}
		e.wantSameClaims(id+" id_token", idt, plain["id_token"].(string))
		at := tok["access_token"].(string)
		if h := jwtHeader(t, at); h["alg"] == a || h["kid"] != rs["kid"] {
			t.Errorf("%s access token: header %v", id, h)
		}
		st, out := e.userinfo(at)
		wantOAuthError(t, id+" userinfo", st, out, 401, "invalid_token")
	}
}

// Spec: oauth-clients / Keys of the added types
func TestKeysOfAddedTypes(t *testing.T) {
	t.Parallel()
	p, ed := p384Key("p384"), edKey("ed")
	e := newEnvCfg(t, keyClient("api", p, ed))
	for _, k := range []*clientKey{p, ed} {
		st, _, out := e.call("POST", "/token", withAssertion(clientCredentials(), e.assertion(k, "api")), nil)
		if st != 200 || out["access_token"] == nil {
			t.Errorf("%s assertion: %d %v", k.alg(), st, out)
		}
	}
	short := ed.jwk()
	short["x"] = base64.RawURLEncoding.EncodeToString(make([]byte, 31))
	_, err := tryNew(t, func(c *config.Config) {
		raw, _ := json.Marshal(map[string]any{"keys": []any{short}})
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "bad", Name: "bad", RedirectURIs: []string{"http://bad.test/cb"},
			TokenEndpointAuthMethod: config.AuthPrivateKeyJWT, JWKS: raw})
	})
	if err == nil || !strings.Contains(err.Error(), "bad") || !strings.Contains(err.Error(), "key 1") || !strings.Contains(err.Error(), "x") {
		t.Fatalf("OKP key with a 31-byte x: %v", err)
	}
}

// Spec: oauth-clients / Added algorithms with their keys
func TestAssertionsAddedAlgorithms(t *testing.T) {
	t.Parallel()
	r, p, ed := rsaKey("r-added"), p384Key("p"), edKey("e")
	e := newEnvCfg(t, chain(keyClient("rsa", r), keyClient("p384", p), keyClient("ed", ed)))
	for _, c := range []struct {
		client, alg string
		k           *clientKey
	}{{"rsa", "RS384", r}, {"rsa", "RS512", r}, {"p384", "ES384", p}, {"ed", "EdDSA", ed}} {
		a := c.k.signJWT(c.alg, nil, e.assertionClaims(c.client))
		if st, _, out := e.call("POST", "/token", withAssertion(clientCredentials(), a), nil); st != 200 {
			t.Errorf("%s %s: %d %v", c.client, c.alg, st, out)
		}
	}
	// A request object signed with EdDSA is accepted too.
	q := url.Values{"client_id": {"ed"}, "request": {ed.signJWT("EdDSA", nil, map[string]any{
		"iss": "ed", "aud": e.ts.URL, "client_id": "ed", "response_type": "code", "redirect_uri": "http://ed.test/cb",
		"scope": "openid", "state": "in", "nonce": "n1"})}}
	b, _ := e.signIn("alice", "alice-pass")
	res, _ := b.follow(b.get("/authorize?" + q.Encode()))
	if loc, _ := res.Location(); res.StatusCode != 303 || loc == nil || loc.Query().Get("code") == "" || loc.Query().Get("state") != "in" {
		t.Fatalf("EdDSA request object: %d %v", res.StatusCode, res.Header.Get("Location"))
	}
}

// Spec: oauth-clients / Added algorithms with the wrong key
func TestAssertionsAddedAlgorithmsWrongKey(t *testing.T) {
	t.Parallel()
	e256, p, ed, other := ecKey("a"), p384Key("p"), edKey("e"), edKey("e")
	e := newEnvCfg(t, chain(keyClient("api", e256), keyClient("p384", p), keyClient("ed", ed)))
	for _, c := range []struct {
		name, client, assertion string
	}{
		{"ES384 by the P-256 key", "api", relabelJWT(e256.signJWT("ES256", nil, e.assertionClaims("api")), "ES384")},
		{"ES256 by the P-384 key", "p384", relabelJWT(p.signJWT("ES384", nil, e.assertionClaims("p384")), "ES256")},
		{"ES384 DER signature", "p384", relabelJWT(p.signJWT("ES384-der", nil, e.assertionClaims("p384")), "ES384")},
		{"ES256 by the Ed25519 key", "ed", relabelJWT(ed.signJWT("EdDSA", nil, e.assertionClaims("ed")), "ES256")},
		{"EdDSA by another key", "ed", other.signJWT("EdDSA", nil, e.assertionClaims("ed"))},
	} {
		st, _, out := e.call("POST", "/token", withAssertion(clientCredentials(), c.assertion), nil)
		wantOAuthError(t, c.name, st, out, 401, "invalid_client")
	}
}

// relabelJWT sets a token's header alg and keeps its signature.
func relabelJWT(tok, alg string) string {
	p := strings.Split(tok, ".")
	hb, _ := base64.RawURLEncoding.DecodeString(p[0])
	h := map[string]any{}
	json.Unmarshal(hb, &h)
	h["alg"] = alg
	hb, _ = json.Marshal(h)
	return base64.RawURLEncoding.EncodeToString(hb) + "." + p[1] + "." + p[2]
}

// Spec: oauth-clients / Proofs with the added algorithms
func TestDPoPAddedAlgorithms(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rk, pk, ek := dpopRSA("added"), p384Key(""), edKey("")
	for _, c := range []struct {
		k   *clientKey
		alg string
	}{{rk, "RS384"}, {rk, "RS512"}, {pk, "ES384"}, {ek, "EdDSA"}} {
		p := c.k.proofAlg(c.alg, nil, e.proofClaims("POST", "/token"))
		st, _, out := e.dpopToken("/token", clientCredentials(), "web", "web-secret", p)
		if st != 200 || out["token_type"] != "DPoP" {
			t.Fatalf("%s: %d %v", c.alg, st, out)
		}
		if jkt, _ := e.cnfJKT(out["access_token"].(string)); jkt != c.k.thumb() {
			t.Fatalf("%s: cnf.jkt %q, want %q", c.alg, jkt, c.k.thumb())
		}
	}
}

// Spec: oauth-clients / Added algorithm with the wrong key in a proof
func TestDPoPAddedAlgorithmWrongKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ec, pk, ek := dpopEC(), p384Key(""), edKey("")
	ed448 := map[string]any{"kty": "OKP", "crv": "Ed448", "x": base64.RawURLEncoding.EncodeToString(make([]byte, 57))}
	for _, c := range []struct{ name, proof string }{
		{"ES384 with a P-256 jwk", pk.proofAlg("ES384", map[string]any{"jwk": ec.publicJWK()}, e.proofClaims("POST", "/token"))},
		{"EdDSA with a P-256 jwk", ek.proofAlg("EdDSA", map[string]any{"jwk": ec.publicJWK()}, e.proofClaims("POST", "/token"))},
		{"Ed448 jwk", ek.proofAlg("EdDSA", map[string]any{"jwk": ed448}, e.proofClaims("POST", "/token"))},
	} {
		st, _, out := e.dpopToken("/token", clientCredentials(), "web", "web-secret", c.proof)
		if st != 400 || out["error"] != "invalid_dpop_proof" || out["access_token"] != nil {
			t.Errorf("%s: %d %v", c.name, st, out)
		}
	}
}

// The admin client form offers the added algorithms, each with a label, in
// both selects (signing-keys "Clients choose their token algorithms").
func TestAdminFormAddedAlgorithmLabels(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAlgs(addedAlgs...))
	for _, o := range append(e.srv.algOptions(), e.srv.idAlgOptions()...) {
		if o.Label == "" || o.Label == o.Value {
			t.Errorf("algorithm %s has no label", o.Value)
		}
	}
	for _, want := range []string{"RS384", "RS512", "ES384", "EdDSA"} {
		if !slices.ContainsFunc(e.srv.algOptions(), func(o option) bool { return o.Value == want }) {
			t.Errorf("access token select lacks %s", want)
		}
	}
}
