package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// DPoP (openspec change dpop). Every test here has its own server and
// runs in parallel, so the race run of the package stays within go test's
// default ten minutes. Proofs are made here with Go's crypto
// packages (signJWT in clientkeys_test.go), and the thumbprints the tests
// expect are computed here from the JWK members, not with jose.Thumbprint.

// dpopRSA and dpopEC are proof keys; proofs carry no kid.
func dpopRSA(name string) *clientKey { k := rsaKey("dpop-" + name); k.kid = ""; return k }
func dpopEC() *clientKey             { return ecKey("") }

// publicJWK is the key's public JWK without kid.
func (k *clientKey) publicJWK() map[string]any {
	j := k.jwk()
	delete(j, "kid")
	return j
}

// thumb is the key's RFC 7638 thumbprint: SHA-256 of the required members
// as JSON with sorted keys and no whitespace (encoding/json sorts map keys).
func (k *clientKey) thumb() string {
	j := k.publicJWK()
	req := map[string]any{"kty": j["kty"]}
	for _, m := range []string{"n", "e", "crv", "x", "y"} {
		if v, ok := j[m]; ok {
			req[m] = v
		}
	}
	b, _ := json.Marshal(req)
	sum := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// proofClaims are valid proof claims for method and path; kv changes them
// (a nil value removes the claim).
func (e *env) proofClaims(method, path string, kv ...any) map[string]any {
	c := map[string]any{"jti": store.RandomToken(12), "htm": method, "htu": e.ts.URL + path, "iat": time.Now().Unix()}
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == nil {
			delete(c, kv[i].(string))
		} else {
			c[kv[i].(string)] = kv[i+1]
		}
	}
	return c
}

// proofAlg is a proof signed by k with alg; header changes the header.
func (k *clientKey) proofAlg(alg string, header map[string]any, claims map[string]any) string {
	h := map[string]any{"typ": "dpop+jwt", "jwk": k.publicJWK()}
	for name, v := range header {
		h[name] = v
	}
	return k.signJWT(alg, h, claims)
}

// proof is a valid proof by k with its default algorithm for method and
// path; kv changes the claims.
func (e *env) proof(k *clientKey, method, path string, kv ...any) string {
	return k.proofAlg(k.alg(), nil, e.proofClaims(method, path, kv...))
}

// withDPoP adds DPoP headers and HTTP Basic client authentication.
func withDPoP(user, pass string, proofs ...string) func(*http.Request) {
	return func(r *http.Request) {
		if user != "" {
			r.SetBasicAuth(user, pass)
		}
		for _, p := range proofs {
			r.Header.Add("DPoP", p)
		}
	}
}

// dpopToken posts a token request to path with the proofs.
func (e *env) dpopToken(path string, form url.Values, user, pass string, proofs ...string) (int, http.Header, map[string]any) {
	e.t.Helper()
	return e.call("POST", path, form, withDPoP(user, pass, proofs...))
}

// webCode signs alice in (in a new browser) and returns a code for web.
func (e *env) webCode(q url.Values) string {
	e.t.Helper()
	b, _ := e.signIn("alice", "alice-pass")
	return b.code(q)
}

func webCodeForm(code string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://app.test/cb"}}
}

// cnfJKT returns the access token's cnf.jkt and whether it has cnf.
func (e *env) cnfJKT(tok string) (string, bool) {
	e.t.Helper()
	c := e.idClaims(tok)
	cnf, ok := c["cnf"].(map[string]any)
	if !ok {
		return "", false
	}
	jkt, _ := cnf["jkt"].(string)
	return jkt, true
}

// ---- token endpoint ----

// Spec: oauth-clients / Valid proof
func TestDPoPValidProof(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := dpopEC()
	st, _, out := e.dpopToken("/token", webCodeForm(e.webCode(webQuery)), "web", "web-secret", e.proof(k, "POST", "/token"))
	if st != 200 || out["access_token"] == nil {
		t.Fatalf("code with an ES256 proof: %d %v", st, out)
	}
}

// Spec: oauth-clients / Each algorithm
func TestDPoPEachAlgorithm(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rk, ek := dpopRSA("r1"), dpopEC()
	for _, c := range []struct {
		k   *clientKey
		alg string
	}{{rk, "RS256"}, {rk, "PS256"}, {ek, "ES256"}} {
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

// Spec: oauth-clients / Bound token
func TestDPoPBoundToken(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := dpopEC()
	st, _, out := e.dpopToken("/token", webCodeForm(e.webCode(webQuery)), "web", "web-secret", e.proof(k, "POST", "/token"))
	if st != 200 || out["token_type"] != "DPoP" {
		t.Fatalf("token: %d %v", st, out)
	}
	if jkt, ok := e.cnfJKT(out["access_token"].(string)); !ok || jkt != k.thumb() {
		t.Fatalf("cnf.jkt %q (cnf %v), want %q", jkt, ok, k.thumb())
	}
	if c := e.idClaims(out["id_token"].(string)); c["cnf"] != nil {
		t.Fatalf("the ID token has cnf: %v", c)
	}
}

// Spec: oauth-clients / No proof
func TestDPoPNoProof(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, out := e.webTokens(webQuery)
	if out["token_type"] != "Bearer" {
		t.Fatalf("token_type %v", out["token_type"])
	}
	if _, ok := e.cnfJKT(out["access_token"].(string)); ok {
		t.Fatal("an access token without a proof has cnf")
	}
}

// wantDPoPRefused checks a 400 invalid_dpop_proof whose description
// mentions each of words.
func wantDPoPRefused(t *testing.T, what string, st int, out map[string]any, words ...string) {
	t.Helper()
	if st != 400 || out["error"] != "invalid_dpop_proof" || out["access_token"] != nil {
		t.Fatalf("%s: %d %v", what, st, out)
	}
	for _, w := range words {
		if d, _ := out["error_description"].(string); !strings.Contains(d, w) {
			t.Fatalf("%s: description %q does not mention %s", what, d, w)
		}
	}
}

// redeemable checks that code can still be redeemed for web.
func (e *env) redeemable(code string) {
	e.t.Helper()
	if st, out := e.token(webCodeForm(code), "web", "web-secret"); st != 200 {
		e.t.Fatalf("the code no longer works: %d %v", st, out)
	}
}

// Spec: oauth-clients / Proof for another request
func TestDPoPProofForAnotherRequest(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := dpopEC()
	for _, c := range []struct {
		name, word string
		proof      string
	}{
		{"htm GET", "htm", e.proof(k, "GET", "/token")},
		{"htu userinfo", "htu", e.proof(k, "POST", "/userinfo")},
		{"htu on another host", "htu", e.proof(k, "POST", "/token", "htu", "http://other.test/token")},
	} {
		code := e.webCode(webQuery)
		st, _, out := e.dpopToken("/token", webCodeForm(code), "web", "web-secret", c.proof)
		wantDPoPRefused(t, c.name, st, out, c.word)
		e.redeemable(code)
	}
}

// RFC 9449 section 4.3: htu is compared without its query and fragment,
// and with scheme and host in any letter case and the default port.
func TestDPoPHTUNormalized(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := dpopEC()
	u := strings.Replace(e.ts.URL, "http://", "HTTP://", 1) + "/token?x=1#f"
	st, _, out := e.dpopToken("/token", clientCredentials(), "web", "web-secret", e.proof(k, "POST", "/token", "htu", u))
	if st != 200 || out["token_type"] != "DPoP" {
		t.Fatalf("htu with query, fragment and upper-case scheme: %d %v", st, out)
	}
	for _, c := range []struct {
		htu, want string
		same      bool
	}{
		{"https://idp.test:443/token", "https://idp.test/token", true},
		{"http://IDP.test:80/token", "http://idp.test/token", true},
		{"http://idp.test:8080/token", "http://idp.test/token", false},
		{"https://idp.test/token", "http://idp.test/token", false},
		{"http://idp.test/Token", "http://idp.test/token", false},
		{"http://idp.test/token/", "http://idp.test/token", false},
		{"http://user@idp.test/token", "http://idp.test/token", false},
		{"", "http://idp.test/token", false},
	} {
		if got := sameHTU(c.htu, c.want); got != c.same {
			t.Errorf("sameHTU(%q, %q) = %v", c.htu, c.want, got)
		}
	}
}

// Spec: oauth-clients / Stale or future proof
func TestDPoPStaleOrFutureProof(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := dpopEC()
	for _, d := range []time.Duration{-120 * time.Second, 120 * time.Second} {
		code := e.webCode(webQuery)
		st, _, out := e.dpopToken("/token", webCodeForm(code), "web", "web-secret",
			e.proof(k, "POST", "/token", "iat", time.Now().Add(d).Unix()))
		wantDPoPRefused(t, "iat "+d.String(), st, out, "iat")
		e.redeemable(code)
	}
	// Inside the window either way is fine.
	for _, d := range []time.Duration{-50 * time.Second, 50 * time.Second} {
		st, _, out := e.dpopToken("/token", clientCredentials(), "web", "web-secret",
			e.proof(k, "POST", "/token", "iat", time.Now().Add(d).Unix()))
		if st != 200 {
			t.Fatalf("iat %s: %d %v", d, st, out)
		}
	}
}

// Spec: oauth-clients / Replayed proof
func TestDPoPReplayedProof(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := dpopEC()
	p := e.proof(k, "POST", "/token")
	if st, _, out := e.dpopToken("/token", clientCredentials(), "web", "web-secret", p); st != 200 {
		t.Fatalf("first use: %d %v", st, out)
	}
	code := e.webCode(webQuery)
	st, _, out := e.dpopToken("/token", webCodeForm(code), "web", "web-secret", p)
	wantDPoPRefused(t, "replay", st, out, "jti", "already used")
	e.redeemable(code)
}

// A proof refused for another reason does not use up its jti.
func TestDPoPFailedProofKeepsJTI(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := dpopEC()
	claims := e.proofClaims("POST", "/token")
	bad := k.proofAlg("ES256", nil, with2(claims, "htm", "PUT"))
	st, _, out := e.dpopToken("/token", clientCredentials(), "web", "web-secret", bad)
	wantDPoPRefused(t, "wrong htm", st, out, "htm")
	if st, _, out := e.dpopToken("/token", clientCredentials(), "web", "web-secret", k.proofAlg("ES256", nil, claims)); st != 200 {
		t.Fatalf("same jti after a refused proof: %d %v", st, out)
	}
}

// Spec: oauth-clients / Malformed or unsafe proofs
func TestDPoPMalformedProofsAtTokenEndpoint(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k, rk, other := dpopEC(), dpopRSA("r1"), dpopEC()
	weak := &clientKey{rsa: weakRSAKey(t)}
	claims := func(kv ...any) map[string]any { return e.proofClaims("POST", "/token", kv...) }
	priv := k.publicJWK()
	priv["d"] = base64.RawURLEncoding.EncodeToString(k.ec.D.FillBytes(make([]byte, 32)))
	unsigned := func() string {
		hb, _ := json.Marshal(map[string]any{"typ": "dpop+jwt", "alg": "none", "jwk": k.publicJWK()})
		cb, _ := json.Marshal(claims())
		return base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb) + "."
	}
	hs256 := func() string {
		hb, _ := json.Marshal(map[string]any{"typ": "dpop+jwt", "alg": "HS256", "jwk": rk.publicJWK()})
		cb, _ := json.Marshal(claims())
		si := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
		m := hmac.New(sha256.New, rk.rsa.N.Bytes())
		m.Write([]byte(si))
		return si + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
	}
	// A signature by other over a header that names k's key.
	forged := other.signJWT("ES256", map[string]any{"typ": "dpop+jwt", "jwk": k.publicJWK()}, claims())
	cases := []struct {
		name   string
		proofs []string
	}{
		{"typ JWT", []string{k.proofAlg("ES256", map[string]any{"typ": "JWT"}, claims())}},
		{"alg none", []string{unsigned()}},
		{"alg HS256", []string{hs256()}},
		{"RS256 with an EC key", []string{rk.signJWT("RS256", map[string]any{"typ": "dpop+jwt", "jwk": k.publicJWK()}, claims())}},
		{"private part d", []string{k.proofAlg("ES256", map[string]any{"jwk": priv}, claims())}},
		{"1024-bit RSA key", []string{weak.proofAlg("RS256", nil, claims())}},
		{"jku", []string{k.proofAlg("ES256", map[string]any{"jku": "http://evil.test/jwks"}, claims())}},
		{"x5c", []string{k.proofAlg("ES256", map[string]any{"x5c": []string{"MIIB"}}, claims())}},
		{"x5u", []string{k.proofAlg("ES256", map[string]any{"x5u": "http://evil.test/c"}, claims())}},
		{"crit", []string{k.proofAlg("ES256", map[string]any{"crit": []string{"htm"}}, claims())}},
		{"signature by another key", []string{forged}},
		{"no jti", []string{k.proofAlg("ES256", nil, claims("jti", nil))}},
		{"no iat", []string{k.proofAlg("ES256", nil, claims("iat", nil))}},
		{"two DPoP headers", []string{e.proof(k, "POST", "/token"), e.proof(k, "POST", "/token")}},
		{"not a JWT", []string{"garbage"}},
	}
	for _, c := range cases {
		code := e.webCode(webQuery)
		st, _, out := e.dpopToken("/token", webCodeForm(code), "web", "web-secret", c.proofs...)
		wantDPoPRefused(t, c.name, st, out)
		e.redeemable(code)
	}
}

// Spec: oauth-clients / Oversize RSA key in a proof
func TestDPoPOversizeRSAKeyRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rk := dpopRSA("r1")
	n := make([]byte, 1025) // 8200 bits
	n[0], n[1024] = 0x80, 1
	huge := map[string]any{"kty": "RSA", "n": base64.RawURLEncoding.EncodeToString(n), "e": "AQAB"}
	code := e.webCode(webQuery)
	proof := rk.signJWT("RS256", map[string]any{"typ": "dpop+jwt", "jwk": huge}, e.proofClaims("POST", "/token"))
	st, _, out := e.dpopToken("/token", webCodeForm(code), "web", "web-secret", proof)
	wantDPoPRefused(t, "8200-bit RSA key", st, out, "8192")
	e.redeemable(code)
}

func weakRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// Spec: oauth-clients / Every grant
func TestDPoPEveryGrant(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		c.TestMode.PasswordGrant = true
		withDevice(c)
		withAPIs(c)
		withAPI(c)
	})
	k := dpopEC()
	proof := func() string { return e.proof(k, "POST", "/token") }
	want := func(grant string, st int, out map[string]any) {
		t.Helper()
		if st != 200 || out["token_type"] != "DPoP" {
			t.Fatalf("%s: %d %v", grant, st, out)
		}
		if jkt, _ := e.cnfJKT(out["access_token"].(string)); jkt != k.thumb() {
			t.Fatalf("%s: cnf.jkt %q, want %q", grant, jkt, k.thumb())
		}
	}
	// Authorization code, then refresh token.
	st, _, out := e.dpopToken("/token", webCodeForm(e.webCode(with(webQuery, "scope", "openid offline_access"))), "web", "web-secret", proof())
	want("authorization_code", st, out)
	st, _, out = e.dpopToken("/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {out["refresh_token"].(string)}}, "web", "web-secret", proof())
	want("refresh_token", st, out)
	st, _, out = e.dpopToken("/token", clientCredentials(), "web", "web-secret", proof())
	want("client_credentials", st, out)
	st, _, out = e.dpopToken("/token", url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"alice-pass"}, "scope": {"openid"}}, "web", "web-secret", proof())
	want("password", st, out)
	dc := e.deviceCode("openid")["device_code"].(string)
	e.approveDirect(dc)
	st, _, out = e.dpopToken("/token", url.Values{"grant_type": {deviceGrantType}, "client_id": {"cli"}, "device_code": {dc}}, "", "", proof())
	want("device_code", st, out)
	st, _, out = e.dpopToken("/token", rfc8693(e.subjectToken()), "api-a", "api-a-secret", proof())
	want("token exchange (RFC 8693)", st, out)
	st, _, out = e.dpopToken("/token", obo(e.subjectToken()), "api-a", "api-a-secret", proof())
	want("token exchange (on-behalf-of)", st, out)
}

// ---- requiring DPoP ----

// dpopSPA makes spa require DPoP, with the second factor optional so a
// password sign-in completes, and change adjusts it further.
func dpopSPA(change func(*config.ClientSeed)) func(*config.Config) {
	return func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "spa" {
				c.Clients[i].DPoPBoundAccessTokens, c.Clients[i].MFA = true, "optional"
				if change != nil {
					change(&c.Clients[i])
				}
			}
		}
	}
}

// spaCode signs alice in and returns a code for spa, with the PKCE
// verifier to redeem it; kv changes the request.
func (e *env) spaCode(kv ...string) (code, verifier string) {
	e.t.Helper()
	verifier, challenge := pkce()
	q := with(url.Values{"client_id": {"spa"}, "redirect_uri": {"http://spa.test/cb"}, "response_type": {"code"},
		"scope": {"openid offline_access"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}, kv...)
	return e.webCodeFor(q), verifier
}

// webCodeFor signs alice in and returns the code of the request q.
func (e *env) webCodeFor(q url.Values) string {
	e.t.Helper()
	b, _ := e.signIn("alice", "alice-pass")
	return b.code(q)
}

func spaCodeForm(code, verifier string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "client_id": {"spa"}, "code": {code},
		"redirect_uri": {"http://spa.test/cb"}, "code_verifier": {verifier}}
}

func TestSeedDPoPSettings(t *testing.T) {
	t.Parallel()
	seed := dpopSPA(func(c *config.ClientSeed) { c.DPoPNonce = true })
	for _, mode := range []string{config.SeedCreate, config.SeedOverwrite} {
		t.Run(mode, func(t *testing.T) {
			start := restarts(t, mode)
			e := start(seed)
			c, err := e.srv.store.Client("spa")
			if err != nil || !c.DPoPBoundAccessTokens || !c.DPoPNonce {
				t.Fatalf("seeded spa: %+v %v", c, err)
			}
			if w, _ := e.srv.store.Client("web"); w.DPoPBoundAccessTokens || w.DPoPNonce {
				t.Fatalf("web: %+v", w)
			}
			c.DPoPBoundAccessTokens, c.DPoPNonce = false, false
			if err := e.srv.store.PutClient(c, false); err != nil {
				t.Fatal(err)
			}
			e = start(seed)
			c, _ = e.srv.store.Client("spa")
			want := mode == config.SeedOverwrite
			if c.DPoPBoundAccessTokens != want || c.DPoPNonce != want {
				t.Fatalf("after restart in %s mode: %+v", mode, c)
			}
		})
	}
}

// Spec: oauth-clients / Set in the configuration
func TestDPoPRequiredSetInConfiguration(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, dpopSPA(nil))
	a, csrf := e.signIn("admin", "admin-pass")
	_, body := a.get("/admin/clients/spa")
	if !strings.Contains(body, `name="dpop_bound_access_tokens" checked`) || !strings.Contains(body, "Require DPoP") {
		t.Fatalf("spa page does not show Require DPoP on:\n%s", body)
	}
	if _, body := a.get("/admin/clients/web"); !strings.Contains(body, `name="dpop_bound_access_tokens"`) || strings.Contains(body, `name="dpop_bound_access_tokens" checked`) {
		t.Fatal("web page: Require DPoP missing or on")
	}
	// The admin form sets and clears it.
	res, _ := a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "mfa": {"optional"},
		"dpop_bound_access_tokens": {"on"}, "dpop_nonce": {"on"}})
	wantRedirect(t, "admin save", res, "/admin/clients/web?msg=saved")
	if c, _ := e.srv.store.Client("web"); !c.DPoPBoundAccessTokens || !c.DPoPNonce || c.Secret != "web-secret" {
		t.Fatalf("saved web: %+v", c)
	}
	_, body = a.get("/admin/clients/web")
	if !strings.Contains(body, `name="dpop_nonce" checked`) || !strings.Contains(body, "Require DPoP nonces") {
		t.Fatal("web page does not show Require DPoP nonces on")
	}
	res, _ = a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "mfa": {"optional"}})
	wantRedirect(t, "admin save", res, "/admin/clients/web?msg=saved")
	if c, _ := e.srv.store.Client("web"); c.DPoPBoundAccessTokens || c.DPoPNonce {
		t.Fatalf("cleared web: %+v", c)
	}
}

// Spec: oauth-clients / Set through registration
func TestDPoPRequiredSetThroughRegistration(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	md, _ := json.Marshal(map[string]any{"redirect_uris": []string{"http://reg.test/cb"}, "dpop_bound_access_tokens": true, "dpop_nonce": true})
	st, out := e.regCall("POST", "/register", "", string(md))
	if st != 201 || out["dpop_bound_access_tokens"] != true {
		t.Fatalf("register: %d %v", st, out)
	}
	c, _ := e.srv.store.Client(out["client_id"].(string))
	if !c.DPoPBoundAccessTokens || c.DPoPNonce {
		t.Fatalf("registered client (dpop_nonce is not registration metadata): %+v", c)
	}
	st, read := e.regCall("GET", out["registration_client_uri"].(string), out["registration_access_token"].(string), "")
	if st != 200 || read["dpop_bound_access_tokens"] != true {
		t.Fatalf("read: %d %v", st, read)
	}
	// Without it the answer says false.
	md, _ = json.Marshal(map[string]any{"redirect_uris": []string{"http://reg.test/cb"}})
	if st, out := e.regCall("POST", "/register", "", string(md)); st != 201 || out["dpop_bound_access_tokens"] != false {
		t.Fatalf("register without: %d %v", st, out)
	}
	md, _ = json.Marshal(map[string]any{"redirect_uris": []string{"http://reg.test/cb"}, "dpop_bound_access_tokens": "yes"})
	st, out = e.regCall("POST", "/register", "", string(md))
	wantOAuthError(t, "not a boolean", st, out, 400, "invalid_client_metadata")
}

// Spec: oauth-clients / Token request without a proof
func TestDPoPRequiredTokenRequestWithoutProof(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, dpopSPA(nil))
	code, verifier := e.spaCode()
	st, _, out := e.dpopToken("/token", spaCodeForm(code, verifier), "", "")
	wantDPoPRefused(t, "no proof", st, out)
	st, _, out = e.dpopToken("/token", spaCodeForm(code, verifier), "", "", e.proof(dpopEC(), "POST", "/token"))
	if st != 200 || out["token_type"] != "DPoP" {
		t.Fatalf("with a proof: %d %v", st, out)
	}
	// Other clients are not affected.
	if _, out := e.webTokens(webQuery); out["token_type"] != "Bearer" {
		t.Fatalf("web: %v", out)
	}
}

// Spec: oauth-clients / Access token from the authorization endpoint
func TestDPoPRequiredAccessTokenFromAuthorizationEndpoint(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, dpopSPA(func(c *config.ClientSeed) { c.ImplicitIDToken, c.ImplicitAccessToken = true, true }))
	b, _ := e.signIn("alice", "alice-pass")
	_, challenge := pkce()
	for _, rt := range []string{"code token", "id_token token", "code id_token token"} {
		q := url.Values{"client_id": {"spa"}, "redirect_uri": {"http://spa.test/cb"}, "response_type": {rt}, "scope": {"openid"},
			"nonce": {"n1"}, "state": {"s1"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
		res, _ := b.follow(b.get("/authorize?" + q.Encode()))
		f := fragmentParams(t, res)
		if f.Get("error") != "invalid_request" || f.Get("state") != "s1" || f.Has("access_token") || f.Has("code") || f.Has("id_token") {
			t.Fatalf("%s: %v", rt, f)
		}
	}
	// code id_token stays allowed: its access token comes from the token endpoint.
	q := url.Values{"client_id": {"spa"}, "redirect_uri": {"http://spa.test/cb"}, "response_type": {"code id_token"}, "scope": {"openid"},
		"nonce": {"n1"}, "state": {"s1"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
	res, _ := b.follow(b.get("/authorize?" + q.Encode()))
	if f := fragmentParams(t, res); f.Get("code") == "" || f.Get("id_token") == "" {
		t.Fatalf("code id_token: %v", f)
	}
}

// ---- binding codes ----

// wantInvalidGrant checks a 400 invalid_grant without tokens.
func wantInvalidGrant(t *testing.T, what string, st int, out map[string]any) {
	t.Helper()
	if st != 400 || out["error"] != "invalid_grant" || out["access_token"] != nil {
		t.Fatalf("%s: %d %v", what, st, out)
	}
}

// Spec: oauth-clients / Matching key
func TestDPoPCodeBoundMatchingKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := dpopEC()
	code := e.webCodeFor(with(webQuery, "dpop_jkt", k.thumb()))
	st, _, out := e.dpopToken("/token", webCodeForm(code), "web", "web-secret", e.proof(k, "POST", "/token"))
	if st != 200 || out["token_type"] != "DPoP" {
		t.Fatalf("token: %d %v", st, out)
	}
	if jkt, _ := e.cnfJKT(out["access_token"].(string)); jkt != k.thumb() {
		t.Fatalf("cnf.jkt %q, want the dpop_jkt %q", jkt, k.thumb())
	}
}

// Spec: oauth-clients / Other key or no proof
func TestDPoPCodeBoundOtherKeyOrNoProof(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k, k2 := dpopEC(), dpopEC()
	c1 := e.webCodeFor(with(webQuery, "dpop_jkt", k.thumb()))
	c2 := e.webCodeFor(with(webQuery, "dpop_jkt", k.thumb()))
	st, _, out := e.dpopToken("/token", webCodeForm(c1), "web", "web-secret", e.proof(k2, "POST", "/token"))
	wantInvalidGrant(t, "proof of another key", st, out)
	st, _, out = e.dpopToken("/token", webCodeForm(c2), "web", "web-secret")
	wantInvalidGrant(t, "no proof", st, out)
	for i, c := range []string{c1, c2} {
		st, _, out := e.dpopToken("/token", webCodeForm(c), "web", "web-secret", e.proof(k, "POST", "/token"))
		wantInvalidGrant(t, fmt.Sprintf("code %d again with the right key", i+1), st, out)
	}
}

// Spec: oauth-clients / Malformed dpop_jkt
func TestDPoPMalformedDPoPJKT(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")
	for _, v := range []string{"abc", strings.Repeat("a", 42) + "=", strings.Repeat("a", 44)} {
		res, _ := b.follow(b.get("/authorize?" + with(webQuery, "dpop_jkt", v, "state", "s1").Encode()))
		cb := callbackParams(t, res)
		if cb.Get("error") != "invalid_request" || cb.Get("state") != "s1" || cb.Has("code") {
			t.Fatalf("dpop_jkt %q: %v", v, cb)
		}
	}
}

// ---- bound refresh tokens ----

// publicSPA makes spa's second factor optional, so a password sign-in
// completes; it does not require DPoP.
func publicSPA(c *config.Config) {
	for i := range c.Clients {
		if c.Clients[i].ClientID == "spa" {
			c.Clients[i].MFA = "optional"
		}
	}
}

// spaRefresh gets spa a refresh token with a proof of k (none for nil).
func (e *env) spaRefresh(k *clientKey) string {
	e.t.Helper()
	code, verifier := e.spaCode()
	var proofs []string
	if k != nil {
		proofs = append(proofs, e.proof(k, "POST", "/token"))
	}
	st, _, out := e.dpopToken("/token", spaCodeForm(code, verifier), "", "", proofs...)
	rt, _ := out["refresh_token"].(string)
	if st != 200 || rt == "" {
		e.t.Fatalf("spa code: %d %v", st, out)
	}
	return rt
}

func spaRefreshForm(rt string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "client_id": {"spa"}, "refresh_token": {rt}}
}

// Spec: oauth-clients / Public client refreshes with its key
func TestDPoPPublicRefreshWithItsKey(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, publicSPA)
	k := dpopEC()
	rt := e.spaRefresh(k)
	st, _, out := e.dpopToken("/token", spaRefreshForm(rt), "", "", e.proof(k, "POST", "/token"))
	if st != 200 || out["token_type"] != "DPoP" {
		t.Fatalf("refresh: %d %v", st, out)
	}
	if jkt, _ := e.cnfJKT(out["access_token"].(string)); jkt != k.thumb() {
		t.Fatalf("cnf.jkt %q", jkt)
	}
	// The new refresh token is bound to k too.
	next := out["refresh_token"].(string)
	if g, ok := e.srv.refresh.get(next); !ok || g.JKT != k.thumb() {
		t.Fatalf("new refresh grant %+v", g)
	}
	st, _, out = e.dpopToken("/token", spaRefreshForm(next), "", "", e.proof(dpopEC(), "POST", "/token"))
	wantInvalidGrant(t, "new refresh token with another key", st, out)
}

// Spec: oauth-clients / Public client refreshes with another key or none
func TestDPoPPublicRefreshWithAnotherKeyOrNone(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, publicSPA)
	k, k2 := dpopEC(), dpopEC()
	rt1, rt2 := e.spaRefresh(k), e.spaRefresh(k)
	st, _, out := e.dpopToken("/token", spaRefreshForm(rt1), "", "", e.proof(k2, "POST", "/token"))
	wantInvalidGrant(t, "another key", st, out)
	st, _, out = e.dpopToken("/token", spaRefreshForm(rt2), "", "")
	wantInvalidGrant(t, "no proof", st, out)
	for i, rt := range []string{rt1, rt2} {
		st, _, out := e.dpopToken("/token", spaRefreshForm(rt), "", "", e.proof(k, "POST", "/token"))
		wantInvalidGrant(t, fmt.Sprintf("refresh token %d afterwards", i+1), st, out)
	}
	// A refresh token issued without a proof is not bound.
	if st, _, out := e.dpopToken("/token", spaRefreshForm(e.spaRefresh(nil)), "", ""); st != 200 || out["token_type"] != "Bearer" {
		t.Fatalf("unbound refresh token: %d %v", st, out)
	}
}

// Spec: oauth-clients / Confidential client is not bound
func TestDPoPConfidentialRefreshNotBound(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := dpopEC()
	st, _, out := e.dpopToken("/token", webCodeForm(e.webCode(with(webQuery, "scope", "openid offline_access"))), "web", "web-secret", e.proof(k, "POST", "/token"))
	if st != 200 {
		t.Fatalf("code: %d %v", st, out)
	}
	rt := out["refresh_token"].(string)
	if g, _ := e.srv.refresh.get(rt); g.JKT != "" {
		t.Fatalf("confidential refresh grant bound: %+v", g)
	}
	st, out = e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "web", "web-secret")
	if st != 200 || out["token_type"] != "Bearer" {
		t.Fatalf("refresh without a proof: %d %v", st, out)
	}
}

// A bound public-client refresh token still needs its key after a restart
// with sessions.persist.
func TestDPoPBoundRefreshSurvivesRestart(t *testing.T) {
	t.Parallel()
	e, _ := persistEnv(t, publicSPA)
	k := dpopEC()
	rt1, rt2 := e.spaRefresh(k), e.spaRefresh(k)
	e.crashRestart(nil)
	st, _, out := e.dpopToken("/token", spaRefreshForm(rt1), "", "")
	wantInvalidGrant(t, "no proof after the restart", st, out)
	st, _, out = e.dpopToken("/token", spaRefreshForm(rt2), "", "", e.proof(k, "POST", "/token"))
	if st != 200 || out["token_type"] != "DPoP" {
		t.Fatalf("with the key after the restart: %d %v", st, out)
	}
}

// ---- pushed requests ----

// pushedCode pushes form for web with the proofs, then signs alice in with
// the request_uri and returns the code.
func (e *env) pushedCode(form url.Values, proofs ...string) string {
	e.t.Helper()
	st, _, out := e.call("POST", "/par", form, withDPoP("web", "web-secret", proofs...))
	uri, _ := out["request_uri"].(string)
	if st != 201 || uri == "" {
		e.t.Fatalf("push: %d %v", st, out)
	}
	return e.webCodeFor(url.Values{"client_id": {"web"}, "request_uri": {uri}})
}

// Spec: oauth-clients / Proof on the push
func TestDPoPProofOnThePush(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k, k2 := dpopEC(), dpopEC()
	c1 := e.pushedCode(webPush, e.proof(k, "POST", "/par"))
	c2 := e.pushedCode(webPush, e.proof(k, "POST", "/par"))
	st, _, out := e.dpopToken("/token", webCodeForm(c1), "web", "web-secret", e.proof(k, "POST", "/token"))
	if st != 200 || out["token_type"] != "DPoP" {
		t.Fatalf("code of the push with the key: %d %v", st, out)
	}
	st, _, out = e.dpopToken("/token", webCodeForm(c2), "web", "web-secret", e.proof(k2, "POST", "/token"))
	wantInvalidGrant(t, "code of the push with another key", st, out)
	// dpop_jkt in the pushed parameters binds the code as well, and a
	// proof naming the same key is fine.
	c3 := e.pushedCode(with(webPush, "dpop_jkt", k.thumb()), e.proof(k, "POST", "/par"))
	c4 := e.pushedCode(with(webPush, "dpop_jkt", k.thumb()))
	for i, c := range []string{c3, c4} {
		st, _, out := e.dpopToken("/token", webCodeForm(c), "web", "web-secret")
		wantInvalidGrant(t, fmt.Sprintf("pushed code %d without a proof", i+3), st, out)
	}
	// A proof for another URL is refused at the push.
	st, _, out = e.call("POST", "/par", webPush, withDPoP("web", "web-secret", e.proof(k, "POST", "/token")))
	wantDPoPRefused(t, "push with a proof for /token", st, out, "htu")
}

// Spec: oauth-clients / Proof and dpop_jkt disagree
func TestDPoPProofAndDPoPJKTDisagree(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k, k2 := dpopEC(), dpopEC()
	st, _, out := e.call("POST", "/par", with(webPush, "dpop_jkt", k2.thumb()), withDPoP("web", "web-secret", e.proof(k, "POST", "/par")))
	wantDPoPRefused(t, "push", st, out, "dpop_jkt")
	if out["request_uri"] != nil {
		t.Fatalf("request_uri issued: %v", out)
	}
}

// ---- userinfo ----

// ath is the proof's hash of an access token.
func ath(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// dpopAuth sets Authorization with the scheme and the token, and the proofs.
func dpopAuth(scheme, tok string, proofs ...string) func(*http.Request) {
	return func(r *http.Request) {
		r.Header.Set("Authorization", scheme+" "+tok)
		for _, p := range proofs {
			r.Header.Add("DPoP", p)
		}
	}
}

// boundToken gets alice an access token for web bound to k.
func (e *env) boundToken(k *clientKey) string {
	e.t.Helper()
	st, _, out := e.dpopToken("/token", webCodeForm(e.webCode(webQuery)), "web", "web-secret", e.proof(k, "POST", "/token"))
	if st != 200 || out["token_type"] != "DPoP" {
		e.t.Fatalf("bound token: %d %v", st, out)
	}
	return out["access_token"].(string)
}

// userinfoProof is a valid userinfo proof by k for tok.
func (e *env) userinfoProof(k *clientKey, tok string, kv ...any) string {
	return e.proof(k, "GET", "/userinfo", append([]any{"ath", ath(tok)}, kv...)...)
}

// wantDPoPChallenge checks a 401 whose WWW-Authenticate uses the DPoP
// scheme and carries error="code".
func wantDPoPChallenge(t *testing.T, what string, st int, hdr http.Header, code string) {
	t.Helper()
	wa := hdr.Get("WWW-Authenticate")
	if st != 401 || !strings.HasPrefix(wa, "DPoP ") || !strings.Contains(wa, `error="`+code+`"`) {
		t.Fatalf("%s: %d WWW-Authenticate %q", what, st, wa)
	}
}

// Spec: oauth-clients / Bound token with a proof
func TestDPoPUserinfoBoundTokenWithProof(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := dpopEC()
	tok := e.boundToken(k)
	st, _, out := e.call("GET", "/userinfo", nil, dpopAuth("DPoP", tok, e.userinfoProof(k, tok)))
	if st != 200 || out["sub"] != e.user("alice").ID || out["email"] != "alice@x.test" {
		t.Fatalf("userinfo: %d %v", st, out)
	}
	// POST works too, with htm POST.
	st, _, out = e.call("POST", "/userinfo", url.Values{}, dpopAuth("DPoP", tok, e.proof(k, "POST", "/userinfo", "ath", ath(tok))))
	if st != 200 || out["sub"] != e.user("alice").ID {
		t.Fatalf("POST userinfo: %d %v", st, out)
	}
}

// Spec: oauth-clients / Wrong ath, key, method or replay
func TestDPoPUserinfoWrongProof(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k, k2 := dpopEC(), dpopEC()
	tok, other := e.boundToken(k), e.boundToken(k)
	used := e.userinfoProof(k, tok)
	if st, _, out := e.call("GET", "/userinfo", nil, dpopAuth("DPoP", tok, used)); st != 200 {
		t.Fatalf("first use: %d %v", st, out)
	}
	for _, c := range []struct{ name, proof string }{
		{"no ath", e.proof(k, "GET", "/userinfo")},
		{"ath of another token", e.userinfoProof(k, tok, "ath", ath(other))},
		{"signed by K2", e.userinfoProof(k2, tok)},
		{"htm POST on a GET", e.proof(k, "POST", "/userinfo", "ath", ath(tok))},
		{"htu of the token endpoint", e.proof(k, "GET", "/token", "ath", ath(tok))},
		{"proof already used", used},
	} {
		st, hdr, out := e.call("GET", "/userinfo", nil, dpopAuth("DPoP", tok, c.proof))
		wantDPoPChallenge(t, c.name, st, hdr, "invalid_dpop_proof")
		if out["sub"] != nil {
			t.Fatalf("%s: claims returned", c.name)
		}
	}
	st, hdr, _ := e.call("GET", "/userinfo", nil, dpopAuth("DPoP", tok))
	wantDPoPChallenge(t, "no proof", st, hdr, "invalid_dpop_proof")
}

// Spec: oauth-clients / Bound token as bearer
func TestDPoPUserinfoBoundTokenAsBearer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := dpopEC()
	tok := e.boundToken(k)
	st, _, out := e.call("GET", "/userinfo", nil, bearer(tok))
	wantOAuthError(t, "Bearer header", st, out, 401, "invalid_token")
	// Even with a valid proof alongside.
	st, _, out = e.call("GET", "/userinfo", nil, dpopAuth("Bearer", tok, e.userinfoProof(k, tok)))
	wantOAuthError(t, "Bearer header with a proof", st, out, 401, "invalid_token")
	st, _, out = e.call("POST", "/userinfo", url.Values{"access_token": {tok}}, nil)
	wantOAuthError(t, "POST body", st, out, 401, "invalid_token")
}

// Spec: oauth-clients / Unbound token with the DPoP scheme
func TestDPoPUserinfoUnboundTokenWithDPoPScheme(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := dpopEC()
	_, out := e.webTokens(webQuery)
	tok := out["access_token"].(string)
	st, _, res := e.call("GET", "/userinfo", nil, dpopAuth("DPoP", tok, e.userinfoProof(k, tok)))
	wantOAuthError(t, "unbound token as DPoP", st, res, 401, "invalid_token")
}

// Spec: oidc / DPoP scheme
func TestUserinfoDPoPScheme(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := dpopEC()
	tok := e.boundToken(k)
	st, _, out := e.call("GET", "/userinfo", nil, dpopAuth("dpop", tok, e.userinfoProof(k, tok)))
	if st != 200 || out["sub"] != e.user("alice").ID {
		t.Fatalf("dpop scheme in lower case: %d %v", st, out)
	}
}

// Spec: oidc / DPoP challenge offered
func TestUserinfoDPoPChallengeOffered(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	st, hdr, out := e.call("GET", "/userinfo", nil, nil)
	wantOAuthError(t, "no token", st, out, 401, "invalid_request")
	vals := hdr.Values("WWW-Authenticate")
	if len(vals) != 2 || vals[0] != "Bearer" || vals[1] != `DPoP algs="RS256 PS256 ES256 RS384 RS512 ES384 EdDSA"` {
		t.Fatalf("WWW-Authenticate %q", vals)
	}
}

// ---- nonces ----

// webNonce makes web require DPoP nonces.
func webNonce(c *config.Config) {
	for i := range c.Clients {
		if c.Clients[i].ClientID == "web" {
			c.Clients[i].DPoPNonce = true
		}
	}
}

// Spec: oauth-clients / Nonce retry
func TestDPoPNonceRetry(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, webNonce)
	k := dpopEC()
	code := e.webCode(webQuery)
	st, hdr, out := e.dpopToken("/token", webCodeForm(code), "web", "web-secret", e.proof(k, "POST", "/token"))
	nonce := hdr.Get("DPoP-Nonce")
	if st != 400 || out["error"] != "use_dpop_nonce" || nonce == "" {
		t.Fatalf("proof without a nonce: %d %v DPoP-Nonce %q", st, out, nonce)
	}
	st, hdr, out = e.dpopToken("/token", webCodeForm(code), "web", "web-secret", e.proof(k, "POST", "/token", "nonce", nonce))
	if st != 200 || out["token_type"] != "DPoP" || hdr.Get("DPoP-Nonce") == "" {
		t.Fatalf("with the nonce: %d %v DPoP-Nonce %q", st, out, hdr.Get("DPoP-Nonce"))
	}
	// The nonce is not single use, and userinfo takes it as well.
	tok := out["access_token"].(string)
	st, hdr, out = e.call("GET", "/userinfo", nil, dpopAuth("DPoP", tok, e.userinfoProof(k, tok, "nonce", nonce)))
	if st != 200 || hdr.Get("DPoP-Nonce") == "" {
		t.Fatalf("userinfo with the nonce: %d %v", st, out)
	}
	st, hdr, _ = e.call("GET", "/userinfo", nil, dpopAuth("DPoP", tok, e.userinfoProof(k, tok)))
	wantDPoPChallenge(t, "userinfo without a nonce", st, hdr, "use_dpop_nonce")
	if hdr.Get("DPoP-Nonce") == "" {
		t.Fatal("no DPoP-Nonce at userinfo")
	}
}

// Spec: oauth-clients / Unknown nonce
func TestDPoPUnknownNonce(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, webNonce)
	k := dpopEC()
	st, hdr, out := e.dpopToken("/token", clientCredentials(), "web", "web-secret", e.proof(k, "POST", "/token", "nonce", "never-issued"))
	if st != 400 || out["error"] != "use_dpop_nonce" || hdr.Get("DPoP-Nonce") == "" {
		t.Fatalf("token endpoint: %d %v DPoP-Nonce %q", st, out, hdr.Get("DPoP-Nonce"))
	}
	nonce := hdr.Get("DPoP-Nonce")
	st, _, out = e.dpopToken("/token", webCodeForm(e.webCode(webQuery)), "web", "web-secret", e.proof(k, "POST", "/token", "nonce", nonce))
	if st != 200 {
		t.Fatalf("token with the nonce: %d %v", st, out)
	}
	tok := out["access_token"].(string)
	st, hdr, _ = e.call("GET", "/userinfo", nil, dpopAuth("DPoP", tok, e.userinfoProof(k, tok, "nonce", "never-issued")))
	wantDPoPChallenge(t, "userinfo", st, hdr, "use_dpop_nonce")
	if hdr.Get("DPoP-Nonce") == "" || hdr.Get("DPoP-Nonce") == nonce {
		t.Fatalf("userinfo DPoP-Nonce %q", hdr.Get("DPoP-Nonce"))
	}
}

// Spec: oauth-clients / Nonce not required
func TestDPoPNonceNotRequired(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	st, hdr, out := e.dpopToken("/token", clientCredentials(), "web", "web-secret", e.proof(dpopEC(), "POST", "/token"))
	if st != 200 || out["token_type"] != "DPoP" || hdr.Get("DPoP-Nonce") != "" {
		t.Fatalf("%d %v DPoP-Nonce %q", st, out, hdr.Get("DPoP-Nonce"))
	}
}

// /test/reset forgets used proof jtis and issued nonces.
func TestDPoPResetForgetsJTIsAndNonces(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, configs(webNonce, withAPI))
	k := dpopEC()
	_, hdr, _ := e.dpopToken("/token", clientCredentials(), "web", "web-secret", e.proof(k, "POST", "/token"))
	nonce := hdr.Get("DPoP-Nonce")
	p := e.proof(k, "POST", "/token", "nonce", nonce)
	if st, _, out := e.dpopToken("/token", clientCredentials(), "web", "web-secret", p); st != 200 {
		t.Fatalf("before the reset: %d %v", st, out)
	}
	if st, _ := e.testAPI("/test/reset", apiKey, ""); st != 204 {
		t.Fatalf("reset: %d", st)
	}
	// The nonce is forgotten ...
	st, _, out := e.dpopToken("/token", clientCredentials(), "web", "web-secret", e.proof(k, "POST", "/token", "nonce", nonce))
	if st != 400 || out["error"] != "use_dpop_nonce" {
		t.Fatalf("old nonce after the reset: %d %v", st, out)
	}
	// ... and so is the used jti, so the very same proof is new again
	// (it fails only for its forgotten nonce, not as a replay).
	if len(e.srv.dpopJTIs.m) != 0 || len(e.srv.dpopNonces.m) == 0 {
		t.Fatalf("after the reset: %d jtis, %d nonces", len(e.srv.dpopJTIs.m), len(e.srv.dpopNonces.m))
	}
	e.srv.dpopNonces.put(nonce, struct{}{}, time.Minute)
	if st, _, out := e.dpopToken("/token", clientCredentials(), "web", "web-secret", p); st != 200 {
		t.Fatalf("the proof after the reset: %d %v", st, out)
	}
}

// ---- discovery ----

func wantDPoPAlgs(t *testing.T, what string, doc map[string]any) {
	t.Helper()
	got, _ := json.Marshal(doc["dpop_signing_alg_values_supported"])
	if string(got) != `["RS256","PS256","ES256","RS384","RS512","ES384","EdDSA"]` {
		t.Fatalf("%s: dpop_signing_alg_values_supported %s", what, got)
	}
}

// Spec: oauth-clients / Algorithms listed
func TestDPoPDiscoveryAlgorithms(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	wantDPoPAlgs(t, "root", e.discovery("/.well-known/openid-configuration"))
}

// Spec: oauth-clients / Tenant token endpoint
func TestDPoPTenantTokenEndpoint(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withTenant)
	if d := e.discovery("/" + tenant + "/v2.0/.well-known/openid-configuration"); d["dpop_signing_alg_values_supported"] != nil {
		t.Fatalf("tenant discovery lists DPoP: %v", d["dpop_signing_alg_values_supported"])
	}
	wantDPoPAlgs(t, "root in Entra mode", e.discovery("/.well-known/openid-configuration"))
	k := dpopEC()
	// Entra has no DPoP: a proof at its paths is ignored.
	for _, path := range []string{"/" + tenant + "/oauth2/v2.0/token", "/common/oauth2/v2.0/token"} {
		st, _, out := e.dpopToken(path, webCodeForm(e.webCode(webQuery)), "web", "web-secret", e.proof(k, "POST", path))
		if st != 200 || out["token_type"] != "Bearer" {
			t.Fatalf("%s: %d %v", path, st, out)
		}
		if _, has := e.cnfJKT(out["access_token"].(string)); has {
			t.Fatalf("%s: access token with cnf", path)
		}
	}
}

// Spec: oauth-clients / Okta path
func TestDPoPOktaPath(t *testing.T) {
	t.Parallel()
	e := newOkta(t, oktaBlock, nil)
	wantDPoPAlgs(t, "Okta discovery", e.discovery(oktaDefault+"/.well-known/openid-configuration"))
	k := dpopEC()
	path := oktaDefault + "/v1/token"
	b := e.browser()
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid"}, "state": {"s"}}
	_, body := b.follow(b.get(oktaDefault + "/v1/authorize?" + q.Encode()))
	res, _ := b.follow(b.password(body, "bob", "bob-pass"))
	code := callbackParams(t, res).Get("code")
	st, _, out := e.dpopToken(path, webCodeForm(code), "web", "web-secret", e.proof(k, "POST", path))
	if st != 200 || out["token_type"] != "DPoP" {
		t.Fatalf("Okta token endpoint: %d %v", st, out)
	}
	if jkt, _ := e.cnfJKT(out["access_token"].(string)); jkt != k.thumb() {
		t.Fatalf("cnf.jkt %q", jkt)
	}
}

// ---- faults ----

// Spec: oauth-clients / Broken bound tokens
func TestDPoPBrokenBoundTokens(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "web2", ClientSecret: "web2-secret", RedirectURIs: []string{"http://app.test/cb"}})
	})
	e.setClientFault("web", "dpop_wrong_jkt")
	e.setClientFault("web2", "dpop_no_cnf")
	k := dpopEC()
	for _, c := range []struct{ client, secret string }{{"web", "web-secret"}, {"web2", "web2-secret"}} {
		code := e.webCodeFor(with(webQuery, "client_id", c.client))
		st, _, out := e.dpopToken("/token", webCodeForm(code), c.client, c.secret, e.proof(k, "POST", "/token"))
		if st != 200 || out["token_type"] != "DPoP" {
			t.Fatalf("%s: %d %v", c.client, st, out)
		}
		tok := out["access_token"].(string)
		jkt, hasCnf := e.cnfJKT(tok)
		switch c.client {
		case "web":
			if !hasCnf || jkt == k.thumb() || !validJKT(jkt) {
				t.Fatalf("dpop_wrong_jkt: cnf.jkt %q (cnf %v), real %q", jkt, hasCnf, k.thumb())
			}
		case "web2":
			if hasCnf {
				t.Fatalf("dpop_no_cnf: the token has cnf")
			}
		}
		// The rest of the token is right: it verifies and is alice's.
		if cl := e.idClaims(tok); cl["sub"] != e.user("alice").ID || cl["aud"] != c.client {
			t.Fatalf("%s: claims %v", c.client, cl)
		}
		st, _, res := e.call("GET", "/userinfo", nil, dpopAuth("DPoP", tok, e.userinfoProof(k, tok)))
		if st != 401 || res["sub"] != nil {
			t.Fatalf("%s: userinfo %d %v", c.client, st, res)
		}
	}
}

// Spec: oauth-clients / No proof, no effect
func TestDPoPFaultNoProofNoEffect(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.setClientFault("web", "dpop_wrong_jkt")
	_, out := e.webTokens(webQuery)
	tok := out["access_token"].(string)
	if out["token_type"] != "Bearer" {
		t.Fatalf("token_type %v", out["token_type"])
	}
	if _, ok := e.cnfJKT(tok); ok {
		t.Fatal("cnf without a proof")
	}
	if st, res := e.userinfo(tok); st != 200 || res["sub"] != e.user("alice").ID {
		t.Fatalf("userinfo: %d %v", st, res)
	}
}

// The admin form offers both DPoP faults.
func TestDPoPFaultsInAdminForm(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, _ := e.signIn("admin", "admin-pass")
	_, body := a.get("/admin/clients/web")
	for _, f := range []string{`value="dpop_wrong_jkt"`, `value="dpop_no_cnf"`} {
		if !strings.Contains(body, f) {
			t.Fatalf("fault select lacks %s", f)
		}
	}
}

// ---- test API ----

// Spec: oauth-clients / Bound test token
func TestDPoPBoundTestToken(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	k := dpopEC()
	// Spec changed: refresh tokens need offline_access, so both calls ask
	// for it to get the refresh tokens checked below.
	st, raw := e.testAPI("/test/token", apiKey, `{"client_id": "web", "username": "alice", "scope": "openid offline_access", "dpop_jkt": "`+k.thumb()+`"}`)
	out := map[string]any{}
	json.Unmarshal([]byte(raw), &out)
	if st != 200 || out["token_type"] != "DPoP" {
		t.Fatalf("test token: %d %v", st, out)
	}
	tok := out["access_token"].(string)
	if jkt, _ := e.cnfJKT(tok); jkt != k.thumb() {
		t.Fatalf("cnf.jkt %q", jkt)
	}
	if st, _, res := e.call("GET", "/userinfo", nil, dpopAuth("DPoP", tok, e.userinfoProof(k, tok))); st != 200 || res["sub"] != e.user("alice").ID {
		t.Fatalf("userinfo with a proof: %d %v", st, res)
	}
	st, _, res := e.call("GET", "/userinfo", nil, bearer(tok))
	wantOAuthError(t, "as bearer", st, res, 401, "invalid_token")
	// web is confidential: its refresh token is not bound. A public
	// client's is, as at the token endpoint.
	if g, _ := e.srv.refresh.get(out["refresh_token"].(string)); g.JKT != "" {
		t.Fatalf("web's refresh grant is bound: %+v", g)
	}
	_, raw = e.testAPI("/test/token", apiKey, `{"client_id": "spa", "username": "alice", "scope": "openid offline_access", "dpop_jkt": "`+k.thumb()+`"}`)
	json.Unmarshal([]byte(raw), &out)
	if g, _ := e.srv.refresh.get(out["refresh_token"].(string)); g.JKT != k.thumb() {
		t.Fatalf("spa's refresh grant: %+v", g)
	}
}

// Spec: oauth-clients / Malformed test dpop_jkt
func TestDPoPMalformedTestDPoPJKT(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	for _, v := range []string{"abc", strings.Repeat("a", 42) + "+"} {
		if st, raw := e.testAPI("/test/token", apiKey, `{"client_id": "web", "username": "alice", "dpop_jkt": "`+v+`"}`); st != 400 || !strings.Contains(raw, "dpop_jkt") {
			t.Fatalf("dpop_jkt %q: %d %s", v, st, raw)
		}
	}
}
