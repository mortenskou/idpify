package server

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// ---- client keys for tests, signed with Go's crypto packages ----

// clientKey is a key pair a test client holds.
type clientKey struct {
	kid string
	rsa *rsa.PrivateKey
	ec  *ecdsa.PrivateKey // P-256, or P-384 for ES384
	ed  ed25519.PrivateKey
}

var (
	testRSAKeysMu sync.Mutex
	testRSAKeys   = map[string]*rsa.PrivateKey{}
)

// rsaKey returns an RSA 2048 key with the kid; keys are made once per name
// and test binary, since generating them is slow.
func rsaKey(kid string) *clientKey {
	testRSAKeysMu.Lock()
	defer testRSAKeysMu.Unlock()
	k, ok := testRSAKeys[kid]
	if !ok {
		var err error
		if k, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
		testRSAKeys[kid] = k
	}
	return &clientKey{kid: kid, rsa: k}
}

func ecKey(kid string) *clientKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return &clientKey{kid: kid, ec: k}
}

// p384Key is a P-384 key with the kid, for ES384.
func p384Key(kid string) *clientKey {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return &clientKey{kid: kid, ec: k}
}

// edKey is an Ed25519 key with the kid, for EdDSA.
func edKey(kid string) *clientKey {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return &clientKey{kid: kid, ed: k}
}

func (k *clientKey) jwk() map[string]any {
	b64 := base64.RawURLEncoding
	if k.ed != nil {
		return map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": k.kid, "x": b64.EncodeToString(k.ed.Public().(ed25519.PublicKey))}
	}
	if k.ec != nil && k.ec.Curve == elliptic.P384() {
		return map[string]any{"kty": "EC", "crv": "P-384", "kid": k.kid,
			"x": b64.EncodeToString(k.ec.X.FillBytes(make([]byte, 48))), "y": b64.EncodeToString(k.ec.Y.FillBytes(make([]byte, 48)))}
	}
	if k.rsa != nil {
		return map[string]any{"kty": "RSA", "kid": k.kid, "n": b64.EncodeToString(k.rsa.N.Bytes()),
			"e": b64.EncodeToString(big.NewInt(int64(k.rsa.E)).Bytes())}
	}
	return map[string]any{"kty": "EC", "crv": "P-256", "kid": k.kid,
		"x": b64.EncodeToString(k.ec.X.FillBytes(make([]byte, 32))), "y": b64.EncodeToString(k.ec.Y.FillBytes(make([]byte, 32)))}
}

func jwksOf(keys ...*clientKey) json.RawMessage {
	var list []any
	for _, k := range keys {
		list = append(list, k.jwk())
	}
	b, _ := json.Marshal(map[string]any{"keys": list})
	return b
}

// signJWT signs claims with alg (RS256, PS256, ES256, RS384, RS512, ES384,
// EdDSA, and the broken forms below) and the header, to
// which alg and the key's kid are added unless the header sets them.
func (k *clientKey) signJWT(alg string, header, claims map[string]any) string {
	h := map[string]any{"alg": alg, "typ": "JWT"}
	if k.kid != "" {
		h["kid"] = k.kid
	}
	for name, v := range header {
		if v == nil {
			delete(h, name)
		} else {
			h[name] = v
		}
	}
	hb, _ := json.Marshal(h)
	cb, _ := json.Marshal(claims)
	b64 := base64.RawURLEncoding
	si := b64.EncodeToString(hb) + "." + b64.EncodeToString(cb)
	sum := sha256.Sum256([]byte(si))
	var sig []byte
	var err error
	switch alg {
	case "RS256":
		sig, err = rsa.SignPKCS1v15(rand.Reader, k.rsa, crypto.SHA256, sum[:])
	case "PS256":
		sig, err = rsa.SignPSS(rand.Reader, k.rsa, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case "PS256-maxsalt":
		sig, err = rsa.SignPSS(rand.Reader, k.rsa, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto})
	case "ES256":
		r, s, e := ecdsa.Sign(rand.Reader, k.ec, sum[:])
		sig, err = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...), e
	case "ES256-der":
		sig, err = ecdsa.SignASN1(rand.Reader, k.ec, sum[:])
	case "RS384":
		d := sha512.Sum384([]byte(si))
		sig, err = rsa.SignPKCS1v15(rand.Reader, k.rsa, crypto.SHA384, d[:])
	case "RS512":
		d := sha512.Sum512([]byte(si))
		sig, err = rsa.SignPKCS1v15(rand.Reader, k.rsa, crypto.SHA512, d[:])
	case "ES384", "ES384-der":
		d := sha512.Sum384([]byte(si))
		if alg == "ES384-der" {
			sig, err = ecdsa.SignASN1(rand.Reader, k.ec, d[:])
			break
		}
		r, s, e := ecdsa.Sign(rand.Reader, k.ec, d[:])
		sig, err = append(r.FillBytes(make([]byte, 48)), s.FillBytes(make([]byte, 48))...), e
	case "EdDSA":
		sig = ed25519.Sign(k.ed, []byte(si))
	default:
		panic("signJWT: " + alg)
	}
	if err != nil {
		panic(err)
	}
	return si + "." + b64.EncodeToString(sig)
}

func (k *clientKey) alg() string {
	switch {
	case k.ed != nil:
		return "EdDSA"
	case k.ec != nil && k.ec.Curve == elliptic.P384():
		return "ES384"
	case k.ec != nil:
		return "ES256"
	}
	return "RS256"
}

// assertionClaims are valid claims of a client assertion for /token; kv
// changes them (a nil value removes the claim).
func (e *env) assertionClaims(clientID string, kv ...any) map[string]any {
	c := map[string]any{"iss": clientID, "sub": clientID, "aud": e.ts.URL, "jti": store.RandomToken(12),
		"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix()}
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == nil {
			delete(c, kv[i].(string))
		} else {
			c[kv[i].(string)] = kv[i+1]
		}
	}
	return c
}

// assertion is a valid assertion for clientID signed by k with its
// default algorithm.
func (e *env) assertion(k *clientKey, clientID string, kv ...any) string {
	return k.signJWT(k.alg(), nil, e.assertionClaims(clientID, kv...))
}

const assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// withAssertion adds a client assertion to a form.
func withAssertion(form url.Values, assertion string) url.Values {
	out := with(form, "client_assertion_type", assertionType, "client_assertion", assertion)
	return out
}

// keyClient adds a private_key_jwt client with the keys.
func keyClient(id string, keys ...*clientKey) func(*config.Config) {
	return func(c *config.Config) {
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: id, Name: id, RedirectURIs: []string{"http://" + id + ".test/cb"},
			TokenEndpointAuthMethod: config.AuthPrivateKeyJWT, JWKS: jwksOf(keys...)})
	}
}

func clientCredentials() url.Values { return url.Values{"grant_type": {"client_credentials"}} }

// ---- configuration and seeding ----

func TestSeedClientKeys(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	seed := func(c *config.Config) {
		keyClient("api", k)(c)
		c.Clients[len(c.Clients)-1].RequireSignedRequestObject = true
	}
	for _, mode := range []string{config.SeedCreate, config.SeedOverwrite} {
		t.Run(mode, func(t *testing.T) {
			start := restarts(t, mode)
			e := start(seed)
			c, err := e.srv.store.Client("api")
			if err != nil || c.AuthMethod != config.AuthPrivateKeyJWT || !c.RequireSignedRequestObject || c.Secret != "" ||
				!strings.Contains(string(c.JWKS), `"kid":"k1"`) {
				t.Fatalf("seeded api: %+v %v", c, err)
			}
			// A runtime edit survives a restart in create mode and is
			// replaced in overwrite mode.
			c.RequireSignedRequestObject = false
			if err := e.srv.store.PutClient(c, false); err != nil {
				t.Fatal(err)
			}
			e = start(seed)
			c, _ = e.srv.store.Client("api")
			if c.RequireSignedRequestObject != (mode == config.SeedOverwrite) || c.AuthMethod != config.AuthPrivateKeyJWT {
				t.Fatalf("after restart in %s mode: %+v", mode, c)
			}
		})
	}
}

// ---- assertion authentication ----

func keyClientQuery(id string) url.Values {
	return url.Values{"client_id": {id}, "redirect_uri": {"http://" + id + ".test/cb"}, "response_type": {"code"}, "scope": {"openid"}}
}

// apiCode signs alice in and returns a code issued to the client.
func (e *env) apiCode(id string) string {
	e.t.Helper()
	b, _ := e.signIn("alice", "alice-pass")
	return b.code(keyClientQuery(id))
}

func codeForm(id, code string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://" + id + ".test/cb"}}
}

// Spec: oauth-clients / Assertion at the token endpoint
func TestAssertionAtTokenEndpoint(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	e := newEnvCfg(t, keyClient("api", k))
	st, out := e.token(withAssertion(codeForm("api", e.apiCode("api")), e.assertion(k, "api")), "", "")
	if st != 200 || out["access_token"] == nil || out["id_token"] == nil {
		t.Fatalf("code with assertion: %d %v", st, out)
	}
	if c := e.idClaims(out["id_token"].(string)); c["aud"] != "api" {
		t.Fatalf("id token %v", c)
	}
}

// Spec: oauth-clients / Assertion signed with another key
func TestAssertionWithAnotherKey(t *testing.T) {
	t.Parallel()
	k, other := rsaKey("k1"), rsaKey("other")
	e := newEnvCfg(t, keyClient("api", k))
	code := e.apiCode("api")
	other.kid = "k1"
	st, out := e.token(withAssertion(codeForm("api", code), e.assertion(other, "api")), "", "")
	wantOAuthError(t, "assertion signed with another key", st, out, 401, "invalid_client")
	// The code was not consumed.
	st, out = e.token(withAssertion(codeForm("api", code), e.assertion(k, "api")), "", "")
	if st != 200 {
		t.Fatalf("code after a refused assertion: %d %v", st, out)
	}
}

// Spec: oauth-clients / Assertion from a secret client
func TestAssertionFromSecretClient(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	e := newEnvCfg(t, func(c *config.Config) {
		c.Clients[0].JWKS = jwksOf(k) // even with keys, web authenticates with its secret
	})
	st, out := e.token(withAssertion(clientCredentials(), e.assertion(k, "web")), "", "")
	wantOAuthError(t, "assertion from a secret client", st, out, 401, "invalid_client")
	// An assertion and a secret at once is refused too.
	st, out = e.token(withAssertion(clientCredentials(), e.assertion(k, "web")), "web", "web-secret")
	wantOAuthError(t, "assertion and secret", st, out, 401, "invalid_client")
	if st, _ := e.token(clientCredentials(), "web", "web-secret"); st != 200 {
		t.Fatalf("web with its secret: %d", st)
	}
}

// Spec: oauth-clients / Secret refused for a key client
func TestSecretRefusedForKeyClient(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	e := newEnvCfg(t, keyClient("api", k))
	for _, secret := range []string{"", "anything"} {
		st, out := e.token(clientCredentials(), "api", secret)
		wantOAuthError(t, "basic "+secret, st, out, 401, "invalid_client")
		st, out = e.token(with(clientCredentials(), "client_id", "api", "client_secret", secret), "", "")
		wantOAuthError(t, "body "+secret, st, out, 401, "invalid_client")
	}
	// The secret stored before the method was set does not help either.
	c, _ := e.srv.store.Client("api")
	c.Secret = "old-secret"
	if err := e.srv.store.PutClient(c, false); err != nil {
		t.Fatal(err)
	}
	st, out := e.token(clientCredentials(), "api", "old-secret")
	wantOAuthError(t, "stored secret", st, out, 401, "invalid_client")
}

// Spec: oauth-clients / Keys in the configuration
func TestKeysInConfiguration(t *testing.T) {
	t.Parallel()
	r, ec := rsaKey("k1"), ecKey("e1")
	e := newEnvCfg(t, keyClient("api", r, ec))
	for _, k := range []*clientKey{r, ec} {
		if st, out := e.token(withAssertion(clientCredentials(), e.assertion(k, "api")), "", ""); st != 200 {
			t.Fatalf("assertion signed with %s: %d %v", k.kid, st, out)
		}
	}
}

// Spec: oauth-clients / Accepted audiences
func TestAssertionAudiences(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	e := newEnvCfg(t, keyClient("api", k))
	for _, aud := range []any{e.ts.URL, e.ts.URL + "/token", []string{"http://other.test", e.ts.URL + "/token"}} {
		if st, out := e.token(withAssertion(clientCredentials(), e.assertion(k, "api", "aud", aud)), "", ""); st != 200 {
			t.Errorf("aud %v: %d %v", aud, st, out)
		}
	}
}

// Spec: oauth-clients / Rejected claims
func TestAssertionRejectedClaims(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	e := newEnvCfg(t, configs(keyClient("api", k), keyClient("api2", rsaKey("k2"))))
	now := time.Now()
	for _, c := range []struct {
		name string
		form url.Values
	}{
		{"aud userinfo", withAssertion(clientCredentials(), e.assertion(k, "api", "aud", e.ts.URL+"/userinfo"))},
		{"aud missing", withAssertion(clientCredentials(), e.assertion(k, "api", "aud", nil))},
		{"exp in the past", withAssertion(clientCredentials(), e.assertion(k, "api", "exp", now.Add(-2*time.Minute).Unix()))},
		{"exp two hours ahead", withAssertion(clientCredentials(), e.assertion(k, "api", "exp", now.Add(2*time.Hour).Unix()))},
		{"exp missing", withAssertion(clientCredentials(), e.assertion(k, "api", "exp", nil))},
		{"no jti", withAssertion(clientCredentials(), e.assertion(k, "api", "jti", nil))},
		{"nbf in the future", withAssertion(clientCredentials(), e.assertion(k, "api", "nbf", now.Add(10*time.Minute).Unix()))},
		{"sub not iss", withAssertion(clientCredentials(), e.assertion(k, "api", "sub", "api2"))},
		{"client_id names another client", with(withAssertion(clientCredentials(), e.assertion(k, "api")), "client_id", "api2")},
		{"wrong assertion type", with(withAssertion(clientCredentials(), e.assertion(k, "api")), "client_assertion_type", "urn:x")},
		{"no assertion", with(withAssertion(clientCredentials(), ""), "client_assertion", "")},
	} {
		st, out := e.token(c.form, "", "")
		wantOAuthError(t, c.name, st, out, 401, "invalid_client")
	}
	// A matching client_id parameter is fine.
	if st, out := e.token(with(withAssertion(clientCredentials(), e.assertion(k, "api")), "client_id", "api"), "", ""); st != 200 {
		t.Fatalf("matching client_id: %d %v", st, out)
	}
}

// Spec: oauth-clients / Assertion at introspection and revocation
func TestAssertionAtIntrospectionAndRevocation(t *testing.T) {
	t.Parallel()
	k := ecKey("e1")
	e := newEnvCfg(t, keyClient("api", k))
	// Spec changed: refresh tokens need offline_access, so this code asks
	// for it; keyClientQuery's default scope stays openid for the others.
	b, _ := e.signIn("alice", "alice-pass")
	code := b.code(with(keyClientQuery("api"), "scope", "openid offline_access"))
	st, tok := e.token(withAssertion(codeForm("api", code), e.assertion(k, "api")), "", "")
	rt, _ := tok["refresh_token"].(string)
	if st != 200 || rt == "" {
		t.Fatalf("tokens: %d %v", st, tok)
	}
	// Each endpoint accepts its own URL as audience.
	st, _, out := e.call("POST", "/introspect", withAssertion(url.Values{"token": {rt}}, e.assertion(k, "api", "aud", e.ts.URL+"/introspect")), nil)
	if st != 200 || out["active"] != true {
		t.Fatalf("introspect: %d %v", st, out)
	}
	st, _, _ = e.call("POST", "/revoke", withAssertion(url.Values{"token": {rt}}, e.assertion(k, "api")), nil)
	if st != 200 {
		t.Fatalf("revoke: %d", st)
	}
	st, out = e.token(withAssertion(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, e.assertion(k, "api")), "", "")
	wantOAuthError(t, "revoked refresh token", st, out, 400, "invalid_grant")
	// Without an assertion, both endpoints refuse the client.
	for _, p := range []string{"/introspect", "/revoke"} {
		st, _, out := e.call("POST", p, url.Values{"token": {rt}, "client_id": {"api"}}, nil)
		wantOAuthError(t, p+" without assertion", st, out, 401, "invalid_client")
	}
}

// Spec: oauth-clients / Key chosen by kid
func TestAssertionKeyChosenByKid(t *testing.T) {
	t.Parallel()
	k1, k2 := rsaKey("k1"), rsaKey("k2")
	e := newEnvCfg(t, keyClient("api", k1, k2))
	if st, out := e.token(withAssertion(clientCredentials(), e.assertion(k2, "api")), "", ""); st != 200 {
		t.Fatalf("signed by k2 with kid k2: %d %v", st, out)
	}
	mislabelled := k2.signJWT("RS256", map[string]any{"kid": "k1"}, e.assertionClaims("api"))
	st, out := e.token(withAssertion(clientCredentials(), mislabelled), "", "")
	wantOAuthError(t, "signed by k2 with kid k1", st, out, 401, "invalid_client")
}

// Spec: oauth-clients / Algorithm confusion
func TestAssertionAlgorithmConfusion(t *testing.T) {
	t.Parallel()
	k, attacker := rsaKey("k1"), rsaKey("attacker")
	e := newEnvCfg(t, keyClient("api", k))
	b64 := base64.RawURLEncoding
	claims, _ := json.Marshal(e.assertionClaims("api"))
	unsigned := b64.EncodeToString([]byte(`{"alg":"none"}`)) + "." + b64.EncodeToString(claims) + "."
	// HS256 keyed with the bytes of the RSA public key's JWK and modulus.
	hs := func(secret []byte) string {
		si := b64.EncodeToString([]byte(`{"alg":"HS256","kid":"k1"}`)) + "." + b64.EncodeToString(claims)
		m := hmac.New(sha256.New, secret)
		m.Write([]byte(si))
		return si + "." + b64.EncodeToString(m.Sum(nil))
	}
	jwkJSON, _ := json.Marshal(k.jwk())
	ec := ecKey("k1")
	withJWK := attacker.signJWT("RS256", map[string]any{"kid": nil, "jwk": attacker.jwk()}, e.assertionClaims("api"))
	for name, tok := range map[string]string{
		"alg none":            unsigned,
		"HS256 with the JWK":  hs(jwkJSON),
		"HS256 with n":        hs(k.rsa.N.Bytes()),
		"ES256 on an RSA key": ec.signJWT("ES256", nil, e.assertionClaims("api")),
		"embedded jwk":        withJWK,
	} {
		st, out := e.token(withAssertion(clientCredentials(), tok), "", "")
		wantOAuthError(t, name, st, out, 401, "invalid_client")
	}
}

// Spec: oauth-clients / Signature formats
func TestAssertionSignatureFormats(t *testing.T) {
	t.Parallel()
	ec, r := ecKey("e1"), rsaKey("k1")
	e := newEnvCfg(t, configs(keyClient("api", ec), keyClient("rsa", r)))
	for _, c := range []struct {
		name, tok string
		want      int
	}{
		{"ES256 r||s", ec.signJWT("ES256", nil, e.assertionClaims("api")), 200},
		{"ES256 DER", ec.signJWT("ES256-der", map[string]any{"alg": "ES256"}, e.assertionClaims("api")), 401},
		{"PS256 salt = hash", r.signJWT("PS256", nil, e.assertionClaims("rsa")), 200},
		{"PS256 longer salt", r.signJWT("PS256-maxsalt", map[string]any{"alg": "PS256"}, e.assertionClaims("rsa")), 401},
	} {
		st, out := e.token(withAssertion(clientCredentials(), c.tok), "", "")
		if st != c.want {
			t.Errorf("%s: %d %v, want %d", c.name, st, out, c.want)
		}
	}
}

// configs combines config changes.
func configs(fs ...func(*config.Config)) func(*config.Config) {
	return func(c *config.Config) {
		for _, f := range fs {
			f(c)
		}
	}
}

// ---- replay ----

// Spec: oauth-clients / Replayed assertion
// Spec: oauth-clients / New jti accepted
func TestAssertionReplay(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	e := newEnvCfg(t, keyClient("api", k))
	a := e.assertion(k, "api")
	if st, out := e.token(withAssertion(clientCredentials(), a), "", ""); st != 200 {
		t.Fatalf("first use: %d %v", st, out)
	}
	st, out := e.token(withAssertion(clientCredentials(), a), "", "")
	wantOAuthError(t, "replayed assertion", st, out, 401, "invalid_client")
	// Used at another endpoint, it is still a replay.
	st, _, out = e.call("POST", "/introspect", withAssertion(url.Values{"token": {"x"}}, a), nil)
	wantOAuthError(t, "replayed at introspection", st, out, 401, "invalid_client")
	// The same jti in a newly signed assertion is a replay too.
	jti := e.assertionClaims("api")["jti"]
	b := e.assertion(k, "api", "jti", jti)
	if st, _ := e.token(withAssertion(clientCredentials(), b), "", ""); st != 200 {
		t.Fatal("fresh jti refused")
	}
	st, out = e.token(withAssertion(clientCredentials(), e.assertion(k, "api", "jti", jti)), "", "")
	wantOAuthError(t, "same jti, new signature", st, out, 401, "invalid_client")
	if st, out := e.token(withAssertion(clientCredentials(), e.assertion(k, "api")), "", ""); st != 200 {
		t.Fatalf("new jti: %d %v", st, out)
	}
	// A request that fails after authentication still uses up the jti.
	c := e.assertion(k, "api")
	st, out = e.token(withAssertion(url.Values{"grant_type": {"authorization_code"}, "code": {"nope"}}, c), "", "")
	wantOAuthError(t, "bad code", st, out, 400, "invalid_grant")
	st, out = e.token(withAssertion(clientCredentials(), c), "", "")
	wantOAuthError(t, "replay after a failed request", st, out, 401, "invalid_client")
	// A forged assertion does not use up the client's jti.
	forged := rsaKey("attacker")
	forged.kid = "k1"
	d := e.assertionClaims("api")
	if st, _ := e.token(withAssertion(clientCredentials(), forged.signJWT("RS256", nil, d)), "", ""); st != 401 {
		t.Fatal("forged assertion accepted")
	}
	if st, out := e.token(withAssertion(clientCredentials(), k.signJWT("RS256", nil, d)), "", ""); st != 200 {
		t.Fatalf("jti burnt by a forged assertion: %d %v", st, out)
	}
}

// Spec: oauth-clients / Same jti from another client
func TestAssertionSameJTIOtherClient(t *testing.T) {
	t.Parallel()
	k1, k2 := rsaKey("k1"), rsaKey("k2")
	e := newEnvCfg(t, configs(keyClient("api", k1), keyClient("api2", k2)))
	if st, _ := e.token(withAssertion(clientCredentials(), e.assertion(k1, "api", "jti", "j1")), "", ""); st != 200 {
		t.Fatal("api with j1")
	}
	if st, out := e.token(withAssertion(clientCredentials(), e.assertion(k2, "api2", "jti", "j1")), "", ""); st != 200 {
		t.Fatalf("api2 with j1: %d %v", st, out)
	}
}

// /test/reset forgets used jtis, like every other cache.
func TestResetForgetsAssertions(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	e := newEnvCfg(t, configs(withAPI, keyClient("api", k)))
	a := e.assertion(k, "api")
	if st, _ := e.token(withAssertion(clientCredentials(), a), "", ""); st != 200 {
		t.Fatal("first use")
	}
	if st, body := e.testAPI("/test/reset", apiKey, ""); st != 204 {
		t.Fatalf("reset: %d %s", st, body)
	}
	if st, out := e.token(withAssertion(clientCredentials(), a), "", ""); st != 200 {
		t.Fatalf("after reset: %d %v", st, out)
	}
}

// ---- request objects ----

// requestClaims are the claims of a valid request object for the client's
// code flow; kv changes them (a nil value removes the claim).
func (e *env) requestClaims(clientID string, kv ...any) map[string]any {
	c := map[string]any{"iss": clientID, "client_id": clientID, "aud": e.ts.URL, "exp": time.Now().Add(5 * time.Minute).Unix(),
		"response_type": "code", "redirect_uri": "http://" + clientID + ".test/cb", "scope": "openid", "state": "in", "nonce": "n1"}
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == nil {
			delete(c, kv[i].(string))
		} else {
			c[kv[i].(string)] = kv[i+1]
		}
	}
	return c
}

func (e *env) requestObject(k *clientKey, clientID string, kv ...any) string {
	return k.signJWT(k.alg(), map[string]any{"typ": "oauth-authz-req+jwt"}, e.requestClaims(clientID, kv...))
}

// Spec: oauth-clients / Request object used
func TestRequestObjectUsed(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	e := newEnvCfg(t, keyClient("api", k))
	b := e.browser()
	res, body := b.follow(b.get("/authorize?" + url.Values{"client_id": {"api"}, "request": {e.requestObject(k, "api")}}.Encode()))
	if res.StatusCode != 200 || !strings.Contains(body, `name="flow"`) {
		t.Fatalf("expected the sign-in page: %d\n%s", res.StatusCode, body)
	}
	res, _ = b.follow(b.password(body, "alice", "alice-pass"))
	cb := callbackParams(t, res)
	if !strings.HasPrefix(res.Header.Get("Location"), "http://api.test/cb?") || cb.Get("code") == "" || cb.Get("state") != "in" {
		t.Fatalf("callback %s", res.Header.Get("Location"))
	}
	st, tok := e.token(withAssertion(codeForm("api", cb.Get("code")), e.assertion(k, "api")), "", "")
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	if c := e.idClaims(tok["id_token"].(string)); c["nonce"] != "n1" {
		t.Fatalf("id token nonce %v", c["nonce"])
	}
}

// Spec: oauth-clients / Outer parameters ignored (request object)
func TestRequestObjectOuterParametersIgnored(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	e := newEnvCfg(t, keyClient("api", k))
	b, _ := e.signIn("alice", "alice-pass")
	q := with(keyClientQuery("api"), "state", "out", "scope", "openid email", "nonce", "outer", "request", e.requestObject(k, "api"))
	res, _ := b.follow(b.get("/authorize?" + q.Encode()))
	cb := callbackParams(t, res)
	if cb.Get("state") != "in" || cb.Get("code") == "" {
		t.Fatalf("callback %v", cb)
	}
	st, tok := e.token(withAssertion(codeForm("api", cb.Get("code")), e.assertion(k, "api")), "", "")
	if st != 200 || tok["scope"] != "openid" {
		t.Fatalf("token: %d %v", st, tok)
	}
	if c := e.idClaims(tok["id_token"].(string)); c["nonce"] != "n1" || c["email"] != nil {
		t.Fatalf("id token %v", c)
	}
}

// wantObjectRefused checks that an authorization request went straight back
// to the client's registered URI with the error and no code.
func wantObjectRefused(t *testing.T, what string, res *http.Response, uri, code string) {
	t.Helper()
	loc := res.Header.Get("Location")
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, uri+"?") {
		t.Fatalf("%s: %d to %q, want a redirect to %s", what, res.StatusCode, loc, uri)
	}
	cb := callbackParams(t, res)
	if cb.Get("error") != code || cb.Get("code") != "" {
		t.Fatalf("%s: callback %v, want error %s", what, cb, code)
	}
}

// Spec: oauth-clients / Invalid request objects
func TestInvalidRequestObjects(t *testing.T) {
	t.Parallel()
	k, other := rsaKey("k1"), rsaKey("other")
	e := newEnvCfg(t, keyClient("api", k))
	other.kid = "k1"
	b64 := base64.RawURLEncoding
	claims, _ := json.Marshal(e.requestClaims("api"))
	for name, obj := range map[string]string{
		"another key":    e.requestObject(other, "api"),
		"alg none":       b64.EncodeToString([]byte(`{"alg":"none"}`)) + "." + b64.EncodeToString(claims) + ".",
		"another issuer": e.requestObject(k, "api", "aud", "http://other-idp.test"),
		"no aud":         e.requestObject(k, "api", "aud", nil),
		"expired":        e.requestObject(k, "api", "exp", time.Now().Add(-time.Hour).Unix()),
		"not yet valid":  e.requestObject(k, "api", "nbf", time.Now().Add(time.Hour).Unix()),
		"client_id web":  e.requestObject(k, "api", "client_id", "web"),
		"iss web":        e.requestObject(k, "api", "iss", "web"),
		"request_uri":    e.requestObject(k, "api", "request_uri", "urn:x"),
		"nested request": e.requestObject(k, "api", "request", "eyJ"),
		"encrypted":      "eyJhbGciOiJSU0EtT0FFUCJ9.a.b.c.d",
		"not a JWT":      "garbage",
	} {
		// A fresh browser: no sign-in page may be shown first.
		b := e.browser()
		res, _ := b.get("/authorize?" + url.Values{"client_id": {"api"}, "request": {obj}}.Encode())
		wantObjectRefused(t, name, res, "http://api.test/cb", "invalid_request_object")
	}
}

// Spec: oauth-clients / Client without keys
func TestRequestObjectClientWithoutKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	obj := rsaKey("k1").signJWT("RS256", nil, e.requestClaims("web", "redirect_uri", "http://app.test/cb"))
	res, _ := e.browser().get("/authorize?" + url.Values{"client_id": {"web"}, "request": {obj}}.Encode())
	wantObjectRefused(t, "client without keys", res, "http://app.test/cb", "invalid_request_object")
}

// Spec: oauth-clients / Redirect URI only inside a failing object
func TestRequestObjectRedirectOnlyInside(t *testing.T) {
	t.Parallel()
	other := rsaKey("other")
	e := newEnvCfg(t, configs(keyClient("api", rsaKey("k1")), func(c *config.Config) {
		c.Clients[len(c.Clients)-1].RedirectURIs = []string{"http://api.test/cb", "http://api.test/cb2"}
	}))
	other.kid = "k1"
	res, body := e.browser().get("/authorize?" + url.Values{"client_id": {"api"}, "request": {e.requestObject(other, "api")}}.Encode())
	wantStatus(t, "redirect URI only inside", res, body, 400, "Invalid redirect_uri")
	if res.Header.Get("Location") != "" {
		t.Fatal("redirected")
	}
}

// Spec: oauth-clients / Redirect URI only inside a valid object
func TestRequestObjectRedirectOnlyInsideValid(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	e := newEnvCfg(t, configs(keyClient("api", k), func(c *config.Config) {
		c.Clients[len(c.Clients)-1].RedirectURIs = []string{"http://api.test/cb", "http://api.test/cb2"}
	}))
	b := e.browser()
	obj := e.requestObject(k, "api", "redirect_uri", "http://api.test/cb2")
	res, body := b.follow(b.get("/authorize?" + url.Values{"client_id": {"api"}, "request": {obj}}.Encode()))
	if res.StatusCode != 200 || !strings.Contains(body, `name="flow"`) {
		t.Fatalf("expected the sign-in page: %d\n%s", res.StatusCode, body)
	}
	res, _ = b.follow(b.password(body, "alice", "alice-pass"))
	if cb := callbackParams(t, res); !strings.HasPrefix(res.Header.Get("Location"), "http://api.test/cb2?") || cb.Get("code") == "" {
		t.Fatalf("callback %s", res.Header.Get("Location"))
	}
}

// requireObjects makes the client api require signed request objects.
func requireObjects(c *config.Config) {
	for i := range c.Clients {
		if c.Clients[i].ClientID == "api" {
			c.Clients[i].RequireSignedRequestObject = true
		}
	}
}

// Spec: oauth-clients / Required and sent
// Spec: oauth-clients / Required and missing
func TestRequireSignedRequestObject(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	e := newEnvCfg(t, configs(keyClient("api", k), requireObjects))
	res, _ := e.browser().get("/authorize?" + keyClientQuery("api").Encode())
	wantObjectRefused(t, "plain request", res, "http://api.test/cb", "invalid_request")
	b, _ := e.signIn("alice", "alice-pass")
	res, _ = b.follow(b.get("/authorize?" + url.Values{"client_id": {"api"}, "request": {e.requestObject(k, "api")}}.Encode()))
	if cb := callbackParams(t, res); cb.Get("code") == "" {
		t.Fatalf("with a request object: %v", cb)
	}
}

// Spec: oidc / Request object
func TestRequestURINotFetched(t *testing.T) {
	t.Parallel()
	var called atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called.Store(true) }))
	defer target.Close()
	k := rsaKey("k1")
	e := newEnvCfg(t, keyClient("api", k))
	for _, q := range []url.Values{
		with(webQuery, "request_uri", target.URL+"/req"),
		{"client_id": {"api"}, "request_uri": {target.URL + "/req"}},
		with(keyClientQuery("api"), "request_uri", "urn:ietf:params:oauth:request_uri:abc"),
	} {
		res, _ := e.browser().get("/authorize?" + q.Encode())
		wantObjectRefused(t, "request_uri "+q.Get("request_uri"), res, "http://"+map[string]string{"web": "app", "api": "api"}[q.Get("client_id")]+".test/cb", "invalid_request_uri")
	}
	if called.Load() {
		t.Fatal("the request_uri was fetched")
	}
}

// ---- discovery, admin UI, registration ----

// Spec: oauth-clients / Discovery lists the method
// Spec: oauth-clients / Discovery lists the algorithms
func TestDiscoveryListsClientKeyAlgorithms(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	d := e.discovery("/.well-known/openid-configuration")
	// HS256 is for client_secret_jwt assertions only, never request objects.
	if got := mustJSON(d["token_endpoint_auth_signing_alg_values_supported"]); got != `["RS256","PS256","ES256","RS384","RS512","ES384","EdDSA","HS256"]` {
		t.Errorf("token_endpoint_auth_signing_alg_values_supported = %s", got)
	}
	if got := mustJSON(d["request_object_signing_alg_values_supported"]); got != `["RS256","PS256","ES256","RS384","RS512","ES384","EdDSA"]` {
		t.Errorf("request_object_signing_alg_values_supported = %s", got)
	}
	if got := mustJSON(d["token_endpoint_auth_methods_supported"]); got != `["client_secret_basic","client_secret_post","none","private_key_jwt","client_secret_jwt"]` {
		t.Errorf("token_endpoint_auth_methods_supported = %s", got)
	}
}

// Spec: oauth-clients / Keys set in the admin UI
func TestAdminClientKeys(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	form := func(kv ...string) url.Values {
		return with(url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "mfa": {"optional"}}, kv...)
	}
	res, _ := a.post("/admin/clients/web", form("jwks", string(jwksOf(k)), "require_signed_request_object", "on"))
	wantRedirect(t, "valid keys", res, "/admin/clients/web?msg=saved")
	c, _ := e.srv.store.Client("web")
	if !strings.Contains(string(c.JWKS), `"kid":"k1"`) || !c.RequireSignedRequestObject || c.Secret != "web-secret" || c.AuthMethod != "" {
		t.Fatalf("saved client %+v", c)
	}
	_, body := a.get("/admin/clients/web")
	if !strings.Contains(body, `name="require_signed_request_object" checked`) || !strings.Contains(body, `&#34;kid&#34;: &#34;k1&#34;`) {
		t.Fatalf("client page does not show the keys:\n%s", body)
	}
	private := `{"keys":[{"kty":"RSA","kid":"p","n":"` + k.jwk()["n"].(string) + `","e":"AQAB","d":"AQAB"}]}`
	res, body = a.post("/admin/clients/web", form("jwks", private))
	wantStatus(t, "private key", res, body, 400, "private key part d")
	if c2, _ := e.srv.store.Client("web"); string(c2.JWKS) != string(c.JWKS) || !c2.RequireSignedRequestObject {
		t.Fatalf("invalid keys saved: %+v", c2)
	}
	// Removing the keys is fine for a secret client.
	res, _ = a.post("/admin/clients/web", form("jwks", " "))
	wantRedirect(t, "no keys", res, "/admin/clients/web?msg=saved")
	if c, _ := e.srv.store.Client("web"); len(c.JWKS) != 0 {
		t.Fatalf("keys kept: %s", c.JWKS)
	}
}

// Spec: oauth-clients / Key client created in the admin UI
func TestAdminKeyClient(t *testing.T) {
	t.Parallel()
	k := ecKey("e1")
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	form := func(kv ...string) url.Values {
		return with(url.Values{"csrf": {csrf}, "redirect_uris": {"http://api.test/cb"}, "mfa": {"optional"}}, kv...)
	}
	// The type needs keys.
	res, body := a.post("/admin/clients/new", form("client_id", "api", "type", "private_key_jwt"))
	wantStatus(t, "no keys", res, body, 400, "public key")
	res, _ = a.post("/admin/clients/new", form("client_id", "api", "type", "private_key_jwt", "jwks", string(jwksOf(k))))
	wantRedirect(t, "create", res, "/admin/clients/api?msg=created")
	c, err := e.srv.store.Client("api")
	if err != nil || c.Secret != "" || c.Public || c.AuthMethod != config.AuthPrivateKeyJWT {
		t.Fatalf("created %+v %v", c, err)
	}
	if st, out := e.token(withAssertion(clientCredentials(), e.assertion(k, "api")), "", ""); st != 200 {
		t.Fatalf("client credentials with an assertion: %d %v", st, out)
	}
	_, body = a.get("/admin/clients/api")
	if !strings.Contains(body, `value="private_key_jwt" selected`) || strings.Contains(body, "Rotate secret") {
		t.Fatalf("client page:\n%s", body)
	}
	res, _ = a.post("/admin/clients/api/rotate", url.Values{"csrf": {csrf}})
	if res.StatusCode != 400 {
		t.Fatalf("rotating the secret of a key client: %d", res.StatusCode)
	}
	// Switching back to a confidential client generates a secret.
	res, _ = a.post("/admin/clients/api", form("type", "confidential", "jwks", string(jwksOf(k))))
	wantRedirect(t, "to confidential", res, "/admin/clients/api?msg=saved")
	if c, _ := e.srv.store.Client("api"); c.Secret == "" || c.AuthMethod != "" || c.Public {
		t.Fatalf("switched back %+v", c)
	}
	// And to a key client again drops it.
	res, _ = a.post("/admin/clients/api", form("type", "private_key_jwt", "jwks", string(jwksOf(k))))
	wantRedirect(t, "to key client", res, "/admin/clients/api?msg=saved")
	if c, _ := e.srv.store.Client("api"); c.Secret != "" || c.AuthMethod != config.AuthPrivateKeyJWT {
		t.Fatalf("switched to key client %+v", c)
	}
	res, _ = a.post("/admin/clients/api", form("type", "public"))
	wantRedirect(t, "to public", res, "/admin/clients/api?msg=saved")
	if c, _ := e.srv.store.Client("api"); c.Secret != "" || c.AuthMethod != "" || !c.Public {
		t.Fatalf("switched to public %+v", c)
	}
}

// Spec: oauth-clients / Key client registered
func TestRegisterKeyClient(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	e := newEnvCfg(t, withRegistration)
	md, _ := json.Marshal(map[string]any{"redirect_uris": []string{"http://app.test/cb"}, "jwks": json.RawMessage(jwksOf(k)),
		"token_endpoint_auth_method": "private_key_jwt", "grant_types": []string{"client_credentials"}, "require_signed_request_object": true})
	st, out := e.regCall("POST", "/register", "", string(md))
	if st != 201 || out["client_secret"] != nil || out["token_endpoint_auth_method"] != "private_key_jwt" ||
		out["require_signed_request_object"] != true || !strings.Contains(mustJSON(out["jwks"]), `"kid":"k1"`) {
		t.Fatalf("register: %d %v", st, out)
	}
	id := out["client_id"].(string)
	if st, tok := e.token(withAssertion(clientCredentials(), e.assertion(k, id)), "", ""); st != 200 {
		t.Fatalf("token with an assertion: %d %v", st, tok)
	}
	// Reads return the keys too.
	st, read := e.regCall("GET", out["registration_client_uri"].(string), out["registration_access_token"].(string), "")
	if st != 200 || mustJSON(read["jwks"]) != mustJSON(out["jwks"]) || read["client_secret"] != nil {
		t.Fatalf("read: %d %v", st, read)
	}
}

// Spec: oauth-clients / Unsupported key metadata
func TestRegisterUnsupportedKeyMetadata(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	e := newEnvCfg(t, withRegistration)
	n := len(e.srv.store.Clients())
	private := map[string]any{"keys": []any{with2(k.jwk(), "d", "AQAB")}}
	for name, md := range map[string]map[string]any{
		"jwks and jwks_uri":            {"jwks": json.RawMessage(jwksOf(k)), "jwks_uri": "http://app.test/jwks", "token_endpoint_auth_method": "private_key_jwt"},
		"ftp jwks_uri":                 {"jwks_uri": "ftp://app.test/jwks", "token_endpoint_auth_method": "private_key_jwt"},
		"jwks_uri with user info":      {"jwks_uri": "http://user@app.test/jwks", "token_endpoint_auth_method": "private_key_jwt"},
		"private key":                  {"jwks": private},
		"private_key_jwt without jwks": {"token_endpoint_auth_method": "private_key_jwt"},
		"tls_client_auth":              {"token_endpoint_auth_method": "tls_client_auth"},
	} {
		md["redirect_uris"] = []string{"http://app.test/cb"}
		b, _ := json.Marshal(md)
		st, out := e.regCall("POST", "/register", "", string(b))
		wantOAuthError(t, name, st, out, 400, "invalid_client_metadata")
	}
	if len(e.srv.store.Clients()) != n {
		t.Fatal("a client was created")
	}
}

func with2(m map[string]any, k string, v any) map[string]any {
	out := map[string]any{}
	for a, b := range m {
		out[a] = b
	}
	out[k] = v
	return out
}

// Every endpoint that authenticates clients accepts an assertion with its
// own URL as audience: the device authorization endpoint too.
func TestAssertionAtDeviceAuthorization(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	e := newEnvCfg(t, configs(withDevice, keyClient("api", k)))
	st, out := e.tokenAt("/device_authorization", withAssertion(url.Values{"scope": {"openid"}},
		e.assertion(k, "api", "aud", e.ts.URL+"/device_authorization")), "", "")
	if st != 200 || out["device_code"] == nil {
		t.Fatalf("device authorization with an assertion: %d %v", st, out)
	}
	st, out = e.tokenAt("/device_authorization", url.Values{"client_id": {"api"}, "client_secret": {"x"}}, "", "")
	wantOAuthError(t, "secret for a key client", st, out, 401, "invalid_client")
}
