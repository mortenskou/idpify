package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustSignerAlg(t *testing.T, alg string, key crypto.Signer) *Signer {
	t.Helper()
	s, err := NewSignerAlg(alg, key)
	if err != nil {
		t.Fatalf("%s: %v", alg, err)
	}
	return s
}

func jwkString(t *testing.T, m map[string]any, name string) []byte {
	t.Helper()
	v, _ := m[name].(string)
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || v == "" {
		t.Fatalf("JWK member %s = %q", name, v)
	}
	return b
}

// The first failing test of the change: an ES256 signature from Sign is the
// raw 64-byte r||s and verifies with crypto/ecdsa under the JWK's x and y.
func TestES256SignatureVerifiesFromJWK(t *testing.T) {
	s := mustSignerAlg(t, "ES256", newECKey(t))
	// Sign until r or s has a leading zero byte too, so the padding to 32
	// bytes is exercised.
	padded := false
	for i := 0; i < 2000 && (i < 20 || !padded); i++ {
		tok, err := s.Sign(map[string]any{"sub": "x", "i": i}, "JWT")
		if err != nil {
			t.Fatal(err)
		}
		if h := headerOf(t, tok); h["alg"] != "ES256" || h["kid"] != s.KID {
			t.Fatalf("header %v", h)
		}
		jwk := s.JWK()
		x, y := jwkString(t, jwk, "x"), jwkString(t, jwk, "y")
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		p := strings.Split(tok, ".")
		sig, _ := base64.RawURLEncoding.DecodeString(p[2])
		if len(sig) != 64 {
			t.Fatalf("signature of %d bytes, want 64", len(sig))
		}
		if sig[0] == 0 || sig[32] == 0 {
			padded = true
		}
		sum := sha256.Sum256([]byte(p[0] + "." + p[1]))
		if !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			t.Fatalf("token %d does not verify", i)
		}
	}
	if !padded {
		t.Fatal("no signature with a leading zero byte in r or s")
	}
}

func TestPS256SignatureVerifiesWithPSS(t *testing.T) {
	key := newRSAKey(t)
	s := mustSignerAlg(t, "PS256", key)
	tok, err := s.Sign(map[string]any{"sub": "x"}, "at+jwt")
	if err != nil {
		t.Fatal(err)
	}
	if h := headerOf(t, tok); h["alg"] != "PS256" || h["kid"] != s.KID || h["typ"] != "at+jwt" {
		t.Fatalf("header %v", h)
	}
	p := strings.Split(tok, ".")
	sig, _ := base64.RawURLEncoding.DecodeString(p[2])
	sum := sha256.Sum256([]byte(p[0] + "." + p[1]))
	if err := rsa.VerifyPSS(&key.PublicKey, crypto.SHA256, sum[:], sig, &rsa.PSSOptions{SaltLength: 32}); err != nil {
		t.Fatalf("PSS with salt 32: %v", err)
	}
	if rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig) == nil {
		t.Fatal("PS256 token verifies as PKCS#1 v1.5")
	}
}

func TestJWKMembersPerKeyType(t *testing.T) {
	ec := mustSignerAlg(t, "ES256", newECKey(t))
	jwk := ec.JWK()
	for name, want := range map[string]string{"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": ec.KID} {
		if jwk[name] != want {
			t.Errorf("EC JWK %s = %v, want %s", name, jwk[name], want)
		}
	}
	if len(jwkString(t, jwk, "x")) != 32 || len(jwkString(t, jwk, "y")) != 32 {
		t.Error("EC coordinates are not 32 bytes")
	}
	for _, name := range []string{"d", "n", "e"} {
		if _, ok := jwk[name]; ok {
			t.Errorf("EC JWK has %s", name)
		}
	}
	ps := mustSignerAlg(t, "PS256", newRSAKey(t))
	jwk = ps.JWK()
	for name, want := range map[string]string{"kty": "RSA", "alg": "PS256", "use": "sig", "kid": ps.KID} {
		if jwk[name] != want {
			t.Errorf("RSA JWK %s = %v, want %s", name, jwk[name], want)
		}
	}
	jwkString(t, jwk, "n")
	jwkString(t, jwk, "e")
	for _, name := range []string{"d", "p", "q", "crv", "x", "y"} {
		if _, ok := jwk[name]; ok {
			t.Errorf("RSA JWK has %s", name)
		}
	}
}

// fixedRSAKey is a key fixed in the test (made with openssl genpkey), so its kid can be compared with
// the value the RS256 signer has always derived.
const fixedRSAKey = `-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQC0WALZtQoNdSN7
g+MOti4wIr6WdKFXwJX2oZsT6FWMJxmvJPom52Xnh25nZGp0hsRzW8sSUyvALNj6
l+yP0jyB/2PY7o5sEpcJZeGzVE08nxZtIktfSCKc9Nr09Y2QhDCV3qyXXpjUe4LG
bMz9N9pIuha0TBK2jCLGpwrzSaGnjJn3Z7Wo+Zl0uoS7pNI1ioEXqj64hV0lmcnz
++4Va43fIFSQX8nfrsUZFSZWMemTrcGRtL9dopatOY8SmKnAvXCVymDF5OzMdI9/
wf8aldxewwZbLY/buuySkkl8ia0WDy5yFrELCo5UrMbGu4/JCGpdJkCoPTq+hNEB
yXyIdL1xAgMBAAECggEAG1u2ovw52CzLAzPQwCyW+SpsKzrqNvu6RD3j3rNCNw6/
cLh1Um2MIgGDmB+9novLRYzJU7BWVML475sYggDsuPPbW89kv7RaQUy5XpENXoLr
zgaD1KKGzbS/eqW9ogzLqhCrshLhsGpEPoHG3ysX7Cx+wT9BH3xG0kgI+ztSUK5c
ZIy/vn/eG4ROnzpulXITKvLZEHbdhE1jfWsU5+JpzWvr8vBYfTYnoRk9gmP4Mo41
kkUcPnlbmpy6w2HekY7Afo9KvLoI3Y3/00IGxK9clZ/c2CyzX7F032XytjEysIEo
Bjq48V7Kt3bEKZt8wwUwaGWZvmw7sd2npDAatTm3+QKBgQDkc0t0/uUueqdWJ3lu
q+9/i6P6pCVdRtrylyq9FhOTRZhGe/9cnZPMfRGfcu5uNLixqPy0IFDsFFz6aUcR
nkO19XBMgr4WoRmYzPkQy6v3IkzDhog07LRIFa/7MwdbJW3yj6uf4N1pA2P7juBW
VG5l7oDxL64yJZk1HaqWME1TwwKBgQDKF5K+Vy1Gr6YNeiKwvLoLQP2P9HKXTDVY
WJRc89NTis9Ya+q3K5V3AaZZoUF1VQHu/TKmKIYXDdurePH2ZFwdrRPaYJbOJWkk
SzmOz7Vito3IrL8DYDLdhsAoyuBIUT7Oaf68MIR8PaAKzzhTFriE7p6p2bzC6sS9
eOgvYwJauwKBgGc6qggt/gWoquDFaZvW2Zw6z1g8wB2MHPet00QqK6JKumpvMY76
LYUjpsj0OEVYUXUGNVp3l9l1wiXtWI3fhB0+0QXhtl+nYFepl4o9XnGH8EQSEI5J
v5UrJ6BNCK/pE+udfCH8jFAdlhpgD4MzF8e7pExYDVDfqIFV7HV9UhPdAoGACehf
9F73xEhmPrDnNHz8LgMQq1cTqyE8WEl3dJsrmCPtCGu6BSLo3/2/txM1z1fMkXfu
XMEN2eF/DIgQbMD81yOeHo2vtwmUfwgFGWBLhzxl9Rmq/7JerAeoMhfIKSN6jcoa
iAVk6WZoCz+fhktN3o6ITtFy9Kdn39Ymo/QZsHMCgYB/YLc/z6759BoFq47bR4o1
4cCginap8eMcSteVGwWUj4NpuZHJKYA7pC3HhZlMGFsrMBcjLsC2Qu4ZZSAeXDu8
5nd3UF1smvh3IjsoOp0RL3T4+AHi7GP8ciID0f3VrdbeB2pWzyl+h1PeIVp6ZjEI
FYvv/vF+7HcBfYcESvEjSQ==
-----END PRIVATE KEY-----
`

func TestRS256KIDUnchanged(t *testing.T) {
	blk, _ := pem.Decode([]byte(fixedRSAKey))
	if blk == nil {
		t.Fatal("no PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key := parsed.(*rsa.PrivateKey)
	old, err := NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	s := mustSignerAlg(t, "RS256", key)
	// The first 12 bytes of the SHA-256 of the DER public key, computed
	// with openssl and Python (pkey -pubout -outform DER, hashlib.sha256).
	const want = "z26mgEUMrfgvUmp6"
	if s.KID != want || old.KID != want {
		t.Fatalf("kid %s / %s, want %s", s.KID, old.KID, want)
	}
	if s.JWK()["alg"] != "RS256" || old.JWK()["alg"] != "RS256" {
		t.Fatal("RS256 JWK alg")
	}
}

func TestNewSignerAlgKeyType(t *testing.T) {
	rk, ek := newRSAKey(t), newECKey(t)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	for _, c := range []struct {
		alg string
		key crypto.Signer
	}{{"ES256", rk}, {"ES256", p384}, {"PS256", ek}, {"RS256", ek}, {"PS256", small}, {"HS256", rk}, {"none", rk}, {"ES512", p384}} {
		if _, err := NewSignerAlg(c.alg, c.key); err == nil {
			t.Errorf("%s with %T accepted", c.alg, c.key)
		}
	}
}

// threeAlgSet is a key set with RS256, PS256 and ES256, each rotated once
// when rotated is true.
func threeAlgSet(t *testing.T, rotated bool) KeySet {
	t.Helper()
	pair := func(alg string, gen func() crypto.Signer) Pair {
		p := Pair{Current: mustSignerAlg(t, alg, gen())}
		if rotated {
			p.Previous = []*Signer{mustSignerAlg(t, alg, gen())}
		}
		return p
	}
	rsaGen := func() crypto.Signer { return newRSAKey(t) }
	ecGen := func() crypto.Signer { return newECKey(t) }
	rs := pair(RS256, rsaGen)
	return KeySet{Current: rs.Current, Previous: rs.Previous, Others: map[string]Pair{PS256: pair(PS256, rsaGen), ES256: pair(ES256, ecGen)}}
}

func TestKeySetSignByAlg(t *testing.T) {
	ks := threeAlgSet(t, false)
	for _, alg := range []string{RS256, PS256, ES256} {
		tok, err := ks.SignAlg(alg, map[string]any{"sub": alg}, "JWT")
		if err != nil {
			t.Fatal(err)
		}
		p, _ := ks.Pair(alg)
		if h := headerOf(t, tok); h["alg"] != alg || h["kid"] != p.Current.KID {
			t.Errorf("%s: header %v", alg, h)
		}
		if h, c, err := ks.Verify(tok); err != nil || c["sub"] != alg || h.Alg != alg {
			t.Errorf("%s: verify %v %v", alg, c, err)
		}
	}
	// Sign without an algorithm is RS256, as always.
	if tok, _ := ks.Current.Sign(map[string]any{}, "JWT"); headerOf(t, tok)["alg"] != RS256 {
		t.Error("the current key does not sign RS256")
	}
	if _, err := (KeySet{Current: ks.Current}).SignAlg(ES256, map[string]any{}, "JWT"); err == nil {
		t.Error("signed ES256 without an ES256 key")
	}
	tok, err := ks.SignAlgWithKID(ES256, map[string]any{}, "JWT", "nope")
	if err != nil || headerOf(t, tok)["kid"] != "nope" || headerOf(t, tok)["alg"] != ES256 {
		t.Fatalf("SignAlgWithKID: %v %v", headerOf(t, tok), err)
	}
	if _, _, err := ks.Verify(tok); err == nil {
		t.Error("unpublished kid accepted")
	}
}

func TestKeySetSignersOrderAndJWKS(t *testing.T) {
	ks := threeAlgSet(t, true)
	var want []string
	three := []string{RS256, PS256, ES256} // the set's algorithms, in publishing order
	for _, alg := range three {
		p, _ := ks.Pair(alg)
		want = append(want, p.Current.KID)
	}
	for _, alg := range three {
		p, _ := ks.Pair(alg)
		want = append(want, p.Previous[0].KID)
	}
	var got []string
	for _, s := range ks.Signers() {
		got = append(got, s.KID)
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("signers %v, want %v", got, want)
	}
	keys := ks.JWKS()["keys"].([]any)
	if len(keys) != 6 {
		t.Fatalf("%d keys", len(keys))
	}
	for i, k := range keys {
		m := k.(map[string]any)
		if m["kid"] != want[i] || m["alg"] != Algs[i%3] {
			t.Errorf("key %d: %v", i, m)
		}
	}
	if got := ks.Enabled(); strings.Join(got, ",") != "RS256,PS256,ES256" {
		t.Errorf("Enabled %v", got)
	}
	if got := (KeySet{Current: ks.Current, Others: map[string]Pair{ES256: ks.Others[ES256]}}).Enabled(); strings.Join(got, ",") != "RS256,ES256" {
		t.Errorf("Enabled %v", got)
	}
}

// Spec: signing-keys / Algorithm that does not match the key
// (the key set's part; the end-to-end test is in internal/server)
func TestKeySetVerifyRefusesAlgConfusion(t *testing.T) {
	ks := threeAlgSet(t, false)
	rs := ks.Current
	claims := map[string]any{"sub": "x"}
	enc := base64.RawURLEncoding
	body := enc.EncodeToString([]byte(`{"sub":"x"}`))
	hmacTok := func(kid string) string {
		h := enc.EncodeToString([]byte(`{"alg":"HS256","kid":"` + kid + `","typ":"JWT"}`))
		return h + "." + body + "." + enc.EncodeToString(make([]byte, 32))
	}
	// A valid PSS signature by the RS256 key under that key's kid.
	psByRS, _ := (&Signer{Key: rs.Key, Alg: PS256, KID: rs.KID}).Sign(claims, "JWT")
	// A valid RS256 signature by the PS256 key under its kid.
	psKey := ks.Others[PS256].Current
	rsByPS, _ := (&Signer{Key: psKey.Key, Alg: RS256, KID: psKey.KID}).Sign(claims, "JWT")
	// The same without kids.
	psByRSNoKID, _ := (&Signer{Key: rs.Key, Alg: PS256}).Sign(claims, "JWT")
	// An RS256 header on an ES256 key's kid.
	esKey := ks.Others[ES256].Current
	rsOnES, _ := (&Signer{Key: rs.Key, Alg: RS256, KID: esKey.KID}).Sign(claims, "JWT")
	for name, tok := range map[string]string{
		"none":                          enc.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + body + ".",
		"none with kid":                 enc.EncodeToString([]byte(`{"alg":"none","kid":"`+rs.KID+`"}`)) + "." + body + ".",
		"HS256 with the RS256 kid":      hmacTok(rs.KID),
		"HS256 without kid":             hmacTok(""),
		"PS256 by the RS256 key":        psByRS,
		"RS256 by the PS256 key":        rsByPS,
		"PS256 by the RS256 key no kid": psByRSNoKID,
		"RS256 header on the ES256 kid": rsOnES,
	} {
		if _, _, err := ks.Verify(tok); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestWriteAlgCrossCheck writes a JWKS with a current and a previous key of
// every algorithm and tokens signed with each to $JWT_ALG_OUT, for
// tools/crosscheck, which verifies them with Python's cryptography. ES256
// and ES384 tokens are signed until one has a leading zero byte in r or s,
// so the padding is checked too.
func TestWriteAlgCrossCheck(t *testing.T) {
	dir := os.Getenv("JWT_ALG_OUT")
	if dir == "" {
		t.Skip("JWT_ALG_OUT not set")
	}
	ks := threeAlgSet(t, true)
	for _, alg := range []string{RS384, RS512, ES384, EdDSA} {
		gen := func() crypto.Signer {
			switch alg {
			case ES384:
				return newP384Key(t)
			case EdDSA:
				return newEdKey(t)
			}
			return newRSAKey(t)
		}
		ks.Others[alg] = Pair{Current: mustSignerAlg(t, alg, gen()), Previous: []*Signer{mustSignerAlg(t, alg, gen())}}
	}
	type tok struct {
		Alg, Token string
		Padded     bool `json:"padded"`
	}
	var toks []tok
	for _, alg := range Algs {
		p, _ := ks.Pair(alg)
		for _, s := range []*Signer{p.Current, p.Previous[0]} {
			tk, err := s.Sign(map[string]any{"sub": "alice", "alg": alg}, "JWT")
			if err != nil {
				t.Fatal(err)
			}
			toks = append(toks, tok{Alg: alg, Token: tk})
		}
	}
	for _, c := range []struct {
		alg  string
		size int
	}{{ES256, 32}, {ES384, 48}} {
		for i := 0; ; i++ {
			tk, err := ks.SignAlg(c.alg, map[string]any{"sub": "alice", "i": i}, "at+jwt")
			if err != nil {
				t.Fatal(err)
			}
			sig, _ := base64.RawURLEncoding.DecodeString(strings.Split(tk, ".")[2])
			if sig[0] == 0 || sig[c.size] == 0 {
				toks = append(toks, tok{Alg: c.alg, Token: tk, Padded: true})
				break
			}
			if i > 5000 {
				t.Fatalf("no padded %s signature", c.alg)
			}
		}
	}
	write := func(name string, v any) {
		b, _ := json.MarshalIndent(v, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("jwks.json", ks.JWKS())
	write("tokens.json", toks)
}
