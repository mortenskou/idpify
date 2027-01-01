package jose

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	testKeyOnce sync.Once
	testKey     *rsa.PrivateKey
	otherKey    *rsa.PrivateKey
)

// testSigner returns a signer with a process-wide test key (RSA key
// generation is the slow part of these tests).
func testSigner(t *testing.T) *Signer {
	t.Helper()
	testKeyOnce.Do(func() {
		testKey, _ = rsa.GenerateKey(rand.Reader, 2048)
		otherKey, _ = rsa.GenerateKey(rand.Reader, 2048)
	})
	if testKey == nil || otherKey == nil {
		t.Fatal("key generation failed")
	}
	s, err := NewSigner(testKey)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// rawToken signs an arbitrary header and payload with crypto/rsa directly,
// bypassing Signer.Sign, so that Verify can be fed tokens Sign never makes.
func rawToken(t *testing.T, key *rsa.PrivateKey, header, payload string) string {
	t.Helper()
	enc := base64.RawURLEncoding
	input := enc.EncodeToString([]byte(header)) + "." + enc.EncodeToString([]byte(payload))
	return input + "." + rawSig(t, key, input)
}

func rawSig(t *testing.T, key *rsa.PrivateKey, input string) string {
	t.Helper()
	d := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(sig)
}

// RFC 7515 Appendix A.2: the example JWS using RSASSA-PKCS1-v1_5 SHA-256,
// with the public key from the example JWK.
const (
	rfc7515N = "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddx" +
		"HmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMs" +
		"D1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSH" +
		"SXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdV" +
		"MTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8" +
		"NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ"
	rfc7515E     = "AQAB"
	rfc7515Token = "eyJhbGciOiJSUzI1NiJ9" +
		"." +
		"eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt" +
		"cGxlLmNvbS9pc19yb290Ijp0cnVlfQ" +
		"." +
		"cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7" +
		"AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4" +
		"BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K" +
		"0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqv" +
		"hJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrB" +
		"p0igcN_IoypGlUPQGe77Rw"
)

func rfc7515Signer(t *testing.T) *Signer {
	t.Helper()
	n, err := base64.RawURLEncoding.DecodeString(rfc7515N)
	if err != nil {
		t.Fatal(err)
	}
	e, err := base64.RawURLEncoding.DecodeString(rfc7515E)
	if err != nil {
		t.Fatal(err)
	}
	pub := rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	s, err := NewSigner(&rsa.PrivateKey{PublicKey: pub})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestVerifyRFC7515Example(t *testing.T) {
	s := rfc7515Signer(t)
	h, claims, err := s.Verify(rfc7515Token)
	if err != nil {
		t.Fatalf("RFC 7515 A.2 token rejected: %v", err)
	}
	if h.Alg != "RS256" || h.Kid != "" || h.Typ != "" {
		t.Errorf("header %+v", h)
	}
	if claims["iss"] != "joe" || claims["http://example.com/is_root"] != true {
		t.Errorf("claims %v", claims)
	}
	// Numbers are decoded as json.Number so NumericDate values stay exact.
	if exp, ok := claims["exp"].(json.Number); !ok || exp.String() != "1300819380" {
		t.Errorf("exp %#v", claims["exp"])
	}
	if exp, ok := NumericClaim(claims, "exp"); !ok || exp != 1300819380 {
		t.Errorf("NumericClaim(exp) = %d, %v", exp, ok)
	}
	if err := CheckTimes(claims, time.Unix(1300819379, 0), 0); err != nil {
		t.Errorf("one second before exp: %v", err)
	}
	if err := CheckTimes(claims, time.Unix(1300819380, 0), 0); !errors.Is(err, ErrExpired) {
		t.Errorf("at exp: %v", err)
	}

	// Changing any part of the example invalidates it.
	parts := strings.Split(rfc7515Token, ".")
	otherPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"joe","exp":1900819380}`))
	for name, tok := range map[string]string{
		"payload replaced":  parts[0] + "." + otherPayload + "." + parts[2],
		"payload extended":  parts[0] + "." + parts[1] + "A." + parts[2],
		"signature flipped": Tamper(rfc7515Token),
	} {
		if _, c, err := s.Verify(tok); !errors.Is(err, ErrSignature) || c != nil {
			t.Errorf("%s: %v, %v; want ErrSignature", name, c, err)
		}
	}
	// A different key does not verify the example.
	if _, _, err := testSigner(t).Verify(rfc7515Token); !errors.Is(err, ErrSignature) {
		t.Errorf("wrong key: %v", err)
	}
}

func TestNewSignerKID(t *testing.T) {
	s := testSigner(t)
	if s.Key != testKey {
		t.Error("signer does not hold the given key")
	}
	// The key ID is the first 12 bytes of SHA-256 over the SPKI, base64url.
	der, err := x509.MarshalPKIXPublicKey(&testKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	if want := base64.RawURLEncoding.EncodeToString(sum[:12]); s.KID != want || len(s.KID) != 16 {
		t.Errorf("KID %q, want %q", s.KID, want)
	}
	// Stable for the same key, different for another.
	again, _ := NewSigner(testKey)
	other, _ := NewSigner(otherKey)
	if again.KID != s.KID {
		t.Error("KID is not stable")
	}
	if other.KID == s.KID {
		t.Error("different keys share a KID")
	}
	// A key without a modulus cannot be encoded, so there is no key ID.
	if bad, err := NewSigner(&rsa.PrivateKey{}); err == nil || bad != nil {
		t.Errorf("NewSigner(empty key): %+v, %v", bad, err)
	}
}

func TestSignProducesStandardJWS(t *testing.T) {
	s := testSigner(t)
	claims := map[string]any{"iss": "https://idp.example.test", "sub": "u1", "aud": []string{"a", "b"}, "exp": int64(1700000000), "nested": map[string]any{"k": true}}
	for _, typ := range []string{"JWT", "at+jwt"} {
		tok, err := s.Sign(claims, typ)
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			t.Fatalf("token has %d parts", len(parts))
		}
		if strings.ContainsAny(tok, "=+/ \n") {
			t.Errorf("token is not unpadded base64url: %q", tok)
		}
		hb, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err != nil {
			t.Fatal(err)
		}
		var hdr map[string]any
		if err := json.Unmarshal(hb, &hdr); err != nil {
			t.Fatal(err)
		}
		if len(hdr) != 3 || hdr["alg"] != "RS256" || hdr["kid"] != s.KID || hdr["typ"] != typ {
			t.Errorf("header %v", hdr)
		}
		cb, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatal(err)
		}
		want, _ := json.Marshal(claims)
		if string(cb) != string(want) {
			t.Errorf("payload %s, want %s", cb, want)
		}
		// The signature verifies with crypto/rsa directly, and (PKCS#1 v1.5
		// being deterministic) equals what crypto/rsa produces itself.
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if err := rsa.VerifyPKCS1v15(&testKey.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
			t.Errorf("crypto/rsa rejects the signature: %v", err)
		}
		if len(sig) != testKey.Size() {
			t.Errorf("signature is %d bytes, key size %d", len(sig), testKey.Size())
		}
		if parts[2] != rawSig(t, testKey, parts[0]+"."+parts[1]) {
			t.Error("signature differs from crypto/rsa's PKCS#1 v1.5 signature")
		}

		h, got, err := s.Verify(tok)
		if err != nil {
			t.Fatal(err)
		}
		if h != (Header{Alg: "RS256", Kid: s.KID, Typ: typ}) {
			t.Errorf("verified header %+v", h)
		}
		if got["sub"] != "u1" || got["iss"] != "https://idp.example.test" {
			t.Errorf("verified claims %v", got)
		}
		if exp, ok := NumericClaim(got, "exp"); !ok || exp != 1700000000 {
			t.Errorf("exp %v %v", exp, ok)
		}
	}
}

func TestSignErrors(t *testing.T) {
	s := testSigner(t)
	// Claims that cannot be represented in JSON.
	if tok, err := s.Sign(map[string]any{"bad": make(chan int)}, "JWT"); err == nil || tok != "" {
		t.Errorf("unencodable claims: %q, %v", tok, err)
	}
	// A key crypto/rsa refuses to sign with.
	broken := &Signer{Key: &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: big.NewInt(3233), E: 17}, D: big.NewInt(2753)}, KID: "k"}
	if tok, err := broken.Sign(map[string]any{"sub": "u"}, "JWT"); err == nil || tok != "" {
		t.Errorf("unusable key: %q, %v", tok, err)
	}
}

func TestVerifyRejects(t *testing.T) {
	s := testSigner(t)
	enc := base64.RawURLEncoding
	good, err := s.Sign(map[string]any{"sub": "u1"}, "JWT")
	if err != nil {
		t.Fatal(err)
	}
	p := strings.Split(good, ".")
	hdr := `{"alg":"RS256","kid":"` + s.KID + `"}`

	other, _ := NewSigner(otherKey)
	foreign, _ := other.Sign(map[string]any{"sub": "u1"}, "JWT")
	// Signed with another key but claiming our kid.
	forged := rawToken(t, otherKey, hdr, `{"sub":"u1"}`)

	cases := []struct {
		name  string
		token string
		want  error  // sentinel, or nil when wantS is used
		wantS string // substring of the error text
	}{
		{"empty", "", ErrMalformed, ""},
		{"one part", p[0], ErrMalformed, ""},
		{"two parts", p[0] + "." + p[1], ErrMalformed, ""},
		{"four parts", good + ".x", ErrMalformed, ""},
		{"header not base64", "!!!." + p[1] + "." + p[2], ErrMalformed, ""},
		{"header padded base64", p[0] + "==." + p[1] + "." + p[2], ErrMalformed, ""},
		{"header not json", enc.EncodeToString([]byte("not json")) + "." + p[1] + "." + p[2], ErrMalformed, ""},
		{"header json array", enc.EncodeToString([]byte(`["RS256"]`)) + "." + p[1] + "." + p[2], ErrMalformed, ""},
		{"header alg wrong type", enc.EncodeToString([]byte(`{"alg":256}`)) + "." + p[1] + "." + p[2], ErrMalformed, ""},
		{"alg none unsigned", enc.EncodeToString([]byte(`{"alg":"none"}`)) + "." + p[1] + ".", nil, `unsupported alg "none"`},
		{"alg none with signature", enc.EncodeToString([]byte(`{"alg":"none"}`)) + "." + p[1] + "." + p[2], nil, `unsupported alg "none"`},
		{"alg missing", rawToken(t, testKey, `{"kid":"`+s.KID+`"}`, `{"sub":"u1"}`), nil, `unsupported alg ""`},
		{"alg HS256", rawToken(t, testKey, `{"alg":"HS256"}`, `{"sub":"u1"}`), nil, `unsupported alg "HS256"`},
		{"alg lower case", rawToken(t, testKey, `{"alg":"rs256"}`, `{"sub":"u1"}`), nil, `unsupported alg "rs256"`},
		{"alg PS256", rawToken(t, testKey, `{"alg":"PS256"}`, `{"sub":"u1"}`), nil, `unsupported alg "PS256"`},
		{"unknown kid", rawToken(t, testKey, `{"alg":"RS256","kid":"someone-else"}`, `{"sub":"u1"}`), nil, `unknown kid "someone-else"`},
		{"token from another signer", foreign, nil, "unknown kid"},
		{"signature not base64", p[0] + "." + p[1] + ".%%%", ErrMalformed, ""},
		{"signature empty", p[0] + "." + p[1] + ".", ErrSignature, ""},
		{"signature truncated", p[0] + "." + p[1] + "." + p[2][:len(p[2])-4], ErrSignature, ""},
		{"signature bit flipped", Tamper(good), ErrSignature, ""},
		{"signed by another key", forged, ErrSignature, ""},
		{"payload swapped", p[0] + "." + enc.EncodeToString([]byte(`{"sub":"admin"}`)) + "." + p[2], ErrSignature, ""},
		{"header swapped", enc.EncodeToString([]byte(`{"alg":"RS256"}`)) + "." + p[1] + "." + p[2], ErrSignature, ""},
		{"signature over other input", p[0] + "." + p[1] + "." + rawSig(t, testKey, "something else"), ErrSignature, ""},
		// Correctly signed, but the payload is unusable.
		{"payload not base64", p[0] + ".@@@." + rawSig(t, testKey, p[0]+".@@@"), ErrMalformed, ""},
		{"payload not json", rawToken(t, testKey, hdr, "plain text"), ErrMalformed, ""},
		{"payload json array", rawToken(t, testKey, hdr, `["sub","u1"]`), ErrMalformed, ""},
		{"payload json string", rawToken(t, testKey, hdr, `"u1"`), ErrMalformed, ""},
		{"payload empty", rawToken(t, testKey, hdr, ``), ErrMalformed, ""},
		{"payload truncated", rawToken(t, testKey, hdr, `{"sub":"u1"`), ErrMalformed, ""},
	}
	for _, c := range cases {
		_, claims, err := s.Verify(c.token)
		if err == nil {
			t.Errorf("%s: accepted with claims %v", c.name, claims)
			continue
		}
		if claims != nil {
			t.Errorf("%s: claims returned alongside error", c.name)
		}
		if c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: error %v, want %v", c.name, err, c.want)
		}
		if c.wantS != "" && !strings.Contains(err.Error(), c.wantS) {
			t.Errorf("%s: error %q, want it to mention %q", c.name, err, c.wantS)
		}
	}
}

func TestVerifyAcceptsTokenWithoutKid(t *testing.T) {
	s := testSigner(t)
	h, claims, err := s.Verify(rawToken(t, testKey, `{"alg":"RS256","typ":"JWT"}`, `{"sub":"u1","n":12345678901234567890}`))
	if err != nil {
		t.Fatal(err)
	}
	if h != (Header{Alg: "RS256", Typ: "JWT"}) || claims["sub"] != "u1" {
		t.Errorf("header %+v claims %v", h, claims)
	}
	// Large numbers are not squeezed through float64.
	if n, ok := claims["n"].(json.Number); !ok || n.String() != "12345678901234567890" {
		t.Errorf("number claim %#v", claims["n"])
	}
	// Without a kid the signature alone decides: another key is rejected.
	if _, _, err := s.Verify(rawToken(t, otherKey, `{"alg":"RS256"}`, `{"sub":"u1"}`)); !errors.Is(err, ErrSignature) {
		t.Errorf("kid-less token from another key: %v", err)
	}
}

func TestCheckTimes(t *testing.T) {
	now := time.Unix(1700000000, 0)
	const notYet = "jwt: token not yet valid"
	cases := []struct {
		name    string
		claims  map[string]any
		leeway  time.Duration
		want    error
		wantStr string
	}{
		{"valid", map[string]any{"exp": int64(1700000001)}, 0, nil, ""},
		{"expires this second", map[string]any{"exp": int64(1700000000)}, 0, ErrExpired, ""},
		{"expired long ago", map[string]any{"exp": int64(1)}, 0, ErrExpired, ""},
		{"expired within leeway", map[string]any{"exp": int64(1699999971)}, 30 * time.Second, nil, ""},
		{"expired at edge of leeway", map[string]any{"exp": int64(1699999970)}, 30 * time.Second, ErrExpired, ""},
		{"no exp", map[string]any{"sub": "u1"}, 0, ErrMalformed, ""},
		{"no claims", nil, 0, ErrMalformed, ""},
		{"exp not numeric", map[string]any{"exp": "1700000001"}, 0, ErrMalformed, ""},
		{"exp null", map[string]any{"exp": nil}, 0, ErrMalformed, ""},
		{"exp as json.Number", map[string]any{"exp": json.Number("1700000001")}, 0, nil, ""},
		{"exp as float64", map[string]any{"exp": float64(1700000001)}, 0, nil, ""},
		{"exp as int", map[string]any{"exp": 1700000001}, 0, nil, ""},
		{"expired json.Number", map[string]any{"exp": json.Number("1699999999")}, 0, ErrExpired, ""},
		{"nbf in the past", map[string]any{"exp": int64(1700000100), "nbf": int64(1699999000)}, 0, nil, ""},
		{"nbf now", map[string]any{"exp": int64(1700000100), "nbf": int64(1700000000)}, 0, nil, ""},
		{"nbf in the future", map[string]any{"exp": int64(1700000100), "nbf": int64(1700000001)}, 0, nil, notYet},
		{"nbf within leeway", map[string]any{"exp": int64(1700000100), "nbf": int64(1700000030)}, 30 * time.Second, nil, ""},
		{"nbf beyond leeway", map[string]any{"exp": int64(1700000100), "nbf": int64(1700000031)}, 30 * time.Second, nil, notYet},
		{"nbf not numeric is ignored", map[string]any{"exp": int64(1700000100), "nbf": "later"}, 0, nil, ""},
		{"expired wins over nbf", map[string]any{"exp": int64(1), "nbf": int64(1700000500)}, 0, ErrExpired, ""},
	}
	for _, c := range cases {
		err := CheckTimes(c.claims, now, c.leeway)
		switch {
		case c.wantStr != "":
			if err == nil || err.Error() != c.wantStr || errors.Is(err, ErrExpired) {
				t.Errorf("%s: %v, want %q", c.name, err, c.wantStr)
			}
		case c.want == nil:
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
		default:
			if !errors.Is(err, c.want) {
				t.Errorf("%s: %v, want %v", c.name, err, c.want)
			}
		}
	}
}

func TestNumericClaim(t *testing.T) {
	cases := []struct {
		v      any
		want   int64
		wantOK bool
	}{
		{json.Number("1700000000"), 1700000000, true},
		{json.Number("-5"), -5, true},
		{json.Number("1700000000.9"), 1700000000, true},
		{json.Number("1.7e9"), 1700000000, true},
		{json.Number("not a number"), 0, false},
		{json.Number(""), 0, false},
		{float64(1700000000.75), 1700000000, true},
		{float64(-1.5), -1, true},
		{int64(42), 42, true},
		{int(43), 43, true},
		{"1700000000", 0, false},
		{true, 0, false},
		{nil, 0, false},
		{[]any{1}, 0, false},
		{int32(7), 0, false},
	}
	for _, c := range cases {
		got, ok := NumericClaim(map[string]any{"c": c.v}, "c")
		if got != c.want || ok != c.wantOK {
			t.Errorf("NumericClaim(%#v) = %d, %v; want %d, %v", c.v, got, ok, c.want, c.wantOK)
		}
	}
	if got, ok := NumericClaim(map[string]any{"exp": 1}, "nbf"); ok || got != 0 {
		t.Errorf("missing claim: %d, %v", got, ok)
	}
	if got, ok := NumericClaim(nil, "exp"); ok || got != 0 {
		t.Errorf("nil claims: %d, %v", got, ok)
	}
}

func TestJWK(t *testing.T) {
	s := testSigner(t)
	jwk := s.JWK()
	if len(jwk) != 6 || jwk["kty"] != "RSA" || jwk["use"] != "sig" || jwk["alg"] != "RS256" || jwk["kid"] != s.KID {
		t.Errorf("JWK %v", jwk)
	}
	for k := range jwk {
		switch k {
		case "kty", "use", "alg", "kid", "n", "e":
		default:
			t.Errorf("JWK exposes unexpected member %q", k)
		}
	}
	// n and e are base64url big-endian integers that rebuild the public key.
	nb, err := base64.RawURLEncoding.DecodeString(jwk["n"].(string))
	if err != nil {
		t.Fatal(err)
	}
	eb, err := base64.RawURLEncoding.DecodeString(jwk["e"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if len(nb) != 256 || nb[0] == 0 {
		t.Errorf("n is %d bytes (leading byte %#x); want minimal 256", len(nb), nb[0])
	}
	if jwk["e"] != "AQAB" {
		t.Errorf("e = %q, want AQAB (65537)", jwk["e"])
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())}
	if !pub.Equal(&testKey.PublicKey) {
		t.Error("JWK does not reconstruct the signing key")
	}
	// A token verifies against the key rebuilt from the JWK.
	tok, _ := s.Sign(map[string]any{"sub": "u1"}, "JWT")
	p := strings.Split(tok, ".")
	sig, _ := base64.RawURLEncoding.DecodeString(p[2])
	d := sha256.Sum256([]byte(p[0] + "." + p[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, d[:], sig); err != nil {
		t.Errorf("token does not verify with the JWK key: %v", err)
	}

	// The key set serialises to a standard JWKS document with one key.
	b, err := json.Marshal(KeySet{Current: s}.JWKS())
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Keys []map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Keys) != 1 || doc.Keys[0]["kid"] != s.KID || doc.Keys[0]["n"] != jwk["n"] || doc.Keys[0]["e"] != "AQAB" {
		t.Errorf("JWKS %s", b)
	}
	for _, private := range []string{"d", "p", "q", "dp", "dq", "qi"} {
		if _, ok := doc.Keys[0][private]; ok {
			t.Errorf("JWKS leaks private member %q", private)
		}
	}

	// The RFC 7515 A.2 key round-trips to exactly the n and e of its JWK.
	rfc := rfc7515Signer(t).JWK()
	if rfc["n"] != rfc7515N || rfc["e"] != rfc7515E {
		t.Errorf("RFC 7515 key: n=%v e=%v", rfc["n"], rfc["e"])
	}
}

func TestTamper(t *testing.T) {
	s := testSigner(t)
	tok, _ := s.Sign(map[string]any{"sub": "u1"}, "JWT")
	bad := Tamper(tok)
	p, q := strings.Split(tok, "."), strings.Split(bad, ".")
	if len(q) != 3 || q[0] != p[0] || q[1] != p[1] || q[2] == p[2] {
		t.Fatalf("Tamper changed more or less than the signature")
	}
	a, _ := base64.RawURLEncoding.DecodeString(p[2])
	b, err := base64.RawURLEncoding.DecodeString(q[2])
	if err != nil || len(a) != len(b) {
		t.Fatalf("tampered signature is not well formed: %v", err)
	}
	diff := 0
	for i := range a {
		for x := a[i] ^ b[i]; x != 0; x &= x - 1 {
			diff++
		}
	}
	if diff != 1 {
		t.Errorf("%d bits differ, want exactly 1", diff)
	}
	// Still decodes as a token; only the signature check fails.
	if _, _, err := s.Verify(bad); !errors.Is(err, ErrSignature) {
		t.Errorf("tampered token: %v", err)
	}
	// Tampering twice restores the original.
	if Tamper(bad) != tok {
		t.Error("Tamper is not an involution")
	}
	// Things that are not signed tokens come back unchanged.
	for _, in := range []string{"", "abc", "a.b", "a.b.c.d", "a.b.", "a.b.!!!", "a.b.c="} {
		if got := Tamper(in); got != in {
			t.Errorf("Tamper(%q) = %q", in, got)
		}
	}
}

func TestHalfHash(t *testing.T) {
	// Left half of SHA-256, base64url. SHA-256("") starts
	// e3b0c44298fc1c149afbf4c8996fb924; SHA-256("abc") starts
	// ba7816bf8f01cfea414140de5dae2223 (FIPS 180-2 examples).
	for in, wantHex := range map[string][]byte{
		"":    {0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24},
		"abc": {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23},
	} {
		if got, want := HalfHash(RS256, in), base64.RawURLEncoding.EncodeToString(wantHex); got != want {
			t.Errorf("HalfHash(%q) = %q, want %q", in, got, want)
		}
	}
	if got := HalfHash(RS256, ""); got != "47DEQpj8HBSa-_TImW-5JA" {
		t.Errorf("HalfHash(\"\") = %q", got)
	}
	// 128 bits -> 22 characters, no padding.
	if got := HalfHash(RS256, "some-access-token"); len(got) != 22 || strings.Contains(got, "=") {
		t.Errorf("HalfHash length/padding: %q", got)
	}
}
