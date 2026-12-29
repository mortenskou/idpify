package jose

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"
)

// The vectors are made by testdata/gen_jwt_vectors.py with Python's
// cryptography package, independently of this package. Regenerate them
// with `python3 -I gen_jwt_vectors.py .` inside testdata.
func TestClientJWTVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/jwt_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Sets        map[string]json.RawMessage `json:"sets"`
		InvalidSets map[string]json.RawMessage `json:"invalid_sets"`
		Vectors     []struct {
			Name, Set, Token string
			Valid            bool
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	sets := map[string]ClientKeys{}
	for name, s := range file.Sets {
		ks, err := ParseClientKeys(s)
		if err != nil {
			t.Fatalf("set %s: %v", name, err)
		}
		sets[name] = ks
	}
	if len(file.InvalidSets) == 0 {
		t.Fatal("no invalid key sets")
	}
	for name, s := range file.InvalidSets {
		if _, err := ParseClientKeys(s); err == nil {
			t.Errorf("invalid set %s: accepted", name)
		}
	}
	var valid, invalid int
	for _, v := range file.Vectors {
		_, claims, err := VerifyClientJWT(v.Token, sets[v.Set])
		switch {
		case v.Valid && err != nil:
			t.Errorf("%s: refused: %v", v.Name, err)
		case v.Valid && claims["sub"] != "api":
			t.Errorf("%s: claims %v", v.Name, claims)
		case !v.Valid && err == nil:
			t.Errorf("%s: accepted", v.Name)
		}
		if v.Valid {
			valid++
		} else {
			invalid++
		}
	}
	if valid < 5 || invalid < 20 {
		t.Fatalf("only %d valid and %d invalid vectors", valid, invalid)
	}
}

func rsaJWK(t *testing.T, bits int, kid string, extra ...string) map[string]any {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	j := map[string]any{"kty": "RSA", "kid": kid, "n": b64.EncodeToString(k.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(k.E)).Bytes())}
	for i := 0; i < len(extra); i += 2 {
		j[extra[i]] = extra[i+1]
	}
	return j
}

func ecJWK(t *testing.T, curve elliptic.Curve, crv, kid string) map[string]any {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	size := (curve.Params().BitSize + 7) / 8
	return map[string]any{"kty": "EC", "crv": crv, "kid": kid,
		"x": b64.EncodeToString(k.X.FillBytes(make([]byte, size))), "y": b64.EncodeToString(k.Y.FillBytes(make([]byte, size)))}
}

func set(keys ...map[string]any) []byte {
	b, _ := json.Marshal(map[string]any{"keys": keys})
	return b
}

func with(j map[string]any, kv ...any) map[string]any {
	out := map[string]any{}
	for k, v := range j {
		out[k] = v
	}
	for i := 0; i < len(kv); i += 2 {
		out[kv[i].(string)] = kv[i+1]
	}
	return out
}

// The key rules of client-keys "Invalid key set in the configuration", at
// unit level.
func TestParseClientKeys(t *testing.T) {
	r1, r2 := rsaJWK(t, 2048, "r1"), rsaJWK(t, 2048, "r2")
	e1 := ecJWK(t, elliptic.P256(), "P-256", "e1")
	good, err := ParseClientKeys(set(r1, with(e1, "use", "sig", "alg", "ES256")))
	if err != nil || len(good.keys) != 2 {
		t.Fatalf("valid set: %v", err)
	}
	if _, err := ParseClientKeys(set(with(r1, "kid", nil))); err != nil {
		t.Fatalf("a single key needs no kid: %v", err)
	}
	// The canonical copy holds only the public members and parses again.
	canon := string(good.JSON())
	if strings.Contains(canon, `"d"`) || !strings.Contains(canon, `"kid":"r1"`) {
		t.Fatalf("canonical set %s", canon)
	}
	if _, err := ParseClientKeys(good.JSON()); err != nil {
		t.Fatalf("canonical set does not parse: %v", err)
	}
	if _, err := ParseClientKeys(set(with(r1, "n", fakeModulus(8192)))); err != nil {
		t.Fatalf("an 8192-bit modulus is the largest allowed: %v", err)
	}
	ecBadPoint := with(e1, "y", e1["x"])
	for _, c := range []struct {
		name, want string
		raw        []byte
	}{
		{"not JSON", "JSON", []byte("{")},
		{"no keys", "at least one key", set()},
		{"private part d", "key 2: private key part d", set(r1, with(r2, "d", "AQAB"))},
		{"private part p", "private key part p", set(with(r1, "p", "AQAB"))},
		{"symmetric k", "private key part k", set(with(r1, "k", "AQAB"))},
		{"1024-bit RSA", "at least 2048 bits", set(rsaJWK(t, 1024, "small"))},
		{"8200-bit RSA", "at most 8192 bits", set(with(r1, "n", fakeModulus(8200)))},
		{"P-521", "P-521", set(ecJWK(t, elliptic.P521(), "P-521", "e521"))},
		{"use enc on EC", "use", set(with(e1, "use", "enc"))},
		{"use other", "use", set(with(r1, "use", "wrap"))},
		{"alg RS256 on an enc key", "alg", set(with(with(r1, "use", "enc"), "alg", "RS256"))},
		{"alg ES384 on RSA", "alg", set(with(r1, "alg", "ES384"))},
		{"alg ES256 on RSA", "alg", set(with(r1, "alg", "ES256"))},
		{"alg RS256 on EC", "alg", set(with(e1, "alg", "RS256"))},
		{"duplicate kid", "kid", set(r1, with(r2, "kid", "r1"))},
		{"missing kid with several keys", "kid", set(r1, with(r2, "kid", nil))},
		{"kty oct", "kty", set(map[string]any{"kty": "oct", "kid": "h"})},
		{"even exponent", "e", set(with(r1, "e", "AQAA"))},
		{"exponent 1", "e", set(with(r1, "e", "AQ"))},
		{"n not base64url", "n", set(with(r1, "n", "a+b/"))},
		{"x too short", "x", set(with(e1, "x", "AQAB"))},
		{"point not on the curve", "curve", set(ecBadPoint)},
	} {
		_, err := ParseClientKeys(c.raw)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want one naming %q", c.name, err, c.want)
		}
	}
}

// fakeModulus is an odd base64url number of exactly bits bits: enough for
// the size rules, which run before any signature is checked.
func fakeModulus(bits int) string {
	n := make([]byte, (bits+7)/8)
	for i := range n {
		n[i] = 0xa5
	}
	n[0] = 1 << ((bits - 1) % 8)
	n[len(n)-1] |= 1
	return b64.EncodeToString(n)
}

// Spec: oauth-clients / Independent vectors
// The secret_vectors of testdata/jwt_vectors.json are MACed with Python's
// cryptography package.
func TestSecretJWTVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/jwt_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Secret  string `json:"secret"`
		Vectors []struct {
			Name, Token string
			Valid       bool
		} `json:"secret_vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	var valid, invalid int
	for _, v := range file.Vectors {
		_, claims, err := VerifySecretJWT(v.Token, []byte(file.Secret))
		switch {
		case v.Valid && err != nil:
			t.Errorf("%s: refused: %v", v.Name, err)
		case v.Valid && claims["sub"] != "api":
			t.Errorf("%s: claims %v", v.Name, claims)
		case !v.Valid && err == nil:
			t.Errorf("%s: accepted", v.Name)
		}
		if v.Valid {
			valid++
		} else {
			invalid++
		}
	}
	if valid < 2 || invalid < 12 {
		t.Fatalf("only %d valid and %d invalid vectors", valid, invalid)
	}
}

// Spec: signing-keys / HS256 ID token in the code flow
// (the signature: SignSecret makes exactly the token Python's cryptography
// MACs for the same claims, with alg HS256, the typ and no kid)
func TestSignSecretVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/jwt_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Secret string `json:"secret"`
		Signed []struct {
			Claims map[string]any
			Typ    string
			Token  string
		} `json:"secret_signed"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Signed) != 2 {
		t.Fatalf("%d signed vectors", len(file.Signed))
	}
	for _, v := range file.Signed {
		got, err := SignSecret(v.Claims, v.Typ, "", []byte(file.Secret))
		if err != nil || got != v.Token {
			t.Errorf("%s: got %s (%v), want %s", v.Typ, got, err, v.Token)
		}
	}
}

// Spec: signing-keys / HS256 ID token hint keyed with the public key
// (VerifySecret takes the same vectors as VerifySecretJWT: HS256 with the
// client's secret only, none of HMAC's pitfalls)
func TestVerifySecretVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/jwt_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Secret  string `json:"secret"`
		Vectors []struct {
			Name, Token string
			Valid       bool
		} `json:"secret_vectors"`
		Signed []struct{ Token string } `json:"secret_signed"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	for _, v := range file.Vectors {
		_, _, err := VerifySecret(v.Token, []byte(file.Secret))
		if v.Valid != (err == nil) {
			t.Errorf("%s: valid %v, error %v", v.Name, v.Valid, err)
		}
	}
	for _, v := range file.Signed {
		if h, claims, err := VerifySecret(v.Token, []byte(file.Secret)); err != nil || claims["sub"] != "alice" || h.Alg != HS256 {
			t.Errorf("signed vector refused: %v", err)
		}
		if _, _, err := VerifySecret(v.Token, []byte(file.Secret+"x")); err == nil {
			t.Error("signed vector accepted with another secret")
		}
		if _, _, err := VerifySecret(v.Token, nil); err == nil {
			t.Error("signed vector accepted without a secret")
		}
	}
}

// Spec: signing-keys / Unknown key ID on an HS256 ID token
// (SignSecret with a kid puts it in the header and still MACs with the
// secret)
func TestSignSecretKID(t *testing.T) {
	tok, err := SignSecret(map[string]any{"sub": "alice"}, "JWT", "nope", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := VerifySecret(tok, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil || h.Kid != "nope" {
		t.Fatalf("header %+v, %v", h, err)
	}
}

// SignHS512 makes exactly the token Python's hmac and hashlib MAC for the
// same claims and key (testdata/gen_hs512_vectors.py).
func TestSignHS512Vectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/hs512_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Key     string `json:"key"`
		Vectors []struct {
			Claims map[string]any
			Typ    string
			Token  string
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	key, err := base64.RawURLEncoding.DecodeString(file.Key)
	if err != nil || len(file.Vectors) != 2 {
		t.Fatalf("key %v, %d vectors", err, len(file.Vectors))
	}
	for _, v := range file.Vectors {
		if got, err := SignHS512(v.Claims, v.Typ, key); err != nil || got != v.Token {
			t.Errorf("got %s (%v), want %s", got, err, v.Token)
		}
	}
	if _, err := SignHS512(map[string]any{"sub": "x"}, "JWT", nil); err == nil {
		t.Error("signed without a key")
	}
}
