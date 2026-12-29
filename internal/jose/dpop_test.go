package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

func mustKey(t *testing.T, jwk string) ClientKey {
	t.Helper()
	m := map[string]json.RawMessage{}
	if err := json.Unmarshal([]byte(jwk), &m); err != nil {
		t.Fatal(err)
	}
	k, err := parseClientKey(m, false)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// The thumbprints come from the RFCs themselves: RFC 7638 section 3.1 (an
// RSA key, with members that are not part of the thumbprint) and RFC 9449
// section 6.1 (the P-256 key of the proof in its section 4.1).
func TestThumbprintRFCExamples(t *testing.T) {
	rsaKey := `{"kty":"RSA",
	 "n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
	 "e":"AQAB","alg":"RS256","kid":"2011-04-29"}`
	if got, want := Thumbprint(mustKey(t, rsaKey)), "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"; got != want {
		t.Errorf("RFC 7638 RSA example: %s, want %s", got, want)
	}
	ecKey := `{"kty":"EC","x":"l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs","y":"9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA","crv":"P-256"}`
	if got, want := Thumbprint(mustKey(t, ecKey)), "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"; got != want {
		t.Errorf("RFC 9449 P-256 example: %s, want %s", got, want)
	}
	// RFC 8037 appendix A.3: the thumbprint of the Ed25519 key of A.2.
	edKey := `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`
	if got, want := Thumbprint(mustKey(t, edKey)), "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"; got != want {
		t.Errorf("RFC 8037 Ed25519 example: %s, want %s", got, want)
	}
}

// The vectors are made by testdata/gen_dpop_vectors.py with Python's
// cryptography package and hashlib, independently of this package, and
// carry the thumbprint Python computed for each accepted proof. Regenerate
// them with `python3 -I gen_dpop_vectors.py .` inside testdata.
func TestDPoPProofVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/dpop_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name, Token, JKT string
			Valid            bool
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	var valid, invalid int
	for _, v := range file.Vectors {
		p, err := VerifyDPoPProof(v.Token)
		switch {
		case v.Valid && err != nil:
			t.Errorf("%s: refused: %v", v.Name, err)
		case v.Valid && (p.JKT != v.JKT || Thumbprint(p.Key) != v.JKT):
			t.Errorf("%s: thumbprint %s, Python computed %s", v.Name, p.JKT, v.JKT)
		case v.Valid && p.Claims["htm"] != "POST":
			t.Errorf("%s: claims %v", v.Name, p.Claims)
		case !v.Valid && err == nil:
			t.Errorf("%s: accepted", v.Name)
		}
		if v.Valid {
			valid++
		} else {
			invalid++
		}
	}
	if valid < 9 || invalid < 24 {
		t.Fatalf("only %d valid and %d invalid vectors", valid, invalid)
	}
}

// proofSigner makes DPoP proofs for the table tests.
type proofSigner struct {
	rsa *rsa.PrivateKey
	ec  *ecdsa.PrivateKey
}

func (k proofSigner) jwk() map[string]any {
	if k.rsa != nil {
		return map[string]any{"kty": "RSA", "n": b64.EncodeToString(k.rsa.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(k.rsa.E)).Bytes())}
	}
	return map[string]any{"kty": "EC", "crv": "P-256", "x": b64.EncodeToString(k.ec.X.FillBytes(make([]byte, 32))), "y": b64.EncodeToString(k.ec.Y.FillBytes(make([]byte, 32)))}
}

// sign signs claims with alg under header; header members set to nil are
// removed from the default typ, alg and jwk.
func (k proofSigner) sign(alg string, header map[string]any) string {
	h := map[string]any{"typ": "dpop+jwt", "alg": alg, "jwk": k.jwk()}
	for name, v := range header {
		if v == nil {
			delete(h, name)
		} else {
			h[name] = v
		}
	}
	hb, _ := json.Marshal(h)
	cb, _ := json.Marshal(map[string]any{"jti": "j", "htm": "POST", "htu": "http://idp.test/token", "iat": time.Now().Unix()})
	si := b64.EncodeToString(hb) + "." + b64.EncodeToString(cb)
	sum := sha256.Sum256([]byte(si))
	var sig []byte
	switch {
	case alg == "none":
	case strings.HasPrefix(alg, "HS"):
		m := hmac.New(sha256.New, k.rsa.N.Bytes())
		m.Write([]byte(si))
		sig = m.Sum(nil)
	case k.rsa != nil && alg == "PS256":
		sig, _ = rsa.SignPSS(rand.Reader, k.rsa, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case k.rsa != nil:
		sig, _ = rsa.SignPKCS1v15(rand.Reader, k.rsa, crypto.SHA256, sum[:])
	default:
		r, s, _ := ecdsa.Sign(rand.Reader, k.ec, sum[:])
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	}
	return si + "." + b64.EncodeToString(sig)
}

func newProofSigners(t *testing.T) (rsaK, ecK, other proofSigner) {
	t.Helper()
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	e1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	e2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return proofSigner{rsa: r}, proofSigner{ec: e1}, proofSigner{ec: e2}
}

func TestVerifyDPoPProofValid(t *testing.T) {
	rk, ek, _ := newProofSigners(t)
	for _, c := range []struct {
		k   proofSigner
		alg string
	}{{rk, "RS256"}, {rk, "PS256"}, {ek, "ES256"}} {
		p, err := VerifyDPoPProof(c.k.sign(c.alg, nil))
		if err != nil {
			t.Fatalf("%s: %v", c.alg, err)
		}
		if p.Alg != c.alg || p.JKT != Thumbprint(p.Key) || p.Claims["htm"] != "POST" {
			t.Fatalf("%s: %+v", c.alg, p)
		}
		if _, ok := p.Claims["iat"].(json.Number); !ok {
			t.Fatalf("%s: iat is %T, want json.Number", c.alg, p.Claims["iat"])
		}
	}
}

// Spec: oauth-clients / Malformed or unsafe proofs
func TestVerifyDPoPProofRefused(t *testing.T) {
	rk, ek, other := newProofSigners(t)
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	ecPriv := ek.jwk()
	ecPriv["d"] = b64.EncodeToString(ek.ec.D.FillBytes(make([]byte, 32)))
	otherSig := strings.Split(other.sign("ES256", map[string]any{"jwk": ek.jwk()}), ".")
	for _, c := range []struct{ name, proof, want string }{
		{"typ JWT", ek.sign("ES256", map[string]any{"typ": "JWT"}), "typ"},
		{"no typ", ek.sign("ES256", map[string]any{"typ": nil}), "typ"},
		{"alg none", ek.sign("none", nil), "none"},
		{"alg HS256", rk.sign("HS256", nil), "HMAC"},
		{"alg PS384", rk.sign("PS384", nil), "PS384"},
		{"RS256 with an EC key", ek.sign("RS256", nil), "fit"},
		{"private part d", ek.sign("ES256", map[string]any{"jwk": ecPriv}), "private"},
		{"1024-bit RSA key", proofSigner{rsa: weak}.sign("RS256", nil), "2048"},
		{"8200-bit RSA key", rk.sign("RS256", map[string]any{"jwk": map[string]any{"kty": "RSA", "n": fakeModulus(8200), "e": "AQAB"}}), "8192"},
		{"jku", ek.sign("ES256", map[string]any{"jku": "http://evil.test/jwks"}), "jku"},
		{"x5c", ek.sign("ES256", map[string]any{"x5c": []string{"MIIB"}}), "x5c"},
		{"x5u", ek.sign("ES256", map[string]any{"x5u": "http://evil.test/c"}), "x5u"},
		{"crit", ek.sign("ES256", map[string]any{"crit": []string{"htm"}}), "crit"},
		{"no jwk", ek.sign("ES256", map[string]any{"jwk": nil}), "jwk"},
		{"jwk a string", ek.sign("ES256", map[string]any{"jwk": "k"}), "jwk"},
		{"signature by another key", otherSig[0] + "." + otherSig[1] + "." + otherSig[2], "signature"},
		{"two parts", "a.b", "three"},
		{"five parts", "a.b.c.d.e", "JWE"},
		{"header not JSON", b64.EncodeToString([]byte("x")) + ".e30.", "header"},
	} {
		_, err := VerifyDPoPProof(c.proof)
		if err == nil {
			t.Errorf("%s: accepted", c.name)
		} else if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not mention %q", c.name, err, c.want)
		}
	}
}
