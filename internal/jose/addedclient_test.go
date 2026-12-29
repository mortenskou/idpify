package jose

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
)

// edJWK is the public JWK of an Ed25519 key.
func edJWK(k ed25519.PrivateKey, kid string) map[string]any {
	return map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": b64.EncodeToString(k.Public().(ed25519.PublicKey))}
}

// p384JWK is the public JWK of a P-384 key.
func p384JWK(k *ecdsa.PrivateKey, kid string) map[string]any {
	return map[string]any{"kty": "EC", "crv": "P-384", "kid": kid,
		"x": b64.EncodeToString(k.X.FillBytes(make([]byte, 48))), "y": b64.EncodeToString(k.Y.FillBytes(make([]byte, 48)))}
}

// clientToken signs an assertion's claims with s, under kid (none when
// kid is empty).
func clientToken(t *testing.T, s *Signer, kid string) string {
	t.Helper()
	h := map[string]any{"alg": s.Algorithm(), "typ": "JWT"}
	if kid != "" {
		h["kid"] = kid
	}
	tok, err := s.signHeader(h, map[string]any{"iss": "api", "sub": "api"})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// The key rules of oauth-clients "Keys of the added types", at unit level.
func TestParseClientKeysAdded(t *testing.T) {
	t.Parallel()
	p, ed := newP384Key(t), newEdKey(t)
	ks, err := ParseClientKeys(set(with(p384JWK(p, "p384"), "alg", "ES384"), with(edJWK(ed, "ed"), "use", "sig", "alg", "EdDSA")))
	if err != nil || ks.Len() != 2 {
		t.Fatalf("P-384 and Ed25519 keys: %v", err)
	}
	// The canonical copy keeps the key types and parses again.
	canon := string(ks.JSON())
	if !strings.Contains(canon, `"crv":"P-384"`) || !strings.Contains(canon, `"kty":"OKP"`) || !strings.Contains(canon, `"crv":"Ed25519"`) {
		t.Fatalf("canonical set %s", canon)
	}
	again, err := ParseClientKeys(ks.JSON())
	if err != nil {
		t.Fatalf("canonical set does not parse: %v", err)
	}
	for _, c := range []struct {
		s   *Signer
		kid string
	}{{mustSignerAlg(t, ES384, p), "p384"}, {mustSignerAlg(t, EdDSA, ed), "ed"}} {
		if _, _, err := VerifyClientJWT(clientToken(t, c.s, c.kid), again); err != nil {
			t.Errorf("%s: %v", c.s.Alg, err)
		}
	}
	e := edJWK(ed, "ed")
	pj := p384JWK(p, "p384")
	for _, c := range []struct {
		name, want string
		raw        []byte
	}{
		{"OKP x of 31 bytes", "x", set(with(e, "x", b64.EncodeToString(make([]byte, 31))))},
		{"OKP x of 33 bytes", "x", set(with(e, "x", b64.EncodeToString(make([]byte, 33))))},
		{"OKP Ed448", "Ed448", set(with(e, "crv", "Ed448", "x", b64.EncodeToString(make([]byte, 57))))},
		{"OKP X25519", "X25519", set(with(e, "crv", "X25519"))},
		{"OKP private d", "private key part d", set(with(e, "d", b64.EncodeToString(ed.Seed())))},
		{"OKP with alg ES256", "alg", set(with(e, "alg", "ES256"))},
		{"P-384 with alg ES256", "alg", set(with(pj, "alg", "ES256"))},
		{"P-384 x of 32 bytes", "x", set(with(pj, "x", b64.EncodeToString(make([]byte, 32))))},
		{"P-384 point off the curve", "curve", set(with(pj, "y", pj["x"]))},
		{"P-521", "P-521", set(ecJWK(t, elliptic.P521(), "P-521", "e521"))},
	} {
		_, err := ParseClientKeys(c.raw)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want one naming %q", c.name, err, c.want)
		}
	}
}

// oauth-clients "Added algorithms with their keys", at unit level.
func TestVerifyClientJWTAddedAlgs(t *testing.T) {
	t.Parallel()
	r, p, ed := newRSAKey(t), newP384Key(t), newEdKey(t)
	rj := map[string]any{"kty": "RSA", "kid": "r", "n": b64.EncodeToString(r.N.Bytes()), "e": "AQAB"}
	ks, err := ParseClientKeys(set(rj, p384JWK(p, "p"), edJWK(ed, "e")))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		alg, kid string
		s        *Signer
	}{
		{RS384, "r", mustSignerAlg(t, RS384, r)}, {RS512, "r", mustSignerAlg(t, RS512, r)},
		{ES384, "p", mustSignerAlg(t, ES384, p)}, {EdDSA, "e", mustSignerAlg(t, EdDSA, ed)},
	} {
		for _, kid := range []string{c.kid, ""} {
			tok := clientToken(t, c.s, kid)
			h, claims, err := VerifyClientJWT(tok, ks)
			if err != nil || h.Alg != c.alg || claims["sub"] != "api" {
				t.Errorf("%s kid %q: %v %v", c.alg, kid, claims, err)
			}
			if _, _, err := VerifyClientJWT(Tamper(tok), ks); err == nil {
				t.Errorf("%s kid %q: tampered token accepted", c.alg, kid)
			}
		}
	}
}

// oauth-clients "Added algorithms with the wrong key", at unit level.
func TestVerifyClientJWTAddedAlgsWrongKey(t *testing.T) {
	t.Parallel()
	e256, p, ed, otherEd := newECKey(t), newP384Key(t), newEdKey(t), newEdKey(t)
	ecSet, _ := ParseClientKeys(set(map[string]any{"kty": "EC", "crv": "P-256", "kid": "a",
		"x": b64.EncodeToString(e256.X.FillBytes(make([]byte, 32))), "y": b64.EncodeToString(e256.Y.FillBytes(make([]byte, 32)))}))
	p384Set, _ := ParseClientKeys(set(p384JWK(p, "p")))
	edSet, _ := ParseClientKeys(set(edJWK(ed, "e")))
	if ecSet.Len() != 1 || p384Set.Len() != 1 || edSet.Len() != 1 {
		t.Fatal("test key sets did not parse")
	}
	// ES384 header over a P-256 signature: the key does not fit.
	es384onP256 := relabel(t, clientToken(t, mustSignerAlg(t, ES256, e256), "a"), ES384)
	// ES256 header over a P-384 signature.
	es256onP384 := relabel(t, clientToken(t, mustSignerAlg(t, ES384, p), "p"), ES256)
	// ES384 with a DER signature.
	der := derSig(t, p)
	// ES256 header over an EdDSA signature, and EdDSA by another key.
	es256onEd := relabel(t, clientToken(t, mustSignerAlg(t, EdDSA, ed), "e"), ES256)
	byOther := clientToken(t, mustSignerAlg(t, EdDSA, otherEd), "e")
	for _, c := range []struct {
		name, tok string
		ks        ClientKeys
	}{
		{"ES384 with a P-256 key", es384onP256, ecSet},
		{"ES256 with a P-384 key", es256onP384, p384Set},
		{"ES384 with a DER signature", der, p384Set},
		{"ES256 with an Ed25519 key", es256onEd, edSet},
		{"EdDSA by another key", byOther, edSet},
	} {
		if _, _, err := VerifyClientJWT(c.tok, c.ks); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
}

// relabel puts alg in a token's header and keeps its signature.
func relabel(t *testing.T, tok, alg string) string {
	t.Helper()
	p := strings.Split(tok, ".")
	hb, _ := b64.DecodeString(p[0])
	var h map[string]any
	if err := json.Unmarshal(hb, &h); err != nil {
		t.Fatal(err)
	}
	h["alg"] = alg
	hb, _ = json.Marshal(h)
	return b64.EncodeToString(hb) + "." + p[1] + "." + p[2]
}

// derSig is a valid ES384 client token whose signature is ASN.1 DER
// instead of r||s.
func derSig(t *testing.T, k *ecdsa.PrivateKey) string {
	t.Helper()
	tok := clientToken(t, mustSignerAlg(t, ES384, k), "p")
	p := strings.Split(tok, ".")
	in := p[0] + "." + p[1]
	r, s, err := ecdsa.Sign(rand.Reader, k, hashOf(algTable[ES384].hash, in))
	if err != nil {
		t.Fatal(err)
	}
	der, _ := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	return in + "." + b64.EncodeToString(der)
}
