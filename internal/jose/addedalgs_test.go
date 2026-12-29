package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
)

func newP384Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newEdKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// addedAlgSet is a key set with RS256 and the four added algorithms.
func addedAlgSet(t *testing.T) KeySet {
	t.Helper()
	return KeySet{
		Current: mustSignerAlg(t, RS256, newRSAKey(t)),
		Others: map[string]Pair{
			RS384: {Current: mustSignerAlg(t, RS384, newRSAKey(t))},
			RS512: {Current: mustSignerAlg(t, RS512, newRSAKey(t))},
			ES384: {Current: mustSignerAlg(t, ES384, newP384Key(t))},
			EdDSA: {Current: mustSignerAlg(t, EdDSA, newEdKey(t))},
		},
	}
}

// flipBit changes one bit of a token's signature.
func flipBit(tok string) string { return Tamper(tok) }

// The jose half of signing-keys "Added algorithms enabled".
func TestSignerAddedAlgs(t *testing.T) {
	t.Parallel()
	ks := addedAlgSet(t)
	if got, want := strings.Join(ks.Enabled(), ","), "RS256,RS384,RS512,ES384,EdDSA"; got != want {
		t.Fatalf("Enabled = %s, want %s", got, want)
	}
	for _, alg := range []string{RS384, RS512, ES384, EdDSA} {
		tok, err := ks.SignAlg(alg, map[string]any{"sub": "x"}, "JWT")
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		p, _ := ks.Pair(alg)
		if h := headerOf(t, tok); h["alg"] != alg || h["kid"] != p.Current.KID {
			t.Fatalf("%s: header %v", alg, h)
		}
		if _, claims, err := ks.Verify(tok); err != nil || claims["sub"] != "x" {
			t.Fatalf("%s: Verify = %v, %v", alg, claims, err)
		}
		if _, _, err := ks.Verify(flipBit(tok)); err == nil {
			t.Fatalf("%s: tampered token verified", alg)
		}
		// Verified independently of verifySignature, with the public key
		// rebuilt from the JWK.
		verifyFromJWK(t, alg, p.Current.JWK(), tok)
	}
}

// verifyFromJWK rebuilds the public key from a JWK and verifies tok with
// the standard library directly.
func verifyFromJWK(t *testing.T, alg string, jwk map[string]any, tok string) {
	t.Helper()
	if jwk["alg"] != alg || jwk["use"] != "sig" || jwk["kid"] == "" {
		t.Fatalf("%s: JWK %v", alg, jwk)
	}
	for _, priv := range []string{"d", "p", "q", "dp", "dq", "qi"} {
		if _, ok := jwk[priv]; ok {
			t.Fatalf("%s: JWK has private member %s", alg, priv)
		}
	}
	p := strings.Split(tok, ".")
	in := []byte(p[0] + "." + p[1])
	sig, _ := base64.RawURLEncoding.DecodeString(p[2])
	switch alg {
	case RS384, RS512:
		if jwk["kty"] != "RSA" {
			t.Fatalf("%s: kty %v", alg, jwk["kty"])
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(jwkString(t, jwk, "n")), E: int(new(big.Int).SetBytes(jwkString(t, jwk, "e")).Int64())}
		h, d := crypto.SHA384, sha512.Sum384(in)
		digest := d[:]
		if alg == RS512 {
			s := sha512.Sum512(in)
			h, digest = crypto.SHA512, s[:]
		}
		if err := rsa.VerifyPKCS1v15(pub, h, digest, sig); err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
	case ES384:
		if jwk["kty"] != "EC" || jwk["crv"] != "P-384" {
			t.Fatalf("ES384 JWK %v", jwk)
		}
		x, y := jwkString(t, jwk, "x"), jwkString(t, jwk, "y")
		if len(x) != 48 || len(y) != 48 || len(sig) != 96 {
			t.Fatalf("ES384 sizes x %d y %d sig %d", len(x), len(y), len(sig))
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P384(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		d := sha512.Sum384(in)
		if !ecdsa.Verify(pub, d[:], new(big.Int).SetBytes(sig[:48]), new(big.Int).SetBytes(sig[48:])) {
			t.Fatal("ES384 signature does not verify")
		}
	case EdDSA:
		if jwk["kty"] != "OKP" || jwk["crv"] != "Ed25519" {
			t.Fatalf("EdDSA JWK %v", jwk)
		}
		x := jwkString(t, jwk, "x")
		if len(x) != 32 {
			t.Fatalf("Ed25519 x of %d bytes", len(x))
		}
		if !ed25519.Verify(ed25519.PublicKey(x), in, sig) {
			t.Fatal("EdDSA signature does not verify")
		}
	}
}

// A P-256 key cannot sign ES384, a P-384 key not ES256, an Ed25519 key no
// RSA or EC algorithm, and an RSA key not EdDSA.
func TestNewSignerAlgAddedKeyTypes(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		alg string
		key crypto.Signer
	}{
		{ES384, newECKey(t)}, {ES256, newP384Key(t)}, {RS384, newEdKey(t)},
		{ES384, newEdKey(t)}, {EdDSA, newRSAKey(t)}, {EdDSA, newP384Key(t)},
	} {
		if _, err := NewSignerAlg(c.alg, c.key); err == nil {
			t.Errorf("%s with %T accepted", c.alg, c.key)
		}
	}
}

// The added keys are published after the existing three, current keys
// first.
func TestKeySetOrderWithAddedAlgs(t *testing.T) {
	t.Parallel()
	ks := addedAlgSet(t)
	ks.Others[PS256] = Pair{Current: mustSignerAlg(t, PS256, newRSAKey(t))}
	ks.Others[ES256] = Pair{Current: mustSignerAlg(t, ES256, newECKey(t))}
	var got []string
	for _, s := range ks.Signers() {
		got = append(got, s.Algorithm())
	}
	if want := "RS256,PS256,ES256,RS384,RS512,ES384,EdDSA"; strings.Join(got, ",") != want {
		t.Fatalf("order %v, want %s", got, want)
	}
}

// A token with the kid of an RS384 key but alg RS256, validly signed by
// that key, is refused: the key decides the algorithm.
func TestKeySetVerifyAddedAlgConfusion(t *testing.T) {
	t.Parallel()
	ks := addedAlgSet(t)
	p, _ := ks.Pair(RS384)
	wrong := &Signer{Key: p.Current.Key, Alg: RS256, KID: p.Current.KID}
	tok, err := wrong.Sign(map[string]any{"sub": "x"}, "JWT")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ks.Verify(tok); err == nil {
		t.Fatal("RS256 signature under the RS384 key's kid verified")
	}
}

// The jose half of signing-keys "SHA-384 and SHA-512 hashes".
func TestHalfHashAlgs(t *testing.T) {
	t.Parallel()
	v := "access-token-value"
	s256, s384, s512 := sha256.Sum256([]byte(v)), sha512.Sum384([]byte(v)), sha512.Sum512([]byte(v))
	enc := base64.RawURLEncoding.EncodeToString
	for alg, want := range map[string]string{
		RS256: enc(s256[:16]), PS256: enc(s256[:16]), ES256: enc(s256[:16]), HS256: enc(s256[:16]), "": enc(s256[:16]),
		RS384: enc(s384[:24]), ES384: enc(s384[:24]),
		RS512: enc(s512[:32]), EdDSA: enc(s512[:32]),
	} {
		if got := HalfHash(alg, v); got != want {
			t.Errorf("HalfHash(%q) = %s, want %s", alg, got, want)
		}
	}
}
