package jose

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"math/big"
	"testing"
)

func encJWK(k *rsa.PublicKey, kid, use string) map[string]any {
	m := map[string]any{"kty": "RSA", "kid": kid, "n": b64.EncodeToString(k.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(k.E)).Bytes())}
	if use != "" {
		m["use"] = use
	}
	return m
}

// TestEncryptionKey checks that an RSA key with use enc is accepted, is the
// client's encryption key, and never verifies a signature.
func TestEncryptionKey(t *testing.T) {
	t.Parallel()
	sigKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	raw, _ := json.Marshal(map[string]any{"keys": []any{encJWK(&sigKey.PublicKey, "s1", "sig"), encJWK(&testEncKey.PublicKey, "e1", "enc")}})
	ks, err := ParseClientKeys(raw)
	if err != nil {
		t.Fatal(err)
	}
	kid, pub, ok := ks.EncryptionKey()
	if !ok || kid != "e1" || pub.N.Cmp(testEncKey.N) != 0 {
		t.Fatalf("encryption key %q %v", kid, ok)
	}
	// An alg of RSA-OAEP fits an enc key.
	raw2, _ := json.Marshal(map[string]any{"keys": []any{func() map[string]any {
		m := encJWK(&testEncKey.PublicKey, "e1", "enc")
		m["alg"] = "RSA-OAEP-256"
		return m
	}()}})
	if _, err := ParseClientKeys(raw2); err != nil {
		t.Fatalf("enc key with alg RSA-OAEP-256: %v", err)
	}
	enc := &Signer{Alg: RS256, KID: "e1", Key: testEncKey}
	for _, s := range []*Signer{enc, {Alg: RS256, Key: testEncKey}} {
		tok, err := s.Sign(map[string]any{"iss": "x"}, "JWT")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := VerifyClientJWT(tok, ks); err == nil {
			t.Fatalf("a JWT signed with the enc key (kid %q) verifies", s.KID)
		}
	}
	tok, _ := (&Signer{Alg: RS256, KID: "s1", Key: sigKey}).Sign(map[string]any{"iss": "x"}, "JWT")
	if _, _, err := VerifyClientJWT(tok, ks); err != nil {
		t.Fatalf("signature key: %v", err)
	}
	// No enc key: none.
	raw3, _ := json.Marshal(map[string]any{"keys": []any{encJWK(&sigKey.PublicKey, "s1", "")}})
	ks3, _ := ParseClientKeys(raw3)
	if _, _, ok := ks3.EncryptionKey(); ok {
		t.Fatal("a signature key is an encryption key")
	}
}
