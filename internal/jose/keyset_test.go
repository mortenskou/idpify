package jose

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func newTestSigner(t *testing.T) *Signer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSigner(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func headerOf(t *testing.T, tok string) map[string]any {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[0])
	if err != nil {
		t.Fatal(err)
	}
	h := map[string]any{}
	if err := json.Unmarshal(b, &h); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestKeySetVerifyByKID(t *testing.T) {
	k1, k2 := newTestSigner(t), newTestSigner(t)
	ks := KeySet{Current: k2, Previous: []*Signer{k1}}
	claims := map[string]any{"sub": "alice"}

	tok, err := ks.SignAlg(RS256, claims, "JWT")
	if err != nil {
		t.Fatal(err)
	}
	if headerOf(t, tok)["kid"] != k2.KID {
		t.Fatalf("signed with kid %v, want the current key", headerOf(t, tok)["kid"])
	}
	if _, c, err := ks.Verify(tok); err != nil || c["sub"] != "alice" {
		t.Fatalf("current: %v %v", c, err)
	}
	old, _ := k1.Sign(claims, "JWT")
	if _, _, err := ks.Verify(old); err != nil {
		t.Fatalf("previous key refused: %v", err)
	}
	// Once retired, the old key's tokens are refused.
	if _, _, err := (KeySet{Current: k2}).Verify(old); err == nil {
		t.Fatal("token of a retired key accepted")
	}
}

func TestKeySetUnknownAndForeignKID(t *testing.T) {
	k1, k2, other := newTestSigner(t), newTestSigner(t), newTestSigner(t)
	ks := KeySet{Current: k2, Previous: []*Signer{k1}}
	unknown, _ := other.Sign(map[string]any{"sub": "x"}, "JWT")
	if _, _, err := ks.Verify(unknown); err == nil {
		t.Fatal("unknown kid accepted")
	}
	// A foreign key using a published kid.
	forged := &Signer{Key: other.Key, KID: k1.KID}
	tok, _ := forged.Sign(map[string]any{"sub": "x"}, "JWT")
	if _, _, err := ks.Verify(tok); err == nil {
		t.Fatal("foreign key with a published kid accepted")
	}
}

func TestKeySetKIDLess(t *testing.T) {
	k1, k2, other := newTestSigner(t), newTestSigner(t), newTestSigner(t)
	ks := KeySet{Current: k2, Previous: []*Signer{k1}}
	for name, s := range map[string]*Signer{"current": k2, "previous": k1} {
		tok, _ := (&Signer{Key: s.Key}).Sign(map[string]any{"sub": "x"}, "JWT")
		if _, ok := headerOf(t, tok)["kid"]; ok && headerOf(t, tok)["kid"] != "" {
			t.Fatalf("%s: test token has a kid", name)
		}
		if _, _, err := ks.Verify(tok); err != nil {
			t.Fatalf("kid-less token of the %s key refused: %v", name, err)
		}
	}
	tok, _ := (&Signer{Key: other.Key}).Sign(map[string]any{"sub": "x"}, "JWT")
	if _, _, err := ks.Verify(tok); err == nil {
		t.Fatal("kid-less token of a foreign key accepted")
	}
}

func TestKeySetJWKS(t *testing.T) {
	k1, k2 := newTestSigner(t), newTestSigner(t)
	keys := (KeySet{Current: k2, Previous: []*Signer{k1}}).JWKS()["keys"].([]any)
	if len(keys) != 2 || keys[0].(map[string]any)["kid"] != k2.KID || keys[1].(map[string]any)["kid"] != k1.KID {
		t.Fatalf("JWKS %v", keys)
	}
	if keys := (KeySet{Current: k2}).JWKS()["keys"].([]any); len(keys) != 1 {
		t.Fatalf("single-key JWKS %v", keys)
	}
}

func TestKeySetSignWithKID(t *testing.T) {
	k := newTestSigner(t)
	ks := KeySet{Current: k}
	tok, err := ks.SignAlgWithKID(RS256, map[string]any{"sub": "x"}, "JWT", "idpify-unknown-kid")
	if err != nil {
		t.Fatal(err)
	}
	if headerOf(t, tok)["kid"] != "idpify-unknown-kid" {
		t.Fatalf("header %v", headerOf(t, tok))
	}
	// Valid signature by the current key, but the kid is not published.
	if _, _, err := (&Signer{Key: k.Key, KID: "idpify-unknown-kid"}).Verify(tok); err != nil {
		t.Fatalf("signature: %v", err)
	}
	if _, _, err := ks.Verify(tok); err == nil {
		t.Fatal("unpublished kid accepted")
	}
}
