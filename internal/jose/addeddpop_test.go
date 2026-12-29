package jose

import (
	"strings"
	"testing"
	"time"
)

// addedProof is a DPoP proof signed by s with its public JWK in the header
// (the JWK's alg, kid and use removed); jwk replaces that key when set.
func addedProof(t *testing.T, s *Signer, alg string, jwk map[string]any) string {
	t.Helper()
	if jwk == nil {
		jwk = s.JWK()
		delete(jwk, "alg")
		delete(jwk, "kid")
		delete(jwk, "use")
	}
	tok, err := s.signHeader(map[string]any{"typ": "dpop+jwt", "alg": alg, "jwk": jwk},
		map[string]any{"jti": "j", "htm": "POST", "htu": "http://idp.test/token", "iat": time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// oauth-clients "Proofs with the added algorithms", at unit level.
func TestVerifyDPoPProofAddedAlgs(t *testing.T) {
	t.Parallel()
	r, p, ed := newRSAKey(t), newP384Key(t), newEdKey(t)
	for _, s := range []*Signer{mustSignerAlg(t, RS384, r), mustSignerAlg(t, RS512, r), mustSignerAlg(t, ES384, p), mustSignerAlg(t, EdDSA, ed)} {
		proof := addedProof(t, s, s.Alg, nil)
		got, err := VerifyDPoPProof(proof)
		if err != nil {
			t.Fatalf("%s: %v", s.Alg, err)
		}
		// The thumbprint, computed here from the JWK members by RFC 7638.
		jwk := s.JWK()
		var canon string
		switch jwk["kty"] {
		case "RSA":
			canon = `{"e":"` + jwk["e"].(string) + `","kty":"RSA","n":"` + jwk["n"].(string) + `"}`
		case "EC":
			canon = `{"crv":"P-384","kty":"EC","x":"` + jwk["x"].(string) + `","y":"` + jwk["y"].(string) + `"}`
		case "OKP":
			canon = `{"crv":"Ed25519","kty":"OKP","x":"` + jwk["x"].(string) + `"}`
		}
		if got.Alg != s.Alg || got.JKT != sha256B64(canon) {
			t.Fatalf("%s: alg %s jkt %s, want %s", s.Alg, got.Alg, got.JKT, sha256B64(canon))
		}
		if _, err := VerifyDPoPProof(Tamper(proof)); err == nil {
			t.Fatalf("%s: tampered proof accepted", s.Alg)
		}
	}
}

// sha256B64 is the SHA-256 of s, base64url: the RFC 7638 thumbprint of a
// canonical JWK.
func sha256B64(s string) string {
	return b64.EncodeToString(hashOf(algTable[RS256].hash, s))
}

// oauth-clients "Added algorithm with the wrong key in a proof", at unit level.
func TestVerifyDPoPProofAddedAlgsWrongKey(t *testing.T) {
	t.Parallel()
	e256, p, ed := newECKey(t), newP384Key(t), newEdKey(t)
	p256jwk := mustSignerAlg(t, ES256, e256).JWK()
	delete(p256jwk, "alg")
	edJ := edJWK(ed, "")
	delete(edJ, "kid")
	ed448 := map[string]any{"kty": "OKP", "crv": "Ed448", "x": b64.EncodeToString(make([]byte, 57))}
	for _, c := range []struct{ name, proof string }{
		{"ES384 with a P-256 jwk", addedProof(t, mustSignerAlg(t, ES384, p), ES384, p256jwk)},
		{"EdDSA with a P-256 jwk", addedProof(t, mustSignerAlg(t, EdDSA, ed), EdDSA, p256jwk)},
		{"Ed448 jwk", addedProof(t, mustSignerAlg(t, EdDSA, ed), EdDSA, ed448)},
		{"ES256 with an Ed25519 jwk", addedProof(t, mustSignerAlg(t, ES256, e256), ES256, edJ)},
	} {
		if _, err := VerifyDPoPProof(c.proof); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
	// The error names the alg rule, so a client can fix the proof.
	_, err := VerifyDPoPProof(addedProof(t, mustSignerAlg(t, ES384, p), "PS384", nil))
	if err == nil || !strings.Contains(err.Error(), "PS384") {
		t.Fatalf("PS384: %v", err)
	}
}
