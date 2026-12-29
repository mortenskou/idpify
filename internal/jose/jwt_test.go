package jose

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"
)

func TestSignVerify(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	s, _ := NewSigner(k)
	now := time.Now()
	tok, err := s.Sign(map[string]any{"sub": "u1", "exp": now.Add(time.Minute).Unix()}, "JWT")
	if err != nil {
		t.Fatal(err)
	}
	_, c, err := s.Verify(tok)
	if err != nil || c["sub"] != "u1" {
		t.Fatalf("verify: %v %v", err, c)
	}
	if err := CheckTimes(c, now, 0); err != nil {
		t.Fatal(err)
	}
	if err := CheckTimes(c, now.Add(2*time.Minute), 0); err != ErrExpired {
		t.Fatalf("want expired, got %v", err)
	}
	if _, _, err := s.Verify(Tamper(tok)); err != ErrSignature {
		t.Fatalf("tampered token: %v", err)
	}
}

// TestHalfHashVectors checks HalfHash against the c_hash and at_hash of the
// examples in OpenID Connect Core 1.0, Appendix A.4 and A.3.
func TestHalfHashVectors(t *testing.T) {
	for _, v := range []struct{ value, want string }{
		{"Qcb0Orv1zh30vL1MPRsbm-diHiMwcLyZvn1arpZv-Jxf_11jnpEX3Tgfvk", "LDktKdoQak3Pk0cnXxCltA"}, // c_hash, A.4
		{"jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y", "77QmUPtjPfzWtF2AnpK9RQ"},                // at_hash, A.3
	} {
		if got := HalfHash(RS256, v.value); got != v.want {
			t.Errorf("HalfHash(%q) = %s, want %s", v.value, got, v.want)
		}
	}
}
