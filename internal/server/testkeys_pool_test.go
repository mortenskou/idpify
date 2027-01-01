package server

import "testing"

// The test key source gives each call its own valid 2048-bit key.
func TestFastRSAKeys(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for range 50 {
		k, err := newRSAKey()
		if err != nil {
			t.Fatal(err)
		}
		if k.N.BitLen() != 2048 || k.Validate() != nil {
			t.Fatalf("key of %d bits, valid: %v", k.N.BitLen(), k.Validate())
		}
		if seen[k.N.String()] {
			t.Fatal("the same key was handed out twice")
		}
		seen[k.N.String()] = true
	}
}
