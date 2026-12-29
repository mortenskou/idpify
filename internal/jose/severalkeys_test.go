package jose

import (
	"crypto"
	"testing"
)

// Several previous keys (openspec change several-previous-keys).

func TestKeySetSeveralPrevious(t *testing.T) {
	t.Parallel()
	rs := func() *Signer { return mustSignerAlg(t, RS256, newRSAKey(t)) }
	es := func() *Signer { return mustSignerAlg(t, ES256, crypto.Signer(newECKey(t))) }
	r0, r1, r2, r3 := rs(), rs(), rs(), rs()
	e0, e1, e2 := es(), es(), es()
	ks := KeySet{Current: r0, Previous: []*Signer{r1, r2, r3}, Others: map[string]Pair{ES256: {Current: e0, Previous: []*Signer{e1, e2}}}}
	// Current keys first, then the previous keys newest first, index by
	// index across the algorithms.
	want := []*Signer{r0, e0, r1, e1, r2, e2, r3}
	got := ks.Signers()
	if len(got) != len(want) {
		t.Fatalf("%d signers, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("signer %d is %s, want %s", i, got[i].KID, want[i].KID)
		}
	}
	for _, s := range []*Signer{r3, e2} {
		tok, err := s.Sign(map[string]any{"sub": "alice"}, "JWT")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := ks.Verify(tok); err != nil {
			t.Errorf("a token of the oldest %s key: %v", s.alg(), err)
		}
	}
	if p, _ := ks.Pair(RS256); len(p.Previous) != 3 || p.Previous[0] != r1 {
		t.Fatalf("RS256 pair %+v", p)
	}
}
