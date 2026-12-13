package totp

import (
	"encoding/base32"
	"testing"
	"time"
)

func TestRFC6238(t *testing.T) {
	secret := []byte("12345678901234567890")
	// RFC 6238 SHA-1 vectors, truncated to 6 digits.
	cases := map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"}
	for ts, want := range cases {
		if got := CodeAt(secret, ts/Period); got != want {
			t.Errorf("t=%d got %s want %s", ts, got, want)
		}
	}
}

func TestValidateReplay(t *testing.T) {
	s := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	now := time.Unix(1234567890, 0)
	code, _ := Code(s, now)
	step, ok := Validate(s, code, now, 1, 0)
	if !ok {
		t.Fatal("valid code rejected")
	}
	if _, ok := Validate(s, code, now, 1, step); ok {
		t.Fatal("replayed code accepted")
	}
	if _, ok := Validate(s, "000000", now, 1, 0); ok && code != "000000" {
		t.Fatal("wrong code accepted")
	}
}
