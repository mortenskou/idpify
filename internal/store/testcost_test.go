package store

import (
	"strings"
	"testing"
)

// Not parallel: it changes the package's hash cost for a moment.
func TestFastHashesForTests(t *testing.T) {
	restore := FastHashesForTests()
	h, err := HashPassword("pw")
	restore()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "pbkdf2-sha256$1000$") {
		t.Errorf("hash with the test cost %q, want 1000 iterations", h)
	}
	if !CheckPassword(h, "pw") || CheckPassword(h, "other") {
		t.Error("a hash made with the test cost does not check like any other")
	}
	if h, _ := HashPassword("pw"); !strings.HasPrefix(h, "pbkdf2-sha256$210000$") {
		t.Errorf("after restore: %q, want the production cost back", h)
	}
}
