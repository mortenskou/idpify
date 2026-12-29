package config

import (
	"testing"
	"time"
)

// Spec: signing-keys / Invalid number of previous keys
func TestPreviousKeysInvalid(t *testing.T) {
	t.Parallel()
	for _, n := range []string{"0", "6", "-1"} {
		wantLoadErr(t, n, `{`+minimalAdmin+`, "signing": {"previous_keys": `+n+`}}`, "signing.previous_keys", n)
	}
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`}`))
	if err != nil || c.PreviousKeys() != 1 {
		t.Fatalf("default: %v %d", err, c.PreviousKeys())
	}
	c, err = Load(writeConfig(t, `{`+minimalAdmin+`, "signing": {"previous_keys": 5}}`))
	if err != nil || c.PreviousKeys() != 5 {
		t.Fatalf("five: %v", err)
	}
}

// Spec: signing-keys / Invalid rotation settings
// (keep_previous with several previous keys)
func TestKeyRotationKeepWithPreviousKeys(t *testing.T) {
	t.Parallel()
	wantLoadErr(t, "keep over every times three", `{`+minimalAdmin+`, "signing": {"previous_keys": 3, "rotation": {"every": "24h", "keep_previous": "73h"}}}`,
		"signing.rotation.keep_previous", "previous_keys")
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`, "signing": {"previous_keys": 3, "rotation": {"every": "24h", "keep_previous": "72h"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, keep := c.KeyRotation(); keep != 72*time.Hour {
		t.Fatalf("keep %s, want 72h", keep)
	}
}
