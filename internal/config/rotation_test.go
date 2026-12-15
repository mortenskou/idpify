package config

import (
	"testing"
	"time"
)

func TestKeyRotationSetting(t *testing.T) {
	t.Parallel()
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`}`))
	if err != nil {
		t.Fatal(err)
	}
	if every, _ := c.KeyRotation(); every != 0 {
		t.Errorf("rotation without the setting: every %s", every)
	}
	c, err = Load(writeConfig(t, `{`+minimalAdmin+`, "signing": {"rotation": {"every": "24h", "keep_previous": "2h"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if every, keep := c.KeyRotation(); every != 24*time.Hour || keep != 2*time.Hour {
		t.Errorf("every %s keep %s", every, keep)
	}
}

// Spec: signing-keys / Default grace period
func TestKeyRotationDefaultKeep(t *testing.T) {
	t.Parallel()
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`, "tokens": {"access_token_ttl": "1h", "id_token_ttl": "3h"}, "signing": {"rotation": {"every": "24h"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, keep := c.KeyRotation(); keep != 3*time.Hour {
		t.Errorf("default keep %s, want the longer token lifetime 3h", keep)
	}
	// Capped at every.
	c, err = Load(writeConfig(t, `{`+minimalAdmin+`, "tokens": {"id_token_ttl": "3h"}, "signing": {"rotation": {"every": "2h"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, keep := c.KeyRotation(); keep != 2*time.Hour {
		t.Errorf("default keep %s, want every (2h)", keep)
	}
}

// Spec: signing-keys / Invalid rotation settings
func TestKeyRotationInvalid(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ body, member string }{
		"short every":       {`{"every": "30s"}`, "every"},
		"keep over every":   {`{"every": "24h", "keep_previous": "48h"}`, "keep_previous"},
		"keep zero":         {`{"every": "24h", "keep_previous": "0s"}`, "keep_previous"},
		"only keep":         {`{"keep_previous": "1h"}`, "every"},
		"unknown member at": {`{"every": "24h", "at": "03:00"}`, "at"},
	} {
		wantLoadErr(t, name, `{`+minimalAdmin+`, "signing": {"rotation": `+tc.body+`}}`, "rotation", tc.member)
	}
}
