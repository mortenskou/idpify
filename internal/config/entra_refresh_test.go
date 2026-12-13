package config

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

// Under the Entra profile an unset refresh_token_ttl is Entra's 90 days
// (openspec change entra-refresh-semantics); a set value applies as
// everywhere, and the default survives writing the config out.
func TestEntraRefreshTTLDefault(t *testing.T) {
	t.Parallel()
	const tid = `"6f1c2e4a-0b9d-4c3e-8a7f-123456789abc"`
	for _, c := range []struct {
		name, body string
		want       time.Duration
	}{
		{"emulate block", `"emulate": {"profile": "entra", "entra": {"tenant_id": ` + tid + `}}`, 90 * 24 * time.Hour},
		{"deprecated block", `"entra": {"tenant_id": ` + tid + `}`, 90 * 24 * time.Hour},
		{"set", `"emulate": {"profile": "entra", "entra": {"tenant_id": ` + tid + `}}, "tokens": {"refresh_token_ttl": "1h"}`, time.Hour},
		{"no profile", `"tokens": {}`, 24 * time.Hour},
	} {
		cfg, err := Load(writeConfig(t, `{`+c.body+`, `+minimalAdmin+`}`))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := cfg.Tokens.RefreshTokenTTL.Duration; got != c.want {
			t.Errorf("%s: refresh_token_ttl %s, want %s", c.name, got, c.want)
		}
		b, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		again, err := Load(writeConfig(t, string(b)))
		if err != nil || !reflect.DeepEqual(cfg, again) {
			t.Errorf("%s: round trip changed the config: %v", c.name, err)
		}
	}
}
