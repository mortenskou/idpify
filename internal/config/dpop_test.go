package config

import (
	"strings"
	"testing"
)

// DPoP client settings (openspec change dpop).

func TestDPoPClientSettings(t *testing.T) {
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`, "clients": [{"client_id": "spa", "public": true, "redirect_uris": ["http://spa.test/cb"],
		"dpop_bound_access_tokens": true, "dpop_nonce": true}, {"client_id": "web", "client_secret": "s", "redirect_uris": ["http://app.test/cb"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Clients[0].DPoPBoundAccessTokens || !c.Clients[0].DPoPNonce {
		t.Fatalf("spa: %+v", c.Clients[0])
	}
	if c.Clients[1].DPoPBoundAccessTokens || c.Clients[1].DPoPNonce {
		t.Fatalf("web is on by default: %+v", c.Clients[1])
	}
}

// Spec: oauth-clients / Unknown DPoP fault name
func TestDPoPFaultNames(t *testing.T) {
	load := func(fault string) error {
		_, err := Load(writeConfig(t, `{`+minimalAdmin+`, "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["http://app.test/cb"], "fault": "`+fault+`"}]}`))
		return err
	}
	for _, f := range []string{"dpop_wrong_jkt", "dpop_no_cnf"} {
		if err := load(f); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	err := load("dpop_wrong_key")
	if err == nil || !strings.Contains(err.Error(), "dpop_wrong_key") || !strings.Contains(err.Error(), "dpop_wrong_jkt") || !strings.Contains(err.Error(), "dpop_no_cnf") {
		t.Fatalf("unknown fault: %v", err)
	}
}
