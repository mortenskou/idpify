package config

import (
	"strings"
	"testing"
)

// Spec: saml / SOAP URL configured
func TestLoadSOAPLogoutURL(t *testing.T) {
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`, "service_providers": [
		{"entity_id": "https://sp.test", "acs_urls": ["https://sp.test/acs"], "slo_url": "https://sp.test/slo", "slo_binding": "post",
		 "slo_soap_url": "https://sp.test/slo/soap"},
		{"entity_id": "https://b.test", "acs_urls": ["https://b.test/acs"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	a, b := c.ServiceProviders[0], c.ServiceProviders[1]
	if a.SLOSOAPURL != "https://sp.test/slo/soap" || a.SLOURL != "https://sp.test/slo" || a.SLOBinding != "post" {
		t.Fatalf("loaded %+v", a)
	}
	if b.SLOSOAPURL != "" {
		t.Fatalf("default not empty: %q", b.SLOSOAPURL)
	}
}

// Spec: saml / Invalid SOAP URL in the configuration
func TestLoadSOAPLogoutURLInvalid(t *testing.T) {
	for _, u := range []string{"/slo/soap", "ftp://sp.test/slo", "sp.test/slo", "https://", "javascript:alert(1)"} {
		_, err := Load(writeConfig(t, `{`+minimalAdmin+`, "service_providers": [
			{"entity_id": "https://sp.test", "acs_urls": ["https://sp.test/acs"], "slo_soap_url": "`+u+`"}]}`))
		if err == nil || !strings.Contains(err.Error(), "https://sp.test") || !strings.Contains(err.Error(), "slo_soap_url") {
			t.Errorf("%q: %v", u, err)
		}
	}
	if _, err := Load(writeConfig(t, `{`+minimalAdmin+`, "service_providers": [
		{"entity_id": "https://sp.test", "acs_urls": ["https://sp.test/acs"], "slo_soap_url": "http://localhost:9000/soap"}]}`)); err != nil {
		t.Fatalf("http URL refused: %v", err)
	}
}
