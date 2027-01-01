package config

import (
	"strings"
	"testing"
	"time"
)

// AD FS (openspec change adfs-profile): the emulate.adfs settings.

// Spec: emulation-profiles / AD FS domain defaults to the issuer host
func TestADFSSettings(t *testing.T) {
	t.Parallel()
	load := func(body string) (*Config, error) {
		t.Helper()
		return Load(writeConfig(t, `{"issuer": "https://idp.test:8443", `+body+`, `+minimalAdmin+`}`))
	}
	c, err := load(`"emulate": {"profile": "adfs"}`)
	if err != nil {
		t.Fatal(err)
	}
	if a := c.ADFS(); c.Profile() != ProfileADFS || a == nil || a.Domain != "idp.test" {
		t.Fatalf("adfs: profile %q, settings %+v", c.Profile(), a)
	}
	if c.Tokens.RefreshTokenTTL.Duration != 8*time.Hour {
		t.Errorf("refresh token lifetime %s, want AD FS's 8h", c.Tokens.RefreshTokenTTL.Duration)
	}
	c, err = load(`"emulate": {"profile": "adfs", "adfs": {"domain": "Contoso.COM"}}`)
	if err != nil || c.ADFS().Domain != "contoso.com" {
		t.Fatalf("adfs with a domain: %v %+v", err, c.ADFS())
	}
	if c, err := load(`"emulate": {"profile": "none", "adfs": {"domain": "contoso.com"}}`); err != nil || c.ADFS() != nil {
		t.Fatalf("adfs settings without the profile: %v", err)
	}
}

// Spec: emulation-profiles / AD FS domain refused
func TestADFSSettingsRefused(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		`"emulate": {"profile": "adfs", "adfs": {"domain": "not a domain"}}`,
		`"emulate": {"profile": "none", "adfs": {"domain": "-bad.test"}}`,
	} {
		if _, err := Load(writeConfig(t, `{`+body+`, `+minimalAdmin+`}`)); err == nil || !strings.Contains(err.Error(), "emulate.adfs.domain") {
			t.Errorf("%s: error %v", body, err)
		}
	}
	_, err := Load(writeConfig(t, `{`+minimalAdmin+`,
	  "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["https://app.test/cb"], "fault": "adfs_no_upn"}]}`))
	if err == nil || !strings.Contains(err.Error(), `fault "adfs_no_upn" needs emulate.profile "adfs"`) {
		t.Fatalf("fault outside the profile: %v", err)
	}
}
