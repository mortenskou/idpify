package config

import (
	"strings"
	"testing"
	"time"
)

// GitHub (openspec change github-profile): the emulate.github settings.

// Spec: emulation-profiles / GitHub profile chosen
func TestGitHubSettings(t *testing.T) {
	t.Parallel()
	c, err := Load(writeConfig(t, `{"emulate": {"profile": "github"}, `+minimalAdmin+`}`))
	if err != nil {
		t.Fatal(err)
	}
	if g := c.GitHub(); c.Profile() != ProfileGitHub || g == nil || !g.Expiring() {
		t.Fatalf("github: profile %q, settings %+v", c.Profile(), g)
	}
	if c.Tokens.AccessTokenTTL.Duration != 8*time.Hour || c.Tokens.RefreshTokenTTL.Duration != 15897600*time.Second {
		t.Errorf("lifetimes %s %s, want GitHub's 8h and 184 days", c.Tokens.AccessTokenTTL.Duration, c.Tokens.RefreshTokenTTL.Duration)
	}
	c, err = Load(writeConfig(t, `{"emulate": {"profile": "github", "github": {"expiring_tokens": false}}, `+minimalAdmin+`}`))
	if err != nil || c.GitHub().Expiring() {
		t.Fatalf("expiring_tokens false: %v %+v", err, c.GitHub())
	}
	if c, err := Load(writeConfig(t, `{"emulate": {"profile": "none", "github": {"expiring_tokens": false}}, `+minimalAdmin+`}`)); err != nil || c.GitHub() != nil {
		t.Fatalf("github settings without the profile: %v", err)
	}
}

// Spec: emulation-profiles / GitHub fault outside the profile
func TestGitHubFaultOtherProfile(t *testing.T) {
	t.Parallel()
	_, err := Load(writeConfig(t, `{`+minimalAdmin+`,
	  "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["https://app.test/cb"], "fault": "github_null_email"}]}`))
	if err == nil || !strings.Contains(err.Error(), `fault "github_null_email" needs emulate.profile "github"`) {
		t.Fatalf("error %v", err)
	}
}
