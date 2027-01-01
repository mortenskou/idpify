package config

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// SCIM provisioning targets (openspec change scim-provisioning).

// Spec: provisioning / Invalid target (provisioning)
func TestProvisioningTargetInvalid(t *testing.T) {
	t.Parallel()
	target := func(extra string) string {
		return `{` + minimalAdmin + `, "provisioning": [{"id": "app", "base_url": "http://app.test/scim/v2"` + extra + `}]}`
	}
	for name, c := range map[string]struct {
		body  string
		parts []string
	}{
		"blank id":         {`{` + minimalAdmin + `, "provisioning": [{"id": " ", "base_url": "http://app.test/scim"}]}`, []string{"provisioning", "id"}},
		"missing id":       {`{` + minimalAdmin + `, "provisioning": [{"base_url": "http://app.test/scim"}]}`, []string{"provisioning", "id"}},
		"duplicate id":     {`{` + minimalAdmin + `, "provisioning": [{"id": "app", "base_url": "http://a.test/scim"}, {"id": "app", "base_url": "http://b.test/scim"}]}`, []string{"duplicate", `"app"`}},
		"relative URL":     {`{` + minimalAdmin + `, "provisioning": [{"id": "app", "base_url": "/scim"}]}`, []string{`"app"`, "base_url"}},
		"ftp URL":          {`{` + minimalAdmin + `, "provisioning": [{"id": "app", "base_url": "ftp://app.test/scim"}]}`, []string{`"app"`, "base_url"}},
		"query":            {`{` + minimalAdmin + `, "provisioning": [{"id": "app", "base_url": "http://app.test/scim?x=1"}]}`, []string{`"app"`, "base_url"}},
		"user info":        {`{` + minimalAdmin + `, "provisioning": [{"id": "app", "base_url": "http://u:p@app.test/scim"}]}`, []string{`"app"`, "base_url"}},
		"fragment":         {`{` + minimalAdmin + `, "provisioning": [{"id": "app", "base_url": "http://app.test/scim#x"}]}`, []string{`"app"`, "base_url"}},
		"no base URL":      {`{` + minimalAdmin + `, "provisioning": [{"id": "app"}]}`, []string{`"app"`, "base_url"}},
		"deprovision":      {target(`, "deprovision": "remove"`), []string{`"app"`, "deprovision", "disable", "delete"}},
		"patch style":      {target(`, "patch_style": "okta"`), []string{`"app"`, "patch_style", "standard", "entra"}},
		"fault":            {target(`, "fault": "slow"`), []string{`"app"`, "fault", "wrong_token", "no_token"}},
		"unknown field":    {target(`, "secret": "x"`), []string{"secret"}},
		"enabled a string": {target(`, "enabled": "yes"`), []string{"enabled"}},
	} {
		wantLoadErr(t, name, c.body, c.parts...)
	}
}

// Spec: provisioning / Target from the configuration
// The configuration's half: the token is taken from the environment.
// Not parallel: it sets an environment variable.
func TestProvisioningTargetLoads(t *testing.T) {
	t.Setenv("SCIM_TOKEN", "s3cret")
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`, "provisioning": [
		{"id": "app", "name": "The app", "base_url": "http://app.test/scim/v2/", "token": "${SCIM_TOKEN}",
		 "scope_groups": ["app-users"], "provision_groups": true, "deprovision": "delete", "patch_style": "entra", "fault": "wrong_token"},
		{"id": "other", "base_url": "https://other.test/scim", "enabled": false, "fault": "no_token"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Provisioning) != 2 {
		t.Fatalf("targets %+v", c.Provisioning)
	}
	a, b := c.Provisioning[0], c.Provisioning[1]
	if a.ID != "app" || a.Name != "The app" || a.BaseURL != "http://app.test/scim/v2" || a.Token != "s3cret" ||
		!reflect.DeepEqual(a.ScopeGroups, []string{"app-users"}) || !a.ProvisionGroups || a.Deprovision != "delete" ||
		a.PatchStyle != "entra" || a.Fault != "wrong_token" || !a.IsEnabled() {
		t.Errorf("app: %+v", a)
	}
	// Defaults: enabled, disable on deprovisioning, the standard style.
	if b.IsEnabled() || b.Deprovision != "disable" || b.PatchStyle != "standard" || b.Token != "" || b.Fault != "no_token" {
		t.Errorf("other: %+v", b)
	}
	c, err = Load(writeConfig(t, `{`+minimalAdmin+`, "provisioning": [{"id": "x", "base_url": "http://x.test/scim"}]}`))
	if err != nil || !c.Provisioning[0].IsEnabled() || c.Provisioning[0].Deprovision != "disable" || c.Provisioning[0].PatchStyle != "standard" {
		t.Fatalf("defaults: %+v %v", c, err)
	}
}

// Spec: provisioning / Invalid cycle interval
// The configuration's half; the admin form's is in internal/server.
func TestProvisioningCycleInterval(t *testing.T) {
	t.Parallel()
	target := func(v string) string {
		return `{` + minimalAdmin + `, "provisioning": [{"id": "app", "base_url": "http://app.test/scim/v2", "cycle_interval": ` + v + `}]}`
	}
	for _, v := range []string{`"30s"`, `"25h"`, `"soon"`, `"-40m"`} {
		wantLoadErr(t, v, target(v), `"app"`, "cycle_interval")
	}
	// A number is refused by the JSON decoder, before the target check.
	wantLoadErr(t, "a number", target(`40`), "cycle_interval")
	for v, want := range map[string]time.Duration{`"1m"`: time.Minute, `"40m"`: 40 * time.Minute, `"24h"`: 24 * time.Hour, `""`: 0} {
		c, err := Parse("test", []byte(target(v)))
		if err != nil {
			t.Errorf("%s: %v", v, err)
			continue
		}
		if got := CycleDuration(c.Provisioning[0].CycleInterval); got != want {
			t.Errorf("%s: CycleEvery %v, want %v", v, got, want)
		}
	}
	if err := CheckCycleInterval("40m"); err != nil {
		t.Errorf("CheckCycleInterval 40m: %v", err)
	}
	if err := CheckCycleInterval("59s"); err == nil || !strings.Contains(err.Error(), "cycle_interval") {
		t.Errorf("CheckCycleInterval 59s: %v", err)
	}
}
