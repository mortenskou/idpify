package config

import (
	"slices"
	"strings"
	"testing"
)

// Google and Firebase compatibility (openspec change emulate-google): the
// emulate.google and emulate.firebase settings and their validation.

func TestGoogleProfileSettings(t *testing.T) {
	t.Parallel()
	load := func(emulate string) (*Config, error) {
		t.Helper()
		return Load(writeConfig(t, `{"emulate": `+emulate+`, `+minimalAdmin+`}`))
	}

	// Spec: emulation-profiles / Google profile chosen
	c, err := load(`{"profile": "google"}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Profile() != ProfileGoogle || c.Google() == nil || c.Google().Issuer != IssuerProvider || len(c.Google().HostedDomains) != 0 {
		t.Fatalf("google with no settings: profile %q, settings %+v", c.Profile(), c.Google())
	}
	c, err = load(`{"profile": "google", "google": {"issuer": "local"}}`)
	if err != nil || c.Google().Issuer != IssuerLocal {
		t.Fatalf("local issuer: %v %+v", err, c.Google())
	}
	// Without the profile the accessor says nothing.
	if c, err := load(`{"profile": "none", "google": {"issuer": "local"}}`); err != nil || c.Google() != nil {
		t.Fatalf("google settings without the profile: %v %+v", err, c.Google())
	}

	// Spec: emulation-profiles / Hosted domains stored in lower case
	c, err = load(`{"profile": "google", "google": {"hosted_domains": ["Example.COM"]}}`)
	if err != nil || !slices.Equal(c.Google().HostedDomains, []string{"example.com"}) {
		t.Fatalf("hosted domains: %v %v", err, c.Google())
	}

	// Spec: emulation-profiles / Invalid Google settings
	for _, profile := range []string{"google", "none"} {
		for setting, body := range map[string]string{
			`"issuer": "google"`:                                    "emulate.google.issuer",
			`"issuer": "Local"`:                                     "emulate.google.issuer",
			`"hosted_domains": [""]`:                                "emulate.google.hosted_domains",
			`"hosted_domains": ["@example.com"]`:                    "emulate.google.hosted_domains",
			`"hosted_domains": ["*.example.com"]`:                   "emulate.google.hosted_domains",
			`"hosted_domains": ["example.com/x"]`:                   "emulate.google.hosted_domains",
			`"hosted_domains": ["example .com"]`:                    "emulate.google.hosted_domains",
			`"hosted_domains": ["example.com", "Example.com"]`:      "emulate.google.hosted_domains",
			`"hosted_domains": ["example.com", "x.test", "x.test"]`: "emulate.google.hosted_domains",
		} {
			_, err := load(`{"profile": "` + profile + `", "google": {` + setting + `}}`)
			if err == nil || !strings.Contains(err.Error(), body) {
				t.Errorf("profile %s, %s: error %v", profile, setting, err)
			}
		}
	}

	// Spec: emulation-profiles / Profile name in the accepted values (Google)
	_, err = load(`{"profile": "Google"}`)
	if err == nil || !strings.Contains(err.Error(), "emulate.profile") || !strings.Contains(err.Error(), "google") || !strings.Contains(err.Error(), "firebase") {
		t.Errorf("profile Google: error %v", err)
	}
}

func TestFirebaseProfileSettings(t *testing.T) {
	t.Parallel()
	load := func(emulate string) (*Config, error) {
		t.Helper()
		return Load(writeConfig(t, `{"emulate": `+emulate+`, `+minimalAdmin+`}`))
	}

	// Spec: emulation-profiles / Firebase profile chosen
	c, err := load(`{"profile": "firebase", "firebase": {"project_id": "demo-idpify"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Profile() != ProfileFirebase || c.Firebase() == nil || c.Firebase().ProjectID != "demo-idpify" || c.Firebase().Issuer != IssuerProvider {
		t.Fatalf("firebase: profile %q, settings %+v", c.Profile(), c.Firebase())
	}
	if c, err := load(`{"profile": "none", "firebase": {"project_id": "demo-idpify"}}`); err != nil || c.Firebase() != nil {
		t.Fatalf("firebase settings without the profile: %v %+v", err, c.Firebase())
	}

	// Spec: emulation-profiles / Missing project ID
	for _, body := range []string{`{"profile": "firebase"}`, `{"profile": "firebase", "firebase": {}}`, `{"profile": "firebase", "firebase": {"project_id": ""}}`} {
		if _, err := load(body); err == nil || !strings.Contains(err.Error(), "emulate.firebase.project_id") {
			t.Errorf("%s: error %v", body, err)
		}
	}

	// Spec: emulation-profiles / Malformed project ID
	for _, profile := range []string{"firebase", "none"} {
		for _, id := range []string{"demo", "Demo-idpify", "1demo-idpify", "demo-idpify-", "demo_idpify", "static", "account",
			"authorize", "userinfo", strings.Repeat("a", 31)} {
			_, err := load(`{"profile": "` + profile + `", "firebase": {"project_id": "` + id + `"}}`)
			if err == nil || !strings.Contains(err.Error(), "emulate.firebase.project_id") {
				t.Errorf("profile %s, project %q: error %v", profile, id, err)
			}
		}
	}

	// Spec: emulation-profiles / Invalid issuer setting
	_, err = load(`{"profile": "firebase", "firebase": {"project_id": "demo-idpify", "issuer": "firebase"}}`)
	if err == nil || !strings.Contains(err.Error(), "emulate.firebase.issuer") {
		t.Errorf("issuer firebase: error %v", err)
	}
	c, err = load(`{"profile": "firebase", "firebase": {"project_id": "demo-idpify", "issuer": "local"}}`)
	if err != nil || c.Firebase().Issuer != IssuerLocal {
		t.Errorf("issuer local: %v %+v", err, c.Firebase())
	}
}

// TestGoogleFirebaseFaultsNeedProfile checks that the profile faults load
// only with their profile.
func TestGoogleFirebaseFaultsNeedProfile(t *testing.T) {
	t.Parallel()
	load := func(emulate, fault string) error {
		t.Helper()
		_, err := Load(writeConfig(t, `{"emulate": `+emulate+`, `+minimalAdmin+`, "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["http://app.test/cb"], "fault": "`+fault+`"}]}`))
		return err
	}
	google := `{"profile": "google"}`
	firebase := `{"profile": "firebase", "firebase": {"project_id": "demo-idpify"}}`
	for _, f := range []string{"google_wrong_hd", "google_email_unverified", "google_issuer_without_scheme", "google_no_refresh_token"} {
		if err := load(google, f); err != nil {
			t.Errorf("%s under google: %v", f, err)
		}
	}
	if err := load(firebase, "firebase_wrong_project"); err != nil {
		t.Errorf("firebase_wrong_project under firebase: %v", err)
	}
	// Spec: emulation-profiles / Google fault without the profile
	for _, emulate := range []string{`{"profile": "none"}`, firebase} {
		err := load(emulate, "google_wrong_hd")
		if err == nil || !strings.Contains(err.Error(), "google_wrong_hd") || !strings.Contains(err.Error(), `"google"`) {
			t.Errorf("google_wrong_hd under %s: error %v", emulate, err)
		}
	}
	// Spec: emulation-profiles / Firebase fault without the profile
	err := load(google, "firebase_wrong_project")
	if err == nil || !strings.Contains(err.Error(), "firebase_wrong_project") || !strings.Contains(err.Error(), `"firebase"`) {
		t.Errorf("firebase_wrong_project under google: error %v", err)
	}
}

// TestFirebaseToolkitSettings checks emulate.firebase.toolkit_client and
// emulate.firebase.api_key (openspec change firebase-identity-toolkit).
func TestFirebaseToolkitSettings(t *testing.T) {
	t.Parallel()
	const clients = `"clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["http://app.test/cb"]},
		{"client_id": "asks", "client_secret": "s", "redirect_uris": ["http://app.test/cb"], "consent": true}]`
	load := func(profile, firebase string) (*Config, error) {
		t.Helper()
		return Load(writeConfig(t, `{"emulate": {"profile": "`+profile+`", "firebase": `+firebase+`}, `+minimalAdmin+`, `+clients+`}`))
	}

	// Spec: emulation-profiles / Toolkit settings accepted
	c, err := load("firebase", `{"project_id": "demo-idpify", "toolkit_client": "web", "api_key": "test-key"}`)
	if err != nil {
		t.Fatal(err)
	}
	if f := c.Firebase(); f.ToolkitClient != "web" || f.APIKey != "test-key" {
		t.Fatalf("toolkit settings: %+v", f)
	}

	// Spec: emulation-profiles / Invalid toolkit settings
	for _, profile := range []string{"firebase", "none"} {
		for setting, name := range map[string]string{
			`"toolkit_client": "nobody"`:                    "emulate.firebase.toolkit_client",
			`"toolkit_client": "asks"`:                      "emulate.firebase.toolkit_client",
			`"toolkit_client": "web", "api_key": "bad key"`: "emulate.firebase.api_key",
			`"toolkit_client": "web", "api_key": "kéy"`:     "emulate.firebase.api_key",
		} {
			_, err := load(profile, `{"project_id": "demo-idpify", `+setting+`}`)
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("profile %s, %s: error %v", profile, setting, err)
			}
		}
	}
}
