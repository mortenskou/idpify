package config

import "testing"

// Spec: oidc / Algorithm refused
// (the configuration's half; the admin form and registration are in
// internal/server)
func TestAuthorizationAlgRefused(t *testing.T) {
	client := func(alg string) string {
		return `{` + minimalAdmin + `, "clients": [{"client_id": "web", "client_secret": "0123456789abcdef0123456789abcdef", "redirect_uris": ["http://a.test/cb"], "authorization_signed_response_alg": "` + alg + `"}]`
	}
	wantLoadErr(t, "ES256 not enabled", client("ES256")+`}`, `"web"`, "authorization_signed_response_alg", "ES256", "RS256")
	wantLoadErr(t, "HS256", client("HS256")+`, "signing": {"algorithms": ["HS256"]}}`, `"web"`, "authorization_signed_response_alg", "HS256", "authorization responses cannot be HS256")
	wantLoadErr(t, "none", client("none")+`}`, `"web"`, "authorization_signed_response_alg", "none")
	c, err := Load(writeConfig(t, client("ES256")+`, "signing": {"algorithms": ["ES256"]}}`))
	if err != nil || c.Clients[0].AuthorizationAlg != "ES256" {
		t.Fatalf("enabled: %v", err)
	}
}

// Spec: fault-injection / JARM fault names checked
func TestJARMFaultNames(t *testing.T) {
	client := func(fault string) string {
		return `{` + minimalAdmin + `, "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["http://a.test/cb"], "fault": "` + fault + `"}]}`
	}
	wantLoadErr(t, "jarm_unsigned", client("jarm_unsigned"), `"web"`, "fault", "jarm_unsigned", "jarm_alg_none", "jarm_bad_signature")
	for _, f := range []string{"jarm_expired", "jarm_wrong_audience", "jarm_wrong_issuer", "jarm_bad_signature", "jarm_alg_none"} {
		if _, err := Load(writeConfig(t, client(f))); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}
