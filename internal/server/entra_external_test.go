package server

import (
	"net/url"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// Entra External ID (openspec change b2c-profile): the Entra profile's
// external_id setting.

const externalTenant = "6f1c2e4a-0b9d-4c3e-8a7f-123456789abc"

// entraTenantChecks fetches the tenant's and common's discovery and the
// user realm, and sends the password grant to the tenant token path.
func entraTenantChecks(t *testing.T, e *env) (tenant, common, realm int, grant map[string]any, grantStatus int) {
	t.Helper()
	tenant, _, _ = e.getJSON("/" + externalTenant + "/v2.0/.well-known/openid-configuration")
	common, _, _ = e.getJSON("/common/v2.0/.well-known/openid-configuration")
	realm, _, _ = e.getJSON("/common/userrealm/alice")
	grantStatus, grant = e.postAt("/"+externalTenant+"/oauth2/v2.0/token", url.Values{"grant_type": {"password"},
		"username": {"alice"}, "password": {"alice-pass"}, "scope": {"openid"}}, "web", "web-secret")
	return
}

func entraEnv(t *testing.T, external bool) *env {
	block := `"emulate": {"profile": "entra", "entra": {"tenant_id": "` + externalTenant + `"}},`
	if external {
		block = `"emulate": {"profile": "entra", "entra": {"tenant_id": "` + externalTenant + `", "external_id": true}},`
	}
	return newEnvJSON(t, block, func(c *config.Config) { c.TestMode.PasswordGrant = true })
}

// Spec: emulation-profiles / External ID tenant
func TestEntraExternalID(t *testing.T) {
	t.Parallel()
	e := entraEnv(t, true)
	tenant, common, realm, grant, st := entraTenantChecks(t, e)
	if tenant != 200 || common != 404 || realm != 404 {
		t.Errorf("tenant %d, common %d, user realm %d", tenant, common, realm)
	}
	if codes, _ := grant["error_codes"].([]any); st != 400 || grant["error"] != "unsupported_grant_type" || len(codes) != 1 || codes[0] != float64(70003) {
		t.Errorf("password grant: %d %v", st, grant)
	}
	_, body := e.browserSignedIn("admin", "admin-pass").get("/admin")
	if m := instanceRow.FindStringSubmatch(body); m == nil || strings.TrimSpace(m[1]) != "Entra External ID" {
		t.Errorf("Instance card row: %v", m)
	}
}

// Spec: emulation-profiles / Workforce tenant unchanged
func TestEntraWorkforceUnchanged(t *testing.T) {
	t.Parallel()
	_, common, _, grant, st := entraTenantChecks(t, entraEnv(t, false))
	if common != 200 || st != 200 {
		t.Errorf("common %d, password grant %d %v", common, st, grant)
	}
}
