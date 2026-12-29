package server

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// Spec: emulation-profiles / Admin form under Google
func TestGoogleAdminFormRS256Only(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleWith(""), withAlgs("PS256"))
	a, csrf := e.signIn("admin", "admin-pass")
	_, page := a.get("/admin/clients/web")
	// IdPify's own signing algorithms; the CIBA select lists what the
	// client signs its requests with, which the profile does not limit.
	for _, name := range []string{"id_token_signed_response_alg", "access_token_signed_response_alg", "authorization_signed_response_alg", "userinfo_signed_response_alg"} {
		sel, ok := selectOf(page, name)
		if !ok {
			t.Fatalf("no %s select", name)
		}
		if strings.Contains(sel, `value="PS256"`) {
			t.Errorf("the %s select offers PS256 under the Google profile", name)
		}
	}
	res, body := a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"},
		"id_token_signed_response_alg": {"PS256"}})
	if res.StatusCode != 400 || !strings.Contains(strings.ToLower(body), "google") {
		t.Fatalf("save: %d", res.StatusCode)
	}
	if c, _ := e.srv.store.Client("web"); c.IDTokenAlg != "" {
		t.Fatalf("saved %+v", c)
	}
}

// Spec: emulation-profiles / Registration under Firebase
func TestFirebaseRegistrationRS256Only(t *testing.T) {
	t.Parallel()
	e := newFirebase(t, firebaseWith(`"project_id": "demo-idpify"`), chain(withAlgs("ES256"), withRegistration))
	n := len(e.srv.store.Clients())
	st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://app.test/cb"],"id_token_signed_response_alg":"ES256"}`)
	if st != 400 || out["error"] != "invalid_client_metadata" {
		t.Fatalf("ES256: %d %v", st, out)
	}
	if len(e.srv.store.Clients()) != n {
		t.Error("a client was stored")
	}
}

// Spec: emulation-profiles / Stored client under Google
func TestGoogleStoredClientAlgorithm(t *testing.T) {
	t.Parallel()
	e, _ := diskEnv(t, withAlgs("PS256"))
	a, csrf := e.signIn("admin", "admin-pass")
	res, _ := a.post("/admin/clients/new", url.Values{"csrf": {csrf}, "client_id": {"pss-app"}, "redirect_uris": {"http://pss.test/cb"},
		"id_token_signed_response_alg": {"PS256"}})
	if res.StatusCode != 303 && res.StatusCode != 302 {
		t.Fatalf("save: %d", res.StatusCode)
	}
	err := e.restart(func(c *config.Config) { c.Emulate.Profile = config.ProfileGoogle })
	if err == nil || !strings.Contains(err.Error(), `"pss-app"`) || !strings.Contains(err.Error(), "id_token_signed_response_alg") ||
		!strings.Contains(err.Error(), "google") {
		t.Fatalf("startup error %v", err)
	}
}

// Spec: emulation-profiles / Google discovery lists RS256 only
func TestGoogleDiscoveryRS256Only(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleWith(""), withAlgs("PS256", "ES256"))
	got, _ := json.Marshal(e.discovery("/.well-known/openid-configuration")["id_token_signing_alg_values_supported"])
	if string(got) != `["RS256"]` {
		t.Errorf("algorithms %s", got)
	}
}

// Spec: emulation-profiles / Other profiles keep the algorithms
func TestEntraClientPS256Token(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAlgs("PS256"), withTenant, withClientAlgs("web", "PS256", "")))
	_, tok := e.codeFlow("/authorize", "/token", "openid")
	e.wantSignedBy("ID token", tok["id_token"].(string), "PS256")
}

// selectOf returns the select element named name in a page.
func selectOf(page, name string) (string, bool) {
	i := strings.Index(page, `name="`+name+`"`)
	if i < 0 {
		return "", false
	}
	j := strings.Index(page[i:], "</select>")
	if j < 0 {
		return "", false
	}
	return page[i : i+j], true
}
