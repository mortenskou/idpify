package server

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// Starts that change users through the configuration file (openspec change
// reseed-and-retire).

// withOverwrite sets seed_mode overwrite.
func withOverwrite(c *config.Config) { c.SeedMode = config.SeedOverwrite }

// setUserPassword changes a configured user's password.
func setUserPassword(name, pw string) func(*config.Config) {
	return func(c *config.Config) {
		for i := range c.Users {
			if c.Users[i].Username == name {
				c.Users[i].Password = pw
				return
			}
		}
		panic("no user " + name)
	}
}

// cliRefreshTokenFor signs user in to the public client cli and redeems the
// code at the Entra tenant token endpoint, returning the refresh token.
func (e *env) cliRefreshTokenFor(user, pw string) string {
	e.t.Helper()
	b, _ := e.signIn(user, pw)
	v, ch := pkce()
	code := b.code(url.Values{"client_id": {"cli"}, "redirect_uri": {"http://cli.test/cb"}, "response_type": {"code"},
		"scope": {"openid offline_access"}, "code_challenge": {ch}, "code_challenge_method": {"S256"}})
	st, out := e.tokenAt(tenantToken, appForm("cli", "http://cli.test/cb", code, v), "", "")
	rt, _ := out["refresh_token"].(string)
	if st != 200 || rt == "" {
		e.t.Fatalf("tokens for cli as %s: %d %v", user, st, out)
	}
	return rt
}

// Spec: sessions-and-logout / Password changed by the configuration under the Entra profile
// Spec: sessions-and-logout / Unchanged password
func TestStartPasswordChangeEntra(t *testing.T) {
	t.Parallel()
	e, _ := persistEnv(t, chain(withTenant, withPublicApps, withOverwrite))
	rts := map[string]string{"cli": e.cliRefreshTokenFor("alice", "alice-pass")}
	_, tok := e.webTokens(with(webQuery, "scope", "openid offline_access"))
	rts["web"] = tok["refresh_token"].(string)

	e.mustRestart(nil)
	e.wantRefreshes("after a restart with the same configuration", rts)

	e.mustRestart(setUserPassword("alice", "file-set-pass"))
	e.wantRefreshes("after a restart with a new password", rts, "cli")
}

// Spec: sessions-and-logout / Admin password changed by the configuration
func TestStartAdminPasswordChangeEntra(t *testing.T) {
	t.Parallel()
	e, _ := persistEnv(t, chain(withTenant, withPublicApps))
	rts := map[string]string{"cli": e.cliRefreshTokenFor("admin", "admin-pass")}
	e.mustRestart(func(c *config.Config) { c.Admin.Password = "file-set-admin-pass" })
	e.wantRefreshes("after a restart with a new admin password", rts, "cli")
}

// Spec: sessions-and-logout / Password changed by the configuration without a profile
func TestStartPasswordChangeNoProfile(t *testing.T) {
	t.Parallel()
	e, _ := persistEnv(t, chain(withPublicApps, withOverwrite))
	code, v := e.appCode("cli", "http://cli.test/cb")
	st, out := e.tokenAt("/token", appForm("cli", "http://cli.test/cb", code, v), "", "")
	rt, _ := out["refresh_token"].(string)
	if st != 200 || rt == "" {
		t.Fatalf("tokens for cli: %d %v", st, out)
	}
	e.mustRestart(setUserPassword("alice", "file-set-pass"))
	if st, out := e.tokenAt("/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {"cli"}, "refresh_token": {rt}}, "", ""); st != 200 {
		t.Fatalf("refresh after a restart with a new password: %d %v", st, out)
	}
}

// disableUser marks a configured user disabled.
func disableUser(name string) func(*config.Config) {
	return func(c *config.Config) {
		for i := range c.Users {
			if c.Users[i].Username == name {
				c.Users[i].Disabled = true
				return
			}
		}
		panic("no user " + name)
	}
}

// Spec: sessions-and-logout / Disabled user's sessions removed at a start
func TestStartDisabledSessionsRemoved(t *testing.T) {
	t.Parallel()
	web := newBCLApp(t)
	e, file := persistEnv(t, chain(withOverwrite, func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "web" {
				c.Clients[i].BackchannelLogoutURI = web.uri()
			}
		}
	}))
	b, _ := e.aliceAtWeb()
	id := b.sessionCookieValue()
	if raw, _ := os.ReadFile(file); !strings.Contains(string(raw), id) {
		t.Fatal("the sessions file does not hold the session")
	}

	e.mustRestart(disableUser("alice"))

	if raw, _ := os.ReadFile(file); strings.Contains(string(raw), id) {
		t.Error("the sessions file still holds the disabled user's session")
	}
	if b.signedIn() {
		t.Error("the disabled user is still signed in")
	}
	if r := web.received(); len(r) != 0 {
		t.Errorf("the start sent a logout token: %+v", r)
	}
}

// Spec: sessions-and-logout / User created again under the same ID
func TestRecreatedUserInheritsNothing(t *testing.T) {
	t.Parallel()
	e, file := persistEnv(t, func(c *config.Config) { c.Users[0].ID = "alice-1" })
	b, tok := e.webTokens(with(webQuery, "scope", "openid offline_access"))
	id, rt := b.sessionCookieValue(), tok["refresh_token"].(string)
	before := e.user("alice")

	// The store is lost while the server is stopped; the start creates
	// alice again under her configured ID.
	e.srv.Close()
	if err := os.Remove(filepath.Join(filepath.Dir(file), "store.json")); err != nil {
		t.Fatal(err)
	}
	e.mustRestart(nil)
	if after := e.user("alice"); after.ID != before.ID || !after.CreatedAt.After(before.CreatedAt) {
		t.Fatalf("alice not created again under her ID: %v %v, before %v %v", after.ID, after.CreatedAt, before.ID, before.CreatedAt)
	}

	if b.signedIn() {
		t.Error("the new alice inherited the earlier alice's session")
	}
	if st, out := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "web", "web-secret"); st != 400 || out["error"] != "invalid_grant" {
		t.Errorf("the earlier alice's refresh token: %d %v", st, out)
	}
	if raw, _ := os.ReadFile(file); strings.Contains(string(raw), id) || strings.Contains(string(raw), rt) {
		t.Error("the sessions file still holds the earlier alice's session or refresh token")
	}
}

// Spec: sessions-and-logout / Refresh token without an issue time
func TestRefreshGrantWithoutIssueTime(t *testing.T) {
	t.Parallel()
	e, file := persistEnv(t, nil)
	_, tok := e.webTokens(with(webQuery, "scope", "openid offline_access"))
	rt := tok["refresh_token"].(string)
	e.srv.Close()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	issued := regexp.MustCompile(`,?"issued":"[^"]*"`)
	if !issued.Match(raw) {
		t.Fatalf("the sessions file has no issue time: %s", raw)
	}
	if err := os.WriteFile(file, issued.ReplaceAll(raw, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	e.mustRestart(nil)
	if st, out := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "web", "web-secret"); st != 200 {
		t.Fatalf("refresh token saved without an issue time: %d %v", st, out)
	}
}
