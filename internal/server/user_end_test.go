package server

import (
	"net/url"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// Disabling or deleting a user ends its refresh tokens and opaque access
// tokens for good (openspec change security-hardening-2).

// adminSetDisabled signs the admin in and saves user name with the given
// disabled state, keeping its email and name.
func (e *env) adminSetDisabled(name string, disabled bool) {
	e.t.Helper()
	u := e.user(name)
	a, csrf := e.signIn("admin", "admin-pass")
	f := url.Values{"csrf": {csrf}, "username": {u.Username}, "email": {u.Email}, "name": {u.Name}}
	if disabled {
		f.Set("disabled", "on")
	}
	res, _ := a.post("/admin/users/"+u.ID, f)
	wantRedirect(e.t, "save "+name, res, "/admin/users/"+u.ID+"?msg=saved")
}

// adminDelete signs the admin in and deletes user name.
func (e *env) adminDelete(name string) {
	e.t.Helper()
	u := e.user(name)
	a, csrf := e.signIn("admin", "admin-pass")
	res, _ := a.post("/admin/users/"+u.ID+"/delete", url.Values{"csrf": {csrf}})
	wantRedirect(e.t, "delete "+name, res, "/admin/users?msg=deleted")
}

// testUserPatch changes user name through the test API.
func (e *env) testUserPatch(name, body string) {
	e.t.Helper()
	if st, out := e.testAPICall("PATCH", "/test/users/"+name, apiKey, body); st != 200 {
		e.t.Fatalf("PATCH %s: %d %s", name, st, out)
	}
}

// testUserDelete deletes user name through the test API.
func (e *env) testUserDelete(name string) {
	e.t.Helper()
	if st, out := e.testAPICall("DELETE", "/test/users/"+name, apiKey, ""); st != 200 {
		e.t.Fatalf("DELETE %s: %d %s", name, st, out)
	}
}

// wantInvalidGrant fails unless web's refresh with rt is 400 invalid_grant.
func (e *env) wantInvalidGrant(what, rt string) {
	e.t.Helper()
	if st, out := e.refreshWith(rt); st != 400 || out["error"] != "invalid_grant" {
		e.t.Fatalf("%s: refresh got %d %v, want 400 invalid_grant", what, st, out)
	}
}

// wantInactive fails unless introspection reports exactly {"active": false}.
func (e *env) wantInactive(what, tok string) {
	e.t.Helper()
	if out := e.introspect(tok); len(out) != 1 || out["active"] != false {
		e.t.Fatalf("%s: introspection %v, want exactly active false", what, out)
	}
}

func TestUserEndRefreshTokens(t *testing.T) {
	t.Parallel()
	t.Run("admin", func(t *testing.T) {
		t.Parallel()
		e := newEnvCfg(t, withAPI)
		alice := e.testToken("web", "alice", "openid offline_access")["refresh_token"].(string)
		bob := e.testToken("web", "bob", "openid offline_access")["refresh_token"].(string)
		e.adminSetDisabled("alice", true)
		// Spec: oidc / Other users keep their tokens
		if st, out := e.refreshWith(bob); st != 200 {
			t.Fatalf("bob's refresh after alice was disabled: %d %v", st, out)
		}
		e.adminSetDisabled("alice", false)
		// Spec: oidc / Re-enabled user
		// Spec: web-ui / Disabled user enabled again
		e.wantInvalidGrant("alice enabled again", alice)
		if !e.canLogIn("alice", "alice-pass") {
			t.Fatal("alice cannot sign in after being enabled again")
		}
	})
	t.Run("test API", func(t *testing.T) {
		t.Parallel()
		e := newEnvCfg(t, withAPI)
		rt := e.testToken("web", "alice", "openid offline_access")["refresh_token"].(string)
		e.testUserPatch("alice", `{"disabled": true}`)
		e.testUserPatch("alice", `{"disabled": false}`)
		// Spec: oidc / Disabled and re-enabled through the test API
		e.wantInvalidGrant("alice enabled again through the test API", rt)
	})
	t.Run("deleted", func(t *testing.T) {
		t.Parallel()
		e := newEnvCfg(t, withAPI)
		a1 := e.testToken("web", "alice", "openid offline_access")["refresh_token"].(string)
		b1 := e.testToken("web", "bob", "openid offline_access")["refresh_token"].(string)
		e.adminDelete("alice")
		e.testUserDelete("bob")
		// Spec: oidc / Deleted user
		e.wantInvalidGrant("alice deleted by an administrator", a1)
		e.wantInvalidGrant("bob deleted through the test API", b1)
	})
}

// Spec: oidc / Refresh token of a disabled or deleted user
func TestUserEndIntrospection(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	rt := e.testToken("web", "alice", "openid offline_access")["refresh_token"].(string)
	if out := e.introspect(rt); out["active"] != true {
		t.Fatalf("live refresh token: %v", out)
	}
	e.testUserPatch("alice", `{"disabled": true}`)
	e.wantInactive("alice disabled", rt)
	e.testUserPatch("alice", `{"disabled": false}`)
	e.wantInactive("alice enabled again", rt)
	e.testUserDelete("alice")
	e.wantInactive("alice deleted", rt)
}

// Spec: oidc / Opaque access token of a disabled user
func TestUserEndOpaqueAccessToken(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleBlock, nil)
	tok := e.testToken("web", "alice", "openid offline_access")
	at := tok["access_token"].(string)
	if out := e.introspect(at); out["active"] != true {
		t.Fatalf("live opaque access token: %v", out)
	}
	e.adminSetDisabled("alice", true)
	e.wantInactive("opaque access token, alice disabled", at)
	e.adminSetDisabled("alice", false)
	e.wantInactive("opaque access token, alice enabled again", at)
	if _, ok := e.srv.opaque.get(at); ok {
		t.Fatal("the opaque access token is still stored")
	}
}

func TestEntraUserReenabledRefresh(t *testing.T) {
	t.Parallel()
	e := entraRefreshEnv(t, withAPI)
	_, tok := e.codeFlow(tenantAuthorize, tenantToken, "openid offline_access")
	rt := tok["refresh_token"].(string)
	e.adminSetDisabled("alice", true)
	st, out := e.refreshScoped(tenantToken, rt, "", "web", "web-secret")
	// Spec: emulation-profiles / Disabled, then enabled again (Entra)
	wantEntraError(t, "disabled", st, out, "invalid_grant", 50057)
	e.wantInactive("alice disabled", rt)
	e.adminSetDisabled("alice", false)
	if st, out = e.refreshScoped(tenantToken, rt, "", "web", "web-secret"); st != 200 {
		t.Fatalf("enabled again: %d %v", st, out)
	}

	_, tok = e.codeFlow(tenantAuthorize, tenantToken, "openid offline_access")
	rt = tok["refresh_token"].(string)
	e.testUserDelete("alice")
	st, out = e.refreshScoped(tenantToken, rt, "", "web", "web-secret")
	// Spec: emulation-profiles / Deleted
	wantEntraError(t, "deleted", st, out, "invalid_grant", 50034)
	e.wantInactive("alice deleted", rt)
}

// Spec: oidc / Re-enabled user under each profile
// Spec: oidc / Refresh token of a disabled user under a profile that keeps it
func TestReenabledRefreshPerProfile(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		env   func(t *testing.T) *env
		scope string
		keeps bool
	}{
		{"none", func(t *testing.T) *env { return newEnvCfg(t, withAPI) }, "openid offline_access", false},
		{"entra", func(t *testing.T) *env { return entraRefreshEnv(t, withAPI) }, "openid offline_access", true},
		{"okta", func(t *testing.T) *env { return newOkta(t, oktaBlock, nil) }, "openid offline_access", true},
		{"auth0", func(t *testing.T) *env { return newAuth0(t, auth0Block, nil) }, "openid offline_access", true},
		{"google", func(t *testing.T) *env { return newGoogle(t, googleBlock, nil) }, "openid offline_access", true},
		{"cognito", func(t *testing.T) *env { return newCognito(t, nil) }, "openid", false},
		{"firebase", func(t *testing.T) *env { return newFirebase(t, firebaseWith(`"toolkit_client": "spa"`), nil) }, "openid offline_access", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := tc.env(t)
			rt, _ := e.testToken("web", "alice", tc.scope)["refresh_token"].(string)
			if rt == "" {
				t.Fatal("no refresh token")
			}
			e.testUserPatch("alice", `{"disabled": true}`)
			e.wantInactive("disabled", rt)
			e.testUserPatch("alice", `{"disabled": false}`)
			if !tc.keeps {
				e.wantInactive("enabled again", rt)
			} else if out := e.introspect(rt); out["active"] != true {
				t.Fatalf("enabled again, introspection: %v", out)
			}
			st, out := e.refreshWith(rt)
			if tc.keeps {
				if st != 200 {
					t.Fatalf("enabled again: %d %v, want 200", st, out)
				}
				return
			}
			if st != 400 || out["error"] != "invalid_grant" {
				t.Fatalf("enabled again: %d %v, want 400 invalid_grant", st, out)
			}
		})
	}
}

func TestToolkitUserEndedRefresh(t *testing.T) {
	t.Parallel()
	e := newToolkit(t, "", nil)
	alice := e.signedIn("alice@example.com", "alice-pass")["refreshToken"].(string)
	bob := e.signedIn("bob@x.test", "bob-pass")["refreshToken"].(string)
	refresh := func(rt string) (int, map[string]any) {
		st, _, out := e.toolkit(secureToken, "grant_type=refresh_token&refresh_token="+rt, nil)
		return st, out
	}
	e.adminSetDisabled("alice", true)
	// Spec: emulation-profiles / Disabled, then enabled again (Firebase)
	if st, out := refresh(alice); st != 400 || toolkitError(out) != "USER_DISABLED" {
		t.Fatalf("disabled: %d %v", st, out)
	}
	e.adminSetDisabled("alice", false)
	if st, out := refresh(alice); st != 400 || toolkitError(out) != "TOKEN_EXPIRED" {
		t.Fatalf("enabled again: %d %v", st, out)
	}
	// Spec: emulation-profiles / Another user's token keeps working
	if st, out := refresh(bob); st != 200 {
		t.Fatalf("bob: %d %v", st, out)
	}
}

func TestPersistUserEnded(t *testing.T) {
	t.Parallel()
	setAlice := func(disabled bool) func(*config.Config) {
		return func(c *config.Config) {
			for i := range c.Users {
				if c.Users[i].Username == "alice" {
					c.Users[i].Disabled = disabled
				}
			}
		}
	}
	t.Run("disabled while stopped", func(t *testing.T) {
		t.Parallel()
		e, _ := persistEnv(t, func(c *config.Config) { c.SeedMode = config.SeedOverwrite })
		_, tok := e.webTokens(with(webQuery, "scope", "openid offline_access"))
		rt := tok["refresh_token"].(string)
		e.crashRestart(setAlice(true))
		e.crashRestart(setAlice(false))
		// Spec: sessions-and-logout / User enabled again after being disabled while stopped
		if e.user("alice").Disabled {
			t.Fatal("alice is still disabled")
		}
		e.wantInvalidGrant("enabled again after a restart", rt)
	})
	t.Run("entra, disabled while stopped", func(t *testing.T) {
		t.Parallel()
		e, _ := persistEnv(t, func(c *config.Config) { c.SeedMode = config.SeedOverwrite; withTenant(c) })
		_, tok := e.webTokens(with(webQuery, "scope", "openid offline_access"))
		rt := tok["refresh_token"].(string)
		e.crashRestart(setAlice(true))
		e.wantInvalidGrant("disabled after a restart", rt)
		e.crashRestart(setAlice(false))
		// Spec: sessions-and-logout / Enabled again under a profile that keeps refresh tokens
		if st, out := e.refreshWith(rt); st != 200 {
			t.Fatalf("enabled again after a restart: %d %v", st, out)
		}
	})
	t.Run("disabled before a restart", func(t *testing.T) {
		t.Parallel()
		e, _ := persistEnv(t, nil)
		_, tok := e.webTokens(with(webQuery, "scope", "openid offline_access"))
		rt := tok["refresh_token"].(string)
		e.adminSetDisabled("alice", true)
		e.adminSetDisabled("alice", false)
		e.crashRestart(nil)
		// Spec: sessions-and-logout / Disabled before a restart
		e.wantInvalidGrant("disabled and enabled before a restart", rt)
	})
}
