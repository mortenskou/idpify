package server

import (
	"context"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// Revoking all of a user's sessions also ends what would become a refresh
// token after it (openspec change revoke-all-complete).

// Spec: oidc / Exchange of an access token from before the revocation
func TestRevokeAllEndsExchange(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t)
	clk := e.clock()
	old := e.subjectToken()
	clk.add(2 * time.Second)
	e.srv.revokeAllSessions(context.Background(), e.user("alice").ID)
	st, out := e.exchange(rfc8693(old))
	wantOAuthError(t, "RFC 8693 with an old subject token", st, out, 400, "invalid_grant")
	st, out = e.exchange(obo(old, "scope", "api://api-b/read offline_access"))
	wantOAuthError(t, "on-behalf-of with an old assertion", st, out, 400, "invalid_grant")

	// A token from after the revocation exchanges; an old actor token does not.
	clk.add(2 * time.Second)
	fresh := e.subjectToken()
	if st, out := e.exchange(rfc8693(fresh)); st != 200 {
		t.Fatalf("exchange of a new token: %d %v", st, out)
	}
	st, out = e.exchange(rfc8693(fresh, "actor_token", old, "actor_token_type", accessTokenType))
	// Spec: oidc / Actor token from before the revocation
	wantOAuthError(t, "old actor token", st, out, 400, "invalid_grant")
}

// Spec: oidc / Codes approved before the revocation
func TestRevokeAllEndsCodes(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withDevice(c); withCIBA(c) })
	b, _ := e.signIn("alice", "alice-pass")
	code := b.code(webQuery)
	dc := e.deviceCode("openid")["device_code"].(string)
	e.approveDirect(dc)
	id := e.cibaStart("openid")
	e.cibaApproveDirect(id)

	e.srv.revokeAllSessions(context.Background(), e.user("alice").ID)

	st, out := e.token(webCodeForm(code), "web", "web-secret")
	wantOAuthError(t, "code", st, out, 400, "invalid_grant")
	st, out = e.poll(dc)
	wantOAuthError(t, "device code", st, out, 400, "access_denied")
	st, out = e.cibaPoll(id)
	wantOAuthError(t, "CIBA request", st, out, 400, "access_denied")
}

// Spec: oidc / Authorization response racing the revocation
func TestRevokeAllRacesAuthorization(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")
	e.srv.setHooks(func(h *testHooks) {
		h.beforeAuthzIssue = func() {
			e.srv.setHooks(func(h *testHooks) { h.beforeAuthzIssue = nil })
			e.srv.revokeAllSessions(context.Background(), e.user("alice").ID)
		}
	})
	res, _ := b.follow(b.get("/authorize?" + webQuery.Encode()))
	if cb := callbackParams(t, res); cb.Get("code") != "" || cb.Get("error") != "access_denied" {
		t.Fatalf("authorization during the revocation: %v", cb)
	}
	n := 0
	e.srv.codes.each(func(string, *codeGrant) { n++ })
	if n != 0 {
		t.Fatalf("%d codes stored after the revocation", n)
	}
}

// Spec: oidc / Authorization response racing a consent withdrawal
func TestConsentWithdrawalRacesAuthorization(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, consentFor("web"))
	b, _ := e.signIn("alice", "alice-pass")
	q := webScopes("openid")
	_, form := b.consentPage(q)
	if res, _ := b.answer(form, "allow"); callbackParams(t, res).Get("code") == "" {
		t.Fatal("consent not granted")
	}
	e.srv.setHooks(func(h *testHooks) {
		h.beforeAuthzIssue = func() {
			e.srv.setHooks(func(h *testHooks) { h.beforeAuthzIssue = nil })
			if _, err := e.srv.store.UpdateUser(e.user("alice").ID, func(u *store.User) error { delete(u.Consents, "web"); return nil }); err != nil {
				t.Error(err)
			}
			e.srv.revokeAppGrants(e.user("alice").ID, "web")
		}
	})
	res, _ := b.follow(b.get("/authorize?" + q.Encode()))
	if cb := callbackParams(t, res); cb.Get("code") != "" || cb.Get("error") != "access_denied" {
		t.Fatalf("authorization during the withdrawal: %v", cb)
	}
}

// Spec: emulation-profiles / Toolkit sign-in racing a disable
func TestToolkitRacesDisable(t *testing.T) {
	t.Parallel()
	e := newToolkit(t, "", nil)
	e.srv.setHooks(func(h *testHooks) {
		h.beforeToolkitTokens = func() {
			e.srv.setHooks(func(h *testHooks) { h.beforeToolkitTokens = nil })
			if _, err := e.srv.store.UpdateUser("alice", func(u *store.User) error { u.Disabled = true; return nil }); err != nil {
				t.Error(err)
			}
			e.srv.revokeUserSessions(context.Background(), "alice", false)
		}
	})
	st, _, out := e.toolkit(toolkitSignIn, signInBody("alice@example.com", "alice-pass"), nil)
	if st != 400 || toolkitError(out) != "USER_DISABLED" || out["refreshToken"] != nil {
		t.Fatalf("sign-in during the disable: %d %v", st, out)
	}
}
