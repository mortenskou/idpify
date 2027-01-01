package server

import (
	"net/url"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// Withdrawing consent and deleting a client end everything the app holds
// (openspec change app-grants-end).

// Spec: oidc / Opaque access token after withdrawal
func TestConsentWithdrawalEndsOpaqueTokens(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleBlock, func(c *config.Config) { c.Clients[0].Consent = true })
	if _, err := e.srv.store.UpdateUser(e.user("alice").ID, func(u *store.User) error {
		u.Consents = map[string]store.Consent{"web": {Scopes: []string{"openid", "email"}, GrantedAt: time.Now()}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	at := e.testToken("web", "alice", "openid email")["access_token"].(string)
	other := e.testToken("web", "bob", "openid email")["access_token"].(string)
	if st, _, out := e.call("GET", "/v1/userinfo", nil, bearer(at)); st != 200 {
		t.Fatalf("userinfo before: %d %v", st, out)
	}
	b, csrf := e.signIn("alice", "alice-pass")
	if res, _ := b.post("/account/consents/delete", url.Values{"csrf": {csrf}, "client_id": {"web"}}); res.StatusCode != 303 {
		t.Fatalf("withdraw: %d", res.StatusCode)
	}
	st, h, _ := e.call("GET", "/v1/userinfo", nil, bearer(at))
	wantInvalidToken(t, "alice's opaque token after the withdrawal", st, h)
	if st, _, out := e.call("GET", "/v1/userinfo", nil, bearer(other)); st != 200 {
		t.Fatalf("bob's token after alice withdrew: %d %v", st, out)
	}
}

// Spec: web-ui / A deleted client's tokens end
func TestClientDeletionEndsGrants(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleBlock, withDevice)
	web, _ := e.srv.store.Client("web")
	at := e.testToken("web", "alice", "openid")["access_token"].(string)
	rt := e.testToken("web", "alice", "openid offline_access")["refresh_token"].(string)
	b, _ := e.signIn("alice", "alice-pass")
	code := b.code(googleQuery("openid"))
	cli, _ := e.srv.store.Client("cli")
	dc := e.deviceCode("openid")["device_code"].(string)
	e.approveDirect(dc)

	a, csrf := e.signIn("admin", "admin-pass")
	for _, id := range []string{"web", "cli"} {
		res, _ := a.post("/admin/clients/"+id+"/delete", url.Values{"csrf": {csrf}})
		wantRedirect(t, "delete "+id, res, "/admin/clients?msg=deleted")
	}
	st, h, _ := e.call("GET", "/v1/userinfo", nil, bearer(at))
	wantInvalidToken(t, "opaque token of the deleted client", st, h)

	// A client with the same IDs again gets nothing from the old grants.
	for _, c := range []*store.Client{web, cli} {
		if err := e.srv.store.PutClient(c, true); err != nil {
			t.Fatal(err)
		}
	}
	// Spec: web-ui / A client created again with the same ID
	e.wantInvalidGrant("refresh token of the deleted client", rt)
	st2, out := e.token(webCodeForm(code), "web", "web-secret")
	wantOAuthError(t, "code of the deleted client", st2, out, 400, "invalid_grant")
	st2, out = e.poll(dc)
	if st2 == 200 {
		t.Fatalf("device code of the deleted client: %d %v", st2, out)
	}
}

// Spec: oauth-clients / A deleted registration's tokens end
func TestRegistrationDeleteEndsGrants(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withRegistration(c); withAPI(c) })
	reg := e.registerDemo()
	id, tok, uri := reg["client_id"].(string), reg["registration_access_token"].(string), reg["registration_client_uri"].(string)
	c, _ := e.srv.store.Client(id)
	rt := e.testToken(id, "alice", "openid offline_access")["refresh_token"].(string)
	if st, out := e.regCall("DELETE", uri, tok, ""); st != 204 {
		t.Fatalf("delete: %d %v", st, out)
	}
	if err := e.srv.store.PutClient(c, true); err != nil {
		t.Fatal(err)
	}
	st, out := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, id, c.Secret)
	wantOAuthError(t, "refresh token of the deleted registration", st, out, 400, "invalid_grant")
}
