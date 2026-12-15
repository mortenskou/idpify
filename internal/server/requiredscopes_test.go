package server

import (
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// requireScopes gives client id consent and required_scopes scopes.
func requireScopes(id string, scopes ...string) func(*config.Config) {
	return func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == id {
				c.Clients[i].Consent, c.Clients[i].RequiredScopes = true, scopes
			}
		}
	}
}

// Spec: oidc / Required scope shown fixed
func TestRequiredScopeShownFixed(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, requireScopes("web", "email"))
	b, _ := e.signIn("alice", "alice-pass")
	body, _ := b.consentPage(webScopes("openid profile email"))
	if boxes := scopeBoxes(body); !maps.Equal(boxes, map[string]bool{"profile": true}) {
		t.Fatalf("checkboxes: %v", boxes)
	}
	if !strings.Contains(body, scopeDescriptions["email"]) {
		t.Fatal("the required scope is not shown")
	}
}

// Spec: oidc / Required scope granted without its box
func TestRequiredScopeGranted(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, requireScopes("web", "email"))
	b, _ := e.signIn("alice", "alice-pass")
	_, form := b.consentPage(webScopes("openid profile email"))
	res, _ := b.choose(form)
	if tok := e.redeemWeb(codeFrom(t, res)); tok["scope"] != "openid email" {
		t.Fatalf("scope: %v", tok["scope"])
	}
}

// Spec: oidc / Required scope not requested
func TestRequiredScopeNotRequested(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, requireScopes("web", "email"))
	b, _ := e.signIn("alice", "alice-pass")
	_, form := b.consentPage(webScopes("openid profile"))
	res, _ := b.choose(form, "profile")
	if tok := e.redeemWeb(codeFrom(t, res)); tok["scope"] != "openid profile" {
		t.Fatalf("scope: %v", tok["scope"])
	}
}

// Spec: oidc / Required scopes from the admin form
func TestRequiredScopesAdminForm(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	if _, form := a.get("/admin/clients/web"); !strings.Contains(form, `name="required_scopes"`) {
		t.Fatal("the client form has no required scopes field")
	}
	save := func(v string) int {
		res, _ := a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "name": {"Web"}, "redirect_uris": {"http://app.test/cb"},
			"post_logout_redirect_uris": {"http://app.test/"}, "mfa": {"optional"}, "consent": {"on"}, "required_scopes": {v}})
		return res.StatusCode
	}
	if st := save("email"); st != 303 {
		t.Fatalf("save: %d", st)
	}
	if web, _ := e.srv.store.Client("web"); !slices.Equal(web.RequiredScopes, []string{"email"}) {
		t.Fatalf("stored: %v", web.RequiredScopes)
	}
	if st := save(`"email`); st != 400 {
		t.Fatalf("invalid value: %d", st)
	}
	if web, _ := e.srv.store.Client("web"); !slices.Equal(web.RequiredScopes, []string{"email"}) {
		t.Fatalf("stored after the refusal: %v", web.RequiredScopes)
	}
}

func TestGrantedScopeRequired(t *testing.T) {
	t.Parallel()
	form := url.Values{"scope_choice": {"1"}}
	if got, ok := grantedScope("openid profile email", form, []string{"email", "groups"}); got != "openid email" || !ok {
		t.Fatalf("grantedScope = %q, %v", got, ok)
	}
	if got, ok := grantedScope("profile email", form, []string{"email"}); got != "email" || !ok {
		t.Fatalf("only the required scope: %q, %v", got, ok)
	}
}
