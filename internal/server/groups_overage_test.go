package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// Entra's groups overage and the empty groups claim (openspec change
// groups-claim-overage).

// aliceGroups gives alice n groups (none for 0).
func aliceGroups(n int) func(*config.Config) {
	return func(c *config.Config) {
		var g []string
		for i := range n {
			g = append(g, fmt.Sprintf("g%03d", i))
		}
		c.Users[0].Groups = g
	}
}

func both(fs ...func(*config.Config)) func(*config.Config) {
	return func(c *config.Config) {
		for _, f := range fs {
			f(c)
		}
	}
}

// graphURL is the overage pointer Entra puts in tokens and assertions.
func (e *env) graphURL() string {
	return "https://graph.windows.net/" + tenant + "/users/" + objectID(tenant, e.user("alice").ID) + "/getMemberObjects"
}

// codeIDToken signs alice in at client web and returns the claims of the
// ID token from the token endpoint for scope.
func (e *env) codeIDToken(scope string) map[string]any {
	e.t.Helper()
	_, tok := e.webTokens(with(webQuery, "scope", scope))
	return e.claimsOf(tok, "id_token")
}

// frontIDToken signs alice in at client spa and returns the claims of the
// ID token in the implicit response.
func (e *env) frontIDToken() map[string]any {
	e.t.Helper()
	b, _ := e.signIn("alice", "alice-pass")
	res, _ := b.get("/authorize?" + implicitQuery.Encode())
	return e.jwksClaims(fragmentParams(e.t, res).Get("id_token"))
}

func wantOverage(t *testing.T, what string, c map[string]any, url string) {
	t.Helper()
	if _, ok := c["groups"]; ok {
		t.Errorf("%s: groups present", what)
	}
	names, _ := json.Marshal(c["_claim_names"])
	if string(names) != `{"groups":"src1"}` {
		t.Errorf("%s: _claim_names %s", what, names)
	}
	src, _ := c["_claim_sources"].(map[string]any)
	s1, _ := src["src1"].(map[string]any)
	if s1["endpoint"] != url || len(src) != 1 || len(s1) != 1 {
		t.Errorf("%s: _claim_sources %v, want endpoint %s", what, c["_claim_sources"], url)
	}
	if _, ok := c["hasgroups"]; ok {
		t.Errorf("%s: hasgroups present", what)
	}
}

func wantGroupList(t *testing.T, what string, c map[string]any, n int) {
	t.Helper()
	g, _ := c["groups"].([]any)
	if len(g) != n {
		t.Errorf("%s: %d groups, want %d", what, len(g), n)
	}
	for _, k := range []string{"_claim_names", "_claim_sources", "hasgroups"} {
		if _, ok := c[k]; ok {
			t.Errorf("%s: %s present", what, k)
		}
	}
}

func wantNoGroupClaims(t *testing.T, what string, c map[string]any) {
	t.Helper()
	for _, k := range []string{"groups", "_claim_names", "_claim_sources", "hasgroups"} {
		if _, ok := c[k]; ok {
			t.Errorf("%s: %s present (%v)", what, k, c[k])
		}
	}
}

func TestEntraGroupsOverageToken(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / Token endpoint over the limit
	e := newEnvCfg(t, both(withTenant, aliceGroups(201)))
	wantOverage(t, "201 groups", e.codeIDToken("openid profile"), e.graphURL())

	// Spec: emulation-profiles / Scope without groups has no pointer
	wantNoGroupClaims(t, "scope openid email", e.codeIDToken("openid email"))

	// Spec: emulation-profiles / Token endpoint at the limit
	wantGroupList(t, "200 groups", newEnvCfg(t, both(withTenant, aliceGroups(200))).codeIDToken("openid profile"), 200)

	// Spec: emulation-profiles / No overage without the Entra profile
	wantGroupList(t, "no profile", newEnvCfg(t, aliceGroups(201)).codeIDToken("openid profile"), 201)
}

func TestEntraGroupsOverageFront(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / Authorization endpoint over its limit
	e := newEnvCfg(t, both(withTenant, implicitSPA(true, false), aliceGroups(6)))
	c := e.frontIDToken()
	if c["hasgroups"] != true {
		t.Errorf("6 groups: hasgroups %v, want true", c["hasgroups"])
	}
	for _, k := range []string{"groups", "_claim_names", "_claim_sources"} {
		if _, ok := c[k]; ok {
			t.Errorf("6 groups: %s present", k)
		}
	}
	// The token endpoint keeps its own limit for the same user.
	wantGroupList(t, "6 groups, token endpoint", e.codeIDToken("openid profile"), 6)

	// Spec: emulation-profiles / Authorization endpoint at its limit
	wantGroupList(t, "5 groups", newEnvCfg(t, both(withTenant, implicitSPA(true, false), aliceGroups(5))).frontIDToken(), 5)
	// Without the profile there is no limit.
	wantGroupList(t, "no profile", newEnvCfg(t, both(implicitSPA(true, false), aliceGroups(6))).frontIDToken(), 6)
}

func TestEntraGroupsOverageSAML(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / SAML over the limit
	e := newEnvCfg(t, both(withTenant, aliceGroups(151)))
	attrs := e.samlAttributesFor()
	if _, ok := attrs[entraGroups]; ok {
		t.Errorf("151 groups: Entra groups attribute present")
	}
	if attrs[entraGroupsLink] != e.graphURL() {
		t.Errorf("151 groups: groups.link %q, want %s", attrs[entraGroupsLink], e.graphURL())
	}
	if len(strings.Split(attrs["groups"], "|")) != 151 {
		t.Errorf("151 groups: IdPify's own groups attribute changed")
	}

	// Spec: emulation-profiles / SAML at the limit
	attrs = newEnvCfg(t, both(withTenant, aliceGroups(150))).samlAttributesFor()
	if n := len(strings.Split(attrs[entraGroups], "|")); n != 150 {
		t.Errorf("150 groups: %d values", n)
	}
	if _, ok := attrs[entraGroupsLink]; ok {
		t.Errorf("150 groups: groups.link present")
	}
}

func TestEntraGroupsOverageFault(t *testing.T) {
	t.Parallel()
	fault := func(c *config.Config) {
		for i := range c.Clients {
			c.Clients[i].Fault = faultEntraGroupsOverage
		}
	}
	// Spec: emulation-profiles / Overage forced for a small user
	e := newEnvCfg(t, both(withTenant, withAPI, implicitSPA(true, false), aliceGroups(2), fault))
	wantOverage(t, "fault, code", e.codeIDToken("openid profile"), e.graphURL())
	wantOverage(t, "fault, test API", e.claimsOf(e.testToken("web", "alice", "openid profile"), "id_token"), e.graphURL())

	// Spec: emulation-profiles / Fault at the authorization endpoint
	if c := newEnvCfg(t, both(withTenant, implicitSPA(true, false), aliceGroups(1), fault)).frontIDToken(); c["hasgroups"] != true || c["groups"] != nil {
		t.Errorf("fault, implicit: %v", c)
	}

	// Spec: emulation-profiles / Fault for a user without groups
	wantNoGroupClaims(t, "fault, no groups", newEnvCfg(t, both(withTenant, aliceGroups(0), fault)).codeIDToken("openid profile"))
}

func TestEntraGroupsOverageFaultConfig(t *testing.T) {
	t.Parallel()
	file := func(emulate string) error {
		_, err := config.Parse("config.json", []byte(`{"issuer": "http://idp.test", "in_memory": true, "admin": {"username": "admin", "password": "admin-pass"},`+emulate+`
		  "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["http://app.test/cb"], "fault": "entra_groups_overage"}]}`))
		return err
	}
	// Spec: emulation-profiles / Fault refused without the Entra profile
	wantErr(t, "fault without Entra", file(""), "entra_groups_overage")
	if err := file(`"emulate": {"profile": "entra", "entra": {"tenant_id": "` + tenant + `"}},`); err != nil {
		t.Fatalf("fault with Entra: %v", err)
	}
}

func TestEmptyGroupsClaim(t *testing.T) {
	t.Parallel()
	empty := func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "web" {
				c.Clients[i].EmptyGroups = true
			}
		}
	}
	// Spec: oidc / Empty groups for a client that asks
	e := newEnvCfg(t, both(aliceGroups(0), empty))
	_, tok := e.webTokens(with(webQuery, "scope", "openid profile"))
	if g, ok := e.claimsOf(tok, "id_token")["groups"].([]any); !ok || len(g) != 0 {
		t.Errorf("ID token groups %v, want []", e.claimsOf(tok, "id_token")["groups"])
	}
	_, info := e.userinfo(tok["access_token"].(string))
	if g, ok := info["groups"].([]any); !ok || len(g) != 0 {
		t.Errorf("userinfo groups %v, want []", info["groups"])
	}
	// A user with groups still gets them.
	if g, _ := newEnvCfg(t, empty).codeIDToken("openid profile")["groups"].([]any); len(g) != 1 {
		t.Errorf("user with a group: %v", g)
	}

	// Spec: oidc / Empty groups needs the scope
	if _, ok := e.codeIDToken("openid email")["groups"]; ok {
		t.Errorf("scope openid email: groups present")
	}

	// Spec: oidc / No groups claim by default
	if _, ok := newEnvCfg(t, aliceGroups(0)).codeIDToken("openid profile")["groups"]; ok {
		t.Errorf("no setting: groups present")
	}
}

func TestEmptyGroupsConfig(t *testing.T) {
	t.Parallel()
	// Spec: oidc / Empty groups setting is validated
	_, err := config.Parse("config.json", []byte(`{"issuer": "http://idp.test", "in_memory": true, "admin": {"username": "admin", "password": "admin-pass"},
	  "clients": [{"client_id": "web", "redirect_uris": ["http://app.test/cb"], "empty_groups": "yes"}]}`))
	wantErr(t, "empty_groups string", err, "empty_groups")
	cfg, err := config.Parse("config.json", []byte(`{"issuer": "http://idp.test", "in_memory": true, "admin": {"username": "admin", "password": "admin-pass"},
	  "clients": [{"client_id": "web", "redirect_uris": ["http://app.test/cb"], "client_secret": "s", "empty_groups": true}]}`))
	if err != nil || !cfg.Clients[0].EmptyGroups {
		t.Fatalf("empty_groups true: %v", err)
	}
}

func TestEmptyGroupsAdminForm(t *testing.T) {
	t.Parallel()
	// Spec: oidc / Empty groups on the admin form
	e := newEnvCfg(t, corsClients())
	a, csrf := e.signIn("admin", "admin-pass")
	if res, body := saveSPA(a, csrf, "empty_groups", "on"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d %s", res.StatusCode, body)
	}
	if c, _ := e.srv.store.Client("spa"); !c.EmptyGroups {
		t.Fatalf("not stored: %+v", c)
	}
	if _, body := a.get("/admin/clients/spa"); !regexp.MustCompile(`name="empty_groups"[^>]*checked`).MatchString(body) {
		t.Fatalf("the form does not show the box ticked")
	}
	if res, _ := saveSPA(a, csrf); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("save without: %d", res.StatusCode)
	}
	if c, _ := e.srv.store.Client("spa"); c.EmptyGroups {
		t.Fatalf("not cleared")
	}
}
