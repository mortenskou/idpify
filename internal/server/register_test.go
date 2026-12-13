package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

const initialToken = "initial-token-0123456789"

func withRegistration(c *config.Config) { c.Registration.Enabled = true }

func withInitialToken(c *config.Config) {
	c.Registration.Enabled, c.Registration.InitialAccessToken = true, initialToken
}

// regCall sends a registration request with an optional bearer token and
// returns the status and the JSON answer (nil when there is none).
func (e *env) regCall(method, uri, token, body string) (int, map[string]any) {
	e.t.Helper()
	if strings.HasPrefix(uri, "/") {
		uri = e.ts.URL + uri
	}
	req, _ := http.NewRequest(method, uri, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

const demoMetadata = `{"client_name":"Demo","redirect_uris":["http://app.test/cb"],"grant_types":["authorization_code","refresh_token"],"logo_uri":"http://app.test/l.png"}`

func TestRegistrationOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	n := len(e.srv.store.Clients())
	// Spec: oauth-clients / Registration off
	if st, _ := e.regCall("POST", "/register", "", demoMetadata); st != http.StatusNotFound {
		t.Fatalf("register with registration off: %d", st)
	}
	if _, ok := e.discovery("/.well-known/openid-configuration")["registration_endpoint"]; ok {
		t.Fatal("discovery lists registration_endpoint with registration off")
	}
	if len(e.srv.store.Clients()) != n {
		t.Fatal("a client was created")
	}
}

func TestRegistrationAdvertised(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	// Spec: oauth-clients / Registration advertised
	if got := e.discovery("/.well-known/openid-configuration")["registration_endpoint"]; got != e.ts.URL+"/register" {
		t.Fatalf("registration_endpoint: %v", got)
	}
}

func TestInitialAccessToken(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withInitialToken)
	n := len(e.srv.store.Clients())
	// Spec: oauth-clients / Initial access token required
	if st, _ := e.regCall("POST", "/register", "", demoMetadata); st != http.StatusUnauthorized {
		t.Fatalf("without a token: %d", st)
	}
	if st, _ := e.regCall("POST", "/register", initialToken+"x", demoMetadata); st != http.StatusUnauthorized {
		t.Fatalf("with a wrong token: %d", st)
	}
	if len(e.srv.store.Clients()) != n {
		t.Fatal("a refused registration created a client")
	}
	if st, out := e.regCall("POST", "/register", initialToken, demoMetadata); st != http.StatusCreated {
		t.Fatalf("with the token: %d %v", st, out)
	}
}

// authorizeRefused reports whether an authorization request for clientID
// is refused as coming from an unknown client.
func (e *env) authorizeRefused(clientID string) bool {
	e.t.Helper()
	res, body := e.browser().get("/authorize?" + url.Values{"client_id": {clientID}, "redirect_uri": {"http://app.test/cb"},
		"response_type": {"code"}, "scope": {"openid"}}.Encode())
	return res.StatusCode == http.StatusBadRequest && strings.Contains(body, "Unknown client")
}

func TestRegisterConfidentialClient(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	// Spec: oauth-clients / Confidential client registered
	st, out := e.regCall("POST", "/register", "", demoMetadata)
	id, _ := out["client_id"].(string)
	secret, _ := out["client_secret"].(string)
	if st != http.StatusCreated || id == "" || secret == "" || out["token_endpoint_auth_method"] != "client_secret_basic" ||
		out["client_name"] != "Demo" || out["client_secret_expires_at"] != float64(0) || out["registration_access_token"] == nil ||
		out["registration_client_uri"] != e.ts.URL+"/register/"+id {
		t.Fatalf("register: %d %v", st, out)
	}
	if _, ok := out["logo_uri"]; ok {
		t.Fatal("an unsupported field was echoed")
	}
	if gt, _ := json.Marshal(out["grant_types"]); string(gt) != `["authorization_code","refresh_token"]` {
		t.Fatalf("grant_types: %s", gt)
	}

	b, _ := e.signIn("alice", "alice-pass")
	// Registered clients ask for consent (consent-screen).
	code := b.allow(url.Values{"client_id": {id}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid offline_access"}})
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://app.test/cb"}}, id, secret)
	if st != 200 || tok["refresh_token"] == nil {
		t.Fatalf("code flow with the registered client: %d %v", st, tok)
	}
	if st, tok = e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}}, id, secret); st != 200 {
		t.Fatalf("refresh with the registered client: %d %v", st, tok)
	}
}

func TestRegisterPublicClient(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	// Spec: oauth-clients / Public client registered
	st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://app.test/cb"],"token_endpoint_auth_method":"none"}`)
	id, _ := out["client_id"].(string)
	if _, ok := out["client_secret"]; st != http.StatusCreated || id == "" || ok || out["token_endpoint_auth_method"] != "none" {
		t.Fatalf("register a public client: %d %v", st, out)
	}
	res, _ := e.browser().get("/authorize?" + url.Values{"client_id": {id}, "redirect_uri": {"http://app.test/cb"},
		"response_type": {"code"}, "scope": {"openid"}}.Encode())
	if callbackParams(t, res).Get("error") != "invalid_request" {
		t.Fatal("registered public client without PKCE accepted")
	}
}

func TestRegisterInvalidMetadata(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	n := len(e.srv.store.Clients())
	// Spec: oauth-clients / Invalid metadata
	for _, c := range []struct{ body, want string }{
		{`{"client_name":"x"}`, "invalid_redirect_uri"},
		{`{"redirect_uris":[]}`, "invalid_redirect_uri"},
		{`{"redirect_uris":["/cb"]}`, "invalid_redirect_uri"},
		{`{"redirect_uris":["http://app.test/cb#frag"]}`, "invalid_redirect_uri"},
		{`{"redirect_uris":"http://app.test/cb"}`, "invalid_redirect_uri"},
		{`{"redirect_uris":["http://app.test/cb"],"response_types":["token"]}`, "invalid_client_metadata"},
		{`{"redirect_uris":["http://app.test/cb"],"token_endpoint_auth_method":"private_key_jwt"}`, "invalid_client_metadata"},
		{`{"redirect_uris":["http://app.test/cb"],"token_endpoint_auth_method":"none","grant_types":["client_credentials"]}`, "invalid_client_metadata"},
		{`{"redirect_uris":["http://app.test/cb"],"grant_types":["implicit"]}`, "invalid_client_metadata"},
		{`{"redirect_uris":["http://app.test/cb"],"client_name":7}`, "invalid_client_metadata"},
		{`{"redirect_uris":["http://app.test/cb"],"post_logout_redirect_uris":["/out"]}`, "invalid_client_metadata"},
		{`["http://app.test/cb"]`, "invalid_client_metadata"},
		{`{not json`, "invalid_client_metadata"},
	} {
		if st, out := e.regCall("POST", "/register", "", c.body); st != http.StatusBadRequest || out["error"] != c.want {
			t.Errorf("%s: %d %v, want 400 %s", c.body, st, out, c.want)
		}
	}
	if len(e.srv.store.Clients()) != n {
		t.Fatal("invalid metadata created a client")
	}
}

// registerDemo registers demoMetadata and returns the answer.
func (e *env) registerDemo() map[string]any {
	e.t.Helper()
	st, out := e.regCall("POST", "/register", "", demoMetadata)
	if st != http.StatusCreated {
		e.t.Fatalf("register: %d %v", st, out)
	}
	return out
}

func TestRegistrationManagement(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	reg := e.registerDemo()
	id, secret, tok, uri := reg["client_id"].(string), reg["client_secret"].(string), reg["registration_access_token"].(string), reg["registration_client_uri"].(string)

	// Spec: oauth-clients / Read, update and delete
	st, out := e.regCall("GET", uri, tok, "")
	if st != 200 || out["client_id"] != id || out["client_secret"] != secret || out["client_name"] != "Demo" {
		t.Fatalf("read: %d %v", st, out)
	}
	st, out = e.regCall("PUT", uri, tok, `{"client_id":"`+id+`","client_name":"Demo","redirect_uris":["http://app.test/new"]}`)
	if ru, _ := json.Marshal(out["redirect_uris"]); st != 200 || out["client_id"] != id || out["client_secret"] != secret || string(ru) != `["http://app.test/new"]` {
		t.Fatalf("update: %d %v", st, out)
	}
	if c, _ := e.srv.store.Client(id); c == nil || c.Secret != secret || len(c.RedirectURIs) != 1 || c.RedirectURIs[0] != "http://app.test/new" {
		t.Fatalf("stored after update: %+v", c)
	}
	if st, _ = e.regCall("DELETE", uri, tok, ""); st != http.StatusNoContent {
		t.Fatalf("delete: %d", st)
	}
	if !e.authorizeRefused(id) {
		t.Fatal("authorization request for a deleted registration accepted")
	}
}

func TestRegistrationManagementRefused(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	one, other := e.registerDemo(), e.registerDemo()
	id, uri := one["client_id"].(string), one["registration_client_uri"].(string)
	otherTok := other["registration_access_token"].(string)
	before, _ := e.srv.store.Client(id)
	web, _ := e.srv.store.Client("web")

	// Spec: oauth-clients / Wrong token or configured client
	put := `{"redirect_uris":["http://evil.test/cb"]}`
	for _, c := range []struct{ method, uri, tok string }{
		{"GET", uri, ""}, {"PUT", uri, ""}, {"DELETE", uri, ""},
		{"GET", uri, otherTok}, {"PUT", uri, otherTok}, {"DELETE", uri, otherTok},
		{"GET", "/register/web", otherTok}, {"PUT", "/register/web", otherTok}, {"DELETE", "/register/web", otherTok},
		{"GET", "/register/no-such-client", otherTok},
	} {
		if st, out := e.regCall(c.method, c.uri, c.tok, put); st != http.StatusUnauthorized || out["error"] != "invalid_token" {
			t.Errorf("%s %s with %q: %d %v, want 401", c.method, c.uri, c.tok, st, out)
		}
	}
	after, _ := e.srv.store.Client(id)
	webAfter, _ := e.srv.store.Client("web")
	if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(web, webAfter) {
		t.Fatalf("clients changed: %+v -> %+v, %+v -> %+v", before, after, web, webAfter)
	}
}

func TestRegistrationInvalidUpdate(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	reg := e.registerDemo()
	id := reg["client_id"].(string)
	before, _ := e.srv.store.Client(id)
	// Spec: oauth-clients / Invalid update
	st, out := e.regCall("PUT", reg["registration_client_uri"].(string), reg["registration_access_token"].(string), `{"redirect_uris":["/cb"]}`)
	if st != http.StatusBadRequest || out["error"] != "invalid_redirect_uri" {
		t.Fatalf("invalid update: %d %v", st, out)
	}
	if after, _ := e.srv.store.Client(id); !reflect.DeepEqual(before, after) {
		t.Fatalf("stored registration changed: %+v -> %+v", before, after)
	}
}

const registeredBadge = `<span class="ma-badge">Registered</span>`

func TestRegisteredClientInAdminUI(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	id := e.registerDemo()["client_id"].(string)
	a, _ := e.signIn("admin", "admin-pass")

	// Spec: oauth-clients / Marked in the admin UI
	_, list := a.get("/admin/clients")
	rows := strings.Split(list, "<tr>")
	var regRow, webRow string
	for _, r := range rows {
		if strings.Contains(r, `href="/admin/clients/`+id+`"`) {
			regRow = r
		}
		if strings.Contains(r, `href="/admin/clients/web"`) {
			webRow = r
		}
	}
	if !strings.Contains(regRow, registeredBadge) || webRow == "" || strings.Contains(webRow, registeredBadge) {
		t.Fatalf("client list: registered row %q, web row %q", regRow, webRow)
	}
	if _, page := a.get("/admin/clients/" + id); !strings.Contains(page, registeredBadge) {
		t.Fatal("the registered client's page does not mark it")
	}
	if _, page := a.get("/admin/clients/web"); strings.Contains(page, registeredBadge) {
		t.Fatal("the configured client's page marks it as registered")
	}
}

func TestRegisteredClientRemovedByReset(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withRegistration(c); withAPI(c) })
	id := e.registerDemo()["client_id"].(string)
	if e.authorizeRefused(id) {
		t.Fatal("the registered client is refused before the reset")
	}
	if st, body := e.testAPI("/test/reset", apiKey, ""); st != http.StatusNoContent {
		t.Fatalf("reset: %d %s", st, body)
	}
	// Spec: oauth-clients / Removed by reset
	if !e.authorizeRefused(id) {
		t.Fatal("the registered client survived a reset")
	}
}
