package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
)

// Request objects by reference (openspec change request-uri-by-reference).

// objectApp is an app serving request objects: paths maps a path to the
// handler, and hits counts the requests per path.
type objectApp struct {
	*httptest.Server
	mu   sync.Mutex
	hits map[string]int
}

func newObjectApp(t *testing.T, paths map[string]http.HandlerFunc) *objectApp {
	a := &objectApp{hits: map[string]int{}}
	a.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		a.hits[r.URL.Path]++
		a.mu.Unlock()
		if h := paths[r.URL.Path]; h != nil {
			h(w, r)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(a.Close)
	return a
}

func (a *objectApp) count(path string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.hits[path]
}

func (a *objectApp) total() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, v := range a.hits {
		n += v
	}
	return n
}

// serve answers with the text, set later through *string.
func serve(obj *string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/oauth-authz-req+jwt")
		w.Write([]byte(*obj))
	}
}

// withRequestURIs sets the request URIs of the last client.
func withRequestURIs(uris ...string) func(*config.Config) {
	return func(c *config.Config) { c.Clients[len(c.Clients)-1].RequestURIs = uris }
}

// Spec: oauth-clients / Request object by reference
func TestRequestURIByReference(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	var obj string
	app := newObjectApp(t, map[string]http.HandlerFunc{"/req.jwt": serve(&obj)})
	e := newEnvCfg(t, configs(keyClient("api", k), withRequestURIs(app.URL+"/req.jwt")))
	obj = e.requestObject(k, "api")
	b, _ := e.signIn("alice", "alice-pass")
	res, _ := b.follow(b.get("/authorize?" + url.Values{"client_id": {"api"}, "request_uri": {app.URL + "/req.jwt"}, "state": {"out"}}.Encode()))
	cb := callbackParams(t, res)
	if !strings.HasPrefix(res.Header.Get("Location"), "http://api.test/cb?") || cb.Get("code") == "" || cb.Get("state") != "in" {
		t.Fatalf("callback %s", res.Header.Get("Location"))
	}
	if n := app.count("/req.jwt"); n != 1 {
		t.Errorf("app got %d requests for /req.jwt, want 1", n)
	}
	st, tok := e.token(withAssertion(codeForm("api", cb.Get("code")), e.assertion(k, "api")), "", "")
	if st != 200 || e.idClaims(tok["id_token"].(string))["nonce"] != "n1" {
		t.Fatalf("token: %d %v", st, tok)
	}
}

// Spec: oauth-clients / Fragment not fetched
func TestRequestURIFragment(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	var obj string
	var fragment string
	app := newObjectApp(t, map[string]http.HandlerFunc{"/req.jwt": func(w http.ResponseWriter, r *http.Request) {
		fragment = r.URL.Fragment + r.URL.RawFragment
		serve(&obj)(w, r)
	}})
	uri := app.URL + "/req.jwt#v1"
	e := newEnvCfg(t, configs(keyClient("api", k), withRequestURIs(uri)))
	obj = e.requestObject(k, "api")
	b, _ := e.signIn("alice", "alice-pass")
	res, _ := b.follow(b.get("/authorize?" + url.Values{"client_id": {"api"}, "request_uri": {uri}}.Encode()))
	if cb := callbackParams(t, res); cb.Get("code") == "" || app.count("/req.jwt") != 1 || fragment != "" {
		t.Fatalf("callback %v, hits %d, fragment %q", cb, app.count("/req.jwt"), fragment)
	}
}

// Spec: oauth-clients / Redirect URI only inside a fetched object
func TestRequestURIRedirectInside(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	var obj string
	app := newObjectApp(t, map[string]http.HandlerFunc{"/req.jwt": serve(&obj)})
	e := newEnvCfg(t, configs(keyClient("api", k), func(c *config.Config) {
		c.Clients[len(c.Clients)-1].RedirectURIs = []string{"http://api.test/cb", "http://api.test/cb2"}
	}, withRequestURIs(app.URL+"/req.jwt")))
	obj = e.requestObject(k, "api", "redirect_uri", "http://api.test/cb2")
	b, _ := e.signIn("alice", "alice-pass")
	res, _ := b.follow(b.get("/authorize?" + url.Values{"client_id": {"api"}, "request_uri": {app.URL + "/req.jwt"}}.Encode()))
	if loc := res.Header.Get("Location"); !strings.HasPrefix(loc, "http://api.test/cb2?") || callbackParams(t, res).Get("code") == "" {
		t.Fatalf("redirect %d %s", res.StatusCode, loc)
	}
}

// Spec: oauth-clients / Required signed object by reference
func TestRequestURIRequiredObject(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	var obj string
	app := newObjectApp(t, map[string]http.HandlerFunc{"/req.jwt": serve(&obj)})
	e := newEnvCfg(t, configs(keyClient("api", k), withRequestURIs(app.URL+"/req.jwt"), func(c *config.Config) {
		c.Clients[len(c.Clients)-1].RequireSignedRequestObject = true
	}))
	obj = e.requestObject(k, "api")
	b, _ := e.signIn("alice", "alice-pass")
	res, _ := b.follow(b.get("/authorize?" + url.Values{"client_id": {"api"}, "request_uri": {app.URL + "/req.jwt"}}.Encode()))
	if cb := callbackParams(t, res); cb.Get("code") == "" {
		t.Fatalf("callback %v", cb)
	}
}

// Spec: oauth-clients / Unregistered request_uri
// Spec: oidc / Request object
func TestRequestURIUnregistered(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	var obj string
	app := newObjectApp(t, map[string]http.HandlerFunc{"/req.jwt": serve(&obj), "/other.jwt": serve(&obj)})
	e := newEnvCfg(t, configs(keyClient("api", k), withRequestURIs(app.URL+"/req.jwt")))
	obj = e.requestObject(k, "api")
	for _, uri := range []string{app.URL + "/other.jwt", app.URL + "/req.jwt#x", app.URL + "/req.jwt?a=1"} {
		res, _ := e.browser().get("/authorize?" + url.Values{"client_id": {"api"}, "request_uri": {uri}}.Encode())
		wantObjectRefused(t, uri, res, "http://api.test/cb", "invalid_request_uri")
	}
	if n := app.total(); n != 0 {
		t.Errorf("the app got %d requests", n)
	}
}

// Spec: oauth-clients / Fetch failures
func TestRequestURIFetchFailures(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	var obj string
	big := strings.Repeat("a", 64<<10+1)
	app := newObjectApp(t, map[string]http.HandlerFunc{
		"/ok.jwt":       serve(&obj),
		"/redirect.jwt": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ok.jwt", http.StatusFound) },
		"/500.jwt":      func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "down", 500) },
		"/big.jwt":      func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(big)) },
		"/slow.jwt": func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		},
	})
	paths := []string{"/redirect.jwt", "/500.jwt", "/big.jwt", "/slow.jwt"}
	var uris []string
	for _, p := range paths {
		uris = append(uris, app.URL+p)
	}
	e := newEnvCfg(t, configs(keyClient("api", k), withRequestURIs(uris...)))
	e.srv.bclTimeout.Store(int64(200 * time.Millisecond))
	obj = e.requestObject(k, "api")
	desc := ""
	for _, uri := range uris {
		res, _ := e.browser().get("/authorize?" + url.Values{"client_id": {"api"}, "request_uri": {uri}}.Encode())
		wantObjectRefused(t, uri, res, "http://api.test/cb", "invalid_request_uri")
		d := callbackParams(t, res).Get("error_description")
		if desc == "" {
			desc = d
		} else if d != desc {
			t.Errorf("%s: description %q differs from %q", uri, d, desc)
		}
	}
	if app.count("/ok.jwt") != 0 {
		t.Error("the redirect was followed")
	}
}

// Spec: oauth-clients / Fetched object refused
func TestRequestURIObjectRefused(t *testing.T) {
	t.Parallel()
	other := rsaKey("other")
	other.kid = "k1"
	var obj string
	app := newObjectApp(t, map[string]http.HandlerFunc{"/req.jwt": serve(&obj)})
	e := newEnvCfg(t, configs(keyClient("api", rsaKey("k1")), withRequestURIs(app.URL+"/req.jwt")))
	obj = e.requestObject(other, "api")
	res, _ := e.browser().get("/authorize?" + url.Values{"client_id": {"api"}, "request_uri": {app.URL + "/req.jwt"}}.Encode())
	wantObjectRefused(t, "another key", res, "http://api.test/cb", "invalid_request_object")
}

// Spec: oauth-clients / Registered request_uri at a provider path
func TestRequestURIProviderPath(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	var obj string
	app := newObjectApp(t, map[string]http.HandlerFunc{"/req.jwt": serve(&obj)})
	e := newEnvCfg(t, configs(withTenant, keyClient("api", k), withRequestURIs(app.URL+"/req.jwt")))
	obj = e.requestObject(k, "api")
	res, _ := e.browser().get("/" + tenant + "/oauth2/v2.0/authorize?" + url.Values{"client_id": {"api"}, "request_uri": {app.URL + "/req.jwt"}}.Encode())
	wantObjectRefused(t, "provider path", res, "http://api.test/cb", "invalid_request_uri")
	if n := app.total(); n != 0 {
		t.Errorf("the app got %d requests", n)
	}
}

// Spec: oauth-clients / Provider discovery unchanged
// Spec: oidc / Capability flags
func TestRequestURIDiscovery(t *testing.T) {
	t.Parallel()
	root := newEnv(t).discovery("/.well-known/openid-configuration")
	if root["request_uri_parameter_supported"] != true || root["require_request_uri_registration"] != true || root["request_parameter_supported"] != true ||
		root["authorization_response_iss_parameter_supported"] != true {
		t.Errorf("root discovery: %v %v", root["request_uri_parameter_supported"], root["require_request_uri_registration"])
	}
	entra := newEnvCfg(t, withTenant).discovery("/" + tenant + "/v2.0/.well-known/openid-configuration")
	google := newGoogle(t, googleBlock, nil).discovery("/.well-known/openid-configuration")
	for name, d := range map[string]map[string]any{"entra": entra, "google": google} {
		if _, has := d["require_request_uri_registration"]; d["request_uri_parameter_supported"] != false || has {
			t.Errorf("%s discovery: %v %v", name, d["request_uri_parameter_supported"], d["require_request_uri_registration"])
		}
	}
}

// Spec: oauth-clients / Registered in each place
// Spec: oauth-clients / Invalid request URIs refused
func TestRequestURIsSettings(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, configs(withRegistration, withAPI, keyClient("api", rsaKey("k1"))))
	if st, out := e.testAPICall("PATCH", "/test/clients/web", apiKey, `{"request_uris":["https://app.test/t.jwt"]}`); st != 204 {
		t.Fatalf("test API: %d %v", st, out)
	}
	if c, _ := e.srv.store.Client("web"); len(c.RequestURIs) != 1 || c.RequestURIs[0] != "https://app.test/t.jwt" {
		t.Fatalf("test API stored %v", c.RequestURIs)
	}
	if st, _ := e.testAPICall("PATCH", "/test/clients/web", apiKey, `{"request_uris":["ftp://app.test/t"]}`); st != 400 {
		t.Fatalf("test API, ftp: %d", st)
	}
	a, csrf := e.signIn("admin", "admin-pass")
	res, body := a.post("/admin/clients/api", url.Values{"csrf": {csrf}, "redirect_uris": {"http://api.test/cb"}, "jwks": {string(jwksOf(rsaKey("k1")))},
		"token_endpoint_auth_method": {config.AuthPrivateKeyJWT}, "request_uris": {"https://app.test/req.jwt\n https://app.test/b.jwt "}})
	if res.StatusCode >= 400 {
		t.Fatalf("admin form: %d %s", res.StatusCode, body)
	}
	if c, _ := e.srv.store.Client("api"); len(c.RequestURIs) != 2 || c.RequestURIs[0] != "https://app.test/req.jwt" || c.RequestURIs[1] != "https://app.test/b.jwt" {
		t.Fatalf("stored %v", c.RequestURIs)
	}
	res, body = a.post("/admin/clients/api", url.Values{"csrf": {csrf}, "redirect_uris": {"http://api.test/cb"}, "request_uris": {"ftp://app.test/r"}})
	if res.StatusCode != 400 || !strings.Contains(body, "ftp://app.test/r") {
		t.Fatalf("admin form, ftp: %d", res.StatusCode)
	}
	st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://app.test/cb"],"request_uris":["https://app.test/r#abc"]}`)
	if st != 201 || jsonOf(out["request_uris"]) != `["https://app.test/r#abc"]` {
		t.Fatalf("registration: %d %v", st, out)
	}
	if c, _ := e.srv.store.Client(out["client_id"].(string)); len(c.RequestURIs) != 1 {
		t.Fatalf("registered client %v", c.RequestURIs)
	}
	n := len(e.srv.store.Clients())
	for _, bad := range []string{`["https://user@app.test/r"]`, `["/r"]`, `"https://app.test/r"`} {
		st, out = e.regCall("POST", "/register", "", `{"redirect_uris":["http://app.test/cb"],"request_uris":`+bad+`}`)
		if st != 400 || out["error"] != "invalid_client_metadata" {
			t.Errorf("registration %s: %d %v", bad, st, out)
		}
	}
	if len(e.srv.store.Clients()) != n {
		t.Error("a refused registration stored a client")
	}
}
