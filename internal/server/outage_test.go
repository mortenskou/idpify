package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
)

// Outages (openspec change availability-faults).

// redeem posts a code to path with client web's credentials and returns
// the raw response.
func (e *env) redeem(path, code string) (*http.Response, string) {
	e.t.Helper()
	form := webCodeForm(code)
	req, _ := http.NewRequest("POST", e.ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("web", "web-secret")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res, string(body)
}

// outage adds an outage directly on the server and returns its ID.
func (e *env) outage(o config.Outage) string {
	e.t.Helper()
	id, err := e.srv.addOutage(o)
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

func intp(n int) *int { return &n }

// Spec: fault-injection / Token endpoint answers 503 in the middle of a sign-in
func TestOutageTokenStatusMidSignIn(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	code := e.webCode(webQuery)
	id := e.outage(config.Outage{Endpoints: []string{"token"}, Mode: config.OutageStatus, Status: 503, RetryAfter: intp(30)})
	res, body := e.redeem("/token", code)
	var out map[string]any
	json.Unmarshal([]byte(body), &out)
	if res.StatusCode != 503 || res.Header.Get("Retry-After") != "30" || out["error"] != "temporarily_unavailable" {
		t.Fatalf("during the outage: %d Retry-After %q %s", res.StatusCode, res.Header.Get("Retry-After"), body)
	}
	if !e.srv.removeOutage(id) {
		t.Fatal("outage not removed")
	}
	if res, body := e.redeem("/token", code); res.StatusCode != 200 || !strings.Contains(body, "id_token") {
		t.Fatalf("after the outage: %d %s", res.StatusCode, body)
	}
}

// fetch GETs path with no cookies and returns the status.
func (e *env) fetch(path string) int {
	e.t.Helper()
	res, err := http.Get(e.ts.URL + path)
	if err != nil {
		e.t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	return res.StatusCode
}

// Spec: fault-injection / Outage ends after its count
func TestOutageCount(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.outage(config.Outage{Endpoints: []string{"discovery"}, Mode: config.OutageStatus, Status: 500, Count: intp(2)})
	var got []int
	for range 3 {
		got = append(got, e.fetch("/.well-known/openid-configuration"))
	}
	if got[0] != 500 || got[1] != 500 || got[2] != 200 {
		t.Fatalf("statuses %v, want 500 500 200", got)
	}
	if l := e.srv.listOutages(); len(l) != 0 {
		t.Fatalf("outage still listed: %+v", l)
	}
}

// Spec: fault-injection / Other paths are not affected
func TestOutageOtherPathsUnaffected(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	admin, _ := e.signIn("admin", "admin-pass")
	paths := []string{"/login", "/authorize?" + webQuery.Encode(), "/saml/sso", "/logout", "/healthz", "/static/app.js"}
	statuses := func() []int {
		var out []int
		for _, p := range paths {
			out = append(out, e.fetch(p))
		}
		res, _ := admin.get("/admin")
		out = append(out, res.StatusCode)
		st, _ := e.testAPIGet("/test/outages", apiKey)
		return append(out, st)
	}
	before := statuses()
	e.outage(config.Outage{Endpoints: config.OutageRoles, Mode: config.OutageStatus, Status: 503})
	if after := statuses(); !slices.Equal(before, after) {
		t.Fatalf("statuses changed by the outage: before %v, after %v (paths %v, then /admin and the test API)", before, after, paths)
	}
	if st := e.fetch("/jwks"); st != 503 {
		t.Fatalf("the outage itself: jwks %d", st)
	}
}

// Spec: fault-injection / Slow discovery
func TestOutageDelay(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.outage(config.Outage{Endpoints: []string{"discovery"}, Mode: config.OutageDelay, DelayMS: 300})
	start := time.Now()
	res, err := http.Get(e.ts.URL + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	err = json.NewDecoder(res.Body).Decode(&doc)
	res.Body.Close()
	if took := time.Since(start); took < 300*time.Millisecond {
		t.Errorf("answered after %v, want at least 300ms", took)
	}
	if res.StatusCode != 200 || err != nil || doc["issuer"] != e.ts.URL {
		t.Fatalf("answer %d %v %v", res.StatusCode, err, doc)
	}
}

// Spec: fault-injection / Key set connection dropped
func TestOutageDrop(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.outage(config.Outage{Endpoints: []string{"jwks"}, Mode: config.OutageDrop})
	res, err := http.Get(e.ts.URL + "/jwks")
	if err == nil {
		res.Body.Close()
		t.Fatalf("got a response (%d), want a connection error", res.StatusCode)
	}
	if st := e.fetch("/.well-known/openid-configuration"); st != 200 {
		t.Fatalf("server stopped answering: discovery %d", st)
	}
}

// The panic recovery lets a deliberate abort through: http.ErrAbortHandler
// reaches net/http, which closes the connection instead of a 500.
func TestMiddlewarePassesAbort(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h := e.srv.middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { panic(http.ErrAbortHandler) }))
	defer func() {
		if rec := recover(); rec != http.ErrAbortHandler {
			t.Fatalf("recovered %v, want http.ErrAbortHandler", rec)
		}
	}()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/jwks", nil))
	t.Fatal("the abort was swallowed")
}

// Spec: fault-injection / Hanging userinfo
func TestOutageHang(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, tok := e.webTokens(webQuery)
	e.outage(config.Outage{Endpoints: []string{"userinfo"}, Mode: config.OutageHang})
	req, _ := http.NewRequest("GET", e.ts.URL+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tok["access_token"].(string))
	c := &http.Client{Timeout: 200 * time.Millisecond}
	if res, err := c.Do(req); err == nil {
		res.Body.Close()
		t.Fatalf("got a response (%d), want a timeout", res.StatusCode)
	} else if !os.IsTimeout(err) {
		t.Fatalf("error %v, want a timeout", err)
	}
	if st := e.fetch("/jwks"); st != 200 {
		t.Fatalf("server stopped answering: jwks %d", st)
	}
}

// A hanging request ends without an answer when the server begins to stop,
// so a graceful shutdown need not wait for it.
func TestOutageHangEndsOnStop(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.outage(config.Outage{Endpoints: []string{"jwks"}, Mode: config.OutageHang})
	done := make(chan error, 1)
	go func() {
		res, err := http.Get(e.ts.URL + "/jwks")
		if err == nil {
			res.Body.Close()
		}
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	e.srv.Stopping()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("got a response, want the connection closed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the hanging request did not end when the server began to stop")
	}
}

// Spec: fault-injection / Truncated token answer
func TestOutageGarbage(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	code := e.webCode(webQuery)
	id := e.outage(config.Outage{Endpoints: []string{"token"}, Mode: config.OutageGarbage})
	res, body := e.redeem("/token", code)
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/json" || json.Valid([]byte(body)) || !strings.HasPrefix(body, `{"`) {
		t.Fatalf("answer %d %q %q", res.StatusCode, res.Header.Get("Content-Type"), body)
	}
	e.srv.removeOutage(id)
	// The request was handled: the code is used up.
	if res, body := e.redeem("/token", code); res.StatusCode != 400 {
		t.Fatalf("code redeemed again: %d %s", res.StatusCode, body)
	}
}

// Spec: fault-injection / Profile path shares the role
func TestOutageProfilePath(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withTenant)
	code := e.webCode(webQuery)
	e.outage(config.Outage{Endpoints: []string{"token"}, Mode: config.OutageStatus, Status: 500})
	res, body := e.redeem("/"+tenant+"/oauth2/v2.0/token", code)
	if res.StatusCode != 500 || strings.TrimSpace(body) != `{"error":"server_error"}` {
		t.Fatalf("tenant token path: %d %s", res.StatusCode, body)
	}
	// Google's and Firebase's paths without a CORS alias have roles too.
	for _, c := range []struct{ block, path, role string }{
		{googleBlock, "/oauth2/v1/certs", "jwks"},
		{googleBlock, "/o/oauth2/revoke?token=x", "revoke"},
		{firebaseBlock, firebaseCertMapPath, "jwks"},
	} {
		e := newEnvJSON(t, c.block, nil)
		e.outage(config.Outage{Endpoints: []string{c.role}, Mode: config.OutageStatus, Status: 502})
		if st := e.fetch(c.path); st != 502 {
			t.Errorf("%s: %d, want 502", c.path, st)
		}
	}
}

// Spec: fault-injection / SAML metadata unavailable
func TestOutageSAMLMetadata(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.outage(config.Outage{Endpoints: []string{"saml_metadata"}, Mode: config.OutageStatus, Status: 502})
	if st := e.fetch("/saml/metadata"); st != 502 {
		t.Fatalf("metadata: %d, want 502", st)
	}
}

// TestProfileRoutesOutageRole checks every profile: a route without a CORS
// alias does not serve one of the role endpoints with the bare handler,
// which would leave it out of outages (such routes wrap their handler with
// outageWrap instead). Aliased routes get their role from the alias.
func TestProfileRoutesOutageRole(t *testing.T) {
	t.Parallel()
	for name, extra := range profileSamples {
		srv, err := profileServer(t, extra+`"device_flow": {"enabled": true},`)
		if err != nil {
			t.Fatalf("profile %s: %v", name, err)
		}
		ptr := func(h http.HandlerFunc) uintptr { return reflect.ValueOf(h).Pointer() }
		bare := map[uintptr]string{}
		for role, h := range map[string]http.HandlerFunc{
			"discovery": srv.handleDiscovery, "jwks": srv.handleJWKS, "token": srv.handleToken, "userinfo": srv.handleUserinfo,
			"revoke": srv.handleRevoke, "introspect": srv.handleIntrospect, "par": srv.handlePAR, "device_authorization": srv.handleDeviceAuthorization,
			"jwks (long)": srv.handleLongJWKS, "jwks (certificates)": srv.handleCertMap, "revoke (Google)": srv.googleRevoke,
		} {
			bare[ptr(h)] = role
		}
		for _, rt := range srv.profileRoutes() {
			if role, ok := bare[ptr(rt.h)]; ok && rt.alias == "" {
				t.Errorf("profile %s: route %q serves %s without an outage role", name, rt.pattern, role)
			}
		}
	}
}

// postRaw posts body with the content type and optional Basic credentials
// to path and returns the status.
func (e *env) postRaw(path, contentType, body, user, pass string) int {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.ts.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	return res.StatusCode
}

// withOther adds the confidential client "other".
func withOther(c *config.Config) {
	c.Clients = append(c.Clients, config.ClientSeed{ClientID: "other", ClientSecret: "other-secret", RedirectURIs: []string{"http://other.test/cb"}})
}

// Spec: fault-injection / Outage limited to one client
func TestOutageClient(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withOther)
	e.outage(config.Outage{Endpoints: []string{"token", "userinfo"}, Mode: config.OutageStatus, Status: 503, ClientID: "web"})
	form := "application/x-www-form-urlencoded"
	cc := "grant_type=client_credentials"
	for name, c := range map[string]struct {
		body, user, pass string
		want             int
	}{
		"web, Basic":   {cc, "web", "web-secret", 503},
		"web, form":    {cc + "&client_id=web&client_secret=web-secret", "", "", 503},
		"other, Basic": {cc, "other", "other-secret", 200},
		"other, form":  {cc + "&client_id=other&client_secret=other-secret", "", "", 200},
	} {
		if st := e.postRaw("/token", form, c.body, c.user, c.pass); st != c.want {
			t.Errorf("%s: %d, want %d", name, st, c.want)
		}
	}
	// At userinfo the client is the one the access token was issued to.
	e.srv.removeOutage(e.srv.listOutages()[0].ID)
	_, tok := e.webTokens(webQuery)
	e.outage(config.Outage{Endpoints: []string{"userinfo"}, Mode: config.OutageStatus, Status: 503, ClientID: "web"})
	req, _ := http.NewRequest("GET", e.ts.URL+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tok["access_token"].(string))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 503 {
		t.Errorf("userinfo with web's token: %d, want 503", res.StatusCode)
	}
	// A JSON body (Auth0's token path) names the client too.
	a := newEnvJSON(t, auth0Block, withOther)
	a.outage(config.Outage{Endpoints: []string{"token"}, Mode: config.OutageStatus, Status: 503, ClientID: "web"})
	if st := a.postRaw("/oauth/token", "application/json", `{"grant_type": "client_credentials", "client_id": "web", "client_secret": "web-secret"}`, "", ""); st != 503 {
		t.Errorf("Auth0 JSON body naming web: %d, want 503", st)
	}
	if st := a.postRaw("/oauth/token", "application/json", `{"grant_type": "client_credentials", "client_id": "other", "client_secret": "other-secret"}`, "", ""); st == 503 {
		t.Errorf("Auth0 JSON body naming other: 503")
	}
}

// Spec: fault-injection / Client outage wins over a general one
func TestOutageClientWins(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.outage(config.Outage{Endpoints: []string{"token"}, Mode: config.OutageStatus, Status: 500})
	e.outage(config.Outage{Endpoints: []string{"token"}, Mode: config.OutageStatus, Status: 503, ClientID: "web"})
	if st := e.postRaw("/token", "application/x-www-form-urlencoded", "grant_type=client_credentials", "web", "web-secret"); st != 503 {
		t.Fatalf("web: %d, want 503", st)
	}
	if st := e.postRaw("/token", "application/x-www-form-urlencoded", "grant_type=client_credentials", "spa", ""); st != 500 {
		t.Fatalf("spa: %d, want 500", st)
	}
}

// Spec: fault-injection / Add, list and remove an outage
func TestOutageTestAPI(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	st, body := e.testAPICall("POST", "/test/outages", apiKey, `{"endpoints": ["token"], "mode": "status", "status": 503}`)
	var added map[string]any
	json.Unmarshal([]byte(body), &added)
	id, _ := added["id"].(string)
	if st != 201 || id == "" || added["mode"] != "status" || added["remaining"] != float64(-1) {
		t.Fatalf("add: %d %s", st, body)
	}
	st, body = e.testAPICall("GET", "/test/outages", apiKey, "")
	var list []map[string]any
	json.Unmarshal([]byte(body), &list)
	if st != 200 || len(list) != 1 || list[0]["id"] != id {
		t.Fatalf("list: %d %s", st, body)
	}
	if st, _ := e.testAPICall("DELETE", "/test/outages/"+id, apiKey, ""); st != 204 {
		t.Fatalf("delete: %d", st)
	}
	if _, body := e.testAPICall("GET", "/test/outages", apiKey, ""); strings.TrimSpace(body) != "[]" {
		t.Fatalf("list after delete: %s", body)
	}
	if st := e.postRaw("/token", "application/x-www-form-urlencoded", "grant_type=client_credentials", "web", "web-secret"); st != 200 {
		t.Fatalf("token after delete: %d", st)
	}
}

// Spec: fault-injection / Remove all outages
func TestOutageTestAPIDeleteAll(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	e.outage(config.Outage{Endpoints: []string{"token"}, Mode: config.OutageDrop})
	e.outage(config.Outage{Endpoints: []string{"jwks"}, Mode: config.OutageHang})
	if st, _ := e.testAPICall("DELETE", "/test/outages", apiKey, ""); st != 204 {
		t.Fatalf("delete all: %d", st)
	}
	if l := e.srv.listOutages(); len(l) != 0 {
		t.Fatalf("still listed: %+v", l)
	}
}

// Spec: fault-injection / Invalid outage refused
func TestOutageTestAPIInvalid(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	for body, want := range map[string]string{
		`{"endpoints": ["authorize"], "mode": "drop"}`:                      "authorize",
		`{"endpoints": ["token"], "mode": "status", "status": 404}`:         "status",
		`{"endpoints": ["token"], "mode": "delay"}`:                         "delay_ms",
		`{"endpoints": ["token"], "mode": "delay", "delay_ms": 120001}`:     "delay_ms",
		`{"endpoints": ["token"], "mode": "drop", "count": 0}`:              "count",
		`{"endpoints": ["token"], "mode": "drop", "client_id": "nosuch"}`:   "nosuch",
		`{"endpoints": ["token"], "mode": "drop", "slow": true}`:            "slow",
		`{"endpoints": ["token"], "mode": "drop"} {"endpoints": ["token"]}`: "after the JSON object",
	} {
		st, out := e.testAPICall("POST", "/test/outages", apiKey, body)
		if st != 400 || !strings.Contains(out, want) {
			t.Errorf("%s: %d %s, want 400 naming %q", body, st, out, want)
		}
	}
	if l := e.srv.listOutages(); len(l) != 0 {
		t.Fatalf("refused outages listed: %+v", l)
	}
}

// Spec: fault-injection / Unknown outage ID
func TestOutageTestAPIUnknownID(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	if st, _ := e.testAPICall("DELETE", "/test/outages/nosuch", apiKey, ""); st != 404 {
		t.Fatalf("delete unknown: %d", st)
	}
}

// Spec: fault-injection / Outage API needs the key
func TestOutageTestAPINeedsKey(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	for _, key := range []string{"", "wrong-key-0123456789"} {
		if st, _ := e.testAPICall("POST", "/test/outages", key, `{"endpoints": ["token"], "mode": "drop"}`); st != 401 {
			t.Errorf("key %q: %d, want 401", key, st)
		}
	}
	if l := e.srv.listOutages(); len(l) != 0 {
		t.Fatalf("outage added without the key: %+v", l)
	}
	// Without a configured key the paths do not exist.
	if st, _ := newEnv(t).testAPICall("GET", "/test/outages", apiKey, ""); st != 404 {
		t.Fatalf("API off: %d, want 404", st)
	}
}

// Spec: fault-injection / Outage from the configuration file
func TestOutageFromConfig(t *testing.T) {
	t.Parallel()
	e := newEnvJSON(t, `"outages": [{"endpoints": ["jwks"], "mode": "status", "status": 503}],`, withAPI)
	if st := e.fetch("/jwks"); st != 503 {
		t.Fatalf("jwks: %d, want 503", st)
	}
	st, body := e.testAPICall("GET", "/test/outages", apiKey, "")
	if st != 200 || !strings.Contains(body, `"jwks"`) || !strings.Contains(body, `"configured":true`) {
		t.Fatalf("list: %d %s", st, body)
	}
}

// Spec: fault-injection / Reset restores the configured outages
func TestOutageResetRestoresConfigured(t *testing.T) {
	t.Parallel()
	e := newEnvJSON(t, `"outages": [{"endpoints": ["jwks"], "mode": "status", "status": 503, "count": 1}],`, withAPI)
	if st := e.fetch("/jwks"); st != 503 {
		t.Fatalf("first jwks: %d", st)
	}
	if l := e.srv.listOutages(); len(l) != 0 {
		t.Fatalf("configured outage not used up: %+v", l)
	}
	e.outage(config.Outage{Endpoints: []string{"token"}, Mode: config.OutageDrop})
	if st, _ := e.testAPI("/test/reset", apiKey, ""); st != 204 {
		t.Fatalf("reset: %d", st)
	}
	l := e.srv.listOutages()
	if len(l) != 1 || l[0].Endpoints[0] != "jwks" || l[0].Remaining != 1 || !l[0].Configured {
		t.Fatalf("after reset: %+v", l)
	}
}

// reStatOutages finds the dashboard's count of active outages, shown while
// there are any.
var reStatOutages = regexp.MustCompile(`<div class="ma-alert-title">(\d+) active outages?:`)

// Spec: fault-injection / Admin adds and ends an outage
func TestAdminOutages(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	res, _ := a.post("/admin/outages/new", url.Values{"csrf": {csrf}, "endpoints": {"discovery"}, "mode": {"status"}, "status": {"503"}})
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/admin/outages") {
		t.Fatalf("add: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if st := e.fetch("/.well-known/openid-configuration"); st != 503 {
		t.Fatalf("discovery during the outage: %d", st)
	}
	l := e.srv.listOutages()
	if len(l) != 1 {
		t.Fatalf("listed: %+v", l)
	}
	_, list := a.get("/admin/outages")
	if !strings.Contains(list, l[0].ID) {
		t.Fatalf("the list page does not show the outage")
	}
	_, dash := a.get("/admin")
	if m := reStatOutages.FindStringSubmatch(dash); m == nil || m[1] != "1" {
		t.Fatalf("dashboard outage count: %v", m)
	}
	if res, _ := a.post("/admin/outages/"+l[0].ID+"/end", url.Values{"csrf": {csrf}}); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("end: %d", res.StatusCode)
	}
	if st := e.fetch("/.well-known/openid-configuration"); st != 200 {
		t.Fatalf("discovery after the outage: %d", st)
	}
	if _, dash := a.get("/admin"); reStatOutages.MatchString(dash) {
		t.Fatalf("dashboard still shows outages after the last one ended")
	}
	// End all.
	e.outage(config.Outage{Endpoints: []string{"jwks"}, Mode: config.OutageDrop})
	e.outage(config.Outage{Endpoints: []string{"token"}, Mode: config.OutageDrop})
	if res, _ := a.post("/admin/outages/end-all", url.Values{"csrf": {csrf}}); res.StatusCode != http.StatusSeeOther || len(e.srv.listOutages()) != 0 {
		t.Fatalf("end all: %d, %d left", res.StatusCode, len(e.srv.listOutages()))
	}
}

// Spec: fault-injection / Admin form without CSRF token
func TestAdminOutagesCSRF(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, _ := e.signIn("admin", "admin-pass")
	if res, _ := a.post("/admin/outages/new", url.Values{"endpoints": {"discovery"}, "mode": {"drop"}}); res.StatusCode != 403 {
		t.Fatalf("add without CSRF: %d", res.StatusCode)
	}
	if l := e.srv.listOutages(); len(l) != 0 {
		t.Fatalf("added without CSRF: %+v", l)
	}
}

// Spec: fault-injection / Admin form with invalid values
func TestAdminOutagesInvalid(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	res, body := a.post("/admin/outages/new", url.Values{"csrf": {csrf}, "endpoints": {"token"}, "mode": {"delay"}, "delay_ms": {"0"}})
	if res.StatusCode != 400 || !strings.Contains(body, "delay_ms") {
		t.Fatalf("invalid form: %d", res.StatusCode)
	}
	if l := e.srv.listOutages(); len(l) != 0 {
		t.Fatalf("invalid outage added: %+v", l)
	}
}

// Spec: fault-injection / Outages page needs an admin
func TestAdminOutagesNeedsAdmin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")
	if res, _ := b.get("/admin/outages"); res.StatusCode != 403 {
		t.Fatalf("outages page for a non-admin: %d", res.StatusCode)
	}
}
