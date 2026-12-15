package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
)

// rateLimit adds a rate limit directly on the server and returns its ID.
func (e *env) rateLimit(r config.RateLimit) string {
	e.t.Helper()
	id, err := e.srv.addRateLimit(r)
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

func perMinute(n int, roles ...string) config.RateLimit {
	return config.RateLimit{Endpoints: roles, Limit: n, Window: config.Duration{Duration: time.Minute}}
}

// minuteClock is the server's clock set 10 seconds into a minute.
func (e *env) minuteClock() *testClock {
	c := e.clock()
	c.t = c.t.Truncate(time.Minute).Add(10 * time.Second)
	return c
}

// ccRequest makes a client-credentials request at path as client user and
// returns the response and its body.
func (e *env) ccRequest(path, user, pass string) (*http.Response, map[string]any) {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.ts.URL+path, strings.NewReader("grant_type=client_credentials"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(user, pass)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	out := map[string]any{}
	json.Unmarshal(b, &out)
	return res, out
}

func (e *env) ccStatus(user, pass string) int {
	res, _ := e.ccRequest("/token", user, pass)
	return res.StatusCode
}

// Spec: fault-injection / The limit is reached and the window ends
func TestRateLimitWindow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	clk := e.minuteClock()
	e.rateLimit(perMinute(2, "token"))
	for i := range 2 {
		if st := e.ccStatus("web", "web-secret"); st != 200 {
			t.Fatalf("request %d: %d", i+1, st)
		}
	}
	res, out := e.ccRequest("/token", "web", "web-secret")
	if res.StatusCode != 429 || res.Header.Get("Retry-After") != "50" || out["error"] != "temporarily_unavailable" || out["error_description"] == nil {
		t.Fatalf("third request: %d Retry-After %q %v", res.StatusCode, res.Header.Get("Retry-After"), out)
	}
	for _, h := range []string{"X-Rate-Limit-Limit", "X-Ratelimit-Limit"} {
		if res.Header.Get(h) != "" {
			t.Errorf("%s sent without a profile", h)
		}
	}
	// A refused request is not counted: the next window allows two again.
	clk.add(50 * time.Second)
	for i := range 2 {
		if st := e.ccStatus("web", "web-secret"); st != 200 {
			t.Fatalf("next window, request %d: %d", i+1, st)
		}
	}
}

// Spec: fault-injection / Counted per client
func TestRateLimitPerClient(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withOther)
	e.minuteClock()
	e.rateLimit(perMinute(1, "token"))
	if a, b := e.ccStatus("web", "web-secret"), e.ccStatus("other", "other-secret"); a != 200 || b != 200 {
		t.Fatalf("first requests: %d %d", a, b)
	}
	if st := e.ccStatus("web", "web-secret"); st != 429 {
		t.Fatalf("web's second: %d", st)
	}
}

// Spec: fault-injection / A limit for one client
func TestRateLimitOneClient(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withOther)
	e.minuteClock()
	r := perMinute(1, "token")
	r.ClientID = "web"
	e.rateLimit(r)
	got := []int{e.ccStatus("web", "web-secret"), e.ccStatus("web", "web-secret"), e.ccStatus("other", "other-secret"), e.ccStatus("other", "other-secret")}
	if got[0] != 200 || got[1] != 429 || got[2] != 200 || got[3] != 200 {
		t.Fatalf("statuses %v, want 200 429 200 200", got)
	}
}

// Spec: fault-injection / Several roles and limits
func TestRateLimitSeveral(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.minuteClock()
	e.rateLimit(perMinute(3, "discovery", "jwks"))
	e.rateLimit(perMinute(1, "jwks"))
	got := []int{e.fetch("/jwks"), e.fetch("/jwks"), e.fetch("/.well-known/openid-configuration")}
	if got[0] != 200 || got[1] != 429 || got[2] != 200 {
		t.Fatalf("statuses %v, want 200 429 200", got)
	}
	// Other paths are not limited.
	for range 3 {
		if st := e.fetch("/login"); st == 429 {
			t.Fatal("sign-in page limited")
		}
	}
}

// Spec: fault-injection / Okta's form
func TestRateLimitOkta(t *testing.T) {
	t.Parallel()
	e := newOkta(t, oktaBlock, nil)
	clk := e.minuteClock()
	e.rateLimit(perMinute(1, "token"))
	reset := strconv.FormatInt(clk.now().Truncate(time.Minute).Add(time.Minute).Unix(), 10)
	res, _ := e.ccRequest("/oauth2/default/v1/token", "web", "web-secret")
	if res.Header.Get("X-Rate-Limit-Limit") != "1" || res.Header.Get("X-Rate-Limit-Remaining") != "0" || res.Header.Get("X-Rate-Limit-Reset") != reset {
		t.Fatalf("first answer's headers: %v", res.Header)
	}
	res, out := e.ccRequest("/oauth2/default/v1/token", "web", "web-secret")
	if res.StatusCode != 429 || out["errorCode"] != "E0000047" || out["errorSummary"] != "API call exceeded rate limit due to too many requests." ||
		out["errorLink"] != "E0000047" || out["errorId"] == nil || out["errorCauses"] == nil || res.Header.Get("X-Rate-Limit-Reset") != reset {
		t.Fatalf("second: %d %v %v", res.StatusCode, out, res.Header)
	}
}

// Spec: fault-injection / Auth0's headers
func TestRateLimitAuth0(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Block, nil)
	clk := e.minuteClock()
	e.rateLimit(perMinute(2, "token"))
	res, _ := e.ccRequest("/oauth/token", "web", "web-secret")
	reset := strconv.FormatInt(clk.now().Truncate(time.Minute).Add(time.Minute).Unix(), 10)
	if res.Header.Get("X-Ratelimit-Limit") != "2" || res.Header.Get("X-Ratelimit-Remaining") != "1" || res.Header.Get("X-Ratelimit-Reset") != reset {
		t.Fatalf("headers: %v", res.Header)
	}
}

// Spec: fault-injection / No headers without those profiles
func TestRateLimitNoHeaders(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.rateLimit(perMinute(2, "token"))
	res, _ := e.ccRequest("/token", "web", "web-secret")
	for k := range res.Header {
		if strings.Contains(strings.ToLower(k), "rate") {
			t.Errorf("header %s sent", k)
		}
	}
}

// Spec: fault-injection / Add, list and remove through the API
func TestRateLimitTestAPI(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	e.minuteClock()
	st, body := e.testAPI("/test/rate-limits", apiKey, `{"endpoints": ["token"], "limit": 1, "window": "1m"}`)
	var added map[string]any
	json.Unmarshal([]byte(body), &added)
	id, _ := added["id"].(string)
	if st != 201 || id == "" || added["window"] != "1m0s" {
		t.Fatalf("add: %d %s", st, body)
	}
	if st, body := e.testAPICall("GET", "/test/rate-limits", apiKey, ""); st != 200 || !strings.Contains(body, id) {
		t.Fatalf("list: %d %s", st, body)
	}
	e.ccStatus("web", "web-secret")
	if st := e.ccStatus("web", "web-secret"); st != 429 {
		t.Fatalf("second request: %d", st)
	}
	if st, _ := e.testAPICall("DELETE", "/test/rate-limits/"+id, apiKey, ""); st != 204 {
		t.Fatalf("delete: %d", st)
	}
	if st := e.ccStatus("web", "web-secret"); st != 200 {
		t.Fatalf("after delete: %d", st)
	}
	if st, _ := e.testAPICall("DELETE", "/test/rate-limits/nosuch", apiKey, ""); st != 404 {
		t.Fatalf("unknown id: %d", st)
	}
	e.testAPI("/test/rate-limits", apiKey, `{"endpoints": ["jwks"], "limit": 1, "window": "1m"}`)
	if st, _ := e.testAPICall("DELETE", "/test/rate-limits", apiKey, ""); st != 204 || len(e.srv.listRateLimits()) != 0 {
		t.Fatalf("delete all: %d", st)
	}
	if st, _ := e.testAPI("/test/rate-limits", "wrong-key-0123456789", `{"endpoints": ["token"], "limit": 1, "window": "1m"}`); st != 401 {
		t.Fatalf("wrong key: %d", st)
	}
	if st, _ := newEnv(t).testAPI("/test/rate-limits", apiKey, "{}"); st != 404 {
		t.Fatalf("without the test API: %d", st)
	}
}

// Spec: fault-injection / Invalid rate limits refused
func TestRateLimitTestAPIInvalid(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	for _, body := range []string{
		`{"endpoints": ["authorize"], "limit": 1, "window": "1m"}`,
		`{"endpoints": ["token"], "limit": 0, "window": "1m"}`,
		`{"endpoints": ["token"], "limit": 1}`,
		`{"endpoints": ["token"], "limit": 1, "window": "500ms"}`,
		`{"endpoints": ["token"], "limit": 1, "window": "25h"}`,
		`{"endpoints": ["token"], "limit": 1, "window": "1m", "client_id": "nosuch"}`,
		`{"endpoints": ["token"], "limit": 1, "window": "1m", "burst": 3}`,
	} {
		if st, out := e.testAPI("/test/rate-limits", apiKey, body); st != 400 || !strings.Contains(out, "error") {
			t.Errorf("%s: %d %s", body, st, out)
		}
	}
	if l := e.srv.listRateLimits(); len(l) != 0 {
		t.Fatalf("added: %+v", l)
	}
}

// Spec: fault-injection / Rate limit from the configuration file, and reset
func TestRateLimitConfiguredAndReset(t *testing.T) {
	t.Parallel()
	e := newEnvJSON(t, `"rate_limits": [{"endpoints": ["jwks"], "limit": 1, "window": "1m"}],`, withAPI)
	e.minuteClock()
	if a, b := e.fetch("/jwks"), e.fetch("/jwks"); a != 200 || b != 429 {
		t.Fatalf("before reset: %d %d", a, b)
	}
	e.testAPI("/test/rate-limits", apiKey, `{"endpoints": ["token"], "limit": 1, "window": "1m"}`)
	if st, body := e.testAPI("/test/reset", apiKey, ""); st != 204 {
		t.Fatalf("reset: %d %s", st, body)
	}
	if st := e.fetch("/jwks"); st != 200 {
		t.Fatalf("after reset: %d", st)
	}
	l := e.srv.listRateLimits()
	if len(l) != 1 || l[0].Endpoints[0] != "jwks" || !l[0].Configured {
		t.Fatalf("listed after reset: %+v", l)
	}
}

// Spec: fault-injection / Admin adds and removes a rate limit
func TestAdminRateLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.minuteClock()
	a, csrf := e.signIn("admin", "admin-pass")
	res, body := a.post("/admin/rate-limits/new", url.Values{"csrf": {csrf}, "endpoints": {"discovery"}, "limit": {"1"}, "window": {"1m"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("add: %d %s", res.StatusCode, body)
	}
	if a, b := e.fetch("/.well-known/openid-configuration"), e.fetch("/.well-known/openid-configuration"); a != 200 || b != 429 {
		t.Fatalf("discovery: %d %d", a, b)
	}
	l := e.srv.listRateLimits()
	if len(l) != 1 {
		t.Fatalf("listed %+v", l)
	}
	if _, page := a.get("/admin/rate-limits"); !strings.Contains(page, l[0].ID) {
		t.Fatal("the page does not list the limit")
	}
	if res, _ := a.post("/admin/rate-limits/"+l[0].ID+"/remove", url.Values{"csrf": {csrf}}); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("remove: %d", res.StatusCode)
	}
	if st := e.fetch("/.well-known/openid-configuration"); st != 200 {
		t.Fatalf("after removing: %d", st)
	}
	// Invalid values show the problem.
	res, body = a.post("/admin/rate-limits/new", url.Values{"csrf": {csrf}, "endpoints": {"token"}, "limit": {"0"}, "window": {"1m"}})
	if res.StatusCode != 400 || !strings.Contains(body, "limit") {
		t.Fatalf("invalid: %d", res.StatusCode)
	}
	// Remove all.
	e.rateLimit(perMinute(5, "jwks"))
	e.rateLimit(perMinute(5, "token"))
	if res, _ := a.post("/admin/rate-limits/remove-all", url.Values{"csrf": {csrf}}); res.StatusCode != http.StatusSeeOther || len(e.srv.listRateLimits()) != 0 {
		t.Fatalf("remove all: %d", res.StatusCode)
	}
}

// Spec: fault-injection / Admin form without CSRF token
func TestAdminRateLimitsCSRF(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, _ := e.signIn("admin", "admin-pass")
	if res, _ := a.post("/admin/rate-limits/new", url.Values{"endpoints": {"discovery"}, "limit": {"1"}, "window": {"1m"}}); res.StatusCode != 403 {
		t.Fatalf("without CSRF: %d", res.StatusCode)
	}
	if len(e.srv.listRateLimits()) != 0 {
		t.Fatal("added without CSRF")
	}
	b, _ := e.signIn("alice", "alice-pass")
	if res, _ := b.get("/admin/rate-limits"); res.StatusCode != 403 {
		t.Fatalf("non-admin: %d", res.StatusCode)
	}
}
