package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
)

// GitHub (openspec change github-profile): GitHub's OAuth paths and the
// REST API under /api/v3, as GitHub Enterprise Server has them.

const githubBlock = `"emulate": {"profile": "github"},`

// newGitHub is a server with the GitHub profile (settings are further
// members of emulate.github), the test API, the device flow and a second
// client other.
func newGitHub(t *testing.T, settings string, mutate func(*config.Config)) *env {
	t.Helper()
	block := githubBlock
	if settings != "" {
		block = `"emulate": {"profile": "github", "github": {` + settings + `}},`
	}
	return newEnvJSON(t, block, func(c *config.Config) {
		withAPI(c)
		withDevice(c)
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "other", ClientSecret: "other-secret", RedirectURIs: []string{"http://other.test/cb"}})
		if mutate != nil {
			mutate(c)
		}
	})
}

// ghPost posts form to path with HTTP Basic when user is set and the
// Accept header when accept is set; it returns the status, content type
// and body.
func (e *env) ghPost(path string, form url.Values, user, pass, accept string) (int, string, string) {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header.Get("Content-Type"), string(b)
}

// ghJSON posts with Accept: application/json and decodes the answer.
func (e *env) ghJSON(form url.Values, user, pass string) (int, map[string]any) {
	e.t.Helper()
	st, _, body := e.ghPost("/login/oauth/access_token", form, user, pass, "application/json")
	out := map[string]any{}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		e.t.Fatalf("not JSON: %d %s", st, body)
	}
	return st, out
}

// ghCode signs alice in to client at GitHub's authorization path and
// returns the code.
func (e *env) ghCode(b *browser, client, redirect, scope string, kv ...string) string {
	e.t.Helper()
	q := url.Values{"client_id": {client}, "redirect_uri": {redirect}, "scope": {scope}, "state": {"s1"}}
	for i := 0; i < len(kv); i += 2 {
		q.Set(kv[i], kv[i+1])
	}
	return e.b2cCode(b, "/login/oauth/authorize", q)
}

func ghCodeForm(code string, kv ...string) url.Values {
	f := url.Values{"code": {code}, "redirect_uri": {"http://app.test/cb"}}
	for i := 0; i < len(kv); i += 2 {
		f.Set(kv[i], kv[i+1])
	}
	return f
}

// ghToken signs alice in to web for the scope and returns the JSON answer.
func (e *env) ghToken(scope string) map[string]any {
	e.t.Helper()
	b, _ := e.signIn("alice", "alice-pass")
	st, out := e.ghJSON(ghCodeForm(e.ghCode(b, "web", "http://app.test/cb", scope)), "web", "web-secret")
	if st != 200 || out["access_token"] == nil {
		e.t.Fatalf("token: %d %v", st, out)
	}
	return out
}

// Spec: emulation-profiles / GitHub code flow
func TestGitHubCodeFlow(t *testing.T) {
	t.Parallel()
	out := newGitHub(t, "", nil).ghToken("read:user user:email")
	if at, _ := out["access_token"].(string); !strings.HasPrefix(at, "gho_") || len(at) != 40 ||
		out["token_type"] != "bearer" || out["scope"] != "read:user,user:email" || out["id_token"] != nil {
		t.Errorf("answer %v", out)
	}
}

// Spec: emulation-profiles / GitHub form and XML answers
func TestGitHubAnswerFormats(t *testing.T) {
	t.Parallel()
	e := newGitHub(t, "", nil)
	b, _ := e.signIn("alice", "alice-pass")
	st, ct, body := e.ghPost("/login/oauth/access_token", ghCodeForm(e.ghCode(b, "web", "http://app.test/cb", "read:user")), "web", "web-secret", "")
	if v, err := url.ParseQuery(body); st != 200 || !strings.HasPrefix(ct, "application/x-www-form-urlencoded") || err != nil ||
		!strings.HasPrefix(v.Get("access_token"), "gho_") || v.Get("token_type") != "bearer" {
		t.Errorf("form answer: %d %s %s", st, ct, body)
	}
	st, ct, body = e.ghPost("/login/oauth/access_token", ghCodeForm(e.ghCode(b, "web", "http://app.test/cb", "read:user")), "web", "web-secret", "application/xml")
	if st != 200 || !strings.HasPrefix(ct, "application/xml") || !strings.HasPrefix(body, "<OAuth>") || !strings.Contains(body, "<access_token>gho_") {
		t.Errorf("XML answer: %d %s %s", st, ct, body)
	}
	// No CORS, as GitHub's token endpoint.
	req, _ := http.NewRequest("OPTIONS", e.ts.URL+"/login/oauth/access_token", nil)
	req.Header.Set("Origin", "http://app.test")
	req.Header.Set("Access-Control-Request-Method", "POST")
	if res, err := http.DefaultClient.Do(req); err == nil && res.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("preflight answered with CORS")
	}
}

// Spec: emulation-profiles / GitHub token errors
func TestGitHubTokenErrors(t *testing.T) {
	t.Parallel()
	e := newGitHub(t, "", nil)
	b, _ := e.signIn("alice", "alice-pass")
	code := e.ghCode(b, "web", "http://app.test/cb", "read:user")
	for _, c := range []struct {
		form         url.Values
		pass, code   string
		desc, anchor string
	}{
		{ghCodeForm(code), "wrong", "incorrect_client_credentials", "The client_id and/or client_secret passed are incorrect.", "#incorrect-client-credentials"},
		{ghCodeForm("made-up"), "web-secret", "bad_verification_code", "The code passed is incorrect or expired.", "#bad-verification-code"},
	} {
		st, out := e.ghJSON(c.form, "web", c.pass)
		if uri, _ := out["error_uri"].(string); st != 200 || out["error"] != c.code || out["error_description"] != c.desc || !strings.HasSuffix(uri, c.anchor) {
			t.Errorf("%s: %d %v", c.code, st, out)
		}
	}
}

// Spec: emulation-profiles / GitHub refresh rotates
func TestGitHubRefresh(t *testing.T) {
	t.Parallel()
	e := newGitHub(t, "", nil)
	out := e.ghToken("read:user")
	rt, _ := out["refresh_token"].(string)
	if rt == "" || out["expires_in"] != float64(28800) || out["refresh_token_expires_in"] != float64(15897600) {
		t.Fatalf("answer %v", out)
	}
	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}
	st, next := e.ghJSON(refresh, "web", "web-secret")
	if st != 200 || next["access_token"] == nil || next["refresh_token"] == rt {
		t.Fatalf("refresh: %d %v", st, next)
	}
	if st, _ := e.ghAPI("/api/v3/user", "Bearer", out["access_token"].(string)); st != 401 {
		t.Errorf("old access token after the refresh: %d", st)
	}
	if st, again := e.ghJSON(refresh, "web", "web-secret"); st != 200 || again["error"] != "bad_refresh_token" {
		t.Errorf("used refresh token: %d %v", st, again)
	}
}

// Spec: emulation-profiles / GitHub tokens that do not expire
func TestGitHubNonExpiring(t *testing.T) {
	t.Parallel()
	out := newGitHub(t, `"expiring_tokens": false`, nil).ghToken("read:user")
	if out["refresh_token"] != nil || out["expires_in"] != nil {
		t.Errorf("answer %v", out)
	}
}

// ghAPI gets path with the token in the given scheme and decodes the
// answer.
func (e *env) ghAPI(path, scheme, token string) (int, any) {
	e.t.Helper()
	st, _, body := e.ghAPIRaw(path, scheme, token)
	var out any
	json.Unmarshal([]byte(body), &out)
	return st, out
}

func (e *env) ghAPIRaw(path, scheme, token string) (int, http.Header, string) {
	e.t.Helper()
	req, _ := http.NewRequest("GET", e.ts.URL+path, nil)
	req.Header.Set("Authorization", scheme+" "+token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, string(b)
}

// Spec: emulation-profiles / GitHub user endpoint
func TestGitHubUser(t *testing.T) {
	t.Parallel()
	e := newGitHub(t, "", nil)
	at := e.ghToken("read:user user:email")["access_token"].(string)
	st, h, body := e.ghAPIRaw("/api/v3/user", "token", at)
	var user map[string]any
	json.Unmarshal([]byte(body), &user)
	if id, _ := user["id"].(float64); st != 200 || user["login"] != "alice" || id < 1e7 || user["email"] != "alice@x.test" || user["type"] != "User" ||
		h.Get("X-OAuth-Scopes") != "read:user, user:email" {
		t.Errorf("/user: %d %v scopes %q", st, user, h.Get("X-OAuth-Scopes"))
	}
	st, emails := e.ghAPI("/api/v3/user/emails", "Bearer", at)
	list, _ := emails.([]any)
	if st != 200 || len(list) != 1 {
		t.Fatalf("/user/emails: %d %v", st, emails)
	}
	if m := list[0].(map[string]any); m["email"] != "alice@x.test" || m["primary"] != true || m["verified"] != true {
		t.Errorf("/user/emails: %v", m)
	}
}

// Spec: emulation-profiles / GitHub user endpoint refusals
func TestGitHubUserRefusals(t *testing.T) {
	t.Parallel()
	e := newGitHub(t, "", nil)
	at := e.ghToken("read:user")["access_token"].(string)
	if st, _ := e.ghAPI("/api/v3/user/emails", "Bearer", at); st != 404 {
		t.Errorf("/user/emails without user:email: %d", st)
	}
	st, out := e.ghAPI("/api/v3/user", "Bearer", "gho_madeupmadeupmadeupmadeupmadeupmade")
	if m, _ := out.(map[string]any); st != 401 || m["message"] != "Bad credentials" {
		t.Errorf("made-up token: %d %v", st, out)
	}
}

// Spec: emulation-profiles / GitHub PKCE
func TestGitHubPKCE(t *testing.T) {
	t.Parallel()
	e := newGitHub(t, "", nil)
	b, _ := e.signIn("alice", "alice-pass")
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "state": {"s1"},
		"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"plain"}}
	res, _ := b.follow(b.get("/login/oauth/authorize?" + q.Encode()))
	if cb := callbackParams(t, res); cb.Get("code") != "" {
		t.Errorf("plain challenge accepted: %v", cb)
	}
	code := e.ghCode(b, "web", "http://app.test/cb", "read:user",
		"code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method", "S256")
	if st, out := e.ghJSON(ghCodeForm(code), "web", "web-secret"); st != 200 || out["error"] != "bad_verification_code" {
		t.Errorf("code without its verifier: %d %v", st, out)
	}
}

// Spec: emulation-profiles / GitHub cancelled sign-in
func TestGitHubCancel(t *testing.T) {
	t.Parallel()
	e := newGitHub(t, "", nil)
	b, _ := e.startLogin("/login/oauth/authorize?" + url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "state": {"s1"}}.Encode())
	res, _ := b.cancel()
	cb := callbackParams(t, res)
	if cb.Get("error") != "access_denied" || cb.Get("error_description") != "The user has denied your application access." ||
		!strings.HasSuffix(cb.Get("error_uri"), "#access-denied") || cb.Get("state") != "s1" {
		t.Errorf("callback %v", cb)
	}
}

// Spec: emulation-profiles / GitHub device flow
func TestGitHubDevice(t *testing.T) {
	t.Parallel()
	e := newGitHub(t, "", nil)
	st, _, body := e.ghPost("/login/device/code", url.Values{"client_id": {"cli"}, "scope": {"read:user"}}, "", "", "application/json")
	var dev map[string]any
	json.Unmarshal([]byte(body), &dev)
	uc, _ := dev["user_code"].(string)
	if st != 200 || len(uc) != 9 || uc[4] != '-' || dev["verification_uri"] == nil || dev["interval"] == nil {
		t.Fatalf("device code: %d %s", st, body)
	}
	poll := url.Values{"grant_type": {deviceGrantType}, "client_id": {"cli"}, "device_code": {dev["device_code"].(string)}}
	if st, out := e.ghJSON(poll, "", ""); st != 200 || out["error"] != "authorization_pending" {
		t.Errorf("first poll: %d %v", st, out)
	}
	e.approveDirect(dev["device_code"].(string))
	e.clock().add(10 * time.Second)
	if st, out := e.ghJSON(poll, "", ""); st != 200 || !strings.HasPrefix(fmt.Sprint(out["access_token"]), "gho_") {
		t.Errorf("poll after approval: %d %v", st, out)
	}
}

// Spec: emulation-profiles / GitHub device code unknown
func TestGitHubDeviceUnknown(t *testing.T) {
	t.Parallel()
	e := newGitHub(t, "", nil)
	poll := url.Values{"grant_type": {deviceGrantType}, "client_id": {"cli"}, "device_code": {"made-up"}}
	if st, out := e.ghJSON(poll, "", ""); st != 200 || out["error"] != "incorrect_device_code" {
		t.Errorf("made-up device code: %d %v", st, out)
	}
}

// githubFaulty is a GitHub server whose client web has the fault.
func githubFaulty(t *testing.T, fault string) *env {
	return newGitHub(t, "", func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "web" {
				c.Clients[i].Fault = fault
			}
		}
	})
}

func TestGitHubFaults(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / GitHub email faults
	e := githubFaulty(t, "github_null_email")
	at := e.ghToken("read:user user:email")["access_token"].(string)
	if st, u := e.ghAPI("/api/v3/user", "Bearer", at); st != 200 || u.(map[string]any)["email"] != nil {
		t.Errorf("github_null_email: %d %v", st, u)
	}
	// Spec: emulation-profiles / GitHub email faults leave other clients
	b, _ := e.signIn("alice", "alice-pass")
	code := e.ghCode(b, "other", "http://other.test/cb", "read:user")
	_, other := e.ghJSON(url.Values{"code": {code}, "redirect_uri": {"http://other.test/cb"}}, "other", "other-secret")
	if st, u := e.ghAPI("/api/v3/user", "Bearer", other["access_token"].(string)); st != 200 || u.(map[string]any)["email"] != "alice@x.test" {
		t.Errorf("other client: %d %v", st, u)
	}
	e = githubFaulty(t, "github_unverified_email")
	at = e.ghToken("user:email")["access_token"].(string)
	if st, l := e.ghAPI("/api/v3/user/emails", "Bearer", at); st != 200 || l.([]any)[0].(map[string]any)["verified"] != false {
		t.Errorf("github_unverified_email: %d %v", st, l)
	}
}

func TestGitHubOverview(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / GitHub overview rows
	e := newGitHub(t, "", nil)
	_, body := e.browserSignedIn("admin", "admin-pass").get("/admin")
	if m := instanceRow.FindStringSubmatch(body); m == nil || strings.TrimSpace(m[1]) != "GitHub" {
		t.Errorf("Instance card row: %v", m)
	}
	if !strings.Contains(body, "<code>"+e.ts.URL+"/api/v3</code>") {
		t.Error("overview lacks the API base URL")
	}
	// Spec: emulation-profiles / GitHub paths absent without the profile
	if st, _ := newEnv(t).ghAPI("/api/v3/user", "Bearer", "x"); st != 404 {
		t.Errorf("/api/v3/user without the profile: %d", st)
	}
}

// Spec: emulation-profiles / GitHub user endpoint refuses a bound token
func TestGitHubUserBoundToken(t *testing.T) {
	t.Parallel()
	e := newGitHub(t, "", nil)
	b, _ := e.signIn("alice", "alice-pass")
	code := e.ghCode(b, "web", "http://app.test/cb", "read:user")
	st, _, out := e.dpopToken("/token", webCodeForm(code), "web", "web-secret", e.proof(dpopEC(), "POST", "/token"))
	if st != 200 || out["token_type"] != "DPoP" {
		t.Fatalf("DPoP token at /token: %d %v", st, out)
	}
	st, u := e.ghAPI("/api/v3/user", "Bearer", out["access_token"].(string))
	if m, _ := u.(map[string]any); st != 401 || m["message"] != "Bad credentials" {
		t.Errorf("DPoP-bound token as Bearer: %d %v", st, u)
	}
}
