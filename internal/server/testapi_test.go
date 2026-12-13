package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// The password grant and the test API (openspec change test-control-api).

func passwordGrantEnv(t *testing.T, on bool) *env {
	return newEnvCfg(t, func(c *config.Config) {
		c.TestMode.PasswordGrant = on
		c.Users = append(c.Users,
			config.UserSeed{Username: "tina", Password: "tina-pass", TOTPSecret: bobSeed},
			config.UserSeed{Username: "dora", Password: "dora-pass", Disabled: true},
			config.UserSeed{Username: "nopass"})
	})
}

func TestPasswordGrant(t *testing.T) {
	t.Parallel()
	e := passwordGrantEnv(t, true)
	// Spec changed: refresh tokens need offline_access, so the grant asks
	// for it to get the refresh token Password grant expects.
	grant := func(client, secret, user, pw string) (int, map[string]any) {
		t.Helper()
		form := url.Values{"grant_type": {"password"}, "username": {user}, "password": {pw}, "scope": {"openid email offline_access"}}
		if secret == "" {
			form.Set("client_id", client)
			client = ""
		}
		return e.tokenAt("/token", form, client, secret)
	}

	// Spec: oidc / Password grant
	st, tok := grant("web", "web-secret", "alice", "alice-pass")
	if st != 200 || tok["refresh_token"] == nil || tok["access_token"] == nil {
		t.Fatalf("password grant: %d %v", st, tok)
	}
	id := e.idClaims(tok["id_token"].(string))
	if id["sub"] != e.user("alice").ID || amrOf(id) != "pwd" || id["acr"] != "1fa" || id["email"] != "alice@x.test" {
		t.Fatalf("ID token: %v", id)
	}

	// Spec: oidc / Wrong credentials
	var descs []any
	for _, c := range [][2]string{{"alice", "wrong"}, {"ghost", "x"}, {"nopass", ""}, {"nopass", "anything"}} {
		st, out := grant("web", "web-secret", c[0], c[1])
		if st != 400 || out["error"] != "invalid_grant" {
			t.Fatalf("%s/%s: %d %v", c[0], c[1], st, out)
		}
		descs = append(descs, out["error_description"])
	}
	if descs[0] != descs[1] || descs[1] != descs[2] || descs[2] != descs[3] {
		t.Fatalf("descriptions differ: %v", descs)
	}

	// Spec: oidc / Second factor needed (token)
	for _, c := range [][3]string{{"web", "bob", "bob-pass"}, {"spa", "alice", "alice-pass"}, {"web", "tina", "tina-pass"}} {
		secret := ""
		if c[0] == "web" {
			secret = "web-secret"
		}
		st, out := grant(c[0], secret, c[1], c[2])
		if st != 400 || out["error"] != "invalid_grant" || !containsStr(out["error_description"], "second factor") {
			t.Fatalf("%s for %s: %d %v", c[1], c[0], st, out)
		}
	}

	// Spec: oidc / Disabled user
	if st, out := grant("web", "web-secret", "dora", "dora-pass"); st != 400 || out["error"] != "invalid_grant" || !containsStr(out["error_description"], "disabled") {
		t.Fatalf("disabled user: %d %v", st, out)
	}

	// Spec: oidc / Password grant listed
	if g := e.discovery("/.well-known/openid-configuration")["grant_types_supported"]; mustJSON(g) != `["authorization_code","implicit","refresh_token","client_credentials","password"]` {
		t.Fatalf("grant types with the password grant: %v", g)
	}

	// Spec: oidc / Grant off
	off := passwordGrantEnv(t, false)
	st, out := off.tokenAt("/token", url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"alice-pass"}}, "web", "web-secret")
	if st != 400 || out["error"] != "unsupported_grant_type" {
		t.Fatalf("grant off: %d %v", st, out)
	}
	if g := off.discovery("/.well-known/openid-configuration")["grant_types_supported"]; mustJSON(g) != `["authorization_code","implicit","refresh_token","client_credentials"]` {
		t.Fatalf("grant types without the password grant: %v", g)
	}
}

func containsStr(v any, sub string) bool {
	s, _ := v.(string)
	return strings.Contains(s, sub)
}

const apiKey = "test-api-key-0123456789"

func withAPI(c *config.Config) { c.TestMode.APIKey = apiKey }

// testAPI posts body to a test API path with the given bearer key ("" for
// none) and returns the status and body.
func (e *env) testAPI(path, key, body string) (int, string) {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.ts.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestTestAPIAccess(t *testing.T) {
	t.Parallel()
	// Spec: operation / API off
	off := newEnv(t)
	for _, p := range []string{"/test/reset", "/test/token"} {
		if st, _ := off.testAPI(p, apiKey, "{}"); st != 404 {
			t.Fatalf("%s without a configured key: %d", p, st)
		}
	}

	// Spec: operation / Wrong or missing key
	e := newEnvCfg(t, withAPI)
	b, _ := e.signIn("alice", "alice-pass")
	for name, key := range map[string]string{"missing": "", "wrong": "wrong-key-0123456789", "prefix": apiKey[:16]} {
		if st, _ := e.testAPI("/test/reset", key, ""); st != 401 {
			t.Fatalf("%s key: %d", name, st)
		}
	}
	// The key as a cookie does not count.
	req, _ := http.NewRequest("POST", e.ts.URL+"/test/reset", nil)
	req.AddCookie(&http.Cookie{Name: "Authorization", Value: "Bearer " + apiKey})
	if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != 401 {
		t.Fatalf("key as a cookie: %v %v", res.StatusCode, err)
	}
	if !b.signedIn() {
		t.Fatal("a refused call changed the sessions")
	}
}

func TestTestAPIReset(t *testing.T) {
	t.Parallel()
	fixed := func(c *config.Config) { withAPI(c); c.Users[0].ID = "alice-1" }
	e := newEnvCfg(t, fixed)
	alice, _ := e.signIn("alice", "alice-pass")
	_, tok := e.codeFlow("/authorize", "/token", "openid offline_access")
	if _, err := e.srv.store.CreateUser(&store.User{Username: "zed"}); err != nil {
		t.Fatal(err)
	}
	web, _ := e.srv.store.Client("web")
	web.RedirectURIs = []string{"http://edited.test/cb"}
	if err := e.srv.store.PutClient(web, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.store.UpdateUser("alice-1", func(u *store.User) error {
		u.Passkeys = append(u.Passkeys, store.Passkey{ID: "pk-1", Name: "Key"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Spec: operation / Reset
	if st, body := e.testAPI("/test/reset", apiKey, ""); st != 204 {
		t.Fatalf("reset: %d %s", st, body)
	}
	if alice.signedIn() {
		t.Fatal("browser still signed in after reset")
	}
	if st, _ := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}}, "web", "web-secret"); st != 400 {
		t.Fatalf("refresh token after reset: %d", st)
	}
	if _, err := e.srv.store.UserByUsername("zed"); err == nil {
		t.Fatal("user created at runtime survived reset")
	}
	if web, _ = e.srv.store.Client("web"); mustJSON(web.RedirectURIs) != `["http://app.test/cb"]` {
		t.Fatalf("client after reset: %v", web.RedirectURIs)
	}
	if a := e.user("alice"); a.ID != "alice-1" || len(a.Passkeys) != 0 {
		t.Fatalf("alice after reset: %+v", a)
	}

	// Spec: operation / Key stays
	if st, _ := e.userinfo(tok["access_token"].(string)); st != 200 {
		t.Fatalf("token from before the reset: %d", st)
	}
	if !e.canLogIn("alice", "alice-pass") {
		t.Fatal("cannot sign in after reset")
	}
}

// Spec: operation / Reset that cannot be saved
func TestTestAPIResetFailedSave(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "data")
	e := newEnvCfg(t, func(c *config.Config) { withAPI(c); c.InMemory, c.DataDir = false, dir })
	if _, err := e.srv.store.CreateUser(&store.User{Username: "zed"}); err != nil {
		t.Fatal(err)
	}
	b, _ := e.signIn("alice", "alice-pass")
	tmp := filepath.Join(dir, "store.json.tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp)
	if st, _ := e.testAPI("/test/reset", apiKey, ""); st != 500 {
		t.Fatalf("reset with an unwritable store: %d", st)
	}
	if _, err := e.srv.store.UserByUsername("zed"); err != nil {
		t.Fatal("user lost by a failed reset")
	}
	if !b.signedIn() {
		t.Fatal("sessions ended by a failed reset")
	}
}

func TestTestAPIToken(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		withAPI(c)
		c.Users = append(c.Users, config.UserSeed{Username: "dora", Password: "dora-pass", Disabled: true})
	})
	issue := func(body string) (int, map[string]any) {
		t.Helper()
		st, raw := e.testAPI("/test/token", apiKey, body)
		out := map[string]any{}
		json.Unmarshal([]byte(raw), &out)
		return st, out
	}

	// Spec: operation / Token for a user
	// Spec changed: refresh tokens need offline_access, so the scope asks
	// for it to get the refresh token the scenario expects.
	st, tok := issue(`{"client_id": "web", "username": "alice", "scope": "openid profile offline_access"}`)
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	id := e.idClaims(tok["id_token"].(string))
	if id["sub"] != e.user("alice").ID || id["aud"] != "web" || amrOf(id) != "pwd" || id["acr"] != "1fa" || id["preferred_username"] != "alice" {
		t.Fatalf("ID token: %v", id)
	}
	if st, _ := e.userinfo(tok["access_token"].(string)); st != 200 {
		t.Fatalf("userinfo: %d", st)
	}
	if st, out := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}}, "web", "web-secret"); st != 200 {
		t.Fatalf("refresh: %d %v", st, out)
	}
	// Defaults: scope openid, amr pwd.
	if st, tok := issue(`{"client_id": "web", "username": "alice"}`); st != 200 || tok["scope"] != "openid" || tok["id_token"] == nil {
		t.Fatalf("defaults: %d %v", st, tok)
	}

	// Spec: operation / MFA token
	_, tok = issue(`{"client_id": "web", "username": "bob", "amr": ["pwd", "otp"], "nonce": "n-1"}`)
	id = e.idClaims(tok["id_token"].(string))
	if amrOf(id) != "pwd,otp,mfa" || id["acr"] != "mfa" || id["nonce"] != "n-1" {
		t.Fatalf("MFA token: amr %v acr %v nonce %v", id["amr"], id["acr"], id["nonce"])
	}

	// Spec: operation / Client fault applies
	e.srv.store.PutClient(&store.Client{ID: "faulty", Public: true, MFA: store.MFAOptional, Fault: faultExpired}, true)
	_, tok = issue(`{"client_id": "faulty", "username": "alice"}`)
	_, c, err := e.srv.keys().set.Verify(tok["id_token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if exp, _ := c["exp"].(float64); int64(exp) >= time.Now().Unix() {
		t.Fatalf("expired fault not applied: exp %v", c["exp"])
	}

	// Spec: operation / Refused requests
	for body, want := range map[string]int{
		`{"client_id": "nope", "username": "alice"}`:                404,
		`{"client_id": "web", "username": "ghost"}`:                 404,
		`{"client_id": "web", "username": "dora"}`:                  400,
		`{"client_id": "web", "username": "alice", "amr": ["sms"]}`: 400,
		`not json`: 400,
		`{"client_id": "web", "username": "alice", "extra": true}`:  400,
		`{"client_id": "web", "username": "alice"} {"again": true}`: 400,
	} {
		if st, out := issue(body); st != want || out["access_token"] != nil {
			t.Errorf("%s: %d %v, want %d", body, st, out, want)
		}
	}
}
