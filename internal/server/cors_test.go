package server

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// corsClients gives spa (public, second factor optional) the redirect URI
// https://app.test/callback and web https://web.test/callback, as in the
// cors scenarios; more adjusts the config further.
func corsClients(more ...func(*config.Config)) func(*config.Config) {
	return func(c *config.Config) {
		for i := range c.Clients {
			switch cl := &c.Clients[i]; cl.ClientID {
			case "spa":
				cl.RedirectURIs, cl.MFA = []string{"https://app.test/callback"}, "optional"
			case "web":
				cl.RedirectURIs = []string{"https://web.test/callback"}
			}
		}
		for _, m := range more {
			m(c)
		}
	}
}

// origin sets the Origin header; with prep it also runs prep.
func origin(o string, prep ...func(*http.Request)) func(*http.Request) {
	return func(r *http.Request) {
		if o != "" {
			r.Header.Set("Origin", o)
		}
		for _, p := range prep {
			p(r)
		}
	}
}

// preflight sends OPTIONS with Origin, Access-Control-Request-Method and,
// when given, Access-Control-Request-Headers.
func (e *env) preflight(path, o, method, headers string) (int, http.Header) {
	e.t.Helper()
	st, h, _ := e.call("OPTIONS", path, nil, func(r *http.Request) {
		if o != "" {
			r.Header.Set("Origin", o)
		}
		if method != "" {
			r.Header.Set("Access-Control-Request-Method", method)
		}
		if headers != "" {
			r.Header.Set("Access-Control-Request-Headers", headers)
		}
	})
	return st, h
}

// noCORS fails when h carries any CORS response header.
func noCORS(t *testing.T, what string, h http.Header) {
	t.Helper()
	for name := range h {
		if strings.HasPrefix(strings.ToLower(name), "access-control-") {
			t.Errorf("%s: unexpected %s: %q", what, name, h.Get(name))
		}
	}
}

// Spec: oauth-clients / Pages and back-channel endpoints
func TestCORSNotOnPages(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients(withRegistration, withAPI))
	authz := "/authorize?" + url.Values{"client_id": {"spa"}, "redirect_uri": {"https://app.test/callback"}, "response_type": {"code"},
		"scope": {"openid"}, "code_challenge": {strings.Repeat("c", 43)}, "code_challenge_method": {"S256"}}.Encode()
	for _, c := range []struct {
		method, path, body, ctype string
		prep                      func(*http.Request)
	}{
		{"GET", "/login", "", "", nil},
		{"GET", authz, "", "", nil},
		{"GET", "/logout", "", "", nil},
		{"GET", "/saml/metadata", "", "", nil},
		{"POST", "/register", demoMetadata, "application/json", nil},
		{"POST", "/test/token", `{"username":"alice","client_id":"web"}`, "application/json", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+apiKey) }},
	} {
		do := func(o string) (int, http.Header) {
			req, _ := http.NewRequest(c.method, e.ts.URL+c.path, strings.NewReader(c.body))
			if c.ctype != "" {
				req.Header.Set("Content-Type", c.ctype)
			}
			origin(o)(req)
			if c.prep != nil {
				c.prep(req)
			}
			res, err := noRedirects.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			return res.StatusCode, res.Header
		}
		plain, _ := do("")
		st, h := do("https://app.test")
		if st != plain {
			t.Errorf("%s %s: status %d with Origin, %d without", c.method, c.path, st, plain)
		}
		noCORS(t, c.method+" "+c.path, h)
	}
}

// noRedirects is an HTTP client that returns redirects instead of following
// them.
var noRedirects = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// Spec: oauth-clients / No preflight on a page
func TestCORSNoPreflightOnPages(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients())
	st, h := e.preflight("/login", "https://app.test", "POST", "")
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("OPTIONS /login: %d, want 405", st)
	}
	noCORS(t, "OPTIONS /login", h)
}

// corsSeed sets spa's allowed origins and allow_any_origin.
func corsSeed(origins []string, anyOrigin bool) func(*config.Config) {
	return func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "spa" {
				c.Clients[i].AllowedOrigins, c.Clients[i].AllowAnyOrigin = origins, anyOrigin
			}
		}
	}
}

func TestSeedCORSSettings(t *testing.T) {
	t.Parallel()
	seed := corsSeed([]string{"http://localhost:5173", "*"}, true)
	for _, mode := range []string{config.SeedCreate, config.SeedOverwrite} {
		t.Run(mode, func(t *testing.T) {
			start := restarts(t, mode)
			e := start(seed)
			c, err := e.srv.store.Client("spa")
			if err != nil || len(c.AllowedOrigins) != 2 || c.AllowedOrigins[0] != "http://localhost:5173" || !c.AllowAnyOrigin {
				t.Fatalf("seeded spa: %+v %v", c, err)
			}
			if w, _ := e.srv.store.Client("web"); len(w.AllowedOrigins) != 0 || w.AllowAnyOrigin {
				t.Fatalf("web: %+v", w)
			}
			c.AllowedOrigins, c.AllowAnyOrigin = nil, false
			if err := e.srv.store.PutClient(c, false); err != nil {
				t.Fatal(err)
			}
			e = start(seed)
			c, _ = e.srv.store.Client("spa")
			want := mode == config.SeedOverwrite
			if (len(c.AllowedOrigins) == 2) != want || c.AllowAnyOrigin != want {
				t.Fatalf("after restart in %s mode: %+v", mode, c)
			}
		})
	}
}

// hasToken reports whether the comma-separated header values list v, in
// any letter case.
func hasToken(h http.Header, name, v string) bool {
	for _, line := range h.Values(name) {
		for part := range strings.SplitSeq(line, ",") {
			if strings.EqualFold(strings.TrimSpace(part), v) {
				return true
			}
		}
	}
	return false
}

// Spec: oauth-clients / Preflight from a registered origin
func TestCORSPreflight(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients())
	st, h := e.preflight("/token", "https://app.test", "POST", "content-type, dpop, auth0-client")
	if st != http.StatusNoContent || h.Get("Access-Control-Allow-Origin") != "https://app.test" {
		t.Fatalf("preflight: %d %v", st, h)
	}
	if !hasToken(h, "Access-Control-Allow-Methods", "POST") || h.Get("Access-Control-Max-Age") != "600" || !hasToken(h, "Vary", "Origin") {
		t.Fatalf("preflight headers: %v", h)
	}
	for _, name := range []string{"content-type", "dpop", "auth0-client"} {
		if !hasToken(h, "Access-Control-Allow-Headers", name) {
			t.Errorf("Access-Control-Allow-Headers %q lacks %s", h.Get("Access-Control-Allow-Headers"), name)
		}
	}
	if h.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("credentials allowed: %v", h)
	}
	// Every endpoint of the table answers preflights.
	for _, p := range []string{"/revoke", "/introspect", "/par"} {
		if st, h := e.preflight(p, "https://app.test", "POST", ""); st != 204 || h.Get("Access-Control-Allow-Origin") != "https://app.test" {
			t.Errorf("%s: %d %v", p, st, h)
		}
	}
	dev := newEnvCfg(t, corsClients(func(c *config.Config) { c.DeviceFlow.Enabled = true }))
	if st, h := dev.preflight("/device_authorization", "https://app.test", "POST", ""); st != 204 || h.Get("Access-Control-Allow-Origin") != "https://app.test" {
		t.Errorf("/device_authorization: %d %v", st, h)
	}
}

// Spec: oauth-clients / Userinfo preflight with a bearer token
func TestCORSPreflightUserinfo(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients())
	st, h := e.preflight("/userinfo", "https://app.test", "GET", "authorization")
	if st != 204 || h.Get("Access-Control-Allow-Origin") != "https://app.test" || !hasToken(h, "Access-Control-Allow-Methods", "GET") ||
		!hasToken(h, "Access-Control-Allow-Methods", "POST") || !hasToken(h, "Access-Control-Allow-Headers", "authorization") {
		t.Fatalf("preflight: %d %v", st, h)
	}
}

// Spec: oauth-clients / Preflight refused
func TestCORSPreflightRefused(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients())
	for _, c := range []struct{ origin, method, headers string }{
		{"https://evil.test", "POST", ""},
		{"https://app.test", "PUT", ""},
		{"https://app.test", "POST", "bad header"},
		{"https://app.test", "POST", "content-type, " + strings.Repeat("x-a, ", 20) + "x-b"},
		{"null", "POST", ""},
	} {
		st, h := e.preflight("/token", c.origin, c.method, c.headers)
		if st != http.StatusForbidden {
			t.Errorf("%+v: %d, want 403", c, st)
		}
		noCORS(t, c.origin+" "+c.method, h)
	}
}

// Spec: oauth-clients / OPTIONS that is not a preflight
func TestCORSNotAPreflight(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients())
	for _, c := range []struct{ origin, method string }{{"https://app.test", ""}, {"", "POST"}, {"", ""}} {
		st, h := e.preflight("/token", c.origin, c.method, "")
		if st != http.StatusMethodNotAllowed || !hasToken(h, "Allow", "POST") {
			t.Errorf("%+v: %d %v, want 405 with Allow: POST", c, st, h)
		}
		if h.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%+v: %v", c, h)
		}
	}
}

// Spec: oauth-clients / Configured, disabled and invalid cache times
func TestCORSPreflightMaxAge(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{`"1h"`: "3600", `"0s"`: ""} {
		e := newEnvJSON(t, `"cors": {"max_age": `+in+`},`, corsClients())
		st, h := e.preflight("/token", "https://app.test", "POST", "")
		if st != 204 || h.Get("Access-Control-Max-Age") != want || (want == "" && len(h.Values("Access-Control-Max-Age")) != 0) {
			t.Errorf("max_age %s: %d, Access-Control-Max-Age %q, want %q", in, st, h.Get("Access-Control-Max-Age"), want)
		}
	}
}

// Spec: oauth-clients / Discovery and key set from any origin
func TestCORSPublicMetadata(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients())
	for _, c := range []struct{ path, origin string }{
		{"/.well-known/openid-configuration", "https://anything.test"},
		{"/.well-known/oauth-authorization-server", "https://anything.test"},
		{"/jwks", "https://anything.test"},
		{"/jwks", ""},
		{"/jwks", "null"},
	} {
		st, h, _ := e.call("GET", c.path, nil, origin(c.origin))
		if st != 200 || h.Get("Access-Control-Allow-Origin") != "*" || h.Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("%s from %q: %d %v", c.path, c.origin, st, h)
		}
	}
	for _, p := range []string{"/jwks", "/.well-known/openid-configuration"} {
		if st, h := e.preflight(p, "https://anything.test", "GET", "x-client-version"); st != 204 || h.Get("Access-Control-Allow-Origin") != "*" ||
			!hasToken(h, "Access-Control-Allow-Headers", "x-client-version") {
			t.Errorf("preflight %s: %d %v", p, st, h)
		}
	}
}

// Spec: oauth-clients / Key set preflight for a write method
func TestCORSPublicPreflightWriteMethod(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients())
	st, h := e.preflight("/jwks", "https://anything.test", "DELETE", "")
	if st != http.StatusForbidden {
		t.Fatalf("preflight: %d", st)
	}
	noCORS(t, "DELETE preflight", h)
}

// appCode signs alice in and returns a code for the public client id with
// redirect URI ru, and the PKCE verifier to redeem it.
func (e *env) appCode(id, ru string) (code, verifier string) {
	e.t.Helper()
	verifier, challenge := pkce()
	return e.webCodeFor(url.Values{"client_id": {id}, "redirect_uri": {ru}, "response_type": {"code"},
		"scope": {"openid offline_access"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}), verifier
}

// appForm is the code exchange of a public client.
func appForm(id, ru, code, verifier string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "client_id": {id}, "code": {code}, "redirect_uri": {ru}, "code_verifier": {verifier}}
}

// spaExchange gets a code for spa (redirect URI https://app.test/callback)
// and exchanges it at path with the Origin o.
func (e *env) spaExchange(path, o string) (int, http.Header, map[string]any) {
	e.t.Helper()
	code, v := e.appCode("spa", "https://app.test/callback")
	return e.call("POST", path, appForm("spa", "https://app.test/callback", code, v), origin(o))
}

// Spec: oauth-clients / Token request from the client's origin
func TestCORSTokenAllowedOrigin(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients())
	st, h, out := e.spaExchange("/token", "https://app.test")
	if st != 200 || out["access_token"] == nil {
		t.Fatalf("exchange: %d %v", st, out)
	}
	if h.Get("Access-Control-Allow-Origin") != "https://app.test" || !hasToken(h, "Access-Control-Expose-Headers", "WWW-Authenticate") ||
		!hasToken(h, "Access-Control-Expose-Headers", "DPoP-Nonce") || !hasToken(h, "Vary", "Origin") || h.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("CORS headers: %v", h)
	}
	if h.Get("Content-Security-Policy") == "" || h.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("security headers: %v", h)
	}
}

// Spec: oauth-clients / No Origin header
func TestCORSTokenNoOrigin(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients())
	b, _ := e.signIn("alice", "alice-pass")
	code := b.code(url.Values{"client_id": {"web"}, "redirect_uri": {"https://web.test/callback"}, "response_type": {"code"}, "scope": {"openid"}})
	st, h, out := e.call("POST", "/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"https://web.test/callback"}},
		basic("web", "web-secret"))
	if st != 200 || out["id_token"] == nil {
		t.Fatalf("exchange: %d %v", st, out)
	}
	if h.Get("Access-Control-Allow-Origin") != "" || !hasToken(h, "Vary", "Origin") {
		t.Fatalf("headers: %v", h)
	}
}

// Spec: oauth-clients / Failed client authentication is readable by a registered origin
func TestCORSFailedClientAuth(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients())
	form := url.Values{"grant_type": {"client_credentials"}}
	for o, want := range map[string]string{"https://web.test": "https://web.test", "https://evil.test": ""} {
		st, h, out := e.call("POST", "/token", form, origin(o, basic("web", "wrong")))
		wantOAuthError(t, o, st, out, 401, "invalid_client")
		if h.Get("Access-Control-Allow-Origin") != want || !hasToken(h, "Vary", "Origin") {
			t.Errorf("%s: %v, want Access-Control-Allow-Origin %q", o, h, want)
		}
	}
	// A malformed body identifies no client either.
	st, h, _ := e.call("POST", "/token", nil, origin("https://web.test", func(r *http.Request) {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Body = http.NoBody
		r.URL.RawQuery = ""
	}))
	if st != 401 && st != 400 || h.Get("Access-Control-Allow-Origin") != "https://web.test" {
		t.Errorf("no client: %d %v", st, h)
	}
}

// Spec: oauth-clients / Another client's origin
func TestCORSTokenRefusesOrigin(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients())
	code, v := e.appCode("spa", "https://app.test/callback")
	form := appForm("spa", "https://app.test/callback", code, v)
	st, _, out := e.call("POST", "/token", form, origin("https://web.test"))
	wantOAuthError(t, "other client's origin", st, out, 400, "invalid_request")
	desc, _ := out["error_description"].(string)
	for _, w := range []string{"https://web.test", "spa", "allowed_origins"} {
		if !strings.Contains(desc, w) {
			t.Errorf("error_description %q lacks %q", desc, w)
		}
	}
	st, h, out := e.call("POST", "/token", form, origin("https://app.test"))
	if st != 200 || out["access_token"] == nil || h.Get("Access-Control-Allow-Origin") != "https://app.test" {
		t.Fatalf("same code from the client's origin: %d %v", st, out)
	}
}

// withSvc adds the confidential client svc with redirect URI
// https://svc.test/cb.
func withSvc(c *config.Config) {
	c.Clients = append(c.Clients, config.ClientSeed{ClientID: "svc", ClientSecret: "svc-secret", RedirectURIs: []string{"https://svc.test/cb"}})
}

// Spec: oauth-clients / Every grant is refused, and nothing is used up
func TestCORSTokenRefusalGrants(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients(withSvc, func(c *config.Config) { c.DeviceFlow.Enabled = true }))
	st, _, out := e.spaExchange("/token", "")
	rt, _ := out["refresh_token"].(string)
	if st != 200 || rt == "" {
		t.Fatalf("exchange: %d %v", st, out)
	}
	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {"spa"}, "refresh_token": {rt}}
	st, h, out := e.call("POST", "/token", refresh, origin("https://evil.test"))
	wantOAuthError(t, "refresh token", st, out, 400, "invalid_request")
	if h.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("refresh refusal readable by evil.test: %v", h)
	}
	st, _, out = e.call("POST", "/token", clientCredentials(), origin("https://evil.test", basic("svc", "svc-secret")))
	wantOAuthError(t, "client_credentials", st, out, 400, "invalid_request")
	if st, _, out = e.call("POST", "/token", refresh, nil); st != 200 || out["access_token"] == nil {
		t.Fatalf("refresh token without Origin: %d %v", st, out)
	}

	// A device code is not used up either: the next poll is still pending.
	st, _, dev := e.call("POST", "/device_authorization", url.Values{"client_id": {"spa"}, "scope": {"openid"}}, nil)
	if st != 200 {
		t.Fatalf("device authorization: %d %v", st, dev)
	}
	poll := url.Values{"grant_type": {deviceGrantType}, "client_id": {"spa"}, "device_code": {dev["device_code"].(string)}}
	st, _, out = e.call("POST", "/token", poll, origin("https://evil.test"))
	wantOAuthError(t, "device code", st, out, 400, "invalid_request")
	st, _, out = e.call("POST", "/token", poll, nil)
	wantOAuthError(t, "device code without Origin", st, out, 400, "authorization_pending")

	// Neither is a DPoP proof's jti: the same proof works afterwards.
	k := dpopEC()
	p := e.proof(k, "POST", "/token")
	st, _, out = e.call("POST", "/token", clientCredentials(), origin("https://evil.test", withDPoP("svc", "svc-secret", p)))
	wantOAuthError(t, "DPoP proof", st, out, 400, "invalid_request")
	if st, _, out := e.dpopToken("/token", clientCredentials(), "svc", "svc-secret", p); st != 200 || out["token_type"] != "DPoP" {
		t.Fatalf("same proof without Origin: %d %v", st, out)
	}

	// An unsupported grant type from a disallowed origin gets the origin
	// refusal, which comes first.
	st, _, out = e.call("POST", "/token", url.Values{"grant_type": {"bogus"}}, origin("https://evil.test", basic("svc", "svc-secret")))
	wantOAuthError(t, "unsupported grant", st, out, 400, "invalid_request")
}

// Spec: oauth-clients / A refused origin can read the refusal only if it is registered
func TestCORSTokenRefusalReadable(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients())
	for o, want := range map[string]string{"https://web.test": "https://web.test", "https://evil.test": "", "null": ""} {
		st, h, out := e.spaExchange("/token", o)
		wantOAuthError(t, o, st, out, 400, "invalid_request")
		if h.Get("Access-Control-Allow-Origin") != want || !hasToken(h, "Vary", "Origin") {
			t.Errorf("%s: %v, want Access-Control-Allow-Origin %q", o, h, want)
		}
	}
}

// spaTokens exchanges a code for spa without Origin and returns the answer.
func (e *env) spaTokens() map[string]any {
	e.t.Helper()
	st, _, out := e.spaExchange("/token", "")
	if st != 200 {
		e.t.Fatalf("exchange: %d %v", st, out)
	}
	return out
}

// Spec: oauth-clients / Userinfo follows the access token's client
func TestCORSUserinfo(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients())
	at := e.spaTokens()["access_token"].(string)
	for _, method := range []string{"GET", "POST"} {
		st, h, _ := e.call(method, "/userinfo", nil, origin("https://app.test", bearer(at)))
		if st != 200 || h.Get("Access-Control-Allow-Origin") != "https://app.test" || !hasToken(h, "Vary", "Origin") {
			t.Errorf("%s from the client's origin: %d %v", method, st, h)
		}
	}
	st, h, _ := e.call("GET", "/userinfo", nil, origin("https://web.test", bearer(at)))
	if st != 200 || h.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("another client's origin: %d %v", st, h)
	}
	st, h, _ = e.call("GET", "/userinfo", nil, origin("https://web.test", bearer(at+"x")))
	if st != 401 || h.Get("WWW-Authenticate") == "" || h.Get("Access-Control-Allow-Origin") != "https://web.test" ||
		!hasToken(h, "Access-Control-Expose-Headers", "WWW-Authenticate") {
		t.Errorf("invalid token: %d %v", st, h)
	}
	// Userinfo takes GET and POST only.
	if st, _, _ := e.call("PUT", "/userinfo", nil, bearer(at)); st != http.StatusMethodNotAllowed {
		t.Errorf("PUT: %d, want 405", st)
	}
}

// Spec: oauth-clients / Revocation, introspection, PAR and device authorization
func TestCORSBackChannelEndpoints(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients(func(c *config.Config) { c.DeviceFlow.Enabled = true }))
	tok := e.spaTokens()
	_, challenge := pkce()
	for _, c := range []struct {
		path   string
		form   url.Values
		status int
	}{
		{"/introspect", url.Values{"client_id": {"spa"}, "token": {tok["access_token"].(string)}}, 200},
		{"/par", url.Values{"client_id": {"spa"}, "response_type": {"code"}, "redirect_uri": {"https://app.test/callback"}, "scope": {"openid"},
			"code_challenge": {challenge}, "code_challenge_method": {"S256"}}, 201},
		{"/device_authorization", url.Values{"client_id": {"spa"}, "scope": {"openid"}}, 200},
		{"/revoke", url.Values{"client_id": {"spa"}, "token": {tok["refresh_token"].(string)}}, 200},
	} {
		// web.test is another client's origin: it passes a preflight, but
		// cannot read spa's answers.
		for _, o := range []string{"https://app.test", "https://evil.test", "https://web.test"} {
			want := map[string]string{"https://app.test": "https://app.test"}[o]
			st, h, out := e.call("POST", c.path, c.form, origin(o))
			if st != c.status || h.Get("Access-Control-Allow-Origin") != want || !hasToken(h, "Vary", "Origin") {
				t.Errorf("%s from %s: %d %v %v, want %d and Access-Control-Allow-Origin %q", c.path, o, st, h, out, c.status, want)
			}
		}
	}
}

// Spec: oauth-clients / Another client's origin at introspection and a null origin at revocation
func TestCORSOtherEndpointsOtherOrigins(t *testing.T) {
	t.Parallel()
	var log lockedBuffer
	e := newEnvLog(t, "", corsClients(), slog.New(slog.NewTextHandler(&log, nil)))
	tok := e.spaTokens()
	st, h, out := e.call("POST", "/introspect", url.Values{"client_id": {"spa"}, "token": {tok["access_token"].(string)}}, origin("https://web.test"))
	if st != 200 || out["active"] != true || h.Get("Access-Control-Allow-Origin") != "" || !hasToken(h, "Vary", "Origin") {
		t.Errorf("introspection: %d %v %v", st, out, h)
	}
	rt := tok["refresh_token"].(string)
	st, h, _ = e.call("POST", "/revoke", url.Values{"client_id": {"spa"}, "token": {rt}}, origin("null"))
	if st != 200 || h.Get("Access-Control-Allow-Origin") != "" || !hasToken(h, "Vary", "Origin") {
		t.Errorf("revocation: %d %v", st, h)
	}
	if _, ok := e.srv.refresh.get(rt); ok {
		t.Errorf("refresh token not revoked")
	}
	line := ""
	for l := range strings.SplitSeq(log.String(), "\n") {
		if strings.Contains(l, "cors origin not allowed") && strings.Contains(l, "path=/introspect") {
			line = l
		}
	}
	for _, w := range []string{"origin=https://web.test", "client=spa", "allowed_origins"} {
		if !strings.Contains(line, w) {
			t.Errorf("log line %q lacks %q", line, w)
		}
	}
}

// lockedBuffer is a log destination that handlers and the test may use at
// once.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Spec: oauth-clients / Faults still apply
func TestCORSWithFault(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients())
	e.setClientFault("spa", "bad_signature")
	st, h, out := e.spaExchange("/token", "https://app.test")
	if st != 200 || h.Get("Access-Control-Allow-Origin") != "https://app.test" {
		t.Fatalf("exchange: %d %v", st, h)
	}
	if _, _, err := e.srv.keys().set.Verify(out["id_token"].(string)); err == nil {
		t.Fatal("the ID token's signature verifies despite bad_signature")
	}
}

// Spec: oauth-clients / Origins from redirect URIs and the extra list
func TestCORSOrigins(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients(func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "spa" {
				c.Clients[i].RedirectURIs = []string{"https://App.test:443/callback", "com.example.app:/cb"}
				c.Clients[i].AllowedOrigins = []string{"http://localhost:5173"}
			}
		}
	}))
	for _, o := range []string{"https://app.test", "http://localhost:5173"} {
		code, v := e.appCode("spa", "https://App.test:443/callback")
		st, h, out := e.call("POST", "/token", appForm("spa", "https://App.test:443/callback", code, v), origin(o))
		if st != 200 || h.Get("Access-Control-Allow-Origin") != o {
			t.Errorf("%s: %d %v %v", o, st, h, out)
		}
	}
	// The custom scheme contributes no origin.
	if st, _ := e.preflight("/token", "com.example.app:", "POST", ""); st != http.StatusForbidden {
		t.Errorf("custom scheme preflight: %d", st)
	}
}

// Spec: oauth-clients / Removing a redirect URI removes its origin
func TestCORSRedirectURIRemoved(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients())
	tok := e.spaTokens()["access_token"].(string)
	a, csrf := e.signIn("admin", "admin-pass")
	form := url.Values{"redirect_uris": {"https://other.test/callback"}, "public": {"on"}, "mfa": {"optional"}, "csrf": {csrf}}
	if res, body := a.post("/admin/clients/spa", form); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("admin save: %d %s", res.StatusCode, body)
	}
	st, h, _ := e.call("POST", "/introspect", url.Values{"client_id": {"spa"}, "token": {tok}}, origin("https://app.test"))
	if st != 200 || h.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("introspection: %d %v", st, h)
	}
	if st, h, _ := e.call("POST", "/introspect", url.Values{"client_id": {"spa"}, "token": {tok}}, origin("https://other.test")); st != 200 ||
		h.Get("Access-Control-Allow-Origin") != "https://other.test" {
		t.Fatalf("introspection from the new origin: %d %v", st, h)
	}
}

// withPlay adds the public client play with allow_any_origin and redirect
// URI https://play.test/cb.
func withPlay(c *config.Config) {
	c.Clients = append(c.Clients, config.ClientSeed{ClientID: "play", Public: true, MFA: "optional", RedirectURIs: []string{"https://play.test/cb"}, AllowAnyOrigin: true})
}

// Spec: oauth-clients / Any origin for a client that allows it
func TestCORSAllowAnyOrigin(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients(withPlay))
	code, v := e.appCode("play", "https://play.test/cb")
	form := appForm("play", "https://play.test/cb", code, v)
	st, h, out := e.call("POST", "/token", form, origin("https://anything.test"))
	if st != 200 || h.Get("Access-Control-Allow-Origin") != "https://anything.test" || h.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("play from any origin: %d %v %v", st, h, out)
	}
	code, v = e.appCode("play", "https://play.test/cb")
	st, h, out = e.call("POST", "/token", appForm("play", "https://play.test/cb", code, v), origin("null"))
	wantOAuthError(t, "play from null", st, out, 400, "invalid_request")
	if h.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("null got CORS headers: %v", h)
	}
	st, _, out = e.spaExchange("/token", "https://anything.test")
	wantOAuthError(t, "spa from any origin", st, out, 400, "invalid_request")
	// Userinfo with play's token answers any origin too.
	code, v = e.appCode("play", "https://play.test/cb")
	_, _, out = e.call("POST", "/token", appForm("play", "https://play.test/cb", code, v), nil)
	if st, h, _ := e.call("GET", "/userinfo", nil, origin("https://other.test", bearer(out["access_token"].(string)))); st != 200 ||
		h.Get("Access-Control-Allow-Origin") != "https://other.test" {
		t.Errorf("userinfo: %d %v", st, h)
	}
}

// Spec: oauth-clients / Preflight while a client allows any origin
func TestCORSPreflightAnyOriginClient(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients(withPlay))
	if st, h := e.preflight("/token", "https://anything.test", "POST", ""); st != 204 || h.Get("Access-Control-Allow-Origin") != "https://anything.test" {
		t.Fatalf("preflight: %d %v", st, h)
	}
	if st, h := e.preflight("/token", "null", "POST", ""); st != 403 || h.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("null preflight: %d %v", st, h)
	}
	st, _, out := e.spaExchange("/token", "https://anything.test")
	wantOAuthError(t, "spa", st, out, 400, "invalid_request")
	if err := e.srv.store.DeleteClient("play"); err != nil {
		t.Fatal(err)
	}
	st, h := e.preflight("/token", "https://anything.test", "POST", "")
	if st != 403 {
		t.Fatalf("preflight after play is deleted: %d", st)
	}
	noCORS(t, "preflight after delete", h)
}

// TestProfileRoutesCORSAlias checks every registered profile: an alias
// names an endpoint of the CORS table, and a route that serves one of the
// table's endpoints has an alias, so it answers CORS as the root path does.
func TestProfileRoutesCORSAlias(t *testing.T) {
	t.Parallel()
	for name, extra := range profileSamples {
		srv, err := profileServer(t, extra+`"device_flow": {"enabled": true},`)
		if err != nil {
			t.Fatalf("profile %s: %v", name, err)
		}
		ptr := func(h http.HandlerFunc) uintptr { return reflect.ValueOf(h).Pointer() }
		serves := map[uintptr][]string{}
		for root, h := range map[string]http.HandlerFunc{
			"/.well-known/openid-configuration": srv.handleDiscovery, "/.well-known/oauth-authorization-server": srv.handleDiscovery,
			"/jwks": srv.handleJWKS, "/token": srv.handleToken, "/userinfo": srv.handleUserinfo, "/revoke": srv.handleRevoke,
			"/introspect": srv.handleIntrospect, "/par": srv.handlePAR, "/device_authorization": srv.handleDeviceAuthorization,
		} {
			serves[ptr(h)] = append(serves[ptr(h)], root)
		}
		for _, rt := range srv.profileRoutes() {
			if rt.alias != "" {
				if _, ok := corsEndpoints[rt.alias]; !ok {
					t.Errorf("profile %s: route %q has alias %q, which is not in the CORS table", name, rt.pattern, rt.alias)
				}
			}
			roots := serves[ptr(rt.h)]
			// A handler made for the route (a closure) is probed: a
			// discovery document or a key set must be aliased too.
			if method, path, _ := strings.Cut(rt.pattern, " "); roots == nil && method == "GET" {
				rec := httptest.NewRecorder()
				rt.h(rec, httptest.NewRequest("GET", path, nil))
				// B2C's paths without a policy segment take it from p.
				if b := srv.cfg.B2C(); b != nil && rec.Code == http.StatusNotFound {
					rec = httptest.NewRecorder()
					rt.h(rec, httptest.NewRequest("GET", path+"?p="+b.Policies[0], nil))
				}
				var doc map[string]any
				json.Unmarshal(rec.Body.Bytes(), &doc)
				switch {
				case doc["jwks_uri"] != nil:
					roots = []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"}
				case doc["keys"] != nil:
					roots = []string{"/jwks"}
				}
			}
			if roots != nil && !slices.Contains(roots, rt.alias) {
				t.Errorf("profile %s: route %q serves %v but has alias %q", name, rt.pattern, roots, rt.alias)
			}
			if roots == nil && rt.alias != "" {
				t.Errorf("profile %s: route %q has alias %q but serves another endpoint", name, rt.pattern, rt.alias)
			}
		}
	}
}

const corsTenant = "11111111-2222-3333-4444-555555555555"

// Spec: oauth-clients / Entra tenant token and key paths
func TestCORSEntraAliases(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients(func(c *config.Config) { c.Entra.TenantID = corsTenant; c.DeviceFlow.Enabled = true }))
	token := "/" + corsTenant + "/oauth2/v2.0/token"
	st, h := e.preflight(token, "https://app.test", "POST", "content-type")
	if st != 204 || h.Get("Access-Control-Allow-Origin") != "https://app.test" {
		t.Fatalf("preflight: %d %v", st, h)
	}
	st, h, out := e.spaExchange(token, "https://app.test")
	if st != 200 || h.Get("Access-Control-Allow-Origin") != "https://app.test" || !hasToken(h, "Vary", "Origin") {
		t.Fatalf("exchange: %d %v %v", st, h, out)
	}
	for _, p := range []string{"/common/discovery/v2.0/keys", "/common/v2.0/.well-known/openid-configuration", "/" + corsTenant + "/v2.0/.well-known/openid-configuration"} {
		if st, h, _ := e.call("GET", p, nil, origin("https://anything.test")); st != 200 || h.Get("Access-Control-Allow-Origin") != "*" {
			t.Errorf("%s: %d %v", p, st, h)
		}
	}
	// The device code alias checks the client as the root path does.
	for o, want := range map[string]string{"https://app.test": "https://app.test", "https://web.test": ""} {
		st, h, _ := e.call("POST", "/organizations/oauth2/v2.0/devicecode", url.Values{"client_id": {"spa"}, "scope": {"openid"}}, origin(o))
		if st != 200 || h.Get("Access-Control-Allow-Origin") != want {
			t.Errorf("devicecode from %s: %d %v", o, st, h)
		}
	}
}

// Spec: oauth-clients / Unknown origin and pages under the profile
func TestCORSEntraUnknownOriginAndPages(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients(func(c *config.Config) { c.Entra.TenantID = corsTenant }))
	st, h, out := e.spaExchange("/common/oauth2/v2.0/token", "https://evil.test")
	wantOAuthError(t, "exchange", st, out, 400, "invalid_request")
	noCORS(t, "exchange", h)
	for _, p := range []string{"/common/oauth2/v2.0/authorize", "/common/oauth2/v2.0/logout"} {
		_, h, _ := e.call("GET", p, nil, origin("https://app.test"))
		noCORS(t, p, h)
		_, h = e.preflight(p, "https://app.test", "GET", "")
		noCORS(t, "OPTIONS "+p, h)
	}
}

// saveSPA saves spa on the admin form with its redirect URI and the extra
// fields kv, and returns the answer.
func saveSPA(a *browser, csrf string, kv ...string) (*http.Response, string) {
	f := url.Values{"redirect_uris": {"https://app.test/callback"}, "type": {"public"}, "mfa": {"optional"}, "csrf": {csrf}}
	for i := 0; i+1 < len(kv); i += 2 {
		f.Set(kv[i], kv[i+1])
	}
	return a.post("/admin/clients/spa", f)
}

// Spec: oauth-clients / Allowed origins on the admin form
func TestAdminClientAllowedOrigins(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients())
	a, csrf := e.signIn("admin", "admin-pass")
	if res, body := saveSPA(a, csrf, "allowed_origins", "http://localhost:5173/\r\n"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d %s", res.StatusCode, body)
	}
	c, _ := e.srv.store.Client("spa")
	if len(c.AllowedOrigins) != 1 || c.AllowedOrigins[0] != "http://localhost:5173" {
		t.Fatalf("stored: %q", c.AllowedOrigins)
	}
	if _, body := a.get("/admin/clients/spa"); !strings.Contains(body, `name="allowed_origins"`) || !strings.Contains(body, "http://localhost:5173</textarea>") {
		t.Fatalf("form does not show the allowed origins")
	}
	st, h, _ := e.spaExchange("/token", "http://localhost:5173")
	if st != 200 || h.Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatalf("token from the allowed origin: %d %v", st, h)
	}
	for _, bad := range []string{"null", "*", "https://app.test/path"} {
		res, body := saveSPA(a, csrf, "allowed_origins", bad)
		if res.StatusCode != 400 || !regexp.MustCompile(`ma-alert-title">Allowed origins: [^<]*`+regexp.QuoteMeta(`"`+bad+`"`)).MatchString(htmlUnescape(body)) {
			t.Errorf("%s: %d, want 400 with an error naming the value", bad, res.StatusCode)
		}
		if c, _ := e.srv.store.Client("spa"); len(c.AllowedOrigins) != 1 || c.AllowedOrigins[0] != "http://localhost:5173" {
			t.Errorf("%s: stored list changed to %q", bad, c.AllowedOrigins)
		}
	}
}

// Spec: oauth-clients / Allowed origins through dynamic registration
func TestRegisterAllowedOrigins(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	n := len(e.srv.store.Clients())
	st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["https://reg.test/cb"],"token_endpoint_auth_method":"none","allowed_origins":["http://localhost:5173"]}`)
	if st != http.StatusCreated || !reflect.DeepEqual(out["allowed_origins"], []any{"http://localhost:5173"}) {
		t.Fatalf("register: %d %v", st, out)
	}
	if st, read := e.regCall("GET", out["registration_client_uri"].(string), out["registration_access_token"].(string), ""); st != 200 ||
		!reflect.DeepEqual(read["allowed_origins"], []any{"http://localhost:5173"}) {
		t.Fatalf("read: %d %v", st, read)
	}
	st, bad := e.regCall("POST", "/register", "", `{"redirect_uris":["https://reg.test/cb"],"allowed_origins":["ftp://files.test"]}`)
	wantOAuthError(t, "ftp origin", st, bad, 400, "invalid_client_metadata")
	if !strings.Contains(bad["error_description"].(string), "ftp://files.test") {
		t.Errorf("error_description %q does not name the value", bad["error_description"])
	}
	if got := len(e.srv.store.Clients()); got != n+1 {
		t.Fatalf("%d clients, want %d", got, n+1)
	}
}

// Spec: oauth-clients / Allow any origin in the config file, admin form and registration
func TestAllowAnyOriginSettings(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients(withRegistration, func(c *config.Config) {
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "play", Public: true, MFA: "optional",
			RedirectURIs: []string{"https://play.test/cb"}, AllowAnyOrigin: true, AllowedOrigins: []string{"*"}})
	}))
	a, csrf := e.signIn("admin", "admin-pass")
	if res, body := saveSPA(a, csrf, "allow_any_origin", "on"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("admin save: %d %s", res.StatusCode, body)
	}
	if c, _ := e.srv.store.Client("spa"); !c.AllowAnyOrigin {
		t.Fatalf("admin save not stored: %+v", c)
	}
	if _, body := a.get("/admin/clients/spa"); !regexp.MustCompile(`name="allow_any_origin"[^>]*checked`).MatchString(body) {
		t.Fatalf("the admin form does not show Allow any origin checked")
	}
	// * on the form needs the checkbox; with it, it is stored.
	if res, _ := saveSPA(a, csrf, "allowed_origins", "*", "allow_any_origin", "on"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("admin save with *: %d", res.StatusCode)
	}
	st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["https://reg.test/cb"],"token_endpoint_auth_method":"none","allow_any_origin":true}`)
	if st != http.StatusCreated || out["allow_any_origin"] != true {
		t.Fatalf("register: %d %v", st, out)
	}
	reg := out["client_id"].(string)
	// Registered clients ask for consent; that page is not under test here.
	rc, _ := e.srv.store.Client(reg)
	rc.Consent = false
	if err := e.srv.store.PutClient(rc, false); err != nil {
		t.Fatal(err)
	}
	st, bad := e.regCall("POST", "/register", "", `{"redirect_uris":["https://reg.test/cb"],"allowed_origins":["*"]}`)
	wantOAuthError(t, "* alone", st, bad, 400, "invalid_client_metadata")
	if !strings.Contains(bad["error_description"].(string), "allow_any_origin") {
		t.Errorf("error_description %q does not name allow_any_origin", bad["error_description"])
	}
	// Each of the three clients accepts any origin at /token.
	for _, c := range []struct{ id, ru string }{{"play", "https://play.test/cb"}, {"spa", "https://app.test/callback"}, {reg, "https://reg.test/cb"}} {
		code, v := e.appCode(c.id, c.ru)
		st, h, out := e.call("POST", "/token", appForm(c.id, c.ru, code, v), origin("https://anything.test"))
		if st != 200 || h.Get("Access-Control-Allow-Origin") != "https://anything.test" {
			t.Errorf("%s: %d %v %v", c.id, st, h, out)
		}
	}
}

// Spec: oauth-clients / Certificate map and pages stay without CORS under the toolkit
func TestCORSToolkitLeavesPagesAlone(t *testing.T) {
	t.Parallel()
	e := newToolkitSPA(t)
	for _, path := range []string{firebaseCertMap, "/login"} {
		st, h, _ := e.call(http.MethodGet, path, nil, fromOrigin("https://app.test"))
		if st != 200 {
			t.Errorf("GET %s: %d", path, st)
		}
		noCORS(t, "GET "+path, h)
	}
}
