package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
)

// keyServer plays an app's jwks_uri: it serves body with status, counts
// the requests, and can redirect or stall.
type keyServer struct {
	ts       *httptest.Server
	mu       sync.Mutex
	hits     int
	status   int
	body     []byte
	redirect string
	stall    chan struct{}
}

func newKeyServer(t *testing.T, body []byte) *keyServer {
	t.Helper()
	k := &keyServer{status: 200, body: body}
	k.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k.mu.Lock()
		k.hits++
		status, body, redirect, stall := k.status, k.body, k.redirect, k.stall
		k.mu.Unlock()
		if stall != nil {
			select {
			case <-stall:
			case <-r.Context().Done():
			}
			return
		}
		if redirect != "" {
			http.Redirect(w, r, redirect, http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		w.Write(body)
	}))
	t.Cleanup(func() {
		k.mu.Lock()
		if k.stall != nil {
			close(k.stall)
			k.stall = nil
		}
		k.mu.Unlock()
		k.ts.Close()
	})
	return k
}

func (k *keyServer) url() string { return k.ts.URL + "/jwks" }

func (k *keyServer) set(f func(*keyServer)) {
	k.mu.Lock()
	f(k)
	k.mu.Unlock()
}

func (k *keyServer) count() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.hits
}

// uriClient adds a private_key_jwt client whose keys are at uri.
func uriClient(id, uri string) func(*config.Config) {
	return func(c *config.Config) {
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: id, Name: id, RedirectURIs: []string{"http://" + id + ".test/cb"},
			TokenEndpointAuthMethod: config.AuthPrivateKeyJWT, JWKSURI: uri})
	}
}

// Spec: oauth-clients / Assertion verified with keys from the URL
func TestJWKSURIAssertion(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	ks := newKeyServer(t, jwksOf(k))
	e := newEnvCfg(t, uriClient("api", ks.url()))
	if st, out := e.token(withAssertion(clientCredentials(), e.assertion(k, "api")), "", ""); st != 200 {
		t.Fatalf("token: %d %v", st, out)
	}
	// Request objects use the same keys.
	b := e.browser()
	res, body := b.follow(b.get("/authorize?" + url.Values{"client_id": {"api"}, "request": {e.requestObject(k, "api")}}.Encode()))
	if res.StatusCode != 200 || !strings.Contains(body, `name="flow"`) {
		t.Fatalf("request object: %d\n%s", res.StatusCode, body)
	}
	// Another key under the same kid is refused.
	impostor := &clientKey{kid: "k1", rsa: rsaKey("other").rsa}
	if st, out := e.token(withAssertion(clientCredentials(), e.assertion(impostor, "api")), "", ""); st != 401 {
		t.Fatalf("another key: %d %v", st, out)
	}
}

// Spec: oauth-clients / Cached
func TestJWKSURICached(t *testing.T) {
	t.Parallel()
	k := ecKey("e1")
	ks := newKeyServer(t, jwksOf(k))
	e := newEnvCfg(t, uriClient("api", ks.url()))
	clk := e.clock()
	for range 2 {
		if st, out := e.token(withAssertion(clientCredentials(), e.assertion(k, "api")), "", ""); st != 200 {
			t.Fatalf("token: %d %v", st, out)
		}
		clk.add(time.Minute)
	}
	if n := ks.count(); n != 1 {
		t.Fatalf("%d fetches within the cache time, want 1", n)
	}
	// After 5 minutes the set is fetched again.
	clk.add(5 * time.Minute)
	e.token(withAssertion(clientCredentials(), e.assertion(k, "api")), "", "")
	if n := ks.count(); n != 2 {
		t.Fatalf("%d fetches after the cache time, want 2", n)
	}
}

// Spec: oauth-clients / The app rotates its key
func TestJWKSURIAppRotates(t *testing.T) {
	t.Parallel()
	k1, k2 := rsaKey("k1"), rsaKey("k2")
	ks := newKeyServer(t, jwksOf(k1))
	e := newEnvCfg(t, uriClient("api", ks.url()))
	clk := e.clock()
	if st, out := e.token(withAssertion(clientCredentials(), e.assertion(k1, "api")), "", ""); st != 200 {
		t.Fatalf("k1: %d %v", st, out)
	}
	ks.set(func(k *keyServer) { k.body = jwksOf(k2) })
	clk.add(time.Minute)
	if st, out := e.token(withAssertion(clientCredentials(), e.assertion(k2, "api")), "", ""); st != 200 {
		t.Fatalf("k2 after the app rotated: %d %v", st, out)
	}
	if n := ks.count(); n != 2 {
		t.Fatalf("%d fetches, want 2", n)
	}
}

// Spec: oauth-clients / Refetches are limited
func TestJWKSURIRefetchLimited(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	ks := newKeyServer(t, jwksOf(k))
	e := newEnvCfg(t, uriClient("api", ks.url()))
	clk := e.clock()
	e.token(withAssertion(clientCredentials(), e.assertion(k, "api")), "", "")
	stranger := rsaKey("unknown")
	for range 3 {
		clk.add(2 * time.Second)
		if st, out := e.token(withAssertion(clientCredentials(), e.assertion(stranger, "api")), "", ""); st != 401 {
			t.Fatalf("unknown kid: %d %v", st, out)
		}
	}
	if n := ks.count(); n > 2 {
		t.Fatalf("%d fetches within 10 seconds, want at most 2", n)
	}
	// Later, a miss fetches again.
	clk.add(10 * time.Second)
	before := ks.count()
	e.token(withAssertion(clientCredentials(), e.assertion(stranger, "api")), "", "")
	if ks.count() != before+1 {
		t.Fatal("no refetch after 10 seconds")
	}
}

// Spec: oauth-clients / Unusable answers
func TestJWKSURIUnusable(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	private := `{"keys":[{"kty":"RSA","kid":"k1","n":"` + k.jwk()["n"].(string) + `","e":"AQAB","d":"AQAB"}]}`
	for name, f := range map[string]func(*keyServer){
		"redirect": func(s *keyServer) { s.redirect = "/elsewhere" },
		"500":      func(s *keyServer) { s.status = 500 },
		"oversize": func(s *keyServer) {
			s.body = []byte(`{"keys":[], "pad": "` + strings.Repeat("x", 64<<10) + `"}`)
		},
		"private key": func(s *keyServer) { s.body = []byte(private) },
		"timeout":     func(s *keyServer) { s.stall = make(chan struct{}) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ks := newKeyServer(t, jwksOf(k))
			ks.set(f)
			e := newEnvCfg(t, uriClient("api", ks.url()))
			e.srv.bclTimeout.Store(int64(200 * time.Millisecond))
			st, out := e.token(withAssertion(clientCredentials(), e.assertion(k, "api")), "", "")
			wantOAuthError(t, name, st, out, 401, "invalid_client")
		})
	}
}

// Spec: oauth-clients / Stale keys after a failed refetch
func TestJWKSURIStaleAfterFailure(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	for name, f := range map[string]func(*keyServer){
		"500":       func(s *keyServer) { s.status = 500 },
		"empty set": func(s *keyServer) { s.body = []byte(`{"keys":[]}`) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ks := newKeyServer(t, jwksOf(k))
			e := newEnvCfg(t, uriClient("api", ks.url()))
			clk := e.clock()
			if st, out := e.token(withAssertion(clientCredentials(), e.assertion(k, "api")), "", ""); st != 200 {
				t.Fatalf("first assertion: %d %v", st, out)
			}
			ks.set(f)
			clk.add(6 * time.Minute)
			now := clk.now()
			st, out := e.token(withAssertion(clientCredentials(), e.assertion(k, "api", "iat", now.Unix(), "exp", now.Add(time.Minute).Unix())), "", "")
			wantOAuthError(t, name+": the key the app no longer publishes", st, out, 401, "invalid_client")
		})
	}
}

// Spec: oauth-clients / One message for every cause
func TestJWKSURIOneMessage(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	closed := newKeyServer(t, nil)
	closedURL := closed.url()
	closed.ts.Close()
	var descs []string
	for name, setup := range map[string]func() string{
		"404": func() string {
			ks := newKeyServer(t, nil)
			ks.set(func(s *keyServer) { s.status = 404 })
			return ks.url()
		},
		"500": func() string {
			ks := newKeyServer(t, nil)
			ks.set(func(s *keyServer) { s.status = 500 })
			return ks.url()
		},
		"refused":  func() string { return closedURL },
		"not json": func() string { return newKeyServer(t, []byte("<html>secret internal page</html>")).url() },
	} {
		e := newEnvCfg(t, uriClient("api", setup()))
		st, out := e.token(withAssertion(clientCredentials(), e.assertion(k, "api")), "", "")
		wantOAuthError(t, name, st, out, 401, "invalid_client")
		d, _ := out["error_description"].(string)
		for _, leak := range []string{"404", "500", "refused", "connect", "html", "secret", "dial"} {
			if strings.Contains(strings.ToLower(d), leak) {
				t.Errorf("%s: description %q mentions %q", name, d, leak)
			}
		}
		descs = append(descs, d)
	}
	for _, d := range descs[1:] {
		if d != descs[0] {
			t.Fatalf("descriptions differ: %q", descs)
		}
	}
}

// Spec: oauth-clients / The cause on the admin page
func TestJWKSURIAdminStatus(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	ks := newKeyServer(t, jwksOf(k))
	ks.set(func(s *keyServer) { s.status = 500 })
	e := newEnvCfg(t, uriClient("api", ks.url()))
	clk := e.clock()
	e.token(withAssertion(clientCredentials(), e.assertion(k, "api")), "", "")
	a, _ := e.signIn("admin", "admin-pass")
	_, page := a.get("/admin/clients/api")
	for _, want := range []string{ks.url(), clk.now().Local().Format("2006-01-02 15:04"), "status 500"} {
		if !strings.Contains(page, want) {
			t.Errorf("client page lacks %q", want)
		}
	}
	// A good fetch shows the number of keys.
	ks.set(func(s *keyServer) { s.status = 200 })
	clk.add(time.Minute)
	if st, out := e.token(withAssertion(clientCredentials(), e.assertion(k, "api")), "", ""); st != 200 {
		t.Fatalf("token after the URL recovered: %d %v", st, out)
	}
	if _, page = a.get("/admin/clients/api"); !strings.Contains(page, "1 key") || strings.Contains(page, "status 500") {
		t.Error("client page does not show the good fetch")
	}
}

// Spec: oauth-clients / Reset
func TestJWKSURIReset(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	ks := newKeyServer(t, jwksOf(k))
	e := newEnvCfg(t, func(c *config.Config) { withAPI(c); uriClient("api", ks.url())(c) })
	e.token(withAssertion(clientCredentials(), e.assertion(k, "api")), "", "")
	if st, body := e.testAPI("/test/reset", apiKey, ""); st != 204 {
		t.Fatalf("reset: %d %s", st, body)
	}
	e.token(withAssertion(clientCredentials(), e.assertion(k, "api")), "", "")
	if n := ks.count(); n != 2 {
		t.Fatalf("%d fetches, want 2 (once after the reset)", n)
	}
}

// Spec: oauth-clients / Both or a bad URL
func TestJWKSURIAdminForm(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	ks := newKeyServer(t, jwksOf(k))
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	form := func(kv ...string) url.Values {
		return with(url.Values{"csrf": {csrf}, "redirect_uris": {"http://api.test/cb"}, "mfa": {"optional"}, "client_id": {"api"}, "type": {"private_key_jwt"}}, kv...)
	}
	res, body := a.post("/admin/clients/new", form("jwks", string(jwksOf(k)), "jwks_uri", ks.url()))
	wantStatus(t, "both", res, body, 400, "either")
	res, body = a.post("/admin/clients/new", form("jwks_uri", "file:///etc/keys"))
	wantStatus(t, "file URL", res, body, 400, "http or https")
	if _, err := e.srv.store.Client("api"); err == nil {
		t.Fatal("a client was saved")
	}
	res, _ = a.post("/admin/clients/new", form("jwks_uri", ks.url()))
	wantRedirect(t, "create", res, "/admin/clients/api?msg=created")
	if st, out := e.token(withAssertion(clientCredentials(), e.assertion(k, "api")), "", ""); st != 200 {
		t.Fatalf("token: %d %v", st, out)
	}
	if _, page := a.get("/admin/clients/api"); !strings.Contains(page, `name="jwks_uri"`) || !strings.Contains(page, ks.url()) {
		t.Fatal("client page does not show the key URL")
	}
}

// Spec: oauth-clients / Key URL registered
func TestRegisterJWKSURI(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	ks := newKeyServer(t, jwksOf(k))
	// The key server listens on loopback, which a registered client may
	// use only with allow_local_urls.
	e := newEnvCfg(t, func(c *config.Config) { withRegistration(c); c.Registration.AllowLocalURLs = true })
	md, _ := json.Marshal(map[string]any{"redirect_uris": []string{"http://app.test/cb"}, "jwks_uri": ks.url(),
		"token_endpoint_auth_method": "private_key_jwt", "grant_types": []string{"client_credentials"}})
	st, out := e.regCall("POST", "/register", "", string(md))
	if st != 201 || out["jwks_uri"] != ks.url() || out["jwks"] != nil || out["client_secret"] != nil {
		t.Fatalf("register: %d %v", st, out)
	}
	if st, tok := e.token(withAssertion(clientCredentials(), e.assertion(k, out["client_id"].(string))), "", ""); st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	st, read := e.regCall("GET", out["registration_client_uri"].(string), out["registration_access_token"].(string), "")
	if st != 200 || read["jwks_uri"] != ks.url() {
		t.Fatalf("read: %d %v", st, read)
	}
}
