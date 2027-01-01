package server

import (
	"bytes"
	"compress/flate"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/cbor"
	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/totp"
	"github.com/mortenskou/idpify/internal/webauthn"
)

const bobSeed = "JBSWY3DPEHPK3PXP"

type env struct {
	t   *testing.T
	srv *Server
	ts  *httptest.Server
	// cur is the server the test HTTP server hands requests to; restart
	// swaps it.
	cur     atomic.Pointer[Server]
	cfgPath string
	mutate  func(*config.Config)
}

func newEnv(t *testing.T) *env { return newEnvCfg(t, nil) }

// newEnvCfg is newEnv with a hook to adjust the loaded config before the
// server is built.
func newEnvCfg(t *testing.T, mutate func(*config.Config)) *env {
	t.Helper()
	return newEnvJSON(t, "", mutate)
}

// newEnvJSON is newEnvCfg with extra top-level members written into the
// config file (each followed by a comma), so they go through loading.
func newEnvJSON(t *testing.T, extra string, mutate func(*config.Config)) *env {
	t.Helper()
	return newEnvLog(t, extra, mutate, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// newEnvLog is newEnvJSON with the server's logger.
func newEnvLog(t *testing.T, extra string, mutate func(*config.Config), log *slog.Logger) *env {
	t.Helper()
	return newEnvServing(t, false, extra, mutate, log)
}

// newEnvServing is newEnvLog over HTTPS when secure is set: the issuer is
// https, the test server has the server's TLS configuration (TLSConfig),
// and the env's browsers trust its certificate.
func newEnvServing(t *testing.T, secure bool, extra string, mutate func(*config.Config), log *slog.Logger) *env {
	t.Helper()
	ts := httptest.NewUnstartedServer(nil)
	issuer := "http://" + ts.Listener.Addr().String()
	if secure {
		issuer = "https://" + ts.Listener.Addr().String()
	}
	raw := fmt.Sprintf(`{%s
	  "issuer": %q, "in_memory": true,
	  "admin": {"username": "admin", "password": "admin-pass", "email": "admin@x.test"},
	  "users": [
	    {"username": "alice", "password": "alice-pass", "email": "alice@x.test", "name": "Alice", "groups": ["eng"], "claims": {"dept": "R&D"}},
	    {"username": "bob", "password": "bob-pass", "email": "bob@x.test", "mfa": "required", "totp_secret": %q}
	  ],
	  "clients": [
	    {"client_id": "web", "client_secret": "web-secret", "redirect_uris": ["http://app.test/cb"], "post_logout_redirect_uris": ["http://app.test/"]},
	    {"client_id": "spa", "public": true, "redirect_uris": ["http://spa.test/cb"], "mfa": "required"}
	  ],
	  "service_providers": [
	    {"entity_id": "http://sp.test/metadata", "acs_urls": ["http://sp.test/acs"]}
	  ]
	}`, extra, issuer, bobSeed)
	path := t.TempDir() + "/config.json"
	os.WriteFile(path, []byte(raw), 0o600)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(cfg)
	}
	srv, err := New(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, srv: srv, ts: ts, cfgPath: path, mutate: mutate}
	e.cur.Store(srv)
	ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { e.cur.Load().Handler().ServeHTTP(w, r) })
	if secure {
		ts.TLS = TLSConfig(cfg)
		ts.StartTLS()
	} else {
		ts.Start()
	}
	t.Cleanup(ts.Close)
	t.Cleanup(func() { e.cur.Load().Close() })
	return e
}

// restart stops the server and starts a new one from the same config file
// and data directory, at the same address, so browsers keep their cookies.
// change adjusts the config of the new server after the env's own mutation.
func (e *env) restart(change func(*config.Config)) error {
	e.t.Helper()
	e.srv.Close()
	cfg, err := config.Load(e.cfgPath)
	if err != nil {
		e.t.Fatal(err)
	}
	if e.mutate != nil {
		e.mutate(cfg)
	}
	if change != nil {
		change(cfg)
	}
	srv, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		return err
	}
	e.srv = srv
	e.cur.Store(srv)
	return nil
}

// browser is a cookie-keeping client that does not follow redirects.
type browser struct {
	e *env
	c *http.Client
}

func (e *env) browser() *browser {
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if e.ts.TLS != nil {
		c.Transport = e.ts.Client().Transport
	}
	return &browser{e: e, c: c}
}

func (b *browser) abs(u string) string {
	if strings.HasPrefix(u, "/") {
		return b.e.ts.URL + u
	}
	return u
}

func (b *browser) get(u string) (*http.Response, string) {
	b.e.t.Helper()
	res, err := b.c.Get(b.abs(u))
	if err != nil {
		b.e.t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res, string(body)
}

func (b *browser) post(u string, form url.Values) (*http.Response, string) {
	b.e.t.Helper()
	res, err := b.c.PostForm(b.abs(u), form)
	if err != nil {
		b.e.t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res, string(body)
}

func (b *browser) postJSON(u string, v any, csrf string) (int, map[string]any) {
	b.e.t.Helper()
	body, _ := json.Marshal(v)
	req, _ := http.NewRequest("POST", b.abs(u), bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	res, err := b.c.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer res.Body.Close()
	out := map[string]any{}
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

// follow GETs redirects within the IdP until a page or an external redirect.
func (b *browser) follow(res *http.Response, body string) (*http.Response, string) {
	for i := 0; i < 10 && res.StatusCode >= 300 && res.StatusCode < 400; i++ {
		loc := res.Header.Get("Location")
		if !strings.HasPrefix(loc, "/") && !strings.HasPrefix(loc, b.e.ts.URL) {
			return res, body
		}
		res, body = b.get(loc)
	}
	return res, body
}

var (
	reFlow   = regexp.MustCompile(`name="flow" value="([^"]+)"`)
	reCSRF   = regexp.MustCompile(`name="csrf-token" content="([^"]+)"`)
	reSecret = regexp.MustCompile(`data-copy="([A-Z2-7]{20,})"`)
	reField  = regexp.MustCompile(`name="(SAMLResponse|RelayState|code|state|iss)" value="([^"]*)"`)
)

func match(t *testing.T, re *regexp.Regexp, body string) string {
	t.Helper()
	m := re.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("pattern %s not found in:\n%s", re, body)
	}
	return html.UnescapeString(m[1])
}

func (b *browser) password(page, user, pw string) (*http.Response, string) {
	return b.post("/login", url.Values{"flow": {match(b.e.t, reFlow, page)}, "username": {user}, "password": {pw}})
}

func pkce() (verifier, challenge string) {
	verifier = strings.Repeat("v", 50)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func callbackParams(t *testing.T, res *http.Response) url.Values {
	t.Helper()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected redirect to client, got %d", res.StatusCode)
	}
	u, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}

func (e *env) token(form url.Values, user, pass string) (int, map[string]any) {
	req, _ := http.NewRequest("POST", e.ts.URL+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	out := map[string]any{}
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func (e *env) idClaims(tok string) map[string]any {
	e.t.Helper()
	_, c, err := e.srv.keys().set.Verify(tok)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := jose.CheckTimes(c, time.Now(), 0); err != nil {
		e.t.Fatal(err)
	}
	return c
}

func amrOf(c map[string]any) string {
	var out []string
	for _, v := range c["amr"].([]any) {
		out = append(out, v.(string))
	}
	return strings.Join(out, ",")
}

func TestOIDCCodeFlowPassword(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	// Spec changed: refresh tokens need offline_access, so the scope asks
	// for it; the refresh steps below use the refresh token it brings.
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"},
		"scope": {"openid profile email groups offline_access"}, "state": {"st1"}, "nonce": {"n1"}}
	res, body := b.follow(b.get("/authorize?" + q.Encode()))
	if !strings.Contains(body, "Sign in") {
		t.Fatalf("expected login page, got %d", res.StatusCode)
	}
	res, body = b.follow(b.password(body, "alice", "wrong"))
	if res.StatusCode != 401 || !strings.Contains(body, "Incorrect") {
		t.Fatalf("wrong password not rejected: %d", res.StatusCode)
	}
	res, _ = b.follow(b.password(body, "alice", "alice-pass"))
	cb := callbackParams(t, res)
	// Spec: oidc / Code after sign-in
	// Spec: oidc / Confidential client without a code challenge
	if cb.Get("state") != "st1" || cb.Get("iss") != e.ts.URL || cb.Get("code") == "" {
		t.Fatalf("bad callback %v", cb)
	}
	// Wrong secret.
	if st, _ := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")}, "redirect_uri": {"http://app.test/cb"}}, "web", "nope"); st != 401 {
		// Spec: oidc / Failed client authentication does not consume the code
		// Spec: oidc / Unknown client, no client, empty or wrong secret
		t.Fatalf("bad secret accepted: %d", st)
	}
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	// Code is single use (it was consumed by the failed attempt? no: client auth failed before lookup).
	if st, _ := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret"); st != 400 {
		// Spec: oidc / Code used twice
		t.Fatalf("code reuse accepted: %d", st)
	}
	c := e.idClaims(tok["id_token"].(string))
	// Spec: oidc / Claims after a password sign-in
	if c["nonce"] != "n1" || c["aud"] != "web" || c["email"] != "alice@x.test" || c["acr"] != "1fa" || amrOf(c) != "pwd" || c["dept"] != "R&D" {
		t.Fatalf("bad id_token claims %v", c)
	}
	// Userinfo.
	req, _ := http.NewRequest("GET", e.ts.URL+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tok["access_token"].(string))
	ures, _ := http.DefaultClient.Do(req)
	var ui map[string]any
	json.NewDecoder(ures.Body).Decode(&ui)
	if ures.StatusCode != 200 || ui["preferred_username"] != "alice" {
		t.Fatalf("userinfo %d %v", ures.StatusCode, ui)
	}
	// Refresh rotates.
	st, tok2 := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}}, "web", "web-secret")
	// Spec: oidc / Rotation
	if st != 200 || tok2["refresh_token"] == nil || tok2["refresh_token"] == tok["refresh_token"] {
		t.Fatalf("refresh: %d %v", st, tok2)
	}
	if st, _ := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}}, "web", "web-secret"); st != 400 {
		t.Fatal("old refresh token still valid")
	}
	// SSO: second authorize reuses the session without a login page.
	res, _ = b.follow(b.get("/authorize?" + q.Encode()))
	if callbackParams(t, res).Get("code") == "" {
		// Spec: oidc / Existing session is reused
		t.Fatal("no SSO")
	}
	// prompt=login forces a new login.
	q.Set("prompt", "login")
	_, body = b.follow(b.get("/authorize?" + q.Encode()))
	if !strings.Contains(body, `name="password"`) {
		t.Fatal("prompt=login did not show login page")
	}
	// Logout with post_logout_redirect_uri.
	res, _ = b.signOut("/logout?client_id=web&post_logout_redirect_uri=" + url.QueryEscape("http://app.test/") + "&state=bye")
	if res.Header.Get("Location") != "http://app.test/?state=bye" {
		t.Fatalf("logout redirect: %q", res.Header.Get("Location"))
	}
}

func TestPromptNoneAndClientCredentials(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	res, _ := b.get("/authorize?client_id=web&response_type=code&scope=openid&state=s&prompt=none")
	// Spec: oidc / No session
	if cb := callbackParams(t, res); cb.Get("error") != "login_required" {
		t.Fatalf("got %v", cb)
	}
	st, tok := e.token(url.Values{"grant_type": {"client_credentials"}, "scope": {"api"}}, "web", "web-secret")
	if st != 200 || tok["id_token"] != nil {
		t.Fatalf("client_credentials %d %v", st, tok)
	}
}

func TestPublicClientMFARequiredWithTOTP(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	v, ch := pkce()
	q := url.Values{"client_id": {"spa"}, "redirect_uri": {"http://spa.test/cb"}, "response_type": {"code"},
		"scope": {"openid"}, "state": {"s"}, "code_challenge": {ch}, "code_challenge_method": {"S256"}}
	// PKCE is mandatory for public clients.
	res, _ := b.get("/authorize?client_id=spa&redirect_uri=http://spa.test/cb&response_type=code&scope=openid")
	if callbackParams(t, res).Get("error") != "invalid_request" {
		// Spec: oidc / Public client without a code challenge
		t.Fatal("public client without PKCE accepted")
	}
	_, body := b.follow(b.get("/authorize?" + q.Encode()))
	res, body = b.follow(b.password(body, "bob", "bob-pass"))
	if !strings.Contains(body, "authenticator app") {
		t.Fatalf("expected MFA page, got %d", res.StatusCode)
	}
	flow := match(t, reFlow, body)
	res, _ = b.post("/login/totp", url.Values{"flow": {flow}, "code": {"000000"}})
	if res.StatusCode != 401 {
		t.Fatalf("bad TOTP accepted: %d", res.StatusCode)
	}
	code, _ := totp.Code(bobSeed, time.Now())
	res, _ = b.follow(b.post("/login/totp", url.Values{"flow": {flow}, "code": {code}}))
	cb := callbackParams(t, res)
	// Wrong verifier fails.
	if st, _ := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")}, "client_id": {"spa"}, "code_verifier": {strings.Repeat("x", 50)}}, "", ""); st != 400 {
		t.Fatal("bad PKCE verifier accepted")
	}
	// The failed attempt consumed the code; do the flow again (session reused, MFA already satisfied).
	res, _ = b.follow(b.get("/authorize?" + q.Encode()))
	cb = callbackParams(t, res)
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")}, "client_id": {"spa"}, "code_verifier": {v}, "redirect_uri": {"http://spa.test/cb"}}, "", "")
	if st != 200 {
		t.Fatalf("token %d %v", st, tok)
	}
	c := e.idClaims(tok["id_token"].(string))
	if c["acr"] != "mfa" || amrOf(c) != "pwd,otp,mfa" {
		t.Fatalf("amr/acr %v %v", c["amr"], c["acr"])
	}
}

func TestStepUpEnrollment(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid"}}
	_, body := b.follow(b.get("/authorize?" + q.Encode()))
	res, _ := b.follow(b.password(body, "alice", "alice-pass"))
	// Spec: sign-in / Optional policy, nothing enrolled
	callbackParams(t, res) // optional MFA, no factors: straight through

	// Now the app asks for MFA: alice has none enrolled -> enrollment page.
	q.Set("acr_values", "mfa")
	res, body = b.follow(b.get("/authorize?" + q.Encode()))
	// Spec: sign-in / Step-up with nothing enrolled
	if !strings.Contains(body, "Set up two-step verification") {
		t.Fatalf("expected enrollment, got %d: %s", res.StatusCode, body)
	}
	secret := match(t, reSecret, body)
	code, _ := totp.Code(secret, time.Now())
	// Spec: sign-in / Valid confirmation code
	res, _ = b.follow(b.post("/login/enroll/totp", url.Values{"flow": {match(t, reFlow, body)}, "code": {code}}))
	cb := callbackParams(t, res)
	_, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if c := e.idClaims(tok["id_token"].(string)); c["acr"] != "mfa" {
		t.Fatalf("step-up acr %v amr %v", c["acr"], c["amr"])
	}
	u, _ := e.srv.store.UserByUsername("alice")
	if !u.TOTPEnabled {
		t.Fatal("TOTP not saved")
	}
}

// ---- passkeys with a software authenticator ----

type softKey struct {
	key     *ecdsa.PrivateKey
	id      []byte
	count   uint32
	rpID    string
	origin  string
	userHdl []byte
	// noUV leaves the user-verified flag out of assertions.
	noUV bool
}

func (k *softKey) authData(attested bool) []byte {
	h := sha256.Sum256([]byte(k.rpID))
	flags := byte(webauthn.FlagUP | webauthn.FlagUV)
	if k.noUV && !attested {
		flags = webauthn.FlagUP
	}
	if attested {
		flags |= webauthn.FlagAT
	}
	b := append(h[:], flags)
	b = binary.BigEndian.AppendUint32(b, k.count)
	if attested {
		b = append(b, make([]byte, 16)...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(k.id)))
		b = append(b, k.id...)
		b = cbor.Append(b, cbor.OrderedMap{{1, 2}, {3, -7}, {-1, 1}, {-2, k.key.X.FillBytes(make([]byte, 32))}, {-3, k.key.Y.FillBytes(make([]byte, 32))}})
	}
	return b
}

func (k *softKey) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": k.origin})
	return b
}

func (k *softKey) create(opts map[string]any) map[string]any {
	k.userHdl, _ = webauthn.DecodeB64(opts["user"].(map[string]any)["id"].(string))
	cd := k.clientData("webauthn.create", opts["challenge"].(string))
	att := cbor.Append(nil, cbor.OrderedMap{{"fmt", "none"}, {"attStmt", cbor.OrderedMap{}}, {"authData", k.authData(true)}})
	enc := webauthn.B64.EncodeToString
	return map[string]any{"id": enc(k.id), "rawId": enc(k.id), "type": "public-key", "name": "soft key",
		"response": map[string]any{"clientDataJSON": enc(cd), "attestationObject": enc(att)}}
}

func (k *softKey) get(opts map[string]any) map[string]any {
	k.count++
	cd := k.clientData("webauthn.get", opts["challenge"].(string))
	ad := k.authData(false)
	h := sha256.Sum256(cd)
	d := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, k.key, d[:])
	enc := webauthn.B64.EncodeToString
	return map[string]any{"id": enc(k.id), "rawId": enc(k.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": enc(cd), "authenticatorData": enc(ad), "signature": enc(sig), "userHandle": enc(k.userHdl)}}
}

func TestPasskeyRegisterAndPasswordlessLogin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	_, body := b.follow(b.get("/login"))
	_, body = b.follow(b.password(body, "alice", "alice-pass"))
	csrf := match(t, reCSRF, body)

	pk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k := &softKey{key: pk, id: []byte("alice-soft-key-1"), rpID: e.srv.rp.ID, origin: e.srv.rp.Origins[0]}
	st, opts := b.postJSON("/account/passkeys/begin", nil, csrf)
	if st != 200 {
		t.Fatalf("begin %d %v", st, opts)
	}
	if st, out := b.postJSON("/account/passkeys/begin", nil, "bad"); st != 403 {
		t.Fatalf("CSRF not enforced: %d %v", st, out)
	}
	if st, opts = b.postJSON("/account/passkeys/begin", nil, csrf); st != 200 {
		t.Fatalf("begin again %d %v", st, opts)
	}
	st, out := b.postJSON("/account/passkeys/finish", map[string]any{"credential": k.create(opts)}, csrf)
	if st != 200 {
		t.Fatalf("finish %d %v", st, out)
	}

	// Fresh browser: passwordless OIDC login with the passkey.
	b2 := e.browser()
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid"}, "acr_values": {"mfa"}}
	_, body = b2.follow(b2.get("/authorize?" + q.Encode()))
	flow := match(t, reFlow, body)
	_, opts = b2.postJSON("/login/passkey/begin", map[string]string{"flow": flow}, "")
	st, out = b2.postJSON("/login/passkey/finish", map[string]any{"flow": flow, "credential": k.get(opts)}, "")
	if st != 200 {
		t.Fatalf("passkey login %d %v", st, out)
	}
	res, _ := b2.follow(b2.get(out["redirect"].(string)))
	cb := callbackParams(t, res)
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		t.Fatalf("token after passkey login: %d %v (callback %v)", st, tok, cb)
	}
	c := e.idClaims(tok["id_token"].(string))
	// Spec: sign-in / Passwordless sign-in to an application
	// Spec: sign-in / Passwordless sign-in with user verification
	// Spec: sign-in / Passkey with user verification alone
	if amrOf(c) != "hwk,user,mfa" {
		t.Fatalf("amr %v", c["amr"])
	}
	// Replaying the same assertion (same counter) must fail.
	b3 := e.browser()
	_, body = b3.follow(b3.get("/login"))
	flow = match(t, reFlow, body)
	_, opts = b3.postJSON("/login/passkey/begin", map[string]string{"flow": flow}, "")
	k.count-- // reuse the old counter value
	if st, _ := b3.postJSON("/login/passkey/finish", map[string]any{"flow": flow, "credential": k.get(opts)}, ""); st != 401 {
		t.Fatalf("counter regression accepted: %d", st)
	}
}

// ---- SAML ----

func TestSAMLRedirectBinding(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	req := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req123" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" AssertionConsumerServiceURL="http://sp.test/acs"><saml:Issuer>http://sp.test/metadata</saml:Issuer></samlp:AuthnRequest>`
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.DefaultCompression)
	w.Write([]byte(req))
	w.Close()
	q := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(buf.Bytes())}, "RelayState": {"rs-1"}}
	// Spec: saml / Redirect binding
	// Spec: saml / Unsigned request when not required
	_, body := b.follow(b.get("/saml/sso?" + q.Encode()))
	// Spec: sign-in / SAML request resumes after sign-in
	_, body = b.follow(b.password(body, "alice", "alice-pass"))
	fields := map[string]string{}
	for _, m := range reField.FindAllStringSubmatch(body, -1) {
		fields[m[1]] = html.UnescapeString(m[2])
	}
	// Spec: saml / Response envelope
	if fields["RelayState"] != "rs-1" || !strings.Contains(body, `action="http://sp.test/acs"`) {
		t.Fatalf("bad POST form: %s", body)
	}
	xmlResp, _ := base64.StdEncoding.DecodeString(fields["SAMLResponse"])
	s := string(xmlResp)
	// Spec: saml / Response envelope
	for _, want := range []string{`InResponseTo="_req123"`, `<saml:Audience>http://sp.test/metadata</saml:Audience>`,
		`>alice@x.test</saml:NameID>`, `<ds:SignatureValue>`, `Name="groups"`, `PasswordProtectedTransport`} {
		if !strings.Contains(s, want) {
			t.Errorf("response missing %s", want)
		}
	}
	if out := os.Getenv("SAML_E2E_OUT"); out != "" {
		os.WriteFile(out, xmlResp, 0o644)
	}
	// Unknown SP is rejected.
	bad := strings.Replace(req, "http://sp.test/metadata", "http://evil.test", 1)
	buf.Reset()
	w, _ = flate.NewWriter(&buf, flate.DefaultCompression)
	w.Write([]byte(bad))
	w.Close()
	res, _ := b.get("/saml/sso?SAMLRequest=" + url.QueryEscape(base64.StdEncoding.EncodeToString(buf.Bytes())))
	if res.StatusCode != 400 {
		t.Fatalf("unknown SP: %d", res.StatusCode)
	}
}

// ---- admin UI ----

func TestAdminUI(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// Non-admin gets 403.
	b := e.browser()
	_, body := b.follow(b.get("/admin"))
	res, _ := b.follow(b.password(body, "alice", "alice-pass"))
	if res.StatusCode != 403 {
		// Spec: web-ui / Non-admin
		t.Fatalf("non-admin got %d", res.StatusCode)
	}

	a := e.browser()
	_, body = a.follow(a.get("/admin"))
	res, body = a.follow(a.password(body, "admin", "admin-pass"))
	if res.StatusCode != 200 || !strings.Contains(body, "Overview") {
		// Spec: web-ui / Administrator (admin)
		t.Fatalf("admin dashboard %d", res.StatusCode)
	}
	csrf := match(t, reCSRF, body)
	for _, p := range []string{"/admin/users", "/admin/users/new", "/admin/clients", "/admin/clients/new", "/admin/clients/web",
		"/admin/sps", "/admin/sps/new", "/admin/sps/" + base64.RawURLEncoding.EncodeToString([]byte("http://sp.test/metadata")), "/admin/sessions", "/account", "/account/totp"} {
		if res, body := a.get(p); res.StatusCode != 200 {
			t.Errorf("%s -> %d %s", p, res.StatusCode, body)
		}
	}
	// CSRF required.
	if res, _ := a.post("/admin/users/new", url.Values{"username": {"carol"}, "password": {"pw123456"}}); res.StatusCode != 403 {
		// Spec: web-ui / Missing CSRF token (admin)
		t.Fatalf("missing CSRF accepted: %d", res.StatusCode)
	}
	res, _ = a.post("/admin/users/new", url.Values{"csrf": {csrf}, "username": {"carol"}, "password": {"carol-pass"},
		"email": {"carol@x.test"}, "groups": {"a, b"}, "claims": {`{"tier": "gold"}`}})
	if res.StatusCode != 303 {
		t.Fatalf("create user %d", res.StatusCode)
	}
	u, err := e.srv.store.UserByUsername("carol")
	if err != nil || len(u.Groups) != 2 || u.Claims["tier"] != "gold" {
		t.Fatalf("carol %+v %v", u, err)
	}
	// Spec: web-ui / Fault chosen in the UI takes effect
	// Set a client fault and see it in tokens.
	res, _ = a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "mfa": {"optional"}, "fault": {"wrong_audience"}})
	if res.StatusCode != 303 {
		t.Fatalf("save client %d", res.StatusCode)
	}
	b2 := e.browser()
	_, body = b2.follow(b2.get("/authorize?client_id=web&response_type=code&scope=openid"))
	res, _ = b2.follow(b2.password(body, "carol", "carol-pass"))
	_, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {callbackParams(t, res).Get("code")}}, "web", "web-secret")
	if c := e.idClaims(tok["id_token"].(string)); c["aud"] != "urn:idpify:wrong-audience" {
		t.Fatalf("fault not applied: aud=%v", c["aud"])
	}
	// The config admin can't be deleted.
	admin, _ := e.srv.store.UserByUsername("admin")
	if err := e.srv.store.DeleteUser(admin.ID); err == nil {
		t.Fatal("managed admin deleted")
	}
}
