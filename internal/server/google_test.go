package server

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
)

// Google compatibility (openspec change emulate-google). As in the spec,
// web is a confidential client and alice a user with a password; the
// configured issuer is the test server's URL.

const googleIss = "https://accounts.google.com"

// googleBlock chooses the Google profile with no settings.
const googleBlock = `"emulate": {"profile": "google"},`

// googleWith chooses the Google profile with these settings (the members
// of emulate.google).
func googleWith(settings string) string {
	return `"emulate": {"profile": "google", "google": {` + settings + `}},`
}

// newGoogle is a server with the Google profile (block) and the test API;
// bob signs in with a password only.
func newGoogle(t *testing.T, block string, mutate func(*config.Config)) *env {
	t.Helper()
	return newEnvJSON(t, block, func(c *config.Config) {
		withAPI(c)
		c.Users[1].MFA, c.Users[1].TOTPSecret = "optional", ""
		if mutate != nil {
			mutate(c)
		}
	})
}

// googleQuery is web's code request with scope.
func googleQuery(scope string, kv ...string) url.Values {
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"},
		"scope": {scope}, "state": {"s"}, "nonce": {"n"}}
	return with(q, kv...)
}

// googleAuthorize signs user in through path (Google's authorization
// endpoint) with q in a new browser and returns the callback's parameters.
func (e *env) googleAuthorize(path, user, pass string, q url.Values) url.Values {
	e.t.Helper()
	b := e.browser()
	_, body := b.follow(b.get(path + "?" + q.Encode()))
	res, _ := b.follow(b.password(body, user, pass))
	return callbackParams(e.t, res)
}

// googleFlow runs the code flow for user through /o/oauth2/v2/auth with q
// and redeems the code at /token.
func (e *env) googleFlow(user, pass string, q url.Values) map[string]any {
	e.t.Helper()
	cb := e.googleAuthorize("/o/oauth2/v2/auth", user, pass, q)
	if cb.Get("code") == "" {
		e.t.Fatalf("no code: %v", cb)
	}
	st, tok := e.tokenAt("/token", url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")},
		"redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		e.t.Fatalf("token for %s: %d %v", user, st, tok)
	}
	return tok
}

// testToken issues tokens for client and user with scope at /test/token.
func (e *env) testToken(client, user, scope string) map[string]any {
	e.t.Helper()
	body, _ := json.Marshal(map[string]any{"client_id": client, "username": user, "scope": scope})
	st, raw := e.testAPI("/test/token", apiKey, string(body))
	if st != 200 {
		e.t.Fatalf("test token: %d %s", st, raw)
	}
	tok := map[string]any{}
	json.Unmarshal([]byte(raw), &tok)
	return tok
}

// getJSON fetches path and returns the status, headers and JSON object.
func (e *env) getJSON(path string) (int, http.Header, map[string]any) {
	e.t.Helper()
	return e.call("GET", path, nil, nil)
}

func TestGoogleIssuer(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleBlock, nil)

	// Spec: emulation-profiles / Provider issuer
	tok := e.testToken("web", "alice", "openid")
	if iss := e.claimsOf(tok, "id_token")["iss"]; iss != googleIss {
		t.Errorf("ID token iss %v", iss)
	}
	if _, body := e.browser().get("/saml/metadata"); !strings.Contains(body, `entityID="`+e.ts.URL+`"`) {
		t.Error("SAML entity ID is not the configured issuer under the Google profile")
	}

	// Spec: emulation-profiles / ID token hint with another issuer
	now := time.Now()
	hint, err := e.srv.keys().set.SignAlg(jose.RS256, map[string]any{"iss": e.ts.URL, "sub": "alice", "aud": "web",
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}, "JWT")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := e.signIn("alice", "alice-pass")
	res, _ := b.signOut("/logout?" + url.Values{"id_token_hint": {hint}, "post_logout_redirect_uri": {"http://app.test/"}}.Encode())
	if res.StatusCode != 400 || res.Header.Get("Location") != "" {
		t.Errorf("logout with a hint of the configured issuer: %d to %q", res.StatusCode, res.Header.Get("Location"))
	}

	// Spec: emulation-profiles / Local issuer (Google)
	l := newGoogle(t, googleWith(`"issuer": "local"`), nil)
	tok = l.googleFlow("alice", "alice-pass", googleQuery("openid"))
	if iss := l.claimsOf(tok, "id_token")["iss"]; iss != l.ts.URL {
		t.Errorf("local ID token iss %v", iss)
	}
	if d := l.discovery("/.well-known/openid-configuration"); d["issuer"] != l.ts.URL {
		t.Errorf("local discovery issuer %v", d["issuer"])
	}
}

func TestGoogleDiscovery(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / Discovery lists Google paths
	e := newGoogle(t, googleBlock, nil)
	d := e.discovery("/.well-known/openid-configuration")
	base := e.ts.URL
	for k, want := range map[string]string{
		"issuer": googleIss, "authorization_endpoint": base + "/o/oauth2/v2/auth", "token_endpoint": base + "/token",
		"userinfo_endpoint": base + "/v1/userinfo", "revocation_endpoint": base + "/revoke", "jwks_uri": base + "/oauth2/v3/certs",
	} {
		if d[k] != want {
			t.Errorf("discovery %s = %v, want %s", k, d[k], want)
		}
	}
	claims, _ := d["claims_supported"].([]any)
	for _, c := range []string{"given_name", "family_name", "picture", "hd"} {
		if !slices.Contains(claims, any(c)) {
			t.Errorf("claims_supported lacks %s: %v", c, claims)
		}
	}

	// Spec: emulation-profiles / Discovery without the profile
	// Characterisation: the root discovery document before the profile.
	d = newEnv(t).discovery("/.well-known/openid-configuration")
	if !strings.HasSuffix(d["authorization_endpoint"].(string), "/authorize") || !strings.HasSuffix(d["jwks_uri"].(string), "/jwks") ||
		slices.Contains(d["claims_supported"].([]any), any("hd")) {
		t.Errorf("discovery without the profile: %v %v", d["authorization_endpoint"], d["jwks_uri"])
	}
}

// googleCerts fetches the PEM certificate map at path and returns its
// certificates by key ID, with the response's Cache-Control.
func (e *env) googleCerts(path string) (map[string]*x509.Certificate, string) {
	e.t.Helper()
	res, body := e.browser().get(path)
	if res.StatusCode != 200 {
		e.t.Fatalf("%s: %d", path, res.StatusCode)
	}
	raw := map[string]string{}
	if err := json.Unmarshal([]byte(body), &raw); err != nil {
		e.t.Fatalf("%s: %v", path, err)
	}
	out := map[string]*x509.Certificate{}
	for kid, p := range raw {
		blk, _ := pem.Decode([]byte(p))
		if blk == nil || blk.Type != "CERTIFICATE" {
			e.t.Fatalf("%s: %s is not a PEM certificate", path, kid)
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			e.t.Fatal(err)
		}
		out[kid] = c
	}
	return out, res.Header.Get("Cache-Control")
}

// keysAt fetches the JWKS at path, with the response's Cache-Control.
func (e *env) keysAt(path string) ([]map[string]any, string) {
	e.t.Helper()
	st, h, out := e.getJSON(path)
	if st != 200 {
		e.t.Fatalf("%s: %d", path, st)
	}
	var keys []map[string]any
	for _, k := range out["keys"].([]any) {
		keys = append(keys, k.(map[string]any))
	}
	return keys, h.Get("Cache-Control")
}

// verifiesAt reports whether tok verifies with the key of the JWKS at path
// whose kid is tok's, checked with the standard library.
func (e *env) verifiesAt(path, tok string) bool {
	e.t.Helper()
	keys, _ := e.keysAt(path)
	kid := jwtHeader(e.t, tok)["kid"]
	for _, k := range keys {
		if k["kid"] == kid {
			return verifyJWS(tok, "RS256", jwkPublic(e.t, k))
		}
	}
	return false
}

func TestGooglePaths(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleBlock, nil)

	// Spec: emulation-profiles / Code flow through Google paths
	tok := e.googleFlow("alice", "alice-pass", googleQuery("openid email"))
	if !e.verifiesAt("/oauth2/v3/certs", tok["id_token"].(string)) {
		t.Error("the ID token does not verify with a key from /oauth2/v3/certs")
	}
	for _, p := range []string{"/v1/userinfo", "/oauth2/v3/userinfo"} {
		if st, _, out := e.call("GET", p, nil, bearer(tok["access_token"].(string))); st != 200 || out["email"] != "alice@x.test" {
			t.Errorf("%s: %d %v", p, st, out)
		}
	}
	if cb := e.googleAuthorize("/o/oauth2/auth", "alice", "alice-pass", googleQuery("openid")); cb.Get("code") == "" {
		t.Errorf("/o/oauth2/auth: %v", cb)
	}

	// Spec: emulation-profiles / PEM certificate map
	if st, raw := e.testAPI("/test/keys/rotate", apiKey, ""); st != 200 {
		t.Fatalf("rotate: %d %s", st, raw)
	}
	keys, jwksCache := e.keysAt("/oauth2/v3/certs")
	certs, pemCache := e.googleCerts("/oauth2/v1/certs")
	if len(keys) != 2 || len(certs) != len(keys) {
		t.Fatalf("after a rotation: %d keys, %d certificates", len(keys), len(certs))
	}
	for _, k := range keys {
		c := certs[k["kid"].(string)]
		if c == nil {
			t.Errorf("no certificate for key %v", k["kid"])
			continue
		}
		if pub, ok := c.PublicKey.(interface{ Equal(x crypto.PublicKey) bool }); !ok || !pub.Equal(jwkPublic(t, k)) {
			t.Errorf("certificate %v does not hold the JWK's public key", k["kid"])
		}
	}
	for what, cc := range map[string]string{"JWKS": jwksCache, "PEM map": pemCache} {
		if cc != "public, max-age=3600" {
			t.Errorf("%s Cache-Control %q", what, cc)
		}
	}
}

// Characterisation: these paths were 404 before the profile existed.
func TestGooglePathsWithoutProfile(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / Paths without the profile
	e := newEnvJSON(t, `"emulate": {"profile": "none", "google": {"issuer": "local"}},`, nil)
	for _, p := range []string{"/o/oauth2/v2/auth", "/v1/userinfo", "/oauth2/v3/certs", "/oauth2/v1/certs", "/tokeninfo"} {
		if res, _ := e.browser().get(p); res.StatusCode != 404 {
			t.Errorf("%s without the profile: %d", p, res.StatusCode)
		}
	}
}

// firebaseBlock chooses the Firebase profile with project demo-idpify.
const firebaseBlock = `"emulate": {"profile": "firebase", "firebase": {"project_id": "demo-idpify"}},`

// TestGoogleSubjectFunction checks the derivation against vectors from an
// independent implementation:
//
//	python3 -c 'import hashlib
//	for i in ["alice","u-alice","bob"]:
//	  n=int.from_bytes(hashlib.sha256(b"idpify-google-sub\x00"+i.encode()).digest()[:8],"big"); print(i, "1%020d"%n)'
func TestGoogleSubjectFunction(t *testing.T) {
	t.Parallel()
	for id, want := range map[string]string{
		"alice": "100230972675162365930", "u-alice": "109343991447268525927", "bob": "102945353419665690132",
		// Up to 21 ASCII digits are kept.
		"109876543210987654321": "109876543210987654321", "0": "0", "42": "42",
	} {
		if got := googleSubject(id); got != want {
			t.Errorf("googleSubject(%q) = %s, want %s", id, got, want)
		}
	}
	// 22 digits or other characters are derived.
	for _, id := range []string{"1098765432109876543210", "١٢٣", "12a"} {
		if got := googleSubject(id); got == id || len(got) != 21 || got[0] == '0' {
			t.Errorf("googleSubject(%q) = %s", id, got)
		}
	}
}

// subRE is a derived Google sub: 21 digits, not starting with 0.
var subRE = regexp.MustCompile(`^[1-9][0-9]{20}$`)

// aliceID gives alice the ID alice, as in the spec.
func aliceID(c *config.Config) { c.Users[0].ID = "alice" }

func TestGoogleSubject(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleBlock, aliceID)

	// Spec: emulation-profiles / Derived numeric subject
	tok := e.testToken("web", "alice", "openid email")
	sub, _ := e.claimsOf(tok, "id_token")["sub"].(string)
	if !subRE.MatchString(sub) || sub == "alice" {
		t.Fatalf("derived sub %q", sub)
	}
	if st, out := e.userinfo(tok["access_token"].(string)); st != 200 || out["sub"] != sub {
		t.Errorf("userinfo: %d %v", st, out)
	}
	if err := e.restart(nil); err != nil {
		t.Fatal(err)
	}
	tok = e.testToken("web", "alice", "openid email")
	if again := e.claimsOf(tok, "id_token")["sub"]; again != sub {
		t.Errorf("sub after a restart %v, before %s", again, sub)
	}
	if st, out := e.userinfo(tok["access_token"].(string)); st != 200 || out["sub"] != sub {
		t.Errorf("userinfo after a restart: %d %v", st, out)
	}
	if out := e.introspect(tok["access_token"].(string)); out["sub"] != sub {
		t.Errorf("introspection: %v", out)
	}

	// Spec: emulation-profiles / Numeric user ID kept
	n := newGoogle(t, googleBlock, func(c *config.Config) { c.Users[0].ID = "109876543210987654321" })
	if s := n.claimsOf(n.testToken("web", "alice", "openid"), "id_token")["sub"]; s != "109876543210987654321" {
		t.Errorf("numeric user ID: sub %v", s)
	}

	// Spec: emulation-profiles / Login hint by sub or email
	for hint, want := range map[string]string{sub: "alice", "alice@x.test": "alice", "ALICE@x.test": "alice", "nobody@example.com": ""} {
		b := e.browser()
		_, body := b.follow(b.get("/o/oauth2/v2/auth?" + googleQuery("openid", "login_hint", hint).Encode()))
		if got := match(t, regexp.MustCompile(`id="username" name="username" value="([^"]*)"`), body); got != want {
			t.Errorf("login_hint %q: username %q, want %q", hint, got, want)
		}
	}
}

// googleUsers gives alice the spec's Workspace email and bob a consumer
// address with a one-word name.
func googleUsers(c *config.Config) {
	c.Users[0].Email, c.Users[0].Name = "Alice@Example.com", "Alice Liddell"
	c.Users[1].Email, c.Users[1].Name = "bob@gmail.test", "Bob"
}

func TestGoogleClaims(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleWith(`"hosted_domains": ["example.com"]`), googleUsers)

	// Spec: emulation-profiles / Workspace user
	tok := e.googleFlow("alice", "alice-pass", googleQuery("openid email profile"))
	id := e.claimsOf(tok, "id_token")
	st, _, info := e.call("GET", "/v1/userinfo", nil, bearer(tok["access_token"].(string)))
	if st != 200 {
		t.Fatalf("userinfo: %d %v", st, info)
	}
	for name, m := range map[string]map[string]any{"ID token": id, "userinfo": info} {
		if m["hd"] != "example.com" || m["email_verified"] != true || m["given_name"] != "Alice" || m["family_name"] != "Liddell" {
			t.Errorf("%s of a Workspace user: %v", name, m)
		}
	}

	// Spec: emulation-profiles / Consumer user
	id = e.claimsOf(e.googleFlow("bob", "bob-pass", googleQuery("openid email profile")), "id_token")
	if _, ok := id["hd"]; ok || id["given_name"] != "Bob" || id["family_name"] != nil {
		t.Errorf("ID token of a consumer user: %v", id)
	}
	// Custom claims of those names win over the split name, and a custom
	// hd is kept.
	c := newGoogle(t, googleBlock, func(c *config.Config) {
		c.Users[0].Name = "Alice Pleasance Liddell"
		c.Users[0].Claims = map[string]any{"family_name": "Pleasance Liddell", "hd": "custom.test", "picture": "https://x.test/a.png"}
	})
	id = c.claimsOf(c.testToken("web", "alice", "openid email profile"), "id_token")
	if id["given_name"] != "Alice" || id["family_name"] != "Pleasance Liddell" || id["hd"] != "custom.test" || id["picture"] != "https://x.test/a.png" {
		t.Errorf("custom claims: %v", id)
	}

	// Spec: emulation-profiles / No claims from the profile without it
	n := newEnvJSON(t, `"emulate": {"profile": "none", "google": {"hosted_domains": ["example.com"]}},`, func(c *config.Config) { withAPI(c); googleUsers(c) })
	id = n.claimsOf(n.testToken("web", "alice", "openid email profile"), "id_token")
	for _, k := range []string{"hd", "given_name", "family_name"} {
		if _, ok := id[k]; ok {
			t.Errorf("without the profile the ID token has %s: %v", k, id)
		}
	}
}

// wantInvalidToken checks a 401 from userinfo whose WWW-Authenticate names
// invalid_token.
func wantInvalidToken(t *testing.T, what string, st int, h http.Header) {
	t.Helper()
	if st != 401 || !strings.Contains(h.Get("WWW-Authenticate"), "invalid_token") {
		t.Errorf("%s: %d %q", what, st, h.Get("WWW-Authenticate"))
	}
}

func TestGoogleOpaqueAccessToken(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleBlock, nil)

	// Spec: emulation-profiles / Opaque token accepted
	tok := e.googleFlow("alice", "alice-pass", googleQuery("openid email"))
	at, _ := tok["access_token"].(string)
	if len(at) < 43 || strings.Contains(at, ".") {
		t.Fatalf("access token %q is not opaque", at)
	}
	if h := e.claimsOf(tok, "id_token")["at_hash"]; h != halfHash(at) {
		t.Errorf("at_hash %v does not match the opaque token", h)
	}
	if st, _, out := e.call("GET", "/v1/userinfo", nil, bearer(at)); st != 200 || out["email"] != "alice@x.test" {
		t.Errorf("userinfo: %d %v", st, out)
	}
	if out := e.introspect(at); out["active"] != true || out["client_id"] != "web" || out["aud"] != "web" || out["iss"] != googleIss {
		t.Errorf("introspection: %v", out)
	}
	// Token exchange reads subject tokens through the same lookup.
	if claims, err := e.srv.verifyAccessToken(at); err != nil || claims["client_id"] != "web" || claims["auth_time"] == nil {
		t.Errorf("verifyAccessToken: %v %v", err, claims)
	}
	// App-only tokens are opaque too. Google's /token has no client
	// credentials grant (Grants and discovery as Google's), so the tokens
	// are built as that grant builds them.
	web, _ := e.srv.store.Client("web")
	rec := httptest.NewRecorder()
	e.srv.issueTokens(context.Background(), rec, web, nil, "", "", "", time.Time{}, nil, tokenOpts{grant: "client_credentials"})
	cc := map[string]any{}
	json.Unmarshal(rec.Body.Bytes(), &cc)
	if app, _ := cc["access_token"].(string); rec.Code != 200 || app == "" || strings.Contains(app, ".") {
		t.Errorf("client credentials: %d %v", rec.Code, cc)
	}
	// A JWT access token is refused: the profile never issues one.
	jwt := e.signedAccessToken(map[string]any{"iss": googleIss, "sub": "alice", "client_id": "web", "aud": "web", "scope": "openid"})
	st, h, _ := e.call("GET", "/v1/userinfo", nil, bearer(jwt))
	wantInvalidToken(t, "a JWT access token", st, h)

	// Spec: emulation-profiles / Unknown or expired opaque token
	st, h, _ = e.call("GET", "/v1/userinfo", nil, bearer(strings.Repeat("A", len(at))))
	wantInvalidToken(t, "a random token", st, h)
	e.setClientFault("web", "expired")
	expired := e.testToken("web", "alice", "openid")["access_token"].(string)
	st, h, _ = e.call("GET", "/v1/userinfo", nil, bearer(expired))
	wantInvalidToken(t, "an expired token", st, h)
	if out := e.introspect(expired); out["active"] != false {
		t.Errorf("introspection of an expired token: %v", out)
	}

	// Spec: emulation-profiles / Tokens forgotten on reset
	if st, raw := e.testAPI("/test/reset", apiKey, ""); st != 204 {
		t.Fatalf("reset: %d %s", st, raw)
	}
	st, h, _ = e.call("GET", "/v1/userinfo", nil, bearer(at))
	wantInvalidToken(t, "a token after reset", st, h)
}

func TestGoogleOpaqueTokenPersisted(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / Opaque token survives a restart with persisted sessions
	e, path := persistEnv(t, func(c *config.Config) {
		c.Emulate.Profile = config.ProfileGoogle
		c.Emulate.Google.Issuer = config.IssuerProvider
		withAPI(c)
	})
	at := e.testToken("web", "alice", "openid email")["access_token"].(string)
	e.crashRestart(nil)
	if st, _, out := e.call("GET", "/v1/userinfo", nil, bearer(at)); st != 200 || out["email"] != "alice@x.test" {
		t.Errorf("userinfo after a restart: %d %v", st, out)
	}
	// A sessions file written before opaque tokens were saved still loads.
	e.srv.Close()
	if err := os.WriteFile(path, []byte(`{"version": 1, "sessions": {}, "refresh": {}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	e.mustRestart(nil)
	st, h, _ := e.call("GET", "/v1/userinfo", nil, bearer(at))
	wantInvalidToken(t, "a token not in the file", st, h)
}

// digits matches a JSON string of digits.
var digits = regexp.MustCompile(`^[0-9]+$`)

func TestGoogleTokenInfo(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleBlock, nil)
	tok := e.testToken("web", "alice", "openid email")
	sub := e.claimsOf(tok, "id_token")["sub"]

	// Spec: emulation-profiles / Access token info
	st, _, out := e.getJSON("/tokeninfo?access_token=" + url.QueryEscape(tok["access_token"].(string)))
	if st != 200 || out["aud"] != "web" || out["azp"] != "web" || out["sub"] != sub || out["scope"] != "openid email" ||
		out["email"] != "alice@x.test" || out["email_verified"] != "true" {
		t.Errorf("access token info: %d %v", st, out)
	}
	for _, k := range []string{"exp", "expires_in"} {
		if v, _ := out[k].(string); !digits.MatchString(v) {
			t.Errorf("access token info %s = %#v", k, out[k])
		}
	}
	// Without the email scope there is no email, and an app-only token
	// has no sub.
	if _, _, out := e.getJSON("/tokeninfo?access_token=" + e.testToken("web", "alice", "openid")["access_token"].(string)); out["email"] != nil || out["sub"] != sub {
		t.Errorf("access token info without email: %v", out)
	}
	// Google's /token has no client credentials grant (Grants and
	// discovery as Google's), so the app-only token is stored as that
	// grant stored it.
	now := time.Now()
	cc := e.srv.issueOpaque(&opaqueGrant{ClientID: "web", Aud: "web", IssuedAt: now, Expiry: now.Add(time.Hour)})
	if st, _, out := e.getJSON("/oauth2/v3/tokeninfo?access_token=" + cc); st != 200 || out["sub"] != nil || out["azp"] != "web" {
		t.Errorf("app-only token info: %d %v", st, out)
	}

	// Spec: emulation-profiles / ID token info
	st, _, out = e.call("POST", "/oauth2/v3/tokeninfo", url.Values{"id_token": {tok["id_token"].(string)}}, nil)
	if st != 200 || out["iss"] != googleIss || out["aud"] != "web" || out["sub"] != sub || out["email_verified"] != "true" {
		t.Errorf("ID token info: %d %v", st, out)
	}
	for _, k := range []string{"iat", "exp"} {
		if v, _ := out[k].(string); !digits.MatchString(v) {
			t.Errorf("ID token info %s = %#v", k, out[k])
		}
	}
	// An access token is no ID token.
	if st, _, out := e.getJSON("/tokeninfo?id_token=" + tok["access_token"].(string)); st != 400 || out["error"] != "invalid_token" {
		t.Errorf("access token as id_token: %d %v", st, out)
	}

	// Spec: emulation-profiles / Invalid token info
	if st, _, out := e.getJSON("/tokeninfo?access_token=" + strings.Repeat("A", 43)); st != 400 || out["error"] != "invalid_token" {
		t.Errorf("unknown access token: %d %v", st, out)
	}
	for _, fault := range []string{"bad_signature", "expired"} {
		e.setClientFault("web", fault)
		id := e.testToken("web", "alice", "openid")["id_token"].(string)
		if st, _, out := e.getJSON("/tokeninfo?id_token=" + id); st != 400 || out["error"] != "invalid_token" {
			t.Errorf("ID token with %s: %d %v", fault, st, out)
		}
	}
	if st, _, out := e.getJSON("/tokeninfo"); st != 400 || out["error"] != "invalid_request" {
		t.Errorf("neither parameter: %d %v", st, out)
	}
}

// Spec: emulation-profiles / Access token info from a bearer header
func TestGoogleTokenInfoBearer(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleBlock, nil)
	tok := e.testToken("web", "alice", "openid email")
	at := tok["access_token"].(string)
	sub := e.claimsOf(tok, "id_token")["sub"]

	// As google-auth-library's getTokenInfo sends it: the header, no body.
	for _, path := range []string{"/tokeninfo", "/oauth2/v3/tokeninfo"} {
		for _, method := range []string{"GET", "POST"} {
			st, _, out := e.call(method, path, nil, bearer(at))
			if st != 200 || out["aud"] != "web" || out["sub"] != sub || out["scope"] != "openid email" || out["email_verified"] != "true" {
				t.Errorf("%s %s with a bearer header: %d %v", method, path, st, out)
			}
		}
	}
	// The header names an access token, so an ID token there is unknown.
	if st, _, out := e.call("GET", "/tokeninfo", nil, bearer(tok["id_token"].(string))); st != 400 || out["error"] != "invalid_token" {
		t.Errorf("ID token in the header: %d %v", st, out)
	}
	// A parameter wins over the header.
	if st, _, out := e.call("GET", "/tokeninfo?access_token="+strings.Repeat("A", 43), nil, bearer(at)); st != 400 || out["error"] != "invalid_token" {
		t.Errorf("parameter and header: %d %v", st, out)
	}
}

// refreshWith redeems a refresh token as web.
func (e *env) refreshWith(rt string) (int, map[string]any) {
	e.t.Helper()
	return e.tokenAt("/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "web", "web-secret")
}

func TestGoogleRevoke(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleBlock, nil)

	// Spec: emulation-profiles / Revoke an access token by query parameter
	tok := e.testToken("web", "alice", "openid offline_access")
	at, rt := tok["access_token"].(string), tok["refresh_token"].(string)
	if st, _, out := e.call("POST", "/revoke?token="+url.QueryEscape(at), nil, nil); st != 200 {
		t.Errorf("revoke by query: %d %v", st, out)
	}
	st, h, _ := e.call("GET", "/v1/userinfo", nil, bearer(at))
	wantInvalidToken(t, "userinfo after revocation", st, h)
	if st, out := e.refreshWith(rt); st != 400 || out["error"] != "invalid_grant" {
		t.Errorf("refresh after revoking the access token: %d %v", st, out)
	}

	// Spec: emulation-profiles / Revoke a refresh token by form
	tok = e.testToken("web", "alice", "openid offline_access")
	at, rt = tok["access_token"].(string), tok["refresh_token"].(string)
	if st, _, out := e.call("POST", "/o/oauth2/revoke", url.Values{"token": {rt}}, nil); st != 200 {
		t.Errorf("revoke by form: %d %v", st, out)
	}
	if st, out := e.refreshWith(rt); st != 400 || out["error"] != "invalid_grant" {
		t.Errorf("refresh after revocation: %d %v", st, out)
	}
	st, h, _ = e.call("GET", "/v1/userinfo", nil, bearer(at))
	wantInvalidToken(t, "the access token of a revoked refresh token", st, h)
	// The legacy endpoint also takes GET.
	at = e.testToken("web", "alice", "openid")["access_token"].(string)
	if st, _, out := e.call("GET", "/o/oauth2/revoke?token="+at, nil, nil); st != 200 {
		t.Errorf("GET revoke: %d %v", st, out)
	}
	st, h, _ = e.call("GET", "/v1/userinfo", nil, bearer(at))
	wantInvalidToken(t, "userinfo after GET revocation", st, h)

	// Spec: emulation-profiles / Unknown token
	for _, p := range []string{"/revoke", "/o/oauth2/revoke"} {
		if st, _, out := e.call("POST", p, url.Values{"token": {"unknown"}}, nil); st != 400 || out["error"] != "invalid_token" {
			t.Errorf("%s with an unknown token: %d %v", p, st, out)
		}
	}
	// With client credentials, /revoke is RFC 7009's.
	if st, _, out := e.call("POST", "/revoke", url.Values{"token": {"unknown"}}, basic("web", "web-secret")); st != 200 {
		t.Errorf("authenticated revoke of an unknown token: %d %v", st, out)
	}
	if st, _, out := e.call("POST", "/revoke", url.Values{"token": {"unknown"}, "client_id": {"web"}}, nil); st != 401 {
		t.Errorf("revoke with a client_id and no secret: %d %v", st, out)
	}

	// Spec: emulation-profiles / Revocation needs client authentication without the profile
	n := newEnvCfg(t, withAPI)
	rt = n.testToken("web", "alice", "openid offline_access")["refresh_token"].(string)
	if st, _, out := n.call("POST", "/revoke", url.Values{"token": {rt}}, nil); st != 401 {
		t.Errorf("revoke without authentication and profile: %d %v", st, out)
	}
	if st, out := n.refreshWith(rt); st != 200 {
		t.Errorf("refresh token after the refused revocation: %d %v", st, out)
	}
}

func TestGoogleRefresh(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleBlock, nil)

	// Spec: emulation-profiles / Offline access
	tok := e.googleFlow("alice", "alice-pass", googleQuery("openid email", "access_type", "offline"))
	rt, _ := tok["refresh_token"].(string)
	if rt == "" {
		t.Fatalf("no refresh token with access_type=offline: %v", tok)
	}
	sub := e.claimsOf(tok, "id_token")["sub"]
	for i := range 2 {
		st, out := e.refreshWith(rt)
		if st != 200 || out["access_token"] == nil || out["refresh_token"] != nil {
			t.Fatalf("refresh %d: %d %v", i+1, st, out)
		}
		if id := e.claimsOf(out, "id_token"); id["sub"] != sub {
			t.Errorf("refresh %d ID token: %v", i+1, id)
		}
	}

	// Spec: emulation-profiles / Online access
	for _, kv := range [][]string{nil, {"access_type", "online"}, {"scope", "openid offline_access"}} {
		if tok := e.googleFlow("alice", "alice-pass", googleQuery("openid", kv...)); tok["refresh_token"] != nil {
			t.Errorf("refresh token with %v: %v", kv, tok)
		}
	}

	// Spec: emulation-profiles / Invalid access type
	b := e.browser()
	res, _ := b.get("/o/oauth2/v2/auth?" + googleQuery("openid", "access_type", "always").Encode())
	if cb := callbackParams(t, res); cb.Get("error") != "invalid_request" || !strings.Contains(cb.Get("error_description"), "access_type") {
		t.Errorf("access_type=always: %v", cb)
	}
	st, _, out := e.call("POST", "/par", googleQuery("openid", "access_type", "always"), basic("web", "web-secret"))
	if st != 400 || out["error"] != "invalid_request" {
		t.Errorf("pushed access_type=always: %d %v", st, out)
	}
	// A pushed request keeps access_type.
	st, _, out = e.call("POST", "/par", googleQuery("openid", "access_type", "offline"), basic("web", "web-secret"))
	if st != 201 {
		t.Fatalf("par: %d %v", st, out)
	}
	cb := e.googleAuthorize("/o/oauth2/v2/auth", "alice", "alice-pass", url.Values{"client_id": {"web"}, "request_uri": {out["request_uri"].(string)}})
	if _, tok := e.tokenAt("/token", url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")}, "redirect_uri": {"http://app.test/cb"}},
		"web", "web-secret"); tok["refresh_token"] == nil {
		t.Errorf("pushed offline request: %v", tok)
	}

	// Spec: emulation-profiles / Google parameters accepted
	tok = e.googleFlow("alice", "alice-pass", googleQuery("openid email", "include_granted_scopes", "true", "hd", "example.com"))
	if tok["scope"] != "openid email" {
		t.Errorf("scope with Google's parameters: %v", tok)
	}
}

func TestGoogleFaults(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleBlock, nil)
	idAndInfo := func(scope string) (id, info map[string]any, tok map[string]any) {
		t.Helper()
		tok = e.googleFlow("alice", "alice-pass", googleQuery(scope))
		_, _, info = e.call("GET", "/v1/userinfo", nil, bearer(tok["access_token"].(string)))
		return e.claimsOf(tok, "id_token"), info, tok
	}

	// Spec: emulation-profiles / Wrong hosted domain
	e.setClientFault("web", "google_wrong_hd")
	id, info, tok := idAndInfo("openid email")
	if id["hd"] != "wrong-hd.example" || info["hd"] != "wrong-hd.example" || !e.verifiesAt("/oauth2/v3/certs", tok["id_token"].(string)) {
		t.Errorf("wrong hd: ID token %v, userinfo %v", id["hd"], info["hd"])
	}

	// Spec: emulation-profiles / Unverified email
	e.setClientFault("web", "google_email_unverified")
	id, info, tok = idAndInfo("openid email")
	_, _, ti := e.getJSON("/tokeninfo?access_token=" + tok["access_token"].(string))
	if id["email_verified"] != false || info["email_verified"] != false || ti["email_verified"] != "false" {
		t.Errorf("unverified email: ID token %v, userinfo %v, tokeninfo %v", id["email_verified"], info["email_verified"], ti["email_verified"])
	}

	// Spec: emulation-profiles / Issuer without scheme
	e.setClientFault("web", "google_issuer_without_scheme")
	id, _, tok = idAndInfo("openid")
	if id["iss"] != "accounts.google.com" {
		t.Errorf("issuer without scheme: %v", id["iss"])
	}
	// tokeninfo accepts both forms, as Google issues both.
	if st, _, out := e.getJSON("/tokeninfo?id_token=" + tok["id_token"].(string)); st != 200 || out["iss"] != "accounts.google.com" {
		t.Errorf("tokeninfo of a scheme-less token: %d %v", st, out)
	}
	l := newGoogle(t, googleWith(`"issuer": "local"`), nil)
	l.setClientFault("web", "google_issuer_without_scheme")
	if iss := l.claimsOf(l.testToken("web", "alice", "openid"), "id_token")["iss"]; iss != strings.TrimPrefix(l.ts.URL, "http://") {
		t.Errorf("issuer without scheme under local: %v", iss)
	}

	// Spec: emulation-profiles / No refresh token
	e.setClientFault("web", "google_no_refresh_token")
	if tok := e.googleFlow("alice", "alice-pass", googleQuery("openid", "access_type", "offline")); tok["refresh_token"] != nil {
		t.Errorf("refresh token under google_no_refresh_token: %v", tok)
	}

	// The built-in faults keep working under the profile.
	e.setClientFault("web", "expired")
	tok = e.testToken("web", "alice", "openid")
	if exp, _ := decodeClaims(t, tok["id_token"].(string))["exp"].(float64); int64(exp) >= time.Now().Unix() {
		t.Errorf("expired: exp %v", exp)
	}
	e.setClientFault("web", "bad_signature")
	if tok = e.testToken("web", "alice", "openid"); e.verifiesAt("/oauth2/v3/certs", tok["id_token"].(string)) {
		t.Error("bad_signature: the ID token verifies")
	}
	e.setClientFault("web", "wrong_nonce")
	if n := e.claimsOf(e.googleFlow("alice", "alice-pass", googleQuery("openid")), "id_token")["nonce"]; n != "wrong-n" {
		t.Errorf("wrong_nonce: nonce %v", n)
	}
	e.setClientFault("web", "wrong_hash")
	tok = e.testToken("web", "alice", "openid")
	if h := e.claimsOf(tok, "id_token")["at_hash"]; h == halfHash(tok["access_token"].(string)) {
		t.Error("wrong_hash: at_hash matches the opaque token")
	}

	// Spec: emulation-profiles / Google fault without the profile
	for _, n := range []*env{newEnv(t), newEnvJSON(t, firebaseBlock, nil)} {
		a, csrf := n.signIn("admin", "admin-pass")
		res, body := a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"},
			"post_logout_redirect_uris": {"http://app.test/"}, "mfa": {"optional"}, "fault": {"google_wrong_hd"}})
		if res.StatusCode != 400 || !strings.Contains(body, "google_wrong_hd") || !strings.Contains(body, "google") {
			t.Errorf("admin form with google_wrong_hd: %d", res.StatusCode)
		}
		if c, _ := n.srv.store.Client("web"); c.Fault != "" {
			t.Errorf("client saved with fault %q", c.Fault)
		}
	}
	// The client page offers the faults under the profile only.
	if _, page := e.browserSignedIn("admin", "admin-pass").get("/admin/clients/spa"); !strings.Contains(page, `value="google_wrong_hd"`) {
		t.Error("client page under the profile does not offer google_wrong_hd")
	}
	if _, page := newEnv(t).browserSignedIn("admin", "admin-pass").get("/admin/clients/spa"); strings.Contains(page, "google_") {
		t.Error("client page without the profile offers a Google fault")
	}
}

func TestGoogleOverview(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleBlock, nil)

	// Spec: emulation-profiles / Overview rows (Google)
	_, body := e.browserSignedIn("admin", "admin-pass").get("/admin")
	if m := instanceRow.FindStringSubmatch(body); m == nil || strings.TrimSpace(m[1]) != "Google" {
		t.Errorf("Instance card row: %v", m)
	}
	for _, want := range []string{"<code>" + googleIss + "</code>", "<code>" + e.ts.URL + "/tokeninfo</code>",
		"<code>" + e.ts.URL + "/.well-known/openid-configuration</code>", "<code>" + e.ts.URL + "/oauth2/v3/certs</code>",
		"<code>" + e.ts.URL + "/oauth2/v1/certs</code>"} {
		if !strings.Contains(body, want) {
			t.Errorf("overview under the Google profile lacks %s", want)
		}
	}
	if strings.Contains(body, "<img") || strings.Contains(body, "<svg class=\"logo") {
		t.Error("overview shows an image for the profile")
	}

	// Spec: emulation-profiles / Not an administrator (Google)
	res, body := e.browserSignedIn("alice", "alice-pass").get("/admin")
	if res.StatusCode != 403 || strings.Contains(body, "Google") || strings.Contains(body, "Emulation profile") {
		t.Errorf("/admin for a user: %d, names the profile: %v", res.StatusCode, strings.Contains(body, "Google"))
	}
}
