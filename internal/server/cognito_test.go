package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
)

// Amazon Cognito compatibility (openspec change emulate-cognito).

const pool = "us-east-1_Example1"

// cognitoBlock chooses the Cognito profile with pool.
const cognitoBlock = `"emulate": {"profile": "cognito", "cognito": {"user_pool_id": "` + pool + `"}},`

// newCognito is a server with the Cognito profile and the test API.
func newCognito(t *testing.T, mutate func(*config.Config)) *env {
	t.Helper()
	return newEnvJSON(t, cognitoBlock, func(c *config.Config) {
		withAPI(c)
		if mutate != nil {
			mutate(c)
		}
	})
}

func TestCognitoIssuer(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / Issuer with Cognito's host
	const host = "https://cognito-idp.us-east-1.amazonaws.com"
	e := newCognito(t, func(c *config.Config) { c.Issuer = host })
	tok := e.apiTestToken("web", "alice", "openid")
	for _, k := range []string{"id_token", "access_token"} {
		if iss := e.idClaims(tok[k].(string))["iss"]; iss != host+"/"+pool {
			t.Errorf("%s iss %v", k, iss)
		}
	}

	// Spec: emulation-profiles / Token with the plain issuer refused (Cognito)
	e = newCognito(t, nil)
	now := time.Now()
	plain, err := e.srv.keys().set.SignAlg(jose.RS256, map[string]any{"iss": e.ts.URL, "sub": e.user("alice").ID, "client_id": "web", "token_use": "access",
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix(), "scope": "openid"}, "at+jwt")
	if err != nil {
		t.Fatal(err)
	}
	st, h, _ := e.call("GET", "/oauth2/userInfo", nil, bearer(plain))
	if st != 401 || !strings.Contains(h.Get("WWW-Authenticate"), "invalid_token") {
		t.Errorf("plain issuer at /oauth2/userInfo: %d %v", st, h.Get("WWW-Authenticate"))
	}

	// Spec: emulation-profiles / SAML entity ID unchanged (Cognito)
	if _, body := e.browser().get("/saml/metadata"); !strings.Contains(body, `entityID="`+e.ts.URL+`"`) {
		t.Error("SAML entity ID is not the configured issuer under the Cognito profile")
	}
}

func TestCognitoDiscovery(t *testing.T) {
	t.Parallel()
	e := newCognito(t, nil)
	iss := e.ts.URL

	// Spec: emulation-profiles / Pool discovery
	d := e.discovery("/" + pool + "/.well-known/openid-configuration")
	for k, want := range map[string]string{
		"issuer": iss + "/" + pool, "authorization_endpoint": iss + "/oauth2/authorize", "token_endpoint": iss + "/oauth2/token",
		"userinfo_endpoint": iss + "/oauth2/userInfo", "revocation_endpoint": iss + "/oauth2/revoke",
		"jwks_uri": iss + "/" + pool + "/.well-known/jwks.json",
	} {
		if d[k] != want {
			t.Errorf("pool discovery %s = %v, want %s", k, d[k], want)
		}
	}
	if _, ok := d["end_session_endpoint"]; ok {
		t.Errorf("pool discovery lists end_session_endpoint %v", d["end_session_endpoint"])
	}

	// Spec: emulation-profiles / Key set at the pool path
	_, poolKeys := e.browser().get("/" + pool + "/.well-known/jwks.json")
	_, rootKeys := e.browser().get("/jwks")
	if poolKeys != rootKeys || !strings.Contains(poolKeys, `"keys"`) {
		t.Errorf("pool key set differs from /jwks:\n%s\n%s", poolKeys, rootKeys)
	}
	_, tok := e.codeFlow("/oauth2/authorize", "/oauth2/token", "openid")
	if !e.verifiesWithJWKS(tok["id_token"].(string)) {
		t.Error("ID token does not verify with the pool key set")
	}

	// Spec: emulation-profiles / Other pool ID
	for _, p := range []string{"/us-east-1_Other/.well-known/openid-configuration", "/us-east-1_Other/.well-known/jwks.json"} {
		if res, _ := e.browser().get(p); res.StatusCode != 404 {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}

	// Spec: emulation-profiles / Without the profile (Cognito)
	n := newEnvJSON(t, `"emulate": {"profile": "none", "cognito": {"user_pool_id": "`+pool+`"}},`, nil)
	for _, p := range []string{"/" + pool + "/.well-known/openid-configuration", "/oauth2/authorize", "/oauth2/userInfo"} {
		if res, _ := n.browser().get(p); res.StatusCode != 404 {
			t.Errorf("%s without the profile: %d", p, res.StatusCode)
		}
	}
}

func TestCognitoManagedLogin(t *testing.T) {
	t.Parallel()
	e := newCognito(t, nil)

	// Spec: emulation-profiles / Code flow through the managed-login endpoints
	_, tok := e.codeFlow("/oauth2/authorize", "/oauth2/token", "openid email")
	for _, k := range []string{"id_token", "access_token", "refresh_token"} {
		if tok[k] == nil {
			t.Errorf("token response lacks %s: %v", k, tok)
		}
	}
	if st, _, out := e.call("GET", "/oauth2/userInfo", nil, bearer(tok["access_token"].(string))); st != 200 {
		t.Errorf("/oauth2/userInfo: %d %v", st, out)
	}

	// Spec: emulation-profiles / Look-alike paths (Cognito)
	for _, p := range []string{"/oauth2/authorize/extra", "/oauth2/userinfo/x", "/static/oauth2/token"} {
		if res, _ := e.browser().get(p); res.StatusCode != 404 {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
	res, err := http.Post(e.ts.URL+"/oauth2/token/extra", "application/x-www-form-urlencoded", nil)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Errorf("token look-alike: %d", res.StatusCode)
	}

	// Spec: emulation-profiles / Own paths unchanged (Cognito)
	if res, _ := e.browser().get("/login"); res.StatusCode != 200 {
		t.Errorf("/login: %d", res.StatusCode)
	}
	_, own := e.codeFlow("/authorize", "/token", "openid")
	if st, _ := e.userinfo(own["access_token"].(string)); st != 200 {
		t.Errorf("/userinfo: %d", st)
	}
	d := e.discovery("/.well-known/openid-configuration")
	if d["authorization_endpoint"] != e.ts.URL+"/authorize" || d["token_endpoint"] != e.ts.URL+"/token" {
		t.Errorf("root discovery: %v %v", d["authorization_endpoint"], d["token_endpoint"])
	}
}

// cognitoFlow signs user in to web through /oauth2/authorize in a new
// browser and redeems the code at /oauth2/token.
func (e *env) cognitoFlow(user, pass, scope string) map[string]any {
	e.t.Helper()
	b := e.browser()
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"},
		"scope": {scope}, "state": {"s"}, "nonce": {"n"}}
	_, body := b.follow(b.get("/oauth2/authorize?" + q.Encode()))
	res, _ := b.follow(b.password(body, user, pass))
	cb := callbackParams(e.t, res)
	st, tok := e.tokenAt("/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")},
		"redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		e.t.Fatalf("token for %s: %d %v", user, st, tok)
	}
	return tok
}

// cognitoUserinfo calls /oauth2/userInfo with a bearer token.
func (e *env) cognitoUserinfo(tok string) (int, http.Header, map[string]any) {
	e.t.Helper()
	return e.call("GET", "/oauth2/userInfo", nil, bearer(tok))
}

// claimsOf returns a token's claims, verified with the server's keys.
func (e *env) claimsOf(tok map[string]any, k string) map[string]any {
	e.t.Helper()
	s, _ := tok[k].(string)
	if s == "" {
		e.t.Fatalf("no %s in %v", k, tok)
	}
	return e.idClaims(s)
}

func TestCognitoSubjectFunction(t *testing.T) {
	t.Parallel()
	const iss = "http://idp.test/" + pool
	if got := cognitoSubject(iss, "A1B2C3D4-5678-90AB-CDEF-1234567890AB"); got != "a1b2c3d4-5678-90ab-cdef-1234567890ab" {
		t.Errorf("UUID ID: %s", got)
	}
	a := cognitoSubject(iss, "alice")
	if !isGUID(a) || a != cognitoSubject(iss, "alice") || a == cognitoSubject("http://idp.test/us-east-1_Other", "alice") || a == cognitoSubject(iss, "bob") {
		t.Errorf("derived subject %s not a stable UUID per pool and user", a)
	}
	// RFC 9562's URL namespace, then the user ID in the pool's namespace.
	if want := nameUUID(nameUUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8", iss), "alice"); a != want {
		t.Errorf("derived subject %s, want %s", a, want)
	}
}

func TestCognitoSubject(t *testing.T) {
	t.Parallel()
	const upper = "A1B2C3D4-5678-90AB-CDEF-1234567890AB"
	dir := t.TempDir() + "/data"
	e := newCognito(t, func(c *config.Config) {
		c.InMemory, c.DataDir = false, dir
		c.Users = append(c.Users, config.UserSeed{Username: "carol", Password: "carol-pass", ID: upper})
	})

	// Spec: emulation-profiles / UUID user ID kept
	tok := e.cognitoFlow("carol", "carol-pass", "openid")
	for _, k := range []string{"id_token", "access_token"} {
		if sub := e.claimsOf(tok, k)["sub"]; sub != strings.ToLower(upper) {
			t.Errorf("%s sub %v", k, sub)
		}
	}

	// Spec: emulation-profiles / Derived UUID
	first := e.cognitoFlow("alice", "alice-pass", "openid")
	sub := e.claimsOf(first, "id_token")["sub"]
	if s, _ := sub.(string); !isGUID(s) || s == "alice" || s == e.user("alice").ID {
		t.Fatalf("alice's sub %v", sub)
	}
	e.mustRestart(nil)
	second := e.cognitoFlow("alice", "alice-pass", "openid")
	if again := e.claimsOf(second, "id_token")["sub"]; again != sub {
		t.Fatalf("sub after a restart %v, before %v", again, sub)
	}
	for _, tok := range []map[string]any{first, second} {
		if st, _, info := e.cognitoUserinfo(tok["access_token"].(string)); st != 200 || info["sub"] != sub || info["username"] != "alice" {
			t.Errorf("userinfo: %d %v", st, info)
		}
	}

	// Spec: emulation-profiles / Subject of a deleted user
	if err := e.srv.store.DeleteUser(e.user("carol").ID); err != nil {
		t.Fatal(err)
	}
	if st, h, _ := e.cognitoUserinfo(tok["access_token"].(string)); st != 401 || !strings.Contains(h.Get("WWW-Authenticate"), "invalid_token") {
		t.Errorf("userinfo for a deleted user: %d %v", st, h.Get("WWW-Authenticate"))
	}
}

// withCognitoApps adds worker (confidential, for client credentials),
// orders (an API with read and write, which may exchange tokens) and stock
// (an API with read), and gives alice the groups.
func withCognitoApps(groups ...string) func(*config.Config) {
	return func(c *config.Config) {
		c.Users[0].Groups = groups
		c.Users[1].MFA, c.Users[1].TOTPSecret = "optional", "" // bob signs in with a password only
		c.Clients = append(c.Clients,
			config.ClientSeed{ClientID: "worker", ClientSecret: "worker-secret", RedirectURIs: []string{"http://worker.test/cb"}},
			config.ClientSeed{ClientID: "orders", ClientSecret: "orders-secret", RedirectURIs: []string{"http://orders.test/cb"},
				APIScopes: []string{"read", "write"}, TokenExchange: true},
			config.ClientSeed{ClientID: "stock", ClientSecret: "stock-secret", RedirectURIs: []string{"http://stock.test/cb"},
				APIScopes: []string{"read"}},
		)
	}
}

var uuidForm = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// wantUUIDs fails unless each named claim is a UUID.
func wantUUIDs(t *testing.T, what string, c map[string]any, names ...string) {
	t.Helper()
	for _, n := range names {
		if s, _ := c[n].(string); !uuidForm.MatchString(s) {
			t.Errorf("%s: %s %v is not a UUID", what, n, c[n])
		}
	}
}

func TestCognitoAccessTokenClaims(t *testing.T) {
	t.Parallel()
	e := newCognito(t, withCognitoApps("admins"))

	// Spec: emulation-profiles / Access token claims
	tok := e.cognitoFlow("alice", "alice-pass", "openid email")
	at, id := e.claimsOf(tok, "access_token"), e.claimsOf(tok, "id_token")
	for k, want := range map[string]string{"client_id": "web", "token_use": "access", "username": "alice", "scope": "openid email", "version": "2"} {
		if fmt.Sprint(at[k]) != want {
			t.Errorf("access token %s = %v, want %v", k, at[k], want)
		}
	}
	if g, _ := json.Marshal(at["cognito:groups"]); string(g) != `["admins"]` {
		t.Errorf("access token cognito:groups %s", g)
	}
	if _, ok := at["aud"]; ok {
		t.Errorf("access token has aud %v", at["aud"])
	}
	if at["auth_time"] == nil {
		t.Error("access token has no auth_time")
	}
	wantUUIDs(t, "access token", at, "origin_jti", "event_id", "jti")
	if at["origin_jti"] != id["origin_jti"] || at["event_id"] != id["event_id"] {
		t.Errorf("lineage differs: access %v %v, ID %v %v", at["origin_jti"], at["event_id"], id["origin_jti"], id["event_id"])
	}

	// Spec: emulation-profiles / ID token at userinfo
	if st, h, _ := e.cognitoUserinfo(tok["id_token"].(string)); st != 401 || !strings.Contains(h.Get("WWW-Authenticate"), "invalid_token") {
		t.Errorf("ID token at userinfo: %d %v", st, h.Get("WWW-Authenticate"))
	}
}

func TestCognitoClientCredentials(t *testing.T) {
	t.Parallel()
	e := newCognito(t, withCognitoApps())

	// Spec: emulation-profiles / Client credentials token
	st, tok := e.tokenAt("/oauth2/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"orders/read"}}, "worker", "worker-secret")
	if st != 200 {
		t.Fatalf("client credentials: %d %v", st, tok)
	}
	at := e.claimsOf(tok, "access_token")
	for k, want := range map[string]string{"sub": "worker", "client_id": "worker", "token_use": "access", "scope": "orders/read", "version": "2"} {
		if fmt.Sprint(at[k]) != want {
			t.Errorf("app-only token %s = %v, want %v", k, at[k], want)
		}
	}
	for _, k := range []string{"aud", "username", "cognito:groups", "origin_jti"} {
		if _, ok := at[k]; ok {
			t.Errorf("app-only token has %s %v", k, at[k])
		}
	}
	if tok["id_token"] != nil || tok["refresh_token"] != nil {
		t.Errorf("client credentials response: %v", tok)
	}

	// Spec: emulation-profiles / Public client refused
	st, out := e.tokenAt("/oauth2/token", url.Values{"grant_type": {"client_credentials"}, "client_id": {"spa"}}, "", "")
	if st != 400 || out["error"] != "unauthorized_client" {
		t.Errorf("public client: %d %v", st, out)
	}
}

func TestCognitoIDTokenClaims(t *testing.T) {
	t.Parallel()
	e := newCognito(t, func(c *config.Config) {
		withCognitoApps("admins", "beta")(c)
		c.Users[0].Claims = map[string]any{"token_use": "access", "cognito:username": "mallory", "custom:level": 3}
	})

	// Spec: emulation-profiles / ID token claims (Cognito)
	tok := e.cognitoFlow("alice", "alice-pass", "openid")
	id := e.claimsOf(tok, "id_token")
	if id["aud"] != "web" || id["cognito:username"] != "alice" {
		t.Errorf("ID token aud %v, cognito:username %v", id["aud"], id["cognito:username"])
	}
	if g, _ := json.Marshal(id["cognito:groups"]); string(g) != `["admins","beta"]` {
		t.Errorf("ID token cognito:groups %s", g)
	}
	wantUUIDs(t, "ID token", id, "origin_jti", "event_id", "jti")
	// A custom: attribute is a string, as Cognito writes it.
	if id["custom:level"] != "3" {
		t.Errorf("custom:level %#v", id["custom:level"])
	}

	// Spec: emulation-profiles / Custom claim does not override (Cognito)
	if id["token_use"] != "id" || id["cognito:username"] != "alice" {
		t.Errorf("custom claims override: token_use %v, cognito:username %v", id["token_use"], id["cognito:username"])
	}

	// Spec: emulation-profiles / User without groups
	if bob := e.claimsOf(e.cognitoFlow("bob", "bob-pass", "openid"), "id_token"); bob["cognito:groups"] != nil {
		t.Errorf("bob's cognito:groups %v", bob["cognito:groups"])
	}

	// Spec: emulation-profiles / Lineage kept through refresh
	st, again := e.tokenAt("/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}}, "web", "web-secret")
	if st != 200 {
		t.Fatalf("refresh: %d %v", st, again)
	}
	next := e.claimsOf(again, "id_token")
	if next["origin_jti"] != id["origin_jti"] || next["event_id"] != id["event_id"] || next["jti"] == id["jti"] {
		t.Errorf("after refresh: origin_jti %v/%v, event_id %v/%v, jti %v/%v",
			next["origin_jti"], id["origin_jti"], next["event_id"], id["event_id"], next["jti"], id["jti"])
	}
}

func TestCognitoUserinfo(t *testing.T) {
	t.Parallel()
	e := newCognito(t, nil)

	// Spec: emulation-profiles / Userinfo shape
	tok := e.cognitoFlow("alice", "alice-pass", "openid email")
	st, _, info := e.cognitoUserinfo(tok["access_token"].(string))
	if st != 200 || info["username"] != "alice" || info["email"] != "alice@x.test" || info["email_verified"] != "true" {
		t.Errorf("userinfo: %d %#v", st, info)
	}

	// Spec: emulation-profiles / No bearer token
	if st, _, _ := e.call("GET", "/oauth2/userInfo", nil, nil); st != 401 {
		t.Errorf("userinfo without a token: %d", st)
	}
}

func TestCognitoScopes(t *testing.T) {
	t.Parallel()
	e := newCognito(t, withCognitoApps())

	// Spec: emulation-profiles / openid alone gives every attribute
	id := e.claimsOf(e.cognitoFlow("alice", "alice-pass", "openid"), "id_token")
	if id["email"] != "alice@x.test" || id["email_verified"] != true || id["name"] != "Alice" {
		t.Errorf("openid alone: email %v, email_verified %v, name %v", id["email"], id["email_verified"], id["name"])
	}
	tok := e.cognitoFlow("alice", "alice-pass", "openid")
	if st, _, info := e.cognitoUserinfo(tok["access_token"].(string)); st != 200 || info["email"] != "alice@x.test" || info["name"] != "Alice" {
		t.Errorf("userinfo with openid alone: %d %v", st, info)
	}

	// Spec: emulation-profiles / Narrower scopes
	id = e.claimsOf(e.cognitoFlow("alice", "alice-pass", "openid email"), "id_token")
	if id["email"] != "alice@x.test" || id["name"] != nil {
		t.Errorf("openid email: email %v, name %v", id["email"], id["name"])
	}

	// Spec: emulation-profiles / Resource-server scopes next to OIDC scopes
	const scope = "openid email aws.cognito.signin.user.admin orders/read"
	tok = e.cognitoFlow("alice", "alice-pass", scope)
	at := e.claimsOf(tok, "access_token")
	if at["scope"] != scope || at["client_id"] != "web" || at["aud"] != nil || tok["id_token"] == nil {
		t.Errorf("resource-server scopes: scope %v, client_id %v, aud %v, ID token %v", at["scope"], at["client_id"], at["aud"], tok["id_token"] != nil)
	}
	// phone is a scope of its own too.
	e.cognitoFlow("alice", "alice-pass", "openid phone orders/read")

	// Spec: emulation-profiles / Unknown API scope
	b, _ := e.signIn("alice", "alice-pass")
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid orders/delete"}}
	res, _ := b.get("/oauth2/authorize?" + q.Encode())
	if cb := callbackParams(t, res); cb.Get("error") != "invalid_scope" {
		t.Errorf("unknown API scope: %v", cb)
	}
}

func TestCognitoTokenExchange(t *testing.T) {
	t.Parallel()
	e := newCognito(t, withCognitoApps())
	// At IdPify's own /token: Cognito's /oauth2/token has no on-behalf-of
	// grant (Grants and discovery as Cognito's).
	exchange := func(subject string) (int, map[string]any) {
		return e.tokenAt("/token", url.Values{"grant_type": {jwtBearerGrantType}, "requested_token_use": {"on_behalf_of"},
			"assertion": {subject}, "scope": {"stock/read"}}, "orders", "orders-secret")
	}

	// Spec: emulation-profiles / On-behalf-of under the profile
	subject := e.cognitoFlow("alice", "alice-pass", "orders/read")["access_token"].(string)
	st, out := exchange(subject)
	if st != 200 {
		t.Fatalf("on-behalf-of: %d %v", st, out)
	}
	at := e.claimsOf(out, "access_token")
	if at["client_id"] != "orders" || at["scope"] != "stock/read" || at["username"] != "alice" || at["aud"] != nil {
		t.Errorf("exchanged token: %v", at)
	}

	// Spec: emulation-profiles / Subject token for another API
	other := e.cognitoFlow("alice", "alice-pass", "stock/read")["access_token"].(string)
	if st, out := exchange(other); st != 400 || out["error"] != "invalid_grant" {
		t.Errorf("subject token for another API: %d %v", st, out)
	}
	// A subject token that names no API has no addressee either.
	plain := e.cognitoFlow("alice", "alice-pass", "openid")["access_token"].(string)
	if st, out := exchange(plain); st != 400 || out["error"] != "invalid_grant" {
		t.Errorf("subject token for no API: %d %v", st, out)
	}
}

func TestCognitoRefreshNoRotation(t *testing.T) {
	t.Parallel()
	e := newCognito(t, func(c *config.Config) {
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "other", ClientSecret: "other-secret", RedirectURIs: []string{"http://other.test/cb"}})
	})
	r := e.cognitoFlow("alice", "alice-pass", "openid")["refresh_token"].(string)
	refresh := func(client, secret string) (int, map[string]any) {
		return e.tokenAt("/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {r}}, client, secret)
	}

	// Spec: emulation-profiles / Refresh token of another client
	// (first, so a refusal is shown not to use the token up)
	if st, out := refresh("other", "other-secret"); st != 400 || out["error"] != "invalid_grant" {
		t.Errorf("refresh token of another client: %d %v", st, out)
	}

	// Spec: emulation-profiles / Refresh twice with one token
	for i := range 2 {
		st, out := refresh("web", "web-secret")
		if st != 200 || out["id_token"] == nil || out["access_token"] == nil || out["refresh_token"] != nil {
			t.Fatalf("refresh %d: %d %v", i+1, st, out)
		}
	}
}

func TestCognitoRevoke(t *testing.T) {
	t.Parallel()
	e := newCognito(t, nil)
	revoke := func(tok string, prep func(*http.Request)) (int, http.Header, map[string]any) {
		return e.call("POST", "/oauth2/revoke", url.Values{"token": {tok}}, prep)
	}
	tok := e.cognitoFlow("alice", "alice-pass", "openid")

	// Spec: emulation-profiles / Access token at the revocation endpoint
	for _, k := range []string{"access_token", "id_token"} {
		if st, _, out := revoke(tok[k].(string), basic("web", "web-secret")); st != 400 || out["error"] != "unsupported_token_type" {
			t.Errorf("%s at /oauth2/revoke: %d %v", k, st, out)
		}
	}
	// The root endpoint keeps RFC 7009's answer.
	if st, _, _ := e.call("POST", "/revoke", url.Values{"token": {tok["access_token"].(string)}}, basic("web", "web-secret")); st != 200 {
		t.Errorf("access token at /revoke: %d", st)
	}

	// Spec: emulation-profiles / Wrong client secret
	if st, _, out := revoke(tok["refresh_token"].(string), basic("web", "wrong")); st != 401 || out["error"] != "invalid_client" {
		t.Errorf("wrong secret: %d %v", st, out)
	}

	// Spec: emulation-profiles / Revoke a refresh token
	req, _ := http.NewRequest("POST", e.ts.URL+"/oauth2/revoke", strings.NewReader(url.Values{"token": {tok["refresh_token"].(string)}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("web", "web-secret")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || len(body) != 0 {
		t.Errorf("revocation: %d %q", res.StatusCode, body)
	}
	st, out := e.tokenAt("/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}}, "web", "web-secret")
	if st != 400 || out["error"] != "invalid_grant" {
		t.Errorf("refresh after revocation: %d %v", st, out)
	}
	// An unknown or already revoked token is 200.
	if st, _, _ := revoke(tok["refresh_token"].(string), basic("web", "web-secret")); st != 200 {
		t.Errorf("revoked token again: %d", st)
	}
}

func TestCognitoLogout(t *testing.T) {
	t.Parallel()
	e := newCognito(t, nil)
	signedIn := func() *browser {
		b, _ := e.signIn("alice", "alice-pass")
		return b
	}

	// Spec: emulation-profiles / Sign out to a sign-out URL
	b := signedIn()
	res, _ := b.signOut("/logout?" + url.Values{"client_id": {"web"}, "logout_uri": {"http://app.test/"}, "state": {"s1"}}.Encode())
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "http://app.test/" {
		t.Errorf("logout_uri: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if b.signedIn() {
		t.Error("still signed in after a logout to logout_uri")
	}

	// Spec: emulation-profiles / Sign out and sign in again
	b = signedIn()
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid"}, "state": {"s2"}}
	res, _ = b.signOut("/logout?" + q.Encode())
	loc, _ := url.Parse(res.Header.Get("Location"))
	if res.StatusCode != http.StatusSeeOther || loc == nil || loc.Path != "/oauth2/authorize" {
		t.Fatalf("redirect_uri: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	for k := range q {
		if loc.Query().Get(k) != q.Get(k) {
			t.Errorf("sign-in again: %s %q, want %q", k, loc.Query().Get(k), q.Get(k))
		}
	}
	if b.signedIn() {
		t.Error("still signed in after a logout with redirect_uri")
	}
	if _, body := b.follow(res, ""); !reFlow.MatchString(body) {
		t.Errorf("sign-in again does not show the sign-in page:\n%s", body)
	}

	// Spec: emulation-profiles / Unregistered sign-out URL
	b = signedIn()
	res, body := b.signOut("/logout?" + url.Values{"client_id": {"web"}, "logout_uri": {"https://evil.example/"}}.Encode())
	if res.StatusCode != 400 || res.Header.Get("Location") != "" || !strings.Contains(body, "logout_uri") {
		t.Errorf("unregistered logout_uri: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if b.signedIn() {
		t.Error("still signed in after a refused logout_uri")
	}

	// Spec: emulation-profiles / Sign-out URL without a client
	res, _ = signedIn().signOut("/logout?" + url.Values{"logout_uri": {"http://app.test/"}}.Encode())
	if res.StatusCode != 400 || res.Header.Get("Location") != "" {
		t.Errorf("logout_uri without client_id: %d %q", res.StatusCode, res.Header.Get("Location"))
	}

	// Spec: emulation-profiles / Cognito parameters without the profile
	n := newEnv(t)
	b, _ = n.signIn("alice", "alice-pass")
	res, _ = b.signOut("/logout?" + url.Values{"client_id": {"web"}, "logout_uri": {"http://app.test/"}}.Encode())
	if res.Header.Get("Location") == "http://app.test/" || b.signedIn() {
		t.Errorf("without the profile: %d %q, signed in %v", res.StatusCode, res.Header.Get("Location"), b.signedIn())
	}
}

func TestCognitoFaults(t *testing.T) {
	t.Parallel()
	e := newCognito(t, nil)

	// Spec: emulation-profiles / Wrong token use
	e.setClientFault("web", "cognito_wrong_token_use")
	tok := e.cognitoFlow("alice", "alice-pass", "openid")
	id, at := e.claimsOf(tok, "id_token"), e.claimsOf(tok, "access_token")
	if id["token_use"] != "access" || at["token_use"] != "id" {
		t.Errorf("wrong token use: ID %v, access %v", id["token_use"], at["token_use"])
	}
	if !e.verifiesWithJWKS(tok["id_token"].(string)) || !e.verifiesWithJWKS(tok["access_token"].(string)) {
		t.Error("tokens with the wrong token use do not verify with the published keys")
	}

	// Spec: emulation-profiles / Wrong audience under the profile
	e.setClientFault("web", "wrong_audience")
	tok = e.cognitoFlow("alice", "alice-pass", "openid")
	id, at = e.claimsOf(tok, "id_token"), e.claimsOf(tok, "access_token")
	if id["aud"] != "urn:idpify:wrong-audience" || at["client_id"] != "urn:idpify:wrong-audience" || at["aud"] != nil {
		t.Errorf("wrong audience: ID aud %v, access client_id %v, aud %v", id["aud"], at["client_id"], at["aud"])
	}

	// The fault select offers the profile's fault under the profile.
	_, page := e.browserSignedIn("admin", "admin-pass").get("/admin/clients/web")
	if !strings.Contains(page, `value="cognito_wrong_token_use"`) {
		t.Error("client page under the profile does not offer cognito_wrong_token_use")
	}

	// Spec: emulation-profiles / Stored profile fault after a profile switch
	n := newEnv(t)
	n.setClientFault("web", "cognito_wrong_token_use")
	_, own := n.codeFlow("/authorize", "/token", "openid")
	if c := n.idClaims(own["id_token"].(string)); c["token_use"] != nil {
		t.Errorf("profile fault without the profile: token_use %v", c["token_use"])
	}
	_, page = n.browserSignedIn("admin", "admin-pass").get("/admin/clients/web")
	if !regexp.MustCompile(`<option value="cognito_wrong_token_use"\s+selected`).MatchString(page) ||
		!strings.Contains(page, "ma-alert--warning") || !strings.Contains(page, `needs the <code>cognito</code> emulation profile`) {
		t.Errorf("client page without the profile does not show the stored fault with a warning:\n%s", page)
	}
	// Other clients' pages do not offer it.
	_, page = n.browserSignedIn("admin", "admin-pass").get("/admin/clients/spa")
	if strings.Contains(page, "cognito_wrong_token_use") {
		t.Error("client page without the profile offers cognito_wrong_token_use")
	}
}

func TestCognitoOverview(t *testing.T) {
	t.Parallel()
	e := newCognito(t, nil)

	// Spec: emulation-profiles / Profile on the overview (Cognito)
	_, body := e.browserSignedIn("admin", "admin-pass").get("/admin")
	if m := instanceRow.FindStringSubmatch(body); m == nil || strings.TrimSpace(m[1]) != "Amazon Cognito" {
		t.Errorf("Instance card row: %v", m)
	}
	for _, want := range []string{"Cognito issuer", "<code>" + e.ts.URL + "/" + pool + "</code>", "Cognito discovery",
		"<code>" + e.ts.URL + "/" + pool + "/.well-known/openid-configuration</code>"} {
		if !strings.Contains(body, want) {
			t.Errorf("overview under the Cognito profile lacks %s", want)
		}
	}

	// Spec: emulation-profiles / Not an administrator (Cognito)
	res, body := e.browserSignedIn("alice", "alice-pass").get("/admin")
	if res.StatusCode != 403 || strings.Contains(body, "Cognito") || strings.Contains(body, "Emulation profile") {
		t.Errorf("/admin for a user: %d, names the profile: %v", res.StatusCode, strings.Contains(body, "Cognito"))
	}
}

// Every profile fault the client page offers loads with its profile, and
// only those, so the two lists cannot drift apart.
func TestProfileFaultsMatchConfig(t *testing.T) {
	t.Parallel()
	for name, p := range profiles {
		var got []string
		for _, o := range p.faults {
			got = append(got, o.Value)
		}
		if want := config.ProfileFaults[name]; !slices.Equal(got, want) {
			t.Errorf("profile %s offers faults %v, loading accepts %v", name, got, want)
		}
	}
}

// The pool and managed-login paths answer CORS as the root paths they
// stand for (the shared CORS handling; the alias of each profile route).
func TestCognitoCORS(t *testing.T) {
	t.Parallel()
	e := newCognito(t, nil)
	for _, p := range []string{"/" + pool + "/.well-known/openid-configuration", "/" + pool + "/.well-known/jwks.json"} {
		if st, h, _ := e.call("GET", p, nil, origin("https://anything.test")); st != 200 || h.Get("Access-Control-Allow-Origin") != "*" {
			t.Errorf("%s: %d %v", p, st, h.Get("Access-Control-Allow-Origin"))
		}
	}
	for path, method := range map[string]string{"/oauth2/token": "POST", "/oauth2/userInfo": "GET", "/oauth2/revoke": "POST"} {
		if st, h := e.preflight(path, "http://app.test", method, "authorization"); st != 204 || h.Get("Access-Control-Allow-Origin") != "http://app.test" {
			t.Errorf("preflight %s: %d %v", path, st, h)
		}
	}
	if st, h := e.preflight("/oauth2/authorize", "http://app.test", "GET", ""); h.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("preflight /oauth2/authorize: %d %v", st, h)
	}
}

// A back-channel logout token names the user by the same sub as the ID
// token (UUID subject: endpoints and tokens agree on the user's sub).
func TestCognitoLogoutTokenSubject(t *testing.T) {
	t.Parallel()
	web := newBCLApp(t)
	e := newCognito(t, func(c *config.Config) { c.Clients[0].BackchannelLogoutURI = web.uri() })
	b, _ := e.signIn("alice", "alice-pass")
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid"}}
	res, _ := b.follow(b.get("/oauth2/authorize?" + q.Encode()))
	st, tok := e.tokenAt("/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "code": {callbackParams(t, res).Get("code")},
		"redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	b.signOut("/logout")
	if sub, want := payload(t, web.token(t))["sub"], e.claimsOf(tok, "id_token")["sub"]; sub != want {
		t.Errorf("logout token sub %v, ID token sub %v", sub, want)
	}
}

func TestCognitoRefreshWithoutOffline(t *testing.T) {
	t.Parallel()
	e := newCognito(t, withCognitoApps())

	// Spec: emulation-profiles / Code grant without offline_access
	tok := e.cognitoFlow("alice", "alice-pass", "openid email")
	rt, _ := tok["refresh_token"].(string)
	if rt == "" {
		t.Fatalf("no refresh token without offline_access: %v", tok)
	}
	st, out := e.tokenAt("/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "web", "web-secret")
	if st != 200 || out["id_token"] == nil || out["access_token"] == nil {
		t.Errorf("refresh: %d %v", st, out)
	}

	// Spec: emulation-profiles / Client credentials without a refresh token
	st, out = e.tokenAt("/oauth2/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"offline_access"}}, "worker", "worker-secret")
	if st != 200 || out["refresh_token"] != nil {
		t.Errorf("client credentials: %d %v", st, out)
	}
}
