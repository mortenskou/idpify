package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
)

// Sign in with Apple (openspec change apple-profile). The client app has
// an ES256 key and signs its client secrets with it; the team ID is
// appleTeam; the configured issuer is the test server's URL.

const (
	appleTeam = "TEAM123456"
	appleIss  = "https://appleid.apple.com"
)

// appleWith chooses the Apple profile with the team ID and these further
// members of emulate.apple.
func appleWith(settings string) string {
	if settings != "" {
		settings = ", " + settings
	}
	return `"emulate": {"profile": "apple", "apple": {"team_id": "` + appleTeam + `"` + settings + `}},`
}

// appleEnv is a server with the Apple profile and the client app, whose key
// is key.
type appleEnv struct {
	*env
	key *clientKey
}

func newApple(t *testing.T, settings string, mutate func(*config.Config)) *appleEnv {
	t.Helper()
	k := ecKey("k1")
	e := newEnvJSON(t, appleWith(settings), func(c *config.Config) {
		withAPI(c)
		keyClient("app", k)(c)
		if mutate != nil {
			mutate(c)
		}
	})
	return &appleEnv{e, k}
}

// secret is a client secret of app signed with key, with the claims
// changed by kv (name, value; nil removes).
func (a *appleEnv) secret(key *clientKey, kv ...any) string {
	now := time.Now()
	c := map[string]any{"iss": appleTeam, "sub": "app", "aud": appleIss, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == nil {
			delete(c, kv[i].(string))
		} else {
			c[kv[i].(string)] = kv[i+1]
		}
	}
	return key.signJWT("ES256", map[string]any{"typ": nil}, c)
}

// post sends form to path and returns the status, the raw body and the
// JSON answer.
func (a *appleEnv) post(path string, form url.Values, basic bool) (int, string, map[string]any) {
	a.t.Helper()
	req, _ := http.NewRequest("POST", a.ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basic {
		req.SetBasicAuth(form.Get("client_id"), form.Get("client_secret"))
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	out := map[string]any{}
	json.Unmarshal(raw, &out)
	return res.StatusCode, string(raw), out
}

// withSecret is form with app's client_id and a good client secret.
func (a *appleEnv) withSecret(form url.Values) url.Values {
	return with(form, "client_id", "app", "client_secret", a.secret(a.key))
}

// appleQuery is app's authorization request with scope and response mode
// ("" leaves it out).
func appleQuery(scope, mode string, kv ...string) url.Values {
	q := url.Values{"client_id": {"app"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "state": {"s1"}, "nonce": {"n1"}}
	if scope != "" {
		q.Set("scope", scope)
	}
	if mode != "" {
		q.Set("response_mode", mode)
	}
	return with(q, kv...)
}

// answer follows an authorization request in the signed-in browser b and
// returns the parameters sent to the app: the form_post page's fields, or
// the redirect's query.
func (a *appleEnv) answer(b *browser, q url.Values) url.Values {
	a.t.Helper()
	res, body := b.follow(b.get("/auth/authorize?" + q.Encode()))
	return appleParams(a.t, res, body)
}

// appleParams reads the parameters of an answer to the app.
func appleParams(t *testing.T, res *http.Response, body string) url.Values {
	t.Helper()
	if res.StatusCode == http.StatusSeeOther {
		out := callbackParams(t, res)
		if u, err := url.Parse(res.Header.Get("Location")); err == nil && u.Fragment != "" {
			frag, _ := url.ParseQuery(u.Fragment)
			for k, v := range frag {
				out[k] = v
			}
		}
		return out
	}
	if res.StatusCode != 200 || !strings.Contains(body, `action="http://app.test/cb"`) {
		t.Fatalf("expected the form post to the app, got %d\n%s", res.StatusCode, body)
	}
	out := url.Values{}
	for _, m := range reHidden.FindAllStringSubmatch(body, -1) {
		out.Set(m[1], htmlUnescape(m[2]))
	}
	return out
}

// reHidden matches every hidden field of a form_post page.
var reHidden = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)

// code signs alice in and returns a code for app with scope openid.
func (a *appleEnv) code() string {
	a.t.Helper()
	b, _ := a.signIn("alice", "alice-pass")
	p := a.answer(b, appleQuery("", ""))
	if p.Get("code") == "" {
		a.t.Fatalf("no code: %v", p)
	}
	return p.Get("code")
}

func appleCodeForm(code string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://app.test/cb"}}
}

// Spec: emulation-profiles / Apple discovery
func TestAppleDiscovery(t *testing.T) {
	t.Parallel()
	a := newApple(t, "", nil)
	d := a.discovery("/.well-known/openid-configuration")
	base := a.ts.URL
	want := map[string]any{
		"issuer":                                appleIss,
		"authorization_endpoint":                base + "/auth/authorize",
		"token_endpoint":                        base + "/auth/token",
		"revocation_endpoint":                   base + "/auth/revoke",
		"jwks_uri":                              base + "/auth/keys",
		"response_types_supported":              []any{"code"},
		"response_modes_supported":              []any{"query", "fragment", "form_post"},
		"subject_types_supported":               []any{"pairwise"},
		"id_token_signing_alg_values_supported": []any{"RS256"},
		"scopes_supported":                      []any{"openid", "email", "name"},
		"token_endpoint_auth_methods_supported": []any{"client_secret_post"},
		"claims_supported": []any{"aud", "email", "email_verified", "exp", "iat", "is_private_email", "iss", "nonce",
			"nonce_supported", "real_user_status", "sub", "transfer_sub"},
	}
	if got, exp := mustJSON(d), mustJSON(want); got != exp {
		t.Errorf("discovery\n got %s\nwant %s", got, exp)
	}
}

// Spec: emulation-profiles / Local issuer (Apple)
func TestAppleLocalIssuer(t *testing.T) {
	t.Parallel()
	a := newApple(t, `"issuer": "local"`, nil)
	st, _, tok := a.post("/auth/token", a.withSecret(appleCodeForm(a.code())), false)
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	if iss := a.idClaims(tok["id_token"].(string))["iss"]; iss != a.ts.URL {
		t.Errorf("ID token iss %v", iss)
	}
	if d := a.discovery("/.well-known/openid-configuration"); d["issuer"] != a.ts.URL {
		t.Errorf("discovery issuer %v", d["issuer"])
	}
}

// Spec: emulation-profiles / Apple paths without the profile
func TestApplePathsWithoutProfile(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, p := range []string{"/auth/authorize", "/auth/token", "/auth/keys", "/auth/revoke"} {
		if res, _ := e.browser().get(p); res.StatusCode != 404 {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
}

// Spec: emulation-profiles / Code flow through Apple paths
func TestAppleCodeFlow(t *testing.T) {
	t.Parallel()
	a := newApple(t, "", nil)
	st, _, tok := a.post("/auth/token", a.withSecret(appleCodeForm(a.code())), false)
	if st != 200 || tok["token_type"] != "Bearer" || tok["expires_in"] != float64(3600) || tok["access_token"] == nil || tok["refresh_token"] == nil || tok["id_token"] == nil {
		t.Fatalf("token: %d %v", st, tok)
	}
	if strings.Count(tok["access_token"].(string), ".") == 2 {
		t.Errorf("access token is a JWT, Apple's is opaque")
	}
	res, keys := a.browser().get("/auth/keys")
	if res.StatusCode != 200 || !strings.Contains(keys, a.srv.keys().current.signer.KID) {
		t.Fatalf("key set: %d %s", res.StatusCode, keys)
	}
	c := a.idClaims(tok["id_token"].(string))
	if c["iss"] != appleIss || c["aud"] != "app" || c["nonce"] != "n1" {
		t.Errorf("ID token %v", c)
	}
}

// Spec: emulation-profiles / Grants Apple lacks
func TestAppleGrantsLacking(t *testing.T) {
	t.Parallel()
	a := newApple(t, "", nil)
	st, raw, _ := a.post("/auth/token", a.withSecret(url.Values{"grant_type": {"client_credentials"}}), false)
	if st != 400 || strings.TrimSpace(raw) != `{"error":"unsupported_grant_type"}` {
		t.Errorf("client credentials: %d %s", st, raw)
	}
}

// Spec: emulation-profiles / Client secret accepted
func TestAppleClientSecretAccepted(t *testing.T) {
	t.Parallel()
	a := newApple(t, "", nil)
	st, _, tok := a.post("/auth/token", a.withSecret(appleCodeForm(a.code())), false)
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
}

// Spec: emulation-profiles / Client secret refused
func TestAppleClientSecretRefused(t *testing.T) {
	t.Parallel()
	a := newApple(t, "", nil)
	code := a.code()
	now := time.Now()
	other := ecKey("k1")
	for name, secret := range map[string]string{
		"other team":    a.secret(a.key, "iss", "OTHER12345"),
		"other sub":     a.secret(a.key, "sub", "other"),
		"issuer as aud": a.secret(a.key, "aud", a.ts.URL),
		"seven months":  a.secret(a.key, "exp", now.Add(7*30*24*time.Hour).Unix()),
		"expired":       a.secret(a.key, "iat", now.Add(-2*time.Hour).Unix(), "exp", now.Add(-time.Hour).Unix()),
		"other key":     a.secret(other),
		"no kid":        a.key.signJWT("ES256", map[string]any{"typ": nil, "kid": nil}, map[string]any{"iss": appleTeam, "sub": "app", "aud": appleIss, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}),
		"not a JWT":     "app-secret",
	} {
		st, raw, _ := a.post("/auth/token", with(appleCodeForm(code), "client_id", "app", "client_secret", secret), false)
		if st != 400 || strings.TrimSpace(raw) != `{"error":"invalid_client"}` {
			t.Errorf("%s: %d %s", name, st, raw)
		}
	}
	st, raw, _ := a.post("/auth/token", a.withSecret(appleCodeForm(code)), true)
	if st != 400 || strings.TrimSpace(raw) != `{"error":"invalid_client"}` {
		t.Errorf("basic: %d %s", st, raw)
	}
	// The code is still unused.
	if st, _, tok := a.post("/auth/token", a.withSecret(appleCodeForm(code)), false); st != 200 {
		t.Errorf("code used up by a refused request: %d %v", st, tok)
	}
}

// Spec: emulation-profiles / Refresh without a new refresh token
func TestAppleRefresh(t *testing.T) {
	t.Parallel()
	a := newApple(t, "", nil)
	_, _, tok := a.post("/auth/token", a.withSecret(appleCodeForm(a.code())), false)
	rt, _ := tok["refresh_token"].(string)
	if rt == "" {
		t.Fatalf("no refresh token: %v", tok)
	}
	for i := range 2 {
		st, _, out := a.post("/auth/token", a.withSecret(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}), false)
		if st != 200 || out["id_token"] == nil || out["access_token"] == nil || out["refresh_token"] != nil {
			t.Fatalf("refresh %d: %d %v", i, st, out)
		}
	}
}

// Spec: emulation-profiles / Revoked refresh token
func TestAppleRevoke(t *testing.T) {
	t.Parallel()
	a := newApple(t, "", nil)
	_, _, tok := a.post("/auth/token", a.withSecret(appleCodeForm(a.code())), false)
	rt := tok["refresh_token"].(string)
	for _, token := range []string{rt, "unknown"} {
		st, raw, _ := a.post("/auth/revoke", a.withSecret(url.Values{"token": {token}, "token_type_hint": {"refresh_token"}}), false)
		if st != 200 || raw != "" {
			t.Errorf("revoke %s: %d %q", token, st, raw)
		}
	}
	st, raw, _ := a.post("/auth/token", a.withSecret(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}), false)
	if st != 400 || strings.TrimSpace(raw) != `{"error":"invalid_grant"}` {
		t.Errorf("revoked refresh: %d %s", st, raw)
	}
}

// emailChoice answers the Share My Email / Hide My Email page that res
// led to, with choice "share" or "hide", and returns the parameters sent
// to the app.
func (a *appleEnv) emailChoice(b *browser, res *http.Response, body, choice string) url.Values {
	a.t.Helper()
	if res.StatusCode != 200 || !strings.Contains(body, `name="email_choice"`) {
		a.t.Fatalf("expected the email choice page, got %d\n%s", res.StatusCode, body)
	}
	res, body = b.follow(b.post("/auth/authorize/email", url.Values{
		"csrf": {match(a.t, reField2("csrf"), body)}, "req": {match(a.t, reField2("req"), body)}, "email_choice": {choice}}))
	return appleParams(a.t, res, body)
}

// tokens redeems code for app.
func (a *appleEnv) tokens(code string) map[string]any {
	a.t.Helper()
	st, _, tok := a.post("/auth/token", a.withSecret(appleCodeForm(code)), false)
	if st != 200 {
		a.t.Fatalf("token: %d %v", st, tok)
	}
	return tok
}

// Spec: emulation-profiles / Scope without form_post
func TestAppleAuthorizationRules(t *testing.T) {
	t.Parallel()
	a := newApple(t, "", nil)
	b, _ := a.signIn("alice", "alice-pass")
	for name, q := range map[string]url.Values{
		"scope by query":    appleQuery("name email", "query"),
		"id_token by query": appleQuery("", "query", "response_type", "code id_token"),
	} {
		if p := a.answer(b, q); p.Get("error") != "invalid_request" || p.Get("code") != "" {
			t.Errorf("%s: %v", name, p)
		}
	}
	if p := a.answer(b, appleQuery("", "fragment", "response_type", "id_token")); p.Get("error") != "unsupported_response_type" {
		res, _ := b.get("/auth/authorize?" + appleQuery("", "fragment", "response_type", "id_token").Encode())
		t.Errorf("id_token alone: %v %s", p, res.Header.Get("Location"))
	}
	// The same requests at IdPify's own path keep IdPify's rules.
	res, _ := b.follow(b.get("/authorize?" + appleQuery("name email", "query").Encode()))
	if cb := callbackParams(t, res); cb.Get("code") == "" {
		t.Errorf("IdPify's /authorize: %v", cb)
	}
}

// Spec: emulation-profiles / Cancelled sign-in
func TestAppleCancel(t *testing.T) {
	t.Parallel()
	a := newApple(t, "", nil)
	b, _ := a.startLogin("/auth/authorize?" + appleQuery("", "").Encode())
	res, _ := b.cancel()
	if cb := callbackParams(t, res); cb.Get("error") != "user_cancelled_authorize" || cb.Get("state") != "s1" {
		t.Errorf("callback %v", cb)
	}
}

// Spec: emulation-profiles / User on the first authorization only
func TestAppleUserFirstOnly(t *testing.T) {
	t.Parallel()
	a := newApple(t, "", func(c *config.Config) { c.Users[0].Name = "Alice Example" })
	b, _ := a.signIn("alice", "alice-pass")
	q := appleQuery("name email", "form_post")
	res, body := b.follow(b.get("/auth/authorize?" + q.Encode()))
	p := a.emailChoice(b, res, body, "share")
	if got := p.Get("user"); got != `{"name":{"firstName":"Alice","lastName":"Example"},"email":"alice@x.test"}` {
		t.Errorf("first user %q", got)
	}
	if p.Get("code") == "" || p.Get("state") != "s1" {
		t.Errorf("first answer %v", p)
	}
	p = a.answer(b, q)
	if p.Has("user") || p.Get("code") == "" {
		t.Errorf("second answer %v", p)
	}
}

// Spec: emulation-profiles / Email hidden
func TestAppleHideEmail(t *testing.T) {
	t.Parallel()
	a := newApple(t, "", nil)
	b, _ := a.signIn("alice", "alice-pass")
	q := appleQuery("email", "form_post")
	res, body := b.follow(b.get("/auth/authorize?" + q.Encode()))
	p := a.emailChoice(b, res, body, "hide")
	var user struct{ Email string }
	json.Unmarshal([]byte(p.Get("user")), &user)
	first := a.idClaims(a.tokens(p.Get("code"))["id_token"].(string))
	relay, _ := first["email"].(string)
	if !strings.HasSuffix(relay, "@privaterelay.appleid.com") || relay == "alice@x.test" || first["is_private_email"] != true || user.Email != relay {
		t.Fatalf("first: user %q, claims %v", p.Get("user"), first)
	}
	second := a.idClaims(a.tokens(a.answer(b, q).Get("code"))["id_token"].(string))
	if second["email"] != relay || second["is_private_email"] != true {
		t.Errorf("second claims %v", second)
	}
}

// Spec: emulation-profiles / Apple claims
func TestAppleClaims(t *testing.T) {
	t.Parallel()
	a := newApple(t, `"real_user_status": 2`, nil)
	b, _ := a.signIn("alice", "alice-pass")
	q := appleQuery("name email", "form_post")
	res, body := b.follow(b.get("/auth/authorize?" + q.Encode()))
	first := a.idClaims(a.tokens(a.emailChoice(b, res, body, "share").Get("code"))["id_token"].(string))
	second := a.idClaims(a.tokens(a.answer(b, q).Get("code"))["id_token"].(string))
	sub := regexp.MustCompile(`^\d{6}\.[0-9a-f]{32}\.\d{4}$`)
	for i, c := range []map[string]any{first, second} {
		s, _ := c["sub"].(string)
		if !sub.MatchString(s) || c["nonce_supported"] != true || c["email"] != "alice@x.test" || c["email_verified"] != true || c["is_private_email"] != false {
			t.Errorf("token %d: %v", i, c)
		}
		for _, k := range []string{"name", "preferred_username", "groups"} {
			if _, ok := c[k]; ok {
				t.Errorf("token %d has %s", i, k)
			}
		}
	}
	if fmt.Sprint(first["real_user_status"]) != "2" {
		t.Errorf("first real_user_status %v", first["real_user_status"])
	}
	if _, ok := second["real_user_status"]; ok {
		t.Errorf("second has real_user_status")
	}
	if first["sub"] != second["sub"] {
		t.Errorf("sub changed: %v %v", first["sub"], second["sub"])
	}
	if u, err := a.srv.userBySubject(first["sub"].(string)); err != nil || u.Username != "alice" {
		t.Errorf("user of the subject: %v %v", u, err)
	}
}

// faulty is an Apple server whose client app has the fault.
func faulty(t *testing.T, fault string) *appleEnv {
	return newApple(t, "", func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "app" {
				c.Clients[i].Fault = fault
			}
		}
	})
}

// Spec: emulation-profiles / Booleans as strings
func TestAppleStringBooleans(t *testing.T) {
	t.Parallel()
	a := faulty(t, "apple_string_booleans")
	b, _ := a.signIn("alice", "alice-pass")
	res, body := b.follow(b.get("/auth/authorize?" + appleQuery("email", "form_post").Encode()))
	c := a.idClaims(a.tokens(a.emailChoice(b, res, body, "share").Get("code"))["id_token"].(string))
	if c["email_verified"] != "true" || c["is_private_email"] != "false" {
		t.Errorf("claims %v", c)
	}
}

// Spec: emulation-profiles / No user on the first authorization
func TestAppleNoUser(t *testing.T) {
	t.Parallel()
	a := faulty(t, "apple_no_user")
	b, _ := a.signIn("alice", "alice-pass")
	p := a.answer(b, appleQuery("name", "form_post"))
	if p.Get("code") == "" || p.Has("user") {
		t.Errorf("answer %v", p)
	}
}

// Spec: emulation-profiles / Apple overview
func TestAppleOverview(t *testing.T) {
	t.Parallel()
	a := newApple(t, "", nil)
	_, body := a.browserSignedIn("admin", "admin-pass").get("/admin")
	if m := instanceRow.FindStringSubmatch(body); m == nil || strings.TrimSpace(m[1]) != "Apple" {
		t.Errorf("Instance card row: %v", m)
	}
	for _, want := range []string{"<code>" + appleIss + "</code>", "<code>" + a.ts.URL + "/auth/keys</code>", "<code>" + a.ts.URL + "/auth/token</code>"} {
		if !strings.Contains(body, want) {
			t.Errorf("overview lacks %s", want)
		}
	}
}
