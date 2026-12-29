package server

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

// ---- helpers ----

// call sends a request with an optional form body and returns the status,
// headers and the decoded JSON object (empty when the body isn't JSON).
func (e *env) call(method, path string, form url.Values, prep func(*http.Request)) (int, http.Header, map[string]any) {
	e.t.Helper()
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	req, _ := http.NewRequest(method, e.ts.URL+path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if prep != nil {
		prep(req)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	out := map[string]any{}
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, res.Header, out
}

func basic(user, pass string) func(*http.Request) {
	return func(r *http.Request) { r.SetBasicAuth(user, pass) }
}

func bearer(tok string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok) }
}

var webQuery = url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid profile email"}}

func with(q url.Values, kv ...string) url.Values {
	out := url.Values{}
	for k, v := range q {
		out[k] = v
	}
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == "" {
			out.Del(kv[i])
		} else {
			out.Set(kv[i], kv[i+1])
		}
	}
	return out
}

// code runs /authorize in a signed-in browser and returns the code.
func (b *browser) code(q url.Values) string {
	b.e.t.Helper()
	res, _ := b.follow(b.get("/authorize?" + q.Encode()))
	cb := callbackParams(b.e.t, res)
	if cb.Get("code") == "" {
		b.e.t.Fatalf("no code in callback: %v", cb)
	}
	return cb.Get("code")
}

// webTokens signs alice in and exchanges a code for tokens at client "web".
func (e *env) webTokens(q url.Values) (*browser, map[string]any) {
	e.t.Helper()
	b, _ := e.signIn("alice", "alice-pass")
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {b.code(q)}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		e.t.Fatalf("token: %d %v", st, tok)
	}
	return b, tok
}

func (e *env) setClientFault(id, fault string) {
	e.t.Helper()
	c, err := e.srv.store.Client(id)
	if err != nil {
		e.t.Fatal(err)
	}
	c.Fault = fault
	if err := e.srv.store.PutClient(c, false); err != nil {
		e.t.Fatal(err)
	}
}

func wantOAuthError(t *testing.T, what string, st int, out map[string]any, status int, code string) {
	t.Helper()
	if st != status || out["error"] != code {
		t.Fatalf("%s: got %d %v, want %d %s", what, st, out, status, code)
	}
}

// ---- discovery and keys ----

func TestDiscoveryAndJWKS(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// Spec: oidc / OpenID Connect discovery
	// Spec: oidc / OAuth authorization server metadata
	for _, p := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
		st, _, d := e.call("GET", p, nil, nil)
		if st != 200 || d["issuer"] != e.ts.URL || d["authorization_endpoint"] != e.ts.URL+"/authorize" ||
			d["token_endpoint"] != e.ts.URL+"/token" || d["jwks_uri"] != e.ts.URL+"/jwks" ||
			d["userinfo_endpoint"] != e.ts.URL+"/userinfo" || d["end_session_endpoint"] != e.ts.URL+"/logout" ||
			d["introspection_endpoint"] != e.ts.URL+"/introspect" || d["revocation_endpoint"] != e.ts.URL+"/revoke" {
			t.Fatalf("%s: %d %v", p, st, d)
		}
		// Spec: oidc / Capability flags
		if d["authorization_response_iss_parameter_supported"] != true || d["request_parameter_supported"] != true ||
			d["request_uri_parameter_supported"] != true || d["require_request_uri_registration"] != true {
			t.Fatalf("%s: capability flags %v", p, d)
		}
	}

	// Spec: oidc / Key set
	st, hdr, jwks := e.call("GET", "/jwks", nil, nil)
	if st != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "application/json") || !strings.Contains(hdr.Get("Cache-Control"), "max-age") {
		t.Fatalf("jwks: %d %v", st, hdr)
	}
	keys := jwks["keys"].([]any)
	if len(keys) != 1 {
		t.Fatalf("jwks keys: %v", jwks)
	}
	jwk := keys[0].(map[string]any)
	if jwk["kty"] != "RSA" || jwk["alg"] != "RS256" || jwk["use"] != "sig" {
		t.Fatalf("jwk %v", jwk)
	}
	// Rebuild the public key from n/e and verify a token with crypto/rsa
	// directly, independent of our own verifier.
	nb, err1 := base64.RawURLEncoding.DecodeString(jwk["n"].(string))
	eb, err2 := base64.RawURLEncoding.DecodeString(jwk["e"].(string))
	if err1 != nil || err2 != nil {
		t.Fatalf("jwk n/e not base64url: %v %v", err1, err2)
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())}
	if !pub.Equal(&e.srv.keys().current.key.PublicKey) {
		t.Fatal("JWKS key is not the signing key")
	}
	_, tok := e.webTokens(webQuery)
	// Spec: oidc / Independent verification
	for _, name := range []string{"id_token", "access_token"} {
		parts := strings.Split(tok[name].(string), ".")
		if len(parts) != 3 {
			t.Fatalf("%s is not a JWS", name)
		}
		var h map[string]any
		hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
		json.Unmarshal(hb, &h)
		if h["alg"] != "RS256" || h["kid"] != jwk["kid"] {
			t.Fatalf("%s header %v, jwk kid %v", name, h, jwk["kid"])
		}
		sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
			t.Fatalf("%s does not verify against the JWKS key: %v", name, err)
		}
	}
}

// ---- /authorize ----

func TestAuthorizeRequestValidation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()

	// Errors that must NOT redirect to the supplied redirect_uri.
	res, body := b.get("/authorize?client_id=nope&response_type=code&redirect_uri=" + url.QueryEscape("http://evil.test/cb"))
	// Spec: oidc / Unknown client
	wantStatus(t, "unknown client", res, body, 400, "Unknown client")
	res, body = b.get("/authorize?client_id=web&response_type=code&redirect_uri=" + url.QueryEscape("http://evil.test/cb"))
	// Spec: oidc / Unregistered redirect URI
	wantStatus(t, "unregistered redirect_uri", res, body, 400, "Invalid redirect_uri")
	if res.Header.Get("Location") != "" {
		t.Fatal("redirected to an unregistered redirect_uri")
	}
	res, body = b.get("/authorize?client_id=web&%zz")
	// Spec: oidc / Malformed query
	wantStatus(t, "malformed query", res, body, 400, "Invalid request")

	// Errors reported back to the client.
	errOf := func(q url.Values) string {
		t.Helper()
		res, _ := b.get("/authorize?" + q.Encode())
		cb := callbackParams(t, res)
		// Spec: oidc / State and issuer on errors
		if cb.Get("iss") != e.ts.URL || cb.Get("code") != "" {
			t.Fatalf("error callback %v", cb)
		}
		if !strings.HasPrefix(res.Header.Get("Location"), "http://app.test/cb?") && !strings.HasPrefix(res.Header.Get("Location"), "http://spa.test/cb?") {
			t.Fatalf("error sent to %s", res.Header.Get("Location"))
		}
		return cb.Get("error")
	}
	for _, c := range []struct {
		name, want string
		q          url.Values
	}{
		// Spec: oidc / Unsupported response mode
		{"response_mode", "invalid_request", with(webQuery, "response_mode", "web_message")},
		// A request object from a client without keys, and a request_uri
		// this server did not issue (client-keys-and-signed-requests).
		{"request object", "invalid_request_object", with(webQuery, "request", "eyJ")},
		// Spec: oidc / Request object
		{"request_uri", "invalid_request_uri", with(webQuery, "request_uri", "http://x.test/r")},
		// Spec: oidc / Unsupported response type
		{"response_type", "unsupported_response_type", with(webQuery, "response_type", "token")},
		{"missing response_type", "unsupported_response_type", with(webQuery, "response_type", "")},
		{"unknown response_type", "unsupported_response_type", with(webQuery, "response_type", "code foo")},
		{"response_type none", "unsupported_response_type", with(webQuery, "response_type", "none")},
		// Spec: oidc / Bad PKCE method
		{"challenge method", "invalid_request", with(webQuery, "code_challenge", "abc", "code_challenge_method", "S512")},
		// Spec: oidc / Bad max_age
		{"max_age text", "invalid_request", with(webQuery, "max_age", "soon")},
		{"max_age negative", "invalid_request", with(webQuery, "max_age", "-1")},
	} {
		if got := errOf(c.q); got != c.want {
			t.Errorf("%s: error %q, want %q", c.name, got, c.want)
		}
	}
	// State is echoed on errors.
	res, _ = b.get("/authorize?" + with(webQuery, "response_type", "token", "state", "xyz").Encode())
	// Spec: oidc / State and issuer on errors
	if callbackParams(t, res).Get("state") != "xyz" {
		t.Fatal("state not echoed on error")
	}

	// redirect_uri may be omitted when exactly one is registered.
	// Spec: oidc / Redirect URI omitted with one registered
	res, _ = b.follow(b.get("/authorize?client_id=web&response_type=code&scope=openid"))
	if res.StatusCode != 200 {
		t.Fatalf("omitted redirect_uri: %d", res.StatusCode)
	}
	// ...but not when several are.
	c, _ := e.srv.store.Client("web")
	c.RedirectURIs = append(c.RedirectURIs, "http://app.test/cb2")
	e.srv.store.PutClient(c, false)
	res, body = e.browser().get("/authorize?client_id=web&response_type=code&scope=openid")
	// Spec: oidc / Redirect URI omitted with several registered
	wantStatus(t, "ambiguous redirect_uri", res, body, 400, "Invalid redirect_uri")

	// Resume with an unknown or non-OIDC request.
	res, body = b.get("/authorize/resume?req=nope")
	// Spec: oidc / Unknown request
	wantStatus(t, "resume unknown", res, body, 400, "Login request expired")
	e.srv.pending.put("saml-req", &Pending{ID: "saml-req", Kind: "saml"}, time.Minute)
	res, body = b.get("/authorize/resume?req=saml-req")
	// Spec: oidc / SAML request at the OIDC resume endpoint
	wantStatus(t, "resume SAML request at OIDC endpoint", res, body, 400, "Login request expired")
}

func TestAuthorizeFormPostAndLoginHint(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	// Spec: sign-in / OIDC login_hint
	q := with(webQuery, "response_mode", "form_post", "state", "st<1>", "login_hint", "alice")
	_, body := b.follow(b.get("/authorize?" + q.Encode()))
	if !strings.Contains(body, `name="username" value="alice"`) {
		t.Fatalf("login_hint not prefilled:\n%s", body)
	}
	res, body := b.follow(b.password(body, "alice", "alice-pass"))
	if res.StatusCode != 200 || !strings.Contains(body, `action="http://app.test/cb"`) {
		t.Fatalf("form_post page: %d\n%s", res.StatusCode, body)
	}
	fields := map[string]string{}
	for _, m := range reField.FindAllStringSubmatch(body, -1) {
		fields[m[1]] = htmlUnescape(m[2])
	}
	// Spec: oidc / Code by form post
	if fields["state"] != "st<1>" || fields["iss"] != e.ts.URL || fields["code"] == "" {
		t.Fatalf("form_post fields %v", fields)
	}
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {fields["code"]}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 || tok["id_token"] == nil {
		t.Fatalf("form_post code not redeemable: %d %v", st, tok)
	}
	// Errors use form_post too.
	_, body = b.get("/authorize?" + with(q, "response_type", "token").Encode())
	// Spec: oidc / Error by form post
	if !strings.Contains(body, `name="error" value="unsupported_response_type"`) || !strings.Contains(body, `action="http://app.test/cb"`) {
		t.Fatalf("form_post error page:\n%s", body)
	}
}

func TestAuthorizeMaxAgeAndPromptNone(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")

	// A generous max_age reuses the session.
	// Spec: oidc / max_age not exceeded
	b.code(with(webQuery, "max_age", "3600"))
	// max_age=0 forces a fresh login, once.
	// Spec: oidc / max_age exceeded
	res, body := b.follow(b.get("/authorize?" + with(webQuery, "max_age", "0").Encode()))
	if res.StatusCode != 200 || !strings.Contains(body, `name="password"`) {
		t.Fatalf("max_age=0 did not ask for login: %d", res.StatusCode)
	}
	res, _ = b.follow(b.password(body, "alice", "alice-pass"))
	if callbackParams(t, res).Get("code") == "" {
		t.Fatal("no code after max_age re-login")
	}

	// prompt=none: fine with a session...
	res, _ = b.get("/authorize?" + with(webQuery, "prompt", "none").Encode())
	if callbackParams(t, res).Get("code") == "" {
		// Spec: oidc / Session satisfies the request
		t.Fatal("prompt=none with a session did not issue a code")
	}
	// ...login_required when max_age has passed...
	res, _ = b.get("/authorize?" + with(webQuery, "prompt", "none", "max_age", "0").Encode())
	// Spec: oidc / Session too old
	if got := callbackParams(t, res).Get("error"); got != "login_required" {
		t.Fatalf("prompt=none max_age=0: %q", got)
	}
	// ...and interaction_required when only a step-up is missing.
	_, ch := pkce()
	res, _ = b.get("/authorize?" + url.Values{"client_id": {"spa"}, "redirect_uri": {"http://spa.test/cb"}, "response_type": {"code"},
		"scope": {"openid"}, "prompt": {"none"}, "code_challenge": {ch}, "code_challenge_method": {"S256"}}.Encode())
	if got := callbackParams(t, res).Get("error"); got != "interaction_required" {
		// Spec: oidc / Second factor needed (authorize)
		t.Fatalf("prompt=none needing MFA: %q", got)
	}
	res, _ = b.get("/authorize?" + with(webQuery, "prompt", "none", "acr_values", "mfa").Encode())
	if got := callbackParams(t, res).Get("error"); got != "interaction_required" {
		t.Fatalf("prompt=none acr_values=mfa: %q", got)
	}
}

// ---- /token ----

func TestTokenEndpointErrors(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")
	codeForm := func(code string) url.Values {
		return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://app.test/cb"}}
	}

	// Client authentication.
	st, hdr, out := e.call("POST", "/token", codeForm("x"), basic("nope", "x"))
	// Spec: oidc / Unknown client, no client, empty or wrong secret
	wantOAuthError(t, "unknown client", st, out, 401, "invalid_client")
	if !strings.HasPrefix(hdr.Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("401 without WWW-Authenticate: %v", hdr)
	}
	st, _, out = e.call("POST", "/token", codeForm("x"), nil)
	wantOAuthError(t, "no client", st, out, 401, "invalid_client")
	st, _, out = e.call("POST", "/token", codeForm("x"), basic("web", ""))
	wantOAuthError(t, "empty secret", st, out, 401, "invalid_client")
	st, _, out = e.call("POST", "/token", with(codeForm("x"), "client_id", "spa", "client_secret", "anything"), nil)
	// Spec: oidc / Public client sending a secret
	wantOAuthError(t, "public client with secret", st, out, 401, "invalid_client")
	st, _, out = e.call("POST", "/token", nil, func(r *http.Request) {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Body = http.NoBody
		r.URL.RawQuery = "%zz"
	})
	// Spec: oidc / Unparsable request (token)
	wantOAuthError(t, "malformed request", st, out, 400, "invalid_request")

	// client_secret_post works, and Basic credentials are form-urldecoded.
	// Spec: oidc / Secret in the body
	st, out = e.token(with(codeForm(b.code(webQuery)), "client_id", "web", "client_secret", "web-secret"), "", "")
	if st != 200 {
		t.Fatalf("client_secret_post: %d %v", st, out)
	}
	e.srv.store.PutClient(&store.Client{ID: "odd id", Secret: "p@ss word+", RedirectURIs: []string{"http://odd.test/cb"}, MFA: store.MFAOptional}, true)
	// Spec: oidc / Basic credentials with reserved characters
	st, out = e.token(url.Values{"grant_type": {"client_credentials"}}, url.QueryEscape("odd id"), url.QueryEscape("p@ss word+"))
	if st != 200 {
		t.Fatalf("urlencoded basic credentials: %d %v", st, out)
	}

	// Grant errors.
	st, _, out = e.call("POST", "/token", url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"alice-pass"}}, basic("web", "web-secret"))
	// Spec: oidc / Password grant or no grant
	wantOAuthError(t, "unsupported grant", st, out, 400, "unsupported_grant_type")
	st, _, out = e.call("POST", "/token", url.Values{}, basic("web", "web-secret"))
	wantOAuthError(t, "missing grant", st, out, 400, "unsupported_grant_type")
	st, _, out = e.call("POST", "/token", codeForm("no-such-code"), basic("web", "web-secret"))
	// Spec: oidc / Unknown code
	wantOAuthError(t, "unknown code", st, out, 400, "invalid_grant")
	st, _, out = e.call("POST", "/token", url.Values{"grant_type": {"client_credentials"}, "client_id": {"spa"}}, nil)
	// Spec: oidc / Public client
	wantOAuthError(t, "public client_credentials", st, out, 400, "unauthorized_client")

	// A code is bound to its client, and is burned by the failed attempt.
	code := b.code(webQuery)
	st, _, out = e.call("POST", "/token", codeForm(code), basic(url.QueryEscape("odd id"), url.QueryEscape("p@ss word+")))
	// Spec: oidc / Code presented by another client
	wantOAuthError(t, "code for another client", st, out, 400, "invalid_grant")
	st, _, out = e.call("POST", "/token", codeForm(code), basic("web", "web-secret"))
	wantOAuthError(t, "code reuse after misuse", st, out, 400, "invalid_grant")

	// redirect_uri must match the authorization request.
	st, _, out = e.call("POST", "/token", with(codeForm(b.code(webQuery)), "redirect_uri", "http://app.test/other"), basic("web", "web-secret"))
	// Spec: oidc / Redirect URI mismatch
	wantOAuthError(t, "redirect_uri mismatch", st, out, 400, "invalid_grant")
	st, _, out = e.call("POST", "/token", with(codeForm(b.code(webQuery)), "redirect_uri", ""), basic("web", "web-secret"))
	wantOAuthError(t, "redirect_uri missing", st, out, 400, "invalid_grant")
	// When the request omitted redirect_uri, the token request may too.
	res, _ := b.get("/authorize?client_id=web&response_type=code&scope=openid")
	st, out = e.token(url.Values{"grant_type": {"authorization_code"}, "code": {callbackParams(t, res).Get("code")}}, "web", "web-secret")
	if st != 200 {
		// Spec: oidc / Redirect URI omitted on both requests
		t.Fatalf("omitted redirect_uri: %d %v", st, out)
	}

	// The user was disabled between code and token.
	code = b.code(webQuery)
	alice := e.user("alice")
	e.srv.store.UpdateUser(alice.ID, func(u *store.User) error { u.Disabled = true; return nil })
	st, _, out = e.call("POST", "/token", codeForm(code), basic("web", "web-secret"))
	// Spec: oidc / User disabled before redemption
	wantOAuthError(t, "disabled user", st, out, 400, "invalid_grant")
}

func TestTokenPKCE(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")
	verifier := strings.Repeat("a", 43)
	redeem := func(q url.Values, v string) (int, map[string]any) {
		t.Helper()
		f := url.Values{"grant_type": {"authorization_code"}, "code": {b.code(q)}, "redirect_uri": {"http://app.test/cb"}}
		if v != "" {
			f.Set("code_verifier", v)
		}
		return e.token(f, "web", "web-secret")
	}
	// plain is the default method.
	plain := with(webQuery, "code_challenge", verifier)
	// Spec: oidc / Plain is the default method
	if st, out := redeem(plain, verifier); st != 200 {
		t.Fatalf("plain PKCE: %d %v", st, out)
	}
	st, out := redeem(plain, "")
	// Spec: oidc / Missing or wrong verifier
	wantOAuthError(t, "missing verifier", st, out, 400, "invalid_grant")
	st, out = redeem(plain, strings.Repeat("b", 43))
	wantOAuthError(t, "wrong verifier", st, out, 400, "invalid_grant")
	// Verifiers outside 43..128 characters are refused even when they match.
	short := strings.Repeat("a", 42)
	st, out = redeem(with(webQuery, "code_challenge", short), short)
	// Spec: oidc / Verifier of the wrong length
	wantOAuthError(t, "short verifier", st, out, 400, "invalid_grant")
	long := strings.Repeat("a", 129)
	st, out = redeem(with(webQuery, "code_challenge", long), long)
	wantOAuthError(t, "long verifier", st, out, 400, "invalid_grant")
	// S256: the plain verifier is not accepted as the challenge.
	sum := sha256.Sum256([]byte(verifier))
	s256 := with(webQuery, "code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]), "code_challenge_method", "S256")
	// Spec: oidc / S256
	if st, out := redeem(s256, verifier); st != 200 {
		t.Fatalf("S256 PKCE: %d %v", st, out)
	}
	st, out = redeem(with(webQuery, "code_challenge", verifier, "code_challenge_method", "S256"), verifier)
	// Spec: oidc / Plain verifier against an S256 challenge
	wantOAuthError(t, "S256 with plain challenge", st, out, 400, "invalid_grant")
}

func TestRefreshTokens(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// Spec changed: refresh tokens need offline_access, so every sign-in
	// here asks for it, and narrowing keeps it.
	offline := with(webQuery, "scope", "openid profile email offline_access")
	_, tok := e.webTokens(with(offline, "nonce", "n1"))
	rt := tok["refresh_token"].(string)
	refresh := func(rt string, extra ...string) (int, map[string]any) {
		return e.token(with(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, extra...), "web", "web-secret")
	}

	// Asking for more than was granted fails, and burns the token.
	st, out := refresh(rt, "scope", "openid admin")
	// Spec: oidc / Widened scope
	wantOAuthError(t, "wider scope", st, out, 400, "invalid_scope")
	st, out = refresh(rt)
	wantOAuthError(t, "token burned by failed refresh", st, out, 400, "invalid_grant")

	// Narrowing the scope works; the new ID token has no nonce and fewer claims.
	_, tok = e.webTokens(with(offline, "nonce", "n1"))
	st, out = refresh(tok["refresh_token"].(string), "scope", "openid email offline_access")
	if st != 200 || out["scope"] != "openid email offline_access" || out["refresh_token"] == nil {
		t.Fatalf("narrowed refresh: %d %v", st, out)
	}
	c := e.idClaims(out["id_token"].(string))
	// Spec: oidc / Narrower scope drops claims
	// Spec: oidc / Narrowed scope
	if _, ok := c["nonce"]; ok || c["email"] != "alice@x.test" || c["preferred_username"] != nil || c["acr"] != "1fa" {
		t.Fatalf("refreshed id_token claims %v", c)
	}
	first := e.idClaims(tok["id_token"].(string))
	if c["auth_time"] != first["auth_time"] || c["sid"] != first["sid"] || c["sub"] != first["sub"] {
		t.Fatalf("refresh changed session claims: %v vs %v", c, first)
	}
	// at_hash binds the ID token to its access token.
	// Spec: oidc / at_hash binds the access token
	if c["at_hash"] != jose.HalfHash(jose.RS256, out["access_token"].(string)) {
		t.Fatal("at_hash does not match the access token")
	}

	// A refresh token belongs to its client.
	e.srv.store.PutClient(&store.Client{ID: "other", Secret: "other-secret", RedirectURIs: []string{"http://o.test/cb"}, MFA: store.MFAOptional}, true)
	st, out = e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {out["refresh_token"].(string)}}, "other", "other-secret")
	// Spec: oidc / Another client's refresh token
	wantOAuthError(t, "other client's refresh token", st, out, 400, "invalid_grant")
	st, out = refresh("no-such-token")
	// Spec: oidc / Unknown refresh token
	wantOAuthError(t, "unknown refresh token", st, out, 400, "invalid_grant")

	// Disabled users can't refresh.
	_, tok = e.webTokens(offline)
	alice := e.user("alice")
	e.srv.store.UpdateUser(alice.ID, func(u *store.User) error { u.Disabled = true; return nil })
	st, out = refresh(tok["refresh_token"].(string))
	// Spec: oidc / User disabled before refresh
	wantOAuthError(t, "disabled user", st, out, 400, "invalid_grant")
}

func TestClientCredentialsToken(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	st, tok := e.token(url.Values{"grant_type": {"client_credentials"}}, "web", "web-secret")
	// Spec: oidc / Client credentials
	if st != 200 || tok["refresh_token"] != nil || tok["id_token"] != nil || tok["scope"] != nil || tok["token_type"] != "Bearer" {
		t.Fatalf("client_credentials: %d %v", st, tok)
	}
	h, c, err := e.srv.keys().set.Verify(tok["access_token"].(string))
	if err != nil || h.Typ != "at+jwt" || c["sub"] != "web" || c["client_id"] != "web" || c["aud"] != "web" || c["iss"] != e.ts.URL {
		t.Fatalf("access token %+v %v %v", h, c, err)
	}
	if _, ok := c["auth_time"]; ok {
		t.Fatal("client token carries auth_time")
	}
	// Spec: oidc / Default lifetime
	if exp := tok["expires_in"].(float64); exp < 3500 || exp > 3600 {
		t.Fatalf("expires_in %v", exp)
	}
	// It is not a user token.
	st, _, out := e.call("GET", "/userinfo", nil, bearer(tok["access_token"].(string)))
	// Spec: oidc / Client-credentials token
	wantOAuthError(t, "userinfo with client token", st, out, 401, "invalid_token")
}

// ---- fault injection ----

func TestOIDCFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")
	q := with(webQuery, "nonce", "n-42")
	tokens := func(fault string) map[string]any {
		t.Helper()
		e.setClientFault("web", fault)
		st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {b.code(q)}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
		if st != 200 {
			t.Fatalf("fault %q: token %d %v", fault, st, tok)
		}
		return tok
	}
	verify := func(tok string) map[string]any {
		t.Helper()
		_, c, err := e.srv.keys().set.Verify(tok)
		if err != nil {
			t.Fatalf("signature: %v", err)
		}
		return c
	}

	// Spec: fault-injection / No fault
	// Baseline: no fault.
	tok := tokens("")
	c := verify(tok["id_token"].(string))
	// Spec: oidc / Claims after a password sign-in
	if c["nonce"] != "n-42" || c["aud"] != "web" || c["iss"] != e.ts.URL || jose.CheckTimes(c, time.Now(), 0) != nil {
		t.Fatalf("baseline id_token %v", c)
	}
	if st, _, _ := e.call("GET", "/userinfo", nil, bearer(tok["access_token"].(string))); st != 200 {
		t.Fatalf("baseline userinfo %d", st)
	}

	// Spec: fault-injection / Expired tokens
	// expired: validly signed, but outside its lifetime.
	tok = tokens("expired")
	for _, name := range []string{"id_token", "access_token"} {
		c = verify(tok[name].(string))
		if err := jose.CheckTimes(c, time.Now(), time.Minute); err == nil {
			t.Fatalf("expired fault: %s is still valid", name)
		}
	}
	if tok["expires_in"].(float64) >= 0 {
		t.Fatalf("expired fault: expires_in %v", tok["expires_in"])
	}
	st, _, out := e.call("GET", "/userinfo", nil, bearer(tok["access_token"].(string)))
	// Spec: oidc / Expired, tampered or wrong-issuer token
	// Spec: fault-injection / Faulty access token at userinfo
	wantOAuthError(t, "userinfo with expired token", st, out, 401, "invalid_token")

	// Spec: fault-injection / Wrong audience or issuer
	// wrong_issuer.
	tok = tokens("wrong_issuer")
	if c = verify(tok["id_token"].(string)); c["iss"] == e.ts.URL || c["aud"] != "web" {
		t.Fatalf("wrong_issuer id_token %v", c)
	}
	st, _, out = e.call("GET", "/userinfo", nil, bearer(tok["access_token"].(string)))
	// Spec: oidc / Expired, tampered or wrong-issuer token
	wantOAuthError(t, "userinfo with wrong-issuer token", st, out, 401, "invalid_token")

	// Spec: fault-injection / Wrong audience or issuer
	// wrong_audience.
	tok = tokens("wrong_audience")
	if c = verify(tok["id_token"].(string)); c["aud"] == "web" || c["azp"] != "web" || c["iss"] != e.ts.URL {
		t.Fatalf("wrong_audience id_token %v", c)
	}

	// Spec: fault-injection / Invalid signature
	// bad_signature: neither token verifies.
	tok = tokens("bad_signature")
	for _, name := range []string{"id_token", "access_token"} {
		if _, _, err := e.srv.keys().set.Verify(tok[name].(string)); err == nil {
			t.Fatalf("bad_signature fault: %s verifies", name)
		}
	}
	st, _, out = e.call("GET", "/userinfo", nil, bearer(tok["access_token"].(string)))
	// Spec: oidc / Expired, tampered or wrong-issuer token
	wantOAuthError(t, "userinfo with tampered token", st, out, 401, "invalid_token")

	// Spec: fault-injection / Nonce faults
	// Nonce faults.
	if c = verify(tokens("missing_nonce")["id_token"].(string)); c["nonce"] != nil {
		t.Fatalf("missing_nonce: nonce %v", c["nonce"])
	}
	if c = verify(tokens("wrong_nonce")["id_token"].(string)); c["nonce"] == nil || c["nonce"] == "n-42" {
		t.Fatalf("wrong_nonce: nonce %v", c["nonce"])
	}
	// Spec: fault-injection / Unknown fault name
	// An unknown fault name changes nothing.
	if c = verify(tokens("no-such-fault")["id_token"].(string)); c["nonce"] != "n-42" || c["aud"] != "web" || c["iss"] != e.ts.URL {
		t.Fatalf("unknown fault altered the token: %v", c)
	}
}

// ---- /userinfo ----

func TestUserinfo(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, tok := e.webTokens(with(webQuery, "scope", "openid profile email groups"))
	at := tok["access_token"].(string)

	st, hdr, out := e.call("GET", "/userinfo", nil, nil)
	// Spec: oidc / No token
	wantOAuthError(t, "no token", st, out, 401, "invalid_request")
	if hdr.Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("WWW-Authenticate %q", hdr.Get("WWW-Authenticate"))
	}
	st, hdr, out = e.call("GET", "/userinfo", nil, bearer("garbage"))
	// Spec: oidc / Garbage token
	wantOAuthError(t, "garbage token", st, out, 401, "invalid_token")
	if !strings.Contains(hdr.Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Fatalf("WWW-Authenticate %q", hdr.Get("WWW-Authenticate"))
	}
	// An ID token is not an access token.
	st, _, out = e.call("GET", "/userinfo", nil, bearer(tok["id_token"].(string)))
	// Spec: oidc / ID token as bearer
	wantOAuthError(t, "id_token as bearer", st, out, 401, "invalid_token")
	// Basic auth is not a bearer token; a GET ignores access_token in a body.
	st, _, out = e.call("GET", "/userinfo", nil, basic("web", "web-secret"))
	// Spec: oidc / No token
	wantOAuthError(t, "basic auth", st, out, 401, "invalid_request")

	alice := e.user("alice")
	// Spec: oidc / Token in the header
	// Spec: oidc / Full scope
	for name, prep := range map[string]func(*http.Request){
		"Bearer":                    bearer(at),
		"bearer (case-insensitive)": func(r *http.Request) { r.Header.Set("Authorization", "bearer  "+at) },
	} {
		st, _, out = e.call("GET", "/userinfo", nil, prep)
		if st != 200 || out["sub"] != alice.ID || out["preferred_username"] != "alice" || out["name"] != "Alice" ||
			out["email"] != "alice@x.test" || out["email_verified"] != true || out["dept"] != "R&D" {
			t.Fatalf("%s: %d %v", name, st, out)
		}
		if g, _ := out["groups"].([]any); len(g) != 1 || g[0] != "eng" {
			t.Fatalf("%s: groups %v", name, out["groups"])
		}
	}
	// POST with the token in the form body.
	// Spec: oidc / Token in a POST body
	st, _, out = e.call("POST", "/userinfo", url.Values{"access_token": {at}}, nil)
	if st != 200 || out["sub"] != alice.ID {
		t.Fatalf("POST userinfo: %d %v", st, out)
	}

	// Claims follow the granted scope.
	_, tok2 := e.webTokens(with(webQuery, "scope", "openid"))
	st, _, out = e.call("GET", "/userinfo", nil, bearer(tok2["access_token"].(string)))
	// Spec: oidc / openid only
	if st != 200 || out["sub"] != alice.ID || out["name"] != nil || out["email"] != nil || out["groups"] != nil || out["dept"] != "R&D" {
		t.Fatalf("openid-only userinfo: %d %v", st, out)
	}

	// A disabled or deleted user's token stops working.
	e.srv.store.UpdateUser(alice.ID, func(u *store.User) error { u.Disabled = true; return nil })
	st, _, out = e.call("GET", "/userinfo", nil, bearer(at))
	wantOAuthError(t, "disabled user", st, out, 401, "invalid_token")
	e.srv.store.DeleteUser(alice.ID)
	st, _, out = e.call("GET", "/userinfo", nil, bearer(at))
	// Spec: oidc / Disabled or deleted user
	wantOAuthError(t, "deleted user", st, out, 401, "invalid_token")
}

// ---- /introspect and /revoke ----

func TestIntrospectAndRevoke(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.srv.store.PutClient(&store.Client{ID: "other", Secret: "other-secret", RedirectURIs: []string{"http://o.test/cb"}, MFA: store.MFAOptional}, true)
	_, tok := e.webTokens(webQuery)
	// Spec changed: refresh tokens need offline_access. The access token
	// keeps the scope openid profile email; the refresh token comes from a
	// second sign-in that asks for offline access.
	_, offline := e.webTokens(with(webQuery, "scope", "openid offline_access"))
	at, rt := tok["access_token"].(string), offline["refresh_token"].(string)
	alice := e.user("alice")
	introspect := func(token string) map[string]any {
		t.Helper()
		st, _, out := e.call("POST", "/introspect", url.Values{"token": {token}}, basic("web", "web-secret"))
		if st != 200 {
			t.Fatalf("introspect: %d %v", st, out)
		}
		return out
	}

	// Client authentication is required.
	st, _, out := e.call("POST", "/introspect", url.Values{"token": {at}}, nil)
	// Spec: oidc / No or wrong credentials
	wantOAuthError(t, "introspect without auth", st, out, 401, "invalid_client")
	st, _, out = e.call("POST", "/introspect", url.Values{"token": {at}}, basic("web", "wrong"))
	wantOAuthError(t, "introspect with bad secret", st, out, 401, "invalid_client")
	st, _, out = e.call("POST", "/revoke", url.Values{"token": {rt}}, basic("web", "wrong"))
	// Spec: oidc / No or wrong credentials
	wantOAuthError(t, "revoke with bad secret", st, out, 401, "invalid_client")
	for _, p := range []string{"/introspect", "/revoke"} {
		st, _, out = e.call("POST", p, nil, func(r *http.Request) { r.URL.RawQuery = "%zz" })
		// Spec: oidc / Unparsable request (introspection and revocation)
		wantOAuthError(t, p+" malformed", st, out, 400, "invalid_request")
	}

	// Spec: oidc / Access token for a user
	// Spec: oidc / Access token
	if out = introspect(at); out["active"] != true || out["token_type"] != "access_token" || out["sub"] != alice.ID ||
		out["client_id"] != "web" || out["scope"] != "openid profile email" || out["iss"] != e.ts.URL {
		t.Fatalf("access token introspection %v", out)
	}
	// Spec: oidc / Refresh token
	if out = introspect(rt); out["active"] != true || out["token_type"] != "refresh_token" || out["sub"] != alice.ID || out["client_id"] != "web" {
		t.Fatalf("refresh token introspection %v", out)
	}
	for name, bad := range map[string]string{"garbage": "garbage", "empty": "", "id_token": tok["id_token"].(string), "tampered": jose.Tamper(at)} {
		// Spec: oidc / Unknown, empty, tampered or ID token
		if out = introspect(bad); out["active"] != false || len(out) != 1 {
			t.Fatalf("%s token introspection %v", name, out)
		}
	}
	// An expired access token is inactive.
	e.setClientFault("web", "expired")
	_, expired := e.webTokens(webQuery)
	// Spec: oidc / Expired access token
	if out = introspect(expired["access_token"].(string)); out["active"] != false {
		t.Fatalf("expired token introspection %v", out)
	}
	e.setClientFault("web", "")

	// Another client can't revoke web's refresh token.
	st, _, _ = e.call("POST", "/revoke", url.Values{"token": {rt}}, basic("other", "other-secret"))
	// Spec: oidc / Another client revokes
	if st != 200 || introspect(rt)["active"] != true {
		t.Fatalf("foreign revoke: status %d, active %v", st, introspect(rt)["active"])
	}
	// Unknown tokens are accepted silently (RFC 7009).
	// Spec: oidc / Unknown token
	if st, _, _ = e.call("POST", "/revoke", url.Values{"token": {"no-such-token"}}, basic("web", "web-secret")); st != 200 {
		t.Fatalf("revoke unknown: %d", st)
	}
	// The owner can; the token is then dead.
	if st, _, _ = e.call("POST", "/revoke", url.Values{"token": {rt}}, basic("web", "web-secret")); st != 200 {
		t.Fatalf("revoke: %d", st)
	}
	if out = introspect(rt); out["active"] != false {
		t.Fatalf("revoked token still active: %v", out)
	}
	st, out = e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "web", "web-secret")
	// Spec: oidc / Owner revokes
	wantOAuthError(t, "refresh after revoke", st, out, 400, "invalid_grant")
}

func htmlUnescape(s string) string { return html.UnescapeString(s) }
