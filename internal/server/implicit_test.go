package server

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/totp"
)

// Implicit and hybrid flows (openspec change implicit-hybrid-flows).

// implicitSPA turns on the switches for client spa, with the second factor
// optional so a password sign-in completes. A switch is on when its
// argument is.
func implicitSPA(idToken, accessToken bool) func(*config.Config) {
	return func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "spa" {
				c.Clients[i].ImplicitIDToken, c.Clients[i].ImplicitAccessToken = idToken, accessToken
				c.Clients[i].MFA = "optional"
			}
		}
	}
}

// implicitQuery is an implicit request from spa for an ID token.
var implicitQuery = url.Values{"client_id": {"spa"}, "redirect_uri": {"http://spa.test/cb"}, "response_type": {"id_token"},
	"scope": {"openid profile"}, "nonce": {"n1"}, "state": {"s1"}}

// fragmentParams checks that res is a 303 to the client and returns the
// parameters in the fragment of its Location. The query of the Location
// must not hold any response parameter.
func fragmentParams(t *testing.T, res *http.Response) url.Values {
	t.Helper()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected redirect to client, got %d", res.StatusCode)
	}
	u, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"code", "id_token", "access_token", "error", "state", "iss"} {
		if u.Query().Has(k) {
			t.Fatalf("%s in the query of %s", k, u)
		}
	}
	f, err := url.ParseQuery(u.EscapedFragment())
	if err != nil {
		t.Fatalf("fragment of %s: %v", u, err)
	}
	return f
}

// atSignIn reports whether res, after IdP-internal redirects, is the
// sign-in page.
func atSignIn(b *browser, res *http.Response) bool {
	res, body := b.follow(res, "")
	return res.StatusCode == 200 && strings.Contains(body, `name="password"`)
}

func TestSeedImplicitSwitches(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{config.SeedCreate, config.SeedOverwrite} {
		t.Run(mode, func(t *testing.T) {
			start := restarts(t, mode)
			e := start(implicitSPA(true, true))
			c, err := e.srv.store.Client("spa")
			if err != nil || !c.ImplicitIDToken || !c.ImplicitAccessToken {
				t.Fatalf("seeded spa: %+v %v", c, err)
			}
			if w, _ := e.srv.store.Client("web"); w.ImplicitIDToken || w.ImplicitAccessToken {
				t.Fatalf("web has switches on: %+v", w)
			}
			// A runtime edit survives a restart in create mode and is
			// replaced in overwrite mode.
			c.ImplicitIDToken, c.ImplicitAccessToken = false, false
			if err := e.srv.store.PutClient(c, false); err != nil {
				t.Fatal(err)
			}
			e = start(implicitSPA(true, true))
			c, _ = e.srv.store.Client("spa")
			want := mode == config.SeedOverwrite
			if c.ImplicitIDToken != want || c.ImplicitAccessToken != want {
				t.Fatalf("after restart in %s mode: %v %v", mode, c.ImplicitIDToken, c.ImplicitAccessToken)
			}
		})
	}
}

// Spec: oidc / Set in the configuration
func TestImplicitSetInConfiguration(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, implicitSPA(true, false))
	b := e.browser()
	if res, _ := b.get("/authorize?" + implicitQuery.Encode()); !atSignIn(b, res) {
		t.Fatalf("id_token request from spa did not reach sign-in: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestParseResponseType(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		in   string
		want responseType
		ok   bool
	}{
		{"code", responseType{code: true}, true},
		{"id_token", responseType{idToken: true}, true},
		{"id_token token", responseType{idToken: true, token: true}, true},
		{"token id_token", responseType{idToken: true, token: true}, true},
		{"code id_token", responseType{code: true, idToken: true}, true},
		{"id_token code", responseType{code: true, idToken: true}, true},
		{"code token", responseType{code: true, token: true}, true},
		{"token code", responseType{code: true, token: true}, true},
		{"code id_token token", responseType{code: true, idToken: true, token: true}, true},
		{"token id_token code", responseType{code: true, idToken: true, token: true}, true},
		{"  code   id_token ", responseType{code: true, idToken: true}, true},
		{"", responseType{}, false},
		{"token", responseType{}, false},
		{"none", responseType{}, false},
		{"code none", responseType{}, false},
		{"code code", responseType{}, false},
		{"id_token id_token", responseType{}, false},
		{"code id_token token token", responseType{}, false},
		{"code foo", responseType{}, false},
		{"CODE", responseType{}, false},
	} {
		got, ok := parseResponseType(c.in)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("parseResponseType(%q) = %+v %v, want %+v %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

// Spec: oidc / Hybrid flow allowed
func TestImplicitHybridAllowed(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, implicitSPA(true, false))
	b := e.browser()
	_, challenge := pkce()
	q := with(implicitQuery, "response_type", "id_token code", "scope", "openid", "code_challenge", challenge, "code_challenge_method", "S256")
	_, body := b.follow(b.get("/authorize?" + q.Encode()))
	res, _ := b.follow(b.password(body, "alice", "alice-pass"))
	if loc := res.Header.Get("Location"); !strings.HasPrefix(loc, "http://spa.test/cb#") {
		t.Fatalf("redirected to %s", loc)
	}
	f := fragmentParams(t, res)
	if f.Get("code") == "" || f.Get("id_token") == "" || f.Get("state") != "s1" || f.Get("iss") != e.ts.URL {
		t.Fatalf("fragment %v", f)
	}
}

func TestImplicitNotAllowed(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, implicitSPA(true, false))
	// Spec: oidc / Client not allowed (implicit and hybrid)
	b := e.browser()
	q := with(implicitQuery, "client_id", "web", "redirect_uri", "http://app.test/cb")
	res, _ := b.get("/authorize?" + q.Encode())
	f := fragmentParams(t, res)
	if f.Get("error") != "unauthorized_client" || f.Has("id_token") || f.Get("state") != "s1" {
		t.Fatalf("web asking for id_token: %v", f)
	}
	// Spec: oidc / Only ID tokens allowed
	b = e.browser()
	res, _ = b.get("/authorize?" + with(implicitQuery, "response_type", "id_token token").Encode())
	f = fragmentParams(t, res)
	if f.Get("error") != "unauthorized_client" || f.Has("id_token") || f.Has("access_token") {
		t.Fatalf("spa asking for an access token: %v", f)
	}
}

// Spec: oidc / Token alone
func TestImplicitTokenAlone(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, implicitSPA(true, true))
	for _, rt := range []string{"token", "none"} {
		res, _ := e.browser().get("/authorize?" + with(implicitQuery, "response_type", rt).Encode())
		if got := callbackParams(t, res).Get("error"); got != "unsupported_response_type" {
			t.Errorf("response_type=%s: error %q", rt, got)
		}
	}
}

func TestImplicitResponseModes(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		implicitSPA(true, false)(c)
		for i := range c.Clients {
			if c.Clients[i].ClientID == "spa" {
				c.Clients[i].RedirectURIs = append(c.Clients[i].RedirectURIs, "http://spa.test/cb?tenant=a")
			}
		}
	})
	b, _ := e.signIn("alice", "alice-pass")

	// Spec: oidc / Tokens in the fragment
	res, _ := b.get("/authorize?" + with(implicitQuery, "redirect_uri", "http://spa.test/cb?tenant=a").Encode())
	if loc := res.Header.Get("Location"); !strings.HasPrefix(loc, "http://spa.test/cb?tenant=a#") {
		t.Fatalf("Location %s, want the redirect URI with its query unchanged", loc)
	}
	f := fragmentParams(t, res)
	if f.Get("id_token") == "" || f.Get("state") != "s1" || f.Get("iss") != e.ts.URL {
		t.Fatalf("fragment %v", f)
	}

	// Spec: oidc / Code in the fragment
	res, _ = b.get("/authorize?" + with(webQuery, "response_mode", "fragment", "state", "s2").Encode())
	f = fragmentParams(t, res)
	if f.Get("code") == "" || f.Get("state") != "s2" || f.Get("iss") != e.ts.URL {
		t.Fatalf("code by fragment: %v", f)
	}
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {f.Get("code")}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 || tok["id_token"] == nil {
		t.Fatalf("code from the fragment not redeemable: %d %v", st, tok)
	}

	// Spec: oidc / Query refused for tokens
	res, _ = b.get("/authorize?" + with(implicitQuery, "response_mode", "query").Encode())
	f = fragmentParams(t, res)
	if f.Get("error") != "invalid_request" || strings.Contains(res.Header.Get("Location"), "id_token=") {
		t.Fatalf("response_mode=query for an ID token: %s", res.Header.Get("Location"))
	}

	// Spec: oidc / Tokens by form post
	_, challenge := pkce()
	q := with(implicitQuery, "response_type", "code id_token", "response_mode", "form_post", "code_challenge", challenge, "code_challenge_method", "S256")
	res, body := b.get("/authorize?" + q.Encode())
	if res.StatusCode != 200 || !strings.Contains(body, `action="http://spa.test/cb"`) {
		t.Fatalf("form_post: %d\n%s", res.StatusCode, body)
	}
	fields := map[string]string{}
	for _, m := range regexp.MustCompile(`name="(\w+)" value="([^"]*)"`).FindAllStringSubmatch(body, -1) {
		fields[m[1]] = htmlUnescape(m[2])
	}
	if fields["code"] == "" || fields["id_token"] == "" || fields["state"] != "s1" || fields["iss"] != e.ts.URL {
		t.Fatalf("form_post fields %v", fields)
	}

	// Spec: oidc / Error in the fragment
	res, _ = e.browser().get("/authorize?" + with(implicitQuery, "prompt", "none").Encode())
	if f := fragmentParams(t, res); f.Get("error") != "login_required" || f.Has("id_token") {
		t.Fatalf("prompt=none without a session: %v", f)
	}
}

// halfHash is at_hash/c_hash computed here with crypto/sha256, not with
// jose.HalfHash.
func halfHash(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

// jwksClaims verifies tok with crypto/rsa against the key rebuilt from the
// published JWKS (independent of our own verifier) and returns its claims.
// It does not check times.
func (e *env) jwksClaims(tok string) map[string]any {
	e.t.Helper()
	_, _, jwks := e.call("GET", "/jwks", nil, nil)
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		e.t.Fatalf("not a JWS: %s", tok)
	}
	var h, claims map[string]any
	hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
	cb, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if json.Unmarshal(hb, &h) != nil || json.Unmarshal(cb, &claims) != nil || h["alg"] != "RS256" {
		e.t.Fatalf("token header %s, claims %s", hb, cb)
	}
	for _, k := range jwks["keys"].([]any) {
		jwk := k.(map[string]any)
		if jwk["kid"] != h["kid"] {
			continue
		}
		nb, _ := base64.RawURLEncoding.DecodeString(jwk["n"].(string))
		eb, _ := base64.RawURLEncoding.DecodeString(jwk["e"].(string))
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())}
		sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
			e.t.Fatalf("token does not verify with the published key: %v", err)
		}
		return claims
	}
	e.t.Fatalf("kid %v is not published", h["kid"])
	return nil
}

// implicitFragment sends q from browser b, which is signed in, and returns
// the fragment of the answer.
func implicitFragment(t *testing.T, b *browser, q url.Values) url.Values {
	t.Helper()
	res, _ := b.get("/authorize?" + q.Encode())
	return fragmentParams(t, res)
}

func TestImplicitNonceAndScope(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, implicitSPA(true, false))
	b, _ := e.signIn("alice", "alice-pass")
	// Spec: oidc / Nonce returned
	f := implicitFragment(t, b, implicitQuery)
	if c := e.jwksClaims(f.Get("id_token")); c["nonce"] != "n1" {
		t.Fatalf("nonce %v", c["nonce"])
	}
	// Spec: oidc / Missing nonce
	f = implicitFragment(t, b, with(implicitQuery, "nonce", ""))
	if f.Get("error") != "invalid_request" || f.Has("id_token") {
		t.Fatalf("without a nonce: %v", f)
	}
	// Spec: oidc / Missing openid scope
	_, challenge := pkce()
	f = implicitFragment(t, b, with(implicitQuery, "response_type", "code id_token", "scope", "profile", "code_challenge", challenge))
	if f.Get("error") != "invalid_request" || f.Has("id_token") || f.Has("code") {
		t.Fatalf("without openid: %v", f)
	}
}

func TestImplicitTokenClaims(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, implicitSPA(true, true))
	alice := e.user("alice")
	b, _ := e.signIn("alice", "alice-pass")
	_, challenge := pkce()

	// Spec: oidc / Hashes in a hybrid response
	f := implicitFragment(t, b, with(implicitQuery, "response_type", "code id_token token", "scope", "openid email", "code_challenge", challenge))
	code, at := f.Get("code"), f.Get("access_token")
	if code == "" || at == "" {
		t.Fatalf("fragment %v", f)
	}
	c := e.jwksClaims(f.Get("id_token"))
	if c["c_hash"] != halfHash(code) || c["at_hash"] != halfHash(at) {
		t.Fatalf("c_hash %v at_hash %v, want %s %s", c["c_hash"], c["at_hash"], halfHash(code), halfHash(at))
	}
	if c["aud"] != "spa" || c["iss"] != e.ts.URL || c["nonce"] != "n1" || c["sub"] != alice.ID || c["email"] != "alice@x.test" {
		t.Fatalf("ID token claims %v", c)
	}

	// Spec: oidc / ID token alone
	f = implicitFragment(t, b, with(implicitQuery, "scope", "openid profile"))
	c = e.jwksClaims(f.Get("id_token"))
	if c["preferred_username"] != "alice" || c["at_hash"] != nil || c["c_hash"] != nil || f.Has("access_token") || f.Has("code") {
		t.Fatalf("id_token alone: %v / %v", f, c)
	}

	// Spec: oidc / No ID token for code token
	f = implicitFragment(t, b, with(implicitQuery, "response_type", "code token", "scope", "openid", "code_challenge", challenge))
	if f.Get("code") == "" || f.Get("access_token") == "" || f.Has("id_token") {
		t.Fatalf("code token: %v", f)
	}
}

func TestImplicitAccessTokenAndCode(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, implicitSPA(true, true))
	b, _ := e.signIn("alice", "alice-pass")

	// Spec: oidc / Access token works at userinfo
	f := implicitFragment(t, b, with(implicitQuery, "response_type", "id_token token", "scope", "openid email"))
	exp, _ := strconv.Atoi(f.Get("expires_in"))
	if f.Get("token_type") != "Bearer" || exp <= 0 || f.Get("scope") != "openid email" {
		t.Fatalf("fragment %v", f)
	}
	if st, info := e.userinfo(f.Get("access_token")); st != 200 || info["email"] != "alice@x.test" {
		t.Fatalf("userinfo: %d %v", st, info)
	}

	// Spec: oidc / No refresh token
	verifier, challenge := pkce()
	f = implicitFragment(t, b, with(implicitQuery, "response_type", "code id_token token", "scope", "openid offline_access", "code_challenge", challenge, "code_challenge_method", "S256"))
	if f.Get("access_token") == "" || f.Has("refresh_token") {
		t.Fatalf("fragment %v", f)
	}

	// Spec: oidc / Hybrid code redeemed
	f = implicitFragment(t, b, with(implicitQuery, "response_type", "code id_token", "scope", "openid", "code_challenge", challenge, "code_challenge_method", "S256"))
	first := e.jwksClaims(f.Get("id_token"))
	redeem := url.Values{"grant_type": {"authorization_code"}, "code": {f.Get("code")}, "client_id": {"spa"},
		"code_verifier": {verifier}, "redirect_uri": {"http://spa.test/cb"}}
	st, tok := e.token(redeem, "", "")
	if st != 200 {
		t.Fatalf("redeeming the hybrid code: %d %v", st, tok)
	}
	if c := e.idClaims(tok["id_token"].(string)); c["nonce"] != "n1" || c["sub"] != first["sub"] {
		t.Fatalf("ID token from the token endpoint %v, first %v", c, first)
	}
	// Spec: oidc / Hybrid code used twice
	st, tok = e.token(redeem, "", "")
	wantOAuthError(t, "hybrid code used twice", st, tok, 400, "invalid_grant")
}

func TestImplicitPKCE(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, implicitSPA(true, false))
	// Spec: oidc / Public client hybrid request without a code challenge
	res, _ := e.browser().get("/authorize?" + with(implicitQuery, "response_type", "code id_token").Encode())
	if f := fragmentParams(t, res); f.Get("error") != "invalid_request" || f.Has("code") {
		t.Fatalf("hybrid without PKCE: %v", f)
	}
	// Spec: oidc / Public client implicit request without a code challenge
	b := e.browser()
	if res, _ := b.get("/authorize?" + implicitQuery.Encode()); !atSignIn(b, res) {
		t.Fatalf("implicit request without PKCE did not proceed: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
}

// Spec: oidc / MFA requested
func TestImplicitMFA(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, implicitSPA(true, false))
	b := e.browser()
	_, body := b.follow(b.get("/authorize?" + with(implicitQuery, "acr_values", "mfa").Encode()))
	_, body = b.follow(b.password(body, "bob", "bob-pass"))
	if !strings.Contains(body, "authenticator app") {
		t.Fatal("expected the TOTP page")
	}
	code, _ := totp.Code(bobSeed, time.Now())
	res, _ := b.follow(b.post("/login/totp", url.Values{"flow": {match(t, reFlow, body)}, "code": {code}}))
	if c := e.jwksClaims(fragmentParams(t, res).Get("id_token")); c["acr"] != "mfa" {
		t.Fatalf("acr %v", c["acr"])
	}
}

// Spec: oidc / Consent declined (implicit and hybrid)
func TestImplicitConsentDeclined(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { implicitSPA(true, false)(c); consentFor("spa")(c) })
	b, _ := e.signIn("alice", "alice-pass")
	_, form := b.consentPage(implicitQuery)
	res, _ := b.answer(form, "decline")
	if f := fragmentParams(t, res); f.Get("error") != "access_denied" || f.Has("id_token") {
		t.Fatalf("declined: %v", f)
	}
}

// decodeClaims returns the claims of a JWT without verifying it.
func decodeClaims(t *testing.T, tok string) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWS: %q", tok)
	}
	var c map[string]any
	b, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// verifies reports whether tok verifies with the published key.
func (e *env) verifies(tok string) bool {
	_, _, err := e.srv.keys().set.Verify(tok)
	return err == nil
}

func TestImplicitFaults(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, implicitSPA(true, true))
	b, _ := e.signIn("alice", "alice-pass")
	now := time.Now().Unix()
	// What each fault breaks; everything else must be right.
	type broken struct{ signature, issuer, audience, nonce, lifetime bool }
	for _, c := range []struct {
		fault string
		want  broken
	}{
		// Spec: oidc / No fault
		{"", broken{}},
		// Spec: oidc / Each fault
		{faultExpired, broken{lifetime: true}},
		{faultWrongAudience, broken{audience: true}},
		{faultWrongIssuer, broken{issuer: true}},
		{faultBadSignature, broken{signature: true}},
		{faultMissingNonce, broken{nonce: true}},
		{faultWrongNonce, broken{nonce: true}},
	} {
		e.setClientFault("spa", c.fault)
		f := implicitFragment(t, b, with(implicitQuery, "response_type", "id_token token", "scope", "openid"))
		at, id := f.Get("access_token"), f.Get("id_token")
		ac, ic := decodeClaims(t, at), decodeClaims(t, id)
		expiresIn, _ := strconv.Atoi(f.Get("expires_in"))
		got := broken{
			signature: !e.verifies(at) || !e.verifies(id),
			issuer:    ac["iss"] != e.ts.URL || ic["iss"] != e.ts.URL,
			audience:  ac["aud"] != "spa" || ic["aud"] != "spa",
			nonce:     ic["nonce"] != "n1",
			lifetime:  ac["exp"].(float64) <= float64(now) || ic["exp"].(float64) <= float64(now) || expiresIn <= 0,
		}
		if got != c.want {
			t.Errorf("fault %q: broken %+v, want %+v", c.fault, got, c.want)
		}
		if ic["azp"] != "spa" || ic["at_hash"] != halfHash(at) || ic["sub"] != e.user("alice").ID {
			t.Errorf("fault %q: azp %v, at_hash %v (want %s), sub %v", c.fault, ic["azp"], ic["at_hash"], halfHash(at), ic["sub"])
		}
		if c.fault == "" {
			e.jwksClaims(at)
			e.jwksClaims(id)
		}
	}
}

func TestWrongHashFault(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, implicitSPA(true, true))
	alice := e.user("alice")
	// Spec: oidc / Wrong hashes from the authorization endpoint
	e.setClientFault("spa", faultWrongHash)
	b, _ := e.signIn("alice", "alice-pass")
	_, challenge := pkce()
	f := implicitFragment(t, b, with(implicitQuery, "response_type", "code id_token token", "scope", "openid", "code_challenge", challenge))
	c := e.jwksClaims(f.Get("id_token"))
	if c["c_hash"] == nil || c["at_hash"] == nil || c["c_hash"] == halfHash(f.Get("code")) || c["at_hash"] == halfHash(f.Get("access_token")) {
		t.Fatalf("wrong_hash: c_hash %v at_hash %v", c["c_hash"], c["at_hash"])
	}
	if c["iss"] != e.ts.URL || c["aud"] != "spa" || c["nonce"] != "n1" || c["sub"] != alice.ID {
		t.Fatalf("wrong_hash changed other claims: %v", c)
	}
	e.jwksClaims(f.Get("access_token"))

	// Spec: oidc / Wrong at_hash from the token endpoint
	e.setClientFault("web", faultWrongHash)
	_, tok := e.webTokens(with(webQuery, "nonce", "n2"))
	c = e.jwksClaims(tok["id_token"].(string))
	if c["at_hash"] == nil || c["at_hash"] == halfHash(tok["access_token"].(string)) {
		t.Fatalf("wrong_hash at the token endpoint: at_hash %v", c["at_hash"])
	}
	if c["iss"] != e.ts.URL || c["aud"] != "web" || c["nonce"] != "n2" || c["sub"] != alice.ID {
		t.Fatalf("wrong_hash changed other claims: %v", c)
	}
}

// Under bad_signature only the signatures are wrong: the ID token's at_hash
// matches the (tampered) access token the client gets, at the token
// endpoint as at the authorization endpoint.
func TestBadSignatureKeepsAtHash(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.setClientFault("web", faultBadSignature)
	_, tok := e.webTokens(webQuery)
	at := tok["access_token"].(string)
	if c := decodeClaims(t, tok["id_token"].(string)); e.verifies(at) || c["at_hash"] != halfHash(at) {
		t.Fatalf("bad_signature: access token verifies %v, at_hash %v, want %s", e.verifies(at), c["at_hash"], halfHash(at))
	}
}

// Spec: oidc / Set in the admin UI
func TestImplicitAdminForm(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	if _, body := a.get("/admin/clients/web"); !strings.Contains(body, `name="implicit_id_token"`) || !strings.Contains(body, `name="implicit_access_token"`) ||
		strings.Contains(body, `name="implicit_id_token" checked`) {
		t.Fatalf("client page without the switches, or with them on:\n%s", body)
	}
	res, _ := a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "mfa": {"optional"},
		"implicit_id_token": {"on"}, "implicit_access_token": {"on"}})
	wantRedirect(t, "admin save", res, "/admin/clients/web?msg=saved")
	if c, _ := e.srv.store.Client("web"); !c.ImplicitIDToken || !c.ImplicitAccessToken {
		t.Fatalf("saved: %+v", c)
	}
	if _, body := a.get("/admin/clients/web"); !strings.Contains(body, `name="implicit_id_token" checked`) || !strings.Contains(body, `name="implicit_access_token" checked`) {
		t.Fatalf("client page does not show the switches on:\n%s", body)
	}
	b := e.browser()
	q := with(implicitQuery, "client_id", "web", "redirect_uri", "http://app.test/cb", "response_type", "id_token token")
	if res, _ := b.get("/authorize?" + q.Encode()); !atSignIn(b, res) {
		t.Fatalf("id_token token request from web did not reach sign-in: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
}

// Spec: oidc / Hybrid client registered
func TestImplicitRegistration(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://app.test/cb"],"response_types":["code id_token"],"grant_types":["authorization_code","implicit"]}`)
	if st != http.StatusCreated || mustJSON(out["response_types"]) != `["code id_token"]` || mustJSON(out["grant_types"]) != `["authorization_code","implicit"]` {
		t.Fatalf("register: %d %v", st, out)
	}
	id, _ := out["client_id"].(string)
	if st, read := e.regCall("GET", "/register/"+id, out["registration_access_token"].(string), ""); st != 200 || mustJSON(read["response_types"]) != `["code id_token"]` {
		t.Fatalf("read: %d %v", st, read)
	}
	q := url.Values{"client_id": {id}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code id_token"}, "scope": {"openid"}, "nonce": {"n"}}
	b := e.browser()
	if res, _ := b.get("/authorize?" + q.Encode()); !atSignIn(b, res) {
		t.Fatalf("code id_token request did not reach sign-in: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	res, _ := e.browser().get("/authorize?" + with(q, "response_type", "id_token token").Encode())
	if f := fragmentParams(t, res); f.Get("error") != "unauthorized_client" {
		t.Fatalf("id_token token: %v", f)
	}
}

// Spec: oidc / Inconsistent metadata
func TestImplicitRegistrationInconsistent(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	n := len(e.srv.store.Clients())
	for _, body := range []string{
		`{"redirect_uris":["http://app.test/cb"],"response_types":["id_token"],"grant_types":["authorization_code"]}`,
		`{"redirect_uris":["http://app.test/cb"],"response_types":["id_token"]}`,
		`{"redirect_uris":["http://app.test/cb"],"response_types":["code"],"grant_types":["authorization_code","implicit"]}`,
		`{"redirect_uris":["http://app.test/cb"],"response_types":["code id_token"],"grant_types":["implicit"]}`,
		`{"redirect_uris":["http://app.test/cb"],"response_types":["token"],"grant_types":["implicit"]}`,
		`{"redirect_uris":["http://app.test/cb"],"response_types":["none"],"grant_types":["implicit"]}`,
		`{"redirect_uris":["http://app.test/cb"],"response_types":["id_token","id_token"],"grant_types":["implicit"]}`,
	} {
		if st, out := e.regCall("POST", "/register", "", body); st != http.StatusBadRequest || out["error"] != "invalid_client_metadata" {
			t.Errorf("%s: %d %v, want 400 invalid_client_metadata", body, st, out)
		}
	}
	if len(e.srv.store.Clients()) != n {
		t.Fatal("inconsistent metadata created a client")
	}
}
