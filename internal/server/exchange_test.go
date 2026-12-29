package server

import (
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

// Token exchange (openspec change token-exchange).

const (
	tokenExchangeGrant = "urn:ietf:params:oauth:grant-type:token-exchange"
	jwtBearerGrant     = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	accessTokenType    = "urn:ietf:params:oauth:token-type:access_token"
)

// exchangeEnv has the API clients and the test API.
func exchangeEnv(t *testing.T, more ...func(*config.Config)) *env {
	return newEnvCfg(t, func(c *config.Config) {
		withAPIs(c)
		withAPI(c)
		for _, m := range more {
			m(c)
		}
	})
}

// subjectToken is an access token for alice with aud api-a.
func (e *env) subjectToken() string {
	e.t.Helper()
	return e.apiTestToken("api-a", "alice", "openid")["access_token"].(string)
}

// rfc8693 is a valid RFC 8693 exchange of tok for api-b's read scope.
func rfc8693(tok string, kv ...string) url.Values {
	return with(url.Values{"grant_type": {tokenExchangeGrant}, "subject_token": {tok},
		"subject_token_type": {accessTokenType}, "scope": {"api://api-b/read"}}, kv...)
}

// obo is a valid on-behalf-of request for tok and api-b's read scope.
func obo(tok string, kv ...string) url.Values {
	return with(url.Values{"grant_type": {jwtBearerGrant}, "requested_token_use": {"on_behalf_of"},
		"assertion": {tok}, "scope": {"api://api-b/read"}}, kv...)
}

// exchange posts a token request as api-a.
func (e *env) exchange(form url.Values) (int, map[string]any) {
	e.t.Helper()
	return e.token(form, "api-a", "api-a-secret")
}

func grantTypesOf(e *env) []string {
	var out []string
	for _, g := range e.discovery("/.well-known/openid-configuration")["grant_types_supported"].([]any) {
		out = append(out, g.(string))
	}
	return out
}

// Spec: oidc / Client not allowed (token exchange)
func TestExchangeClientNotAllowed(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t, func(c *config.Config) {
		for i := range c.Clients {
			c.Clients[i].TokenExchange = false
		}
	})
	tok := e.subjectToken()
	st, out := e.exchange(rfc8693(tok))
	wantOAuthError(t, "RFC 8693", st, out, 400, "unauthorized_client")
	st, out = e.exchange(obo(tok))
	wantOAuthError(t, "on-behalf-of", st, out, 400, "unauthorized_client")
	if g := grantTypesOf(e); slices.Contains(g, tokenExchangeGrant) || slices.Contains(g, jwtBearerGrant) {
		t.Fatalf("grant_types_supported %v", g)
	}
}

// Spec: oidc / Client allowed
func TestExchangeClientAllowed(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t)
	if g := grantTypesOf(e); !slices.Contains(g, tokenExchangeGrant) || !slices.Contains(g, jwtBearerGrant) {
		t.Fatalf("grant_types_supported %v", g)
	}
	// A profile's discovery lists only what its provider offers: Entra's
	// lists no grant types at all (entra-compatibility / Grants and
	// discovery as Entra's), while root discovery in Entra mode keeps both.
	te := exchangeEnv(t, withTenant)
	d := te.discovery("/" + tenant + "/v2.0/.well-known/openid-configuration")
	if g, has := d["grant_types_supported"]; has {
		t.Fatalf("tenant grant_types_supported %v", g)
	}
	if g := grantTypesOf(te); !slices.Contains(g, tokenExchangeGrant) || !slices.Contains(g, jwtBearerGrant) {
		t.Fatalf("root grant_types_supported in Entra mode %v", g)
	}
	// Okta's lists RFC 8693 but not on-behalf-of; Auth0's (root
	// discovery under the profile) neither.
	oe := newOkta(t, oktaBlock, withAPIs)
	if g := mustJSON(oe.discovery(oktaDefault + "/.well-known/openid-configuration")["grant_types_supported"]); !strings.Contains(g, tokenExchangeGrant) || strings.Contains(g, jwtBearerGrant) {
		t.Fatalf("Okta grant_types_supported %s", g)
	}
	if g := grantTypesOf(newAuth0(t, auth0Block, withAPIs)); slices.Contains(g, tokenExchangeGrant) || slices.Contains(g, jwtBearerGrant) {
		t.Fatalf("Auth0 grant_types_supported %v", g)
	}
}

// Spec: oidc / Exchange
func TestRFC8693Exchange(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t)
	st, out := e.exchange(rfc8693(e.subjectToken()))
	if st != 200 || out["issued_token_type"] != accessTokenType || out["token_type"] != "Bearer" || out["scope"] != "api://api-b/read" {
		t.Fatalf("exchange: %d %v", st, out)
	}
	if _, has := out["refresh_token"]; has {
		t.Fatal("refresh token issued")
	}
	if _, has := out["id_token"]; has {
		t.Fatal("ID token issued")
	}
	if at := e.idClaims(out["access_token"].(string)); at["aud"] != "api-b" || at["scope"] != "read" || at["client_id"] != "api-a" {
		t.Fatalf("access token %v", at)
	}
	// requested_token_type may name an access token.
	if st, out := e.exchange(rfc8693(e.subjectToken(), "requested_token_type", accessTokenType)); st != 200 {
		t.Fatalf("with requested_token_type: %d %v", st, out)
	}
}

// Spec: oidc / Audience only
func TestRFC8693AudienceOnly(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t)
	st, out := e.exchange(rfc8693(e.subjectToken(), "scope", "", "audience", "api-b"))
	if st != 200 {
		t.Fatalf("exchange: %d %v", st, out)
	}
	if at := e.idClaims(out["access_token"].(string)); at["aud"] != "api-b" || at["scope"] != "read write" {
		t.Fatalf("access token %v", at)
	}
	// audience may also name the API that scope names.
	if st, out := e.exchange(rfc8693(e.subjectToken(), "audience", "api-b")); st != 200 {
		t.Fatalf("scope and matching audience: %d %v", st, out)
	}
}

// Spec: oidc / Malformed exchange
func TestRFC8693Malformed(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t)
	tok := e.subjectToken()
	for name, form := range map[string]url.Values{
		"no subject_token":         rfc8693(tok, "subject_token", ""),
		"no subject_token_type":    rfc8693(tok, "subject_token_type", ""),
		"ID token type":            rfc8693(tok, "subject_token_type", "urn:ietf:params:oauth:token-type:id_token"),
		"actor_token without type": rfc8693(tok, "actor_token", tok),
		"actor_token_type":         rfc8693(tok, "actor_token_type", accessTokenType),
		"refresh token requested":  rfc8693(tok, "requested_token_type", "urn:ietf:params:oauth:token-type:refresh_token"),
	} {
		st, out := e.exchange(form)
		wantOAuthError(t, name, st, out, 400, "invalid_request")
	}
}

// Spec: oidc / Wrong target
func TestRFC8693WrongTarget(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t, func(c *config.Config) {
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "api-c", ClientSecret: "s", RedirectURIs: []string{"http://api-c.test/cb"}, APIScopes: []string{"read"}})
	})
	tok := e.subjectToken()
	for name, form := range map[string]url.Values{
		"other audience":     rfc8693(tok, "audience", "api-c"),
		"audience no API":    rfc8693(tok, "scope", "", "audience", "other"),
		"audience no client": rfc8693(tok, "scope", "", "audience", "nobody"),
		"resource of no API": rfc8693(tok, "resource", "https://api-b.test/"),
		"other resource":     rfc8693(tok, "resource", "api://api-c"),
	} {
		st, out := e.exchange(form)
		wantOAuthError(t, name, st, out, 400, "invalid_target")
	}
}

// Spec: oidc / On-behalf-of at the tenant endpoint
func TestOnBehalfOfTenant(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t, withTenant)
	st, out := e.tokenAt("/"+tenant+"/oauth2/v2.0/token", with(obo(e.subjectToken()), "scope", "api://api-b/.default"), "api-a", "api-a-secret")
	if st != 200 || out["token_type"] != "Bearer" {
		t.Fatalf("on-behalf-of: %d %v", st, out)
	}
	if _, has := out["issued_token_type"]; has {
		t.Fatalf("issued_token_type in an on-behalf-of answer: %v", out)
	}
	at := e.idClaims(out["access_token"].(string))
	if at["aud"] != "api-b" || at["scp"] != "read write" || at["azp"] != "api-a" || at["oid"] != objectID(tenant, e.user("alice").ID) {
		t.Fatalf("access token %v", at)
	}
	// The root token endpoint, with the secret in the form as MSAL sends
	// it, and the OIDC scopes MSAL adds: no ID token comes back, and, with
	// offline_access, a refresh token does (openspec change
	// obo-refresh-tokens).
	form := with(obo(e.subjectToken()), "scope", "api://api-b/read openid profile offline_access", "client_id", "api-a", "client_secret", "api-a-secret")
	st, out = e.token(form, "", "")
	if st != 200 || out["id_token"] != nil || out["refresh_token"] == nil {
		t.Fatalf("root on-behalf-of: %d %v", st, out)
	}
	if at := e.idClaims(out["access_token"].(string)); at["aud"] != "api-b" || at["scp"] != "read" {
		t.Fatalf("access token %v", at)
	}
}

// Spec: oidc / Missing on-behalf-of parameters
func TestOnBehalfOfMissing(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t)
	tok := e.subjectToken()
	for name, form := range map[string]url.Values{
		"no requested_token_use":    obo(tok, "requested_token_use", ""),
		"other requested_token_use": obo(tok, "requested_token_use", "other"),
		"no assertion":              obo(tok, "assertion", ""),
	} {
		st, out := e.exchange(form)
		wantOAuthError(t, name, st, out, 400, "invalid_request")
	}
}

// aliceAtAPIA signs alice in to api-a in a browser with password and TOTP
// and returns the browser and api-a's tokens.
func (e *env) aliceAtAPIA(scope string) (*browser, map[string]any) {
	e.t.Helper()
	e.enableTOTP("alice")
	b := e.browser()
	q := url.Values{"client_id": {"api-a"}, "redirect_uri": {"http://api-a.test/cb"}, "response_type": {"code"},
		"scope": {scope}, "state": {"s"}, "acr_values": {"mfa"}}
	_, body := b.follow(b.get("/authorize?" + q.Encode()))
	_, body = b.follow(b.password(body, "alice", "alice-pass"))
	res, _ := b.follow(b.post("/login/totp", url.Values{"flow": {match(e.t, reFlow, body)}, "code": {bobCode()}}))
	cb := callbackParams(e.t, res)
	st, tok := e.exchange(url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")}, "redirect_uri": {"http://api-a.test/cb"}})
	if st != 200 {
		e.t.Fatalf("api-a code: %d %v %v", st, tok, cb)
	}
	return b, tok
}

// Spec: oidc / Token for another audience
func TestExchangeOtherAudience(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t)
	webTok := e.apiTestToken("web", "alice", "openid")["access_token"].(string)
	st, out := e.exchange(rfc8693(webTok))
	wantOAuthError(t, "RFC 8693", st, out, 400, "invalid_grant")
	st, out = e.exchange(obo(webTok))
	wantOAuthError(t, "on-behalf-of", st, out, 400, "invalid_grant")
	// A token for api-b (the target) is not api-a's either.
	apiTok := e.apiTestToken("web", "alice", "api://api-a/read")["access_token"].(string)
	st, out = e.exchange(rfc8693(apiTok))
	if aud := payload(t, apiTok)["aud"]; aud != "api-a" {
		t.Fatalf("setup: aud %v", aud)
	}
	if st != 200 {
		t.Fatalf("a token for the API api-a, asked by web: %d %v", st, out)
	}
}

// Spec: oidc / Invalid subject tokens
func TestExchangeInvalidSubjectTokens(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t)
	faulty := func(fault string) string {
		e.setClientFault("api-a", fault)
		defer e.setClientFault("api-a", "")
		return e.subjectToken()
	}
	bad := map[string]string{
		"broken signature": jose.Tamper(e.subjectToken()),
		"bad_signature":    faulty(faultBadSignature),
		"expired":          faulty(faultExpired),
		"wrong_issuer":     faulty(faultWrongIssuer),
		"wrong_audience":   faulty(faultWrongAudience),
		"unknown_kid":      faulty(faultUnknownKID),
		"ID token":         e.apiTestToken("api-a", "alice", "openid")["id_token"].(string),
		"garbage":          "garbage",
	}
	st, cc := e.exchange(url.Values{"grant_type": {"client_credentials"}})
	if st != 200 {
		t.Fatalf("client credentials: %d %v", st, cc)
	}
	bad["client_credentials token"] = cc["access_token"].(string)
	for name, tok := range bad {
		st, out := e.exchange(rfc8693(tok))
		wantOAuthError(t, name+" (RFC 8693)", st, out, 400, "invalid_grant")
		st, out = e.exchange(obo(tok))
		wantOAuthError(t, name+" (on-behalf-of)", st, out, 400, "invalid_grant")
	}
}

// Spec: oidc / User disabled
func TestExchangeUserDisabled(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t)
	tok := e.subjectToken()
	if _, err := e.srv.store.UpdateUser(e.user("alice").ID, func(u *store.User) error { u.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	st, out := e.exchange(rfc8693(tok))
	wantOAuthError(t, "disabled user", st, out, 400, "invalid_grant")
}

// Spec: oidc / Claims kept
func TestExchangeClaimsKept(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t)
	_, tok := e.aliceAtAPIA("openid")
	subject := e.idClaims(tok["access_token"].(string))
	if amrOf(subject) != "pwd,otp,mfa" || subject["sid"] == nil {
		t.Fatalf("subject token %v", subject)
	}
	st, out := e.exchange(rfc8693(tok["access_token"].(string)))
	if st != 200 {
		t.Fatalf("exchange: %d %v", st, out)
	}
	at := e.idClaims(out["access_token"].(string))
	for _, c := range []string{"sub", "auth_time", "sid"} {
		if at[c] != subject[c] {
			t.Errorf("%s: %v, subject token has %v", c, at[c], subject[c])
		}
	}
	if amrOf(at) != amrOf(subject) || at["client_id"] != "api-a" || at["jti"] == subject["jti"] {
		t.Fatalf("exchanged token %v", at)
	}
	if exp := out["expires_in"].(float64); exp < 3590 || exp > 3600 {
		t.Fatalf("expires_in %v", exp)
	}
}

// Spec: oidc / Requester's fault applies
func TestExchangeRequesterFault(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t)
	tok := e.subjectToken()
	e.setClientFault("api-a", faultBadSignature)
	st, out := e.exchange(rfc8693(tok))
	if st != 200 {
		t.Fatalf("exchange: %d %v", st, out)
	}
	if e.verifiesWithJWKS(out["access_token"].(string)) {
		t.Fatal("exchanged token verifies despite the bad_signature fault")
	}
	// The expired fault, too.
	e.setClientFault("api-a", faultExpired)
	_, out = e.exchange(obo(tok))
	if exp := int64(payload(t, out["access_token"].(string))["exp"].(float64)); exp > time.Now().Unix() {
		t.Fatalf("exchanged token not expired: exp %d", exp)
	}
}

// Spec: oidc / Scope not exposed
func TestExchangeScopeNotExposed(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t)
	tok := e.subjectToken()
	for _, sc := range []string{"api://api-b/delete", "openid", "custom", ""} {
		st, out := e.exchange(rfc8693(tok, "scope", sc))
		wantOAuthError(t, "RFC 8693 "+sc, st, out, 400, "invalid_scope")
		st, out = e.exchange(obo(tok, "scope", sc))
		wantOAuthError(t, "on-behalf-of "+sc, st, out, 400, "invalid_scope")
	}
}

// Spec: oidc / Consent missing, then given
func TestExchangeConsent(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t, consentFor("api-a"))
	tok := e.subjectToken()
	st, out := e.exchange(rfc8693(tok))
	wantOAuthError(t, "before consent", st, out, 400, "invalid_grant")
	if out["suberror"] != "consent_required" {
		t.Fatalf("suberror %v", out)
	}
	st, out = e.exchange(obo(tok))
	if st != 400 || out["error"] != "invalid_grant" || out["suberror"] != "consent_required" {
		t.Fatalf("on-behalf-of before consent: %d %v", st, out)
	}
	b, _ := e.signIn("alice", "alice-pass")
	b.allow(url.Values{"client_id": {"api-a"}, "redirect_uri": {"http://api-a.test/cb"}, "response_type": {"code"}, "scope": {"api://api-b/read"}, "state": {"s"}})
	if st, out := e.exchange(rfc8693(tok)); st != 200 {
		t.Fatalf("after consent: %d %v", st, out)
	}
	// Consent to read does not cover write.
	st, out = e.exchange(obo(tok, "scope", "api://api-b/write"))
	if st != 400 || out["suberror"] != "consent_required" {
		t.Fatalf("other scope after consent: %d %v", st, out)
	}
}

// Refresh tokens from on-behalf-of (openspec change obo-refresh-tokens).

// oboAt posts an on-behalf-of request for alice's token as api-a to
// path with scope.
func (e *env) oboAt(path, scope string) (int, map[string]any) {
	e.t.Helper()
	return e.tokenAt(path, obo(e.subjectToken(), "scope", scope), "api-a", "api-a-secret")
}

// Spec: oidc / On-behalf-of with offline_access
// Spec: oidc / On-behalf-of with offline_access without a profile
// Spec: oidc / On-behalf-of without offline_access
func TestOnBehalfOfRefreshToken(t *testing.T) {
	t.Parallel()
	te := exchangeEnv(t, withTenant)
	st, out := te.oboAt("/"+tenant+"/oauth2/v2.0/token", "api://api-b/.default openid profile offline_access")
	if st != 200 || out["token_type"] != "Bearer" || out["refresh_token"] == nil || out["id_token"] != nil {
		t.Fatalf("tenant on-behalf-of with offline_access: %d %v", st, out)
	}
	if at := te.idClaims(out["access_token"].(string)); at["aud"] != "api-b" {
		t.Fatalf("tenant access token %v", at)
	}
	// Without offline_access: no refresh token.
	st, out = te.oboAt("/"+tenant+"/oauth2/v2.0/token", "api://api-b/.default")
	if st != 200 || out["access_token"] == nil || out["refresh_token"] != nil {
		t.Fatalf("tenant on-behalf-of without offline_access: %d %v", st, out)
	}

	// Without a profile, at the root token endpoint; the refresh token is
	// accepted there for api-a.
	e := exchangeEnv(t)
	st, out = e.oboAt("/token", "api://api-b/read offline_access")
	if st != 200 || out["refresh_token"] == nil || out["id_token"] != nil {
		t.Fatalf("root on-behalf-of with offline_access: %d %v", st, out)
	}
	if at := e.idClaims(out["access_token"].(string)); at["aud"] != "api-b" {
		t.Fatalf("root access token %v", at)
	}
	st, out = e.exchange(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {out["refresh_token"].(string)}})
	if st != 200 || out["access_token"] == nil {
		t.Fatalf("refresh at /token: %d %v", st, out)
	}
	st, out = e.oboAt("/token", "api://api-b/read")
	if st != 200 || out["refresh_token"] != nil {
		t.Fatalf("root on-behalf-of without offline_access: %d %v", st, out)
	}

	// Not even under a profile that gives refresh tokens without
	// offline_access (Cognito), at IdPify's own /token: Cognito's
	// /oauth2/token has no on-behalf-of grant.
	c := newCognito(t, withCognitoApps())
	subject := c.cognitoFlow("alice", "alice-pass", "orders/read")["access_token"].(string)
	st, out = c.tokenAt("/token", url.Values{"grant_type": {jwtBearerGrantType}, "requested_token_use": {"on_behalf_of"},
		"assertion": {subject}, "scope": {"stock/read"}}, "orders", "orders-secret")
	if st != 200 || out["refresh_token"] != nil {
		t.Fatalf("Cognito on-behalf-of without offline_access: %d %v", st, out)
	}
}

// Spec: oidc / RFC 8693 with offline_access
func TestRFC8693NoRefreshToken(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t)
	st, out := e.exchange(rfc8693(e.subjectToken(), "scope", "api://api-b/read offline_access"))
	if st != 200 || out["refresh_token"] != nil || out["id_token"] != nil {
		t.Fatalf("RFC 8693 with offline_access: %d %v", st, out)
	}
	if at := e.idClaims(out["access_token"].(string)); at["aud"] != "api-b" {
		t.Fatalf("access token %v", at)
	}
}

// Spec: oidc / Consent without offline_access
func TestOnBehalfOfConsentOffline(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t, consentFor("api-a"))
	tok := e.subjectToken()
	b, _ := e.signIn("alice", "alice-pass")
	b.allow(url.Values{"client_id": {"api-a"}, "redirect_uri": {"http://api-a.test/cb"}, "response_type": {"code"}, "scope": {"api://api-b/read"}, "state": {"s"}})
	if st, out := e.exchange(obo(tok)); st != 200 {
		t.Fatalf("setup: consent to read: %d %v", st, out)
	}
	st, out := e.exchange(obo(tok, "scope", "api://api-b/read offline_access"))
	if st != 400 || out["error"] != "invalid_grant" || out["suberror"] != "consent_required" || out["access_token"] != nil || out["refresh_token"] != nil {
		t.Fatalf("on-behalf-of with offline_access not agreed to: %d %v", st, out)
	}
}

// oboRefreshToken signs alice in to api-a with password and TOTP, exchanges
// her token on behalf of her at path for api-b's read scope with the OIDC
// scopes MSAL adds, and returns the browser, the subject token's claims
// and the refresh token.
func (e *env) oboRefreshToken(path string) (*browser, map[string]any, string) {
	e.t.Helper()
	b, tok := e.aliceAtAPIA("openid")
	subject := tok["access_token"].(string)
	st, out := e.tokenAt(path, obo(subject, "scope", "api://api-b/read openid profile offline_access"), "api-a", "api-a-secret")
	if st != 200 || out["refresh_token"] == nil {
		e.t.Fatalf("on-behalf-of: %d %v", st, out)
	}
	return b, e.idClaims(subject), out["refresh_token"].(string)
}

// oboRefresh exchanges alice's test token on behalf of her at /token with
// offline_access and returns the refresh token.
func (e *env) oboRefresh() string {
	e.t.Helper()
	st, out := e.oboAt("/token", "api://api-b/read offline_access")
	if st != 200 || out["refresh_token"] == nil {
		e.t.Fatalf("on-behalf-of: %d %v", st, out)
	}
	return out["refresh_token"].(string)
}

// refreshAt redeems rt at path as client.
func (e *env) refreshAt(path, rt, client, secret string) (int, map[string]any) {
	e.t.Helper()
	return e.tokenAt(path, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, client, secret)
}

// Spec: oidc / Refresh at the tenant endpoint
func TestOnBehalfOfRefresh(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t, withTenant)
	path := "/" + tenant + "/oauth2/v2.0/token"
	_, subject, rt := e.oboRefreshToken(path)
	if amrOf(subject) != "pwd,otp,mfa" || subject["sid"] == nil {
		t.Fatalf("subject token %v", subject)
	}
	st, out := e.refreshAt(path, rt, "api-a", "api-a-secret")
	if st != 200 || out["refresh_token"] == nil || out["refresh_token"] == rt {
		t.Fatalf("refresh: %d %v", st, out)
	}
	if _, has := out["id_token"]; has {
		t.Fatalf("ID token on a refresh of an on-behalf-of grant: %v", out)
	}
	at := e.idClaims(out["access_token"].(string))
	if at["aud"] != "api-b" || at["scp"] != "read" || at["azp"] != "api-a" || at["oid"] != objectID(tenant, e.user("alice").ID) {
		t.Fatalf("refreshed access token %v", at)
	}
	for _, c := range []string{"sub", "auth_time", "sid"} {
		if at[c] != subject[c] {
			t.Errorf("%s: %v, subject token has %v", c, at[c], subject[c])
		}
	}
	if amrOf(at) != amrOf(subject) {
		t.Errorf("amr %v, subject token has %v", at["amr"], subject["amr"])
	}
	// The new refresh token works the same way.
	st, out = e.refreshAt(path, out["refresh_token"].(string), "api-a", "api-a-secret")
	if st != 200 || out["id_token"] != nil || out["refresh_token"] == nil {
		t.Fatalf("second refresh: %d %v", st, out)
	}
}

// Spec: oidc / Requester no longer allowed
// Spec: oidc / Another client or a disabled user
func TestOnBehalfOfRefreshRevoked(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t)
	rt := e.oboRefresh()
	a, err := e.srv.store.Client("api-a")
	if err != nil {
		t.Fatal(err)
	}
	a.TokenExchange = false
	if err := e.srv.store.PutClient(a, false); err != nil {
		t.Fatal(err)
	}
	st, out := e.refreshAt("/token", rt, "api-a", "api-a-secret")
	wantOAuthError(t, "token_exchange off", st, out, 400, "invalid_grant")
	if out["access_token"] != nil {
		t.Fatalf("token issued: %v", out)
	}

	e = exchangeEnv(t)
	rt = e.oboRefresh()
	st, out = e.refreshAt("/token", rt, "web", "web-secret")
	wantOAuthError(t, "another client", st, out, 400, "invalid_grant")
	rt = e.oboRefresh()
	if _, err := e.srv.store.UpdateUser(e.user("alice").ID, func(u *store.User) error { u.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	st, out = e.refreshAt("/token", rt, "api-a", "api-a-secret")
	wantOAuthError(t, "disabled user", st, out, 400, "invalid_grant")
}

// Spec: oidc / Still valid after the user signs out
func TestOnBehalfOfRefreshAfterLogout(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t, withTenant)
	path := "/" + tenant + "/oauth2/v2.0/token"
	b, _, rt := e.oboRefreshToken(path)
	if !b.signedIn() {
		t.Fatal("setup: alice is not signed in")
	}
	if res, _ := b.get("/" + tenant + "/oauth2/v2.0/logout"); res.StatusCode >= 400 || b.signedIn() {
		t.Fatalf("tenant logout: %d, still signed in %v", res.StatusCode, b.signedIn())
	}
	st, out := e.refreshAt(path, rt, "api-a", "api-a-secret")
	if st != 200 {
		t.Fatalf("refresh after sign-out: %d %v", st, out)
	}
	if at := e.idClaims(out["access_token"].(string)); at["aud"] != "api-b" {
		t.Fatalf("access token %v", at)
	}
}

// Spec: oidc / Requester's fault applies on refresh
func TestOnBehalfOfRefreshFault(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t)
	rt := e.oboRefresh()
	e.setClientFault("api-a", faultBadSignature)
	st, out := e.refreshAt("/token", rt, "api-a", "api-a-secret")
	if st != 200 {
		t.Fatalf("refresh: %d %v", st, out)
	}
	if e.verifiesWithJWKS(out["access_token"].(string)) {
		t.Fatal("refreshed token verifies despite the bad_signature fault")
	}
}
