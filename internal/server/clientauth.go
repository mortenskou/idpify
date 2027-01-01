package server

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

// Client authentication at the token, introspection, revocation, device
// authorization and pushed authorization request endpoints: a secret (HTTP Basic or the body), none for a
// public client, or an assertion (RFC 7523, OpenID Connect Core section 9):
// signed with one of its keys for a private_key_jwt client, MACed with its
// secret (HS256) for a client_secret_jwt client.

const clientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

func (s *Server) authenticateClient(r *http.Request) (*store.Client, *oauthError) {
	id, secret, basic := r.BasicAuth()
	if basic {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if s.prof.clientSecretJWT && s.onProviderSurface(r) {
		return s.appleClientSecret(r, basic)
	}
	if r.PostForm.Has("client_assertion_type") || r.PostForm.Has("client_assertion") {
		if basic || r.PostForm.Has("client_secret") {
			return nil, &oauthError{401, "invalid_client", "send either a client assertion or a client secret, not both"}
		}
		return s.authenticateAssertion(r)
	}
	c, err := s.store.Client(id)
	if err != nil {
		e := errUnknownClient
		return nil, &e
	}
	if config.IsMTLSMethod(c.AuthMethod) {
		return s.authenticateCertificate(r, c, basic || r.PostForm.Has("client_secret"))
	}
	// Settings checks keep a FAPI client off secrets; this holds even for
	// a store edited by hand.
	if c.IsFAPI() && c.AuthMethod != config.AuthPrivateKeyJWT {
		return nil, &oauthError{401, "invalid_client", errFAPIAuth}
	}
	switch c.AuthMethod {
	case config.AuthPrivateKeyJWT:
		return nil, &oauthError{401, "invalid_client", "this client authenticates with a signed client_assertion (private_key_jwt), not a secret"}
	case config.AuthClientSecretJWT:
		return nil, &oauthError{401, "invalid_client", "this client authenticates with a client_assertion MACed with its secret (client_secret_jwt, HS256), not the secret itself"}
	}
	if c.Public {
		if secret != "" {
			return nil, &oauthError{401, "invalid_client", "public clients must not send a secret"}
		}
		return c, nil
	}
	if secret == "" || subtle.ConstantTimeCompare([]byte(secret), []byte(c.Secret)) != 1 {
		e := errClientSecret
		return nil, &e
	}
	return c, nil
}

// errUnknownClient and errClientSecret are the two refusals of a client
// secret a provider may word its own way (refusalUnknownClient,
// refusalClientSecret); compared by value.
var (
	errUnknownClient = oauthError{401, "invalid_client", "unknown client"}
	errClientSecret  = oauthError{401, "invalid_client", "client authentication failed"}
)

// authenticateAssertion authenticates a private_key_jwt client by its
// client_assertion.
func (s *Server) authenticateAssertion(r *http.Request) (*store.Client, *oauthError) {
	fail := func(desc string) (*store.Client, *oauthError) {
		return nil, &oauthError{401, "invalid_client", desc}
	}
	f := r.PostForm
	if f.Get("client_assertion_type") != clientAssertionType {
		return fail("client_assertion_type must be " + clientAssertionType)
	}
	tok := f.Get("client_assertion")
	if tok == "" {
		return fail("client_assertion is missing")
	}
	// The client is named by the unverified iss; nothing else is read
	// before the signature is checked with that client's keys.
	iss, _ := unverifiedClaims(tok)["iss"].(string)
	if iss == "" {
		return fail("the client assertion needs iss, the client ID")
	}
	c, err := s.store.Client(iss)
	if err != nil {
		return fail("unknown client")
	}
	var claims map[string]any
	if c.IsFAPI() {
		if c.AuthMethod != config.AuthPrivateKeyJWT {
			return fail(errFAPIAuth)
		}
		if alg := unverifiedAlg(tok); !slices.Contains(config.FAPIAlgs, alg) {
			return fail(fmt.Sprintf("a FAPI 2.0 client assertion must be signed with PS256, ES256 or EdDSA, not %q", alg))
		}
	}
	switch c.AuthMethod {
	case config.AuthPrivateKeyJWT:
		var msg string
		if claims, msg = s.verifyClientJWT(r.Context(), c, tok); msg != "" {
			return fail("client assertion: " + msg)
		}
	case config.AuthClientSecretJWT:
		if _, claims, err = jose.VerifySecretJWT(tok, []byte(c.Secret)); err != nil {
			return fail("client assertion: " + err.Error())
		}
	default:
		return fail("this client does not authenticate with a client assertion; send its secret instead")
	}
	if sub, _ := claims["sub"].(string); sub != iss {
		return fail("the client assertion's sub must equal its iss, the client ID")
	}
	if id := f.Get("client_id"); id != "" && id != iss {
		return fail("client_id does not match the client assertion's iss")
	}
	// The issuer, or the URL of the endpoint called (which covers the Entra
	// tenant token path).
	auds := []string{s.oidcIssuer, s.cfg.Issuer, s.cfg.Issuer + r.URL.Path}
	if aud, _ := claims["aud"].(string); c.IsFAPI() && aud != s.oidcIssuer {
		// FAPI 2.0 Security Profile 5.3.2.1 item 8: the issuer, as a
		// string, and nothing else.
		return fail("a FAPI 2.0 client assertion's aud must be the issuer as a string: " + s.oidcIssuer)
	}
	if !audienceHas(claims["aud"], auds) {
		return fail("the client assertion's aud must be the issuer " + s.oidcIssuer + " or this endpoint's URL " + s.cfg.Issuer + r.URL.Path)
	}
	now := s.realNow() // the app's clock, not the test clock
	exp, ok := jose.NumericClaim(claims, "exp")
	switch {
	case !ok:
		return fail("the client assertion needs exp")
	case now.Add(-jwtLeeway).Unix() >= exp:
		return fail("the client assertion has expired")
	case exp > now.Add(maxAssertionLife+jwtLeeway).Unix():
		return fail("the client assertion's exp may be at most an hour ahead")
	}
	for _, name := range []string{"nbf", "iat"} {
		if v, ok := jose.NumericClaim(claims, name); ok && v > now.Add(jwtLeeway).Unix() {
			return fail("the client assertion's " + name + " is in the future")
		}
	}
	jti, _ := claims["jti"].(string)
	if jti == "" {
		return fail("the client assertion needs a jti")
	}
	// Recorded only now, so a forged assertion cannot use up a jti.
	if !s.assertions.putNew(c.ID+"\x00"+jti, struct{}{}, time.Unix(exp, 0).Sub(now)+jwtLeeway) {
		return fail("this client assertion (jti " + jti + ") was already used; make a new one for each request")
	}
	return c, nil
}

const (
	// jwtLeeway is the clock skew allowed in client JWTs' times.
	jwtLeeway = 30 * time.Second
	// maxAssertionLife is how far ahead an assertion's exp may be.
	maxAssertionLife = time.Hour
)

// audienceHas reports whether aud, a string or an array of strings, holds
// one of the accepted values.
func audienceHas(aud any, accepted []string) bool {
	var list []any
	switch v := aud.(type) {
	case string:
		list = []any{v}
	case []any:
		list = v
	}
	for _, a := range list {
		if s, ok := a.(string); ok && s != "" && slices.Contains(accepted, s) {
			return true
		}
	}
	return false
}

// unverifiedClaims decodes a JWT's payload without checking anything, to
// find out who claims to have signed it. Empty when it cannot be read.
func unverifiedClaims(tok string) map[string]any {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return map[string]any{}
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	claims := map[string]any{}
	if err != nil || json.Unmarshal(b, &claims) != nil || claims == nil {
		return map[string]any{}
	}
	return claims
}
