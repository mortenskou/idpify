package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/mtls"
	"github.com/mortenskou/idpify/internal/store"
)

type codeGrant struct {
	ClientID, RedirectURI, UserID, Scope, Nonce, SID string
	RedirectURIProvided                              bool
	Challenge, Method                                string
	// DPoPJKT is the thumbprint of the DPoP key the code is bound to.
	DPoPJKT  string
	AuthTime time.Time
	AMR      []string
	// Lineage of the tokens from this sign-in (origin_jti, event_id).
	Lineage lineage
	// Audience is the API the authorization request named with an audience
	// parameter (apiTarget.ByAudience), Org the organization it signed in
	// through; "" for none.
	Audience, Org string
	// Offline is a profile's record of access_type=offline (Google).
	Offline bool
	// Claims is the authorization request's claims parameter.
	Claims string
	// First marks a code from a first authorization (Apple profile).
	First bool
	// Policy is the B2C policy the code was issued at.
	Policy string
}

type refreshGrant struct {
	ClientID, UserID, Scope, SID string
	AuthTime                     time.Time
	AMR                          []string
	// JKT binds a public client's refresh token to its DPoP key: the
	// key's thumbprint, "" for an unbound token.
	JKT string `json:"jkt,omitempty"`
	// X5T binds a public client's refresh token to its TLS client
	// certificate: the certificate's x5t#S256, "" for an unbound token.
	X5T string `json:"x5t,omitempty"`
	// Lineage carries the sign-in's IDs into refreshed tokens. Grants
	// saved before it existed load with empty IDs, and their next tokens
	// get fresh ones.
	Lineage lineage `json:"lineage,omitzero"`
	// Audience is the API the grant's tokens are for when an audience
	// parameter named it, Org the organization of the sign-in. Grants
	// saved before they existed load with neither.
	Audience string `json:"audience,omitempty"`
	Org      string `json:"org,omitempty"`
	// Claims is the sign-in's claims parameter, for refreshed ID tokens.
	Claims string `json:"claims,omitempty"`
	// Policy is the B2C policy the grant was issued at, "" for none.
	Policy string `json:"policy,omitempty"`
	// Grant identifies the grant: the refresh token and the access tokens
	// issued with it or from it (opaqueGrant.Grant).
	Grant string `json:"grant,omitempty"`
	// Exchange marks a grant from an on-behalf-of exchange. Grants saved
	// before it existed load as ordinary ones.
	Exchange bool `json:"exchange,omitempty"`
	// Toolkit marks a refresh token of the Firebase Identity Toolkit: only
	// the Secure Token path takes it, and it is not rotated.
	Toolkit bool `json:"toolkit,omitempty"`
	// Expires is the token's own expiry under a profile with
	// refreshExpiry, read with the server's clock; zero for none (the
	// cache's expiry alone).
	Expires time.Time `json:"expires,omitzero"`
	// SPAExpires is the fixed expiry of the chain of refresh tokens from a
	// code redeemed cross-origin under a profile with spaRefresh; zero for
	// none. Grants saved before it existed load without one.
	SPAExpires time.Time `json:"spa_expires,omitzero"`
	// Revoked marks a token revoked by a password change under a profile
	// with passwordRevokes; it is dropped at its expiry.
	Revoked bool `json:"revoked,omitempty"`
	// UserEnded marks a token ended because its user was disabled or
	// deleted; enabling the user again does not revive it. The grant is
	// kept so a refresh can still say the user is disabled or deleted.
	UserEnded bool `json:"user_ended,omitempty"`
	// UserRevoked marks a token revoked when all of its user's sessions
	// were revoked (revokeAllSessions), under every profile; nothing
	// clears it. Grants saved before it existed load without it.
	UserRevoked bool `json:"user_revoked,omitempty"`
	// Issued is when the token was made, by the wall clock (as the store's
	// User.CreatedAt), so a start can drop the tokens of an earlier user
	// with the same ID. Grants saved before it existed load without it and
	// are kept.
	Issued time.Time `json:"issued,omitzero"`
}

// refreshLive reports whether a known refresh token may still be used: it
// was not revoked (also with all of its user's sessions) or ended with its
// user, and has not passed its own expiry.
func (s *Server) refreshLive(g *refreshGrant) bool {
	now := s.now()
	return !g.Revoked && !g.UserEnded && !g.UserRevoked && (g.Expires.IsZero() || !now.After(g.Expires)) && (g.SPAExpires.IsZero() || !now.After(g.SPAExpires))
}

// userActive reports whether a user exists and is not disabled: a refresh
// token a profile keeps for a disabled user (reenableKeepsRefresh) is
// reported inactive until the user is enabled again.
func (s *Server) userActive(id string) bool {
	u, err := s.store.User(id)
	return err == nil && !u.Disabled
}

// refreshKept is how long a refresh token with its own expiry stays known
// after it, so that a refresh can say it expired.
const refreshKept = 7 * 24 * time.Hour

// lineage identifies the sign-in that a set of tokens comes from, and
// stays the same through refreshes: Cognito's origin_jti and event_id.
type lineage struct {
	OriginJTI string `json:"origin_jti,omitempty"`
	EventID   string `json:"event_id,omitempty"`
}

// orNew returns l, or a fresh lineage when l is empty.
func (l lineage) orNew() lineage {
	if l.OriginJTI == "" || l.EventID == "" {
		return lineage{OriginJTI: randomUUID(), EventID: randomUUID()}
	}
	return l
}

// OIDC fault names (set per client in the admin UI).
const (
	faultExpired       = "expired"
	faultWrongAudience = "wrong_audience"
	faultWrongIssuer   = "wrong_issuer"
	faultBadSignature  = "bad_signature"
	faultMissingNonce  = "missing_nonce"
	faultWrongNonce    = "wrong_nonce"
	faultUnknownKID    = "unknown_kid"
	faultWrongHash     = "wrong_hash"
	faultAlgNone       = "alg_none"
	faultAlgHS256      = "alg_hs256"
	faultHS256Secret   = config.FaultHS256Secret
	faultWrongAlg      = "wrong_alg"
	// Faults of DPoP-bound access tokens, applied only with a proof.
	faultDPoPWrongJKT = "dpop_wrong_jkt"
	faultDPoPNoCnf    = "dpop_no_cnf"
	faultMTLSWrongX5T = "mtls_wrong_x5t"
	faultMTLSNoCnf    = "mtls_no_cnf"
	// Faults of the back-channel logout token only (backchannel.go).
	faultLogoutExpired       = "logout_expired"
	faultLogoutWrongAudience = "logout_wrong_audience"
	faultLogoutWrongIssuer   = "logout_wrong_issuer"
	faultLogoutBadSignature  = "logout_bad_signature"
	faultLogoutNonce         = "logout_nonce"
	// Faults of the JARM response JWT only (jarm.go).
	faultJARMExpired       = "jarm_expired"
	faultJARMWrongAudience = "jarm_wrong_audience"
	faultJARMWrongIssuer   = "jarm_wrong_issuer"
	faultJARMBadSignature  = "jarm_bad_signature"
	faultJARMAlgNone       = "jarm_alg_none"
	// Faults of the authorization response's iss parameter (RFC 9207),
	// outside JARM.
	faultAuthzNoIss    = "authz_no_iss"
	faultAuthzWrongIss = "authz_wrong_iss"
	// Faults of encrypted ID tokens and signed userinfo (encryption.go).
	faultIDTokenUnencrypted = "id_token_unencrypted"
	faultIDTokenWrongKey    = "id_token_wrong_key"
	faultUserinfoUnsigned   = "userinfo_unsigned"
	faultUserinfoBadSig     = "userinfo_bad_signature"
	// Faults of the front-channel logout frame URL only (frontchannel.go).
	faultFrontchannelWrongIss = "frontchannel_wrong_iss"
	faultFrontchannelWrongSid = "frontchannel_wrong_sid"
	// The CIBA ping faults break only the notification of a ping client.
	faultCIBAPingWrongToken = "ciba_ping_wrong_token"
	faultCIBAPingMissing    = "ciba_ping_missing"
)

// unknownKID is the key ID of the unknown_kid fault. Derived key IDs are 16
// characters, so it can never name a published key.
const unknownKID = "idpify-unknown-kid"

// The root discovery paths: OpenID Connect discovery and OAuth 2.0
// authorization server metadata (RFC 8414), the same document.
const (
	discoveryPath     = "/.well-known/openid-configuration"
	oauthMetadataPath = "/.well-known/oauth-authorization-server"
)

func (s *Server) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	iss := s.cfg.Issuer
	doc := s.discoveryDoc(s.oidcIssuer, iss+"/authorize", iss+"/token", iss+"/logout", iss+"/jwks", iss+"/device_authorization")
	s.profileDiscovery(doc)
	// Root discovery is the provider's own under some profiles.
	if s.onProviderSurface(r) {
		s.providerDiscovery(doc)
	}
	writeJSON(w, 200, doc)
}

// discoveryDoc builds the metadata. device is the device authorization
// endpoint, listed only when the device flow is on.
func (s *Server) discoveryDoc(issuer, authorize, token, logout, jwks, device string) map[string]any {
	iss := s.cfg.Issuer
	doc := map[string]any{
		"issuer":                                           issuer,
		"authorization_endpoint":                           authorize,
		"token_endpoint":                                   token,
		"userinfo_endpoint":                                iss + "/userinfo",
		"jwks_uri":                                         jwks,
		"end_session_endpoint":                             logout,
		"introspection_endpoint":                           iss + "/introspect",
		"revocation_endpoint":                              iss + "/revoke",
		"response_types_supported":                         []string{"code", "id_token", "id_token token", "code id_token", "code token", "code id_token token"},
		"response_modes_supported":                         append(append([]string{"query", "fragment", "form_post"}, jarmModes...), s.prof.responseModes...),
		"authorization_signing_alg_values_supported":       s.cfg.ClientAlgorithms(),
		"userinfo_signing_alg_values_supported":            s.cfg.ClientAlgorithms(),
		"id_token_encryption_alg_values_supported":         jose.JWEAlgs,
		"id_token_encryption_enc_values_supported":         jose.JWEEncs,
		"grant_types_supported":                            slices.Insert(s.grantTypes(), 1, "implicit"),
		"subject_types_supported":                          []string{"public"},
		"id_token_signing_alg_values_supported":            s.cfg.IDTokenAlgorithms(),
		"scopes_supported":                                 []string{"openid", "profile", "email", "groups", "offline_access"},
		"token_endpoint_auth_methods_supported":            []string{"client_secret_basic", "client_secret_post", "none", config.AuthPrivateKeyJWT, config.AuthClientSecretJWT},
		"token_endpoint_auth_signing_alg_values_supported": append(slices.Clone(jose.ClientAlgs), "HS256"),
		"request_object_signing_alg_values_supported":      jose.ClientAlgs,
		"dpop_signing_alg_values_supported":                jose.ClientAlgs,
		"claims_supported": []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "acr", "amr", "sid",
			"name", "preferred_username", "email", "email_verified", "groups"},
		"code_challenge_methods_supported":               []string{"S256", "plain"},
		"acr_values_supported":                           []string{"1fa", "mfa"},
		"prompt_values_supported":                        []string{"none", "login", "consent", "select_account"},
		"authorization_response_iss_parameter_supported": true,
		"claims_parameter_supported":                     true,
		"request_parameter_supported":                    true,
		"request_uri_parameter_supported":                true,
		"require_request_uri_registration":               true,
		"pushed_authorization_request_endpoint":          iss + "/par",
		"require_pushed_authorization_requests":          false,
		"backchannel_logout_supported":                   true,
		"backchannel_logout_session_supported":           true,
		"frontchannel_logout_supported":                  true,
		"frontchannel_logout_session_supported":          true,
	}
	if s.cfg.TLS.ClientCertificates {
		// Mutual TLS on the same endpoints (RFC 8705 section 5: no
		// aliases are needed).
		methods := doc["token_endpoint_auth_methods_supported"].([]string)
		if s.cfg.TLS.ClientCA != "" {
			methods = append(methods, config.AuthTLSClient)
		}
		doc["token_endpoint_auth_methods_supported"] = append(methods, config.AuthSelfSignedTLSClient)
		doc["tls_client_certificate_bound_access_tokens"] = true
	}
	if s.cfg.Registration.Enabled {
		doc["registration_endpoint"] = iss + "/register"
	}
	if s.cfg.DeviceFlow.Enabled {
		doc["device_authorization_endpoint"] = device
	}
	if s.cfg.CIBA.Enabled {
		// One endpoint for every document: CIBA has no tenant alias.
		doc["backchannel_authentication_endpoint"] = iss + "/bc-authorize"
		doc["backchannel_token_delivery_modes_supported"] = []string{config.CIBAPoll, config.CIBAPing}
		doc["backchannel_user_code_parameter_supported"] = true
		doc["backchannel_authentication_request_signing_alg_values_supported"] = jose.ClientAlgs
	}
	return doc
}

func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_ = json.NewEncoder(w).Encode(s.keys().set.JWKS())
}

// ---- /authorize ----

// responseType is a parsed response_type: which values the authorization
// endpoint returns.
type responseType struct{ code, idToken, token bool }

// tokens reports whether the response carries a token, which must never go
// in a query string.
func (rt responseType) tokens() bool { return rt.idToken || rt.token }

// parseResponseType reads code, id_token and token in any order (OAuth 2.0
// Multiple Response Types). It refuses an empty value, unknown or repeated
// words, none, and token alone (the OAuth 2.0 implicit grant).
func parseResponseType(v string) (responseType, bool) {
	var rt responseType
	words := strings.Fields(v)
	for _, w := range words {
		var f *bool
		switch w {
		case "code":
			f = &rt.code
		case "id_token":
			f = &rt.idToken
		case "token":
			f = &rt.token
		default:
			return responseType{}, false
		}
		if *f {
			return responseType{}, false
		}
		*f = true
	}
	if len(words) == 0 || (rt.token && !rt.code && !rt.idToken) {
		return responseType{}, false
	}
	return rt, true
}

func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, 400, "Invalid request", err.Error())
		return
	}
	s.authorizeWith(w, r, r.Form)
}

// authzSource says where an authorization request's parameters come from.
type authzSource struct {
	// object: the parameters of a verified request object, which replace
	// the request's own (RFC 9101 section 6.3).
	object bool
	// provider: received at the provider surface, whose provider lacks
	// JARM.
	provider bool
	// pushed: the parameters of a pushed request, used by its request_uri
	// (RFC 9126 section 4); object as well when it held a request object.
	pushed bool
	// par: posted to the pushed authorization request endpoint, to be
	// stored rather than run.
	par bool
	// policy: the provider's policy the request names (B2C), "" for none.
	policy string
	// loopback: how a loopback redirect URI's port may differ at the path
	// the request came in at (loopbackFor).
	loopback loopbackRule
}

// authzError is a refused authorization request. With page set there is no
// client or redirect URI to tell, and the browser gets an error page with
// title and desc; otherwise code and desc go to the client.
type authzError struct {
	page              bool
	title, code, desc string
}

// authorizeWith handles an authorization request with the parameters q in
// a browser: it validates them, then stores the request and signs the user
// in, or reports the error.
func (s *Server) authorizeWith(w http.ResponseWriter, r *http.Request, q url.Values) {
	src := authzSource{provider: s.onProviderSurface(r), loopback: s.loopbackFor(r)}
	if f := s.prof.policy; f != nil && src.provider {
		name, ok := f(s, r)
		if !ok {
			s.renderError(w, r, http.StatusBadRequest, "Unknown policy", "The request names no policy, or one this tenant does not have. Name one of the configured policies in the path or in p.")
			return
		}
		src.policy = name
	}
	p, _, aerr := s.validateAuthorization(r.Context(), q, src)
	if p != nil {
		noteClient(r, p.ClientID)
	}
	if aerr != nil {
		if aerr.page {
			s.renderError(w, r, 400, aerr.title, aerr.desc)
		} else {
			s.oidcErrorRedirect(w, r, p, aerr.code, aerr.desc)
		}
		return
	}
	s.pending.put(p.ID, p, flowTTL)
	s.resumeOIDC(w, r, p)
}

// validateAuthorization checks an authorization request with the
// parameters q and returns it as a Pending, not yet stored, with the
// parameters it was built from: q, or those of its request object. On an
// error that goes to the client, the Pending returned says where and how.
func (s *Server) validateAuthorization(ctx context.Context, q url.Values, src authzSource) (*Pending, url.Values, *authzError) {
	client, err := s.store.Client(q.Get("client_id"))
	if err != nil {
		return nil, nil, &authzError{page: true, title: "Unknown client",
			desc: fmt.Sprintf("No OAuth client with client_id %q is registered.", q.Get("client_id"))}
	}
	// A pushed request replaces every other parameter, the redirect URI
	// too, so it is looked up first. Any other request_uri is refused
	// below, through the outer redirect URI.
	if !src.pushed && !src.object && strings.HasPrefix(q.Get("request_uri"), requestURIPrefix) {
		mine := func(pr *pushedRequest) bool { return pr.ClientID == client.ID }
		if pr, ok := s.pushed.takeIf(q.Get("request_uri"), mine); ok {
			return s.validateAuthorization(ctx, pr.Params, authzSource{pushed: true, object: pr.SignedObject, provider: src.provider, loopback: src.loopback, policy: src.policy})
		}
	}
	redirectURI, provided := q.Get("redirect_uri"), q.Get("redirect_uri") != ""
	// Without an outer redirect URI that settles it, only a request object
	// can name one: a valid object is used at once. A failing one falls
	// through to the 400 page, as its error has nowhere to go.
	if !src.object && !provided && len(client.RedirectURIs) != 1 {
		tok, ok := q.Get("request"), q.Has("request") && !q.Has("request_uri")
		if s.registeredRequestURI(client, q, src) {
			tok, ok = s.fetchRequestObject(ctx, client, q.Get("request_uri"))
		}
		if ok {
			if values, desc := s.requestObjectParams(ctx, client, tok); desc == "" {
				inner := src
				inner.object = true
				return s.validateAuthorization(ctx, values, inner)
			}
		}
	}
	if !provided && len(client.RedirectURIs) == 1 {
		redirectURI = client.RedirectURIs[0]
	}
	if !redirectMatches(client.RedirectURIs, redirectURI, src.loopback) {
		return nil, nil, &authzError{page: true, title: "Invalid redirect_uri",
			desc: fmt.Sprintf("redirect_uri %q is not registered for client %q. Registered: %s", redirectURI, client.ID, strings.Join(client.RedirectURIs, ", "))}
	}
	p := &Pending{
		ID: store.RandomToken(24), Kind: "oidc", AppName: displayName(client.Name, client.ID), Policy: client.MFA,
		ClientID: client.ID, RedirectURI: redirectURI, RedirectURIProvided: provided, State: q.Get("state"),
		Scope: s.withDefaultScopes(q.Get("scope")), Nonce: q.Get("nonce"), Prompt: q.Get("prompt"), LoginHint: q.Get("login_hint"),
		ResponseMode: q.Get("response_mode"), CodeChallenge: q.Get("code_challenge"), CodeChallengeMethod: q.Get("code_challenge_method"),
		Provider: src.provider, Loopback: src.loopback, UserFlow: src.policy,
	}
	fail := func(code, desc string) (*Pending, url.Values, *authzError) {
		return p, nil, &authzError{code: code, desc: desc}
	}
	if client.IsFAPI() && src.provider {
		return fail("unauthorized_client", s.errFAPIProvider())
	}
	rt, rtOK := parseResponseType(q.Get("response_type"))
	p.ResponseType = rt
	// The mode is settled first, so every later error goes where the
	// client expects it. Tokens never go in a query string.
	mode := p.ResponseMode
	p.ResponseMode = "query"
	if rt.tokens() {
		p.ResponseMode = "fragment"
	}
	switch mode {
	case "":
	case "fragment", "form_post":
		p.ResponseMode = mode
	case jarmQuery, jarmFragment, jarmFormPost, jarmDefault:
		if src.provider {
			return fail("invalid_request", "unsupported response_mode")
		}
		// JARM: the transport is the mode without ".jwt"; jwt alone is
		// the response type's default (JARM section 2.3.4).
		p.JARM = true
		if mode != jarmDefault {
			p.ResponseMode = strings.TrimSuffix(mode, ".jwt")
		}
		// Signed is not encrypted: tokens stay out of the query, and the
		// error goes where they would have gone.
		if mode == jarmQuery && rt.tokens() {
			p.ResponseMode = "fragment"
			return fail("invalid_request", "response_mode=query.jwt is not allowed for a response type that returns tokens; use fragment.jwt or form_post.jwt")
		}
	case webMessage:
		if !slices.Contains(s.prof.responseModes, mode) {
			return fail("invalid_request", "unsupported response_mode")
		}
		// The target is the redirect URI's origin, which the client must
		// list for browsers, as Auth0 requires it among the Allowed Web
		// Origins. Without one there is no window to post to.
		origin, ok := config.RedirectOrigin(redirectURI)
		if !ok {
			return fail("invalid_request", "response_mode=web_message needs an http or https redirect URI, whose origin receives the response")
		}
		if !webOriginAllowed(client, origin) {
			return nil, nil, &authzError{page: true, title: "Origin not allowed",
				desc: fmt.Sprintf("response_mode=web_message posts the response to %s, which is not an allowed origin of client %q. Add %s to the client's allowed_origins (Auth0's Allowed Web Origins).", origin, client.ID, origin)}
		}
		p.ResponseMode, p.WebOrigin = mode, origin
	case "query":
		if rt.tokens() {
			return fail("invalid_request", "response_mode=query is not allowed for a response type that returns tokens")
		}
	default:
		return fail("invalid_request", "unsupported response_mode")
	}
	if s.registeredRequestURI(client, q, src) {
		tok, ok := s.fetchRequestObject(ctx, client, q.Get("request_uri"))
		if !ok {
			return fail("invalid_request_uri", errRequestURIFetch)
		}
		values, desc := s.requestObjectParams(ctx, client, tok)
		if desc != "" {
			return fail("invalid_request_object", desc)
		}
		inner := src
		inner.object = true
		return s.validateAuthorization(ctx, values, inner)
	}
	if !src.object && !src.pushed && q.Has("request_uri") {
		other := " or one registered for the client in request_uris (other request_uri values are never fetched)"
		if src.provider {
			other = " (other request_uri values are never fetched)"
		}
		return fail("invalid_request_uri", "request_uri must be one that the pushed authorization request endpoint "+s.cfg.Issuer+
			"/par issued to this client, used once and within 60 seconds"+other)
	}
	if !src.pushed && !src.par && (client.RequirePushedAuthorizationRequests || client.IsFAPI()) {
		who := "this client"
		if client.IsFAPI() {
			who = "a FAPI 2.0 client"
		}
		return fail("invalid_request", who+" must push its authorization request to "+s.cfg.Issuer+"/par first and send only client_id and the request_uri it gets")
	}
	if !src.object && client.RequireSignedRequestObject && !q.Has("request") {
		return fail("invalid_request", "this client must send its authorization request as a signed request object in request")
	}
	if !src.object && q.Has("request") {
		values, desc := s.requestObjectParams(ctx, client, q.Get("request"))
		if desc != "" {
			return fail("invalid_request_object", desc)
		}
		inner := src
		inner.object = true
		return s.validateAuthorization(ctx, values, inner)
	}
	// A provider's own response type and mode rules at its path, which
	// then replace IdPify's client permission and nonce rules below.
	providerRules := src.provider && s.prof.authzRules != nil
	if providerRules {
		if code, desc := s.prof.authzRules(q, rt, rtOK); code != "" {
			return fail(code, desc)
		}
	}
	if !rtOK {
		return fail("unsupported_response_type",
			"supported: code, id_token, id_token token, code id_token, code token, code id_token token")
	}
	if client.IsFAPI() {
		if desc := fapiAuthorization(rt, provided, p); desc != "" {
			return fail("invalid_request", desc)
		}
		if client.FAPIMessageSigning() && !p.JARM {
			return fail("invalid_request", "FAPI 2.0 Message Signing requires a JARM response_mode: jwt, query.jwt, fragment.jwt or form_post.jwt")
		}
	}
	if !providerRules && (rt.idToken && !client.ImplicitIDToken || rt.token && !client.ImplicitAccessToken) {
		return fail("unauthorized_client",
			"this client is not allowed to receive tokens from the authorization endpoint; turn on the implicit and hybrid flow settings for it")
	}
	if rt.token && client.CertBoundTokens {
		return fail("invalid_request", "this client requires certificate-bound access tokens, which the authorization endpoint cannot issue; use response_type=code")
	}
	if rt.token && client.DPoPBoundAccessTokens {
		return fail("invalid_request", "this client requires DPoP-bound access tokens, which the authorization endpoint cannot issue; use response_type=code")
	}
	if !providerRules && rt.idToken && (p.Nonce == "" || !slices.Contains(strings.Fields(p.Scope), "openid")) {
		return fail("invalid_request", "a response type with id_token needs a nonce and the openid scope")
	}
	if v := q.Get("dpop_jkt"); q.Has("dpop_jkt") {
		if !validJKT(v) {
			return fail("invalid_request", "dpop_jkt must be the base64url SHA-256 thumbprint (RFC 7638) of the client's DPoP key: 43 characters")
		}
		p.DPoPJKT = v
	}
	// A resource indicator (RFC 8707) becomes the API's scopes.
	if res := q["resource"]; len(res) > 0 && (!src.provider || s.prof.resource) {
		sc, oerr := s.resourceScope(res, p.Scope)
		if oerr != nil {
			return fail(oerr.code, oerr.desc)
		}
		p.Scope = sc
	}
	target, _, oerr := s.apiFor(apiRequest{audience: q.Get("audience"), scope: p.Scope, grant: "authorization_code", client: client})
	if oerr != nil {
		return fail(oerr.code, oerr.desc)
	}
	if target != nil && target.ByAudience {
		p.Audience = target.Client.ID
	}
	if oerr := fapiAPI(client, target); oerr != nil {
		return fail(oerr.code, oerr.desc)
	}
	org, refusal := s.profileOrganization(q.Get("organization"))
	if refusal != "" {
		return fail("invalid_request", refusal)
	}
	p.Org = org
	if p.CodeChallenge != "" {
		if p.CodeChallengeMethod == "" {
			p.CodeChallengeMethod = "plain"
		}
		if p.CodeChallengeMethod != "S256" && p.CodeChallengeMethod != "plain" {
			return fail("invalid_request", "code_challenge_method must be S256 or plain")
		}
	} else if client.Public && rt.code {
		return fail("invalid_request", "PKCE (code_challenge) is required for public clients")
	}
	if ma := q.Get("max_age"); ma != "" {
		n, err := strconv.Atoi(ma)
		if err != nil || n < 0 {
			return fail("invalid_request", "max_age must be a non-negative integer")
		}
		p.MaxAge, p.HasMaxAge = n, true
	}
	p.RequireMFA = client.MFA == store.MFARequired || strings.Contains(q.Get("acr_values"), "mfa")
	if raw := q.Get("claims"); raw != "" && !src.provider {
		cr, err := parseClaimsRequest(raw)
		if err != nil {
			return fail("invalid_request", err.Error())
		}
		p.Claims = raw
		switch essentialACR(cr) {
		case acrMFA:
			p.RequireMFA = true
		case acrUnmet:
			return fail("access_denied", "the essential acr values requested cannot be met (this server offers 1fa and mfa)")
		}
	}
	if code, desc := s.profileAuthorize(q, p); code != "" {
		return fail(code, desc)
	}
	return p, q, nil
}

func (s *Server) handleAuthorizeResume(w http.ResponseWriter, r *http.Request) {
	p, ok := s.pending.get(r.URL.Query().Get("req"))
	if !ok || p.Kind != "oidc" {
		s.renderError(w, r, 400, "Login request expired", "The authorization request expired. Go back to the application and try again.")
		return
	}
	s.resumeOIDC(w, r, p)
}

// resumeOIDC either issues a code or sends the browser through login.
func (s *Server) resumeOIDC(w http.ResponseWriter, r *http.Request, p *Pending) {
	p = s.withCurrentMFA(p)
	sess, user := s.currentSession(r)
	if s.prof.accountPicker != "" {
		var done bool
		if sess, user, done = s.chooseAccount(w, r, p, sess, user); done {
			return
		}
	}
	prompts := strings.Fields(p.Prompt)
	reauth := sess != nil && (slices.Contains(prompts, "login") || (p.HasMaxAge && s.now().Sub(sess.AuthTime) > time.Duration(p.MaxAge)*time.Second))
	needLogin, needStepUp := signInStep(p, sess, user, reauth)
	if slices.Contains(prompts, "none") && (needLogin || needStepUp) {
		s.pending.del(p.ID)
		code := "login_required"
		if needStepUp {
			code = "interaction_required"
		}
		s.oidcErrorRedirect(w, r, p, code, "user interaction is required")
		return
	}
	switch {
	case needLogin:
		s.startFlow(w, r, p, "", nil)
	case needStepUp:
		s.startFlow(w, r, p, "", sess)
	default:
		client, err := s.store.Client(p.ClientID)
		if err != nil {
			s.pending.del(p.ID)
			s.renderError(w, r, 400, "Unknown client", "The application was deleted while you were signing in.")
			return
		}
		// The organization asked for must have the user (after sign-in
		// and step-up, before consent).
		if !s.profileOrgMember(p.Org, user) {
			s.pending.del(p.ID)
			s.oidcErrorRedirect(w, r, p, "access_denied", "the user is not a member of the organization "+p.Org)
			return
		}
		// A claims request that names the subject is for that user only
		// (OpenID Connect Core 5.5.1).
		if want, ok := requestedSubject(parsedClaims(p.Claims)); ok && want != s.subjectOf(user.ID) {
			s.pending.del(p.ID)
			s.oidcErrorRedirect(w, r, p, "access_denied", "the signed-in user is not the subject the claims request names")
			return
		}
		if needsConsent(client, user, consentItems(client, p), slices.Contains(prompts, "consent")) {
			if slices.Contains(prompts, "none") {
				s.pending.del(p.ID)
				s.oidcErrorRedirect(w, r, p, "consent_required", "the user has not agreed to these scopes for this app")
				return
			}
			s.askConsent(w, r, p, sess)
			return
		}
		s.pending.del(p.ID)
		s.issueAuthorizationResponse(w, r, p, sess)
	}
}

// signInStep decides whether a pending request first needs a sign-in, or a
// second factor added to the browser's session (step-up). reauth says the
// request wants a new sign-in (prompt=login, max_age), unless the session
// was made by this request's own sign-in. The browser flow and the device
// flow both decide here, so their rules cannot drift apart.
func signInStep(p *Pending, sess *Session, user *store.User, reauth bool) (needLogin, needStepUp bool) {
	needLogin = sess == nil || (reauth && p.FreshSession != sess.ID)
	needStepUp = !needLogin && !hasMFA(sess.AMR) && (p.RequireMFA || user.MFA == store.MFARequired)
	return needLogin, needStepUp
}

// issueAuthorizationResponse answers a request whose sign-in is done with
// what its response type asks for: a code, an access token, an ID token.
// The tokens come from buildTokens, as at the token endpoint, so the
// client's fault applies to them too; the ID token binds the code and the
// access token returned with it (c_hash, at_hash).
func (s *Server) issueAuthorizationResponse(w http.ResponseWriter, r *http.Request, p *Pending, sess *Session) {
	if !s.redirectRegistered(w, r, p) {
		return
	}
	// A provider's step before the first answer to a client (Apple's email
	// choice and its record of the first authorization).
	if f := s.prof.firstAuthorization; f != nil && p.Provider {
		var done bool
		if p, done = f(s, w, r, p, sess); done {
			return
		}
	}
	// Issuing holds issuing for reading, like the token endpoint, so a
	// revocation (all sessions, consent withdrawal, a disable) finishes
	// before it or sees what it made. Under it the session and the consent
	// are checked again: either may have ended since they were read.
	s.hook(func(h *testHooks) func() { return h.beforeAuthzIssue })
	s.issuing.RLock()
	defer s.issuing.RUnlock()
	if why := s.authzStillValid(p, sess); why != "" {
		s.pending.del(p.ID)
		s.oidcErrorRedirect(w, r, p, "access_denied", why)
		return
	}
	rt := p.ResponseType
	params := map[string]string{}
	code, lin := "", lineage{}.orNew()
	if rt.code {
		code = store.RandomToken(32)
		params["code"] = code
	}
	if rt.tokens() {
		c, err1 := s.store.Client(p.ClientID)
		u, err2 := s.store.User(sess.UserID)
		if err1 != nil || err2 != nil {
			s.oidcErrorRedirect(w, r, p, "server_error", "the client or the user no longer exists")
			return
		}
		resp, oerr := s.buildTokens(r.Context(), c, u, p.Scope, p.Nonce, sess.Handle, sess.AuthTime, sess.AMR, tokenOpts{code: code, noAccessToken: !rt.token, lineage: lin, audience: p.Audience, org: p.Org, front: true, provider: p.Provider, claims: p.Claims, first: p.AppleFirst, policy: p.UserFlow})
		if oerr != nil {
			s.oidcErrorRedirect(w, r, p, oerr.code, oerr.desc)
			return
		}
		if rt.token {
			params["access_token"], params["token_type"] = resp["access_token"].(string), "Bearer"
			params["expires_in"] = strconv.Itoa(resp["expires_in"].(int))
			if sc, ok := resp["scope"].(string); ok {
				params["scope"] = sc
			}
		}
		if rt.idToken {
			params["id_token"], _ = resp["id_token"].(string)
		}
	}
	if rt.code {
		s.codes.put(code, &codeGrant{
			ClientID: p.ClientID, RedirectURI: p.RedirectURI, RedirectURIProvided: p.RedirectURIProvided, UserID: sess.UserID,
			Scope: p.Scope, Nonce: p.Nonce, SID: sess.Handle, Challenge: p.CodeChallenge, Method: p.CodeChallengeMethod,
			AuthTime: sess.AuthTime, AMR: sess.AMR, DPoPJKT: p.DPoPJKT, Lineage: lin, Audience: p.Audience, Org: p.Org, Offline: p.Offline, Claims: p.Claims, First: p.AppleFirst, Policy: p.UserFlow,
		}, time.Minute)
	}
	s.addApp(sess, "oidc:"+p.ClientID)
	if f := s.prof.authzParams; f != nil {
		f(s, params, sess.Handle)
	}
	if f := s.prof.authzResponse; f != nil && p.Provider {
		f(s, p, sess, params)
	}
	s.oidcRespond(w, r, p, params)
}

// authzStillValid says why an authorization response may no longer be
// issued ("" when it may): the session ended or changed user, the user
// was disabled or deleted, or the client asks for consent and the user's
// consent to it was withdrawn. The caller holds issuing.
func (s *Server) authzStillValid(p *Pending, sess *Session) string {
	if x, ok := s.sessions.get(sess.ID); !ok || x.UserID != sess.UserID {
		return "the session ended before the response was issued"
	}
	u, err := s.store.User(sess.UserID)
	if err != nil || u.Disabled {
		return "the user no longer exists or is disabled"
	}
	if c, err := s.store.Client(p.ClientID); err == nil && c.Consent {
		if _, ok := u.Consents[c.ID]; !ok {
			return "the user withdrew consent for this app"
		}
	}
	return ""
}

// redirectRegistered reports whether the request's client still exists
// and still has its redirect URI, and otherwise answers with the 400 page:
// a request stored before the URI was removed must not send anything to it
// (the check validateAuthorization made then is not enough now).
func (s *Server) redirectRegistered(w http.ResponseWriter, r *http.Request, p *Pending) bool {
	c, err := s.store.Client(p.ClientID)
	if err == nil && redirectMatches(c.RedirectURIs, p.RedirectURI, p.Loopback) {
		return true
	}
	s.pending.del(p.ID)
	s.renderError(w, r, http.StatusBadRequest, "Invalid redirect_uri",
		fmt.Sprintf("The redirect URI %q is no longer registered for client %q, or the client was deleted. Go back to the application and start again.", p.RedirectURI, p.ClientID))
	return false
}

func (s *Server) oidcErrorRedirect(w http.ResponseWriter, r *http.Request, p *Pending, code, desc string) {
	s.oidcRespond(w, r, p, map[string]string{"error": code, "error_description": desc})
}

// webMessage is Auth0's response mode for silent authentication and
// popups: the response is a page that posts the parameters to the window
// that framed or opened it, at the redirect URI's origin (auth0-spa-js's
// runIframe and runPopup). Only a profile that lists it accepts it.
const webMessage = "web_message"

// oidcRespond returns parameters to the client in the request's response
// mode: the redirect URI's query, its fragment, a form post, or a web
// message.
func (s *Server) oidcRespond(w http.ResponseWriter, r *http.Request, p *Pending, params map[string]string) {
	if !s.redirectRegistered(w, r, p) {
		return
	}
	params["iss"] = s.oidcIssuer
	noteClient(r, p.ClientID)
	if params["error"] != "" {
		noteRefusal(w, params["error"], params["error_description"])
	}
	if p.State != "" {
		params["state"] = p.State
	}
	if p.JARM {
		tok, err := s.jarmResponse(p, params)
		if err != nil {
			s.renderError(w, r, http.StatusInternalServerError, "Could not sign the response", err.Error())
			return
		}
		params = map[string]string{"response": tok}
	} else if c, err := s.store.Client(p.ClientID); err == nil {
		switch c.Fault {
		case faultAuthzNoIss:
			delete(params, "iss")
		case faultAuthzWrongIss:
			params["iss"] = s.oidcIssuer + "/wrong-issuer"
		}
	}
	if p.ResponseMode == "form_post" {
		s.render(w, 200, "form_post", page{Title: "Continuing…", D: map[string]any{"Action": p.RedirectURI, "Fields": params}})
		return
	}
	if p.ResponseMode == webMessage {
		s.render(w, 200, "web_message", page{Title: "Returning to the application", D: map[string]any{"Origin": p.WebOrigin, "Fields": params}, FrameAncestor: p.WebOrigin})
		return
	}
	u, err := url.Parse(p.RedirectURI)
	if err != nil {
		s.renderError(w, r, 400, "Invalid redirect_uri", err.Error())
		return
	}
	if p.ResponseMode == "fragment" {
		// A plain redirect: the browser keeps the fragment of Location
		// and never sends it to a server, and no page of ours runs.
		v := url.Values{}
		for k, x := range params {
			v.Set(k, x)
		}
		u.Fragment, u.RawFragment = "", ""
		http.Redirect(w, r, u.String()+"#"+v.Encode(), http.StatusSeeOther)
		return
	}
	q := u.Query()
	for k, v := range params {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

// ---- /token ----

type oauthError struct {
	status int
	code   string
	desc   string
}

func tokenError(w http.ResponseWriter, e oauthError) {
	if e.status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="token"`)
	}
	writeJSON(w, e.status, map[string]string{"error": e.code, "error_description": e.desc})
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if bw := s.providerErrors(w, r); bw != nil {
		defer bw.flush()
		w = bw
	}
	if err := s.parseTokenForm(r); err != nil {
		tokenError(w, oauthError{400, "invalid_request", err.Error()})
		return
	}
	// At the provider's paths, a grant the provider lacks is refused
	// before client authentication records anything (profile.go).
	if s.refuseProviderGrant(w, r) {
		return
	}
	client, oerr := s.authenticateClient(r)
	if oerr != nil {
		s.refuseClient(w, r, *oerr)
		return
	}
	if client.IsFAPI() && s.onProviderSurface(r) {
		tokenError(w, oauthError{400, "unauthorized_client", s.errFAPIProvider()})
		return
	}
	// A browser origin the client does not allow is refused before
	// anything is used up, for every grant (cors.go).
	if o := s.corsClient(r, client); o != "" {
		tokenError(w, corsRefuse(r, o, client))
		return
	}
	// The proof is checked before a code or refresh token is taken, so a
	// bad proof never uses one up. A provider without DPoP ignores it at
	// its paths, as a server that does not know the header does.
	var jkt string
	prov := s.onProviderSurface(r)
	if !s.prof.noDPoP || !s.onProviderSurface(r) {
		jkt, oerr = s.checkDPoP(w, r, client, "")
		if oerr == nil && jkt == "" && client.DPoPBoundAccessTokens {
			oerr = dpopError("this client requires DPoP: send a DPoP header with a proof for this request")
		}
		if oerr != nil {
			tokenError(w, *oerr)
			return
		}
	}
	// A client with certificate-bound tokens needs its certificate here,
	// before any grant takes a code or token (RFC 8705 section 3).
	x5t, oerr := s.certBinding(r, client)
	if oerr != nil {
		if oerr.desc == errCertMissing {
			s.refuse(w, r, *oerr, refusalCertMissing, 0)
		} else {
			tokenError(w, *oerr)
		}
		return
	}
	// A FAPI client's tokens are always sender-constrained.
	if x5t, oerr = fapiBinding(r, client, jkt, x5t); oerr != nil {
		tokenError(w, *oerr)
		return
	}
	f := r.PostForm
	// A resource indicator becomes API scopes for the grants that take a
	// scope (resource.go); the provider surface does not read it.
	if g := f.Get("grant_type"); (!prov || s.prof.resource) && f.Has("resource") && (g == "client_credentials" || g == "password" || g == tokenExchangeGrantType) {
		sc, oerr := s.resourceScope(f["resource"], f.Get("scope"))
		if oerr != nil {
			tokenError(w, *oerr)
			return
		}
		f.Set("scope", sc)
	}
	// The profile's default scopes come with every grant that takes a
	// scope of its own.
	if g := f.Get("grant_type"); len(s.prof.defaultScopes) > 0 && (g == "client_credentials" || g == "password" || g == tokenExchangeGrantType) {
		f.Set("scope", s.withDefaultScopes(f.Get("scope")))
	}
	// A revocation waits for this request, and this request for a
	// revocation that has begun (issuing).
	if client.IsFAPI() {
		if oerr := s.fapiGrant(client, f); oerr != nil {
			tokenError(w, *oerr)
			return
		}
	}
	s.issuing.RLock()
	defer s.issuing.RUnlock()
	switch f.Get("grant_type") {
	case "authorization_code":
		g, ok := s.codes.take(f.Get("code"))
		if !ok || g.ClientID != client.ID {
			s.refuse(w, r, oauthError{400, "invalid_grant", "authorization code is invalid, expired or already used"}, refusalCode, 0)
			return
		}
		// After the code is taken, as PKCE: another policy uses it up.
		if oerr := s.policyMismatch(r, g.Policy); oerr != nil {
			tokenError(w, *oerr)
			return
		}
		if ru := f.Get("redirect_uri"); (g.RedirectURIProvided || ru != "") && ru != g.RedirectURI {
			s.refuse(w, r, oauthError{400, "invalid_grant", "redirect_uri does not match the authorization request"}, refusalRedirectURI, 0)
			return
		}
		if g.Challenge != "" {
			v := f.Get("code_verifier")
			if v == "" {
				s.refuse(w, r, oauthError{400, "invalid_grant", "PKCE verification failed"}, refusalPKCEMissing, 0)
				return
			}
			if !verifyPKCE(g.Challenge, g.Method, v) {
				s.refuse(w, r, oauthError{400, "invalid_grant", "PKCE verification failed"}, refusalPKCE, 0)
				return
			}
		}
		// Checked after the code is taken, as PKCE is: a wrong key uses
		// the code up.
		if g.DPoPJKT != "" && jkt != g.DPoPJKT {
			tokenError(w, oauthError{400, "invalid_grant", "this code is bound to a DPoP key (dpop_jkt); redeem it with a proof signed by that key"})
			return
		}
		u, err := s.store.User(g.UserID)
		if err != nil || u.Disabled {
			tokenError(w, oauthError{400, "invalid_grant", "user no longer exists or is disabled"})
			return
		}
		// A resource must name the code's API (RFC 8707 section 2.2); like
		// PKCE, a wrong one uses the code up.
		if !prov {
			if oerr := s.checkResource(f["resource"], apiRequest{audience: g.Audience, scope: g.Scope, grant: "authorization_code", client: client, user: u}); oerr != nil {
				tokenError(w, *oerr)
				return
			}
		}
		// A code redeemed cross-origin is a single-page app's: its refresh
		// tokens may have a fixed lifetime from now.
		var spaExp time.Time
		if s.prof.spaRefresh != 0 && r.Header.Get("Origin") != "" {
			spaExp = s.now().Add(min(s.prof.spaRefresh, s.cfg.Tokens.RefreshTokenTTL.Duration))
		}
		s.issueTokens(r.Context(), w, client, u, g.Scope, g.Nonce, g.SID, g.AuthTime, g.AMR, tokenOpts{refresh: true, jkt: jkt, x5t: x5t, provider: prov, lineage: g.Lineage,
			grant: "authorization_code", audience: g.Audience, org: g.Org, offline: g.Offline, spaExpires: spaExp, claims: g.Claims, first: g.First, policy: g.Policy})
	case "refresh_token":
		// A profile that keeps or reuses refresh tokens, and a FAPI client
		// (keepsRefresh), reads the grant;
		// otherwise it is used up and a new refresh token replaces it.
		// A Firebase Identity Toolkit refresh token is refused without
		// being used up: it belongs to the Secure Token path.
		notToolkit := func(g *refreshGrant) bool { return !g.Toolkit }
		use := func(k string) (*refreshGrant, bool) { return s.refresh.takeIf(k, notToolkit) }
		if s.keepsRefresh(client) || s.prof.reuseRefresh {
			use = func(k string) (*refreshGrant, bool) {
				g, ok := s.refresh.get(k)
				return g, ok && notToolkit(g)
			}
		}
		// The AADSTS codes are written only at a profile's own token paths
		// (tokenErrorCode).
		g, ok := use(f.Get("refresh_token"))
		s.hook(func(h *testHooks) func() { return h.afterGrantTaken })
		if !ok {
			s.refuse(w, r, oauthError{400, "invalid_grant", "refresh token is invalid or expired"}, refusalRefresh, aadstsMalformed)
			return
		}
		if g.ClientID != client.ID {
			s.refuse(w, r, oauthError{400, "invalid_grant", "refresh token is invalid or expired"}, refusalRefresh, aadstsInvalidGrant)
			return
		}
		if oerr := s.policyMismatch(r, g.Policy); oerr != nil {
			tokenError(w, *oerr)
			return
		}
		if g.Revoked {
			s.tokenErrorCode(w, r, oauthError{400, "invalid_grant", "the refresh token was revoked because the user's password changed; sign in again"}, aadstsRevoked)
			return
		}
		// Before the user check: the token is revoked whatever the user's
		// state now.
		if g.UserRevoked {
			s.tokenErrorCode(w, r, oauthError{400, "invalid_grant", "the refresh token was revoked when an administrator revoked the user's sessions; sign in again"}, aadstsRevoked)
			return
		}
		if !g.SPAExpires.IsZero() && s.now().After(g.SPAExpires) {
			s.tokenErrorCode(w, r, oauthError{400, "invalid_grant", "the refresh token of this single-page app has passed its fixed lifetime; sign in again"}, aadstsSPAExpired)
			return
		}
		if !g.Expires.IsZero() && s.now().After(g.Expires) {
			s.tokenErrorCode(w, r, oauthError{400, "invalid_grant", "the refresh token has expired due to inactivity; sign in again"}, aadstsExpired)
			return
		}
		if g.X5T != "" && x5t != g.X5T {
			tokenError(w, oauthError{400, "invalid_grant", "this refresh token is bound to a TLS client certificate; use it over a connection with that certificate"})
			return
		}
		if g.JKT != "" && jkt != g.JKT {
			s.tokenErrorCode(w, r, oauthError{400, "invalid_grant", "this refresh token is bound to a DPoP key; use it with a proof signed by that key"}, aadstsInvalidGrant)
			return
		}
		// An on-behalf-of grant lives only while its client may exchange
		// tokens (Entra: while the middle tier keeps its permission).
		if g.Exchange && (!client.TokenExchange || client.Public) {
			s.tokenErrorCode(w, r, oauthError{400, "invalid_grant", "this refresh token comes from an on-behalf-of exchange, and this client may no longer exchange tokens (token_exchange)"}, aadstsInvalidGrant)
			return
		}
		u, err := s.store.User(g.UserID)
		if err != nil || u.Disabled {
			code := aadstsUserDisabled
			if err != nil {
				code = aadstsUserNotFound
			}
			s.tokenErrorCode(w, r, oauthError{400, "invalid_grant", "user no longer exists or is disabled"}, code)
			return
		}
		// After the user check, so a disabled or deleted user is still
		// named as such; once enabled again the token stays ended.
		if g.UserEnded {
			s.tokenErrorCode(w, r, oauthError{400, "invalid_grant", "the refresh token ended when its user was disabled or deleted; sign in again"}, aadstsRevoked)
			return
		}
		scope, keep := g.Scope, ""
		if hook := s.prof.refreshScope; hook != nil {
			var code int
			var oerr *oauthError
			if scope, code, oerr = hook(s, client, u, g, f.Get("scope")); oerr != nil {
				s.tokenErrorCode(w, r, *oerr, code)
				return
			}
			keep = g.Scope
		} else if req := f.Get("scope"); req != "" {
			granted := strings.Fields(g.Scope)
			for sc := range strings.FieldsSeq(req) {
				if !slices.Contains(granted, sc) {
					tokenError(w, oauthError{400, "invalid_scope", "requested scope exceeds the original grant"})
					return
				}
			}
			scope = req
		}
		switch {
		case prov && s.prof.resource && f.Has("resource"):
			// A multi-resource refresh token (AD FS): the resource names
			// the API of the new access token; the refresh token keeps
			// the grant's scope.
			sc, oerr := s.resourceScope(f["resource"], oidcScopesOf(scope))
			if oerr != nil {
				tokenError(w, *oerr)
				return
			}
			scope, keep = sc, g.Scope
		case !prov:
			if oerr := s.checkResource(f["resource"], apiRequest{audience: g.Audience, scope: scope, grant: "refresh_token", client: client, user: u}); oerr != nil {
				tokenError(w, *oerr)
				return
			}
		}
		s.issueTokens(r.Context(), w, client, u, scope, "", g.SID, g.AuthTime, g.AMR, tokenOpts{refresh: !s.keepsRefresh(client), jkt: jkt, x5t: x5t, provider: prov, lineage: g.Lineage,
			grant: "refresh_token", audience: g.Audience, org: g.Org, grantID: g.Grant, exchange: g.Exchange, keepScope: keep, spaExpires: g.SPAExpires, claims: g.Claims, policy: g.Policy})
	case "client_credentials":
		if client.Public {
			tokenError(w, oauthError{400, "unauthorized_client", "public clients cannot use client_credentials"})
			return
		}
		s.issueTokens(r.Context(), w, client, nil, f.Get("scope"), "", "", time.Time{}, nil, tokenOpts{jkt: jkt, x5t: x5t, grant: "client_credentials", audience: f.Get("audience")})
	case "password":
		if !s.cfg.TestMode.PasswordGrant {
			tokenError(w, oauthError{400, "unsupported_grant_type", "supported: " + strings.Join(s.grantTypes(), ", ")})
			return
		}
		s.passwordGrant(w, r, client, f, jkt, x5t)
	case deviceGrantType:
		if !s.cfg.DeviceFlow.Enabled {
			tokenError(w, oauthError{400, "unsupported_grant_type", "supported: " + strings.Join(s.grantTypes(), ", ")})
			return
		}
		s.deviceTokenGrant(w, r, client, f.Get("device_code"), tokenOpts{jkt: jkt, x5t: x5t, provider: prov})
	case cibaGrantType:
		if !s.cfg.CIBA.Enabled {
			tokenError(w, oauthError{400, "unsupported_grant_type", "supported: " + strings.Join(s.grantTypes(), ", ")})
			return
		}
		s.cibaTokenGrant(r.Context(), w, client, f.Get("auth_req_id"), tokenOpts{jkt: jkt, x5t: x5t, provider: prov})
	case tokenExchangeGrantType, jwtBearerGrantType:
		s.exchangeGrant(r.Context(), w, client, f, jkt, x5t, prov)
	default:
		tokenError(w, oauthError{400, "unsupported_grant_type", "supported: " + strings.Join(s.grantTypes(), ", ")})
	}
}

// grantTypes are the token endpoint's grants. Discovery also lists
// implicit, which has no token endpoint grant.
func (s *Server) grantTypes() []string {
	g := []string{"authorization_code", "refresh_token", "client_credentials"}
	if s.cfg.TestMode.PasswordGrant {
		g = append(g, "password")
	}
	if s.cfg.DeviceFlow.Enabled {
		g = append(g, deviceGrantType)
	}
	if s.cfg.CIBA.Enabled {
		g = append(g, cibaGrantType)
	}
	if slices.ContainsFunc(s.store.Clients(), func(c *store.Client) bool { return c.TokenExchange }) {
		g = append(g, tokenExchangeGrantType, jwtBearerGrantType)
	}
	return g
}

// passwordGrant is the resource owner password credentials grant, enabled
// by test_mode.password_grant. It applies the password step's rules and
// refuses a sign-in that the browser would continue to a second factor.
func (s *Server) passwordGrant(w http.ResponseWriter, r *http.Request, client *store.Client, f url.Values, jkt, x5t string) {
	u, err := s.store.UserByUsername(f.Get("username"))
	if err != nil {
		s.dummyCheck()
	}
	ok, locked := false, time.Duration(0)
	if err == nil {
		ok, locked = s.checkPassword(u, f.Get("password"))
	}
	if locked > 0 {
		s.lockedGrantError(w, r, locked)
		return
	}
	if !ok {
		s.refuse(w, r, oauthError{400, "invalid_grant", "incorrect username or password"}, refusalPassword, 0)
		return
	}
	if u.Disabled {
		tokenError(w, oauthError{400, "invalid_grant", "this account is disabled"})
		return
	}
	amr := withMFA([]string{"pwd"})
	if needsSecondFactor(u, client.MFA, client.MFA == store.MFARequired, amr) {
		tokenError(w, oauthError{400, "invalid_grant", "a second factor is required for this user and client; sign in through the browser instead"})
		return
	}
	if needsConsent(client, u, f.Get("scope"), false) {
		tokenError(w, oauthError{400, "invalid_grant", "consent is required for this app; sign in through the browser once to agree"})
		return
	}
	now := s.now()
	_, _ = s.store.UpdateUser(u.ID, func(x *store.User) error { x.LastLogin = now.UTC(); return nil })
	s.issueTokens(r.Context(), w, client, u, f.Get("scope"), "", "", now, amr, tokenOpts{refresh: true, jkt: jkt, x5t: x5t, provider: s.onProviderSurface(r), grant: "password", audience: f.Get("audience")})
}

func verifyPKCE(challenge, method, verifier string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	want := verifier
	if method == "S256" {
		sum := sha256.Sum256([]byte(verifier))
		want = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	return subtle.ConstantTimeCompare([]byte(want), []byte(challenge)) == 1
}

func (s *Server) issueTokens(ctx context.Context, w http.ResponseWriter, c *store.Client, u *store.User, scope, nonce, sid string, authTime time.Time, amr []string, o tokenOpts) {
	resp, oerr := s.buildTokens(ctx, c, u, scope, nonce, sid, authTime, amr, o)
	if oerr != nil {
		tokenError(w, *oerr)
		return
	}
	writeJSON(w, 200, resp)
}

// tokenOpts says what else a token response holds, for the token endpoint
// and the authorization endpoint alike.
type tokenOpts struct {
	// policy: the B2C policy of the grant, "" for none.
	policy string
	// first: the tokens come from a first authorization (Apple profile).
	first bool
	// claims is the sign-in's claims request parameter (JSON), "" for none.
	claims string
	// refresh says the response may carry a refresh token (token endpoint
	// only); it does when the scope includes offline_access.
	refresh bool
	// code is a code returned with the ID token (hybrid flows): the ID
	// token gets its c_hash.
	code string
	// noAccessToken says the access token is not returned with the ID
	// token (implicit id_token, hybrid code id_token): no at_hash.
	noAccessToken bool
	// jkt is the thumbprint of the DPoP proof key the access token is
	// bound to (cnf.jkt, token_type DPoP); "" for a bearer token.
	jkt string
	// x5t is the x5t#S256 of the TLS client certificate the access token
	// is bound to (cnf x5t#S256, RFC 8705); "" for none.
	x5t string
	// lineage is the sign-in's lineage; empty means a new one.
	lineage lineage
	// grant is the token endpoint's grant_type ("" elsewhere), audience the
	// request's audience parameter or the one its code or refresh token
	// carries (read only by a profile's apiScope hook), and org the ID of
	// the organization the user signed in through.
	grant, audience, org string
	// offline says the authorization request of the code had
	// access_type=offline (read only by a profile's refreshPolicy).
	offline bool
	// grantID is the grant the tokens join (a refresh token's); "" starts
	// a new one.
	grantID string
	// exchange says the tokens come from an on-behalf-of exchange or a
	// refresh of one: no ID token, the refresh token's grant is marked
	// Exchange, and it is issued only with offline_access, whatever the
	// profile.
	exchange bool
	// toolkit marks the refresh token as the Firebase Identity Toolkit's.
	toolkit bool
	// keepScope is the scope the new refresh token keeps when it is not the
	// tokens' own (a profile's refreshScope); "" means the tokens' scope.
	keepScope string
	// spaExpires is the fixed expiry of a single-page app's refresh tokens
	// (refreshGrant.SPAExpires); zero for none.
	spaExpires time.Time
	// front says the tokens are returned by the authorization endpoint
	// (implicit and hybrid responses), in the redirect URL.
	front bool
	// act is the access token's act claim (RFC 8693 section 4.1); nil for
	// none.
	act map[string]any
	// provider says the request came to an emulated provider's path
	// (onProviderSurface): ID tokens are not encrypted there, as no
	// emulated provider encrypts them.
	provider bool
}

// buildTokens makes the token response for every grant and for the
// authorization endpoint: the access token, an ID token when openid is in
// scope and there is a user, and a refresh token when asked for, there is a
// user and the granted scope includes offline_access (the rule for every
// grant, unless the profile issues refresh tokens without it). The client's fault applies to all of them.
func (s *Server) buildTokens(ctx context.Context, c *store.Client, u *store.User, scope, nonce, sid string, authTime time.Time, amr []string, o tokenOpts) (map[string]any, *oauthError) {
	// A scope (or under a profile an audience) naming an API makes the
	// access token that API's; the profile may narrow the scope.
	target, scope, oerr := s.apiFor(apiRequest{audience: o.audience, scope: scope, grant: o.grant, client: c, user: u})
	if oerr != nil {
		return nil, oerr
	}
	now := s.now()
	keys := s.keys() // one snapshot for both tokens
	lin := o.lineage.orNew()
	iss, aud, atAud, atScope := s.oidcIssuer, c.ID, c.ID, scope
	// The access token is signed with the algorithm of the client it is
	// addressed to: the API, or the requesting client itself.
	atAlg := algOr(c.AccessTokenAlg)
	if target != nil {
		atAud, atScope = target.Client.ID, strings.Join(target.Names, " ")
		// A profile's full scope, or the one an audience parameter's API
		// was granted (OIDC scopes included, as Auth0 has it).
		if s.prof.fullAPIScopes || target.ByAudience {
			atScope = scope
		}
		atAlg = algOr(target.Client.AccessTokenAlg)
	}
	// The profile may leave aud out (its tokens name the client in
	// client_id instead).
	aud, idAud := s.profileAudience(claimsIDToken, c, u, target, aud)
	atAud, atHasAud := s.profileAudience(claimsAccessToken, c, u, target, atAud)
	// The profile may give the access token another aud (an array), or
	// make it opaque.
	var atAudV any = atAud
	opaque := s.prof.opaqueAccess
	if f := s.prof.accessToken; f != nil && !opaque {
		var a any
		if a, opaque = f(s, c, u, target, scope); a != nil {
			atAudV = a
		}
	}
	// The grant the tokens belong to: a refresh token and the access
	// tokens issued with it or from it share it.
	grantID := o.grantID
	if grantID == "" {
		grantID = store.RandomToken(16)
	}
	iat := now
	atExp, idExp := now.Add(s.cfg.Tokens.AccessTokenTTL.Duration), now.Add(s.cfg.Tokens.IDTokenTTL.Duration)
	if f := s.prof.accessTTL; f != nil {
		if d := f(s, scope); d > 0 {
			atExp = now.Add(d)
		}
	}
	switch c.Fault {
	case faultExpired:
		iat, atExp, idExp = now.Add(-2*time.Hour), now.Add(-time.Hour), now.Add(-time.Hour)
	case faultWrongAudience:
		// The whole aud, an array too.
		aud, atAud = "urn:idpify:wrong-audience", "urn:idpify:wrong-audience"
		atAudV = atAud
	case faultWrongIssuer:
		iss += "/wrong-issuer"
	}
	atIss := s.accessIssuer()
	if c.Fault == faultWrongIssuer {
		atIss += "/wrong-issuer"
	}
	sub := c.ID
	if u != nil {
		sub = s.subjectOf(u.ID)
	}
	at := map[string]any{
		"iss": atIss, "sub": sub, "client_id": c.ID, "iat": iat.Unix(), "nbf": iat.Unix(),
		"exp": atExp.Unix(), "jti": store.RandomToken(16),
	}
	if atHasAud {
		at["aud"] = atAudV
	}
	if atScope != "" {
		at["scope"] = atScope
	}
	if o.act != nil {
		at["act"] = o.act
	}
	if u != nil {
		at["auth_time"] = authTime.Unix()
		at["amr"] = amr
		if sid != "" {
			at["sid"] = sid
		}
	}
	atCtx := claimCtx{kind: claimsAccessToken, user: u, client: c, api: target, scope: atScope, lineage: lin, grant: o.grant, org: o.org, policy: o.policy}
	s.profileClaims(atCtx, at)
	s.profileFault(atCtx, at)
	tokenType := "Bearer"
	jkt := o.jkt
	if o.jkt != "" {
		tokenType = "DPoP"
		switch c.Fault {
		case faultDPoPWrongJKT:
			jkt = otherJKT(o.jkt)
		case faultDPoPNoCnf:
			jkt = ""
		}
	}
	x5t := o.x5t
	if o.x5t != "" {
		switch c.Fault {
		case faultMTLSWrongX5T:
			x5t = otherJKT(o.x5t)
		case faultMTLSNoCnf:
			x5t = ""
		}
	}
	if cnf := cnfOf(jkt, x5t); cnf != nil {
		at["cnf"] = cnf
	}
	// sign signs with alg's current key, applying the key and algorithm
	// faults; the access token is signed before at_hash is taken, so the
	// hash matches the token the client gets.
	sign := func(alg string, claims map[string]any, typ string, access bool) (string, error) {
		switch c.Fault {
		case faultUnknownKID:
			if alg == jose.HS256 {
				return jose.SignSecret(claims, typ, unknownKID, []byte(c.Secret))
			}
			return keys.set.SignAlgWithKID(alg, claims, typ, unknownKID)
		case faultAlgNone:
			return jose.SignNone(claims, typ)
		case faultAlgHS256:
			return jose.SignHMAC(claims, typ, keys.current.signer.KID, rsaPublicPEM(keys.current.key))
		case faultHS256Secret:
			return jose.SignSecret(claims, typ, "", []byte(c.Secret))
		case faultWrongAlg:
			return signWrongAlg(keys, alg, claims, typ, access)
		}
		return signAs(keys, c, alg, claims, typ)
	}
	var accessToken string
	if opaque {
		// The JWT faults apply to the ID token only; expired makes the
		// opaque token expired too.
		g := &opaqueGrant{ClientID: c.ID, Scope: atScope, SID: sid, Org: o.org, IssuedAt: iat, Expiry: atExp, Act: o.act}
		if u != nil {
			g.UserID = u.ID
		}
		if s.prof.opaqueAccess {
			g.Aud, _ = atAudV.(string)
			if !atHasAud {
				g.Aud = ""
			}
			if iss != s.oidcIssuer {
				g.Issuer = iss
			}
			if u != nil {
				g.AuthTime, g.AMR = authTime, amr
			}
			g.Grant = grantID
		}
		if cnf, ok := at["cnf"].(map[string]any); ok {
			g.JKT, _ = cnf["jkt"].(string)
			g.X5T, _ = cnf["x5t#S256"].(string)
		}
		accessToken = s.issueOpaque(g)
	} else {
		var err error
		if accessToken, err = sign(atAlg, at, s.accessTyp(target), true); err != nil {
			return nil, &oauthError{500, "server_error", err.Error()}
		}
		if c.Fault == faultBadSignature {
			// Before at_hash is taken, so the hash still matches the token
			// the client gets and only the signature is wrong.
			accessToken = jose.Tamper(accessToken)
		}
	}
	// halfHash is at_hash and c_hash with the hash of the client's ID token
	// algorithm (not of a fault token's header), wrong on purpose under
	// wrong_hash.
	idAlg := algOr(c.IDTokenAlg)
	halfHash := func(v string) string { return jose.HalfHash(idAlg, v) }
	if c.Fault == faultWrongHash {
		halfHash = func(v string) string { return jose.HalfHash(idAlg, v+"x") }
	}
	resp := map[string]any{
		"access_token": accessToken, "token_type": tokenType,
		"expires_in": int(math.Round(atExp.Sub(s.now()).Seconds())),
	}
	if scope != "" {
		resp["scope"] = scope
	}
	// No ID token for an on-behalf-of grant, as in Entra's answer.
	if u != nil && !o.exchange && slices.Contains(strings.Fields(scope), "openid") {
		claims := userClaims(u, scope)
		if cr := parsedClaims(o.claims); cr != nil {
			requestedClaims(claims, c, u, scope, cr.IDToken)
		}
		emptyGroups(c, u, scope, claims)
		maps.Copy(claims, map[string]any{
			"iss": iss, "sub": sub, "azp": c.ID, "iat": iat.Unix(), "exp": idExp.Unix(),
			"auth_time": authTime.Unix(), "amr": amr, "acr": acrFor(amr),
		})
		if idAud {
			claims["aud"] = aud
		}
		if !o.noAccessToken {
			claims["at_hash"] = halfHash(accessToken)
		}
		if o.code != "" {
			claims["c_hash"] = halfHash(o.code)
		}
		if sid != "" {
			claims["sid"] = sid
		}
		if nonce != "" {
			switch c.Fault {
			case faultMissingNonce:
			case faultWrongNonce:
				claims["nonce"] = "wrong-" + nonce
			default:
				claims["nonce"] = nonce
			}
		}
		idCtx := claimCtx{kind: claimsIDToken, user: u, client: c, scope: scope, lineage: lin, grant: o.grant, org: o.org, front: o.front, first: o.first, policy: o.policy}
		s.profileClaims(idCtx, claims)
		s.profileFault(idCtx, claims)
		idToken, err := sign(idAlg, claims, "JWT", false)
		if err != nil {
			return nil, &oauthError{500, "server_error", err.Error()}
		}
		if c.Fault == faultBadSignature {
			idToken = jose.Tamper(idToken)
		}
		if !o.provider {
			if idToken, oerr = s.encryptIDToken(ctx, c, idToken); oerr != nil {
				return nil, oerr
			}
		}
		resp["id_token"] = idToken
	}
	if o.refresh && u != nil && s.profileRefresh(c, o, scope) && (!o.exchange || slices.Contains(strings.Fields(scope), "offline_access")) {
		rt := store.RandomToken(32)
		// A public client's refresh token is bound to its DPoP key (RFC
		// 9449 section 5); a confidential client proves itself anyway.
		bound, boundCert := "", ""
		if c.Public {
			bound, boundCert = o.jkt, o.x5t
		}
		kept := scope
		if o.keepScope != "" {
			kept = o.keepScope
		}
		g := &refreshGrant{ClientID: c.ID, UserID: u.ID, Scope: kept, SID: sid, AuthTime: authTime, AMR: amr, JKT: bound, X5T: boundCert, Lineage: lin, Org: o.org, Claims: o.claims, Policy: o.policy,
			Grant: grantID, Exchange: o.exchange, Toolkit: o.toolkit, Issued: s.now()}
		if target != nil && target.ByAudience {
			g.Audience = target.Client.ID
		}
		ttl := s.cfg.Tokens.RefreshTokenTTL.Duration
		keepFor := ttl
		if s.prof.refreshExpiry {
			g.Expires = s.now().Add(ttl)
			keepFor += refreshKept
		}
		if !o.spaExpires.IsZero() {
			g.SPAExpires = o.spaExpires
			keepFor = min(keepFor, o.spaExpires.Sub(s.now())+refreshKept)
		}
		if f := s.prof.refreshToken; f != nil {
			rt = f(s, g, u, rt, ttl)
		}
		s.refresh.put(rt, g, keepFor)
		resp["refresh_token"] = rt
	}
	if f := s.prof.tokenResponse; f != nil {
		f(s, resp, sid, s.cfg.Tokens.RefreshTokenTTL.Duration)
	}
	if at, ok := resp["access_token"].(string); ok && u != nil {
		if cr := parsedClaims(o.claims); cr != nil {
			if names := claimsNames(cr.Userinfo); len(names) > 0 {
				s.userinfoClaims.put(tokenKey(at), names, s.cfg.Tokens.AccessTokenTTL.Duration)
			}
		}
	}
	if s.events != nil {
		grant, user := o.grant, ""
		if o.front {
			grant = "authorization_endpoint"
		}
		if u != nil {
			user = u.Username
		}
		detail := map[string]any{}
		if grant != "" {
			detail["grant"] = grant
		}
		if sc, ok := resp["scope"].(string); ok {
			detail["scope"] = sc
		}
		s.event(ctx, evTokenIssued, user, c.ID, detail)
	}
	return resp, nil
}

// userClaims returns profile claims allowed by scope plus custom claims.
func userClaims(u *store.User, scope string) map[string]any {
	m := map[string]any{}
	maps.Copy(m, u.Claims)
	maps.Copy(m, standardClaims(u, scope))
	return m
}

// emptyGroups adds "groups": [] for a user without groups when the client
// asks for it (EmptyGroups) and scope would carry the claim.
func emptyGroups(c *store.Client, u *store.User, scope string, m map[string]any) {
	if c == nil || !c.EmptyGroups || len(u.Groups) > 0 {
		return
	}
	if _, ok := m["groups"]; ok {
		return
	}
	if sc := strings.Fields(scope); slices.Contains(sc, "groups") || slices.Contains(sc, "profile") {
		m["groups"] = []string{}
	}
}

// standardClaims returns the user's claims that scope allows: name and
// username with profile, the email with email, the groups with groups or
// profile.
func standardClaims(u *store.User, scope string) map[string]any {
	scopes := strings.Fields(scope)
	m := map[string]any{}
	if slices.Contains(scopes, "profile") {
		m["name"] = u.Name
		m["preferred_username"] = u.Username
	}
	if slices.Contains(scopes, "email") && u.Email != "" {
		m["email"] = u.Email
		m["email_verified"] = true
	}
	if (slices.Contains(scopes, "groups") || slices.Contains(scopes, "profile")) && len(u.Groups) > 0 {
		m["groups"] = u.Groups
	}
	return m
}

// ---- /userinfo, /introspect, /revoke ----

// accessTyp is the typ header of a JWT access token for api.
func (s *Server) accessTyp(api *apiTarget) string {
	if f := s.prof.accessTokenTyp; f != nil {
		return f(s, api)
	}
	return "at+jwt"
}

func (s *Server) verifyAccessToken(tok string) (map[string]any, error) {
	if s.prof.opaqueAccess {
		// Every access token is opaque: anything else is refused.
		claims, found, err := s.opaqueClaims(tok)
		if !found {
			return nil, fmt.Errorf("not an access token of this identity provider")
		}
		return claims, err
	}
	h, claims, err := s.keys().set.Verify(tok)
	if err != nil {
		return nil, err
	}
	if jti, _ := claims["jti"].(string); h.Typ != "at+jwt" && (h.Typ != "JWT" || s.prof.accessTokenTyp == nil || jti == "") {
		return nil, fmt.Errorf("not an access token")
	}
	if claims["iss"] != s.accessIssuer() {
		return nil, fmt.Errorf("wrong issuer")
	}
	if err := jose.CheckTimes(claims, s.now(), 30*time.Second); err != nil {
		return nil, err
	}
	return claims, nil
}

// userinfoToken returns the claims of an access token userinfo accepts: an
// opaque token of this server, or a JWT access token, whose aud must have
// {issuer}userinfo under a profile that asks for it.
func (s *Server) userinfoToken(tok string) (map[string]any, error) {
	if claims, found, err := s.opaqueClaims(tok); found {
		return claims, err
	}
	claims, err := s.verifyAccessToken(tok)
	if f := s.prof.userinfoAudience; err == nil && f != nil {
		err = f(s, claims["aud"])
	}
	return claims, err
}

func (s *Server) handleUserinfo(w http.ResponseWriter, r *http.Request) {
	// scheme is how the token came: Bearer (also in a POST body) or DPoP.
	tok, scheme := "", "Bearer"
	if a := r.Header.Get("Authorization"); len(a) > 7 && strings.EqualFold(a[:7], "bearer ") {
		tok = strings.TrimSpace(a[7:])
	} else if len(a) > 5 && strings.EqualFold(a[:5], "dpop ") {
		tok, scheme = strings.TrimSpace(a[5:]), "DPoP"
	} else if r.Method == http.MethodPost {
		tok = r.PostFormValue("access_token")
	}
	challenge := func(code, desc string) {
		v := fmt.Sprintf(`Bearer error=%q, error_description=%q`, code, desc)
		if scheme == "DPoP" {
			v = fmt.Sprintf(`DPoP error=%q, error_description=%q, algs="%s"`, code, desc, dpopAlgs)
		}
		w.Header().Set("WWW-Authenticate", v)
		writeJSON(w, 401, map[string]string{"error": code, "error_description": desc})
	}
	// At the provider's paths a profile may answer a bearer token's
	// refusals its own way (userinfoError).
	provider := func(status int, code, desc string) bool {
		f := s.prof.userinfoError
		return f != nil && scheme == "Bearer" && s.onProviderSurface(r) && f(s, w, status, code, desc)
	}
	fail := func(desc string) {
		if !provider(401, "invalid_token", desc) {
			challenge("invalid_token", desc)
		}
	}
	if tok == "" {
		if provider(401, "", "") {
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer`)
		w.Header().Add("WWW-Authenticate", `DPoP algs="`+dpopAlgs+`"`)
		writeJSON(w, 401, map[string]string{"error": "invalid_request", "error_description": "missing bearer token"})
		return
	}
	claims, err := s.userinfoToken(tok)
	if err != nil {
		fail(err.Error())
		return
	}
	// The answer is readable by the token's client's origins; userinfo
	// refuses no origin.
	if cid, _ := claims["client_id"].(string); cid != "" {
		if c, err := s.store.Client(cid); err == nil {
			s.corsClient(r, c)
		}
	}
	// A DPoP-bound token works only with its key's proof (RFC 9449 section
	// 7); a bearer token is not upgraded by one.
	cnf, _ := claims["cnf"].(map[string]any)
	_, bound := cnf["jkt"]
	switch {
	case scheme == "Bearer" && bound:
		fail("this token is DPoP-bound; send it with the DPoP scheme (Authorization: DPoP) and a proof")
		return
	case scheme == "DPoP" && !bound:
		fail("this token is not DPoP-bound; send it with the Bearer scheme")
		return
	case scheme == "DPoP":
		var client *store.Client
		if cid, _ := claims["client_id"].(string); cid != "" {
			client, _ = s.store.Client(cid)
		}
		jkt, oerr := s.checkDPoP(w, r, client, tok)
		if oerr == nil && jkt == "" {
			oerr = dpopError("a DPoP-bound token needs a DPoP header with a proof")
		}
		if want, _ := cnf["jkt"].(string); oerr == nil && jkt != want {
			oerr = dpopError("the proof is signed by another key than the one the token is bound to (cnf.jkt)")
		}
		if oerr != nil {
			challenge(oerr.code, oerr.desc)
			return
		}
	}
	// A certificate-bound token works only over a connection with its
	// certificate (RFC 8705 section 3).
	if want, ok := cnf["x5t#S256"].(string); ok {
		if cert := peerCert(r); cert == nil || mtls.Thumbprint(cert) != want {
			fail("this token is bound to a TLS client certificate (cnf x5t#S256); call over a connection with that certificate")
			return
		}
	}
	scope, _ := claims["scope"].(string)
	if s.prof.userinfoNeedsOpenID && s.onProviderSurface(r) && !slices.Contains(strings.Fields(scope), "openid") &&
		provider(403, "insufficient_scope", "Missing openid scope") {
		return
	}
	u, err := s.tokenUser(claims)
	if err != nil || u.Disabled {
		fail("token does not belong to an active user")
		return
	}
	out := userClaims(u, scope)
	out["sub"] = s.subjectOf(u.ID)
	ctx := claimCtx{kind: claimsUserinfo, user: u, scope: scope}
	if cid, _ := claims["client_id"].(string); cid != "" {
		ctx.client, _ = s.store.Client(cid)
	}
	if names, ok := s.userinfoClaims.get(tokenKey(tok)); ok && ctx.client != nil {
		rules := map[string]claimRule{}
		for _, n := range names {
			rules[n] = claimRule{}
		}
		requestedClaims(out, ctx.client, u, scope, rules)
	}
	emptyGroups(ctx.client, u, scope, out)
	s.profileClaims(ctx, out)
	s.profileFault(ctx, out)
	if f := s.prof.userinfoShape; f != nil {
		if shape := f(r.URL.Path); shape != nil {
			out = shape(out)
		}
	}
	s.writeUserinfo(w, r, ctx.client, out)
}

func (s *Server) handleIntrospect(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		tokenError(w, oauthError{400, "invalid_request", err.Error()})
		return
	}
	c, oerr := s.authenticateClient(r)
	if oerr != nil {
		tokenError(w, *oerr)
		return
	}
	s.corsClient(r, c)
	tok := r.PostForm.Get("token")
	if g, ok := s.refresh.get(tok); ok && s.refreshLive(g) && s.userActive(g.UserID) {
		writeJSON(w, 200, map[string]any{"active": true, "token_type": "refresh_token", "client_id": g.ClientID, "sub": s.subjectOf(g.UserID), "scope": g.Scope})
		return
	}
	claims, found, err := s.opaqueClaims(tok)
	if !found {
		claims, err = s.verifyAccessToken(tok)
	}
	// A user's token is active only while its user exists and is enabled,
	// as userinfo has it; an app's own token has no user.
	if err == nil && s.accessTokenOfUser(tok, found, claims) {
		if u, uerr := s.tokenUser(claims); uerr != nil || u.Disabled {
			err = errors.New("the token's user no longer exists or is disabled")
		}
	}
	if err != nil {
		writeJSON(w, 200, map[string]any{"active": false})
		return
	}
	claims["active"] = true
	claims["token_type"] = "access_token"
	s.profileIntrospect(claims)
	writeJSON(w, 200, claims)
}

// accessTokenOfUser reports whether a verified access token was issued
// for a user (not to an app for itself): an opaque token with a user, or
// a JWT with auth_time.
func (s *Server) accessTokenOfUser(tok string, opaque bool, claims map[string]any) bool {
	if opaque {
		g, ok := s.opaque.get(tok)
		return ok && g.UserID != ""
	}
	_, ok := jose.NumericClaim(claims, "auth_time")
	return ok
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if bw := s.providerErrors(w, r); bw != nil {
		defer bw.flush()
		w = bw
	}
	if err := s.parseTokenForm(r); err != nil {
		tokenError(w, oauthError{400, "invalid_request", err.Error()})
		return
	}
	if s.prof.publicRevoke && withoutClientCredentials(r) {
		s.googleRevoke(w, r)
		return
	}
	c, oerr := s.authenticateClient(r)
	if oerr != nil {
		tokenError(w, *oerr)
		return
	}
	s.corsClient(r, c)
	tok := r.PostForm.Get("token")
	if g, ok := s.refresh.get(tok); ok && g.ClientID == c.ID {
		s.refresh.del(tok)
	} else if g, ok := s.opaque.get(tok); ok && g.ClientID == c.ID {
		s.opaque.del(tok)
	} else if r.URL.Path == s.prof.revokeRefreshOnly {
		// A token this server signed (an access or ID token) cannot be
		// revoked here; anything else unknown is 200, as RFC 7009 says.
		if _, _, err := s.keys().set.Verify(tok); err == nil {
			tokenError(w, oauthError{400, "unsupported_token_type", "only refresh tokens can be revoked here; access and ID tokens expire on their own"})
			return
		}
	}
	w.WriteHeader(200) // access tokens are stateless JWTs; they expire on their own
}

func displayName(name, fallback string) string {
	if strings.TrimSpace(name) != "" {
		return name
	}
	return fallback
}
