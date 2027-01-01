package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

// The Sign in with Apple profile: Apple's issuer (or the configured one),
// Apple's /auth/ paths next to IdPify's, Apple's discovery document, the
// client secret as an ES256 JWT the app signs, opaque access tokens,
// refresh tokens that are not rotated, and Apple's bare error answers. The
// settings come from cfg.Apple().
var appleProfile = profile{
	name:  config.ProfileApple,
	label: "Apple",
	issuer: func(cfg *config.Config) string {
		if cfg.Apple().Issuer == config.IssuerLocal {
			return ""
		}
		return appleIssuer
	},
	routes:    appleRoutes,
	discovery: appleDiscovery,
	claims:    appleClaims,
	fault:     appleFault,
	faults: []option{
		{faultAppleStringBooleans, "Apple: email_verified and is_private_email as strings"},
		{faultAppleNoUser, "Apple: no user field on the first authorization"},
	},
	subject: func(s *Server, id string) string { return s.appleSubject(id) },
	userBySubject: func(s *Server, sub string) (*store.User, error) {
		// A test IdP has few users, so a scan is fine.
		for _, u := range s.store.Users() {
			if s.appleSubject(u.ID) == sub {
				return u, nil
			}
		}
		return nil, store.ErrNotFound
	},
	// Apple's authorization rules, its cancel error, and the first
	// authorization's email choice and user field.
	authzRules:         appleAuthzRules,
	cancelError:        "user_cancelled_authorize",
	firstAuthorization: appleFirst,
	authzResponse:      appleUserField,
	overview: func(s *Server) []option {
		iss := s.cfg.Issuer
		return []option{
			{s.oidcIssuer, "Apple issuer"},
			{iss + "/.well-known/openid-configuration", "Apple discovery"},
			{iss + "/auth/token", "Apple token endpoint"},
			{iss + "/auth/keys", "Apple key set"},
		}
	},
	// Root discovery is Apple's; Apple's other paths are its own.
	providerRoot: func(*Server) []string { return []string{discoveryPath} },
	// Apple's token endpoint has the code and refresh grants only, and no
	// DPoP.
	grants: []string{"authorization_code", "refresh_token"},
	noDPoP: true,
	// The client secret is a JWT the app signs (appleClientSecret).
	clientSecretJWT: true,
	// Errors at the token and revocation paths are {"error": code} only.
	bareErrors: true,
	// Access tokens are opaque; Apple has no endpoint that reads them.
	opaqueAccess: true,
	// Every code grant gets a refresh token, which a refresh does not
	// replace.
	refreshWithoutOffline: true,
	keepRefresh:           true,
	// Apple's scopes are name and email; every answer has an ID token.
	defaultScopes: []string{"openid"},
}

// appleIssuer is the issuer of Apple's ID tokens, and the audience of the
// client secrets apps sign.
const appleIssuer = "https://appleid.apple.com"

// appleSecretMaxLife is the longest a client secret may live: six months,
// as Apple allows.
const appleSecretMaxLife = 15777000

// appleRoutes are Apple's paths, all literal and none of them IdPify's.
// The token endpoint and revocation answer errors as Apple does
// (bareErrors).
func appleRoutes(s *Server) []route {
	return []route{
		{"/auth/authorize", s.handleAuthorize, ""},
		{"POST /auth/token", s.handleToken, "/token"},
		{"POST /auth/revoke", s.handleRevoke, "/revoke"},
		{"GET /auth/keys", s.handleJWKS, "/jwks"},
		{"GET /auth/authorize/email", s.handleAppleEmailPage, ""},
		{"POST /auth/authorize/email", s.handleAppleEmailAnswer, ""},
	}
}

// appleDiscovery makes root discovery Apple's document: Apple's members
// and values, with the endpoints on IdPify's host.
func appleDiscovery(s *Server, doc map[string]any) {
	iss, issuer := s.cfg.Issuer, doc["issuer"]
	clear(doc)
	doc["issuer"] = issuer
	doc["authorization_endpoint"] = iss + "/auth/authorize"
	doc["token_endpoint"] = iss + "/auth/token"
	doc["revocation_endpoint"] = iss + "/auth/revoke"
	doc["jwks_uri"] = iss + "/auth/keys"
	doc["response_types_supported"] = []string{"code"}
	doc["response_modes_supported"] = []string{"query", "fragment", "form_post"}
	doc["subject_types_supported"] = []string{"pairwise"}
	doc["id_token_signing_alg_values_supported"] = []string{jose.RS256}
	doc["scopes_supported"] = []string{"openid", "email", "name"}
	doc["token_endpoint_auth_methods_supported"] = []string{"client_secret_post"}
	doc["claims_supported"] = []string{"aud", "email", "email_verified", "exp", "iat", "is_private_email", "iss", "nonce",
		"nonce_supported", "real_user_status", "sub", "transfer_sub"}
}

// appleClientSecret authenticates a client at Apple's paths: client_id
// and client_secret in the form, the secret an ES256 JWT signed with the
// client's key named by kid, with iss the team ID, sub the client ID, aud
// Apple's issuer, iat not in the future and exp in the future, at most six
// months after iat. The times are the app's clock (real time). Every
// refusal is invalid_client; the reason goes to the description, which
// bareErrors leaves out of the answer.
func (s *Server) appleClientSecret(r *http.Request, basic bool) (*store.Client, *oauthError) {
	refuse := func(desc string) (*store.Client, *oauthError) {
		return nil, &oauthError{400, "invalid_client", desc}
	}
	if basic {
		return refuse("send client_id and client_secret in the form (client_secret_post)")
	}
	id, secret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	c, err := s.store.Client(id)
	if err != nil {
		return refuse("unknown client")
	}
	var h jose.Header
	var claims map[string]any
	var verr error
	if _, msg := s.clientKeys(r.Context(), c, func(ks jose.ClientKeys) bool {
		h, claims, verr = jose.VerifyClientJWT(secret, ks)
		return verr == nil
	}); msg != "" {
		return refuse(msg)
	}
	if verr != nil {
		return refuse("client_secret: " + verr.Error())
	}
	now := s.realNow().Unix()
	iat, iatOK := jose.NumericClaim(claims, "iat")
	exp, expOK := jose.NumericClaim(claims, "exp")
	switch {
	case h.Alg != jose.ES256 || h.Kid == "":
		return refuse("client_secret must be signed with ES256 and name its key (kid)")
	case claims["iss"] != s.cfg.Apple().TeamID:
		return refuse("client_secret: iss must be the team ID")
	case claims["sub"] != c.ID:
		return refuse("client_secret: sub must be the client ID")
	case claims["aud"] != appleIssuer:
		return refuse("client_secret: aud must be " + appleIssuer)
	case !iatOK || iat > now+int64(jwtLeeway.Seconds()):
		return refuse("client_secret: iat must not be in the future")
	case !expOK || exp <= now:
		return refuse("client_secret: it expired")
	case exp-iat > appleSecretMaxLife:
		return refuse("client_secret: exp must be at most " + strconv.Itoa(appleSecretMaxLife) + " seconds after iat")
	}
	return c, nil
}

// bareErrors gives the token endpoint and revocation a writer that
// answers errors as the profile's provider does at its paths (bareErrors:
// Apple's 400 with {"error": code} and nothing else), or nil. The handler
// writes to it and calls flush last; the description still reaches the
// request's log line (Unwrap).
func (s *Server) bareErrors(w http.ResponseWriter, r *http.Request) *bufferedWriter {
	if !s.prof.bareErrors || !s.onProviderSurface(r) {
		return nil
	}
	return &bufferedWriter{out: w, header: http.Header{}}
}

// bufferedWriter holds an answer so that flush can rewrite an error.
type bufferedWriter struct {
	out    http.ResponseWriter
	header http.Header
	status int
	body   bytes.Buffer
}

func (b *bufferedWriter) Header() http.Header         { return b.header }
func (b *bufferedWriter) Unwrap() http.ResponseWriter { return b.out }
func (b *bufferedWriter) WriteHeader(status int) {
	if b.status == 0 {
		b.status = status
	}
}
func (b *bufferedWriter) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	return b.body.Write(p)
}

// flush sends the answer: an error as 400 {"error": code}, anything else
// as written.
func (b *bufferedWriter) flush() {
	w := b.out
	var e struct {
		Error string `json:"error"`
	}
	if b.status >= 400 && json.Unmarshal(b.body.Bytes(), &e) == nil && e.Error != "" {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": e.Error})
		return
	}
	for k, v := range b.header {
		w.Header()[k] = slices.Clone(v)
	}
	if b.status != 0 {
		w.WriteHeader(b.status)
	}
	_, _ = w.Write(b.body.Bytes())
}
