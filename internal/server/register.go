package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

// Dynamic client registration (RFC 7591) and its management protocol
// (RFC 7592), only with registration.enabled. A registered client is an
// ordinary store.Client with Registration set; only such clients can be
// read, changed or deleted here, with the registration access token that
// was returned when they registered. That token is kept only as a hash.

const (
	authBasic = "client_secret_basic"
	authPost  = "client_secret_post"
	authNone  = "none"
)

var registrationGrants = []string{"authorization_code", "implicit", "refresh_token", "client_credentials"}

func (s *Server) registrationRoutes(mux *http.ServeMux) {
	if !s.cfg.Registration.Enabled {
		return
	}
	if s.cfg.Registration.InitialAccessToken == "" {
		s.log.Warn("dynamic client registration is open: anyone who can reach /register can create clients; set registration.initial_access_token outside a private network")
	}
	mux.HandleFunc("POST /register", s.handleRegister)
	mux.HandleFunc("GET /register/{id}", s.requireRegistration(s.handleRegistrationRead))
	mux.HandleFunc("PUT /register/{id}", s.requireRegistration(s.handleRegistrationUpdate))
	mux.HandleFunc("DELETE /register/{id}", s.requireRegistration(s.handleRegistrationDelete))
}

// validRedirectURI is the rule for redirect and post-logout redirect URIs,
// in the admin UI and in registration: absolute, without a fragment.
func validRedirectURI(ru string) bool {
	u, err := url.Parse(ru)
	return err == nil && u.Scheme != "" && u.Fragment == ""
}

// bearerToken returns the bearer token of the request, or "".
func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func tokenHash(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

func registrationError(w http.ResponseWriter, status int, code, desc string) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	}
	writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
}

// clientMetadata is the registered metadata after validation.
type clientMetadata struct {
	Name, AuthMethod             string
	RedirectURIs, PostLogoutURIs []string
	RequestURIs                  []string
	GrantTypes, ResponseTypes    []string
	BackchannelURI               string
	BackchannelSessionRequired   bool
	FrontchannelURI              string
	FrontchannelSessionRequired  bool
	// JWKS is the canonical public key set, nil for none.
	JWKS json.RawMessage
	// JWKSURI is where the keys are fetched from instead, "" for none.
	JWKSURI       string
	RequireObject bool
	RequirePAR    bool
	RequireDPoP   bool
	// TLSSubject is a tls_client_auth client's certificate subject;
	// CertBound is tls_client_certificate_bound_access_tokens.
	TLSSubject *store.TLSSubject
	CertBound  bool
	// IDTokenAlg is id_token_signed_response_alg, AuthorizationAlg
	// authorization_signed_response_alg; empty for RS256.
	IDTokenAlg, AuthorizationAlg string
	// UserinfoAlg ("" for JSON), IDTokenEncAlg and IDTokenEncEnc ("" for
	// none and the default) are the signed userinfo and ID token
	// encryption settings.
	UserinfoAlg, IDTokenEncAlg, IDTokenEncEnc string
	// AllowedOrigins and AllowAnyOrigin are the CORS settings, as
	// extension metadata (allowed_origins, allow_any_origin).
	AllowedOrigins []string
	AllowAnyOrigin bool
	// DeliveryMode ("" for poll, or "ping") and NotificationEndpoint are
	// the client's CIBA settings.
	DeliveryMode, NotificationEndpoint string
	// UserCode and CIBASigningAlg are backchannel_user_code_parameter and
	// backchannel_authentication_request_signing_alg.
	UserCode       bool
	CIBASigningAlg string
	// SoftwareStatement is the verified statement, "" for none;
	// SoftwareID and SoftwareVersion are the metadata of those names.
	SoftwareStatement, SoftwareID, SoftwareVersion string
}

type metadataError struct{ code, desc string }

func (e *metadataError) Error() string { return e.desc }

func badMetadata(desc string) error { return &metadataError{"invalid_client_metadata", desc} }

// parseMetadata reads registration metadata. Unknown fields are ignored, as
// RFC 7591 asks; known ones are checked one by one.
// With ciba, the CIBA grant type may be registered.
// statement, when not nil, handles a software statement: it verifies it
// and writes its metadata over the members.
func parseMetadata(r *http.Request, cfg *config.Config, statement func(map[string]json.RawMessage) (string, error)) (*clientMetadata, error) {
	algs, clientAlgs, ciba := cfg.IDTokenAlgorithms(), cfg.ClientAlgorithms(), cfg.CIBA.Enabled
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 64<<10))
	if err != nil {
		return nil, badMetadata("the request body could not be read: " + err.Error())
	}
	var in map[string]json.RawMessage
	if err := json.Unmarshal(raw, &in); err != nil || in == nil {
		return nil, badMetadata("the body must be a JSON object")
	}
	str := func(name string) (string, error) {
		v, ok := in[name]
		if !ok {
			return "", nil
		}
		var out string
		if err := json.Unmarshal(v, &out); err != nil {
			return "", badMetadata(name + " must be a string")
		}
		return out, nil
	}
	list := func(name string) ([]string, bool, error) {
		v, ok := in[name]
		if !ok {
			return nil, false, nil
		}
		var out []string
		if err := json.Unmarshal(v, &out); err != nil {
			return nil, true, badMetadata(name + " must be an array of strings")
		}
		return out, true, nil
	}

	m := &clientMetadata{}
	if statement != nil {
		if m.SoftwareStatement, err = statement(in); err != nil {
			return nil, err
		}
	}
	if m.SoftwareID, err = str("software_id"); err != nil {
		return nil, err
	}
	if m.SoftwareVersion, err = str("software_version"); err != nil {
		return nil, err
	}
	redirects, _, err := list("redirect_uris")
	if err != nil {
		return nil, &metadataError{"invalid_redirect_uri", err.Error()}
	}
	if len(redirects) == 0 {
		return nil, &metadataError{"invalid_redirect_uri", "redirect_uris needs at least one URI"}
	}
	for _, ru := range redirects {
		if !validRedirectURI(ru) {
			return nil, &metadataError{"invalid_redirect_uri", "redirect URI " + ru + " must be absolute and have no fragment"}
		}
	}
	m.RedirectURIs = redirects
	if m.PostLogoutURIs, _, err = list("post_logout_redirect_uris"); err != nil {
		return nil, err
	}
	for _, ru := range m.PostLogoutURIs {
		if !validRedirectURI(ru) {
			return nil, badMetadata("post-logout redirect URI " + ru + " must be absolute and have no fragment")
		}
	}
	if m.RequestURIs, _, err = list("request_uris"); err != nil {
		return nil, err
	}
	if err := config.CheckRequestURIs(m.RequestURIs); err != nil {
		return nil, badMetadata(err.Error())
	}
	if m.BackchannelURI, err = str("backchannel_logout_uri"); err != nil {
		return nil, err
	}
	if !config.ValidBackchannelLogoutURI(m.BackchannelURI) {
		return nil, badMetadata("backchannel_logout_uri " + m.BackchannelURI + " must be an absolute http or https URI without a fragment")
	}
	if v, ok := in["backchannel_logout_session_required"]; ok {
		if err := json.Unmarshal(v, &m.BackchannelSessionRequired); err != nil {
			return nil, badMetadata("backchannel_logout_session_required must be a boolean")
		}
	}
	if m.FrontchannelURI, err = str("frontchannel_logout_uri"); err != nil {
		return nil, err
	}
	if !config.ValidFrontchannelLogoutURI(m.FrontchannelURI) {
		return nil, badMetadata("frontchannel_logout_uri " + m.FrontchannelURI + " must be an absolute http or https URI with a plain host name or IP address, without user info or a fragment")
	}
	if v, ok := in["frontchannel_logout_session_required"]; ok {
		if err := json.Unmarshal(v, &m.FrontchannelSessionRequired); err != nil {
			return nil, badMetadata("frontchannel_logout_session_required must be a boolean")
		}
	}
	if v, ok := in["allow_any_origin"]; ok {
		if err := json.Unmarshal(v, &m.AllowAnyOrigin); err != nil {
			return nil, badMetadata("allow_any_origin must be a boolean")
		}
	}
	origins, _, err := list("allowed_origins")
	if err != nil {
		return nil, err
	}
	if m.AllowedOrigins, err = config.CheckAllowedOrigins(origins, m.AllowAnyOrigin); err != nil {
		return nil, badMetadata(err.Error())
	}
	if m.Name, err = str("client_name"); err != nil {
		return nil, err
	}
	if m.AuthMethod, err = str("token_endpoint_auth_method"); err != nil {
		return nil, err
	}
	switch m.AuthMethod {
	case "":
		m.AuthMethod = authBasic
	case authBasic, authPost, authNone, config.AuthPrivateKeyJWT, config.AuthClientSecretJWT, config.AuthTLSClient, config.AuthSelfSignedTLSClient:
	default:
		return nil, badMetadata("token_endpoint_auth_method must be client_secret_basic, client_secret_post, none, private_key_jwt, client_secret_jwt, tls_client_auth or self_signed_tls_client_auth")
	}
	if m.JWKSURI, err = str("jwks_uri"); err != nil {
		return nil, err
	}
	if m.JWKSURI != "" && !config.ValidJWKSURI(m.JWKSURI) {
		return nil, badMetadata("jwks_uri " + m.JWKSURI + " must be an absolute http or https URL without user info or a fragment")
	}
	if v, ok := in["jwks"]; ok && string(v) != "null" {
		ks, err := jose.ParseClientKeys(v)
		if err != nil {
			return nil, badMetadata("jwks: " + err.Error())
		}
		m.JWKS = ks.JSON()
	}
	if m.JWKS != nil && m.JWKSURI != "" {
		return nil, badMetadata("send either jwks or jwks_uri, not both")
	}
	if m.AuthMethod == config.AuthPrivateKeyJWT && m.JWKS == nil && m.JWKSURI == "" {
		return nil, badMetadata("token_endpoint_auth_method private_key_jwt needs the client's public keys in jwks, or their URL in jwks_uri")
	}
	if v, ok := in["require_signed_request_object"]; ok {
		if err := json.Unmarshal(v, &m.RequireObject); err != nil {
			return nil, badMetadata("require_signed_request_object must be a boolean")
		}
	}
	if v, ok := in["require_pushed_authorization_requests"]; ok {
		if err := json.Unmarshal(v, &m.RequirePAR); err != nil {
			return nil, badMetadata("require_pushed_authorization_requests must be a boolean")
		}
	}
	if v, ok := in["dpop_bound_access_tokens"]; ok {
		if err := json.Unmarshal(v, &m.RequireDPoP); err != nil {
			return nil, badMetadata("dpop_bound_access_tokens must be a boolean")
		}
	}
	if v, ok := in["tls_client_certificate_bound_access_tokens"]; ok {
		if err := json.Unmarshal(v, &m.CertBound); err != nil {
			return nil, badMetadata("tls_client_certificate_bound_access_tokens must be a boolean")
		}
	}
	mt := config.ClientMTLS{Public: m.AuthMethod == authNone, AuthMethod: m.AuthMethod, HasKeys: m.JWKS != nil || m.JWKSURI != "",
		BoundTokens: m.CertBound, Subjects: map[string]string{}}
	for _, kind := range config.SubjectKinds {
		v, err := str(config.SubjectSetting(kind))
		if err != nil {
			return nil, err
		}
		if v != "" {
			mt.Subjects[kind] = v
			m.TLSSubject = &store.TLSSubject{Kind: kind, Value: v}
		}
	}
	if err := cfg.CheckClientMTLS(mt); err != nil {
		return nil, badMetadata(err.Error())
	}
	alg, err := str("id_token_signed_response_alg")
	if err != nil {
		return nil, err
	}
	if alg != "" && !slices.Contains(algs, alg) {
		return nil, badMetadata("id_token_signed_response_alg " + alg + " is not supported; use one of " + strings.Join(algs, ", "))
	}
	m.IDTokenAlg = normalizeAlg(alg)
	if alg == jose.HS256 && (m.AuthMethod == authNone || m.AuthMethod == config.AuthPrivateKeyJWT) {
		return nil, badMetadata("id_token_signed_response_alg HS256 needs a client secret, as HS256 ID tokens are keyed with it; register with a secret-based token_endpoint_auth_method, or choose another algorithm")
	}
	authzAlg, err := str("authorization_signed_response_alg")
	if err != nil {
		return nil, err
	}
	if authzAlg != "" && !slices.Contains(clientAlgs, authzAlg) {
		return nil, badMetadata("authorization_signed_response_alg " + authzAlg + " is not supported; use one of " + strings.Join(clientAlgs, ", "))
	}
	m.AuthorizationAlg = normalizeAlg(authzAlg)
	if m.UserinfoAlg, err = str("userinfo_signed_response_alg"); err != nil {
		return nil, err
	}
	if m.UserinfoAlg != "" && !slices.Contains(clientAlgs, m.UserinfoAlg) {
		return nil, badMetadata("userinfo_signed_response_alg " + m.UserinfoAlg + " is not supported; use one of " + strings.Join(clientAlgs, ", "))
	}
	if m.IDTokenEncAlg, err = str("id_token_encrypted_response_alg"); err != nil {
		return nil, err
	}
	if m.IDTokenEncEnc, err = str("id_token_encrypted_response_enc"); err != nil {
		return nil, err
	}
	if err := config.CheckIDTokenEncryption(m.IDTokenEncAlg, m.IDTokenEncEnc, m.JWKS, m.JWKSURI); err != nil {
		return nil, badMetadata(err.Error())
	}
	mode, err := str("backchannel_token_delivery_mode")
	if err != nil {
		return nil, err
	}
	if m.NotificationEndpoint, err = str("backchannel_client_notification_endpoint"); err != nil {
		return nil, err
	}
	if v, ok := in["backchannel_user_code_parameter"]; ok {
		if err := json.Unmarshal(v, &m.UserCode); err != nil {
			return nil, badMetadata("backchannel_user_code_parameter must be a boolean")
		}
	}
	if err := config.CheckCIBADelivery(mode, m.NotificationEndpoint); err != nil {
		return nil, badMetadata(err.Error())
	}
	if m.CIBASigningAlg, err = str("backchannel_authentication_request_signing_alg"); err != nil {
		return nil, err
	}
	if err := config.CheckCIBASigningAlg(m.CIBASigningAlg, m.JWKS, m.JWKSURI); err != nil {
		return nil, badMetadata(err.Error())
	}
	// A registered client may not make IdPify call an address only its
	// host or network reaches, unless the operator allows it.
	if !cfg.Registration.AllowLocalURLs {
		called := append([]string{m.BackchannelURI, m.JWKSURI, m.NotificationEndpoint}, m.RequestURIs...)
		names := append([]string{"backchannel_logout_uri", "jwks_uri", "backchannel_client_notification_endpoint"}, slices.Repeat([]string{"request_uris"}, len(m.RequestURIs))...)
		for k, u := range called {
			if u != "" && config.LocalURL(u) {
				return nil, badMetadata(names[k] + " " + u + " points to a loopback, private or link-local address, which IdPify does not call for a registered client (registration.allow_local_urls allows it)")
			}
		}
	}
	m.DeliveryMode = normalizeDeliveryMode(mode)
	grants, given, err := list("grant_types")
	if err != nil {
		return nil, err
	}
	if !given {
		grants = []string{"authorization_code"}
	}
	allowed, names := registrationGrants, "authorization_code, implicit, refresh_token or client_credentials"
	if ciba {
		allowed, names = append(slices.Clone(registrationGrants), cibaGrantType), "authorization_code, implicit, refresh_token, client_credentials or "+cibaGrantType
	}
	for _, g := range grants {
		if !slices.Contains(allowed, g) {
			return nil, badMetadata("grant type " + g + " is not supported; use " + names)
		}
		if (g == "client_credentials" || g == cibaGrantType) && m.AuthMethod == authNone {
			return nil, badMetadata("a public client (token_endpoint_auth_method none) can't use " + g)
		}
	}
	m.GrantTypes = grants
	types, given, err := list("response_types")
	if err != nil {
		return nil, err
	}
	if !given {
		types = []string{"code"}
	}
	var tokens bool
	for i, t := range types {
		rt, ok := parseResponseType(t)
		if ok && slices.ContainsFunc(types[:i], func(x string) bool { y, _ := parseResponseType(x); return y == rt }) {
			return nil, badMetadata("response type " + t + " is listed twice")
		}
		if !ok {
			return nil, badMetadata("response type " + t + " is not supported; use code, id_token, id_token token, code id_token, code token or code id_token token")
		}
		tokens = tokens || rt.tokens()
		if rt.tokens() && !slices.Contains(grants, "implicit") {
			return nil, badMetadata("response type " + t + " needs the implicit grant type")
		}
		if given && rt.code && !slices.Contains(grants, "authorization_code") {
			return nil, badMetadata("response type " + t + " needs the authorization_code grant type")
		}
	}
	if slices.Contains(grants, "implicit") && !tokens {
		return nil, badMetadata("the implicit grant type needs a response type with id_token or token")
	}
	m.ResponseTypes = types
	return m, nil
}

// switches returns the implicit flow switches the response types need.
func (m *clientMetadata) switches() (idToken, accessToken bool) {
	for _, t := range m.ResponseTypes {
		rt, _ := parseResponseType(t)
		idToken, accessToken = idToken || rt.idToken, accessToken || rt.token
	}
	return idToken, accessToken
}

// apply copies validated metadata onto a client. Switching to a public
// client drops the secret; switching back creates a new one.
func (m *clientMetadata) apply(c *store.Client) {
	c.Name, c.RedirectURIs, c.PostLogoutRedirectURIs, c.RequestURIs = m.Name, m.RedirectURIs, m.PostLogoutURIs, m.RequestURIs
	c.BackchannelLogoutURI, c.BackchannelLogoutSessionRequired = m.BackchannelURI, m.BackchannelSessionRequired
	c.FrontchannelLogoutURI, c.FrontchannelLogoutSessionRequired = m.FrontchannelURI, m.FrontchannelSessionRequired
	c.Public = m.AuthMethod == authNone
	c.AuthMethod = ""
	if m.AuthMethod == config.AuthPrivateKeyJWT || m.AuthMethod == config.AuthClientSecretJWT || config.IsMTLSMethod(m.AuthMethod) {
		c.AuthMethod = m.AuthMethod
	}
	c.TLSSubject, c.CertBoundTokens = m.TLSSubject, m.CertBound
	c.JWKS, c.JWKSURI, c.RequireSignedRequestObject = m.JWKS, m.JWKSURI, m.RequireObject
	c.RequirePushedAuthorizationRequests = m.RequirePAR
	c.DPoPBoundAccessTokens = m.RequireDPoP
	c.IDTokenAlg, c.AuthorizationAlg = m.IDTokenAlg, m.AuthorizationAlg
	c.UserinfoAlg, c.IDTokenEncAlg, c.IDTokenEncEnc = m.UserinfoAlg, m.IDTokenEncAlg, m.IDTokenEncEnc
	c.AllowedOrigins, c.AllowAnyOrigin = m.AllowedOrigins, m.AllowAnyOrigin
	c.BackchannelTokenDeliveryMode, c.BackchannelClientNotificationEndpoint = m.DeliveryMode, m.NotificationEndpoint
	c.BackchannelUserCodeParameter, c.BackchannelAuthRequestSigningAlg = m.UserCode, m.CIBASigningAlg
	if c.Public || c.AuthMethod == config.AuthPrivateKeyJWT || config.IsMTLSMethod(c.AuthMethod) {
		c.Secret = ""
	} else if c.Secret == "" || needsLongSecret(c) && len(c.Secret) < config.MinSecretJWTLength {
		c.Secret = store.RandomToken(32)
	}
	c.Registration.AuthMethod, c.Registration.GrantTypes = m.AuthMethod, m.GrantTypes
	c.Registration.ResponseTypes = m.ResponseTypes
	c.Registration.SoftwareStatement, c.Registration.SoftwareID, c.Registration.SoftwareVersion = m.SoftwareStatement, m.SoftwareID, m.SoftwareVersion
	c.ImplicitIDToken, c.ImplicitAccessToken = m.switches()
}

// registrationResponse is the client information response of RFC 7591
// section 3.2.1, also used for reads and updates.
func (s *Server) registrationResponse(c *store.Client) map[string]any {
	out := map[string]any{
		"client_id":                  c.ID,
		"client_id_issued_at":        c.CreatedAt.Unix(),
		"client_name":                c.Name,
		"redirect_uris":              c.RedirectURIs,
		"token_endpoint_auth_method": c.Registration.AuthMethod,
		"grant_types":                c.Registration.GrantTypes,
		"response_types":             c.Registration.ResponseTypes,
		"registration_client_uri":    s.cfg.Issuer + "/register/" + url.PathEscape(c.ID),
	}
	if len(c.Registration.ResponseTypes) == 0 {
		out["response_types"] = []string{"code"}
	}
	if len(c.PostLogoutRedirectURIs) > 0 {
		out["post_logout_redirect_uris"] = c.PostLogoutRedirectURIs
	}
	if len(c.RequestURIs) > 0 {
		out["request_uris"] = c.RequestURIs
	}
	for name, v := range map[string]string{"software_statement": c.Registration.SoftwareStatement,
		"software_id": c.Registration.SoftwareID, "software_version": c.Registration.SoftwareVersion} {
		if v != "" {
			out[name] = v
		}
	}
	if c.BackchannelLogoutURI != "" {
		out["backchannel_logout_uri"] = c.BackchannelLogoutURI
		out["backchannel_logout_session_required"] = c.BackchannelLogoutSessionRequired
	}
	if c.FrontchannelLogoutURI != "" {
		out["frontchannel_logout_uri"] = c.FrontchannelLogoutURI
		out["frontchannel_logout_session_required"] = c.FrontchannelLogoutSessionRequired
	}
	if len(c.JWKS) > 0 {
		out["jwks"] = c.JWKS
	}
	if c.JWKSURI != "" {
		out["jwks_uri"] = c.JWKSURI
	}
	out["id_token_signed_response_alg"] = algOr(c.IDTokenAlg)
	out["authorization_signed_response_alg"] = algOr(c.AuthorizationAlg)
	if c.UserinfoAlg != "" {
		out["userinfo_signed_response_alg"] = c.UserinfoAlg
	}
	if c.IDTokenEncAlg != "" {
		out["id_token_encrypted_response_alg"] = c.IDTokenEncAlg
		out["id_token_encrypted_response_enc"] = encOr(c.IDTokenEncEnc)
	}
	out["require_signed_request_object"] = c.RequireSignedRequestObject
	out["require_pushed_authorization_requests"] = c.RequirePushedAuthorizationRequests
	out["dpop_bound_access_tokens"] = c.DPoPBoundAccessTokens
	if s.cfg.TLS.ClientCertificates {
		out["tls_client_certificate_bound_access_tokens"] = c.CertBoundTokens
	}
	if c.TLSSubject != nil {
		out[config.SubjectSetting(c.TLSSubject.Kind)] = c.TLSSubject.Value
	}
	if len(c.AllowedOrigins) > 0 {
		out["allowed_origins"] = c.AllowedOrigins
	}
	out["allow_any_origin"] = c.AllowAnyOrigin
	if c.BackchannelTokenDeliveryMode != "" || c.BackchannelClientNotificationEndpoint != "" || slices.Contains(c.Registration.GrantTypes, cibaGrantType) {
		out["backchannel_token_delivery_mode"] = deliveryModeOr(c.BackchannelTokenDeliveryMode)
		out["backchannel_user_code_parameter"] = c.BackchannelUserCodeParameter
		if a := c.BackchannelAuthRequestSigningAlg; a != "" {
			out["backchannel_authentication_request_signing_alg"] = a
		}
		if c.BackchannelClientNotificationEndpoint != "" {
			out["backchannel_client_notification_endpoint"] = c.BackchannelClientNotificationEndpoint
		}
	}
	if c.Secret != "" {
		out["client_secret"] = c.Secret
		out["client_secret_expires_at"] = 0
	}
	return out
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if want := s.cfg.Registration.InitialAccessToken; want != "" {
		if subtle.ConstantTimeCompare([]byte(bearerToken(r)), []byte(want)) != 1 {
			registrationError(w, http.StatusUnauthorized, "invalid_token", "registering needs Authorization: Bearer <initial access token>")
			return
		}
	}
	m, err := parseMetadata(r, s.cfg, s.softwareStatement)
	if err != nil {
		s.metadataFailed(w, err)
		return
	}
	tok := store.RandomToken(32)
	// Registered clients are third-party apps, so they ask for consent.
	c := &store.Client{MFA: normalizePolicy(""), Consent: true, Registration: &store.Registration{TokenSHA256: tokenHash(tok)}}
	m.apply(c)
	// A random 16-byte ID can't collide with another in practice, but a
	// collision with a configured ID must never replace that client.
	for range 3 {
		c.ID = store.RandomToken(16)
		if err = s.store.PutClient(c, true); !errors.Is(err, store.ErrExists) {
			break
		}
	}
	if err != nil {
		s.log.ErrorContext(r.Context(), "registering a client", "err", err)
		registrationError(w, http.StatusInternalServerError, "server_error", "the client could not be saved")
		return
	}
	stored, err := s.store.Client(c.ID)
	if err != nil {
		registrationError(w, http.StatusInternalServerError, "server_error", "the client could not be read back")
		return
	}
	out := s.registrationResponse(stored)
	out["registration_access_token"] = tok
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) metadataFailed(w http.ResponseWriter, err error) {
	var me *metadataError
	if errors.As(err, &me) {
		registrationError(w, http.StatusBadRequest, me.code, me.desc)
		return
	}
	registrationError(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
}

// requireRegistration checks the registration access token of a registered
// client. Every failure, including a configured client or one that does not
// exist, is the same 401, so the answer does not tell which clients exist.
func (s *Server) requireRegistration(next func(http.ResponseWriter, *http.Request, *store.Client)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := s.store.Client(r.PathValue("id"))
		tok := bearerToken(r)
		ok := err == nil && c.Registration != nil && tok != "" &&
			subtle.ConstantTimeCompare([]byte(tokenHash(tok)), []byte(c.Registration.TokenSHA256)) == 1
		if !ok {
			registrationError(w, http.StatusUnauthorized, "invalid_token", "the registration access token is missing or not valid for this client")
			return
		}
		next(w, r, c)
	}
}

func (s *Server) handleRegistrationRead(w http.ResponseWriter, r *http.Request, c *store.Client) {
	writeJSON(w, http.StatusOK, s.registrationResponse(c))
}

// errRegistrationGone is an update's refusal when the registration was
// deleted or its access token replaced while the request was read.
var errRegistrationGone = errors.New("the registration changed")

func (s *Server) handleRegistrationUpdate(w http.ResponseWriter, r *http.Request, c *store.Client) {
	m, err := parseMetadata(r, s.cfg, s.softwareStatement)
	if err != nil {
		s.metadataFailed(w, err)
		return
	}
	// The metadata goes onto the client as stored now, not the copy read
	// before the body arrived, so settings changed meanwhile (by an
	// administrator) stay; a registration deleted or given a new token
	// meanwhile is not written.
	stored, err := s.store.UpdateClient(c.ID, func(x *store.Client) error {
		if x.Registration == nil || x.Registration.TokenSHA256 != c.Registration.TokenSHA256 {
			return errRegistrationGone
		}
		m.apply(x)
		return nil
	})
	if errors.Is(err, errRegistrationGone) || errors.Is(err, store.ErrNotFound) {
		registrationError(w, http.StatusUnauthorized, "invalid_token", "the registration access token is missing or not valid for this client")
		return
	}
	if err != nil {
		s.log.ErrorContext(r.Context(), "updating a registered client", "client", c.ID, "err", err)
		registrationError(w, http.StatusInternalServerError, "server_error", "the client could not be saved")
		return
	}
	writeJSON(w, http.StatusOK, s.registrationResponse(stored))
}

func (s *Server) handleRegistrationDelete(w http.ResponseWriter, r *http.Request, c *store.Client) {
	if err := s.store.DeleteClient(c.ID); err != nil {
		s.log.ErrorContext(r.Context(), "deleting a registered client", "client", c.ID, "err", err)
		registrationError(w, http.StatusInternalServerError, "server_error", "the client could not be deleted")
		return
	}
	s.revokeClientGrants(c.ID)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}
