package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// The test API for client settings and account lockout, so a CI pipeline
// can switch per test what the configuration file fixes for a run.

func (s *Server) registerTestClientRoutes(mux *http.ServeMux, k func(http.HandlerFunc) http.HandlerFunc) {
	mux.HandleFunc("PATCH /test/clients/{client_id}", k(s.handleTestClientChange))
	mux.HandleFunc("GET /test/lockout", k(s.handleTestLockoutGet))
	mux.HandleFunc("PUT /test/lockout", k(s.handleTestLockoutPut))
	mux.HandleFunc("DELETE /test/lockout", k(s.handleTestLockoutDelete))
	mux.HandleFunc("POST /test/users/{username}/lock", k(s.handleTestUserLock))
}

// testClient is the body of PATCH /test/clients/{client_id}: the
// configuration file's member names, each optional (missing or null leaves
// the setting). The client's type and credentials are not among them.
type testClient struct {
	Name                                  *string          `json:"name"`
	RedirectURIs                          *[]string        `json:"redirect_uris"`
	PostLogoutRedirectURIs                *[]string        `json:"post_logout_redirect_uris"`
	MFA                                   *string          `json:"mfa"`
	Fault                                 *string          `json:"fault"`
	Consent                               *bool            `json:"consent"`
	RequiredScopes                        *[]string        `json:"required_scopes"`
	BackchannelLogoutURI                  *string          `json:"backchannel_logout_uri"`
	BackchannelLogoutSessionRequired      *bool            `json:"backchannel_logout_session_required"`
	FrontchannelLogoutURI                 *string          `json:"frontchannel_logout_uri"`
	FrontchannelLogoutSessionRequired     *bool            `json:"frontchannel_logout_session_required"`
	APIScopes                             *[]string        `json:"api_scopes"`
	TokenExchange                         *bool            `json:"token_exchange"`
	ImplicitIDToken                       *bool            `json:"implicit_id_token"`
	ImplicitAccessToken                   *bool            `json:"implicit_access_token"`
	JWKS                                  *json.RawMessage `json:"jwks"`
	JWKSURI                               *string          `json:"jwks_uri"`
	RequestURIs                           *[]string        `json:"request_uris"`
	RequireSignedRequestObject            *bool            `json:"require_signed_request_object"`
	RequirePushedAuthorizationRequests    *bool            `json:"require_pushed_authorization_requests"`
	FAPI                                  *string          `json:"fapi"`
	DPoPBoundAccessTokens                 *bool            `json:"dpop_bound_access_tokens"`
	DPoPNonce                             *bool            `json:"dpop_nonce"`
	CertBoundTokens                       *bool            `json:"tls_client_certificate_bound_access_tokens"`
	IDTokenAlg                            *string          `json:"id_token_signed_response_alg"`
	AccessTokenAlg                        *string          `json:"access_token_signed_response_alg"`
	AuthorizationAlg                      *string          `json:"authorization_signed_response_alg"`
	UserinfoAlg                           *string          `json:"userinfo_signed_response_alg"`
	IDTokenEncAlg                         *string          `json:"id_token_encrypted_response_alg"`
	IDTokenEncEnc                         *string          `json:"id_token_encrypted_response_enc"`
	AllowedOrigins                        *[]string        `json:"allowed_origins"`
	AllowAnyOrigin                        *bool            `json:"allow_any_origin"`
	EmptyGroups                           *bool            `json:"empty_groups"`
	ClaimsParameter                       *string          `json:"claims_parameter"`
	BackchannelTokenDeliveryMode          *string          `json:"backchannel_token_delivery_mode"`
	BackchannelClientNotificationEndpoint *string          `json:"backchannel_client_notification_endpoint"`
	BackchannelUserCodeParameter          *bool            `json:"backchannel_user_code_parameter"`
	BackchannelAuthRequestSigningAlg      *string          `json:"backchannel_authentication_request_signing_alg"`
}

func set[T any](dst *T, v *T) {
	if v != nil {
		*dst = *v
	}
}

// apply sets the members given on c and returns the CIBA delivery mode as
// given (for checkClient) and the pasted JWK set, if any.
func (t testClient) apply(c *store.Client) (mode, jwksText string) {
	set(&c.Name, t.Name)
	set(&c.RedirectURIs, t.RedirectURIs)
	set(&c.PostLogoutRedirectURIs, t.PostLogoutRedirectURIs)
	if t.MFA != nil {
		c.MFA = normalizePolicy(*t.MFA)
	}
	set(&c.Fault, t.Fault)
	set(&c.Consent, t.Consent)
	set(&c.RequiredScopes, t.RequiredScopes)
	set(&c.BackchannelLogoutURI, t.BackchannelLogoutURI)
	set(&c.BackchannelLogoutSessionRequired, t.BackchannelLogoutSessionRequired)
	set(&c.FrontchannelLogoutURI, t.FrontchannelLogoutURI)
	set(&c.FrontchannelLogoutSessionRequired, t.FrontchannelLogoutSessionRequired)
	set(&c.APIScopes, t.APIScopes)
	set(&c.TokenExchange, t.TokenExchange)
	set(&c.ImplicitIDToken, t.ImplicitIDToken)
	set(&c.ImplicitAccessToken, t.ImplicitAccessToken)
	set(&c.RequireSignedRequestObject, t.RequireSignedRequestObject)
	set(&c.RequirePushedAuthorizationRequests, t.RequirePushedAuthorizationRequests)
	set(&c.FAPI, t.FAPI)
	set(&c.DPoPBoundAccessTokens, t.DPoPBoundAccessTokens)
	set(&c.CertBoundTokens, t.CertBoundTokens)
	set(&c.DPoPNonce, t.DPoPNonce)
	if t.IDTokenAlg != nil {
		c.IDTokenAlg = normalizeAlg(*t.IDTokenAlg)
	}
	if t.AccessTokenAlg != nil {
		c.AccessTokenAlg = normalizeAlg(*t.AccessTokenAlg)
	}
	if t.AuthorizationAlg != nil {
		c.AuthorizationAlg = normalizeAlg(*t.AuthorizationAlg)
	}
	set(&c.UserinfoAlg, t.UserinfoAlg)
	set(&c.IDTokenEncAlg, t.IDTokenEncAlg)
	set(&c.IDTokenEncEnc, t.IDTokenEncEnc)
	if c.IDTokenEncAlg == "" {
		c.IDTokenEncEnc = ""
	}
	set(&c.AllowedOrigins, t.AllowedOrigins)
	set(&c.AllowAnyOrigin, t.AllowAnyOrigin)
	set(&c.EmptyGroups, t.EmptyGroups)
	set(&c.ClaimsParameter, t.ClaimsParameter)
	set(&c.BackchannelClientNotificationEndpoint, t.BackchannelClientNotificationEndpoint)
	set(&c.BackchannelUserCodeParameter, t.BackchannelUserCodeParameter)
	set(&c.BackchannelAuthRequestSigningAlg, t.BackchannelAuthRequestSigningAlg)
	mode = deliveryModeOr(c.BackchannelTokenDeliveryMode)
	if t.BackchannelTokenDeliveryMode != nil {
		mode = *t.BackchannelTokenDeliveryMode
		c.BackchannelTokenDeliveryMode = normalizeDeliveryMode(mode)
	}
	if t.RequestURIs != nil {
		c.RequestURIs = *t.RequestURIs
	}
	// The keys are the set or the URL; giving one replaces the other.
	if t.JWKSURI != nil {
		c.JWKSURI = *t.JWKSURI
		if *t.JWKSURI != "" {
			c.JWKS = nil
		}
	}
	switch {
	case t.JWKS != nil && string(*t.JWKS) != "null":
		jwksText = string(*t.JWKS)
		if t.JWKSURI == nil {
			c.JWKSURI = ""
		}
	case len(c.JWKS) > 0 && c.JWKSURI == "":
		// Keep the stored set: checkClient parses it again.
		jwksText = string(c.JWKS)
	}
	return mode, jwksText
}

// errClientRefused carries checkClient's message out of UpdateClient.
type errClientRefused string

func (e errClientRefused) Error() string { return string(e) }

// handleTestClientChange is PATCH /test/clients/{client_id}: it changes the
// settings given, checked as the admin form checks them, all or nothing.
// /test/reset restores the configured clients with the rest of the store.
func (s *Server) handleTestClientChange(w http.ResponseWriter, r *http.Request) {
	var req testClient
	if !decodeTestBody(w, r, &req, false) {
		return
	}
	id := r.PathValue("client_id")
	var mfa, fault string
	if req.MFA != nil {
		mfa = *req.MFA
	}
	if req.Fault != nil {
		fault = *req.Fault
	}
	if err := config.CheckClientChoices(fmt.Sprintf("client %q", id), mfa, fault); err != nil {
		if _, nf := s.store.Client(id); nf != nil {
			testAPIError(w, http.StatusNotFound, "no such client")
			return
		}
		testAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	_, err := s.store.UpdateClient(id, func(c *store.Client) error {
		storedFault := c.Fault
		mode, jwksText := req.apply(c)
		if msg := s.checkClient(c, clientType(c), jwksText, mode, storedFault); msg != "" {
			return errClientRefused(msg)
		}
		return nil
	})
	var refused errClientRefused
	switch {
	case errors.As(err, &refused):
		testAPIError(w, http.StatusBadRequest, string(refused))
	case errors.Is(err, store.ErrNotFound):
		testAPIError(w, http.StatusNotFound, "no such client")
	case err != nil:
		s.log.ErrorContext(r.Context(), "test API client change", "client", id, "err", err)
		testAPIError(w, http.StatusInternalServerError, "saving the client failed: "+err.Error())
	default:
		s.log.InfoContext(r.Context(), "test API changed client", "client", id)
		w.WriteHeader(http.StatusNoContent)
	}
}

// lockedAccount is one locked account in GET /test/lockout, and the answer
// of POST /test/users/{username}/lock.
type lockedAccount struct {
	Username    string `json:"username"`
	LockedUntil string `json:"locked_until"`
	Seconds     int    `json:"seconds"`
}

func newLockedAccount(username string, until, now time.Time) lockedAccount {
	return lockedAccount{Username: username, LockedUntil: until.UTC().Format(time.RFC3339), Seconds: waitSeconds(until.Sub(now))}
}

// handleTestLockoutGet is GET /test/lockout: the settings in force (null
// for none) and the locked accounts, by username.
func (s *Server) handleTestLockoutGet(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	l := &s.lockout
	l.mu.Lock()
	settings := l.settings
	until := map[string]time.Time{}
	for id, e := range l.m {
		if now.Before(e.until) {
			until[id] = e.until
		}
	}
	l.mu.Unlock()
	locked := []lockedAccount{}
	for id, t := range until {
		if u, err := s.store.User(id); err == nil {
			locked = append(locked, newLockedAccount(u.Username, t, now))
		}
	}
	slices.SortFunc(locked, func(a, b lockedAccount) int {
		if a.Username < b.Username {
			return -1
		}
		if a.Username > b.Username {
			return 1
		}
		return 0
	})
	writeJSON(w, http.StatusOK, map[string]any{"lockout": settings, "locked": locked})
}

// handleTestLockoutPut is PUT /test/lockout: the settings, checked as the
// configuration's lockout block. Counts and locks are kept.
func (s *Server) handleTestLockoutPut(w http.ResponseWriter, r *http.Request) {
	var lo config.Lockout
	if !decodeTestBody(w, r, &lo, false) {
		return
	}
	if err := lo.Check(); err != nil {
		testAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.lockout.set(&lo)
	s.log.InfoContext(r.Context(), "test API set lockout", "attempts", lo.Attempts, "duration", lo.Duration.String(), "max_duration", lo.MaxDuration.String())
	w.WriteHeader(http.StatusNoContent)
}

// handleTestLockoutDelete is DELETE /test/lockout: lockout off, every count
// and lock cleared.
func (s *Server) handleTestLockoutDelete(w http.ResponseWriter, r *http.Request) {
	s.lockout.set(nil)
	s.log.InfoContext(r.Context(), "test API turned lockout off")
	w.WriteHeader(http.StatusNoContent)
}

// handleTestUserLock is POST /test/users/{username}/lock: it locks the
// account as the threshold's wrong passwords would, one more lockout with
// its length. A locked account is left as it is, as wrong passwords during
// a lockout are not counted.
func (s *Server) handleTestUserLock(w http.ResponseWriter, r *http.Request) {
	if !decodeTestBody(w, r, &struct{}{}, true) {
		return
	}
	u, err := s.store.UserByUsername(r.PathValue("username"))
	if err != nil {
		userStoreError(w, store.ErrNotFound)
		return
	}
	now := s.now()
	l := &s.lockout
	l.mu.Lock()
	lo := l.settings
	if lo == nil {
		l.mu.Unlock()
		testAPIError(w, http.StatusConflict, "lockout is off: turn it on with PUT /test/lockout or the lockout block of the configuration file")
		return
	}
	if l.m == nil {
		l.m = map[string]*lockEntry{}
	}
	e := l.m[u.ID]
	if e == nil {
		e = &lockEntry{}
		l.m[u.ID] = e
	}
	if !now.Before(e.until) {
		e.failures = lo.Attempts
		e.lockouts++
		e.until = now.Add(lockoutLength(lo, e.lockouts))
		s.log.WarnContext(r.Context(), "account locked", "user", u.Username, "by", "test API", "until", e.until.UTC().Format(time.RFC3339))
	}
	until := e.until
	l.mu.Unlock()
	writeJSON(w, http.StatusOK, newLockedAccount(u.Username, until, now))
}
