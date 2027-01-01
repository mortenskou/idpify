package server

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// The test API (test_mode.api_key): endpoints under /test/ that let
// automated tests reset the server and get tokens without a browser. They
// exist only when a key is configured, and every request must carry it as
// a bearer token. Cookies are ignored, so a signed-in browser never
// authorizes a call and CSRF does not apply.

func (s *Server) testAPIRoutes(mux *http.ServeMux) {
	if s.cfg.TestMode.APIKey == "" {
		return
	}
	s.log.Warn("the test API is enabled: /test/ issues tokens for any user without a sign-in; use it only in test environments")
	mux.HandleFunc("GET /test/openapi.json", s.handleTestOpenAPI())
	mux.HandleFunc("POST /test/reset", s.requireAPIKey(s.handleTestReset))
	mux.HandleFunc("POST /test/token", s.requireAPIKey(s.handleTestToken))
	mux.HandleFunc("GET /test/config", s.requireAPIKey(s.handleTestConfig))
	mux.HandleFunc("POST /test/users/import", s.requireAPIKey(s.handleTestUsersImport))
	mux.HandleFunc("POST /test/users/generate", s.requireAPIKey(s.handleTestUsersGenerate))
	mux.HandleFunc("POST /test/snapshots", s.requireAPIKey(s.handleTestSnapshotSave))
	mux.HandleFunc("GET /test/snapshots", s.requireAPIKey(s.handleTestSnapshots))
	mux.HandleFunc("GET /test/snapshots/{name}", s.requireAPIKey(s.handleTestSnapshotGet))
	mux.HandleFunc("PUT /test/snapshots/{name}", s.requireAPIKey(s.handleTestSnapshotPut))
	mux.HandleFunc("DELETE /test/snapshots/{name}", s.requireAPIKey(s.handleTestSnapshotDelete))
	mux.HandleFunc("POST /test/snapshots/{name}/restore", s.requireAPIKey(s.handleTestSnapshotRestore))
	mux.HandleFunc("GET /test/events", s.requireAPIKey(s.handleTestEvents))
	mux.HandleFunc("GET /test/events/stream", s.requireAPIKey(s.handleTestEventStream))
	mux.HandleFunc("POST /test/saml/response", s.requireAPIKey(s.handleTestSAMLResponse))
	mux.HandleFunc("POST /test/users/{username}/sign-in", s.requireAPIKey(s.handleTestSignInLink))
	// The browser opens the link without the key: the token is the credential.
	mux.HandleFunc("GET /test/sign-in/{token}", s.handleTestSignIn)
	mux.HandleFunc("GET /test/clock", s.requireAPIKey(s.handleTestClockGet))
	mux.HandleFunc("POST /test/clock", s.requireAPIKey(s.handleTestClockAdvance))
	mux.HandleFunc("DELETE /test/clock", s.requireAPIKey(s.handleTestClockReset))
	mux.HandleFunc("POST /test/keys/rotate", s.requireAPIKey(s.handleTestKeys(s.rotateKeys)))
	mux.HandleFunc("POST /test/keys/retire", s.requireAPIKey(s.handleTestKeys(s.retireKey)))
	if s.cfg.CIBA.Enabled {
		mux.HandleFunc("GET /test/ciba", s.requireAPIKey(s.handleTestCIBAList))
		mux.HandleFunc("POST /test/ciba/approve", s.requireAPIKey(s.handleTestCIBAAnswer(true)))
		mux.HandleFunc("POST /test/ciba/deny", s.requireAPIKey(s.handleTestCIBAAnswer(false)))
	}
	s.provisioningAPIRoutes(mux)
	mux.HandleFunc("POST /test/outages", s.requireAPIKey(s.handleTestOutageAdd))
	mux.HandleFunc("GET /test/outages", s.requireAPIKey(s.handleTestOutageList))
	mux.HandleFunc("DELETE /test/outages", s.requireAPIKey(s.handleTestOutageClear))
	mux.HandleFunc("DELETE /test/outages/{id}", s.requireAPIKey(s.handleTestOutageDelete))
	mux.HandleFunc("POST /test/rate-limits", s.requireAPIKey(s.handleTestRateLimitAdd))
	mux.HandleFunc("GET /test/rate-limits", s.requireAPIKey(s.handleTestRateLimitList))
	mux.HandleFunc("DELETE /test/rate-limits", s.requireAPIKey(s.handleTestRateLimitClear))
	mux.HandleFunc("DELETE /test/rate-limits/{id}", s.requireAPIKey(s.handleTestRateLimitDelete))
}

func (s *Server) requireAPIKey(next http.HandlerFunc) http.HandlerFunc {
	want := []byte("Bearer " + s.cfg.TestMode.APIKey)
	return func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("Authorization")
		// The scheme is case-insensitive; the key is not.
		if len(got) > 7 && strings.EqualFold(got[:7], "bearer ") {
			got = "Bearer " + got[7:]
		}
		if subtle.ConstantTimeCompare([]byte(got), want) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="idpify test API"`)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token", "error_description": "the test API needs Authorization: Bearer <test_mode.api_key>"})
			return
		}
		next(w, r)
	}
}

// handleTestReset returns the server to the state of a fresh start: the
// store holds exactly what the configuration seeds, and all sessions,
// flows, codes, refresh tokens, pending requests, logout state, device
// codes, CIBA requests, used client assertion IDs, used DPoP proof IDs,
// issued DPoP nonces and the provisioning log are gone. What was
// provisioned to apps is forgotten with the store, and the apps are not
// told.
// The store is replaced in one write first; only if that worked are the
// caches cleared, so a failed reset changes nothing. The key stays.
func (s *Server) handleTestReset(w http.ResponseWriter, r *http.Request) {
	if err := s.store.Replace(s.seed); err != nil {
		s.log.ErrorContext(r.Context(), "test API reset failed", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error", "error_description": "reset failed, nothing was changed: " + err.Error()})
		return
	}
	s.clearState()
	s.resetOutages()
	s.resetRateLimits()
	s.lockout.set(s.cfg.Lockout)
	s.resetClock()
	s.log.InfoContext(r.Context(), "test API reset")
	w.WriteHeader(http.StatusNoContent)
}

// clearState empties every in-memory cache, the events and the provisioning
// log, clears the lockout counts and restarts the provisioning cycles:
// what /test/reset and a snapshot's restore share. A new cache is cleared
// here, so both clear it.
func (s *Server) clearState() {
	s.sessions.clear()
	s.flows.clear()
	s.pending.clear()
	s.codes.clear()
	s.refresh.clear()
	s.logouts.clear()
	s.signOuts.clear()
	s.devices.clear()
	s.userCodes.clear()
	s.ciba.clear()
	s.cibaIDs.clear()
	s.assertions.clear()
	s.pushed.clear()
	s.dpopJTIs.clear()
	s.dpopNonces.clear()
	s.opaque.clear()
	s.toolkitMFA.clear()
	s.signInLinks.clear()
	s.userinfoClaims.clear()
	s.events.clear()
	s.jwks.clear()
	s.scimLog.clear()
	s.startCycles()
	s.lockout.clear()
}

// handleTestToken issues the token response the token endpoint gives after
// a sign-in, for a configured client and user, without the sign-in. The
// client's fault applies; the user's MFA policy does not, since the test
// chooses the methods in amr.
func (s *Server) handleTestToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ClientID string   `json:"client_id"`
		Username string   `json:"username"`
		Scope    string   `json:"scope"`
		AMR      []string `json:"amr"`
		Nonce    string   `json:"nonce"`
		DPoPJKT  string   `json:"dpop_jkt"`
		// X5T binds the access token to a TLS client certificate.
		X5T string `json:"x5t_s256"`
		// Audience names the API under a profile that reads it (Auth0).
		Audience string `json:"audience"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		tokenError(w, oauthError{400, "invalid_request", "body must be a JSON object with client_id, username and optionally scope, amr, nonce, dpop_jkt and x5t_s256: " + err.Error()})
		return
	}
	if _, err := dec.Token(); err != io.EOF {
		tokenError(w, oauthError{400, "invalid_request", "unexpected content after the JSON object"})
		return
	}
	if req.Scope == "" {
		req.Scope = "openid"
	}
	amr, msg := testAMR(req.AMR)
	if msg != "" {
		tokenError(w, oauthError{400, "invalid_request", msg})
		return
	}
	req.AMR = amr
	if req.DPoPJKT != "" && !validJKT(req.DPoPJKT) {
		tokenError(w, oauthError{400, "invalid_request", "dpop_jkt must be the base64url SHA-256 thumbprint (RFC 7638) of a DPoP key: 43 characters"})
		return
	}
	if req.X5T != "" && !validJKT(req.X5T) {
		tokenError(w, oauthError{400, "invalid_request", "x5t_s256 must be the base64url SHA-256 thumbprint of a TLS client certificate's DER: 43 characters"})
		return
	}
	if req.Audience != "" && s.prof.apiScope == nil {
		tokenError(w, oauthError{400, "invalid_request", "audience is read only under a profile that names APIs with it (auth0); name the API with its scope, such as api://<client_id>/.default"})
		return
	}
	client, err := s.store.Client(req.ClientID)
	if err != nil {
		tokenError(w, oauthError{404, "invalid_client", fmt.Sprintf("no client %q", req.ClientID)})
		return
	}
	u, err := s.store.UserByUsername(req.Username)
	if err != nil {
		tokenError(w, oauthError{404, "invalid_request", fmt.Sprintf("no user %q", req.Username)})
		return
	}
	if u.Disabled {
		tokenError(w, oauthError{400, "invalid_grant", "this account is disabled"})
		return
	}
	s.issueTokens(r.Context(), w, client, u, req.Scope, req.Nonce, "", s.now(), withMFA(req.AMR), tokenOpts{refresh: true, jkt: req.DPoPJKT, x5t: req.X5T, audience: req.Audience})
}
