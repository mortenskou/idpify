package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

// The Firebase Identity Toolkit and Secure Token APIs, at the paths the
// Firebase client SDKs use with connectAuthEmulator: {url}/{host}{path}.
// Only under the Firebase profile with emulate.firebase.toolkit_client,
// whose client gives the tokens, the MFA policy, the allowed origins and
// the fault. Answers and errors have Google's shapes.

// The toolkit paths.
const (
	toolkitSignInPath   = "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword"
	toolkitFinalizePath = "/identitytoolkit.googleapis.com/v2/accounts/mfaSignIn:finalize"
	toolkitLookupPath   = "/identitytoolkit.googleapis.com/v1/accounts:lookup"
	toolkitSignUpPath   = "/identitytoolkit.googleapis.com/v1/accounts:signUp"
	secureTokenPath     = "/securetoken.googleapis.com/v1/token"
)

// toolkitRoutes are the toolkit's routes, or none without a toolkit client.
func (s *Server) toolkitRoutes() []route {
	if s.cfg.Firebase().ToolkitClient == "" {
		return nil
	}
	var rts []route
	for path, h := range map[string]http.HandlerFunc{
		toolkitSignInPath: s.handleToolkitSignIn, toolkitFinalizePath: s.handleToolkitFinalize,
		toolkitLookupPath: s.handleToolkitLookup, secureTokenPath: s.handleSecureToken,
		toolkitSignUpPath: s.handleToolkitSignUp,
	} {
		// The toolkit's own CORS policy (toolkitCORS), not an alias of
		// the CORS table.
		rts = append(rts, route{"POST " + path, s.toolkitCORS(h), ""}, route{"OPTIONS " + path, s.toolkitPreflight, ""})
	}
	return rts
}

// toolkitCORS lets the toolkit client's allowed origins read h's answers,
// never with credentials. A request from another origin is refused with
// 403 before anything is read or checked; one without Origin (a server, a
// script) is answered as usual.
func (s *Server) toolkitCORS(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		origin := r.Header.Get("Origin")
		if origin == "" {
			h(w, r)
			return
		}
		c, err := s.store.Client(s.cfg.Firebase().ToolkitClient)
		if err != nil {
			h(w, r) // CONFIGURATION_NOT_FOUND, which no origin can read
			return
		}
		if !clientAllowsOrigin(c, origin) {
			s.log.InfoContext(r.Context(), "cors origin not allowed", "origin", origin, "path", r.URL.Path, "client", c.ID,
				"hint", "add it to the toolkit client's redirect URIs or allowed_origins")
			writeToolkitError(w, &toolkitErr{status: http.StatusForbidden, msg: fmt.Sprintf(
				"PERMISSION_DENIED : origin %s is not allowed for toolkit client %s; register a redirect URI on that origin or add it to the client's allowed_origins", origin, c.ID)})
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		h(w, r)
	}
}

// toolkitPreflight answers OPTIONS on a toolkit path: POST from an
// allowed origin of the toolkit client, with the requested headers when
// they are valid names (the SDKs send X-Client-Version, X-Firebase-gmpid
// and others). Without Origin or Access-Control-Request-Method it is not
// a preflight and gets 405.
func (s *Server) toolkitPreflight(w http.ResponseWriter, r *http.Request) {
	origin, method := r.Header.Get("Origin"), r.Header.Get("Access-Control-Request-Method")
	if origin == "" || method == "" {
		w.Header().Set("Allow", "POST, OPTIONS")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Add("Vary", "Origin")
	headers, err := preflightHeaders(r.Header.Values("Access-Control-Request-Headers"))
	if err == nil && method != http.MethodPost {
		err = fmt.Errorf("CORS preflight refused: method %s is not allowed here; use POST", method)
	}
	if err == nil {
		if c, cerr := s.store.Client(s.cfg.Firebase().ToolkitClient); cerr != nil || !clientAllowsOrigin(c, origin) {
			err = fmt.Errorf("CORS preflight refused: origin %s is not allowed for the Identity Toolkit's client; add it to that client's redirect URIs or allowed_origins", origin)
		}
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", origin)
	h.Set("Access-Control-Allow-Methods", http.MethodPost)
	if len(headers) > 0 {
		h.Set("Access-Control-Allow-Headers", strings.Join(headers, ", "))
	}
	if age := s.cfg.CORSMaxAge(); age > 0 {
		h.Set("Access-Control-Max-Age", strconv.Itoa(int(age.Seconds())))
	}
	w.WriteHeader(http.StatusNoContent)
}

// toolkitErr is an Identity Toolkit error: the status and the message,
// a Firebase error code optionally followed by " : " and a description.
// rpcStatus is Google's status name, sent only for errors that have one
// (the API key's).
type toolkitErr struct {
	status    int
	msg       string
	rpcStatus string
}

// toolkitFail is a 400 with code and an optional description.
func toolkitFail(code, desc string) *toolkitErr {
	if desc != "" {
		code += " : " + desc
	}
	return &toolkitErr{status: http.StatusBadRequest, msg: code}
}

// errAPIKey is Google's answer to a missing or wrong API key.
var errAPIKey = &toolkitErr{status: http.StatusBadRequest, msg: "API key not valid. Please pass a valid API key.", rpcStatus: "INVALID_ARGUMENT"}

// writeToolkitError writes e in Google's error shape.
func writeToolkitError(w http.ResponseWriter, e *toolkitErr) {
	body := map[string]any{
		"code": e.status, "message": e.msg,
		"errors": []any{map[string]any{"message": e.msg, "domain": "global", "reason": "invalid"}},
	}
	if e.rpcStatus != "" {
		body["status"] = e.rpcStatus
	}
	writeJSON(w, e.status, map[string]any{"error": body})
}

// toolkitBody reads a toolkit request's JSON object: members of any JSON
// type, each name once at every level, nothing after the object. Unknown
// members are left for the handler to ignore. The body is already limited
// in size by the middleware.
func toolkitBody(body io.Reader) (map[string]any, *toolkitErr) {
	dec := json.NewDecoder(body)
	dec.UseNumber()
	v, err := jsonValue(dec)
	m, ok := v.(map[string]any)
	if err == nil && !ok {
		err = errors.New("the body is not a JSON object")
	}
	if err == nil {
		if _, e := dec.Token(); e != io.EOF {
			err = errors.New("there is more after the object")
		}
	}
	if err != nil {
		return nil, toolkitFail("INVALID_ARGUMENT", "Invalid JSON payload received: "+err.Error())
	}
	return m, nil
}

// jsonValue reads one JSON value token by token, refusing a repeated
// member name in any object.
func jsonValue(dec *json.Decoder) (any, error) {
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t {
	case json.Delim('{'):
		m := map[string]any{}
		for dec.More() {
			k, err := dec.Token()
			if err != nil {
				return nil, err
			}
			name, _ := k.(string)
			if _, dup := m[name]; dup {
				return nil, fmt.Errorf("%q is repeated", name)
			}
			if m[name], err = jsonValue(dec); err != nil {
				return nil, err
			}
		}
		_, err := dec.Token()
		return m, err
	case json.Delim('['):
		var a []any
		for dec.More() {
			x, err := jsonValue(dec)
			if err != nil {
				return nil, err
			}
			a = append(a, x)
		}
		_, err := dec.Token()
		return a, err
	}
	return t, nil
}

// toolkitString is member k of m when it is a string, else "".
func toolkitString(m map[string]any, k string) string {
	v, _ := m[k].(string)
	return v
}

// toolkitClient is the toolkit client, or why the toolkit cannot be used.
func (s *Server) toolkitClient() (*store.Client, *toolkitErr) {
	c, err := s.store.Client(s.cfg.Firebase().ToolkitClient)
	if err != nil {
		return nil, toolkitFail("CONFIGURATION_NOT_FOUND", "")
	}
	// Loading refuses a toolkit client that asks for consent; this keeps
	// the rule after an edit in the admin UI.
	if c.Consent {
		return nil, toolkitFail("OPERATION_NOT_ALLOWED", fmt.Sprintf("client %s asks for consent, which the Identity Toolkit has no page for; turn consent off for it", c.ID))
	}
	return c, nil
}

// toolkitRequest runs the checks every toolkit request starts with and
// reads its body: the API key (before the body is read), the toolkit
// client and the JSON object.
func (s *Server) toolkitRequest(r *http.Request) (*store.Client, map[string]any, *toolkitErr) {
	if terr := s.toolkitKey(r); terr != nil {
		return nil, nil, terr
	}
	c, terr := s.toolkitClient()
	if terr != nil {
		return nil, nil, terr
	}
	m, terr := toolkitBody(r.Body)
	if terr != nil {
		return nil, nil, terr
	}
	return c, m, nil
}

// toolkitKey checks the key query parameter against
// emulate.firebase.api_key; without the setting any key, or none, passes.
func (s *Server) toolkitKey(r *http.Request) *toolkitErr {
	if want := s.cfg.Firebase().APIKey; want != "" && r.URL.Query().Get("key") != want {
		return errAPIKey
	}
	return nil
}

// userByToolkitEmail finds the one user with this email, ignoring case;
// a shared address signs nobody in, and the log says why.
func (s *Server) userByToolkitEmail(email string) (*store.User, bool) {
	found := s.store.MatchUsers(func(u *store.User) bool { return u.Email != "" && strings.EqualFold(u.Email, email) })
	if len(found) > 1 {
		s.log.Info("firebase sign-in refused: several users have this email", "email", email,
			"hint", "give each user its own email address")
		return nil, false
	}
	if len(found) == 0 {
		return nil, false
	}
	return found[0], true
}

// handleToolkitSignIn is accounts:signInWithPassword.
func (s *Server) handleToolkitSignIn(w http.ResponseWriter, r *http.Request) {
	c, m, terr := s.toolkitRequest(r)
	if terr != nil {
		writeToolkitError(w, terr)
		return
	}
	email, password := toolkitString(m, "email"), toolkitString(m, "password")
	switch {
	case m["tenantId"] != nil:
		terr = toolkitFail("UNSUPPORTED_TENANT_OPERATION", "")
	case email == "":
		terr = toolkitFail("INVALID_EMAIL", "")
	case password == "":
		terr = toolkitFail("MISSING_PASSWORD", "")
	}
	if terr != nil {
		writeToolkitError(w, terr)
		return
	}
	u, ok := s.userByToolkitEmail(email)
	if !ok {
		s.dummyCheck()
	}
	pwOK, locked := false, time.Duration(0)
	if ok {
		pwOK, locked = s.checkPassword(u, password)
	}
	if locked > 0 {
		writeToolkitError(w, toolkitFail("TOO_MANY_ATTEMPTS_TRY_LATER", "We have blocked all requests from this device due to unusual activity. Try again later."))
		return
	}
	if !pwOK {
		// Without email enumeration protection, Firebase's older errors
		// tell an unknown email from a wrong password.
		code := "INVALID_LOGIN_CREDENTIALS"
		if !s.cfg.Firebase().EnumerationProtection() {
			code = "INVALID_PASSWORD"
			if !ok {
				code = "EMAIL_NOT_FOUND"
			}
		}
		writeToolkitError(w, toolkitFail(code, ""))
		return
	}
	if u.Disabled {
		writeToolkitError(w, toolkitFail("USER_DISABLED", ""))
		return
	}
	// The password grant's rule: what the browser would continue to a
	// second factor gets Firebase's "MFA required" answer, without tokens.
	amr := withMFA([]string{"pwd"})
	if needsSecondFactor(u, c.MFA, c.MFA == store.MFARequired, amr) {
		if !u.TOTPEnabled {
			writeToolkitError(w, toolkitFail("OPERATION_NOT_ALLOWED", "this sign-in needs a second factor that the Identity Toolkit cannot use; sign in through IdPify's pages"))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"kind": "identitytoolkit#VerifyPasswordResponse", "localId": u.ID, "email": u.Email,
			"mfaPendingCredential": s.toolkitPend(c, u, amr), "mfaInfo": []any{toolkitEnrollment(u)},
		})
		return
	}
	now := s.now()
	resp, terr := s.toolkitTokens(r.Context(), c, u, now, amr)
	if terr != nil {
		writeToolkitError(w, terr)
		return
	}
	_, _ = s.store.UpdateUser(u.ID, func(x *store.User) error { x.LastLogin = now.UTC(); return nil })
	writeJSON(w, http.StatusOK, map[string]any{
		"kind": "identitytoolkit#VerifyPasswordResponse", "localId": u.ID, "email": u.Email, "displayName": u.Name,
		"idToken": resp["id_token"], "refreshToken": resp["refresh_token"], "expiresIn": s.toolkitExpiresIn(), "registered": true,
	})
}

// toolkitEnrollment is the user's TOTP enrollment in Firebase's
// MfaEnrollment shape: no factorId, the SDK reads the factor from
// totpInfo. enrolledAt is left out for an enrollment of unknown time.
func toolkitEnrollment(u *store.User) map[string]any {
	m := map[string]any{"mfaEnrollmentId": totpEnrollmentID(u.ID), "displayName": "Authenticator app", "totpInfo": map[string]any{}}
	if !u.TOTPEnrolledAt.IsZero() {
		m["enrolledAt"] = u.TOTPEnrolledAt.UTC().Format(time.RFC3339Nano)
	}
	return m
}

// totpEnrollmentNamespace is the UUID namespace of TOTP enrollment IDs.
const totpEnrollmentNamespace = "8d7c1f8e-3b0a-5f0e-9d43-6b1f0e2a7c55"

// totpEnrollmentID is the user's TOTP enrollment ID: a name-based UUID of
// the user ID, the same on every sign-in (IdPify has one TOTP per user).
func totpEnrollmentID(userID string) string {
	return nameUUID(totpEnrollmentNamespace, userID+"/totp")
}

// toolkitTokens issues the toolkit client's ID token and refresh token
// for a sign-in through buildTokens.
// It holds issuing for reading, as the token endpoint does, and reads the
// user again under it, so a disable, delete or revocation of all sessions
// finishes before it or sees the grant it stored.
func (s *Server) toolkitTokens(ctx context.Context, c *store.Client, u *store.User, authTime time.Time, amr []string) (map[string]any, *toolkitErr) {
	s.hook(func(h *testHooks) func() { return h.beforeToolkitTokens })
	s.issuing.RLock()
	defer s.issuing.RUnlock()
	u, err := s.store.User(u.ID)
	switch {
	case err != nil:
		return nil, toolkitFail("USER_NOT_FOUND", "")
	case u.Disabled:
		return nil, toolkitFail("USER_DISABLED", "")
	}
	resp, oerr := s.buildTokens(ctx, c, u, "openid offline_access", "", "", authTime, amr,
		tokenOpts{refresh: true, noAccessToken: true, grant: toolkitGrant, toolkit: true, provider: true})
	if oerr != nil {
		return nil, &toolkitErr{status: http.StatusInternalServerError, msg: "INTERNAL_ERROR : " + oerr.desc}
	}
	return resp, nil
}

// toolkitGrant is the grant of tokens from the toolkit, as the claims
// hooks see it.
const toolkitGrant = "firebase_toolkit"

// toolkitExpiresIn is the ID token lifetime in seconds, as a string.
func (s *Server) toolkitExpiresIn() string {
	return strconv.Itoa(int(s.cfg.Tokens.IDTokenTTL.Seconds()))
}

// toolkitPendingTTL is how long a sign-in waits for its second factor.
const toolkitPendingTTL = 10 * time.Minute

// toolkitPending is a sign-in at the toolkit waiting for its second
// factor: whose, through which client, and its first factor.
type toolkitPending struct {
	UserID, ClientID string
	AuthTime         time.Time
	AMR              []string
}

// toolkitPend stores a sign-in waiting for its second factor and returns
// its mfaPendingCredential.
func (s *Server) toolkitPend(c *store.Client, u *store.User, amr []string) string {
	k := store.RandomToken(32)
	s.toolkitMFA.put(k, &toolkitPending{UserID: u.ID, ClientID: c.ID, AuthTime: s.now(), AMR: amr}, toolkitPendingTTL)
	return k
}

// handleToolkitFinalize is mfaSignIn:finalize with a TOTP code: it
// completes a sign-in that the sign-in path left waiting for TOTP.
func (s *Server) handleToolkitFinalize(w http.ResponseWriter, r *http.Request) {
	c, m, terr := s.toolkitRequest(r)
	if terr != nil {
		writeToolkitError(w, terr)
		return
	}
	key, p, u, code, terr := s.toolkitFinalizeRequest(c, m)
	if terr != nil {
		writeToolkitError(w, terr)
		return
	}
	// A wrong code leaves the pending credential usable, so the user can
	// try again; only the completed sign-in takes it.
	step, ok := s.checkTOTP(u, u.TOTPSecret, code)
	if !ok {
		writeToolkitError(w, toolkitFail("INVALID_CODE", ""))
		return
	}
	s.hook(func(h *testHooks) func() { return h.beforeTOTPRecord })
	// The code counts only once its use is recorded, as on the sign-in
	// pages.
	if err := s.recordTOTPStep(u.ID, step, code); errors.Is(err, errTOTPReplay) {
		writeToolkitError(w, toolkitFail("INVALID_CODE", ""))
		return
	} else if err != nil {
		s.log.ErrorContext(r.Context(), "recording the used TOTP step failed", "err", err)
		writeToolkitError(w, &toolkitErr{status: http.StatusInternalServerError, msg: "INTERNAL_ERROR : the sign-in could not be saved; try again"})
		return
	}
	if _, ok := s.toolkitMFA.takeIf(key, func(x *toolkitPending) bool { return x == p }); !ok {
		writeToolkitError(w, toolkitFail("INVALID_MFA_PENDING_CREDENTIAL", ""))
		return
	}
	resp, terr := s.toolkitTokens(r.Context(), c, u, p.AuthTime, withMFA(append(slices.Clone(p.AMR), "otp")))
	if terr != nil {
		writeToolkitError(w, terr)
		return
	}
	_, _ = s.store.UpdateUser(u.ID, func(x *store.User) error { x.LastLogin = s.now().UTC(); return nil })
	writeJSON(w, http.StatusOK, map[string]any{"idToken": resp["id_token"], "refreshToken": resp["refresh_token"]})
}

// toolkitFinalizeRequest checks a finalize request up to the code, in
// this order (Firebase documents none): the pending credential, the
// enrollment ID, the code's presence, and the user.
func (s *Server) toolkitFinalizeRequest(c *store.Client, m map[string]any) (key string, p *toolkitPending, u *store.User, code string, terr *toolkitErr) {
	key = toolkitString(m, "mfaPendingCredential")
	if key == "" {
		return "", nil, nil, "", toolkitFail("MISSING_MFA_PENDING_CREDENTIAL", "")
	}
	p, ok := s.toolkitMFA.get(key)
	if !ok || p.ClientID != c.ID || s.now().Sub(p.AuthTime) > toolkitPendingTTL {
		return "", nil, nil, "", toolkitFail("INVALID_MFA_PENDING_CREDENTIAL", "")
	}
	enrollment := toolkitString(m, "mfaEnrollmentId")
	if enrollment == "" {
		return "", nil, nil, "", toolkitFail("MISSING_MFA_ENROLLMENT_ID", "")
	}
	if enrollment != totpEnrollmentID(p.UserID) {
		return "", nil, nil, "", toolkitFail("MFA_ENROLLMENT_NOT_FOUND", "")
	}
	info, _ := m["totpVerificationInfo"].(map[string]any)
	if code = toolkitString(info, "verificationCode"); code == "" {
		return "", nil, nil, "", toolkitFail("MISSING_CODE", "")
	}
	u, err := s.store.User(p.UserID)
	switch {
	case err != nil:
		return "", nil, nil, "", toolkitFail("USER_NOT_FOUND", "")
	case u.Disabled:
		return "", nil, nil, "", toolkitFail("USER_DISABLED", "")
	case !u.TOTPEnabled:
		return "", nil, nil, "", toolkitFail("MFA_ENROLLMENT_NOT_FOUND", "")
	}
	return key, p, u, code, nil
}

// handleToolkitLookup is accounts:lookup: the account record of the user
// an ID token of this server, under the profile, was issued for.
func (s *Server) handleToolkitLookup(w http.ResponseWriter, r *http.Request) {
	_, m, terr := s.toolkitRequest(r)
	if terr != nil {
		writeToolkitError(w, terr)
		return
	}
	u, terr := s.toolkitIDTokenUser(toolkitString(m, "idToken"))
	if terr != nil {
		writeToolkitError(w, terr)
		return
	}
	rec := map[string]any{"localId": u.ID, "emailVerified": false, "displayName": u.Name}
	if u.Email != "" {
		verified := true
		if v, ok := u.Claims["email_verified"].(bool); ok {
			verified = v
		}
		rec["email"], rec["emailVerified"] = u.Email, verified
		rec["providerUserInfo"] = []any{map[string]any{"providerId": "password", "email": u.Email, "federatedId": u.Email,
			"rawId": u.Email, "displayName": u.Name}}
	}
	if !u.CreatedAt.IsZero() {
		rec["createdAt"] = strconv.FormatInt(u.CreatedAt.UnixMilli(), 10)
	}
	if !u.LastLogin.IsZero() {
		rec["lastLoginAt"] = strconv.FormatInt(u.LastLogin.UnixMilli(), 10)
	}
	if u.TOTPEnabled {
		rec["mfaInfo"] = []any{toolkitEnrollment(u)}
	}
	writeJSON(w, http.StatusOK, map[string]any{"kind": "identitytoolkit#GetAccountInfoResponse", "users": []any{rec}})
}

// toolkitIDTokenUser verifies an ID token as Firebase would (a published
// key, the profile's issuer, the project as aud, unexpired) and returns
// its user while that user exists and is enabled.
func (s *Server) toolkitIDTokenUser(tok string) (*store.User, *toolkitErr) {
	_, claims, err := s.keys().set.Verify(tok)
	if err == nil {
		err = jose.CheckTimes(claims, s.now(), 0)
	}
	if err != nil || claims["iss"] != s.oidcIssuer || claims["aud"] != s.cfg.Firebase().ProjectID {
		return nil, toolkitFail("INVALID_ID_TOKEN", "")
	}
	sub, _ := claims["sub"].(string)
	u, err := s.userBySubject(sub)
	switch {
	case err != nil:
		return nil, toolkitFail("USER_NOT_FOUND", "")
	case u.Disabled:
		return nil, toolkitFail("USER_DISABLED", "")
	}
	return u, nil
}

// handleSecureToken is the Secure Token API's refresh: a toolkit refresh
// token, as a form (what the SDKs send) or JSON, gives a new ID token.
// The refresh token is read, not taken, and comes back unchanged, as
// Firebase's are long-lived and shared between an app's tabs.
func (s *Server) handleSecureToken(w http.ResponseWriter, r *http.Request) {
	c, params, terr := s.secureTokenRequest(r)
	if terr != nil {
		writeToolkitError(w, terr)
		return
	}
	rt := params["refresh_token"]
	switch {
	case params["grant_type"] != "refresh_token":
		terr = toolkitFail("INVALID_GRANT_TYPE", "")
	case rt == "":
		terr = toolkitFail("MISSING_REFRESH_TOKEN", "")
	}
	if terr != nil {
		writeToolkitError(w, terr)
		return
	}
	s.issuing.RLock()
	defer s.issuing.RUnlock()
	g, ok := s.refresh.get(rt)
	if !ok || !g.Toolkit || g.ClientID != c.ID {
		writeToolkitError(w, toolkitFail("INVALID_REFRESH_TOKEN", ""))
		return
	}
	u, err := s.store.User(g.UserID)
	switch {
	case g.UserRevoked:
		// All of the user's sessions were revoked (Firebase's
		// revokeRefreshTokens), whatever the user's state now.
		terr = toolkitFail("TOKEN_EXPIRED", "")
	case err != nil:
		terr = toolkitFail("USER_NOT_FOUND", "")
	case u.Disabled:
		terr = toolkitFail("USER_DISABLED", "")
	case g.UserEnded:
		// Firebase: "The user's credential is no longer valid. The user
		// must sign in again."
		terr = toolkitFail("TOKEN_EXPIRED", "")
	}
	if terr != nil {
		writeToolkitError(w, terr)
		return
	}
	resp, oerr := s.buildTokens(r.Context(), c, u, g.Scope, "", "", g.AuthTime, g.AMR,
		tokenOpts{noAccessToken: true, grant: toolkitGrant, lineage: g.Lineage, grantID: g.Grant, provider: true})
	if oerr != nil {
		writeToolkitError(w, &toolkitErr{status: http.StatusInternalServerError, msg: "INTERNAL_ERROR : " + oerr.desc})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": resp["id_token"], "id_token": resp["id_token"], "expires_in": s.toolkitExpiresIn(), "token_type": "Bearer",
		"refresh_token": rt, "user_id": s.subjectOf(u.ID), "project_id": s.cfg.Firebase().ProjectID,
	})
}

// secureTokenRequest is toolkitRequest for the Secure Token path, whose
// body is a form or a JSON object of strings.
func (s *Server) secureTokenRequest(r *http.Request) (*store.Client, map[string]string, *toolkitErr) {
	if terr := s.toolkitKey(r); terr != nil {
		return nil, nil, terr
	}
	c, terr := s.toolkitClient()
	if terr != nil {
		return nil, nil, terr
	}
	params := map[string]string{}
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt == "application/x-www-form-urlencoded" {
		if err := r.ParseForm(); err != nil {
			return nil, nil, toolkitFail("INVALID_ARGUMENT", "the form cannot be read")
		}
		for _, k := range []string{"grant_type", "refresh_token"} {
			params[k] = r.PostForm.Get(k)
		}
		return c, params, nil
	}
	m, terr := toolkitBody(r.Body)
	if terr != nil {
		return nil, nil, terr
	}
	for _, k := range []string{"grant_type", "refresh_token"} {
		params[k] = toolkitString(m, k)
	}
	return c, params, nil
}
