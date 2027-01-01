package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// OpenID Connect Client-Initiated Backchannel Authentication (CIBA Core
// 1.0), on with ciba.enabled, in poll and ping mode. A confidential client
// names a user at /bc-authorize and gets an auth_req_id; the user answers
// on the account's "Sign-in requests" page (or a test through the test
// API); the client polls the token endpoint, and a ping client is told by
// a POST to its notification endpoint when the user has answered. CIBA
// requests live in memory.

// cibaGrantType is the grant_type a CIBA client polls with.
const cibaGrantType = "urn:openid:params:grant-type:ciba"

// normalizeDeliveryMode stores poll, the default, as "".
func normalizeDeliveryMode(m string) string {
	if m == config.CIBAPing {
		return m
	}
	return ""
}

// deliveryModeOr returns a stored delivery mode, or poll for "".
func deliveryModeOr(m string) string {
	if m == "" {
		return config.CIBAPoll
	}
	return m
}

// CIBA request states.
const (
	cibaPending  = pollPending
	cibaApproved = pollApproved
	cibaDenied   = pollDenied
	cibaRedeemed = pollRedeemed
)

// cibaRequest is a backchannel authentication request, stored under its
// auth_req_id. ID is a separate random handle that the account pages put in
// URLs and forms, so the auth_req_id, a bearer secret of the client, never
// reaches a browser.
type cibaRequest struct {
	pollState
	ID, UserID, Scope string
	BindingMessage    string
	NotificationToken string
	RequireMFA        bool
	CreatedAt         time.Time
	// Set when the request is allowed.
	SID      string
	AuthTime time.Time
	AMR      []string
}

func (s *Server) cibaRoutes(mux *http.ServeMux) {
	if !s.cfg.CIBA.Enabled {
		return
	}
	mux.HandleFunc("POST /bc-authorize", s.handleBCAuthorize)
	mux.HandleFunc("GET /account/sign-in-requests", s.requireUser(s.handleSignInRequests))
	mux.HandleFunc("GET /account/sign-in-requests/{id}", s.requireUser(s.handleCIBAReview))
	mux.HandleFunc("POST /account/sign-in-requests/{id}", s.requireUser(s.handleCIBAAnswer))
	mux.HandleFunc("GET /ciba/resume", s.handleCIBAResume)
}

// handleBCAuthorize is the backchannel authentication endpoint: a
// confidential client names a user and gets an auth_req_id to poll with.
func (s *Server) handleBCAuthorize(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		tokenError(w, oauthError{400, "invalid_request", err.Error()})
		return
	}
	client, oerr := s.authenticateClient(r)
	if oerr != nil {
		tokenError(w, *oerr)
		return
	}
	if client.Public {
		tokenError(w, oauthError{400, "unauthorized_client", "CIBA needs a confidential client; public clients can't start backchannel authentication"})
		return
	}
	if client.IsFAPI() {
		tokenError(w, oauthError{400, "unauthorized_client", errFAPIGrant})
		return
	}
	f := r.PostForm
	// A signed request's claims are the request's parameters (CIBA
	// section 7.1.1); a client with a signing algorithm must sign.
	if tok := f.Get("request"); tok != "" {
		params, msg := s.cibaRequestParams(r.Context(), client, tok)
		if msg != "" {
			tokenError(w, oauthError{400, "invalid_request", msg})
			return
		}
		f = params
	} else if a := client.BackchannelAuthRequestSigningAlg; a != "" {
		tokenError(w, oauthError{400, "invalid_request", "this client signs its requests (backchannel_authentication_request_signing_alg " + a + "): send the parameters as a request JWT"})
		return
	}
	lifetime, oerr := s.checkBCRequest(client, f)
	if oerr != nil {
		tokenError(w, *oerr)
		return
	}
	u := s.cibaUser(client, f)
	if u == nil {
		// One answer for every failure, so it does not tell which check
		// failed.
		tokenError(w, oauthError{400, "unknown_user_id", "the hint names no user who can sign in, or the ID token was not issued to this client by this provider"})
		return
	}
	// The user code is checked like a password, after the user is known.
	if client.BackchannelUserCodeParameter {
		ok := u.CIBAUserCodeHash != "" && store.CheckPassword(u.CIBAUserCodeHash, f.Get("user_code"))
		if u.CIBAUserCodeHash == "" {
			store.DummyCheck()
		}
		if !ok {
			tokenError(w, oauthError{400, "invalid_user_code", "user_code is not this user's CIBA user code"})
			return
		}
	}
	now := s.now()
	req := &cibaRequest{
		pollState: pollState{ClientID: client.ID, ExpiresAt: now.Add(lifetime), Interval: s.cfg.CIBA.Interval.Duration, Status: cibaPending},
		ID:        store.RandomToken(24), UserID: u.ID, Scope: s.withDefaultScopes(f.Get("scope")),
		BindingMessage: f.Get("binding_message"), NotificationToken: f.Get("client_notification_token"),
		RequireMFA: strings.Contains(f.Get("acr_values"), "mfa"), CreatedAt: now,
	}
	authReqID := store.RandomToken(32)
	// The cache keeps a request a minute past its lifetime, so a late poll
	// still hears expired_token rather than invalid_grant.
	ttl := lifetime + time.Minute
	s.ciba.put(authReqID, req, ttl)
	s.event(r.Context(), evCIBARequest, u.Username, client.ID, nil)
	s.cibaIDs.put(req.ID, authReqID, ttl)
	writeJSON(w, http.StatusOK, map[string]any{
		"auth_req_id": authReqID,
		"expires_in":  int(lifetime.Seconds()),
		"interval":    int(req.Interval.Seconds()),
	})
}

// Limits of the request parameters.
const (
	maxBindingMessage     = 100  // characters
	maxNotificationToken  = 1024 // characters
	maxRequestedExpirySec = 3600
)

// checkBCRequest checks a backchannel authentication request's parameters,
// in the order the errors are reported, and returns the request's
// lifetime.
func (s *Server) checkBCRequest(client *store.Client, f url.Values) (time.Duration, *oauthError) {
	bad := func(code, desc string) (time.Duration, *oauthError) { return 0, &oauthError{400, code, desc} }
	if !slices.Contains(strings.Fields(f.Get("scope")), "openid") {
		return bad("invalid_scope", "scope must contain openid")
	}
	if f.Has("login_hint_token") {
		return bad("invalid_request", "login_hint_token is not supported; send login_hint (a username or email address) or id_token_hint")
	}
	switch {
	case f.Has("user_code") && !client.BackchannelUserCodeParameter:
		return bad("invalid_request", "user_code is sent, but this client does not use user codes (backchannel_user_code_parameter)")
	case client.BackchannelUserCodeParameter && f.Get("user_code") == "":
		return bad("missing_user_code", "this client must send the user's CIBA user code as user_code")
	}
	if (f.Get("login_hint") != "") == (f.Get("id_token_hint") != "") {
		return bad("invalid_request", "send exactly one of login_hint and id_token_hint")
	}
	msg := f.Get("binding_message")
	if utf8.RuneCountInString(msg) > maxBindingMessage || !utf8.ValidString(msg) || strings.ContainsFunc(msg, unicode.IsControl) {
		return bad("invalid_binding_message", fmt.Sprintf("binding_message must be at most %d characters without line breaks or other control characters", maxBindingMessage))
	}
	lifetime := s.cfg.CIBA.RequestLifetime.Duration
	if f.Has("requested_expiry") {
		n, err := strconv.Atoi(f.Get("requested_expiry"))
		if err != nil || n < 1 || n > maxRequestedExpirySec {
			return bad("invalid_request", fmt.Sprintf("requested_expiry must be a whole number of seconds from 1 to %d", maxRequestedExpirySec))
		}
		lifetime = time.Duration(n) * time.Second
	}
	tok := f.Get("client_notification_token")
	if client.BackchannelTokenDeliveryMode == config.CIBAPing && tok == "" {
		return bad("invalid_request", "this client is in ping mode: send client_notification_token")
	}
	if len(tok) > maxNotificationToken {
		return bad("invalid_request", fmt.Sprintf("client_notification_token must be at most %d characters", maxNotificationToken))
	}
	return lifetime, nil
}

// cibaUser returns the enabled user a request's hint names, or nil. A
// login_hint is a username, else an email address in any letter case; an
// id_token_hint is an ID token this provider signed for the client, also
// once expired.
func (s *Server) cibaUser(client *store.Client, f url.Values) *store.User {
	var u *store.User
	var err error
	if hint := f.Get("login_hint"); hint != "" {
		if u, err = s.store.UserByUsername(hint); err != nil {
			u, err = s.store.UserByEmail(hint)
		}
	} else {
		h, claims, verr := s.verifyIDTokenHint(f.Get("id_token_hint"))
		sub, _ := claims["sub"].(string)
		if verr != nil || h.Typ != "JWT" || claims["iss"] != s.oidcIssuer || !idTokenFor(claims, client.ID) || sub == "" {
			return nil
		}
		u, err = s.userBySubject(sub) // the sub the profile gave the ID token
	}
	if err != nil || u.Disabled {
		return nil
	}
	return u
}

// idTokenFor reports whether ID token claims were issued to the client: its
// aud is the client, or a list holding it with azp the client.
func idTokenFor(claims map[string]any, clientID string) bool {
	switch aud := claims["aud"].(type) {
	case string:
		return aud == clientID
	case []any:
		return claims["azp"] == clientID && slices.Contains(aud, any(clientID))
	}
	return false
}

// cibaTokenGrant answers a CIBA client's poll at the token endpoint, with
// the device flow's polling rules (poll.go).
// base carries the request's DPoP thumbprint and provider flag.
func (s *Server) cibaTokenGrant(ctx context.Context, w http.ResponseWriter, client *store.Client, authReqID string, base tokenOpts) {
	var (
		result string
		req    cibaRequest
	)
	now := s.now()
	found := authReqID != "" && s.ciba.update(authReqID, func(r *cibaRequest) {
		result = r.poll(now, client.ID)
		req = *r
	})
	if !found {
		result = pollInvalid
	}
	switch result {
	case pollExpired:
		s.dropCIBA(authReqID, req.ID)
		tokenError(w, oauthError{400, "expired_token", "the request expired before the user answered; start a new one"})
	case pollSlowDown:
		tokenError(w, oauthError{400, "slow_down", fmt.Sprintf("polling too fast; wait %d seconds between requests", int(req.Interval.Seconds()))})
	case cibaPending:
		tokenError(w, oauthError{400, "authorization_pending", "the user has not answered yet"})
	case cibaDenied:
		s.dropCIBA(authReqID, req.ID)
		tokenError(w, oauthError{400, "access_denied", "the user denied the request"})
	case cibaApproved:
		s.dropCIBA(authReqID, req.ID)
		u, err := s.store.User(req.UserID)
		if err != nil || u.Disabled {
			tokenError(w, oauthError{400, "invalid_grant", "user no longer exists or is disabled"})
			return
		}
		// No nonce: CIBA ID tokens in poll and ping mode have none.
		s.issueTokens(ctx, w, client, u, req.Scope, "", req.SID, req.AuthTime, req.AMR, tokenOpts{refresh: true, jkt: base.jkt, x5t: base.x5t, provider: base.provider})
	default:
		tokenError(w, oauthError{400, "invalid_grant", "auth_req_id is invalid, already used or belongs to another client"})
	}
}

// dropCIBA forgets a request and its handle.
func (s *Server) dropCIBA(authReqID, id string) {
	s.ciba.del(authReqID)
	if a, ok := s.cibaIDs.get(id); ok && a == authReqID {
		s.cibaIDs.del(id)
	}
}

// ---- the user's side: the account's Sign-in requests ----

// cibaItem is a request as the account pages show it.
type cibaItem struct {
	ID, AppName, BindingMessage, TimeLeft string
	CreatedAt                             time.Time
}

// cibaPage is what sign_in_requests.html shows. State is "list",
// "review", "allowed" or "denied".
type cibaPage struct {
	State    string
	Requests []cibaItem
	Req      cibaItem
	Scopes   []consentScope
}

const cibaGone = "This sign-in request does not exist, has expired or was already answered."

func timeLeft(d time.Duration) string {
	if d < time.Minute {
		return "Less than a minute left"
	}
	return fmt.Sprintf("%d min left", int((d+time.Minute-1)/time.Minute))
}

func (s *Server) cibaItem(r *cibaRequest, now time.Time) cibaItem {
	name := r.ClientID
	if c, err := s.store.Client(r.ClientID); err == nil {
		name = displayName(c.Name, c.ID)
	}
	return cibaItem{ID: r.ID, AppName: name, BindingMessage: r.BindingMessage, TimeLeft: timeLeft(r.ExpiresAt.Sub(now)), CreatedAt: r.CreatedAt}
}

// waitingCIBA returns copies of the requests that wait for the user's
// answer, newest first, with their auth_req_ids.
func (s *Server) waitingCIBA(userID string) ([]cibaRequest, []string) {
	now := s.now()
	type entry struct {
		r  cibaRequest
		id string
	}
	var all []entry
	s.ciba.each(func(k string, r *cibaRequest) {
		if r.UserID == userID && r.waiting(now) {
			all = append(all, entry{*r, k})
		}
	})
	slices.SortFunc(all, func(a, b entry) int { return b.r.CreatedAt.Compare(a.r.CreatedAt) })
	reqs, ids := make([]cibaRequest, len(all)), make([]string, len(all))
	for i, e := range all {
		reqs[i], ids[i] = e.r, e.id
	}
	return reqs, ids
}

func (s *Server) handleSignInRequests(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	reqs, _ := s.waitingCIBA(u.ID)
	now := s.now()
	d := cibaPage{State: "list"}
	for i := range reqs {
		d.Requests = append(d.Requests, s.cibaItem(&reqs[i], now))
	}
	s.render(w, http.StatusOK, "sign_in_requests", page{Title: "Sign-in requests", Section: "sign-in-requests", Session: sess, User: u, Flash: flash(r), D: d})
}

// ownCIBA returns the request behind a handle while it waits for the
// answer of user u, with its auth_req_id. Another user's request is as
// unknown as one that does not exist.
func (s *Server) ownCIBA(id string, u *store.User) (string, cibaRequest, bool) {
	var req cibaRequest
	authReqID, ok := s.cibaIDs.get(id)
	if !ok || !s.ciba.update(authReqID, func(x *cibaRequest) { req = *x }) {
		return "", req, false
	}
	return authReqID, req, req.UserID == u.ID && req.waiting(s.now())
}

// cibaPending is the sign-in step a request needs, as for an authorization
// request: a second factor when the client, the user or the request asks
// for one.
func cibaPendingFor(req *cibaRequest, c *store.Client) *Pending {
	return &Pending{
		ID: store.RandomToken(24), Kind: "ciba", AppName: displayName(c.Name, c.ID), Policy: c.MFA,
		ClientID: c.ID, Scope: req.Scope, CIBAID: req.ID,
		RequireMFA: c.MFA == store.MFARequired || req.RequireMFA,
	}
}

// reviewTarget is what the review and answer handlers share: the request,
// its client and whether the session still needs a second factor.
func (s *Server) reviewTarget(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) (authReqID string, req cibaRequest, c *store.Client, p *Pending, stepUp, ok bool) {
	authReqID, req, ok = s.ownCIBA(r.PathValue("id"), u)
	if ok {
		var err error
		c, err = s.store.Client(req.ClientID)
		ok = err == nil
	}
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Not found", cibaGone)
		return
	}
	p = cibaPendingFor(&req, c)
	_, stepUp = signInStep(p, sess, u, false)
	return authReqID, req, c, p, stepUp, true
}

// handleCIBAReview shows a request with Allow and Deny, after a step-up
// when one is needed.
func (s *Server) handleCIBAReview(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	_, req, c, p, stepUp, ok := s.reviewTarget(w, r, sess, u)
	if !ok {
		return
	}
	if stepUp {
		s.pending.put(p.ID, p, flowTTL)
		s.startFlow(w, r, p, "", sess)
		return
	}
	d := cibaPage{State: "review", Req: s.cibaItem(&req, s.now())}
	if needsConsent(c, u, req.Scope, false) {
		d.Scopes = s.describeScopes(req.Scope, s.clientFixedScopes(req.ClientID))
	}
	s.render(w, http.StatusOK, "sign_in_requests", page{Title: "Sign in to " + d.Req.AppName + "?", Section: "sign-in-requests", Session: sess, User: u, D: d})
}

// handleCIBAResume continues after a step-up for a request: back to its
// review page.
func (s *Server) handleCIBAResume(w http.ResponseWriter, r *http.Request) {
	p, ok := s.pending.take(r.URL.Query().Get("req"))
	if !ok || p.Kind != "ciba" {
		http.Redirect(w, r, "/account/sign-in-requests", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/account/sign-in-requests/"+url.PathEscape(p.CIBAID), http.StatusSeeOther)
}

// handleCIBAAnswer takes the user's answer to a request of theirs, with
// the session's CSRF token (checked by requireUser).
func (s *Server) handleCIBAAnswer(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	authReqID, req, c, _, stepUp, ok := s.reviewTarget(w, r, sess, u)
	if !ok {
		return
	}
	reviewPage := "/account/sign-in-requests/" + url.PathEscape(req.ID)
	if r.PostFormValue("decision") != "allow" {
		s.denyCIBA(w, r, authReqID, sess, u)
		return
	}
	// A session that lost its second factor (or a page shown before a
	// change of policy) cannot approve: back to the review, which steps up.
	if stepUp {
		http.Redirect(w, r, reviewPage, http.StatusSeeOther)
		return
	}
	// The scope the client gets: what the user granted when the page asked
	// for consent (Allow with nothing granted denies), else the request's.
	granted := req.Scope
	if needsConsent(c, u, req.Scope, false) {
		if granted, ok = grantedScope(req.Scope, r.PostForm, s.fixedScopes(c)); !ok {
			s.denyCIBA(w, r, authReqID, sess, u)
			return
		}
		// A failed save leaves the request waiting, so the user can answer
		// again.
		if err := s.storeConsent(u.ID, c.ID, req.Scope, granted); err != nil {
			s.storeError(w, r, err, "Your account no longer exists.")
			return
		}
	}
	answered, ok := s.answerCIBA(authReqID, func(x *cibaRequest) {
		x.Status, x.SID, x.AuthTime, x.AMR, x.Scope = cibaApproved, sess.Handle, sess.AuthTime, slices.Clone(sess.AMR), granted
	})
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Not found", cibaGone)
		return
	}
	s.addApp(sess, "oidc:"+c.ID)
	s.notifyCIBA(r.Context(), authReqID, &answered)
	s.renderCIBAResult(w, &answered, sess, u, true)
}

// denyCIBA records Deny for a request and shows the result.
func (s *Server) denyCIBA(w http.ResponseWriter, r *http.Request, authReqID string, sess *Session, u *store.User) {
	answered, ok := s.answerCIBA(authReqID, func(x *cibaRequest) { x.Status = cibaDenied })
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Not found", cibaGone)
		return
	}
	s.notifyCIBA(r.Context(), authReqID, &answered)
	s.renderCIBAResult(w, &answered, sess, u, false)
}

// answerCIBA changes a request that still waits for an answer and returns
// a copy of it as changed; ok is false when it no longer waits.
func (s *Server) answerCIBA(authReqID string, fn func(*cibaRequest)) (cibaRequest, bool) {
	var out cibaRequest
	done := false
	now := s.now()
	s.ciba.update(authReqID, func(x *cibaRequest) {
		if x.waiting(now) {
			fn(x)
			out, done = *x, true
		}
	})
	return out, done
}

func (s *Server) renderCIBAResult(w http.ResponseWriter, req *cibaRequest, sess *Session, u *store.User, allowed bool) {
	d := cibaPage{State: "denied", Req: s.cibaItem(req, s.now())}
	title := "Request denied"
	if allowed {
		d.State, title = "allowed", d.Req.AppName+" is signed in"
	}
	s.render(w, http.StatusOK, "sign_in_requests", page{Title: title, Section: "sign-in-requests", Session: sess, User: u, D: d})
}

// cancelCIBA denies the request whose step-up the user cancelled.
func (s *Server) cancelCIBA(w http.ResponseWriter, r *http.Request, p *Pending) {
	sess, u := s.currentSession(r)
	authReqID, ok := s.cibaIDs.get(p.CIBAID)
	if !ok || u == nil {
		s.renderError(w, r, http.StatusNotFound, "Not found", cibaGone)
		return
	}
	if _, _, own := s.ownCIBA(p.CIBAID, u); !own {
		s.renderError(w, r, http.StatusNotFound, "Not found", cibaGone)
		return
	}
	s.denyCIBA(w, r, authReqID, sess, u)
}

// notifyCIBA tells a ping client that the user answered a request: a POST
// of {"auth_req_id": ...} as JSON to its notification endpoint with the
// request's client_notification_token as bearer token, through the
// back-channel client (timeout, no redirects). It runs before the answer's
// page or 204, once; a failure is logged and changes nothing. Poll clients
// are not notified. The ping faults change only this request.
func (s *Server) notifyCIBA(ctx context.Context, authReqID string, req *cibaRequest) {
	c, err := s.store.Client(req.ClientID)
	if err != nil || c.BackchannelTokenDeliveryMode != config.CIBAPing || c.BackchannelClientNotificationEndpoint == "" {
		return
	}
	if c.Fault == faultCIBAPingMissing {
		s.log.InfoContext(ctx, "CIBA ping left out (fault ciba_ping_missing)", "client", c.ID)
		return
	}
	token := req.NotificationToken
	if c.Fault == faultCIBAPingWrongToken {
		token = store.RandomToken(24)
	}
	body, _ := json.Marshal(map[string]string{"auth_req_id": authReqID})
	uri := c.BackchannelClientNotificationEndpoint
	hr, err := outboundRequest(ctx, http.MethodPost, uri, bytes.NewReader(body))
	if err != nil {
		s.log.WarnContext(ctx, "CIBA ping not delivered", "client", c.ID, "uri", uri, "err", err)
		return
	}
	hr.Header.Set("Content-Type", "application/json")
	hr.Header.Set("Authorization", "Bearer "+token)
	res, err := s.outboundClient().Do(hr)
	if err != nil {
		s.log.WarnContext(ctx, "CIBA ping not delivered", "client", c.ID, "uri", uri, "err", err)
		return
	}
	io.Copy(io.Discard, io.LimitReader(res.Body, 4<<10))
	res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		s.log.WarnContext(ctx, "CIBA ping not confirmed", "client", c.ID, "uri", uri, "status", res.StatusCode)
	}
}

// ---- the test API's side ----

// handleTestCIBAList lists a user's requests that wait for an answer, with
// their auth_req_ids (the API key already grants everything).
func (s *Server) handleTestCIBAList(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("username")
	u, err := s.store.UserByUsername(name)
	if err != nil {
		tokenError(w, oauthError{404, "not_found", fmt.Sprintf("no user %q", name)})
		return
	}
	reqs, ids := s.waitingCIBA(u.ID)
	out := make([]map[string]any, len(reqs))
	for i, req := range reqs {
		out[i] = map[string]any{"auth_req_id": ids[i], "client_id": req.ClientID, "scope": req.Scope,
			"binding_message": req.BindingMessage, "expires_at": req.ExpiresAt.UTC().Format(time.RFC3339)}
	}
	writeJSON(w, http.StatusOK, out)
}

// handleTestCIBAAnswer answers a request as the user would, pings
// included, but without consent and without a session. Approval takes
// optional amr, and refuses methods that would not satisfy the request's
// second-factor need.
func (s *Server) handleTestCIBAAnswer(allow bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AuthReqID string   `json:"auth_req_id"`
			AMR       []string `json:"amr"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil {
			tokenError(w, oauthError{400, "invalid_request", "body must be a JSON object with auth_req_id and, to approve, optionally amr: " + err.Error()})
			return
		}
		if _, err := dec.Token(); err != io.EOF {
			tokenError(w, oauthError{400, "invalid_request", "unexpected content after the JSON object"})
			return
		}
		notFound := oauthError{404, "not_found", "no request with this auth_req_id waits for an answer; it is unknown, expired or already answered"}
		var req cibaRequest
		if body.AuthReqID == "" || !s.ciba.update(body.AuthReqID, func(x *cibaRequest) { req = *x }) || !req.waiting(s.now()) {
			tokenError(w, notFound)
			return
		}
		change := func(x *cibaRequest) { x.Status = cibaDenied }
		if allow {
			u, err1 := s.store.User(req.UserID)
			c, err2 := s.store.Client(req.ClientID)
			if err1 != nil || err2 != nil {
				tokenError(w, notFound)
				return
			}
			require := c.MFA == store.MFARequired || req.RequireMFA
			amr := body.AMR
			if len(amr) == 0 {
				amr = []string{"pwd"}
				if needsSecondFactor(u, c.MFA, require, amr) {
					amr = []string{"pwd", "otp"}
				}
			}
			for _, m := range amr {
				if !slices.Contains([]string{"pwd", "otp", "hwk", "user"}, m) {
					tokenError(w, oauthError{400, "invalid_request", fmt.Sprintf("amr %q is not one of: pwd, otp, hwk, user", m)})
					return
				}
			}
			amr = withMFA(amr)
			if needsSecondFactor(u, c.MFA, require, amr) {
				tokenError(w, oauthError{400, "invalid_request", "this request needs a second factor: send amr with two methods, such as [\"pwd\", \"otp\"]"})
				return
			}
			now := s.now()
			change = func(x *cibaRequest) { x.Status, x.AuthTime, x.AMR = cibaApproved, now, amr }
		}
		answered, ok := s.answerCIBA(body.AuthReqID, change)
		if !ok {
			tokenError(w, notFound)
			return
		}
		s.notifyCIBA(r.Context(), body.AuthReqID, &answered)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	}
}

// cibaRequestParams verifies a signed authentication request (CIBA section
// 7.1.1) like a request object, with the algorithm the client registered
// and every claim the section requires, and returns its parameters, or a
// description of why it is refused.
func (s *Server) cibaRequestParams(ctx context.Context, c *store.Client, tok string) (url.Values, string) {
	if a := c.BackchannelAuthRequestSigningAlg; a != "" {
		if alg := jwtAlg(tok); alg != a {
			return nil, fmt.Sprintf("request: it is signed with %q, but this client signs with %s (backchannel_authentication_request_signing_alg)", alg, a)
		}
	}
	q, msg := s.requestObjectParams(ctx, c, tok)
	if msg != "" {
		return nil, strings.Replace(msg, "request object", "request", 1)
	}
	for _, name := range []string{"iss", "exp", "iat", "nbf", "jti"} {
		if !q.Has(name) {
			return nil, "request: it must have " + name
		}
	}
	return q, ""
}

// jwtAlg is the alg of a JWT's header, "" when it has none.
func jwtAlg(tok string) string {
	head, _, _ := strings.Cut(tok, ".")
	b, err := base64.RawURLEncoding.DecodeString(head)
	if err != nil {
		return ""
	}
	var h struct {
		Alg string `json:"alg"`
	}
	if json.Unmarshal(b, &h) != nil {
		return ""
	}
	return h.Alg
}
