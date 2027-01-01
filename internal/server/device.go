package server

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mortenskou/idpify/internal/store"
)

// The Device Authorization Grant (RFC 8628), on with device_flow.enabled.
// A device asks /device_authorization for a device code and a user code,
// shows the user code, and polls the token endpoint. The user enters the
// code at /device, signs in through the usual pipeline, and allows or
// denies the device on a confirmation page. Device codes live in memory.

// Device grant states.
const (
	devicePending  = pollPending
	deviceApproved = pollApproved
	deviceDenied   = pollDenied
	deviceRedeemed = pollRedeemed
)

// deviceGrantType is the grant_type a device polls with.
const deviceGrantType = "urn:ietf:params:oauth:grant-type:device_code"

// deviceGrant is a device code of the Device Authorization Grant.
type deviceGrant struct {
	pollState
	Scope, UserCode string
	RequireMFA      bool
	// Audience is the API an audience parameter named (apiFor).
	Audience string
	// Set when the user allows the device.
	UserID, SID string
	AuthTime    time.Time
	AMR         []string
}

// userCodeAlphabet has no vowels and no letters that look alike (RFC 8628
// section 6.1), so a code is not a word and is easy to type.
const userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"

func newUserCode() string {
	b := make([]byte, 8)
	max := big.NewInt(int64(len(userCodeAlphabet)))
	for i := range b {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			panic(err)
		}
		b[i] = userCodeAlphabet[n.Int64()]
	}
	return string(b)
}

// normalizeUserCode removes what a user may type around a code (spaces,
// dashes) and ignores letter case.
func normalizeUserCode(s string) string {
	return strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "\t", "").Replace(s))
}

// showUserCode writes a normalized user code as XXXX-XXXX.
func showUserCode(c string) string {
	if len(c) != 8 {
		return c
	}
	return c[:4] + "-" + c[4:]
}

func (s *Server) deviceRoutes(mux *http.ServeMux) {
	if !s.cfg.DeviceFlow.Enabled {
		return
	}
	s.mustHandleCORS(mux, "/device_authorization", "/device_authorization", s.handleDeviceAuthorization)
	mux.HandleFunc("GET /device", s.handleDevicePage)
	mux.HandleFunc("POST /device", s.handleDeviceCode)
	mux.HandleFunc("GET /device/resume", s.handleDeviceResume)
	mux.HandleFunc("GET /device/confirm", s.handleDeviceConfirmPage)
	mux.HandleFunc("POST /device/confirm", s.handleDeviceConfirm)
}

// handleDeviceAuthorization issues a device code and a user code.
func (s *Server) handleDeviceAuthorization(w http.ResponseWriter, r *http.Request) {
	if err := s.parseTokenForm(r); err != nil {
		tokenError(w, oauthError{400, "invalid_request", err.Error()})
		return
	}
	client, oerr := s.authenticateClient(r)
	if oerr != nil {
		tokenError(w, *oerr)
		return
	}
	s.corsClient(r, client)
	if client.IsFAPI() {
		tokenError(w, oauthError{400, "unauthorized_client", errFAPIGrant})
		return
	}
	f := r.PostForm
	if len(s.prof.defaultScopes) > 0 {
		f.Set("scope", s.withDefaultScopes(f.Get("scope")))
	}
	style := s.deviceStyleFor(r)
	if sc := style.deviceScopeRefused(f.Get("scope")); sc != "" {
		tokenError(w, oauthError{400, "invalid_scope", "scope " + sc + " is not allowed for the device flow; use openid, email or profile"})
		return
	}
	// Under a profile that reads audience, the API is settled here, as at
	// the authorization endpoint.
	target, _, oerr := s.apiFor(apiRequest{audience: f.Get("audience"), scope: f.Get("scope"), grant: deviceGrantType, client: client})
	if oerr != nil && s.prof.apiScope != nil {
		tokenError(w, *oerr)
		return
	}
	interval, lifetime := s.cfg.DeviceFlow.Interval.Duration, s.cfg.DeviceFlow.CodeLifetime.Duration
	g := &deviceGrant{
		pollState: pollState{ClientID: client.ID, ExpiresAt: s.now().Add(lifetime), Interval: interval, Status: devicePending},
		Scope:     f.Get("scope"), RequireMFA: strings.Contains(f.Get("acr_values"), "mfa"),
	}
	if target != nil && target.ByAudience {
		g.Audience = target.Client.ID
	}
	deviceCode := store.RandomToken(32)
	// The cache keeps a code a minute past its lifetime, so a late poll
	// still hears expired_token rather than invalid_grant.
	ttl := lifetime + time.Minute
	for {
		g.UserCode = newUserCode()
		if s.userCodes.putNew(g.UserCode, deviceCode, ttl) {
			break
		}
	}
	s.devices.put(deviceCode, g, ttl)
	uri := s.cfg.Issuer + "/device"
	writeJSON(w, http.StatusOK, deviceAnswer(style, deviceCode, showUserCode(g.UserCode), uri, lifetime, interval))
}

// deviceTokenGrant answers a device's poll at the token endpoint.
// base carries the request's DPoP thumbprint and provider flag.
func (s *Server) deviceTokenGrant(w http.ResponseWriter, r *http.Request, client *store.Client, deviceCode string, base tokenOpts) {
	style := s.deviceStyleFor(r)
	var (
		result string
		grant  deviceGrant
	)
	now := s.now()
	found := deviceCode != "" && s.devices.update(deviceCode, func(g *deviceGrant) {
		result = g.poll(now, client.ID)
		grant = *g
	})
	if !found {
		result = pollInvalid
	}
	switch result {
	case pollInvalid:
		s.devicePollError(w, r, style, pollInvalid, 0, oauthError{400, "invalid_grant", "device code is invalid, already used or belongs to another client"})
	case pollExpired:
		s.dropDevice(deviceCode, grant.UserCode)
		s.devicePollError(w, r, style, pollExpired, 0, oauthError{400, "expired_token", "the device code expired; request a new one"})
	case pollSlowDown:
		s.devicePollError(w, r, style, pollSlowDown, grant.Interval, oauthError{400, "slow_down", fmt.Sprintf("polling too fast; wait %d seconds between requests", int(grant.Interval.Seconds()))})
	case devicePending:
		s.devicePollError(w, r, style, pollPending, 0, oauthError{400, "authorization_pending", "the user has not answered yet"})
	case deviceDenied:
		s.dropDevice(deviceCode, grant.UserCode)
		s.devicePollError(w, r, style, pollDenied, 0, oauthError{400, "access_denied", "the user denied the request"})
	case deviceApproved:
		s.dropDevice(deviceCode, grant.UserCode)
		u, err := s.store.User(grant.UserID)
		if err != nil || u.Disabled {
			tokenError(w, oauthError{400, "invalid_grant", "user no longer exists or is disabled"})
			return
		}
		s.issueTokens(r.Context(), w, client, u, grant.Scope, "", grant.SID, grant.AuthTime, grant.AMR, tokenOpts{refresh: true, jkt: base.jkt, x5t: base.x5t, provider: base.provider, grant: deviceGrantType, audience: grant.Audience})
	default:
		tokenError(w, oauthError{400, "invalid_grant", "device code is invalid"})
	}
}

// dropDevice forgets a device code and its user code.
func (s *Server) dropDevice(deviceCode, userCode string) {
	s.devices.del(deviceCode)
	if dc, ok := s.userCodes.get(userCode); ok && dc == deviceCode {
		s.userCodes.del(userCode)
	}
}

// ---- the user's side: /device ----

// deviceData is what device.html shows. State is "code" (enter the user
// code), "confirm" (allow or deny), "allowed" or "denied".
type deviceData struct {
	State    string
	UserCode string
	AppName  string
	Req      string
	Scopes   []consentScope
}

func (s *Server) renderDeviceCode(w http.ResponseWriter, r *http.Request, status int, userCode, msg string) {
	s.render(w, status, "device", page{Title: "Sign in on a device", Error: msg, D: deviceData{State: "code", UserCode: userCode}})
}

func (s *Server) renderDeviceResult(w http.ResponseWriter, r *http.Request, allowed bool) {
	d := deviceData{State: "denied"}
	title := "Sign-in cancelled"
	if allowed {
		d.State, title = "allowed", "Device signed in"
	}
	s.render(w, http.StatusOK, "device", page{Title: title, D: d})
}

const badUserCode = "This code is not valid or has expired. Check the code on your device and try again."

func (s *Server) handleDevicePage(w http.ResponseWriter, r *http.Request) {
	s.renderDeviceCode(w, r, http.StatusOK, r.URL.Query().Get("user_code"), "")
}

// liveDevice returns the device grant for a device code while it waits for
// the user's answer.
func (s *Server) liveDevice(deviceCode string) (*deviceGrant, bool) {
	var g deviceGrant
	ok := s.devices.update(deviceCode, func(x *deviceGrant) { g = *x })
	if !ok || !g.waiting(s.now()) {
		return nil, false
	}
	return &g, true
}

// answerDevice changes a device grant that still waits for an answer, and
// reports whether it did.
func (s *Server) answerDevice(deviceCode string, fn func(*deviceGrant)) bool {
	done := false
	now := s.now()
	s.devices.update(deviceCode, func(g *deviceGrant) {
		if g.waiting(now) {
			fn(g)
			done = true
		}
	})
	return done
}

// handleDeviceCode looks up the code the user typed and starts the sign-in
// for it. It needs no session and changes nothing the user has, so there
// is no CSRF token.
func (s *Server) handleDeviceCode(w http.ResponseWriter, r *http.Request) {
	typed := r.PostFormValue("user_code")
	deviceCode, ok := s.userCodes.get(normalizeUserCode(typed))
	var g *deviceGrant
	if ok {
		g, ok = s.liveDevice(deviceCode)
	}
	var client *store.Client
	if ok {
		var err error
		client, err = s.store.Client(g.ClientID)
		ok = err == nil
	}
	if !ok {
		s.renderDeviceCode(w, r, http.StatusBadRequest, typed, badUserCode)
		return
	}
	p := &Pending{
		ID: store.RandomToken(24), Kind: "device", AppName: displayName(client.Name, client.ID), Policy: client.MFA,
		ClientID: client.ID, Scope: g.Scope, DeviceCode: deviceCode,
		RequireMFA: client.MFA == store.MFARequired || g.RequireMFA,
	}
	s.pending.put(p.ID, p, flowTTL)
	s.resumeDevice(w, r, p)
}

func (s *Server) handleDeviceResume(w http.ResponseWriter, r *http.Request) {
	p, ok := s.pending.get(r.URL.Query().Get("req"))
	if !ok || p.Kind != "device" {
		s.renderDeviceCode(w, r, http.StatusBadRequest, "", "This sign-in expired. Enter the code from your device again.")
		return
	}
	s.resumeDevice(w, r, p)
}

// resumeDevice sends the browser through sign-in and step-up, as for an
// authorization request, and then to the confirmation page.
func (s *Server) resumeDevice(w http.ResponseWriter, r *http.Request, p *Pending) {
	p = s.withCurrentMFA(p)
	sess, user := s.currentSession(r)
	needLogin, needStepUp := signInStep(p, sess, user, false)
	switch {
	case needLogin:
		s.startFlow(w, r, p, "", nil)
	case needStepUp:
		s.startFlow(w, r, p, "", sess)
	default:
		if _, ok := s.liveDevice(p.DeviceCode); !ok {
			s.pending.del(p.ID)
			s.renderDeviceCode(w, r, http.StatusBadRequest, "", badUserCode)
			return
		}
		s.pending.update(p.ID, func(x *Pending) { x.ConsentSession = sess.ID })
		http.Redirect(w, r, "/device/confirm?req="+url.QueryEscape(p.ID), http.StatusSeeOther)
	}
}

// deviceRequest returns the pending device request the confirmation page
// is for, if it was bound to the browser's session.
func (s *Server) deviceRequest(id string, sess *Session) (p *Pending, found, bound bool) {
	p, ok := s.pending.get(id)
	if !ok || p.Kind != "device" {
		return nil, false, false
	}
	return p, true, sess != nil && p.ConsentSession == sess.ID
}

func (s *Server) deviceExpired(w http.ResponseWriter, r *http.Request) {
	s.renderDeviceCode(w, r, http.StatusBadRequest, "", "This request expired or was already answered. Enter the code from your device again.")
}

func (s *Server) handleDeviceConfirmPage(w http.ResponseWriter, r *http.Request) {
	sess, u := s.currentSession(r)
	p, found, bound := s.deviceRequest(r.URL.Query().Get("req"), sess)
	if !found || !bound {
		s.deviceExpired(w, r)
		return
	}
	g, ok := s.liveDevice(p.DeviceCode)
	if !ok {
		s.pending.del(p.ID)
		s.deviceExpired(w, r)
		return
	}
	d := deviceData{State: "confirm", UserCode: showUserCode(g.UserCode), AppName: p.AppName, Req: p.ID}
	if client, err := s.store.Client(p.ClientID); err == nil && needsConsent(client, u, p.Scope, false) {
		d.Scopes = s.describeScopes(p.Scope, s.clientFixedScopes(p.ClientID))
	}
	s.render(w, http.StatusOK, "device", page{Title: "Sign in on a device", Session: sess, User: u, D: d})
}

// handleDeviceConfirm takes the user's answer. Only the session the page
// was shown to can answer, with its CSRF token.
func (s *Server) handleDeviceConfirm(w http.ResponseWriter, r *http.Request) {
	sess, u := s.currentSession(r)
	if sess == nil || !s.checkCSRF(r, sess) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	p, found, bound := s.deviceRequest(r.PostFormValue("req"), sess)
	if !found {
		s.deviceExpired(w, r)
		return
	}
	if !bound {
		http.Error(w, "this request belongs to another sign-in", http.StatusForbidden)
		return
	}
	deny := func() {
		s.pending.del(p.ID)
		s.answerDevice(p.DeviceCode, func(g *deviceGrant) { g.Status = deviceDenied })
		s.renderDeviceResult(w, r, false)
	}
	if r.PostFormValue("decision") != "allow" {
		deny()
		return
	}
	if _, ok := s.liveDevice(p.DeviceCode); !ok {
		s.pending.del(p.ID)
		s.deviceExpired(w, r)
		return
	}
	client, err := s.store.Client(p.ClientID)
	if err != nil {
		s.pending.del(p.ID)
		s.deviceExpired(w, r)
		return
	}
	// The scope the device gets: what the user granted when the page asked
	// for consent (Allow with nothing granted denies), else the request's.
	granted := p.Scope
	if needsConsent(client, u, p.Scope, false) {
		var ok bool
		if granted, ok = grantedScope(p.Scope, r.PostForm, s.fixedScopes(client)); !ok {
			deny()
			return
		}
		// A failed save leaves the request and the code waiting, so the
		// user can answer again.
		if err := s.storeConsent(u.ID, p.ClientID, p.Scope, granted); err != nil {
			s.storeError(w, r, err, "Your account no longer exists.")
			return
		}
	}
	if !s.answerDevice(p.DeviceCode, func(g *deviceGrant) {
		g.Status, g.UserID, g.SID, g.AuthTime, g.AMR = deviceApproved, sess.UserID, sess.Handle, sess.AuthTime, sess.AMR
		g.Scope = granted
	}) {
		s.pending.del(p.ID)
		s.deviceExpired(w, r)
		return
	}
	s.pending.del(p.ID)
	s.addApp(sess, "oidc:"+p.ClientID)
	s.renderDeviceResult(w, r, true)
}
