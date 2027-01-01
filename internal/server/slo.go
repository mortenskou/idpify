package server

import (
	"cmp"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
)

// SAMLParticipant is an SP that received an assertion in a session, with the
// NameID it was given (needed to address the LogoutRequest).
type SAMLParticipant struct {
	EntityID string
	NameID   string
	Format   string
}

// logoutState tracks a front-channel Single Logout as the browser visits each
// SP in turn. Its ID travels as RelayState so no cookie is needed.
type logoutState struct {
	ID           string
	SessionIndex string
	Remaining    []SAMLParticipant
	Pending      string // ID of the LogoutRequest we're waiting on
	PendingSP    string
	Done         []string
	Failed       []string
	// Frames are the front-channel logout frames of the ended session
	// (frontchannel.go), shown on the last page of the logout; Notified are
	// their clients' names. FramesShown is set once a page showed them.
	Frames      []logoutFrame
	Notified    []string
	FramesShown bool
	Initiator   *sloInitiator // SP-initiated logout; nil when started at the IdP
	Final       string        // where to go when done (OIDC post_logout_redirect_uri)
	Refused     string        // why the browser is not sent back (logoutRefused); shown last
}

type sloInitiator struct {
	EntityID, RequestID, RelayState string
}

func (s *Server) addSAMLParticipant(sess *Session, p SAMLParticipant) {
	s.sessions.update(sess.ID, func(x *Session) {
		x.SAMLParts = slices.DeleteFunc(x.SAMLParts, func(e SAMLParticipant) bool { return e.EntityID == p.EntityID })
		x.SAMLParts = append(x.SAMLParts, p)
	})
}

// handleLogout signs the user out of the IdP (and, via SLO, of every SAML SP
// in the session). It also serves as the OIDC end_session_endpoint.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	final := ""
	postLogout := r.Form.Get("post_logout_redirect_uri")
	// A provider's sign-out path, or its own sign-out parameters at the
	// root (Cognito's logout_uri), signs out as that provider does; only
	// IdPify's own sign-out asks first.
	provider := s.onProviderSurface(r)
	if postLogout == "" {
		if to, handled, refusal := s.profileLogoutParams(r.Form); handled {
			if refusal != "" {
				s.logoutRefused(w, r, refusal)
				return
			}
			final, provider = to, true
		}
	}
	if !provider && !s.logoutConfirmed(w, r) {
		return
	}
	if postLogout != "" {
		clientID := r.Form.Get("client_id")
		if hint := r.Form.Get("id_token_hint"); hint != "" {
			if _, claims, err := s.verifyIDTokenHint(hint); err == nil && claims["iss"] == s.oidcIssuer {
				if aud, ok := claims["aud"].(string); ok && clientID == "" {
					clientID = aud
				}
			}
		}
		c, err := s.store.Client(clientID)
		if err != nil || !(slices.Contains(c.PostLogoutRedirectURIs, postLogout) ||
			s.prof.logoutToRedirectURIs && slices.Contains(c.RedirectURIs, postLogout)) {
			s.logoutRefused(w, r, "You were signed out, but post_logout_redirect_uri is not registered for this client, so you were not sent back.")
			return
		}
		u, _ := url.Parse(postLogout)
		q := u.Query()
		if st := r.Form.Get("state"); st != "" {
			q.Set("state", st)
		}
		u.RawQuery = q.Encode()
		final = u.String()
	}
	s.logoutTo(w, r, final)
}

// logoutConfirmed decides whether IdPify's own sign-out may end the
// browser's session now: there is none to end, the request is a POST with
// the session's CSRF token (the confirmation page, the sidebar's button),
// or it carries a valid ID token of that session (id_token_hint with its
// sid). Otherwise it shows the confirmation page, which posts the request
// back with the token (OpenID Connect RP-Initiated Logout 1.0 section 2),
// and reports false.
func (s *Server) logoutConfirmed(w http.ResponseWriter, r *http.Request) bool {
	id, _ := s.sessionToEnd(r)
	a, ok := s.liveAccount(id)
	if id == "" || !ok {
		return true
	}
	sess := a.sess
	if r.Method == http.MethodPost && s.checkCSRF(r, sess) {
		return true
	}
	if hint := r.Form.Get("id_token_hint"); hint != "" {
		if _, claims, err := s.verifyIDTokenHint(hint); err == nil && claims["iss"] == s.oidcIssuer {
			if sid, _ := claims["sid"].(string); sid != "" && sid == sess.Handle {
				return true
			}
		}
	}
	s.render(w, http.StatusOK, "logout_confirm", page{Title: "Sign out", CSRF: sess.CSRF, D: map[string]string{
		"Action": r.URL.Path, "ClientID": r.Form.Get("client_id"), "PostLogout": r.Form.Get("post_logout_redirect_uri"),
		"State": r.Form.Get("state"), "IDTokenHint": r.Form.Get("id_token_hint"), "LogoutHint": r.Form.Get("logout_hint"),
	}})
	return false
}

// logoutTo is the core every logout endpoint shares once it has settled
// where the browser goes: it ends the browser's session, notifies the
// back- and front-channel clients, continues SAML Single Logout, and then
// redirects to final ("" for IdPify's signed-out page).
func (s *Server) logoutTo(w http.ResponseWriter, r *http.Request, final string) {
	id, named := s.sessionToEnd(r)
	if !named && s.signOutPickerShown(w, r, final) {
		return
	}
	s.logoutSession(w, r, final, id)
}

// logoutSession is logoutTo for the browser's session id.
func (s *Server) logoutSession(w http.ResponseWriter, r *http.Request, final, id string) {
	sess := s.endSessionID(w, r, id)
	st := &logoutState{ID: store.RandomToken(24), Final: final}
	st.Done, st.Failed = s.notifyLogout(r.Context(), sess)
	st.setFrames(s.frontchannelFrames(sess))
	if sess != nil {
		st.Remaining, st.SessionIndex = sess.SAMLParts, sess.SAMLIndex
	}
	s.continueLogout(w, r, st)
}

// logoutRefused ends the session and says why the browser is not sent
// back to the app: the sign-out address is not one the client registered.
// The session's SAML service providers are told as in any other sign-out
// (continueLogout), and the refusal is the last page.
func (s *Server) logoutRefused(w http.ResponseWriter, r *http.Request, msg string) {
	sess := s.endSession(w, r)
	st := &logoutState{ID: store.RandomToken(24), Refused: msg}
	st.Done, st.Failed = s.notifyLogout(r.Context(), sess)
	st.setFrames(s.frontchannelFrames(sess))
	if sess != nil {
		st.Remaining, st.SessionIndex = sess.SAMLParts, sess.SAMLIndex
	}
	s.continueLogout(w, r, st)
}

// handleLogoutContinue finishes a logout after the page that showed its
// front-channel frames: the redirect or SAML answer it held back. A state
// works once, and only after its frames were shown.
func (s *Server) handleLogoutContinue(w http.ResponseWriter, r *http.Request) {
	st, ok := s.logouts.takeIf(r.URL.Query().Get("state"), func(st *logoutState) bool { return st.FramesShown })
	if !ok {
		s.renderError(w, r, http.StatusBadRequest, "Sign-out link not valid",
			"This sign-out already finished or expired, so there is nothing to continue. Sign in again to start a new session.")
		return
	}
	s.continueLogout(w, r, st)
}

// endSession deletes the browser's session and cookies, returning it.
func (s *Server) endSession(w http.ResponseWriter, r *http.Request) *Session {
	id, _ := s.sessionToEnd(r)
	return s.endSessionID(w, r, id)
}

// endSessionID ends the browser's session id (one of its accounts).
func (s *Server) endSessionID(w http.ResponseWriter, r *http.Request, id string) *Session {
	var sess *Session
	if id != "" {
		sess, _ = s.sessions.take(id)
	}
	s.afterEnd(w, r, id, sess)
	s.setCookie(w, flowCookie, "", -1)
	return sess
}

// handleSAMLSLO receives LogoutRequests (SP-initiated logout) and
// LogoutResponses (answers to our LogoutRequests) on either binding.
func (s *Server) handleSAMLSLO(w http.ResponseWriter, r *http.Request) {
	var get func(string) string
	switch r.Method {
	case http.MethodGet:
		q := r.URL.Query()
		get = q.Get
	case http.MethodPost:
		get = r.PostFormValue
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	decode := saml.DecodePOST
	if r.Method == http.MethodGet {
		decode = saml.DecodeRedirect
	}
	relay := get("RelayState")

	if v := get("SAMLResponse"); v != "" {
		data, err := decode(v)
		if err != nil {
			s.renderError(w, r, 400, "Invalid logout response", err.Error())
			return
		}
		resp, err := saml.ParseLogoutResponse(data)
		if err != nil {
			s.renderError(w, r, 400, "Invalid logout response", err.Error())
			return
		}
		st, ok := s.logouts.get(relay)
		if !ok || st.FramesShown { // done with the providers; waiting for /logout/continue
			s.render(w, 200, "logged_out", page{Title: "Signed out"})
			return
		}
		verify := func(cert *x509.Certificate) (bool, error) {
			if r.Method == http.MethodGet {
				return saml.VerifyRedirectSignature(r.URL.RawQuery, cert)
			}
			return xmlSigned(saml.VerifyXMLSignature(data, cert))
		}
		if err := s.checkLogoutAnswer(resp, st.Pending, st.PendingSP, verify); err == nil {
			st.Done = append(st.Done, st.PendingSP)
		} else {
			st.Failed = append(st.Failed, st.PendingSP)
			s.log.InfoContext(r.Context(), "SLO: SP did not confirm logout", "sp", st.PendingSP, "err", err)
		}
		st.Pending, st.PendingSP = "", ""
		s.continueLogout(w, r, st)
		return
	}

	data, err := decode(get("SAMLRequest"))
	if err != nil {
		s.renderError(w, r, 400, "Invalid logout request", err.Error())
		return
	}
	if !s.relayStateOK(w, r, relay, "Invalid logout request") {
		return
	}
	req, err := saml.ParseLogoutRequest(data)
	if err != nil {
		s.renderError(w, r, 400, "Invalid logout request", err.Error())
		return
	}
	sp, err := s.store.SP(req.Issuer)
	if err != nil {
		s.renderError(w, r, 400, "Unknown service provider", "No service provider with entity ID "+req.Issuer+" is registered.")
		return
	}
	cert, err := saml.ParseCertificate(sp.Certificate)
	if err != nil {
		s.renderError(w, r, 500, "SP certificate invalid", err.Error())
		return
	}
	if r.Method == http.MethodGet {
		signed, err := saml.VerifyRedirectSignature(r.URL.RawQuery, cert)
		if err != nil {
			s.renderError(w, r, 400, "Logout request signature invalid", err.Error())
			return
		}
		if !signed && sp.RequireSignedRequests {
			s.renderError(w, r, 400, "Unsigned logout request", "This service provider is configured to require signed requests.")
			return
		}
	} else if ok := s.checkPOSTSignature(w, r, data, cert, sp, "LogoutRequest"); !ok {
		return
	}
	if msg := s.decryptNameID(req, sp); msg != "" {
		s.renderError(w, r, 400, "Invalid logout request", msg)
		return
	}

	// Find the session: by SessionIndex (works without cookies, e.g. a
	// cross-site POST), otherwise the browser's session cookie. Either way
	// the NameID must match what this SP was given.
	matches := func(x *Session) bool {
		for _, p := range x.SAMLParts {
			if p.EntityID == sp.EntityID && p.NameID == req.NameID.Value {
				return true
			}
		}
		return false
	}
	var sess *Session
	if len(req.SessionIndexes) > 0 {
		var key string
		s.sessions.each(func(k string, x *Session) {
			if slices.Contains(req.SessionIndexes, x.SAMLIndex) && matches(x) {
				key = k
			}
		})
		if key != "" {
			sess, _ = s.sessions.take(key)
		}
	} else if c, err := r.Cookie(sessionCookie); err == nil {
		if x, ok := s.sessions.get(c.Value); ok && matches(x) {
			sess, _ = s.sessions.take(c.Value)
		}
	}
	if c, err := r.Cookie(sessionCookie); err == nil && sess != nil && c.Value == sess.ID {
		s.setCookie(w, sessionCookie, "", -1)
	}
	st := &logoutState{ID: store.RandomToken(24),
		Initiator: &sloInitiator{EntityID: sp.EntityID, RequestID: req.ID, RelayState: relay}}
	if sess != nil {
		st.SessionIndex = sess.SAMLIndex
		for _, p := range sess.SAMLParts {
			if p.EntityID != sp.EntityID {
				st.Remaining = append(st.Remaining, p)
			}
		}
		st.Done = append(st.Done, sp.EntityID)
		done, failed := s.notifyLogout(r.Context(), sess)
		st.Done, st.Failed = append(st.Done, done...), append(st.Failed, failed...)
		st.setFrames(s.frontchannelFrames(sess))
		s.log.InfoContext(r.Context(), "SLO: session ended by SP", "sp", sp.EntityID, "others", len(st.Remaining))
	} else {
		s.log.InfoContext(r.Context(), "SLO: no matching session (already signed out)", "sp", sp.EntityID)
	}
	s.continueLogout(w, r, st)
}

// decryptNameID turns a LogoutRequest's EncryptedID, encrypted to the IdP's
// certificate, into its NameID: with the current key, or a previous one
// after a rotation. Call it after the signature check. It returns "" on
// success (or without an EncryptedID), otherwise the message for the
// sender; every decryption failure gets the same one, and the reason goes
// to the log only.
func (s *Server) decryptNameID(req *saml.LogoutRequest, sp *store.ServiceProvider) string {
	if !req.HasEncryptedID() {
		return ""
	}
	keys := s.keys()
	priv := []*rsa.PrivateKey{keys.current.key}
	for _, p := range keys.previous {
		priv = append(priv, p.key)
	}
	err := req.DecryptNameID(priv...)
	if err == nil {
		return ""
	}
	var de *saml.DecryptError
	if errors.As(err, &de) {
		s.log.Info("SLO: EncryptedID could not be decrypted", "sp", sp.EntityID, "reason", errors.Unwrap(err))
		return err.Error() + ". It must be encrypted to the IdP's certificate and hold one saml:NameID; the IdP's log has the reason."
	}
	s.log.Info("SLO: EncryptedID refused", "sp", sp.EntityID, "err", err)
	return err.Error()
}

// checkLogoutAnswer checks that resp confirms the LogoutRequest pendingID
// sent to the provider spID, on any binding: InResponseTo, the provider as
// issuer and status Success. verify checks the answer's signature with the
// provider's certificate and reports whether it had one; a signature that is
// present must verify, and an unsigned answer counts only when the provider
// is not set to require signed requests.
func (s *Server) checkLogoutAnswer(resp *saml.LogoutResponse, pendingID, spID string, verify func(*x509.Certificate) (bool, error)) error {
	if resp.InResponseTo != pendingID || resp.Issuer != spID || resp.Status.Code.Value != saml.StatusSuccess {
		return fmt.Errorf("LogoutResponse InResponseTo %q, issuer %q, status %q", resp.InResponseTo, resp.Issuer, resp.Status.Code.Value)
	}
	sp, err := s.store.SP(spID)
	if err != nil {
		return nil // removed meanwhile: nothing to check the signature with
	}
	cert, _ := saml.ParseCertificate(sp.Certificate)
	signed, err := verify(cert)
	switch {
	case err != nil:
		return fmt.Errorf("signature invalid: %w", err)
	case !signed && sp.RequireSignedRequests:
		return errors.New("unsigned, and the provider is set to require signed requests")
	}
	return nil
}

// xmlSigned turns an XML signature check's result into (signed, err): no
// signature is not an error.
func xmlSigned(err error) (bool, error) {
	if errors.Is(err, saml.ErrNotSigned) {
		return false, nil
	}
	return true, err
}

// continueLogout sends the next LogoutRequest, or finishes.
func (s *Server) continueLogout(w http.ResponseWriter, r *http.Request, st *logoutState) {
	for len(st.Remaining) > 0 {
		p := st.Remaining[0]
		st.Remaining = st.Remaining[1:]
		sp, err := s.store.SP(p.EntityID)
		if err != nil {
			continue
		}
		if sp.SLOSOAPURL != "" {
			// Told directly, server to server; the browser stays here.
			if s.soapLogout(r.Context(), sp, p, st.SessionIndex) {
				st.Done = append(st.Done, sp.EntityID)
			} else {
				st.Failed = append(st.Failed, sp.EntityID)
			}
			continue
		}
		if sp.SLOURL == "" {
			continue // SP doesn't support SLO; nothing to tell it
		}
		msg, err := s.logoutRequestTo(sp, p, st.SessionIndex, sp.SLOURL)
		if err != nil {
			// Without a usable certificate the provider can't be told;
			// report it as not confirmed and go on with the others.
			s.log.InfoContext(r.Context(), "SLO: can't build the LogoutRequest", "sp", sp.EntityID, "err", err)
			st.Failed = append(st.Failed, sp.EntityID)
			continue
		}
		st.Pending, st.PendingSP = msg.Attr("ID"), sp.EntityID
		s.logouts.put(st.ID, st, 10*time.Minute)
		s.event(r.Context(), evSAMLLogout, "", sp.EntityID, map[string]any{"binding": cmp.Or(sp.SLOBinding, "redirect")})
		if err := s.sendSAMLMessage(w, r, sp, "SAMLRequest", msg, st.ID); err != nil {
			s.renderError(w, r, 500, "Logout failed", err.Error())
		}
		return
	}
	// The final answer: to the SAML provider that started the logout, a
	// redirect to the post-logout URI, or the signed-out page. The first
	// two take the browser away, so front-channel frames get a page of
	// their own first, which comes back through /logout/continue.
	var initiator *store.ServiceProvider
	if in := st.Initiator; in != nil {
		if sp, err := s.store.SP(in.EntityID); err == nil && sp.SLOURL != "" {
			initiator = sp
		}
	}
	if (initiator != nil || st.Final != "") && len(st.Frames) > 0 && !st.FramesShown {
		st.FramesShown = true
		s.logouts.put(st.ID, st, 10*time.Minute)
		s.render(w, 200, "logout_frames", page{Title: "Signing you out", D: st, Frames: st.Frames})
		return
	}
	s.logouts.del(st.ID)

	if in := st.Initiator; in != nil {
		if sp := initiator; sp != nil {
			second := ""
			if len(st.Failed) > 0 {
				second = saml.StatusPartialLogout
			}
			msg := saml.BuildLogoutResponse(s.samlIssuer, sp.SLOURL, in.RequestID, saml.StatusSuccess, second, s.now())
			if err := s.sendSAMLMessage(w, r, sp, "SAMLResponse", msg, in.RelayState); err != nil {
				s.renderError(w, r, 500, "Logout failed", err.Error())
			}
			return
		}
	}
	if st.Final != "" {
		http.Redirect(w, r, st.Final, http.StatusSeeOther)
		return
	}
	if st.Refused != "" {
		s.render(w, http.StatusBadRequest, "error", page{Title: "Signed out", Error: st.Refused,
			D:      map[string]string{"Link": "/login", "LinkText": "Sign in again"},
			Frames: st.Frames})
		return
	}
	s.render(w, 200, "logged_out", page{Title: "Signed out", D: st, Frames: st.Frames})
}

// setFrames records the front-channel frames of the ended session.
func (st *logoutState) setFrames(frames []logoutFrame) {
	st.Frames, st.Notified = frames, frameNames(frames)
}

// sendSAMLMessage delivers a signed message to an SP's SLO endpoint using its
// configured binding.
func (s *Server) sendSAMLMessage(w http.ResponseWriter, r *http.Request, sp *store.ServiceProvider, param string, msg *saml.Node, relay string) error {
	keys := s.keys()
	if sp.SLOBinding == "post" {
		if err := saml.Sign(msg, keys.current.key, keys.current.certDER); err != nil {
			return err
		}
		s.postMessage(w, sp.SLOURL, param, msg.Canonical(), relay)
		return nil
	}
	u, err := saml.RedirectURL(sp.SLOURL, param, msg.Canonical(), relay, keys.current.key)
	if err != nil {
		return err
	}
	http.Redirect(w, r, u, http.StatusSeeOther)
	return nil
}
