package server

import (
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mortenskou/idpify/internal/store"
	"github.com/mortenskou/idpify/internal/totp"
	"github.com/mortenskou/idpify/internal/webauthn"
)

var flashMessages = map[string]string{
	"password":            "Password changed.",
	"totp-on":             "Authenticator app enabled.",
	"totp-off":            "Authenticator app removed.",
	"passkey-added":       "Passkey added.",
	"passkey-removed":     "Passkey removed.",
	"saved":               "Saved.",
	"outage-added":        "Outage added. It is in effect now.",
	"unlocked":            "Account unlocked. The user can sign in with their password again.",
	"rate-limit-added":    "Rate limit added. It is in effect now.",
	"rate-limit-removed":  "Rate limit removed.",
	"rate-limits-removed": "All rate limits removed.",
	"outage-ended":        "Outage ended.",
	"outages-ended":       "All outages ended.",
	"snapshot-saved":      "Snapshot saved.",
	"snapshot-uploaded":   "Snapshot uploaded. Restore it to make it the current state.",
	"snapshot-restored":   "Snapshot restored.",
	"snapshot-deleted":    "Snapshot deleted.",
	"created":             "Created.",
	"deleted":             "Deleted.",
	"mfa-reset":           "Two-step verification reset. The user will be asked to enroll again if MFA is required.",
	"rotated":             "Client secret rotated.",
	"revoked":             "Session revoked.",
	"consent-removed":     "Access removed. The app will ask again next time.",
	"key-rotated":         "Signing key rotated. Both keys are published until you retire the previous one.",
	"key-retired":         "Previous signing key retired. Tokens signed with it are no longer accepted.",
}

// warningMessages are shown as warnings rather than as success messages.
var warningMessages = map[string]string{
	"revoked-unconfirmed":       "Session revoked, but an app did not confirm the back-channel logout. The log says why.",
	"saved-provisioning-failed": "Saved, but a provisioning request failed. The change stands in IdPify; the target's log says what the app answered.",
	"saved-provisioning-held":   "Saved. A provisioning target is in quarantine, so the change waits for its next retry. Provision now on the target's page sends it at once.",
	"target-off":                "This target is switched off, so nothing was sent. Turn on Enabled and save the target first.",
	"no-user":                   "There is no user with that username, so nothing was sent. Check the spelling on the Users page.",
}

func flash(r *http.Request) string {
	if m := createdMessage(r.URL.Query()); m != "" {
		return m
	}
	return flashMessages[r.URL.Query().Get("msg")]
}

func warning(r *http.Request) string { return warningMessages[r.URL.Query().Get("msg")] }

func redirectMsg(w http.ResponseWriter, r *http.Request, path, msg string) {
	http.Redirect(w, r, path+"?msg="+url.QueryEscape(msg), http.StatusSeeOther)
}

type accountData struct {
	Sessions   []*Session
	Apps       []appConsent
	Secret     string
	OTPAuthURI template.URL
	TestCode   string
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	s.renderAccount(w, 200, sess, u, flash(r), "")
}

func (s *Server) renderAccount(w http.ResponseWriter, status int, sess *Session, u *store.User, fl, errMsg string) {
	var mine []*Session
	s.sessions.each(func(_ string, x *Session) {
		if x.UserID == u.ID {
			mine = append(mine, x)
		}
	})
	s.render(w, status, "account", page{Title: "Your account", Section: "account", User: u, Session: sess,
		Flash: fl, Error: errMsg, D: accountData{Sessions: mine, Apps: s.appConsents(u)}})
}

// appConsent is one app the user agreed to, for the account page.
type appConsent struct {
	ClientID, Name string
	Scopes         []string
	GrantedAt      time.Time
}

func (s *Server) appConsents(u *store.User) []appConsent {
	out := make([]appConsent, 0, len(u.Consents))
	for id, c := range u.Consents {
		name := id
		if cl, err := s.store.Client(id); err == nil {
			name = displayName(cl.Name, cl.ID)
		}
		out = append(out, appConsent{ClientID: id, Name: name, Scopes: c.Scopes, GrantedAt: c.GrantedAt})
	}
	slices.SortFunc(out, func(a, b appConsent) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// handleAccountConsentDelete withdraws the user's consent to one app and
// ends what the app holds for the user from it (revokeAppGrants), so it has
// to ask again before it gets anything more.
func (s *Server) handleAccountConsentDelete(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	id := r.PostFormValue("client_id")
	_, err := s.store.UpdateUser(u.ID, func(x *store.User) error {
		if _, ok := x.Consents[id]; !ok {
			return store.ErrNotFound
		}
		delete(x.Consents, id)
		return nil
	})
	if err != nil {
		s.storeError(w, r, err, "You have not given that app access.")
		return
	}
	s.revokeAppGrants(u.ID, id)
	redirectMsg(w, r, "/account", "consent-removed")
}

// revokeAppGrants ends what a client holds for a user: its refresh tokens
// and opaque access tokens are deleted, its unredeemed authorization codes
// too, and its device codes and CIBA requests the user approved but the
// client has not yet redeemed are denied. Requests still waiting for the
// user's answer stay: answering them asks for consent again. It holds
// issuing, so a token request or authorization response in flight
// finishes before it or sees what it did.
func (s *Server) revokeAppGrants(userID, clientID string) {
	s.issuing.Lock()
	defer s.issuing.Unlock()
	s.endAppLocked(userID, clientID)
}

// revokeClientGrants ends everything a deleted client holds for every
// user, as revokeAppGrants does for one user, so a client created again
// with the same ID gets nothing from the old one's grants.
func (s *Server) revokeClientGrants(clientID string) {
	s.issuing.Lock()
	defer s.issuing.Unlock()
	s.endAppLocked("", clientID)
}

// endAppLocked deletes the refresh tokens and opaque access tokens of the
// client for the user (every user with userID "") and ends the approved
// requests (endApprovedLocked). The caller holds issuing for writing.
func (s *Server) endAppLocked(userID, clientID string) {
	of := func(uid, cid string) bool { return cid == clientID && (userID == "" || uid == userID) }
	var toks, ats []string
	s.refresh.each(func(k string, g *refreshGrant) {
		if of(g.UserID, g.ClientID) {
			toks = append(toks, k)
		}
	})
	s.opaque.each(func(k string, g *opaqueGrant) {
		if of(g.UserID, g.ClientID) {
			ats = append(ats, k)
		}
	})
	for _, k := range toks {
		s.refresh.del(k)
	}
	for _, k := range ats {
		s.opaque.del(k)
	}
	s.endApprovedLocked(userID, clientID)
}

// endApprovedLocked deletes the user's unredeemed authorization codes and
// denies the device codes and CIBA requests the user approved that have
// not been redeemed, for one client or, with clientID "", every client;
// with userID "", those of every user of the client. The caller holds
// issuing for writing.
func (s *Server) endApprovedLocked(userID, clientID string) {
	of := func(uid, cid string) bool {
		return (userID == "" || uid == userID) && (clientID == "" || cid == clientID) && (userID != "" || clientID != "")
	}
	var codes, devices, cibas []string
	s.codes.each(func(k string, g *codeGrant) {
		if of(g.UserID, g.ClientID) {
			codes = append(codes, k)
		}
	})
	s.devices.each(func(k string, g *deviceGrant) {
		if of(g.UserID, g.ClientID) && g.Status == deviceApproved {
			devices = append(devices, k)
		}
	})
	s.ciba.each(func(k string, x *cibaRequest) {
		if of(x.UserID, x.ClientID) && x.Status == cibaApproved {
			cibas = append(cibas, k)
		}
	})
	for _, k := range codes {
		s.codes.del(k)
	}
	for _, k := range devices {
		s.devices.update(k, func(g *deviceGrant) {
			if g.Status == deviceApproved {
				g.Status = deviceDenied
			}
		})
	}
	for _, k := range cibas {
		s.ciba.update(k, func(x *cibaRequest) {
			if x.Status == cibaApproved {
				x.Status = cibaDenied
			}
		})
	}
}

func (s *Server) handleAccountPassword(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	if u.Managed {
		s.renderAccount(w, 400, sess, u, "", "The admin password is managed in the config file.")
		return
	}
	cur, nw, confirm := r.PostFormValue("current"), r.PostFormValue("new"), r.PostFormValue("confirm")
	// The current password goes through the same check as every other
	// password: it counts toward the lockout and is refused while locked.
	if u.PasswordHash != "" {
		if ok, locked := s.checkPassword(u, cur); !ok {
			msg := "Current password is incorrect."
			if t := s.lockedPageText(locked); locked > 0 && t != "" {
				msg = t
			}
			s.renderAccount(w, 400, sess, u, "", msg)
			return
		}
	}
	if len(nw) < 8 {
		s.renderAccount(w, 400, sess, u, "", "New password must be at least 8 characters.")
		return
	}
	if nw != confirm {
		s.renderAccount(w, 400, sess, u, "", "The new passwords don't match.")
		return
	}
	hash, err := s.hashPassword(nw)
	if err == nil {
		_, err = s.store.UpdateUser(u.ID, func(x *store.User) error { x.PasswordHash = hash; return nil })
	}
	if err != nil {
		s.renderAccount(w, 500, sess, u, "", err.Error())
		return
	}
	s.revokeOnPasswordChange(u.ID, true)
	s.endPasswordSessions(r.Context(), u.ID, sess.ID)
	redirectMsg(w, r, "/account", "password")
}

// needsFactorStepUp reports whether the session must add a second factor
// before it may change the user's second factors: the user has one, and
// the session was signed in without two. Without that, a password alone
// (from an app whose MFA policy is none) could replace the factor that
// protects the account, as Entra and Okta also prevent.
func needsFactorStepUp(sess *Session, u *store.User) bool {
	return !hasMFA(sess.AMR) && (u.TOTPEnabled || len(u.Passkeys) > 0)
}

// factorStepUp sends a session that needsFactorStepUp through the step-up,
// which returns to returnTo, and reports whether it did.
func (s *Server) factorStepUp(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User, returnTo string) bool {
	if !needsFactorStepUp(sess, u) {
		return false
	}
	s.startFlow(w, r, nil, returnTo, sess)
	return true
}

// factorStepUpJSON is factorStepUp for the passkey endpoints, which are
// called with fetch: the answer is 403 with the page to go to.
func (s *Server) factorStepUpJSON(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) bool {
	if !needsFactorStepUp(sess, u) {
		return false
	}
	writeJSON(w, http.StatusForbidden, map[string]string{
		"error":    "Verify it's you with your second factor before you change your sign-in methods.",
		"redirect": s.newFlow(w, r, nil, "/account", sess),
	})
	return true
}

func (s *Server) handleAccountTOTPPage(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	if s.factorStepUp(w, r, sess, u, "/account/totp") {
		return
	}
	secret := sess.PendingTOTP
	if secret == "" {
		secret = totp.NewSecret()
		s.sessions.update(sess.ID, func(x *Session) { x.PendingTOTP = secret })
	}
	s.renderTOTPSetup(w, 200, sess, u, secret, "")
}

func (s *Server) renderTOTPSetup(w http.ResponseWriter, status int, sess *Session, u *store.User, secret, errMsg string) {
	d := accountData{Secret: secret, OTPAuthURI: otpURL(s.cfg.WebAuthn.RPName, u.Username, secret)}
	if s.cfg.TestMode.ShowTOTPCodes {
		d.TestCode, _ = totp.Code(secret, s.now())
	}
	s.render(w, status, "totp_setup", page{Title: "Set up authenticator app", Section: "account", User: u, Session: sess, Error: errMsg, D: d})
}

func (s *Server) handleAccountTOTPConfirm(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	if s.factorStepUp(w, r, sess, u, "/account/totp") {
		return
	}
	secret := sess.PendingTOTP
	if secret == "" {
		http.Redirect(w, r, "/account/totp", http.StatusSeeOther)
		return
	}
	step, ok := s.checkTOTP(u, secret, r.PostFormValue("code"))
	if !ok {
		s.renderTOTPSetup(w, 400, sess, u, secret, "That code is not valid. Check the time on your device and try again.")
		return
	}
	if _, err := s.store.UpdateUser(u.ID, func(x *store.User) error {
		x.TOTPSecret, x.TOTPEnabled, x.TOTPLastStep, x.TOTPEnrolledAt = secret, true, step, s.now().UTC()
		return nil
	}); err != nil {
		s.renderTOTPSetup(w, 500, sess, u, secret, err.Error())
		return
	}
	// The valid code used the new factor, as at enrollment during sign-in,
	// so the session now has it.
	s.sessions.update(sess.ID, func(x *Session) { x.PendingTOTP, x.AMR = "", withMFA(append(x.AMR, "otp")) })
	redirectMsg(w, r, "/account", "totp-on")
}

func (s *Server) handleAccountTOTPDisable(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	if s.factorStepUp(w, r, sess, u, "/account") {
		return
	}
	if _, err := s.store.UpdateUser(u.ID, func(x *store.User) error {
		x.TOTPSecret, x.TOTPEnabled, x.TOTPLastStep, x.TOTPEnrolledAt = "", false, 0, time.Time{}
		return nil
	}); err != nil {
		s.storeError(w, r, err, "No such user.")
		return
	}
	redirectMsg(w, r, "/account", "totp-off")
}

func (s *Server) handleAccountPasskeyBegin(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	if s.factorStepUpJSON(w, r, sess, u) {
		return
	}
	chal := webauthn.NewChallenge()
	s.sessions.update(sess.ID, func(x *Session) { x.RegChallenge = chal })
	writeJSON(w, 200, s.creationOptions(chal, u))
}

func (s *Server) handleAccountPasskeyFinish(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	if s.factorStepUpJSON(w, r, sess, u) {
		return
	}
	var req struct {
		Credential webauthn.RegistrationResponse `json:"credential"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	chal := sess.RegChallenge
	s.sessions.update(sess.ID, func(x *Session) { x.RegChallenge = nil })
	if chal == nil {
		writeJSON(w, 400, map[string]string{"error": "No registration in progress. Try again."})
		return
	}
	cred, err := s.registerPasskey(chal, u, &req.Credential)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	// The registration used the new passkey, as at enrollment during
	// sign-in, so the session now has it.
	s.sessions.update(sess.ID, func(x *Session) {
		amr := append(x.AMR, "hwk")
		if cred.UserVerified {
			amr = append(amr, "user")
		}
		x.AMR = withMFA(amr)
	})
	writeJSON(w, 200, map[string]string{"redirect": "/account?msg=passkey-added"})
}

func (s *Server) handleAccountPasskeyDelete(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	if s.factorStepUp(w, r, sess, u, "/account") {
		return
	}
	// Only the user's own passkeys are looked at, so an ID that belongs to
	// someone else gets the same answer as one that no one has.
	if err := s.removePasskey(u.ID, r.PathValue("id")); err != nil {
		s.storeError(w, r, err, "No such passkey.")
		return
	}
	redirectMsg(w, r, "/account", "passkey-removed")
}

// removePasskey removes one passkey from a user. It returns store.ErrNotFound
// when the user does not exist or has no passkey with that ID, in which case
// nothing is changed.
func (s *Server) removePasskey(userID, passkeyID string) error {
	_, err := s.store.UpdateUser(userID, func(x *store.User) error {
		out := make([]store.Passkey, 0, len(x.Passkeys))
		for _, p := range x.Passkeys {
			if p.ID != passkeyID {
				out = append(out, p)
			}
		}
		if len(out) == len(x.Passkeys) {
			return store.ErrNotFound
		}
		x.Passkeys = out
		return nil
	})
	return err
}

// storeError answers a store change that did not happen: 404 when the thing
// to change does not exist, 500 when the change could not be saved. Either
// way nothing was changed, so the caller must not report success.
func (s *Server) storeError(w http.ResponseWriter, r *http.Request, err error, notFound string) {
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Not found", notFound)
		return
	}
	s.log.ErrorContext(r.Context(), "store change failed", "path", r.URL.Path, "err", err)
	s.renderError(w, r, http.StatusInternalServerError, "Could not save", err.Error())
}
