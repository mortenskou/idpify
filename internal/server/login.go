package server

import (
	"cmp"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/mortenskou/idpify/internal/store"
	"github.com/mortenskou/idpify/internal/totp"
	"github.com/mortenskou/idpify/internal/webauthn"
)

// Flow is an in-progress login. It walks: first factor -> (second factor |
// enrollment) -> complete, and then returns to ReturnTo.
type Flow struct {
	ID         string
	PendingID  string
	ReturnTo   string
	AppName    string
	LoginHint  string
	RequireMFA bool
	Policy     string
	UserID     string
	AMR        []string
	AuthTime   time.Time
	Challenge  []byte
	EnrollTOTP string
	// StepUpHandle is the handle (sid) of the session a step-up attempt
	// adds a factor to; the attempt lives only while that session does.
	StepUpHandle string
}

// Pending is an authorization request (OIDC or SAML) waiting for login.
// withCurrentMFA is a copy of p with the MFA policy its application has
// now: a request that waited for sign-in while the client or service
// provider was set to require MFA gets the requirement (validateAuthorization
// and /saml/sso copied the policy of their time). A requirement the
// request already had stays, so lowering a policy never drops one.
func (s *Server) withCurrentMFA(p *Pending) *Pending {
	var mfa string
	switch p.Kind {
	case "saml":
		sp, err := s.store.SP(p.SPEntityID)
		if err != nil {
			return p
		}
		mfa = sp.MFA
	default:
		c, err := s.store.Client(p.ClientID)
		if err != nil {
			return p
		}
		mfa = c.MFA
	}
	cp := *p
	cp.Policy = mfa
	cp.RequireMFA = p.RequireMFA || mfa == store.MFARequired
	return &cp
}

type Pending struct {
	ID         string
	Kind       string // "oidc" | "saml" | "device" | "ciba"
	AppName    string
	RequireMFA bool
	Policy     string
	LoginHint  string
	// FreshSession is set to the session created by the login flow for this
	// request, so prompt=login / ForceAuthn don't loop after re-auth.
	FreshSession string
	// Picked: the browser picked its account for this request on the
	// account picker (accounts.go); PickToken is the token the picker page
	// was shown with.
	Picked    bool
	PickToken string
	// HD is Google's hd: the chooser lists only accounts of that hosted
	// domain ("*": any).
	HD string
	// ConsentSession is the session the consent page for this request was
	// shown to; only that session can answer it.
	ConsentSession string

	// Device flow: the device code the user is answering.
	DeviceCode string
	// CIBA: the handle of the request the user is reviewing.
	CIBAID string

	// OIDC (ClientID and Scope also for the device flow)
	ClientID, RedirectURI, Scope, State, Nonce string
	RedirectURIProvided                        bool
	CodeChallenge, CodeChallengeMethod         string
	ResponseMode, Prompt                       string
	ResponseType                               responseType
	// WebOrigin is the target origin of a web-message response (the
	// redirect URI's origin); "" in every other response mode.
	WebOrigin string
	// JARM: the response goes out as a signed JWT in one parameter,
	// response, carried in ResponseMode (query, fragment or form_post).
	JARM bool
	// Provider says the request came to an emulated provider's path: its
	// ID tokens are not encrypted (tokenOpts.provider).
	Provider bool
	// Loopback is the redirect URI rule of the path the request came in
	// at, used again before the answer is sent (redirectRegistered).
	Loopback  loopbackRule
	MaxAge    int
	HasMaxAge bool
	// DPoPJKT binds the code to a DPoP key (dpop_jkt): the thumbprint of
	// the key whose proof must come with the code.
	DPoPJKT string
	// Audience is the API an audience parameter named (or a profile's
	// default audience), Org the organization asked for; "" for none.
	Audience, Org string
	// Offline records access_type=offline under a profile that reads it
	// (Google), for the code.
	Offline bool
	// Claims is the claims request parameter as received (JSON), "" for
	// none; narrowed to what the user agreed to on a consent page.
	Claims string
	// AppleFirst marks the user's first authorization of the client under
	// the Apple profile (the user field, real_user_status); EmailChoice is
	// the user's answer on its email page ("share" or "hide").
	AppleFirst  bool
	EmailChoice string
	// UserFlow is the B2C policy (user flow) the request came in at, ""
	// for none.
	UserFlow string

	// SAML
	SPEntityID, ACSURL, RequestID, RelayState, NameIDFormat string
	ForceAuthn, IsPassive                                   bool
}

const flowTTL = 15 * time.Minute

// startFlow begins a login. stepUp carries an existing session whose user
// only needs to add a second factor.
func (s *Server) startFlow(w http.ResponseWriter, r *http.Request, p *Pending, returnTo string, stepUp *Session) {
	http.Redirect(w, r, s.newFlow(w, r, p, returnTo, stepUp), http.StatusSeeOther)
}

// newFlow stores a new flow, sets its cookie and returns the page the
// browser goes to next, for startFlow and for callers that answer in JSON.
func (s *Server) newFlow(w http.ResponseWriter, r *http.Request, p *Pending, returnTo string, stepUp *Session) string {
	f := &Flow{ID: store.RandomToken(24), ReturnTo: safeReturn(returnTo), Policy: store.MFAOptional}
	if p != nil {
		f.PendingID, f.AppName, f.RequireMFA, f.Policy, f.LoginHint = p.ID, p.AppName, p.RequireMFA, p.Policy, p.LoginHint
		switch p.Kind {
		case "saml":
			f.ReturnTo = "/saml/resume?req=" + url.QueryEscape(p.ID)
		case "device":
			f.ReturnTo = "/device/resume?req=" + url.QueryEscape(p.ID)
		case "ciba":
			f.ReturnTo = "/ciba/resume?req=" + url.QueryEscape(p.ID)
		default:
			f.ReturnTo = "/authorize/resume?req=" + url.QueryEscape(p.ID)
		}
	}
	if stepUp != nil {
		f.UserID, f.AMR, f.AuthTime = stepUp.UserID, slices.Clone(stepUp.AMR), stepUp.AuthTime
		f.RequireMFA, f.StepUpHandle = true, stepUp.Handle
	}
	s.flows.put(f.ID, f, flowTTL)
	s.setCookie(w, flowCookie, f.ID, flowTTL)
	if stepUp != nil {
		return s.nextURL(w, r, f) // second factor page, or enrollment if none
	}
	return "/login"
}

// flowFromCookie returns the browser's current flow.
func (s *Server) flowFromCookie(r *http.Request) *Flow {
	c, err := r.Cookie(flowCookie)
	if err != nil {
		return nil
	}
	f, ok := s.flows.get(c.Value)
	if !ok {
		return nil
	}
	return f
}

// flowForPost additionally checks the submitted flow ID (double-submit CSRF).
func (s *Server) flowForPost(r *http.Request, submitted string) *Flow {
	f := s.flowFromCookie(r)
	if f == nil || submitted == "" || submitted != f.ID {
		return nil
	}
	return f
}

type loginData struct {
	FlowID     string
	AppName    string
	Username   string
	User       *store.User
	TOTP       bool
	Passkey    bool
	Password   bool
	TestCode   string
	Secret     string
	OTPAuthURI template.URL
	Required   bool
	StepUp     bool
}

func (s *Server) expired(w http.ResponseWriter, r *http.Request) {
	s.setCookie(w, flowCookie, "", -1)
	s.render(w, http.StatusBadRequest, "error", page{Title: "Login expired",
		Error: "This sign-in attempt expired or was opened in another tab. Go back to the application and start again.",
		D:     map[string]string{"Link": "/login", "LinkText": "Start a new sign-in"}})
}

// ---- first factor ----

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	f := s.flowFromCookie(r)
	if f == nil {
		if sess, _ := s.currentSession(r); sess != nil {
			http.Redirect(w, r, safeReturn(r.URL.Query().Get("return")), http.StatusSeeOther)
			return
		}
		f = &Flow{ID: store.RandomToken(24), ReturnTo: safeReturn(r.URL.Query().Get("return")), Policy: store.MFAOptional}
		s.flows.put(f.ID, f, flowTTL)
		s.setCookie(w, flowCookie, f.ID, flowTTL)
	}
	if f.UserID != "" {
		http.Redirect(w, r, s.nextURL(w, r, f), http.StatusSeeOther)
		return
	}
	s.render(w, 200, "login", page{Title: "Sign in", D: loginData{FlowID: f.ID, AppName: f.AppName, Username: f.LoginHint}})
}

func (s *Server) handleLoginPassword(w http.ResponseWriter, r *http.Request) {
	f := s.flowForPost(r, r.PostFormValue("flow"))
	if f == nil {
		s.expired(w, r)
		return
	}
	username, password := r.PostFormValue("username"), r.PostFormValue("password")
	u, err := s.store.UserByUsername(username)
	if err != nil {
		s.dummyCheck()
	}
	ok, locked := false, time.Duration(0)
	if err == nil {
		ok, locked = s.checkPassword(u, password)
	}
	if !ok || u.Disabled {
		msg := "Incorrect username or password."
		switch {
		case locked > 0:
			if t := s.lockedPageText(locked); t != "" {
				msg = t
			}
			s.log.InfoContext(r.Context(), "login refused: account locked", "username", username)
		case ok && u.Disabled:
			msg = "This account is disabled."
		}
		s.log.InfoContext(r.Context(), "login failed", "username", username)
		// At the second step (the attempt has its user), the page with the
		// attempt's other choices is shown again.
		if fu := s.flowUserFor(f); fu != nil {
			s.renderMFA(w, http.StatusUnauthorized, f, fu, msg)
			return
		}
		s.render(w, http.StatusUnauthorized, "login", page{Title: "Sign in", Error: msg,
			D: loginData{FlowID: f.ID, AppName: f.AppName, Username: username}})
		return
	}
	// An attempt belongs to one account: a factor of another account is
	// refused here, under the attempt's lock, so it cannot join (or race)
	// the factors already proved in it.
	other := false
	s.flows.update(f.ID, func(x *Flow) {
		if x.UserID != "" && x.UserID != u.ID {
			other = true
			return
		}
		x.UserID, x.AuthTime = u.ID, s.now()
		x.AMR = withMFA(append(x.AMR, "pwd"))
	})
	if other {
		s.log.InfoContext(r.Context(), "login refused: attempt belongs to another account", "username", username)
		s.render(w, http.StatusUnauthorized, "login", page{Title: "Sign in", Error: "This sign-in attempt belongs to another account. Cancel it and start again.",
			D: loginData{FlowID: f.ID, AppName: f.AppName, Username: username}})
		return
	}
	http.Redirect(w, r, s.nextURL(w, r, f), http.StatusSeeOther)
}

// flowUserFor returns the enabled user an attempt is bound to, or nil.
func (s *Server) flowUserFor(f *Flow) *store.User {
	x, ok := s.flows.get(f.ID)
	if !ok || x.UserID == "" {
		return nil
	}
	u, err := s.store.User(x.UserID)
	if err != nil || u.Disabled {
		return nil
	}
	return u
}

// withMFA adds "mfa" when two distinct factors were used, or a passkey with
// user verification (possession + inherence/knowledge on the device).
func withMFA(amr []string) []string {
	amr = dedupe(amr)
	n := 0
	for _, f := range []string{"pwd", "otp", "hwk"} {
		if slices.Contains(amr, f) {
			n++
		}
	}
	if n >= 2 || (slices.Contains(amr, "hwk") && slices.Contains(amr, "user")) {
		amr = dedupe(append(amr, "mfa"))
	}
	return amr
}

// secondFactors lists factors the user can still use in this flow.
func secondFactors(u *store.User, amr []string) (totpOK, passkeyOK bool) {
	return u.TOTPEnabled && !slices.Contains(amr, "otp"), len(u.Passkeys) > 0 && !slices.Contains(amr, "hwk")
}

// passwordLeft reports whether the user's password is a factor left to use
// in this flow: a second step after a passkey that did not verify the user.
// It counts against enrollment and is offered at the second step, but never
// makes a second factor necessary (needsSecondFactor leaves it out).
func passwordLeft(u *store.User, amr []string) bool {
	return u.PasswordHash != "" && !slices.Contains(amr, "pwd")
}

// nextURL decides the next step of a flow after a factor succeeded.
func (s *Server) nextURL(w http.ResponseWriter, r *http.Request, f *Flow) string {
	f, ok := s.flows.get(f.ID)
	if !ok {
		return "/login"
	}
	u, err := s.store.User(f.UserID)
	if err != nil || u.Disabled || !s.stepUpLive(f) {
		s.flows.del(f.ID)
		return "/login"
	}
	if !needsSecondFactor(u, f.Policy, f.RequireMFA, f.AMR) {
		return s.complete(w, r, f, u)
	}
	if enrollIsNext(u, f) {
		return "/login/enroll"
	}
	return "/login/mfa"
}

// stepUpLive reports whether a step-up attempt's session still exists for
// the attempt's user (true for an attempt that is no step-up). Ending a
// session in any way (sign-out, revocation, the user disabled) so ends the
// attempts that would add a factor to it. The handle survives the same
// user signing in again, so two step-ups of one session both work.
func (s *Server) stepUpLive(f *Flow) bool {
	if f.StepUpHandle == "" {
		return true
	}
	live := false
	s.sessions.each(func(_ string, x *Session) {
		if x.Handle == f.StepUpHandle && x.UserID == f.UserID {
			live = true
		}
	})
	return live
}

// enrollIsNext reports whether enrollment is the attempt's next step: it
// needs a second factor and its user has none left to use in it. nextURL
// sends the attempt to enrollment exactly then, and the enrollment page
// and endpoints act only then.
func enrollIsNext(u *store.User, f *Flow) bool {
	t, p := secondFactors(u, f.AMR)
	return !t && !p && !passwordLeft(u, f.AMR) && needsSecondFactor(u, f.Policy, f.RequireMFA, f.AMR)
}

// needsSecondFactor reports whether a sign-in with the methods in amr must
// continue to a second factor: when MFA is required (by the app, the
// request or the user) and not yet done, or when the app's policy is not
// "none" and the user has a second factor. The password grant uses the same
// rule, so it refuses exactly the sign-ins the browser would continue.
func needsSecondFactor(u *store.User, policy string, requireMFA bool, amr []string) bool {
	if hasMFA(amr) {
		return false
	}
	if requireMFA || u.MFA == store.MFARequired {
		return true
	}
	t, p := secondFactors(u, amr)
	return policy != store.MFANone && (t || p)
}

func (s *Server) complete(w http.ResponseWriter, r *http.Request, f *Flow, u *store.User) string {
	sess := s.createSession(w, r, u.ID, f.AuthTime, f.AMR)
	app := ""
	if p, ok := s.pending.get(f.PendingID); ok {
		app = cmp.Or(p.ClientID, p.SPEntityID)
	}
	s.event(r.Context(), evSignIn, u.Username, app, map[string]any{"amr": sess.AMR})
	_, _ = s.store.UpdateUser(u.ID, func(x *store.User) error { x.LastLogin = s.now().UTC(); return nil })
	if f.PendingID != "" {
		s.pending.update(f.PendingID, func(p *Pending) { p.FreshSession = sess.ID })
	}
	s.flows.del(f.ID)
	s.setCookie(w, flowCookie, "", -1)
	s.log.InfoContext(r.Context(), "login complete", "user", u.Username, "amr", sess.AMR)
	return f.ReturnTo
}

// ---- second factor ----

func (s *Server) handleMFAPage(w http.ResponseWriter, r *http.Request) {
	f := s.flowFromCookie(r)
	if f == nil || f.UserID == "" || !s.stepUpLive(f) {
		s.expired(w, r)
		return
	}
	u, err := s.store.User(f.UserID)
	if err != nil {
		s.expired(w, r)
		return
	}
	s.renderMFA(w, 200, f, u, "")
}

func (s *Server) renderMFA(w http.ResponseWriter, status int, f *Flow, u *store.User, errMsg string) {
	t, p := secondFactors(u, f.AMR)
	d := loginData{FlowID: f.ID, AppName: f.AppName, User: u, TOTP: t, Passkey: p, Password: passwordLeft(u, f.AMR),
		Required: f.RequireMFA || u.MFA == store.MFARequired, StepUp: slices.Contains(f.AMR, "pwd") || slices.Contains(f.AMR, "hwk")}
	if t && s.cfg.TestMode.ShowTOTPCodes {
		d.TestCode, _ = totp.Code(u.TOTPSecret, s.now())
	}
	s.render(w, status, "mfa", page{Title: "Verify it's you", Error: errMsg, D: d})
}

func (s *Server) checkTOTP(u *store.User, secret, code string) (int64, bool) {
	if s.cfg.TestMode.MagicOTP != "" && code == s.cfg.TestMode.MagicOTP {
		return u.TOTPLastStep, true
	}
	return totp.Validate(secret, code, s.now(), 1, u.TOTPLastStep)
}

// errTOTPReplay is recordTOTPStep's refusal: the step was used already.
var errTOTPReplay = errors.New("this code was already used")

// recordTOTPStep records a checked code's time step as the user's last
// used one. It refuses (errTOTPReplay) a step that is not after the one
// stored at that moment, under the store's lock, so two concurrent uses of
// one code cannot both succeed. The test mode's fixed code (checkTOTP
// returns the stored step for it) is not limited.
func (s *Server) recordTOTPStep(userID string, step int64, code string) error {
	magic := s.cfg.TestMode.MagicOTP != "" && code == s.cfg.TestMode.MagicOTP
	_, err := s.store.UpdateUser(userID, func(x *store.User) error {
		if magic {
			return nil
		}
		if x.TOTPLastStep >= step {
			return errTOTPReplay
		}
		x.TOTPLastStep = step
		return nil
	})
	return err
}

func (s *Server) handleLoginTOTP(w http.ResponseWriter, r *http.Request) {
	f := s.flowForPost(r, r.PostFormValue("flow"))
	if f == nil || f.UserID == "" || !s.stepUpLive(f) {
		s.expired(w, r)
		return
	}
	u, err := s.store.User(f.UserID)
	if err != nil || !u.TOTPEnabled {
		s.expired(w, r)
		return
	}
	step, ok := s.checkTOTP(u, u.TOTPSecret, r.PostFormValue("code"))
	if !ok {
		s.renderMFA(w, http.StatusUnauthorized, f, u, "That code is not valid. Codes can only be used once.")
		return
	}
	s.hook(func(h *testHooks) func() { return h.beforeTOTPRecord })
	// The code counts only once its use is recorded: if that cannot be
	// saved, accepting it would let the same code be used again.
	if err := s.recordTOTPStep(u.ID, step, r.PostFormValue("code")); errors.Is(err, errTOTPReplay) {
		s.renderMFA(w, http.StatusUnauthorized, f, u, "That code is not valid. Codes can only be used once.")
		return
	} else if err != nil {
		s.log.ErrorContext(r.Context(), "recording the used TOTP step failed", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not sign in", "The sign-in could not be saved. Try again.")
		return
	}
	s.flows.update(f.ID, func(x *Flow) { x.AMR = withMFA(append(x.AMR, "otp")) })
	http.Redirect(w, r, s.nextURL(w, r, f), http.StatusSeeOther)
}

// ---- passkey login (first or second factor) ----

type flowReq struct {
	Flow string `json:"flow"`
}

func (s *Server) handleLoginPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	var req flowReq
	_ = json.NewDecoder(r.Body).Decode(&req)
	f := s.flowForPost(r, req.Flow)
	if f == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Sign-in expired. Reload the page."})
		return
	}
	var allow [][]byte
	if f.UserID != "" {
		if u, err := s.store.User(f.UserID); err == nil {
			for _, p := range u.Passkeys {
				if id, err := webauthn.DecodeB64(p.ID); err == nil {
					allow = append(allow, id)
				}
			}
		}
	}
	chal := webauthn.NewChallenge()
	s.flows.update(f.ID, func(x *Flow) { x.Challenge = chal })
	writeJSON(w, 200, s.rp.RequestOptions(chal, allow, "preferred"))
}

func (s *Server) handleLoginPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Flow       string                     `json:"flow"`
		Credential webauthn.AssertionResponse `json:"credential"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	f := s.flowForPost(r, req.Flow)
	if f == nil || f.Challenge == nil {
		writeJSON(w, 400, map[string]string{"error": "Sign-in expired. Reload the page."})
		return
	}
	chal := f.Challenge
	s.flows.update(f.ID, func(x *Flow) { x.Challenge = nil }) // single use

	u, pk, err := s.verifyAssertion(chal, &req.Credential)
	if err != nil {
		s.log.InfoContext(r.Context(), "passkey login failed", "err", err)
		writeJSON(w, 401, map[string]string{"error": err.Error()})
		return
	}
	s.hook(func(h *testHooks) func() { return h.passkeyVerified })
	// The attempt's account is checked under its lock, where the factor
	// is added, so a password step of another account cannot slip in.
	other := false
	s.flows.update(f.ID, func(x *Flow) {
		if x.UserID != "" && x.UserID != u.ID {
			other = true
			return
		}
		if x.UserID == "" {
			x.UserID, x.AuthTime = u.ID, s.now()
		}
		amr := append(x.AMR, "hwk")
		if pk.uv {
			amr = append(amr, "user")
		}
		x.AMR = withMFA(amr)
	})
	if other {
		writeJSON(w, 401, map[string]string{"error": "That passkey belongs to a different account."})
		return
	}
	writeJSON(w, 200, map[string]string{"redirect": s.nextURL(w, r, f)})
}

type usedPasskey struct{ uv bool }

// verifyAssertion finds the credential, verifies it and bumps its counter.
func (s *Server) verifyAssertion(chal []byte, a *webauthn.AssertionResponse) (*store.User, *usedPasskey, error) {
	credID := a.RawID
	if credID == "" {
		credID = a.ID
	}
	raw, err := webauthn.DecodeB64(credID)
	if err != nil {
		return nil, nil, errors.New("invalid credential id")
	}
	credID = webauthn.B64.EncodeToString(raw)
	u, err := s.store.UserByPasskey(credID)
	if err != nil {
		return nil, nil, errors.New("Unknown passkey. It may have been removed from this IdP.")
	}
	if u.Disabled {
		return nil, nil, errors.New("This account is disabled.")
	}
	if a.Response.UserHandle != "" {
		if h, err := webauthn.DecodeB64(a.Response.UserHandle); err != nil || string(h) != u.ID {
			return nil, nil, errors.New("passkey user handle does not match")
		}
	}
	var stored store.Passkey
	for _, p := range u.Passkeys {
		if p.ID == credID {
			stored = p
		}
	}
	cd, err1 := webauthn.DecodeB64(a.Response.ClientDataJSON)
	ad, err2 := webauthn.DecodeB64(a.Response.AuthenticatorData)
	sig, err3 := webauthn.DecodeB64(a.Response.Signature)
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, nil, errors.New("malformed assertion")
	}
	res, err := s.rp.VerifyAssertion(chal, &webauthn.Credential{ID: raw, PublicKey: stored.PublicKey, Alg: stored.Alg, SignCount: stored.SignCount}, cd, ad, sig, false)
	if err != nil {
		return nil, nil, err
	}
	// The assertion counts only once the new signature counter is saved;
	// otherwise the counter check could be passed again with the same value.
	if _, err := s.store.UpdateUser(u.ID, func(x *store.User) error {
		for i := range x.Passkeys {
			if x.Passkeys[i].ID == credID {
				x.Passkeys[i].SignCount = res.SignCount
				x.Passkeys[i].LastUsed = s.now().UTC()
			}
		}
		return nil
	}); err != nil {
		s.log.Error("recording the passkey's use failed", "err", err)
		return nil, nil, errors.New("the sign-in could not be saved, try again")
	}
	return u, &usedPasskey{uv: res.UserVerified}, nil
}

// ---- enrollment during login (MFA required but nothing enrolled) ----

// enrollFlow returns the attempt and its user for the enrollment page and
// endpoints: nil when there is no attempt past a first factor for an
// enabled user, and refused when enrollment is not the attempt's next step
// (enrollIsNext), so a user with a second factor must use it rather than
// add another.
func (s *Server) enrollFlow(r *http.Request, submitted string, post bool) (f *Flow, u *store.User, refused bool) {
	if post {
		f = s.flowForPost(r, submitted)
	} else {
		f = s.flowFromCookie(r)
	}
	if f == nil || f.UserID == "" || len(f.AMR) == 0 {
		return nil, nil, false
	}
	u, err := s.store.User(f.UserID)
	if err != nil || u.Disabled {
		return nil, nil, false
	}
	if !s.stepUpLive(f) {
		s.flows.del(f.ID)
		return nil, nil, false
	}
	return f, u, !enrollIsNext(u, f)
}

// enrollRefusedTo is where a refused enrollment sends the browser: the
// second-factor page when the user has a factor to use there, else ""
// (the expired page).
func enrollRefusedTo(u *store.User, f *Flow) string {
	if t, p := secondFactors(u, f.AMR); t || p || passwordLeft(u, f.AMR) {
		return "/login/mfa"
	}
	return ""
}

// refuseEnroll answers a page or form request whose attempt may not enroll.
func (s *Server) refuseEnroll(w http.ResponseWriter, r *http.Request, f *Flow, u *store.User) {
	if to := enrollRefusedTo(u, f); to != "" {
		http.Redirect(w, r, to, http.StatusSeeOther)
		return
	}
	s.expired(w, r)
}

// refuseEnrollJSON answers a passkey enrollment request whose attempt may
// not enroll: 403 with the step to go to, which app.js follows, or the
// expired answer when there is none.
func refuseEnrollJSON(w http.ResponseWriter, f *Flow, u *store.User) {
	to := enrollRefusedTo(u, f)
	if to == "" {
		writeJSON(w, 400, map[string]string{"error": "Sign-in expired. Reload the page."})
		return
	}
	writeJSON(w, http.StatusForbidden, map[string]string{"error": "Two-step verification is already set up for this account. Verify it's you with it instead.", "redirect": to})
}

func (s *Server) handleEnrollPage(w http.ResponseWriter, r *http.Request) {
	f, u, refused := s.enrollFlow(r, "", false)
	if f == nil {
		s.expired(w, r)
		return
	}
	if refused {
		s.refuseEnroll(w, r, f, u)
		return
	}
	s.renderEnroll(w, 200, f, u, "")
}

func (s *Server) renderEnroll(w http.ResponseWriter, status int, f *Flow, u *store.User, errMsg string) {
	if f.EnrollTOTP == "" {
		sec := totp.NewSecret()
		s.flows.update(f.ID, func(x *Flow) { x.EnrollTOTP = sec })
		f.EnrollTOTP = sec
	}
	d := loginData{FlowID: f.ID, AppName: f.AppName, User: u, TOTP: !u.TOTPEnabled, Secret: f.EnrollTOTP,
		OTPAuthURI: otpURL(s.cfg.WebAuthn.RPName, u.Username, f.EnrollTOTP)}
	if s.cfg.TestMode.ShowTOTPCodes {
		d.TestCode, _ = totp.Code(f.EnrollTOTP, s.now())
	}
	s.render(w, status, "enroll", page{Title: "Set up two-step verification", Error: errMsg, D: d})
}

func (s *Server) handleEnrollTOTP(w http.ResponseWriter, r *http.Request) {
	f, u, refused := s.enrollFlow(r, r.PostFormValue("flow"), true)
	if f != nil && refused {
		s.refuseEnroll(w, r, f, u)
		return
	}
	if f == nil || f.EnrollTOTP == "" {
		s.expired(w, r)
		return
	}
	step, ok := s.checkTOTP(u, f.EnrollTOTP, r.PostFormValue("code"))
	if !ok {
		s.renderEnroll(w, http.StatusUnauthorized, f, u, "That code is not valid. Check the time on your device and try again.")
		return
	}
	secret := f.EnrollTOTP
	_, err := s.store.UpdateUser(u.ID, func(x *store.User) error {
		x.TOTPSecret, x.TOTPEnabled, x.TOTPLastStep, x.TOTPEnrolledAt = secret, true, step, s.now().UTC()
		return nil
	})
	if err != nil {
		s.renderEnroll(w, 500, f, u, err.Error())
		return
	}
	s.flows.update(f.ID, func(x *Flow) { x.AMR = withMFA(append(x.AMR, "otp")); x.EnrollTOTP = "" })
	http.Redirect(w, r, s.nextURL(w, r, f), http.StatusSeeOther)
}

func (s *Server) handleEnrollPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	var req flowReq
	_ = json.NewDecoder(r.Body).Decode(&req)
	f, u, refused := s.enrollFlow(r, req.Flow, true)
	if f == nil {
		writeJSON(w, 400, map[string]string{"error": "Sign-in expired. Reload the page."})
		return
	}
	if refused {
		refuseEnrollJSON(w, f, u)
		return
	}
	chal := webauthn.NewChallenge()
	s.flows.update(f.ID, func(x *Flow) { x.Challenge = chal })
	writeJSON(w, 200, s.creationOptions(chal, u))
}

func (s *Server) handleEnrollPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Flow       string                        `json:"flow"`
		Credential webauthn.RegistrationResponse `json:"credential"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	f, u, refused := s.enrollFlow(r, req.Flow, true)
	if f != nil && refused {
		refuseEnrollJSON(w, f, u)
		return
	}
	if f == nil || f.Challenge == nil {
		writeJSON(w, 400, map[string]string{"error": "Sign-in expired. Reload the page."})
		return
	}
	chal := f.Challenge
	s.flows.update(f.ID, func(x *Flow) { x.Challenge = nil })
	cred, err := s.registerPasskey(chal, u, &req.Credential)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.flows.update(f.ID, func(x *Flow) {
		amr := append(x.AMR, "hwk")
		if cred.UserVerified {
			amr = append(amr, "user")
		}
		x.AMR = withMFA(amr)
	})
	writeJSON(w, 200, map[string]string{"redirect": s.nextURL(w, r, f)})
}

func (s *Server) creationOptions(chal []byte, u *store.User) map[string]any {
	var exclude [][]byte
	for _, p := range u.Passkeys {
		if id, err := webauthn.DecodeB64(p.ID); err == nil {
			exclude = append(exclude, id)
		}
	}
	display := u.Name
	if display == "" {
		display = u.Username
	}
	return s.rp.CreationOptions(chal, []byte(u.ID), u.Username, display, exclude)
}

// registerPasskey verifies a registration response and stores the passkey.
func (s *Server) registerPasskey(chal []byte, u *store.User, reg *webauthn.RegistrationResponse) (*webauthn.Credential, error) {
	cd, err1 := webauthn.DecodeB64(reg.Response.ClientDataJSON)
	att, err2 := webauthn.DecodeB64(reg.Response.AttestationObject)
	if err1 != nil || err2 != nil {
		return nil, errors.New("malformed registration response")
	}
	cred, err := s.rp.VerifyRegistration(chal, cd, att, false)
	if err != nil {
		return nil, err
	}
	id := webauthn.B64.EncodeToString(cred.ID)
	if _, err := s.store.UserByPasskey(id); err == nil {
		return nil, errors.New("this passkey is already registered")
	}
	name := reg.Name
	if name == "" {
		name = "Passkey " + s.now().Format("2006-01-02 15:04")
	}
	_, err = s.store.UpdateUser(u.ID, func(x *store.User) error {
		x.Passkeys = append(x.Passkeys, store.Passkey{ID: id, Name: name, PublicKey: cred.PublicKey, Alg: cred.Alg,
			SignCount: cred.SignCount, AAGUID: formatAAGUID(cred.AAGUID), UserVerified: cred.UserVerified,
			Backup: cred.BackupEligible, CreatedAt: s.now().UTC()})
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.log.Info("passkey registered", "user", u.Username, "alg", cred.Alg)
	return cred, nil
}

func formatAAGUID(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	const hx = "0123456789abcdef"
	out := make([]byte, 0, 36)
	for i, c := range b {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			out = append(out, '-')
		}
		out = append(out, hx[c>>4], hx[c&0xf])
	}
	return string(out)
}

// ---- cancel & logout ----

// handleLoginCancel is POST /login/cancel from the sign-in pages' cancel
// forms. It answers a pending request with a final denial, so like every
// other step it needs the attempt identifier with the cookie (flowForPost);
// without it the attempt and its cookie stay, so another site cannot end
// a sign-in in progress.
func (s *Server) handleLoginCancel(w http.ResponseWriter, r *http.Request) {
	if s.flowFromCookie(r) == nil {
		s.setCookie(w, flowCookie, "", -1)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	f := s.flowForPost(r, r.PostFormValue("flow"))
	if f == nil {
		s.renderError(w, r, http.StatusBadRequest, "Sign-in not cancelled", "This cancel request did not come from the sign-in page. Use the Cancel button on the page to cancel the sign-in.")
		return
	}
	s.setCookie(w, flowCookie, "", -1)
	s.flows.del(f.ID)
	if f.PendingID != "" {
		if p, ok := s.pending.take(f.PendingID); ok {
			s.denyPending(w, r, p)
			return
		}
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// denyPending tells the application that the user cancelled.
func (s *Server) denyPending(w http.ResponseWriter, r *http.Request, p *Pending) {
	if p.Kind == "ciba" {
		s.cancelCIBA(w, r, p)
		return
	}
	if p.Kind == "device" {
		s.answerDevice(p.DeviceCode, func(g *deviceGrant) { g.Status = deviceDenied })
		s.renderDeviceResult(w, r, false)
		return
	}
	if p.Kind == "oidc" {
		if f := s.prof.cancelParams; f != nil && p.Provider {
			s.oidcRespond(w, r, p, f(s))
			return
		}
		s.oidcErrorRedirect(w, r, p, "access_denied", "The user cancelled the sign-in.")
		return
	}
	s.samlError(w, r, p, "urn:oasis:names:tc:SAML:2.0:status:Responder", "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed", "The user cancelled the sign-in.")
}
