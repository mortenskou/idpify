package server

import (
	"crypto/subtle"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/mortenskou/idpify/internal/store"
)

// The account picker of the Entra and Google profiles (profile field
// accountPicker): a browser keeps several signed-in accounts and picks one
// at the authorization endpoint. The session cookie stays the active
// account, so every other handler works as before; accountsCookie lists
// the browser's other session IDs, most recent first. Without the profile
// field nothing here runs.

const (
	accountsCookie = "idpify_accounts"
	// maxAccounts is the most accounts a browser keeps, the active one
	// included.
	maxAccounts = 10
)

// account is one of the browser's signed-in accounts.
type account struct {
	sess *Session
	user *store.User
}

// otherAccountIDs reads the accounts cookie.
func otherAccountIDs(r *http.Request) []string {
	c, err := r.Cookie(accountsCookie)
	if err != nil {
		return nil
	}
	var ids []string
	for _, id := range strings.Split(c.Value, ".") {
		if id != "" && !slices.Contains(ids, id) && len(ids) < maxAccounts {
			ids = append(ids, id)
		}
	}
	return ids
}

// liveAccount is the session id as an account, if it is live and its
// user exists and is enabled.
func (s *Server) liveAccount(id string) (account, bool) {
	sess, ok := s.sessions.get(id)
	if !ok {
		return account{}, false
	}
	u, err := s.store.User(sess.UserID)
	if err != nil || u.Disabled {
		return account{}, false
	}
	return account{sess, u}, true
}

// browserAccounts is the browser's live accounts, the active one first.
func (s *Server) browserAccounts(r *http.Request) []account {
	var out []account
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		if a, ok := s.liveAccount(c.Value); ok {
			out = append(out, a)
		}
	}
	for _, id := range otherAccountIDs(r) {
		if a, ok := s.liveAccount(id); ok && !slices.ContainsFunc(out, func(x account) bool { return x.sess.ID == id }) {
			out = append(out, a)
		}
	}
	return out
}

// setOtherAccounts writes the accounts cookie ("" ids clear it).
func (s *Server) setOtherAccounts(w http.ResponseWriter, ids []string) {
	if len(ids) > maxAccounts-1 {
		ids = ids[:maxAccounts-1]
	}
	if len(ids) == 0 {
		s.setCookie(w, accountsCookie, "", -1)
		return
	}
	s.setCookie(w, accountsCookie, strings.Join(ids, "."), 0)
}

// keepAccounts is createSession's part under the picker: the browser's
// earlier active session (old, of another user) joins its other accounts,
// and an earlier session of the user signing in is returned, taken out of
// the list, so the new session continues it.
func (s *Server) keepAccounts(w http.ResponseWriter, r *http.Request, old *Session, userID string) (same *Session) {
	var ids []string
	if old != nil {
		ids = append(ids, old.ID)
	}
	for _, id := range otherAccountIDs(r) {
		if sess, ok := s.sessions.get(id); ok && sess.UserID == userID {
			if same == nil {
				same = sess
			}
			s.sessions.del(id)
			continue
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	s.setOtherAccounts(w, ids)
	return same
}

// activate makes sess the browser's active account; the earlier active
// one joins the others.
func (s *Server) activate(w http.ResponseWriter, r *http.Request, sess *Session) {
	var ids []string
	for _, a := range s.browserAccounts(r) {
		if a.sess.ID != sess.ID {
			ids = append(ids, a.sess.ID)
		}
	}
	s.setCookie(w, sessionCookie, sess.ID, 0)
	s.setOtherAccounts(w, ids)
}

// accountByHint is the browser's account a login_hint names: its username
// or email address, in any letter case.
func accountByHint(accounts []account, hint string) (account, bool) {
	if hint == "" {
		return account{}, false
	}
	for _, a := range accounts {
		if strings.EqualFold(a.user.Username, hint) || (a.user.Email != "" && strings.EqualFold(a.user.Email, hint)) {
			return a, true
		}
	}
	return account{}, false
}

// chooseAccount is resumeOIDC's first step under the picker. It returns
// the session and user the request continues with, or done when it has
// answered: the picker page, or account_selection_required.
func (s *Server) chooseAccount(w http.ResponseWriter, r *http.Request, p *Pending, sess *Session, user *store.User) (*Session, *store.User, bool) {
	if p.Picked || p.FreshSession != "" {
		return sess, user, false
	}
	accounts := s.browserAccounts(r)
	if p.HD != "" {
		// Google's hd: only accounts of that hosted domain count; the
		// active one too.
		accounts = slices.DeleteFunc(accounts, func(a account) bool {
			hd := googleHD(s, a.user)
			return hd == "" || (p.HD != "*" && !strings.EqualFold(hd, p.HD))
		})
		if len(accounts) == 0 {
			return nil, nil, false
		}
		if sess != nil && !slices.ContainsFunc(accounts, func(a account) bool { return a.sess.ID == sess.ID }) {
			sess, user = nil, nil
		}
	}
	if p.LoginHint != "" {
		if a, ok := accountByHint(accounts, p.LoginHint); ok {
			if a.sess.ID != activeID(r) {
				s.activate(w, r, a.sess)
			}
			return a.sess, a.user, false
		}
		if len(accounts) > 0 {
			return nil, nil, false // sign in as the hinted user
		}
	}
	prompts := strings.Fields(p.Prompt)
	login := slices.Contains(prompts, "login")
	n := len(accounts)
	out := s.signedOutUsers(r, accounts)
	show := (slices.Contains(prompts, "select_account") && n+len(out) >= 1) ||
		(!login && n >= 2) || (!login && sess == nil && n+len(out) >= 1)
	if !show {
		return sess, user, false
	}
	if slices.Contains(prompts, "none") {
		if n == 0 {
			return nil, nil, false // signed-out accounts only: login_required
		}
		s.pending.del(p.ID)
		s.oidcErrorRedirect(w, r, p, "account_selection_required", "the browser has several accounts and the request names none; send login_hint or let the user pick one")
		return nil, nil, true
	}
	token := store.RandomToken(24)
	s.pending.update(p.ID, func(x *Pending) { x.PickToken = token })
	d := pickerData{ReqID: p.ID, Pick: token, AppName: p.AppName}
	for _, a := range accounts {
		d.Accounts = append(d.Accounts, pickerAccount{Handle: a.sess.Handle, Name: displayName(a.user.Name, a.user.Username), Login: displayName(a.user.Email, a.user.Username)})
	}
	for _, u := range out {
		d.Accounts = append(d.Accounts, pickerAccount{Handle: "out:" + u.ID, Name: displayName(u.Name, u.Username), Login: displayName(u.Email, u.Username), SignedOut: true})
	}
	s.render(w, http.StatusOK, "account_picker", page{Title: s.prof.accountPicker, D: d})
	return nil, nil, true
}

func activeID(r *http.Request) string {
	if c, err := r.Cookie(sessionCookie); err == nil {
		return c.Value
	}
	return ""
}

type pickerData struct {
	ReqID, Pick, AppName string
	Accounts             []pickerAccount
	// SignOut: the sign-out picker (posts to /logout/account).
	SignOut bool
}

type pickerAccount struct {
	Handle, Name, Login string
	SignedOut           bool
}

// handlePickAccount is POST /authorize/account, the picker's answer: an
// account of this browser by its handle, or "new" for another account.
// The pick token shown with the page must come back, so only that page
// can switch the browser's account.
func (s *Server) handlePickAccount(w http.ResponseWriter, r *http.Request) {
	if s.prof.accountPicker == "" {
		http.NotFound(w, r)
		return
	}
	id := r.PostFormValue("req")
	p, ok := s.pending.get(id)
	if !ok || p.Kind != "oidc" {
		s.renderError(w, r, 400, "Login request expired", "The authorization request expired. Go back to the application and try again.")
		return
	}
	tok := r.PostFormValue("pick")
	if p.PickToken == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(p.PickToken)) != 1 {
		s.renderError(w, r, 400, "Account not picked", "This choice did not come from the account page shown for this sign-in. Go back to the application and try again.")
		return
	}
	choice := r.PostFormValue("account")
	if uid, ok := strings.CutPrefix(choice, "out:"); ok {
		// A signed-out account: the sign-in page with its username.
		i := slices.IndexFunc(s.signedOutUsers(r, s.browserAccounts(r)), func(u *store.User) bool { return u.ID == uid })
		if i < 0 {
			s.renderError(w, r, 400, "Account not picked", "That account was not signed in in this browser. Go back to the application and try again.")
			return
		}
		u := s.signedOutUsers(r, s.browserAccounts(r))[i]
		s.pending.update(id, func(x *Pending) { x.Picked, x.PickToken, x.LoginHint = true, "", u.Username })
		p, _ = s.pending.get(id)
		s.startFlow(w, r, p, "", nil)
		return
	}
	if choice == "new" {
		s.pending.update(id, func(x *Pending) { x.Picked, x.PickToken, x.LoginHint = true, "", "" })
		p, _ = s.pending.get(id)
		s.startFlow(w, r, p, "", nil)
		return
	}
	i := slices.IndexFunc(s.browserAccounts(r), func(a account) bool { return a.sess.Handle == choice })
	if i < 0 || choice == "" {
		s.renderError(w, r, 400, "Account not picked", "That account is not signed in in this browser. Go back to the application and try again.")
		return
	}
	s.activate(w, r, s.browserAccounts(r)[i].sess)
	s.pending.update(id, func(x *Pending) { x.Picked, x.PickToken = true, "" })
	http.Redirect(w, r, "/authorize/resume?req="+url.QueryEscape(id), http.StatusSeeOther)
}

// sessionToEnd is the session a sign-out ends: under the picker the one
// the id_token_hint's sid or the logout_hint (username or email address)
// names when it is one of the browser's accounts (named), else the active
// one.
func (s *Server) sessionToEnd(r *http.Request) (id string, named bool) {
	active := activeID(r)
	if s.prof.accountPicker == "" {
		return active, false
	}
	accounts := s.browserAccounts(r)
	if hint := r.FormValue("id_token_hint"); hint != "" {
		if _, claims, err := s.keys().set.Verify(hint); err == nil && claims["iss"] == s.oidcIssuer {
			if sid, _ := claims["sid"].(string); sid != "" {
				for _, a := range accounts {
					if a.sess.Handle == sid {
						return a.sess.ID, true
					}
				}
			}
		}
	}
	if a, ok := accountByHint(accounts, r.FormValue("logout_hint")); ok {
		return a.sess.ID, true
	}
	return active, false
}

// signOutPick is a sign-out waiting on the sign-out picker: where it goes
// when done.
type signOutPick struct{ Final string }

// signOutPickerShown shows the sign-out picker when the profile has one
// and the browser has two or more accounts, and reports whether it did.
func (s *Server) signOutPickerShown(w http.ResponseWriter, r *http.Request, final string) bool {
	if !s.prof.signOutPicker {
		return false
	}
	accounts := s.browserAccounts(r)
	if len(accounts) < 2 {
		return false
	}
	token := store.RandomToken(24)
	s.signOuts.put(token, &signOutPick{Final: final}, flowTTL)
	d := pickerData{Pick: token, SignOut: true}
	for _, a := range accounts {
		d.Accounts = append(d.Accounts, pickerAccount{Handle: a.sess.Handle, Name: displayName(a.user.Name, a.user.Username), Login: displayName(a.user.Email, a.user.Username)})
	}
	s.render(w, http.StatusOK, "account_picker", page{Title: s.prof.accountPicker, D: d})
	return true
}

// handleSignOutPick is POST /logout/account, the sign-out picker's answer:
// one of this browser's accounts by its handle, with the page's token.
func (s *Server) handleSignOutPick(w http.ResponseWriter, r *http.Request) {
	if !s.prof.signOutPicker {
		http.NotFound(w, r)
		return
	}
	token := r.PostFormValue("token")
	st, ok := s.signOuts.get(token)
	if !ok || token == "" {
		s.renderError(w, r, 400, "Sign-out expired", "This sign-out expired or was already used. Go back to the application and sign out again.")
		return
	}
	choice := r.PostFormValue("account")
	i := slices.IndexFunc(s.browserAccounts(r), func(a account) bool { return a.sess.Handle == choice })
	if i < 0 || choice == "" {
		s.renderError(w, r, 400, "Account not signed out", "That account is not signed in in this browser. Go back to the application and sign out again.")
		return
	}
	if _, ok := s.signOuts.take(token); !ok {
		s.renderError(w, r, 400, "Sign-out expired", "This sign-out expired or was already used. Go back to the application and sign out again.")
		return
	}
	s.logoutSession(w, r, st.Final, s.browserAccounts(r)[i].sess.ID)
}

// signedOutCookie lists the user IDs of accounts signed out in this
// browser, most recent first (signedOutTiles).
const signedOutCookie = "idpify_signed_out"

func signedOutIDs(r *http.Request) []string {
	c, err := r.Cookie(signedOutCookie)
	if err != nil {
		return nil
	}
	var ids []string
	for _, id := range strings.Split(c.Value, ".") {
		if id != "" && !slices.Contains(ids, id) && len(ids) < maxAccounts {
			ids = append(ids, id)
		}
	}
	return ids
}

func (s *Server) setSignedOut(w http.ResponseWriter, ids []string) {
	if len(ids) > maxAccounts {
		ids = ids[:maxAccounts]
	}
	if len(ids) == 0 {
		s.setCookie(w, signedOutCookie, "", -1)
		return
	}
	s.setCookie(w, signedOutCookie, strings.Join(ids, "."), 0)
}

// unmarkSignedOut removes userID's signed-out mark (it is signing in).
func (s *Server) unmarkSignedOut(w http.ResponseWriter, r *http.Request, userID string) {
	if !s.prof.signedOutTiles {
		return
	}
	if ids := signedOutIDs(r); slices.Contains(ids, userID) {
		s.setSignedOut(w, slices.DeleteFunc(ids, func(id string) bool { return id == userID }))
	}
}

// signedOutUsers is the browser's signed-out accounts that are not also
// signed in, and still exist enabled.
func (s *Server) signedOutUsers(r *http.Request, accounts []account) []*store.User {
	if !s.prof.signedOutTiles {
		return nil
	}
	var out []*store.User
	for _, id := range signedOutIDs(r) {
		u, err := s.store.User(id)
		if err != nil || u.Disabled || slices.ContainsFunc(accounts, func(a account) bool { return a.user.ID == id }) {
			continue
		}
		out = append(out, u)
	}
	return out
}

// afterEnd fixes the cookies after the session ended was taken: the
// active one's end makes the most recent other account active.
func (s *Server) afterEnd(w http.ResponseWriter, r *http.Request, ended string, sess *Session) {
	if s.prof.accountPicker == "" {
		s.setCookie(w, sessionCookie, "", -1)
		return
	}
	if s.prof.signedOutTiles && sess != nil {
		ids := []string{sess.UserID}
		for _, id := range signedOutIDs(r) {
			if id != sess.UserID {
				ids = append(ids, id)
			}
		}
		s.setSignedOut(w, ids)
	}
	var rest []string
	for _, a := range s.browserAccounts(r) {
		if a.sess.ID != ended {
			rest = append(rest, a.sess.ID)
		}
	}
	if ended != activeID(r) {
		s.setOtherAccounts(w, slices.DeleteFunc(rest, func(id string) bool { return id == activeID(r) }))
		return
	}
	if len(rest) == 0 {
		s.setCookie(w, sessionCookie, "", -1)
		s.setOtherAccounts(w, nil)
		return
	}
	s.setCookie(w, sessionCookie, rest[0], 0)
	s.setOtherAccounts(w, rest[1:])
}
