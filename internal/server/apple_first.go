package server

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/mortenskou/idpify/internal/store"
)

// Sign in with Apple's authorization rules, the first authorization of a
// client by a user (the email choice, the user field, real_user_status),
// and Apple's subject, relay addresses and claims.

// appleAuthzRules are Apple's authorization rules at /auth/authorize:
// response_type code or code id_token; id_token needs fragment or
// form_post; the name and email scopes need form_post.
func appleAuthzRules(q url.Values, rt responseType, rtOK bool) (code, desc string) {
	if !rtOK || !rt.code || rt.token {
		return "unsupported_response_type", "response_type must be code or code id_token"
	}
	mode := q.Get("response_mode")
	if rt.idToken && mode != "fragment" && mode != "form_post" {
		return "invalid_request", "response_type code id_token needs response_mode fragment or form_post"
	}
	if len(appleScopes(q.Get("scope"))) > 0 && mode != "form_post" {
		return "invalid_request", "the name and email scopes need response_mode form_post"
	}
	return "", ""
}

// appleScopes are the Apple scopes (name, email) in scope, in that order.
func appleScopes(scope string) []string {
	sc := strings.Fields(scope)
	var out []string
	for _, s := range []string{"name", "email"} {
		if slices.Contains(sc, s) {
			out = append(out, s)
		}
	}
	return out
}

// appleFirst runs before every answer at Apple's authorization path. A
// user's first authorization of a client with the email scope asks Share
// My Email or Hide My Email first; then the first authorization is
// recorded, and the answer marked AppleFirst. Later ones pass unchanged.
func appleFirst(s *Server, w http.ResponseWriter, r *http.Request, p *Pending, sess *Session) (*Pending, bool) {
	u, err := s.store.User(sess.UserID)
	if err != nil {
		s.storeError(w, r, err, "Your account no longer exists.")
		return p, true
	}
	if _, ok := u.AppleApps[p.ClientID]; ok {
		return p, false
	}
	scopes := appleScopes(p.Scope)
	if slices.Contains(scopes, "email") && p.EmailChoice == "" {
		q := *p
		q.ConsentSession = sess.ID
		s.pending.put(q.ID, &q, flowTTL)
		http.Redirect(w, r, "/auth/authorize/email?req="+url.QueryEscape(q.ID), http.StatusSeeOther)
		return p, true
	}
	app := store.AppleApp{Scope: strings.Join(scopes, " "), HideEmail: p.EmailChoice == "hide", Created: s.now().UTC()}
	if _, err := s.store.UpdateUser(u.ID, func(x *store.User) error {
		if x.AppleApps == nil {
			x.AppleApps = map[string]store.AppleApp{}
		}
		x.AppleApps[p.ClientID] = app
		return nil
	}); err != nil {
		s.storeError(w, r, err, "Your account no longer exists.")
		return p, true
	}
	q := *p
	q.AppleFirst = true
	return &q, false
}

// handleAppleEmailPage shows the email choice for a request bound to the
// browser's session.
func (s *Server) handleAppleEmailPage(w http.ResponseWriter, r *http.Request) {
	sess, u := s.currentSession(r)
	p, ok := s.consentRequest(r, r.URL.Query().Get("req"), sess)
	if !ok {
		s.consentExpired(w, r)
		return
	}
	s.render(w, http.StatusOK, "apple_email", page{Title: "Share your email", Session: sess, User: u,
		D: map[string]any{"AppName": p.AppName, "Req": p.ID, "Email": u.Email, "Relay": s.appleRelay(u.ID)}})
}

// handleAppleEmailAnswer takes the email choice and answers the request.
func (s *Server) handleAppleEmailAnswer(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.currentSession(r)
	if sess == nil {
		s.consentExpired(w, r)
		return
	}
	if !s.checkCSRF(r, sess) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	p, ok := s.consentRequest(r, r.PostFormValue("req"), sess)
	if !ok {
		s.consentExpired(w, r)
		return
	}
	choice := r.PostFormValue("email_choice")
	if choice != "share" && choice != "hide" {
		s.renderError(w, r, http.StatusBadRequest, "Choose an option", "Choose Share my email or Hide my email.")
		return
	}
	s.pending.del(p.ID)
	q := *p
	q.EmailChoice = choice
	s.issueAuthorizationResponse(w, r, &q, sess)
}

// appleUserField adds the user field to a first authorization's answer:
// JSON with the name and email the scopes ask for.
func appleUserField(s *Server, p *Pending, sess *Session, params map[string]string) {
	if !p.AppleFirst || params["code"] == "" {
		return
	}
	if c, err := s.store.Client(p.ClientID); err == nil && c.Fault == faultAppleNoUser {
		return
	}
	u, err := s.store.User(sess.UserID)
	if err != nil {
		return
	}
	type name struct {
		FirstName string `json:"firstName"`
		LastName  string `json:"lastName"`
	}
	var out struct {
		Name  *name  `json:"name,omitempty"`
		Email string `json:"email,omitempty"`
	}
	scopes := appleScopes(p.Scope)
	if len(scopes) == 0 {
		return
	}
	if slices.Contains(scopes, "name") {
		first, last := appleName(u)
		out.Name = &name{first, last}
	}
	if slices.Contains(scopes, "email") {
		out.Email = s.appleEmail(u, u.AppleApps[p.ClientID])
	}
	b, err := json.Marshal(out)
	if err == nil {
		params["user"] = string(b)
	}
}

// appleName is the user's first and last name: the given_name and
// family_name custom claims when set, else the display name split at its
// first space.
func appleName(u *store.User) (first, last string) {
	g, _ := u.Claims["given_name"].(string)
	f, _ := u.Claims["family_name"].(string)
	if g != "" || f != "" {
		return g, f
	}
	first, last, _ = strings.Cut(strings.TrimSpace(u.Name), " ")
	return first, strings.TrimSpace(last)
}

// appleEmail is the email the app gets: the relay address when the user
// hid theirs.
func (s *Server) appleEmail(u *store.User, app store.AppleApp) string {
	if app.HideEmail {
		return s.appleRelay(u.ID)
	}
	return u.Email
}

// appleDigest is the hash a user's Apple identifiers derive from: the same
// for the team's clients, different for another team.
func (s *Server) appleDigest(userID string) [32]byte {
	return sha256.Sum256([]byte(s.cfg.Apple().TeamID + "\x00" + userID))
}

// appleSubject is Apple's form of sub: six digits, 32 hex characters and
// four digits.
func (s *Server) appleSubject(userID string) string {
	d := s.appleDigest(userID)
	head := uint32(d[0])<<16 | uint32(d[1])<<8 | uint32(d[2])
	tail := binary.BigEndian.Uint16(d[19:21])
	return fmt.Sprintf("%06d.%x.%04d", head%1000000, d[3:19], tail%10000)
}

// appleRelay is the user's relay address at Apple's private email relay.
func (s *Server) appleRelay(userID string) string {
	d := s.appleDigest(userID)
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(d[21:31])
	return strings.ToLower(enc) + "@privaterelay.appleid.com"
}

// appleClaims are Apple's ID token claims: no name, username or groups;
// nonce_supported; the email claims when the user's authorization of the
// client included email; real_user_status on the first authorization when
// configured.
func appleClaims(s *Server, c claimCtx, m map[string]any) {
	for _, k := range []string{"name", "preferred_username", "groups", "email", "email_verified"} {
		delete(m, k)
	}
	if c.kind != claimsIDToken || c.user == nil || c.client == nil {
		return
	}
	m["nonce_supported"] = true
	app, ok := c.user.AppleApps[c.client.ID]
	if ok && slices.Contains(strings.Fields(app.Scope), "email") {
		if email := s.appleEmail(c.user, app); email != "" {
			m["email"], m["email_verified"], m["is_private_email"] = email, true, app.HideEmail
		}
	}
	if v := s.cfg.Apple().RealUserStatus; v != nil && c.first {
		m["real_user_status"] = *v
	}
}

// The Apple profile's faults; they have no effect under another profile.
const (
	// faultAppleStringBooleans sends email_verified and is_private_email
	// as the strings "true" and "false", which Apple also sends.
	faultAppleStringBooleans = "apple_string_booleans"
	// faultAppleNoUser leaves the user field out of the first
	// authorization.
	faultAppleNoUser = "apple_no_user"
)

// appleFault applies apple_string_booleans.
func appleFault(s *Server, c claimCtx, m map[string]any) {
	if c.client == nil || c.client.Fault != faultAppleStringBooleans {
		return
	}
	for _, k := range []string{"email_verified", "is_private_email"} {
		if b, ok := m[k].(bool); ok {
			m[k] = fmt.Sprint(b)
		}
	}
}
