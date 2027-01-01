package server

import (
	"errors"
	"net/http"
	"net/mail"
	"strings"
	"unicode/utf8"

	"github.com/mortenskou/idpify/internal/store"
)

// accounts:signUp of the Identity Toolkit, with emulate.firebase.sign_up:
// a new user with an email (also the username) and a password, its email
// not verified, provisioned like any new user, and signed in.

// handleToolkitSignUp is accounts:signUp.
func (s *Server) handleToolkitSignUp(w http.ResponseWriter, r *http.Request) {
	c, m, terr := s.toolkitRequest(r)
	if terr != nil {
		writeToolkitError(w, terr)
		return
	}
	email, password := strings.ToLower(toolkitString(m, "email")), toolkitString(m, "password")
	switch {
	case m["tenantId"] != nil:
		terr = toolkitFail("UNSUPPORTED_TENANT_OPERATION", "")
	case !s.cfg.Firebase().SignUp, email == "" && password == "":
		// Sign-up turned off, or an anonymous sign-up, which IdPify
		// has no provider for: Firebase's answer to both.
		terr = toolkitFail("ADMIN_ONLY_OPERATION", "")
	case email == "":
		terr = toolkitFail("MISSING_EMAIL", "")
	case password == "":
		terr = toolkitFail("MISSING_PASSWORD", "")
	case !validSignUpEmail(email):
		terr = toolkitFail("INVALID_EMAIL", "")
	case utf8.RuneCountInString(password) < 6:
		terr = toolkitFail("WEAK_PASSWORD", "Password should be at least 6 characters")
	case c.MFA == store.MFARequired:
		terr = toolkitFail("OPERATION_NOT_ALLOWED", "the toolkit client requires a second factor, which a new account does not have; sign up through IdPify's pages or the admin UI")
	case s.emailTaken(email):
		terr = toolkitFail("EMAIL_EXISTS", "")
	}
	if terr != nil {
		writeToolkitError(w, terr)
		return
	}
	hash, err := s.hashPassword(password)
	if err != nil {
		writeToolkitError(w, &toolkitErr{status: http.StatusInternalServerError, msg: "INTERNAL_ERROR"})
		return
	}
	u, err := s.store.CreateUser(&store.User{Username: email, Email: email, Name: toolkitString(m, "displayName"),
		PasswordHash: hash, Claims: map[string]any{"email_verified": false}, SignedUp: true})
	switch {
	case errors.Is(err, store.ErrExists):
		writeToolkitError(w, toolkitFail("EMAIL_EXISTS", ""))
		return
	case err != nil:
		s.log.ErrorContext(r.Context(), "firebase sign-up: saving the user failed", "err", err)
		writeToolkitError(w, &toolkitErr{status: http.StatusInternalServerError, msg: "INTERNAL_ERROR"})
		return
	}
	s.provisionUser(r.Context(), trigUserCreated, u.ID)
	now := s.now()
	resp, terr := s.toolkitTokens(r.Context(), c, u, now, withMFA([]string{"pwd"}))
	if terr != nil {
		writeToolkitError(w, terr)
		return
	}
	_, _ = s.store.UpdateUser(u.ID, func(x *store.User) error { x.LastLogin = now.UTC(); return nil })
	writeJSON(w, http.StatusOK, map[string]any{
		"kind": "identitytoolkit#SignupNewUserResponse", "localId": u.ID, "email": u.Email,
		"idToken": resp["id_token"], "refreshToken": resp["refresh_token"], "expiresIn": s.toolkitExpiresIn(),
	})
}

// validSignUpEmail is a plain address: local part, @, domain, nothing else.
func validSignUpEmail(email string) bool {
	a, err := mail.ParseAddress(email)
	return err == nil && a.Address == email && a.Name == ""
}

// emailTaken says whether any user has this email, ignoring case.
func (s *Server) emailTaken(email string) bool {
	_, err := s.store.FindUser(func(u *store.User) bool { return strings.EqualFold(u.Email, email) })
	return err == nil
}
