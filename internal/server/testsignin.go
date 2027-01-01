package server

// Browser sign-in through the test API: a one-time link that signs a
// browser in as a chosen user, so browser tests skip the sign-in pages
// while the app's own flow still runs.

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mortenskou/idpify/internal/store"
)

// signInLink is an unused sign-in link, stored under its token.
type signInLink struct {
	UserID   string
	AMR      []string
	ReturnTo string
}

// signInLinkTTL is how long a sign-in link works.
const signInLinkTTL = 60 * time.Second

// testAMR checks a test API amr list and gives the default ["pwd"] for an
// empty one; the string is the refusal, or "".
func testAMR(amr []string) ([]string, string) {
	if len(amr) == 0 {
		return []string{"pwd"}, ""
	}
	for _, m := range amr {
		if !slices.Contains([]string{"pwd", "otp", "hwk", "user"}, m) {
			return nil, fmt.Sprintf("amr %q is not one of: pwd, otp, hwk, user", m)
		}
	}
	return amr, ""
}

// handleTestSignInLink is POST /test/users/{username}/sign-in: it makes a
// one-time link that signs a browser in as the user.
func (s *Server) handleTestSignInLink(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AMR      []string `json:"amr"`
		ReturnTo string   `json:"return_to"`
	}
	if !decodeTestBody(w, r, &req, true) {
		return
	}
	u, err := s.store.UserByUsername(r.PathValue("username"))
	if err != nil {
		userStoreError(w, store.ErrNotFound)
		return
	}
	if u.Disabled {
		testAPIError(w, http.StatusBadRequest, "the user is disabled; enable it first")
		return
	}
	amr, msg := testAMR(req.AMR)
	if msg != "" {
		testAPIError(w, http.StatusBadRequest, msg)
		return
	}
	ret := cmp.Or(req.ReturnTo, "/account")
	if safeReturn(ret) != ret {
		testAPIError(w, http.StatusBadRequest, "return_to must be a local path that starts with a single /, such as /authorize?client_id=…, without a backslash or control character")
		return
	}
	token := store.RandomToken(32)
	s.signInLinks.put(token, &signInLink{UserID: u.ID, AMR: amr, ReturnTo: ret}, signInLinkTTL)
	writeJSON(w, http.StatusOK, map[string]any{"url": s.cfg.Issuer + "/test/sign-in/" + token, "expires_in": int(signInLinkTTL / time.Second)})
}

// handleTestSignIn is GET /test/sign-in/{token}, opened by the browser
// without the API key: the token is the credential. It works once.
func (s *Server) handleTestSignIn(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	l, ok := s.signInLinks.take(r.PathValue("token"))
	var u *store.User
	if ok {
		if x, err := s.store.User(l.UserID); err == nil && !x.Disabled {
			u = x
		}
	}
	if u == nil {
		s.renderError(w, r, http.StatusBadRequest, "Sign-in link not valid",
			"This sign-in link is invalid, expired or already used, or its user is disabled or deleted. Ask the test API for a new one.")
		return
	}
	sess := s.createSession(w, r, u.ID, s.now(), withMFA(l.AMR))
	s.event(r.Context(), evSignIn, u.Username, "", map[string]any{"amr": sess.AMR, "method": "test_link"})
	_, _ = s.store.UpdateUser(u.ID, func(x *store.User) error { x.LastLogin = s.now().UTC(); return nil })
	s.log.InfoContext(r.Context(), "test API sign-in link used", "user", u.Username, "amr", strings.Join(l.AMR, " "))
	http.Redirect(w, r, l.ReturnTo, http.StatusSeeOther)
}
