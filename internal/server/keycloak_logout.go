package server

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// keycloakLogout is the realm's end-session endpoint. It follows the
// rules an app sees at a Keycloak realm: a post_logout_redirect_uri needs
// an id_token_hint or a client_id; a hint must be an ID token of this
// realm whose azp is the client_id given; the redirect URI must be one
// the client registered. A refusal is a 400 page that ends nothing.
// Without a hint for the browser's session the user confirms on a page
// first. A POST with refresh_token is the app's server-side logout.
func (s *Server) keycloakLogout(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if r.Method == http.MethodPost && r.PostForm.Has("refresh_token") {
		s.keycloakServerLogout(w, r)
		return
	}
	confirmed := r.Method == http.MethodPost && r.PostForm.Get("confirm") == "1"
	clientID, postLogout := r.Form.Get("client_id"), r.Form.Get("post_logout_redirect_uri")
	refused := func(msg string) {
		s.renderError(w, r, http.StatusBadRequest, "Sign-out refused", msg+". Nothing was signed out.")
	}
	var sid any
	if hint := r.Form.Get("id_token_hint"); hint != "" && !confirmed {
		_, claims, err := s.verifyIDTokenHint(hint)
		if err != nil || claims["iss"] != s.oidcIssuer {
			refused("Invalid parameter: id_token_hint")
			return
		}
		azp, _ := claims["azp"].(string)
		if azp == "" {
			azp, _ = claims["aud"].(string)
		}
		if clientID != "" && clientID != azp {
			refused("Invalid parameter: id_token_hint")
			return
		}
		clientID, sid = azp, claims["sid"]
	} else if postLogout != "" && clientID == "" {
		refused("Missing parameters: id_token_hint")
		return
	}
	final := ""
	if postLogout != "" {
		c, err := s.store.Client(clientID)
		if err != nil || !slices.Contains(c.PostLogoutRedirectURIs, postLogout) {
			refused("Invalid redirect uri")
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
	sess, _ := s.currentSession(r)
	switch {
	case sess == nil:
		// Nothing to end, so nothing to confirm.
	case confirmed:
		if !s.checkCSRF(r, sess) {
			s.renderError(w, r, http.StatusBadRequest, "Sign-out not confirmed",
				"The confirmation form was out of date, so you are still signed in. Go back to the application and sign out again.")
			return
		}
	case sid == nil || sid != sess.Handle:
		s.render(w, http.StatusOK, "keycloak_logout", page{Title: "Sign out", CSRF: sess.CSRF, D: map[string]string{
			"Action": r.URL.Path, "ClientID": clientID, "PostLogout": postLogout, "State": r.Form.Get("state"),
		}})
		return
	}
	s.logoutTo(w, r, final)
}

// keycloakServerLogout is the app's server-side sign-out with a refresh
// token of an authenticated client. A refresh token ends its session, as
// any sign-out does: the session's other apps are told, and its refresh
// tokens stop working (sessionEnded). An offline token ends that
// session's offline tokens and leaves the browser session. A refresh
// token of another client, or an unknown one, ends nothing.
func (s *Server) keycloakServerLogout(w http.ResponseWriter, r *http.Request) {
	client, oerr := s.authenticateClient(r)
	if oerr != nil {
		s.refuseClient(w, r, *oerr)
		return
	}
	rt := r.PostForm.Get("refresh_token")
	g, ok := s.refresh.get(rt)
	if !ok || g.ClientID != client.ID {
		tokenError(w, oauthError{http.StatusBadRequest, "invalid_grant", "Invalid refresh token"})
		return
	}
	if keycloakOffline(g) {
		s.keycloakEndRefresh(g.SID, true)
		s.refresh.del(rt)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var id string
	if g.SID != "" {
		s.sessions.each(func(k string, x *Session) {
			if x.Handle == g.SID {
				id = k
			}
		})
	}
	if ended, ok := s.sessions.take(id); ok && id != "" {
		s.endSessionNotify(r.Context(), ended)
	} else {
		// The browser session already ended: its refresh tokens go.
		s.keycloakEndRefresh(g.SID, false)
	}
	s.refresh.del(rt)
	w.WriteHeader(http.StatusNoContent)
}

// keycloakOffline reports whether a refresh grant is an offline token.
func keycloakOffline(g *refreshGrant) bool {
	return slices.Contains(strings.Fields(g.Scope), "offline_access")
}

// keycloakEndRefresh deletes the refresh tokens of session sid: the online
// ones, or with offline the offline ones. Grants already marked for a
// disabled, deleted or revoked user keep their mark, and with it their
// answer. It holds issuing, so a refresh in flight finishes first.
func (s *Server) keycloakEndRefresh(sid string, offline bool) {
	if sid == "" {
		return
	}
	s.issuing.Lock()
	defer s.issuing.Unlock()
	var toks []string
	s.refresh.each(func(k string, g *refreshGrant) {
		if g.SID == sid && keycloakOffline(g) == offline && !g.UserEnded && !g.UserRevoked && !g.Revoked {
			toks = append(toks, k)
		}
	})
	for _, k := range toks {
		s.refresh.del(k)
	}
}
