package server

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/mortenskou/idpify/internal/store"
)

// Consent: a client with Consent set gets a user's data only after the user
// has agreed, on the consent page, to every scope it asks for. The answer
// is stored per client in User.Consents and covers those scopes from then
// on; prompt=consent asks again anyway. Asking is the last step before a
// code is issued, after sign-in and any second factor.

// scopeDescriptions says in plain words what each scope gives the app.
// Other scopes are shown by name.
var scopeDescriptions = map[string]string{
	"openid":         "Sign you in",
	"profile":        "Your name and username",
	"email":          "Your email address",
	"groups":         "The groups you belong to",
	"offline_access": "Keep access when you are not using the app",
}

// needsConsent reports whether the user must agree before client gets the
// scopes: the client asks for consent, and either force is set (prompt=
// consent) or a scope is not covered by what the user agreed to.
func needsConsent(c *store.Client, u *store.User, scope string, force bool) bool {
	if !c.Consent {
		return false
	}
	given, ok := u.Consents[c.ID]
	if force || !ok {
		return true
	}
	agreed := given.Scopes
	for sc := range strings.FieldsSeq(scope) {
		if !slices.Contains(agreed, sc) {
			return true
		}
	}
	return false
}

// consentScope is a scope on the consent page: its description, and the
// scope's name as Detail when the description does not show it.
type consentScope struct {
	Name, Description, Detail string
	// Fixed: openid or one of the client's required scopes, shown without
	// a checkbox.
	Fixed bool
}

// fixedScopes are the scopes a consent page grants whatever the form
// posts: openid and the client's required scopes.
func (s *Server) fixedScopes(c *store.Client) []string {
	out := append([]string{"openid"}, s.prof.defaultScopes...)
	if c != nil {
		out = append(out, c.RequiredScopes...)
	}
	return out
}

// describeScopes describes each scope for the consent page. An API scope,
// resolved as resolveScope does, reads "Use {API name}: {scope}", and
// .default "Use {API name}".
func (s *Server) describeScopes(scope string, fixed []string) []consentScope {
	var out []consentScope
	for sc := range strings.FieldsSeq(scope) {
		d, detail := scopeDescriptions[sc], sc
		if name, ok := strings.CutPrefix(sc, claimItemPrefix); ok {
			d = claimDescriptions[name]
		}
		if id, name, ok := apiScopeParts(s.unprefixScope(sc)); d == "" && ok {
			if c, err := s.store.Client(id); err == nil && len(c.APIScopes) > 0 {
				d = "Use " + displayName(c.Name, c.ID)
				if name != ".default" {
					d += ": " + name
				}
			}
		}
		if d == "" {
			d, detail = sc, ""
		}
		out = append(out, consentScope{sc, d, detail, slices.Contains(fixed, sc)})
	}
	return out
}

// clientFixedScopes is fixedScopes of the client id, or openid alone when
// it is gone.
func (s *Server) clientFixedScopes(id string) []string {
	c, _ := s.store.Client(id)
	return s.fixedScopes(c)
}

// askConsent binds the pending request to the session that must answer it
// and sends the browser to the consent page.
func (s *Server) askConsent(w http.ResponseWriter, r *http.Request, p *Pending, sess *Session) {
	s.pending.update(p.ID, func(x *Pending) { x.ConsentSession = sess.ID })
	http.Redirect(w, r, "/consent?req="+url.QueryEscape(p.ID), http.StatusSeeOther)
}

// consentRequest returns the pending request the consent page is for, if
// the browser's session is the one it was bound to.
func (s *Server) consentRequest(r *http.Request, id string, sess *Session) (*Pending, bool) {
	p, ok := s.pending.get(id)
	if !ok || p.Kind != "oidc" || sess == nil || p.ConsentSession != sess.ID {
		return nil, false
	}
	return p, true
}

func (s *Server) consentExpired(w http.ResponseWriter, r *http.Request) {
	s.renderError(w, r, http.StatusBadRequest, "Request expired", "This request for your consent expired or belongs to another sign-in. Go back to the application and try again.")
}

func (s *Server) handleConsentPage(w http.ResponseWriter, r *http.Request) {
	sess, u := s.currentSession(r)
	p, ok := s.consentRequest(r, r.URL.Query().Get("req"), sess)
	if !ok {
		s.consentExpired(w, r)
		return
	}
	c, _ := s.store.Client(p.ClientID)
	items := p.Scope
	if c != nil {
		items = consentItems(c, p)
	}
	s.render(w, http.StatusOK, "consent", page{Title: "Allow access", Session: sess, User: u,
		D: map[string]any{"AppName": p.AppName, "Req": p.ID, "Scopes": s.describeScopes(items, s.fixedScopes(c))}})
}

func (s *Server) handleConsentAnswer(w http.ResponseWriter, r *http.Request) {
	sess, u := s.currentSession(r)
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
	// What was asked: the scopes and the claims beyond them.
	requested := p.Scope
	if c, err := s.store.Client(p.ClientID); err == nil {
		requested = consentItems(c, p)
	}
	// Allow with nothing granted is a Decline.
	granted, ok := grantedScope(requested, r.PostForm, s.clientFixedScopes(p.ClientID))
	if r.PostFormValue("decision") != "allow" || !ok {
		s.pending.del(p.ID)
		s.oidcErrorRedirect(w, r, p, "access_denied", "the user declined")
		return
	}
	if err := s.storeConsent(u.ID, p.ClientID, requested, granted); err != nil {
		s.storeError(w, r, err, "Your account no longer exists.")
		return
	}
	s.pending.del(p.ID)
	// Everything issued from here on reads the granted scope. The copy
	// leaves the cached request as it was.
	q := *p
	var claims []string
	q.Scope, claims = splitConsent(granted)
	q.Claims = narrowClaims(p.Claims, q.Scope, claims)
	s.issueAuthorizationResponse(w, r, &q, sess)
}

// grantedScope is the scope the user granted on a consent page: the
// requested scopes that are openid or among the posted scope values, in the
// request's order. Posted values that were not requested are ignored, so a
// tampered form cannot widen the grant. A form without scope_choice (an
// older form or a script that only posts decision=allow) grants every
// requested scope. ok is false when scopes were requested and none is
// granted; a request without a scope has nothing to refuse.
func grantedScope(requested string, form url.Values, fixed []string) (scope string, ok bool) {
	if !form.Has("scope_choice") || strings.TrimSpace(requested) == "" {
		return requested, true
	}
	chosen := form["scope"]
	var out []string
	for sc := range strings.FieldsSeq(requested) {
		if (sc == "openid" || slices.Contains(fixed, sc) || slices.Contains(chosen, sc)) && !slices.Contains(out, sc) {
			out = append(out, sc)
		}
	}
	return strings.Join(out, " "), len(out) > 0
}

// consentAfterAnswer is the stored consent after the user answered a page
// that showed the requested scopes: every requested scope takes the answer
// (granted ones are kept or added, unchecked ones removed), and scopes the
// page did not show stay. The stored order is kept; new scopes go last.
func consentAfterAnswer(stored []string, requested, granted string) []string {
	asked, given := strings.Fields(requested), strings.Fields(granted)
	var out []string
	for _, sc := range stored {
		if !slices.Contains(asked, sc) || slices.Contains(given, sc) {
			out = append(out, sc)
		}
	}
	for _, sc := range given {
		if !slices.Contains(out, sc) {
			out = append(out, sc)
		}
	}
	return out
}

// storeConsent records the user's answer for the client: granted out of
// requested (see consentAfterAnswer).
func (s *Server) storeConsent(userID, clientID, requested, granted string) error {
	_, err := s.store.UpdateUser(userID, func(x *store.User) error {
		if x.Consents == nil {
			x.Consents = map[string]store.Consent{}
		}
		scopes := consentAfterAnswer(slices.Clone(x.Consents[clientID].Scopes), requested, granted)
		x.Consents[clientID] = store.Consent{Scopes: scopes, GrantedAt: s.now().UTC()}
		return nil
	})
	return err
}
