package server

import (
	"net/url"
	"slices"
	"strings"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// OpenID Connect Front-Channel Logout 1.0: when a browser's session ends at
// the IdP (/logout, the Entra tenant logout path, a SAML LogoutRequest), the
// last page of that logout loads each client's front-channel logout URI in
// a hidden, sandboxed frame. The frames are computed once, where the session
// ends, and travel in the logoutState through any SAML redirects. Sessions
// ended without the browser (revoke, disabled user, SOAP) get no frames.

// logoutFrame is one client's frame on the signed-out page.
type logoutFrame struct {
	Client string // display name
	URL    string // the frame's src
	Origin string // scheme://host[:port], for the page's frame-src
}

// frontchannelFrames returns a frame for each client the ended session
// served that has a front-channel logout URI, in the order they were used.
func (s *Server) frontchannelFrames(sess *Session) []logoutFrame {
	if sess == nil {
		return nil
	}
	var out []logoutFrame
	for _, app := range sess.Apps {
		id, ok := strings.CutPrefix(app, "oidc:")
		if !ok {
			continue
		}
		c, err := s.store.Client(id)
		if err != nil || c.FrontchannelLogoutURI == "" {
			continue
		}
		// Checked when saved; checked again because the origin goes into
		// the page's content security policy, and a data file can be
		// edited by hand.
		if !config.ValidFrontchannelLogoutURI(c.FrontchannelLogoutURI) {
			s.log.Warn("front-channel logout: invalid URI skipped", "client", c.ID, "uri", c.FrontchannelLogoutURI)
			continue
		}
		u, _ := url.Parse(c.FrontchannelLogoutURI)
		out = append(out, logoutFrame{
			Client: displayName(c.Name, c.ID),
			URL:    s.frontchannelURL(c, u, sess),
			Origin: strings.ToLower(u.Scheme + "://" + u.Host),
		})
	}
	return out
}

// frontchannelURL is the frame URL for client c: its URI as registered, or
// with iss and sid added to the query when the client asks for them. The
// frontchannel_* faults add them in any case, with a wrong value: a fault
// that changed nothing would test nothing.
func (s *Server) frontchannelURL(c *store.Client, u *url.URL, sess *Session) string {
	iss, sid := s.oidcIssuer, sess.Handle
	switch c.Fault {
	case faultFrontchannelWrongIss:
		iss += "/wrong-issuer"
	case faultFrontchannelWrongSid:
		sid = store.RandomToken(9) // as long as a real one, of no session
	default:
		if !c.FrontchannelLogoutSessionRequired {
			return c.FrontchannelLogoutURI
		}
	}
	q := u.Query()
	q.Set("iss", iss)
	q.Set("sid", sid)
	v := *u
	v.RawQuery = q.Encode()
	return v.String()
}

// cspWithFrames is basePolicy with frame-src listing exactly the frames'
// origins, de-duplicated and sorted. The origins come from URIs that passed
// config.ValidFrontchannelLogoutURI, so each is one source expression.
func cspWithFrames(frames []logoutFrame) string {
	var origins []string
	for _, f := range frames {
		origins = append(origins, f.Origin)
	}
	slices.Sort(origins)
	return basePolicy + "; frame-src " + strings.Join(slices.Compact(origins), " ")
}

// frameNames returns the frames' client names, for the "Notified" list.
func frameNames(frames []logoutFrame) []string {
	var out []string
	for _, f := range frames {
		out = append(out, f.Client)
	}
	return out
}
