package server

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// deviceStyle is how a provider answers the device flow at its own paths
// (a profile's device field; nil, or a request off the provider surface,
// keeps IdPify's RFC 8628 answers).
type deviceStyle struct {
	// urlMember names the verification URI: verification_uri, or
	// Google's verification_url. complete adds verification_uri_complete,
	// message Entra's message.
	urlMember         string
	complete, message bool
	// noSlowDown answers polling too fast as still pending (Entra lists no
	// slow_down).
	noSlowDown bool
	// errors are the refusals per poll result (pollPending, pollSlowDown,
	// pollDenied, pollExpired, pollInvalid); a result without an entry
	// keeps IdPify's.
	errors map[string]deviceError
	// scopes, when set, are the only scopes the device authorization path
	// accepts (invalid_scope otherwise).
	scopes []string
	// slowDownInterval adds the new polling interval to slow_down
	// (GitHub's interval member).
	slowDownInterval bool
}

// deviceError is one polling refusal: status, error, description (with %d
// for the polling interval in seconds, "" for IdPify's) and the AADSTS code
// for Entra's error body (0 for none).
type deviceError struct {
	status     int
	code, desc string
	aadsts     int
}

// The providers' device flows (docs/profiles.md).
var (
	entraDevice = &deviceStyle{urlMember: "verification_uri", message: true, noSlowDown: true,
		errors: map[string]deviceError{
			pollPending: {400, "authorization_pending", "OAuth 2.0 device flow error. Authorization is pending. Continue polling.", 70016},
			pollDenied:  {400, "authorization_declined", "The user declined the authorization request.", 65004},
			pollExpired: {400, "expired_token", "Verification code expired.", 70019},
			pollInvalid: {400, "bad_verification_code", "Invalid verification code: the device code was not recognized.", 70018},
		}}
	googleDevice = &deviceStyle{urlMember: "verification_url", scopes: []string{"openid", "email", "profile"},
		errors: map[string]deviceError{
			pollPending:  {428, "authorization_pending", "Precondition Required", 0},
			pollSlowDown: {403, "slow_down", "Forbidden", 0},
			pollDenied:   {403, "access_denied", "Forbidden", 0},
			pollExpired:  {400, "expired_token", "Bad Request", 0},
		}}
	oktaDevice = &deviceStyle{urlMember: "verification_uri", complete: true,
		errors: map[string]deviceError{
			pollPending: {400, "authorization_pending", "The device authorization is pending. Please try again later.", 0},
		}}
	auth0Device = &deviceStyle{urlMember: "verification_uri", complete: true,
		errors: map[string]deviceError{
			pollPending:  {403, "authorization_pending", "User has yet to authorize device code.", 0},
			pollSlowDown: {429, "slow_down", "You are polling faster than the specified interval of %d seconds.", 0},
			pollDenied:   {403, "access_denied", "User cancelled the confirmation prompt.", 0},
			pollExpired:  {403, "expired_token", "", 0},
		}}
)

// deviceStyleFor is the profile's device style for r, nil off the
// provider surface.
func (s *Server) deviceStyleFor(r *http.Request) *deviceStyle {
	if s.prof.device == nil || !s.onProviderSurface(r) {
		return nil
	}
	return s.prof.device
}

// deviceAnswer is the device authorization response in the style (nil:
// IdPify's, with every member).
func deviceAnswer(st *deviceStyle, deviceCode, shown, uri string, lifetime, interval time.Duration) map[string]any {
	out := map[string]any{"device_code": deviceCode, "user_code": shown,
		"expires_in": int(lifetime.Seconds()), "interval": int(interval.Seconds())}
	complete := uri + "?user_code=" + url.QueryEscape(shown)
	message := fmt.Sprintf("To sign in, use a web browser to open the page %s and enter the code %s to authenticate.", uri, shown)
	if st == nil {
		out["verification_uri"], out["verification_uri_complete"], out["message"] = uri, complete, message
		return out
	}
	out[st.urlMember] = uri
	if st.complete {
		out["verification_uri_complete"] = complete
	}
	if st.message {
		out["message"] = message
	}
	return out
}

// deviceScopeRefused names a scope the style does not allow, "" for none.
func (st *deviceStyle) deviceScopeRefused(scope string) string {
	if st == nil || st.scopes == nil {
		return ""
	}
	for _, sc := range strings.Fields(scope) {
		if !slices.Contains(st.scopes, sc) {
			return sc
		}
	}
	return ""
}

// devicePollError answers a polling refusal in the style, else with e.
func (s *Server) devicePollError(w http.ResponseWriter, r *http.Request, st *deviceStyle, result string, interval time.Duration, e oauthError) {
	if st != nil {
		if result == pollSlowDown && st.noSlowDown {
			result = pollPending
		}
		if d, ok := st.errors[result]; ok {
			e.status, e.code = d.status, d.code
			if d.desc != "" {
				e.desc = d.desc
				if strings.Contains(d.desc, "%d") {
					e.desc = fmt.Sprintf(d.desc, int(interval.Seconds()))
				}
			}
			if result == pollSlowDown && st.slowDownInterval {
				writeJSON(w, e.status, map[string]any{"error": e.code, "error_description": e.desc, "interval": int(interval.Seconds())})
				return
			}
			s.tokenErrorCode(w, r, e, d.aadsts)
			return
		}
	}
	tokenError(w, e)
}
