package server

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// The GitHub profile: GitHub's OAuth 2.0 (not OpenID Connect) at the paths
// GitHub Enterprise Server has on its host, /login/oauth/authorize,
// /login/oauth/access_token and /login/device/code, and the REST API's
// user endpoints under /api/v3. The token endpoint answers in GitHub's
// form (githubToken); tokens are opaque gho_ tokens. The settings come
// from cfg.GitHub().
var githubProfile = profile{
	name:     config.ProfileGitHub,
	label:    "GitHub",
	routes:   githubRoutes,
	overview: githubOverview,
	// Any port for a loopback redirect URI, as GitHub.
	loopbackAtAuthorize: true,
	authorize:           githubAuthorize,
	cancelParams: func(*Server) map[string]string {
		return map[string]string{"error": "access_denied", "error_description": "The user has denied your application access.",
			"error_uri": githubDocs + "/apps/managing-oauth-apps/troubleshooting-authorization-request-errors/#access-denied"}
	},
	opaqueAccess: true,
	opaquePrefix: "gho_",
	// Expiring tokens come with a refresh token; otherwise only with
	// offline_access (GitHub's per-sign-in opt-in).
	refreshPolicy: func(s *Server, _ *store.Client, _ tokenOpts) (bool, bool) {
		if s.cfg.GitHub().Expiring() {
			return true, true
		}
		return false, false
	},
	// Tokens that do not expire: a year (GitHub revokes unused ones then).
	accessTTL: func(s *Server, scope string) time.Duration {
		if s.cfg.GitHub().Expiring() || slices.Contains(strings.Fields(scope), "offline_access") {
			return 0
		}
		return 365 * 24 * time.Hour
	},
	grants: []string{"authorization_code", "refresh_token", deviceGrantType},
	tokenResponse: func(_ *Server, resp map[string]any, _ string, refreshTTL time.Duration) {
		if _, ok := resp["refresh_token"]; ok {
			resp["refresh_token_expires_in"] = int(refreshTTL.Seconds())
		}
	},
	refusals: map[refusal]oauthError{
		refusalUnknownClient: {400, "incorrect_client_credentials", "The client_id and/or client_secret passed are incorrect."},
		refusalClientSecret:  {400, "incorrect_client_credentials", "The client_id and/or client_secret passed are incorrect."},
		refusalCode:          {400, "bad_verification_code", "The code passed is incorrect or expired."},
		refusalPKCE:          {400, "bad_verification_code", "The code passed is incorrect or expired."},
		refusalPKCEMissing:   {400, "bad_verification_code", "The code passed is incorrect or expired."},
		refusalRedirectURI:   {400, "redirect_uri_mismatch", "The redirect_uri MUST match the registered callback URL for this application."},
		refusalRefresh:       {400, "bad_refresh_token", "The refresh token passed is incorrect or expired."},
	},
	device: githubDevice,
	noDPoP: true,
	faults: []option{{faultGitHubNullEmail, "GitHub: email null in /user"}, {faultGitHubUnverifiedEmail, "GitHub: the primary email not verified"}},
}

// githubDocs is the base of the error_uri values.
const githubDocs = "https://docs.github.com"

// githubErrorURIs are the error_uri of GitHub's token endpoint errors.
var githubErrorURIs = map[string]string{
	"incorrect_client_credentials": githubDocs + "/apps/managing-oauth-apps/troubleshooting-oauth-app-access-token-request-errors/#incorrect-client-credentials",
	"redirect_uri_mismatch":        githubDocs + "/apps/managing-oauth-apps/troubleshooting-authorization-request-errors/#redirect-uri-mismatch2",
	"bad_verification_code":        githubDocs + "/apps/managing-oauth-apps/troubleshooting-oauth-app-access-token-request-errors/#bad-verification-code",
	"bad_refresh_token":            githubDocs + "/apps/creating-github-apps/authenticating-with-a-github-app/refreshing-user-access-tokens",
}

// githubDevice is GitHub's device flow: every polling answer is a 200
// (githubAnswer), slow_down carries the new interval.
var githubDevice = &deviceStyle{urlMember: "verification_uri", slowDownInterval: true,
	errors: map[string]deviceError{
		pollPending:  {400, "authorization_pending", "The authorization request is still pending.", 0},
		pollSlowDown: {400, "slow_down", "Too many requests have been made in the same timeframe.", 0},
		pollDenied:   {400, "access_denied", "The authorization request was denied.", 0},
		pollExpired:  {400, "expired_token", "The device_code has expired.", 0},
		pollInvalid:  {400, "incorrect_device_code", "The device_code provided is not valid.", 0},
	}}

// The GitHub profile's faults; they have no effect under another profile.
const (
	faultGitHubNullEmail       = "github_null_email"
	faultGitHubUnverifiedEmail = "github_unverified_email"
)

func githubRoutes(s *Server) []route {
	rs := []route{
		{"/login/oauth/authorize", s.githubAuthorizeDefaults, ""},
		// No CORS alias: GitHub's token endpoint answers no preflight.
		{"POST /login/oauth/access_token", s.outageWrap("token", s.githubAnswer(s.handleToken, true)), ""},
		{"GET /api/v3/user", s.outageWrap("userinfo", s.githubUser), ""},
		{"GET /api/v3/user/emails", s.outageWrap("userinfo", s.githubEmails), ""},
	}
	if s.cfg.DeviceFlow.Enabled {
		rs = append(rs, route{"POST /login/device/code", s.outageWrap("device_authorization", s.githubAnswer(s.handleDeviceAuthorization, false)), ""})
	}
	return rs
}

// githubAuthorizeDefaults is GitHub's authorization path: GitHub apps send
// no response_type, which is always code there.
func (s *Server) githubAuthorizeDefaults(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		q := r.URL.Query()
		if !q.Has("response_type") && !q.Has("request_uri") && !q.Has("request") {
			q.Set("response_type", "code")
			r.URL.RawQuery = q.Encode()
		}
	}
	s.handleAuthorize(w, r)
}

// githubAuthorize reads GitHub's authorization parameters: login is the
// sign-in hint; PKCE is S256 only.
func githubAuthorize(_ *Server, q url.Values, p *Pending) (string, string) {
	if m := q.Get("code_challenge_method"); q.Has("code_challenge") && m != "S256" {
		return "invalid_request", "code_challenge_method must be S256: the plain code challenge method is not supported"
	}
	if l := q.Get("login"); l != "" {
		p.LoginHint = l
	}
	return "", ""
}

func githubOverview(s *Server) []option {
	return []option{
		{s.cfg.Issuer + "/login/oauth/authorize", "GitHub authorization URL"},
		{s.cfg.Issuer + "/api/v3", "GitHub API base URL"},
	}
}

// githubTokenChars are the characters of a GitHub token after its prefix.
const githubTokenChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// githubTokenString is a GitHub-style token: the prefix and 36 letters and
// digits, 40 characters with gho_.
func githubTokenString(prefix string) string {
	b := make([]byte, 36)
	rand.Read(b)
	for i := range b {
		b[i] = githubTokenChars[int(b[i])%len(githubTokenChars)]
	}
	return prefix + string(b)
}

// answerRecorder holds a handler's answer for githubAnswer.
type answerRecorder struct {
	header http.Header
	status int
	body   bytes.Buffer
	out    http.ResponseWriter
}

func (a *answerRecorder) Header() http.Header         { return a.header }
func (a *answerRecorder) Unwrap() http.ResponseWriter { return a.out }
func (a *answerRecorder) WriteHeader(status int) {
	if a.status == 0 {
		a.status = status
	}
}
func (a *answerRecorder) Write(p []byte) (int, error) {
	if a.status == 0 {
		a.status = http.StatusOK
	}
	return a.body.Write(p)
}

// githubAnswer runs h (the token endpoint or device authorization) and
// writes its answer in GitHub's form: every answer with status 200, errors
// with GitHub's error_uri, token answers with token_type bearer and the
// scope separated by commas and without id_token, form-encoded unless
// Accept asks for JSON or XML. token says h is the token endpoint.
func (s *Server) githubAnswer(h http.HandlerFunc, token bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// GitHub apps send no grant_type with a code.
		if token && r.ParseForm() == nil && !r.PostForm.Has("grant_type") && r.PostForm.Has("code") {
			r.PostForm.Set("grant_type", "authorization_code")
			r.Form.Set("grant_type", "authorization_code")
		}
		rec := &answerRecorder{header: http.Header{}, out: w}
		h(rec, r)
		var in map[string]any
		if json.Unmarshal(rec.body.Bytes(), &in) != nil {
			for k, v := range rec.header {
				w.Header()[k] = v
			}
			w.WriteHeader(max(rec.status, http.StatusOK))
			w.Write(rec.body.Bytes())
			return
		}
		var out [][2]string
		add := func(k string, v any) {
			switch x := v.(type) {
			case nil:
			case string:
				out = append(out, [2]string{k, x})
			case float64:
				out = append(out, [2]string{k, fmt.Sprint(int64(x))})
			default:
				out = append(out, [2]string{k, fmt.Sprint(x)})
			}
		}
		switch {
		case in["error"] != nil:
			add("error", in["error"])
			add("error_description", in["error_description"])
			if uri, ok := in["error_uri"]; ok {
				add("error_uri", uri)
			} else if code, _ := in["error"].(string); githubErrorURIs[code] != "" {
				add("error_uri", githubErrorURIs[code])
			}
			add("interval", in["interval"])
		case token:
			at, _ := in["access_token"].(string)
			add("access_token", at)
			_, refresh := in["refresh_token"]
			if refresh {
				add("expires_in", in["expires_in"])
				add("refresh_token", in["refresh_token"])
				add("refresh_token_expires_in", in["refresh_token_expires_in"])
			}
			sc, _ := in["scope"].(string)
			var scopes []string
			for _, x := range strings.Fields(sc) {
				if x != "openid" && x != "offline_access" {
					scopes = append(scopes, x)
				}
			}
			add("scope", strings.Join(scopes, ","))
			add("token_type", "bearer")
			if r.PostForm.Get("grant_type") == "refresh_token" && at != "" {
				s.githubEndOthers(at)
			}
		default:
			for _, k := range []string{"device_code", "user_code", "verification_uri", "expires_in", "interval"} {
				add(k, in[k])
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		accept := r.Header.Get("Accept")
		switch {
		case strings.Contains(accept, "application/json"):
			m := map[string]any{}
			for _, kv := range out {
				m[kv[0]] = in[kv[0]]
				if m[kv[0]] == nil || kv[0] == "scope" || kv[0] == "token_type" || kv[0] == "error_uri" {
					m[kv[0]] = kv[1]
				}
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			json.NewEncoder(w).Encode(m)
		case strings.Contains(accept, "application/xml"):
			w.Header().Set("Content-Type", "application/xml; charset=utf-8")
			var b strings.Builder
			b.WriteString("<OAuth>")
			for _, kv := range out {
				b.WriteString("<" + kv[0] + ">")
				xml.EscapeText(&b, []byte(kv[1]))
				b.WriteString("</" + kv[0] + ">")
			}
			b.WriteString("</OAuth>")
			w.Write([]byte(b.String()))
		default:
			v := url.Values{}
			var keys []string
			for _, kv := range out {
				v.Set(kv[0], kv[1])
				keys = append(keys, kv[0])
			}
			w.Header().Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
			w.Write([]byte(v.Encode()))
		}
	}
}

// githubEndOthers ends the other access tokens of the grant of the new
// access token at: GitHub invalidates the old token on a refresh.
func (s *Server) githubEndOthers(at string) {
	s.issuing.Lock()
	defer s.issuing.Unlock()
	g, ok := s.opaque.get(at)
	if !ok || g.Grant == "" {
		return
	}
	var old []string
	s.opaque.each(func(k string, o *opaqueGrant) {
		if o.Grant == g.Grant && k != at {
			old = append(old, k)
		}
	})
	for _, k := range old {
		s.opaque.del(k)
	}
}

// githubAPIToken is the opaque access token of a REST request (Bearer or
// token scheme) and its grant; ok is false after it wrote 401. A bound
// token is refused like an unknown one.
func (s *Server) githubAPIToken(w http.ResponseWriter, r *http.Request) (*opaqueGrant, *store.User, bool) {
	a := r.Header.Get("Authorization")
	tok := ""
	for _, scheme := range []string{"bearer ", "token "} {
		if len(a) > len(scheme) && strings.EqualFold(a[:len(scheme)], scheme) {
			tok = strings.TrimSpace(a[len(scheme):])
		}
	}
	g, found := s.opaque.get(tok)
	var u *store.User
	// A sender-constrained token (DPoP or a certificate, from IdPify's
	// own token endpoint) is never taken as a bearer token here.
	if found && s.now().Before(g.Expiry) && g.UserID != "" && g.JKT == "" && g.X5T == "" {
		u, _ = s.store.User(g.UserID)
	}
	if u == nil || u.Disabled {
		noteRefusal(w, "invalid_token", "the access token is unknown, expired or its user disabled")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"message": "Bad credentials",
			"documentation_url": githubDocs + "/rest", "status": "401"})
		return nil, nil, false
	}
	if c, err := s.store.Client(g.ClientID); err == nil {
		s.corsClient(r, c)
	}
	scopes := githubScopes(g.Scope)
	w.Header().Set("X-OAuth-Scopes", strings.Join(scopes, ", "))
	return g, u, true
}

// githubScopes are a grant's GitHub scopes, without openid and
// offline_access.
func githubScopes(scope string) []string {
	var out []string
	for _, x := range strings.Fields(scope) {
		if x != "openid" && x != "offline_access" {
			out = append(out, x)
		}
	}
	return out
}

// githubID is a user's numeric GitHub ID: 8 digits from the user ID, the
// same on every start.
func githubID(userID string) int64 {
	sum := sha256.Sum256([]byte("idpify-github-id\x00" + userID))
	return 10000000 + int64(binary.BigEndian.Uint64(sum[:8])%90000000)
}

// githubFault is the fault of the token's client ("" for none or another
// profile's).
func (s *Server) githubFault(g *opaqueGrant) string {
	if c, err := s.store.Client(g.ClientID); err == nil {
		return c.Fault
	}
	return ""
}

// githubUser is GET /api/v3/user: the token's user in GitHub's form.
func (s *Server) githubUser(w http.ResponseWriter, r *http.Request) {
	g, u, ok := s.githubAPIToken(w, r)
	if !ok {
		return
	}
	w.Header().Set("X-Accepted-OAuth-Scopes", "")
	id := githubID(u.ID)
	var email any
	if u.Email != "" && s.githubFault(g) != faultGitHubNullEmail {
		email = u.Email
	}
	var name any
	if u.Name != "" {
		name = u.Name
	}
	created := u.CreatedAt.UTC().Format(time.RFC3339)
	writeJSON(w, http.StatusOK, map[string]any{
		"login": u.Username, "id": id, "node_id": "U_" + base64.RawStdEncoding.EncodeToString(binary.BigEndian.AppendUint64(nil, uint64(id))),
		"avatar_url": s.cfg.Issuer + "/static/favicon.svg", "html_url": s.cfg.Issuer + "/" + url.PathEscape(u.Username),
		"type": "User", "site_admin": false, "name": name, "email": email, "created_at": created, "updated_at": created,
	})
}

// githubEmails is GET /api/v3/user/emails: the user's address, for a
// token with user:email or user.
func (s *Server) githubEmails(w http.ResponseWriter, r *http.Request) {
	g, u, ok := s.githubAPIToken(w, r)
	if !ok {
		return
	}
	w.Header().Set("X-Accepted-OAuth-Scopes", "user, user:email")
	scopes := githubScopes(g.Scope)
	if !slices.Contains(scopes, "user:email") && !slices.Contains(scopes, "user") {
		noteRefusal(w, "insufficient_scope", "the token lacks the user:email scope")
		writeJSON(w, http.StatusNotFound, map[string]string{"message": "Not Found",
			"documentation_url": githubDocs + "/rest/users/emails#list-email-addresses-for-the-authenticated-user", "status": "404"})
		return
	}
	out := []map[string]any{}
	if u.Email != "" {
		out = append(out, map[string]any{"email": u.Email, "primary": true,
			"verified": s.githubFault(g) != faultGitHubUnverifiedEmail, "visibility": "private"})
	}
	writeJSON(w, http.StatusOK, out)
}
