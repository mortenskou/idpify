package server

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

// The Google profile: Google's issuer (or the configured one), Google's
// endpoint paths next to IdPify's, the PEM certificate map Google's
// libraries fetch, and Google's discovery. The settings come from
// cfg.Google().
var googleProfile = profile{
	accountPicker: "Choose an account",
	name:          config.ProfileGoogle,
	label:         "Google",
	// Google: a suspended account's OAuth grants come back when it is
	// restored.
	reenableKeepsRefresh: true,
	issuer: func(cfg *config.Config) string {
		if cfg.Google().Issuer == config.IssuerLocal {
			return ""
		}
		return googleIssuer
	},
	routes:        googleRoutes,
	device:        googleDevice,
	userinfoShape: googleUserinfoShape,
	discovery:     googleDiscovery,
	overview: func(s *Server) []option {
		iss := s.cfg.Issuer
		return []option{
			{s.oidcIssuer, "Google issuer"},
			{iss + "/.well-known/openid-configuration", "Google discovery"},
			{iss + "/oauth2/v3/certs", "Google JWKS"},
			{iss + "/oauth2/v1/certs", "Google PEM certificates"},
			{iss + "/tokeninfo", "Google tokeninfo"},
		}
	},
	claims: googleClaims,
	fault:  googleFault,
	// Access tokens are opaque, checked at tokeninfo or userinfo.
	opaqueAccess: true,
	// Google's libraries revoke without client authentication.
	publicRevoke: true,
	// A refresh token comes with access_type=offline, and is not rotated.
	refreshPolicy: googleRefresh,
	keepRefresh:   true,
	authorize:     googleAuthorize,
	// /token, /revoke and root discovery are Google's. Google's token
	// endpoint has only these grants (server-to-server access uses
	// service-account JWTs), and Google has no DPoP, introspection (it has
	// tokeninfo), registration or PAR.
	providerRoot: func(*Server) []string { return []string{"/token", "/revoke", discoveryPath, oauthMetadataPath} },
	grants:       []string{"authorization_code", "refresh_token", deviceGrantType},
	noDiscovery: []string{"introspection_endpoint", "registration_endpoint", "pushed_authorization_request_endpoint",
		"require_pushed_authorization_requests"},
	noDPoP:  true,
	subject: func(_ *Server, id string) string { return googleSubject(id) },
	userBySubject: func(s *Server, sub string) (*store.User, error) {
		// A test IdP has few users, so a scan is fine.
		for _, u := range s.store.Users() {
			if googleSubject(u.ID) == sub {
				return u, nil
			}
		}
		return nil, store.ErrNotFound
	},
	faults: []option{
		{faultGoogleWrongHD, "Google: hd of another Workspace domain"},
		{faultGoogleEmailUnverified, "Google: email_verified false"},
		{faultGoogleIssuerWithoutScheme, "Google: iss without https://"},
		{faultGoogleNoRefreshToken, "Google: no refresh token despite access_type=offline"},
	},
}

// The Google profile's faults; they have no effect under another profile.
const (
	// faultGoogleWrongHD puts another domain in hd.
	faultGoogleWrongHD = "google_wrong_hd"
	// faultGoogleEmailUnverified makes email_verified false.
	faultGoogleEmailUnverified = "google_email_unverified"
	// faultGoogleIssuerWithoutScheme writes the ID token's iss without
	// its scheme, the other form Google issues.
	faultGoogleIssuerWithoutScheme = "google_issuer_without_scheme"
	// faultGoogleNoRefreshToken leaves the refresh token out, as Google
	// does after the first consent.
	faultGoogleNoRefreshToken = "google_no_refresh_token"
)

// googleIssuer is the issuer Google's ID tokens carry and Google's
// libraries compare.
const googleIssuer = "https://accounts.google.com"

// googleRoutes are Google's paths that IdPify does not already serve, all
// literal. /token, /revoke and discovery are IdPify's root paths. The
// endpoints a browser app calls answer CORS as the root path they stand
// for; the authorization endpoints, which a browser navigates to, and the
// PEM map (no endpoint of the CORS table) answer none.
func googleRoutes(s *Server) []route {
	rs := []route{
		{"/o/oauth2/v2/auth", s.handleAuthorize, ""},
		{"/o/oauth2/auth", s.handleAuthorize, ""},
		{"/v1/userinfo", s.handleUserinfo, "/userinfo"},
		{"/oauth2/v3/userinfo", s.handleUserinfo, "/userinfo"},
		{"GET /oauth2/v3/certs", s.handleLongJWKS, "/jwks"},
		{"GET /oauth2/v1/certs", s.outageWrap("jwks", s.handleCertMap), ""},
		{"/tokeninfo", s.handleTokenInfo, ""},
		{"/oauth2/v3/tokeninfo", s.handleTokenInfo, ""},
		{"/o/oauth2/revoke", s.outageWrap("revoke", s.googleRevoke), ""},
	}
	// Google's older userinfo, still called by many sign-in libraries;
	// googleUserinfoShape gives its fields.
	for _, p := range googleV2UserinfoPaths {
		rs = append(rs, route{p, s.handleUserinfo, "/userinfo"})
	}
	// Google's device authorization endpoint, beside IdPify's /device
	// pages (POST only, which none of them is).
	if s.cfg.DeviceFlow.Enabled {
		rs = append(rs, route{"POST " + googleDevicePath, s.handleDeviceAuthorization, "/device_authorization"})
	}
	return rs
}

// googleDevicePath is Google's device authorization endpoint.
const googleDevicePath = "/device/code"

// googleV2UserinfoPaths answer with Google's v2 userinfo fields.
var googleV2UserinfoPaths = []string{"/oauth2/v2/userinfo", "/userinfo/v2/me"}

// googleUserinfoShape is the profile's userinfoShape: Google's v2 fields
// at its v2 paths.
func googleUserinfoShape(path string) func(map[string]any) map[string]any {
	if slices.Contains(googleV2UserinfoPaths, path) {
		return googleUserinfoV2
	}
	return nil
}

// googleUserinfoV2 is the answer of Google's oauth2/v2/userinfo: id for
// sub, verified_email for email_verified, and only its other fields.
func googleUserinfoV2(claims map[string]any) map[string]any {
	out := map[string]any{"id": claims["sub"]}
	if e, ok := claims["email"]; ok {
		out["email"], out["verified_email"] = e, claims["email_verified"]
	}
	for _, k := range []string{"name", "given_name", "family_name", "picture", "locale", "hd"} {
		if v, ok := claims[k]; ok {
			out[k] = v
		}
	}
	return out
}

// googleDiscovery lists Google's paths, on IdPify's host, in the root
// discovery document, and the claims the profile adds.
func googleDiscovery(s *Server, doc map[string]any) {
	iss := s.cfg.Issuer
	doc["authorization_endpoint"] = iss + "/o/oauth2/v2/auth"
	doc["userinfo_endpoint"] = iss + "/v1/userinfo"
	doc["jwks_uri"] = iss + "/oauth2/v3/certs"
	if _, ok := doc["device_authorization_endpoint"]; ok {
		doc["device_authorization_endpoint"] = iss + googleDevicePath
	}
	if c, ok := doc["claims_supported"].([]string); ok {
		doc["claims_supported"] = append(c, "given_name", "family_name", "picture", "locale", "hd")
	}
}

// keyCacheControl is how long verifiers may cache the key sets the Google
// and Firebase profiles publish, as Google's own are served.
const keyCacheControl = "public, max-age=3600"

// handleLongJWKS is the JWKS with Google's cache lifetime.
func (s *Server) handleLongJWKS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", keyCacheControl)
	_ = json.NewEncoder(w).Encode(s.keys().set.JWKS())
}

// handleCertMap is the X.509 form of the RSA keys: a JSON object from each
// published key ID to its self-signed certificate in PEM, what Google's
// libraries and the Firebase Admin SDKs fetch.
func (s *Server) handleCertMap(w http.ResponseWriter, r *http.Request) {
	ks := s.keys()
	out := map[string]string{ks.current.signer.KID: string(certPEM(ks.current.certDER))}
	for _, p := range ks.previous {
		out[p.signer.KID] = string(certPEM(p.certDER))
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", keyCacheControl)
	_ = json.NewEncoder(w).Encode(out)
}

// googleSubject is a user's Google sub: the user ID when it is 1 to 21
// ASCII digits (so fixtures can pin one), otherwise "1" and the first 8
// bytes of SHA-256 over a domain label and the ID, as a 20-digit decimal:
// 21 digits like Google's, never a leading zero, the same on every start.
func googleSubject(id string) string {
	if len(id) >= 1 && len(id) <= 21 && strings.Trim(id, "0123456789") == "" {
		return id
	}
	sum := sha256.Sum256([]byte("idpify-google-sub\x00" + id))
	return fmt.Sprintf("1%020d", binary.BigEndian.Uint64(sum[:8]))
}

// googleClaims adds Google's claims to ID tokens and userinfo:
// email_verified a boolean, given_name and family_name with the profile
// scope (custom claims of those names, else the name split at its first
// space), and hd for a user whose email domain is a hosted domain (unless
// a custom claim sets one). It runs after the custom claims, so a custom
// claim cannot override what it sets; it leaves custom given_name,
// family_name and hd alone.
func googleClaims(s *Server, c claimCtx, m map[string]any) {
	if c.kind == claimsAccessToken || c.user == nil {
		return // access tokens are opaque
	}
	u := c.user
	if _, ok := m["email"]; ok {
		m["email_verified"] = true
	}
	if slices.Contains(strings.Fields(c.scope), "profile") {
		given, family, _ := strings.Cut(strings.TrimSpace(u.Name), " ")
		family = strings.TrimSpace(family)
		for k, v := range map[string]string{"given_name": given, "family_name": family} {
			if _, custom := u.Claims[k]; !custom && v != "" {
				m[k] = v
			}
		}
	}
	if _, custom := u.Claims["hd"]; !custom {
		if hd := googleHD(s, u); hd != "" {
			m["hd"] = hd
		}
	}
}

// googleHD is the user's hosted domain: a custom hd claim, else the email
// address's domain when it is one of the configured hosted domains.
func googleHD(s *Server, u *store.User) string {
	if v, ok := u.Claims["hd"].(string); ok {
		return v
	}
	if _, domain, ok := strings.Cut(u.Email, "@"); ok && slices.Contains(s.cfg.Google().HostedDomains, strings.ToLower(domain)) {
		return strings.ToLower(domain)
	}
	return ""
}

// googleFault applies the Google faults to ID tokens and userinfo:
// another hd, email_verified false, or (ID tokens) iss without its scheme.
func googleFault(s *Server, c claimCtx, m map[string]any) {
	if c.kind == claimsAccessToken {
		return // access tokens are opaque
	}
	switch c.client.Fault {
	case faultGoogleWrongHD:
		m["hd"] = "wrong-hd.example"
	case faultGoogleEmailUnverified:
		if _, ok := m["email_verified"]; ok {
			m["email_verified"] = false
		}
	case faultGoogleIssuerWithoutScheme:
		if iss, ok := m["iss"].(string); ok && c.kind == claimsIDToken {
			if _, rest, ok := strings.Cut(iss, "://"); ok {
				m["iss"] = rest
			}
		}
	}
}

// googleUserByHint is the username of the user a login_hint names, by
// Google sub or email address (in any letter case), or "".
func googleUserByHint(s *Server, hint string) string {
	if hint == "" {
		return ""
	}
	for _, u := range s.store.Users() {
		if googleSubject(u.ID) == hint || (u.Email != "" && strings.EqualFold(u.Email, hint)) {
			return u.Username
		}
	}
	return ""
}

// googleAuthorize reads Google's authorization parameters: login_hint is a
// sub or an email address, turned into the username the sign-in page
// shows. access_type is online (the default) or offline, which the code
// records for its refresh token. include_granted_scopes and hd are accepted and ignored (hd is
// only a hint for Google's account chooser).
func googleAuthorize(s *Server, q url.Values, p *Pending) (string, string) {
	switch q.Get("access_type") {
	case "", "online":
	case "offline":
		p.Offline = true
	default:
		return "invalid_request", fmt.Sprintf("access_type %q is not online or offline; send access_type=offline for a refresh token", q.Get("access_type"))
	}
	p.LoginHint = googleUserByHint(s, p.LoginHint)
	p.HD = q.Get("hd")
	return "", ""
}

// googleRefresh is Google's refresh token rule for the code grant: a
// refresh token exactly when the authorization request had
// access_type=offline (offline_access does not count), and none under
// google_no_refresh_token. Other grants keep IdPify's rule.
func googleRefresh(_ *Server, c *store.Client, o tokenOpts) (bool, bool) {
	if o.grant == deviceGrantType {
		return true, true // "refresh tokens are always returned for devices"
	}
	if o.grant != "authorization_code" {
		return false, false
	}
	return o.offline && c.Fault != faultGoogleNoRefreshToken, true
}

// withoutClientCredentials reports whether a revocation request carries no
// client credentials at all: no Authorization header and no client_id,
// client_secret or client_assertion.
func withoutClientCredentials(r *http.Request) bool {
	if r.Header.Get("Authorization") != "" {
		return false
	}
	for _, k := range []string{"client_id", "client_secret", "client_assertion"} {
		if r.Form.Has(k) {
			return false
		}
	}
	return true
}

// googleRevoke is Google's revocation: the token in the query or the form,
// no client authentication (holding the token is enough). A remembered
// access or refresh token's whole grant is revoked and the answer is 200;
// anything else is 400 invalid_token. /o/oauth2/revoke also takes GET.
func (s *Server) googleRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		tokenError(w, oauthError{400, "invalid_request", err.Error()})
		return
	}
	if !s.revokeGrant(r.Form.Get("token")) {
		tokenError(w, oauthError{400, "invalid_token", "the token is not an access or refresh token this server remembers: unknown, expired or already revoked"})
		return
	}
	w.WriteHeader(http.StatusOK)
}

// revokeGrant revokes a remembered access or refresh token and every other
// token of its grant, and reports whether it knew the token.
func (s *Server) revokeGrant(tok string) bool {
	// Exclusive with token grants (issuing), so a refresh of this grant
	// in flight stores its new tokens before the scan or not at all.
	s.issuing.Lock()
	defer s.issuing.Unlock()
	grant := ""
	if g, ok := s.refresh.get(tok); ok {
		grant = g.Grant
		s.refresh.del(tok)
	} else if g, ok := s.opaque.get(tok); ok {
		grant = g.Grant
		s.opaque.del(tok)
	} else {
		return false
	}
	if grant == "" {
		return true
	}
	var refresh, access []string
	s.refresh.each(func(k string, g *refreshGrant) {
		if g.Grant == grant {
			refresh = append(refresh, k)
		}
	})
	s.opaque.each(func(k string, g *opaqueGrant) {
		if g.Grant == grant {
			access = append(access, k)
		}
	})
	for _, k := range refresh {
		s.refresh.del(k)
	}
	for _, k := range access {
		s.opaque.del(k)
	}
	return true
}

// handleTokenInfo is Google's tokeninfo endpoint, by GET or POST, without
// client authentication: the details of a remembered access token, or the
// claims of an ID token this server signed, every value a string (Google
// writes numbers and booleans as strings). Without either parameter an
// access token may come in an Authorization: Bearer header, as
// google-auth-library's getTokenInfo sends it. Anything else is Google's
// 400 invalid_token.
func (s *Server) handleTokenInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	var out map[string]any
	at, id := r.Form.Get("access_token"), r.Form.Get("id_token")
	if at == "" && id == "" {
		at = bearerToken(r)
	}
	switch {
	case at != "":
		out = s.accessTokenInfo(at)
	case id != "":
		out = s.idTokenInfo(id)
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request",
			"error_description": "send access_token or id_token in the query or the form, or an access token as a bearer token"})
		return
	}
	if out == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_token", "error_description": "Invalid Value"})
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// accessTokenInfo is tokeninfo's answer for a remembered, unexpired opaque
// access token of an active user (or an app), or nil.
func (s *Server) accessTokenInfo(tok string) map[string]any {
	g, ok := s.opaque.get(tok)
	if !ok || !time.Now().Before(g.Expiry) {
		return nil
	}
	out := map[string]any{"azp": g.ClientID, "aud": g.Aud, "scope": g.Scope,
		"exp": strconv.FormatInt(g.Expiry.Unix(), 10), "expires_in": strconv.Itoa(int(time.Until(g.Expiry).Seconds()))}
	if g.Aud == "" {
		delete(out, "aud")
	}
	if g.UserID == "" {
		return out // an app-only token
	}
	u, err := s.store.User(g.UserID)
	if err != nil || u.Disabled {
		return nil
	}
	out["sub"] = s.subjectOf(u.ID)
	if slices.Contains(strings.Fields(g.Scope), "email") && u.Email != "" {
		verified := "true"
		if c, err := s.store.Client(g.ClientID); err == nil && c.Fault == faultGoogleEmailUnverified {
			verified = "false"
		}
		out["email"], out["email_verified"] = u.Email, verified
	}
	return out
}

// idTokenInfo is tokeninfo's answer for an ID token this server signed
// (current or previous key), unexpired and of this issuer (under the
// provider issuer also in its form without https://, which Google issues
// too), or nil.
func (s *Server) idTokenInfo(tok string) map[string]any {
	h, claims, err := s.keys().set.Verify(tok)
	if err != nil || h.Typ == "at+jwt" || jose.CheckTimes(claims, time.Now(), 30*time.Second) != nil {
		return nil
	}
	if iss := claims["iss"]; iss != s.oidcIssuer && (s.oidcIssuer != googleIssuer || iss != strings.TrimPrefix(googleIssuer, "https://")) {
		return nil
	}
	out := map[string]any{}
	for k, v := range claims {
		switch x := v.(type) {
		case float64:
			out[k] = strconv.FormatFloat(x, 'f', -1, 64)
		case json.Number:
			out[k] = x.String()
		case bool:
			out[k] = strconv.FormatBool(x)
		default:
			out[k] = v
		}
	}
	return out
}
