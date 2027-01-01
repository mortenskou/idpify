package server

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/mtls"
	"github.com/mortenskou/idpify/internal/store"
)

// FAPI 2.0 clients (a client's fapi setting): the Security Profile and
// Message Signing rules an authorization server enforces, kept where each
// piece is already checked; this file holds what they share.

// fapiOptions are the admin form's choices for the fapi setting.
// claimsParameterOptions are the claims parameter select's choices.
var claimsParameterOptions = []option{
	{"", "Claims beyond the scopes"},
	{config.ClaimsWithinScopes, "Only claims the scopes cover"},
}

// normalizeClaimsParameter stores the default, claims, as "".
func normalizeClaimsParameter(v string) string {
	if v == config.ClaimsBeyondScopes {
		return ""
	}
	return v
}

var fapiOptions = []option{
	{"", "None"},
	{config.FAPI2, "FAPI 2.0 Security Profile"},
	{config.FAPI2MessageSigning, "FAPI 2.0 Security Profile with Message Signing"},
}

// checkFAPI is config.CheckFAPI for a stored client under this server's
// issuer.
func (s *Server) checkFAPI(c *store.Client) error {
	return config.CheckFAPI(config.FAPISettings{Mode: c.FAPI, Public: c.Public, AuthMethod: c.AuthMethod,
		ImplicitIDToken: c.ImplicitIDToken, ImplicitAccessToken: c.ImplicitAccessToken, RedirectURIs: c.RedirectURIs,
		Issuer: s.cfg.Issuer, IDTokenAlg: c.IDTokenAlg, AccessTokenAlg: c.AccessTokenAlg,
		AuthorizationAlg: c.AuthorizationAlg, UserinfoAlg: c.UserinfoAlg})
}

// fapiAuthorization is what a FAPI client's authorization request needs
// besides being pushed (Security Profile 5.3.2.2): response_type=code
// alone, the redirect_uri parameter and PKCE with S256. It returns the
// refusal's description, or "".
func fapiAuthorization(rt responseType, redirectProvided bool, p *Pending) string {
	switch {
	case !rt.code || rt.idToken || rt.token:
		return "FAPI 2.0 allows only response_type=code"
	case !redirectProvided:
		return "FAPI 2.0 requires the redirect_uri parameter in the pushed request"
	case p.CodeChallenge == "" || p.CodeChallengeMethod != "S256":
		return "FAPI 2.0 requires PKCE with code_challenge_method=S256"
	}
	return ""
}

// errFAPIAuth refuses a FAPI client that would authenticate with a secret.
const errFAPIAuth = "a FAPI 2.0 client authenticates with private_key_jwt or a TLS client certificate, not a client secret"

// unverifiedAlg is a JWT's header alg, read before its signature is
// checked, for refusing algorithms FAPI does not allow.
func unverifiedAlg(tok string) string {
	h, _, ok := strings.Cut(tok, ".")
	if !ok {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(h)
	var head struct {
		Alg string `json:"alg"`
	}
	if err != nil || json.Unmarshal(b, &head) != nil {
		return ""
	}
	return head.Alg
}

// fapiBinding makes a FAPI client's token request sender-constrained
// (Security Profile 5.3.2.1 items 4 and 5): with neither a DPoP key (jkt)
// nor a certificate binding (x5t) it binds the connection's client
// certificate, and without one refuses the request. It returns x5t for
// tokenOpts. Other clients pass through unchanged.
func fapiBinding(r *http.Request, c *store.Client, jkt, x5t string) (string, *oauthError) {
	if !c.IsFAPI() || jkt != "" || x5t != "" {
		return x5t, nil
	}
	if cert := peerCert(r); cert != nil {
		return mtls.Thumbprint(cert), nil
	}
	return "", &oauthError{http.StatusBadRequest, "invalid_request",
		"FAPI 2.0 issues only sender-constrained access tokens: send a DPoP proof or a client certificate with this request"}
}

// errFAPIGrant refuses the grants FAPI 2.0 has no place for.
const errFAPIGrant = "FAPI 2.0 clients use the authorization code flow, client credentials and refresh tokens; the password, device and CIBA grants are not allowed"

// fapiGrant refuses a FAPI client's token request for a grant outside
// FAPI 2.0 (the password grant: Security Profile 5.3.2.1 item 2; the
// device and CIBA grants, which no FAPI 2.0 profile covers) and for an API
// whose access tokens FAPI would not accept.
func (s *Server) fapiGrant(c *store.Client, f url.Values) *oauthError {
	switch f.Get("grant_type") {
	case "password", deviceGrantType, cibaGrantType:
		return &oauthError{http.StatusBadRequest, "unauthorized_client", errFAPIGrant}
	case "client_credentials":
		target, _, oerr := s.apiFor(apiRequest{audience: f.Get("audience"), scope: f.Get("scope"), grant: "client_credentials", client: c})
		if oerr == nil {
			return fapiAPI(c, target)
		}
	}
	return nil
}

// fapiAPI refuses a FAPI client's request for an API that signs its access
// tokens with an algorithm FAPI 2.0 does not allow (Security Profile
// 5.4.1.1); nil for other clients and requests without an API.
func fapiAPI(c *store.Client, target *apiTarget) *oauthError {
	if !c.IsFAPI() || target == nil {
		return nil
	}
	alg := cmp.Or(target.Client.AccessTokenAlg, "RS256")
	if slices.Contains(config.FAPIAlgs, alg) {
		return nil
	}
	return &oauthError{http.StatusBadRequest, "invalid_scope", fmt.Sprintf("the API %s signs its access tokens with %s, which FAPI 2.0 does not allow; "+
		"set its access_token_signed_response_alg to PS256, ES256 or EdDSA", target.Client.ID, alg)}
}

// keepsRefresh reports whether a refresh with c's refresh token keeps it
// instead of rotating it: under a profile that keeps refresh tokens
// (Cognito), and for a FAPI client (Security Profile 5.3.2.1 item 9).
func (s *Server) keepsRefresh(c *store.Client) bool {
	return s.prof.keepRefresh || c.IsFAPI()
}

// fapiObjectLife is how far a Message Signing request object's nbf may lie
// in the past, and its exp after nbf (Message Signing 5.3.1).
const fapiObjectLife = 60 * time.Minute

// fapiObjectTimes checks a Message Signing request object's nbf and exp,
// which must both be present, against now (the app's clock); it returns
// the refusal's description, or "".
func fapiObjectTimes(claims map[string]any, now time.Time) string {
	nbf, okN := jose.NumericClaim(claims, "nbf")
	exp, okE := jose.NumericClaim(claims, "exp")
	switch {
	case !okN:
		return "FAPI 2.0 Message Signing needs nbf, the time the request object was made"
	case !okE:
		return "FAPI 2.0 Message Signing needs exp, at most 60 minutes after nbf"
	case nbf < now.Add(-fapiObjectLife-jwtLeeway).Unix():
		return "its nbf is more than 60 minutes in the past; make a new request object for each request"
	case exp > nbf+int64(fapiObjectLife/time.Second):
		return "its exp is more than 60 minutes after its nbf"
	}
	return ""
}

// errFAPIProvider refuses a FAPI client at an emulated provider's paths,
// whose provider IdPify does not emulate FAPI for.
func (s *Server) errFAPIProvider() string {
	return "FAPI 2.0 clients are not emulated at " + s.prof.label + "'s paths; use IdPify's own endpoints (" + s.cfg.Issuer + "/par, /authorize and /token)"
}
