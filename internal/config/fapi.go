package config

import (
	"cmp"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// FAPI 2.0 modes of a client (its fapi setting).
const (
	// FAPI2 is the FAPI 2.0 Security Profile.
	FAPI2 = "2.0"
	// FAPI2MessageSigning is the Security Profile and FAPI 2.0 Message
	// Signing (signed request objects at /par and JARM responses).
	FAPI2MessageSigning = "2.0-message-signing"
)

// FAPIAlgs are the JWT algorithms FAPI 2.0 allows (Security Profile
// section 5.4.1.1).
var FAPIAlgs = []string{"PS256", "ES256", "EdDSA"}

// FAPISettings are the client settings FAPI 2.0 constrains.
type FAPISettings struct {
	Mode                                 string
	Public                               bool
	AuthMethod                           string
	ImplicitIDToken, ImplicitAccessToken bool
	RedirectURIs                         []string
	Issuer                               string
	IDTokenAlg, AccessTokenAlg           string
	AuthorizationAlg, UserinfoAlg        string
}

// CheckFAPI is the rule for a FAPI client's settings, in the
// configuration, the admin UI and the test API: the first setting that
// breaks the profile, with how to fix it. An empty mode checks nothing.
func CheckFAPI(f FAPISettings) error {
	if f.Mode == "" {
		return nil
	}
	if f.Mode != FAPI2 && f.Mode != FAPI2MessageSigning {
		return fmt.Errorf("fapi %q is not one of: %s, %s", f.Mode, FAPI2, FAPI2MessageSigning)
	}
	switch {
	case f.Public:
		return fmt.Errorf("fapi %s clients must be confidential; turn off public and give the client keys", f.Mode)
	case f.AuthMethod != AuthPrivateKeyJWT && !IsMTLSMethod(f.AuthMethod):
		return fmt.Errorf("fapi %s needs token_endpoint_auth_method private_key_jwt, tls_client_auth or self_signed_tls_client_auth, not a client secret", f.Mode)
	case f.ImplicitIDToken:
		return fmt.Errorf("fapi %s allows only the code response type; turn off implicit_id_token", f.Mode)
	case f.ImplicitAccessToken:
		return fmt.Errorf("fapi %s allows only the code response type; turn off implicit_access_token", f.Mode)
	case !strings.HasPrefix(f.Issuer, "https://"):
		return fmt.Errorf("fapi %s clients need an https issuer; set issuer to an https URL and serve it with tls (tls.self_signed for local tests)", f.Mode)
	}
	for _, u := range f.RedirectURIs {
		if !fapiRedirectOK(u) {
			return fmt.Errorf("fapi %s: redirect URI %q must use https (or http on 127.0.0.1 or [::1] for a native app)", f.Mode, u)
		}
	}
	algs := [][3]string{{"id_token_signed_response_alg", f.IDTokenAlg, "required"}, {"access_token_signed_response_alg", f.AccessTokenAlg, "required"},
		{"authorization_signed_response_alg", f.AuthorizationAlg, ""}, {"userinfo_signed_response_alg", f.UserinfoAlg, ""}}
	if f.Mode == FAPI2MessageSigning {
		algs[2][2] = "required"
	}
	for _, a := range algs {
		if (a[1] != "" || a[2] != "") && !slices.Contains(FAPIAlgs, a[1]) {
			return fmt.Errorf("fapi %s needs %s set to PS256, ES256 or EdDSA (enabled in signing.algorithms), not %s", f.Mode, a[0], cmp.Or(a[1], "the default RS256"))
		}
	}
	return nil
}

// fapiRedirectOK reports whether a FAPI client may register uri: https,
// or http on a loopback IP address (RFC 8252 section 7.3), with any port.
func fapiRedirectOK(uri string) bool {
	u, err := url.Parse(uri)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		h := u.Hostname()
		return h == "127.0.0.1" || h == "::1"
	}
	return false
}

// FAPISettings gives the client's settings for CheckFAPI under issuer.
func (cl *ClientSeed) FAPISettings(issuer string) FAPISettings {
	return FAPISettings{Mode: cl.FAPI, Public: cl.Public, AuthMethod: cl.TokenEndpointAuthMethod, ImplicitIDToken: cl.ImplicitIDToken,
		ImplicitAccessToken: cl.ImplicitAccessToken, RedirectURIs: cl.RedirectURIs, Issuer: issuer, IDTokenAlg: cl.IDTokenAlg,
		AccessTokenAlg: cl.AccessTokenAlg, AuthorizationAlg: cl.AuthorizationAlg, UserinfoAlg: cl.UserinfoAlg}
}
