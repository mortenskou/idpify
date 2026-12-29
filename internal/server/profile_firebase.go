package server

import (
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// The Firebase Authentication profile: the project's securetoken issuer
// (or one on the configured issuer), ID tokens addressed to the project,
// Firebase's claims, and the key and discovery paths Firebase verifiers
// fetch. Access tokens stay IdPify's JWTs. The settings come from
// cfg.Firebase().
var firebaseProfile = profile{
	name:  config.ProfileFirebase,
	label: "Firebase Authentication",
	issuer: func(cfg *config.Config) string {
		f := cfg.Firebase()
		if f.Issuer == config.IssuerLocal {
			return cfg.Issuer + "/" + f.ProjectID
		}
		return firebaseIssuerPrefix + f.ProjectID
	},
	routes: firebaseRoutes,
	// Every ID token is addressed to the project, whichever client asked
	// for it; access tokens keep the client.
	audience: func(s *Server, kind claimKind, c *store.Client, _ *store.User, api *apiTarget, def string) (string, bool) {
		if kind == claimsIDToken {
			return s.cfg.Firebase().ProjectID, true
		}
		return def, true
	},
	claims: firebaseClaims,
	fault:  firebaseFault,
	overview: func(s *Server) []option {
		return []option{
			{s.cfg.Firebase().ProjectID, "Firebase project ID"},
			{s.oidcIssuer, "Firebase issuer"},
			{s.cfg.Issuer + firebaseCertMapPath, "Firebase certificates"},
			{s.cfg.Issuer + firebaseJWKSPath, "Firebase JWKS"},
		}
	},
	faults: []option{{faultFirebaseWrongProject, "Firebase: ID token of another project (aud and iss)"}},
}

// firebaseIssuerPrefix is what Firebase verifiers put before the project
// ID to get the issuer they compare.
const firebaseIssuerPrefix = "https://securetoken.google.com/"

// The paths Firebase verifiers fetch the session-token keys from, at
// www.googleapis.com: the X.509 certificate map and the JWKS.
const (
	firebaseCertMapPath = "/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com"
	firebaseJWKSPath    = "/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"
)

// faultFirebaseWrongProject addresses ID tokens to another project (aud
// and iss), as a token of the staging project in production; it has no
// effect under another profile.
const faultFirebaseWrongProject = "firebase_wrong_project"

// firebaseRoutes are the key paths and the project's discovery document,
// all literal (the project ID is lower-case letters, digits and hyphens),
// so any other project is 404, and with a toolkit client the Identity
// Toolkit's paths (firebase_toolkit.go). The JWKS and discovery answer
// CORS as the root paths they stand for; the certificate map (no endpoint
// of the CORS table) answers none.
func firebaseRoutes(s *Server) []route {
	return append([]route{
		{"GET " + firebaseCertMapPath, s.outageWrap("jwks", s.handleCertMap), ""},
		{"GET " + firebaseJWKSPath, s.handleLongJWKS, "/jwks"},
		{"GET /" + s.cfg.Firebase().ProjectID + "/.well-known/openid-configuration", s.firebaseDiscovery, "/.well-known/openid-configuration"},
	}, s.toolkitRoutes()...)
}

// firebaseDiscovery is the project's discovery document, as
// securetoken.google.com serves it: the issuer and the key set of ID
// tokens, nothing to sign in with.
func (s *Server) firebaseDiscovery(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                s.oidcIssuer,
		"jwks_uri":                              s.cfg.Issuer + firebaseJWKSPath,
		"response_types_supported":              []string{"id_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
	})
}

// firebaseClaims adds Firebase's claims. ID tokens and userinfo: email and
// email_verified (true, unless a custom claim says otherwise) when the user
// has an email, and name when the user has one, whatever the scope. ID
// tokens also get user_id and the firebase object: identities, the
// sign-in provider (password) and, after a TOTP sign-in, the second
// factor, with the members of a custom firebase claim replacing them. It
// runs after the custom claims, so none of them can override it.
func firebaseClaims(s *Server, c claimCtx, m map[string]any) {
	if c.user == nil || c.kind == claimsAccessToken {
		return
	}
	u := c.user
	delete(m, "email")
	if u.Email != "" {
		m["email"] = u.Email
		if v, custom := u.Claims["email_verified"]; custom {
			m["email_verified"] = v
		} else {
			m["email_verified"] = true
		}
	} else {
		delete(m, "email_verified")
	}
	if u.Name != "" {
		m["name"] = u.Name
	}
	if c.kind != claimsIDToken {
		return
	}
	m["user_id"] = u.ID
	identities := map[string]any{}
	if u.Email != "" {
		identities["email"] = []string{u.Email}
	}
	fb := map[string]any{"identities": identities, "sign_in_provider": "password"}
	if amr, _ := m["amr"].([]string); slices.Contains(amr, "otp") {
		fb["sign_in_second_factor"] = "totp"
		// The Identity Toolkit names the enrollment, as Firebase does.
		if c.grant == toolkitGrant {
			fb["second_factor_identifier"] = totpEnrollmentID(u.ID)
		}
	}
	if custom, ok := u.Claims["firebase"].(map[string]any); ok {
		maps.Copy(fb, custom)
	}
	m["firebase"] = fb
}

// firebaseFault applies firebase_wrong_project to ID tokens: aud and the
// project in iss become wrong-project-id.
func firebaseFault(s *Server, c claimCtx, m map[string]any) {
	if c.kind != claimsIDToken || c.client.Fault != faultFirebaseWrongProject {
		return
	}
	const wrong = "wrong-project-id"
	m["aud"] = wrong
	if iss, ok := m["iss"].(string); ok {
		m["iss"] = strings.TrimSuffix(iss, s.cfg.Firebase().ProjectID) + wrong
	}
}
