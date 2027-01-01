// Package config loads the IdP configuration file (JSON, since the standard
// library has no YAML parser).
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

// Duration accepts Go duration strings like "8h" or "15m" in JSON.
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string like \"1h\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

type Config struct {
	// Issuer is the public base URL of the IdP, e.g. "http://localhost:8080".
	// It is the OIDC issuer and the SAML entity ID.
	Issuer  string `json:"issuer"`
	Listen  string `json:"listen"`
	DataDir string `json:"data_dir"`
	// InMemory keeps all state in memory (nothing written to disk). Signing
	// keys are regenerated on every start.
	InMemory bool `json:"in_memory"`
	// TrustProxy says the server sits behind a reverse proxy whose
	// X-Forwarded-For header can be believed. Off by default, because
	// without such a proxy the header is whatever the client sends.
	TrustProxy bool `json:"trust_proxy"`
	// SeedMode is "create" (default): users, clients and service providers
	// from this file are created only when missing, so edits made in the UI
	// survive restarts. "overwrite" sets them to this file's values on every
	// start.
	SeedMode string `json:"seed_mode"`

	// Signing names PEM files with the RSA signing key and its certificate.
	// When set they are used instead of a generated key, also in memory.
	// Algorithms turns on PS256, ES256, RS384, RS512, ES384, EdDSA and HS256
	// besides RS256, which is always on; Keys gives a PEM file for an enabled
	// algorithm's key (not RS256's or HS256's) instead of a generated one.
	Signing struct {
		Key         string            `json:"key"`
		Certificate string            `json:"certificate"`
		Algorithms  []string          `json:"algorithms"`
		Keys        map[string]string `json:"keys"`
		// Rotation rotates the keys on a schedule; nil: only by hand.
		Rotation *KeyRotation `json:"rotation"`
		// PreviousKeys is how many replaced keys each algorithm keeps
		// published, 1 to MaxPreviousKeys; nil means 1.
		PreviousKeys *int `json:"previous_keys"`
	} `json:"signing"`

	TLS struct {
		Cert string `json:"cert"`
		Key  string `json:"key"`
		// SelfSigned generates and persists a self-signed certificate for
		// the issuer host (handy for WebAuthn on non-localhost hostnames).
		SelfSigned bool `json:"self_signed"`
		// ClientCertificates asks every TLS client for a certificate
		// (optional for the client) for mutual TLS client authentication
		// and certificate-bound tokens (RFC 8705); ClientCA is a PEM file
		// of the CAs tls_client_auth certificates chain to.
		ClientCertificates bool   `json:"client_certificates"`
		ClientCA           string `json:"client_ca"`
	} `json:"tls"`

	Admin Admin `json:"admin"`
	// Snapshot marks a state snapshot (written by the snapshot export):
	// its format version, name, time and, when included, its sessions.
	Snapshot *Snapshot `json:"snapshot"`
	// PasswordHashing sets the PBKDF2 cost of the hashes IdPify makes.
	PasswordHashing *PasswordHashing `json:"password_hashing"`

	// Emulate chooses an emulation profile: the protocol surface of a
	// hosted identity provider (issuer, endpoint paths, claims, SAML
	// attribute names). Read it through Profile and the resolver methods,
	// which fold in the earlier Entra setting.
	Emulate Emulate `json:"emulate"`

	// Entra is the earlier form of emulate.profile "entra" with
	// emulate.entra.tenant_id; deprecated, kept until the next major
	// version. Server code reads EntraTenantID instead.
	Entra struct {
		TenantID string `json:"tenant_id"`
	} `json:"entra"`

	// SAML holds identity-provider-wide SAML settings.
	SAML struct {
		// PublishEncryptionKey adds a KeyDescriptor use="encryption" with
		// the IdP certificate to the metadata, so service providers can
		// encrypt NameIDs in their LogoutRequests to it. Off by default:
		// some SPs start encrypting as soon as the metadata offers a key.
		PublishEncryptionKey bool `json:"publish_encryption_key"`
	} `json:"saml"`

	WebAuthn struct {
		RPID    string   `json:"rp_id"`
		RPName  string   `json:"rp_name"`
		Origins []string `json:"origins"`
	} `json:"webauthn"`

	Tokens struct {
		AccessTokenTTL  Duration `json:"access_token_ttl"`
		IDTokenTTL      Duration `json:"id_token_ttl"`
		RefreshTokenTTL Duration `json:"refresh_token_ttl"`
		SessionTTL      Duration `json:"session_ttl"`
	} `json:"tokens"`

	// Registration turns on dynamic client registration (RFC 7591/7592) at
	// /register. With InitialAccessToken set, registering needs it as a
	// bearer token.
	Registration struct {
		Enabled            bool   `json:"enabled"`
		InitialAccessToken string `json:"initial_access_token"`
		// AllowLocalURLs lets registered clients give URLs that IdPify
		// calls (back-channel logout, CIBA ping, jwks_uri, request_uris)
		// at loopback, private and link-local addresses.
		AllowLocalURLs bool `json:"allow_local_urls"`
		// SoftwareStatements are the issuers whose software statements
		// (RFC 7591 section 2.3) registration trusts.
		SoftwareStatements struct {
			Issuers []SoftwareStatementIssuer `json:"issuers"`
			// Required refuses registrations without a statement.
			Required bool `json:"required"`
		} `json:"software_statements"`
	} `json:"registration"`

	// DeviceFlow turns on the OAuth 2.0 Device Authorization Grant
	// (RFC 8628) for every client.
	DeviceFlow struct {
		Enabled bool `json:"enabled"`
		// Interval is the least time between two polls (default 5s).
		Interval Duration `json:"interval"`
		// CodeLifetime is how long a device code can be used (default 15m).
		CodeLifetime Duration `json:"code_lifetime"`
	} `json:"device_flow"`

	// CORS holds the server-wide settings for cross-origin requests.
	CORS struct {
		// MaxAge is how long a browser may cache a preflight answer
		// (Access-Control-Max-Age); nil means the default of 600 seconds,
		// zero sends no Access-Control-Max-Age. Read it through CORSMaxAge.
		MaxAge *Duration `json:"max_age"`
	} `json:"cors"`
	// CIBA turns on OpenID Connect Client-Initiated Backchannel
	// Authentication for every confidential client.
	CIBA struct {
		Enabled bool `json:"enabled"`
		// Interval is the least time between two polls (default 5s).
		Interval Duration `json:"interval"`
		// RequestLifetime is how long a request waits for the user's answer
		// (default 5m).
		RequestLifetime Duration `json:"request_lifetime"`
	} `json:"ciba"`

	// Log sets the log's level and format (read by main, where the flags
	// -log-level and -log-format and the variables IDPIFY_LOG_LEVEL and
	// IDPIFY_LOG_FORMAT override them) and whether each request gets a
	// line (Requests, nil meaning true; LogRequests).
	Log struct {
		Level    string `json:"level"`
		Format   string `json:"format"`
		Requests *bool  `json:"requests"`
	} `json:"log"`

	Sessions struct {
		// Persist keeps sessions and refresh tokens in data_dir/sessions.json
		// so they survive a restart. Needs a data directory.
		Persist bool `json:"persist"`
	} `json:"sessions"`

	TestMode struct {
		// MagicOTP, when set, is accepted as a valid TOTP code for every user.
		MagicOTP string `json:"magic_otp"`
		// ShowTOTPCodes renders the current code on the MFA page.
		ShowTOTPCodes bool `json:"show_totp_codes"`
		// PasswordGrant enables grant_type=password at the token endpoint.
		PasswordGrant bool `json:"password_grant"`
		// APIKey enables the test API under /test/ for requests that carry
		// it as a bearer token. At least 16 characters.
		APIKey string `json:"api_key"`
	} `json:"test_mode"`

	Users            []UserSeed   `json:"users"`
	Clients          []ClientSeed `json:"clients"`
	ServiceProviders []SPSeed     `json:"service_providers"`
	// Provisioning lists the SCIM 2.0 servers of apps that IdPify pushes its
	// users and groups to.
	Provisioning []ProvisioningSeed `json:"provisioning"`
	// Outages make endpoints slow or unavailable from start (outage.go).
	Outages []Outage `json:"outages"`

	// RateLimits refuse requests over a number per window (ratelimit.go).
	RateLimits []RateLimit `json:"rate_limits"`

	// Lockout locks accounts after too many wrong passwords (lockout.go);
	// nil never locks.
	Lockout *Lockout `json:"lockout,omitempty"`
}

// ProvisioningSeed is a SCIM provisioning target: an app's SCIM server that
// IdPify creates, updates and deprovisions users (and groups) at.
type ProvisioningSeed struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Enabled is true when left out; a switched-off target receives nothing.
	Enabled *bool `json:"enabled"`
	// BaseURL is the app's SCIM base URL, such as
	// https://app.example/scim/v2; requests go to /Users and /Groups below it.
	BaseURL string `json:"base_url"`
	// Token is sent as a bearer token; empty sends no Authorization header.
	Token string `json:"token"`
	// ScopeGroups limits provisioning to members of these groups; empty
	// means every user.
	ScopeGroups     []string `json:"scope_groups"`
	ProvisionGroups bool     `json:"provision_groups"`
	// Deprovision is "disable" (default: active false) or "delete".
	Deprovision string `json:"deprovision"`
	// PatchStyle is "standard" (default) or "entra".
	PatchStyle string `json:"patch_style"`
	// ExternalID is what externalId carries: "mail_nickname" (default) or
	// "object_id".
	ExternalID string `json:"external_id"`
	// Fault is "wrong_token" or "no_token".
	Fault string `json:"fault"`
	// CycleInterval schedules full syncs (a duration from 1m to 24h);
	// empty for none.
	CycleInterval string `json:"cycle_interval"`
}

// CycleEvery is the target's cycle interval, 0 for none. The value has
// been checked when loading.
func (p ProvisioningSeed) CycleEvery() time.Duration { return CycleDuration(p.CycleInterval) }

// Bounds of a provisioning target's cycle_interval.
const (
	MinCycleInterval = time.Minute
	MaxCycleInterval = 24 * time.Hour
)

// CheckCycleInterval checks a cycle_interval: empty, or a duration from
// MinCycleInterval to MaxCycleInterval.
func CheckCycleInterval(v string) error {
	if v == "" {
		return nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < MinCycleInterval || d > MaxCycleInterval {
		return fmt.Errorf("cycle_interval %q must be a duration from 1m to 24h, such as \"40m\"", v)
	}
	return nil
}

// CycleDuration is a checked cycle_interval as a duration, 0 for none.
func CycleDuration(v string) time.Duration {
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0
	}
	return d
}

// IsEnabled reports whether the target receives requests (true when
// enabled is left out).
func (p ProvisioningSeed) IsEnabled() bool { return p.Enabled == nil || *p.Enabled }

// Provisioning choices.
const (
	DeprovisionDisable = "disable"
	DeprovisionDelete  = "delete"
	PatchStandard      = "standard"
	PatchEntra         = "entra"
	// ExternalIDMailNickname sends the mail nickname as externalId, as
	// Entra's default mapping does; ExternalIDObjectID the user ID (Entra's
	// object ID under the Entra profile).
	ExternalIDMailNickname = "mail_nickname"
	ExternalIDObjectID     = "object_id"
	SCIMWrongToken         = "wrong_token"
	SCIMNoToken            = "no_token"
)

// ValidSCIMBaseURL is the rule for a provisioning target's base URL, in the
// configuration and the admin UI: an absolute http or https URL with a host
// and without user info, query or fragment.
func ValidSCIMBaseURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.Opaque == "" &&
		u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && !strings.ContainsAny(s, "?#")
}

// checkProvisioning checks the provisioning targets and fills in their
// defaults.
func (c *Config) checkProvisioning() error {
	seen := map[string]bool{}
	for i := range c.Provisioning {
		p := &c.Provisioning[i]
		p.ID = strings.TrimSpace(p.ID)
		if p.ID == "" {
			return fmt.Errorf("provisioning: every target needs an id")
		}
		if seen[p.ID] {
			return fmt.Errorf("provisioning: duplicate target id %q", p.ID)
		}
		seen[p.ID] = true
		entry := fmt.Sprintf("provisioning target %q", p.ID)
		if !ValidSCIMBaseURL(p.BaseURL) {
			return fmt.Errorf("%s: base_url %q must be an absolute http or https URL without user info, query or fragment", entry, p.BaseURL)
		}
		p.BaseURL = strings.TrimRight(p.BaseURL, "/")
		for _, err := range []error{scimDeprovision.check(entry, p.Deprovision), scimPatchStyles.check(entry, p.PatchStyle), scimExternalIDs.check(entry, p.ExternalID), scimFaults.check(entry, p.Fault)} {
			if err != nil {
				return err
			}
		}
		if err := CheckCycleInterval(p.CycleInterval); err != nil {
			return fmt.Errorf("%s: %w", entry, err)
		}
		if p.Deprovision == "" {
			p.Deprovision = DeprovisionDisable
		}
		if p.PatchStyle == "" {
			p.PatchStyle = PatchStandard
		}
	}
	return nil
}

// Admin is the bootstrap administrator. It is (re)created on every start
// with the password from this file and cannot be deleted from the UI.
type Admin struct {
	// ID fixes the admin's user ID (the OIDC sub). Generated when empty.
	ID       string `json:"id"`
	Username string `json:"username"`
	Password string `json:"password"`
	Email    string `json:"email"`
	Name     string `json:"name"`
	// MFA "required" forces a second factor for the admin account.
	MFA string `json:"mfa"`
	// PasswordHash is a stored password hash (an export with credentials)
	// instead of Password.
	PasswordHash string `json:"password_hash"`
}

// PasskeySeed is a stored passkey in a user seed (an export with
// credentials): the credential ID (base64url), its PKIX public key and
// COSE algorithm, and what the store records with it.
type PasskeySeed struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	PublicKey    []byte    `json:"public_key"`
	Alg          int64     `json:"alg"`
	SignCount    uint32    `json:"sign_count"`
	AAGUID       string    `json:"aaguid"`
	UserVerified bool      `json:"user_verified"`
	Backup       bool      `json:"backup_eligible"`
	CreatedAt    time.Time `json:"created_at"`
}

// UserSeed creates a user on first start if the username does not exist.
type UserSeed struct {
	// ID fixes the user ID, which is the OIDC sub and the persistent SAML
	// NameID. Generated when empty.
	ID       string         `json:"id"`
	Disabled bool           `json:"disabled"`
	Username string         `json:"username"`
	Password string         `json:"password"`
	Email    string         `json:"email"`
	Name     string         `json:"name"`
	Groups   []string       `json:"groups"`
	Claims   map[string]any `json:"claims"`
	Admin    bool           `json:"admin"`
	MFA      string         `json:"mfa"`
	// TOTPSecret pre-enrolls TOTP with a fixed base32 seed so tests can
	// compute codes themselves.
	TOTPSecret string `json:"totp_secret"`
	// CIBAUserCode is the user's CIBA user code, which clients with
	// backchannel_user_code_parameter must send; empty for none.
	CIBAUserCode string `json:"ciba_user_code"`
	// PasswordHash and CIBAUserCodeHash are stored hashes (an export with
	// credentials) instead of Password and CIBAUserCode; Passkeys are
	// stored passkeys.
	PasswordHash     string        `json:"password_hash"`
	CIBAUserCodeHash string        `json:"ciba_user_code_hash"`
	Passkeys         []PasskeySeed `json:"passkeys"`
	// Consents are the scopes the user granted each client (by client
	// ID); CreatedAt, when set, is the user's creation time. Snapshots
	// write both.
	Consents  map[string][]string `json:"consents"`
	CreatedAt time.Time           `json:"created_at"`
}

// ClientSeed creates an OIDC/OAuth client on first start.
type ClientSeed struct {
	ClientID               string   `json:"client_id"`
	ClientSecret           string   `json:"client_secret"`
	Name                   string   `json:"name"`
	RedirectURIs           []string `json:"redirect_uris"`
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris"`
	Public                 bool     `json:"public"`
	MFA                    string   `json:"mfa"`
	Fault                  string   `json:"fault"`
	// Consent makes users agree on a consent page before the client gets
	// their data.
	Consent bool `json:"consent"`
	// RequiredScopes are shown fixed on the consent pages, like openid.
	RequiredScopes []string `json:"required_scopes"`
	// BackchannelLogoutURI receives a logout token when a session in which
	// the client got a code ends (OpenID Connect Back-Channel Logout).
	BackchannelLogoutURI             string `json:"backchannel_logout_uri"`
	BackchannelLogoutSessionRequired bool   `json:"backchannel_logout_session_required"`
	// FrontchannelLogoutURI is loaded in a hidden frame on the signed-out
	// page when a session in which the client got a code ends (OpenID
	// Connect Front-Channel Logout); with the session setting it gets iss
	// and sid.
	FrontchannelLogoutURI             string `json:"frontchannel_logout_uri"`
	FrontchannelLogoutSessionRequired bool   `json:"frontchannel_logout_session_required"`
	// APIScopes makes the client an API that other clients may get access
	// tokens for, with these scope names.
	APIScopes []string `json:"api_scopes"`
	// TokenExchange lets a confidential client exchange a user's access
	// token for one addressed to an API (RFC 8693, on-behalf-of).
	TokenExchange bool `json:"token_exchange"`
	// ImplicitIDToken and ImplicitAccessToken allow the implicit and hybrid
	// response types that return an ID token or an access token from the
	// authorization endpoint (Entra ID's two switches).
	ImplicitIDToken     bool `json:"implicit_id_token"`
	ImplicitAccessToken bool `json:"implicit_access_token"`
	// JWKS is the client's public signing keys, a JWK set object, for
	// private_key_jwt and signed request objects.
	JWKS json.RawMessage `json:"jwks,omitempty"`
	// JWKSURI is where the client's public keys are fetched from, instead
	// of JWKS.
	JWKSURI string `json:"jwks_uri,omitempty"`
	// RequestURIs are the URLs the client's request objects may be fetched
	// from (request_uri by reference).
	RequestURIs []string `json:"request_uris,omitempty"`
	// TokenEndpointAuthMethod is "private_key_jwt" for a client that
	// authenticates with a signed assertion; empty means a secret (or none
	// for a public client).
	TokenEndpointAuthMethod string `json:"token_endpoint_auth_method"`
	// FAPI makes the client a FAPI 2.0 client: FAPI2 (the Security
	// Profile) or FAPI2MessageSigning; empty for none (CheckFAPI).
	FAPI string `json:"fapi,omitempty"`
	// RequireSignedRequestObject refuses authorization requests without a
	// signed request object.
	RequireSignedRequestObject bool `json:"require_signed_request_object"`
	// RequirePushedAuthorizationRequests refuses authorization requests
	// that were not pushed to /par first (RFC 9126).
	RequirePushedAuthorizationRequests bool `json:"require_pushed_authorization_requests"`
	// DPoPBoundAccessTokens refuses token requests without a DPoP proof
	// (RFC 9449 client metadata); DPoPNonce makes the client's proofs
	// carry a nonce the server issued.
	DPoPBoundAccessTokens bool `json:"dpop_bound_access_tokens"`
	DPoPNonce             bool `json:"dpop_nonce"`
	// The certificate a tls_client_auth client is matched by: exactly one
	// of a subject DN and four kinds of subject alternative name (RFC
	// 8705 section 2.1.2).
	TLSClientAuthSubjectDN string `json:"tls_client_auth_subject_dn"`
	TLSClientAuthSANDNS    string `json:"tls_client_auth_san_dns"`
	TLSClientAuthSANURI    string `json:"tls_client_auth_san_uri"`
	TLSClientAuthSANIP     string `json:"tls_client_auth_san_ip"`
	TLSClientAuthSANEmail  string `json:"tls_client_auth_san_email"`
	// TLSClientCertificateBoundAccessTokens binds the client's access
	// tokens to its TLS certificate (RFC 8705 section 3).
	TLSClientCertificateBoundAccessTokens bool `json:"tls_client_certificate_bound_access_tokens"`
	// IDTokenAlg signs the client's ID tokens and logout tokens;
	// AccessTokenAlg signs access tokens addressed to it (its own, or as
	// an API). Empty means RS256; either must be an enabled algorithm.
	IDTokenAlg     string `json:"id_token_signed_response_alg"`
	AccessTokenAlg string `json:"access_token_signed_response_alg"`
	// AuthorizationAlg signs its JARM authorization responses; empty
	// means RS256, and like AccessTokenAlg it is never HS256.
	AuthorizationAlg string `json:"authorization_signed_response_alg"`
	// UserinfoAlg makes userinfo answer a JWT signed with it; empty
	// means JSON. Never HS256.
	UserinfoAlg string `json:"userinfo_signed_response_alg"`
	// IDTokenEncAlg and IDTokenEncEnc encrypt its ID tokens to its RSA
	// key with use enc (CheckIDTokenEncryption); empty is no encryption.
	IDTokenEncAlg string `json:"id_token_encrypted_response_alg"`
	IDTokenEncEnc string `json:"id_token_encrypted_response_enc"`
	// AllowedOrigins are origins whose JavaScript may call the token
	// endpoint, userinfo and the other CORS endpoints for this client,
	// besides the origins of its redirect URIs. "*" needs AllowAnyOrigin.
	AllowedOrigins []string `json:"allowed_origins"`
	// AllowAnyOrigin lets every origin except "null" call this client's
	// CORS endpoints; for quick local tests.
	AllowAnyOrigin bool `json:"allow_any_origin"`
	// EmptyGroups sends "groups": [] for a user without groups wherever the
	// scope would carry the claim, instead of leaving it out.
	EmptyGroups bool `json:"empty_groups"`
	// ClaimsParameter is how far the claims request parameter reaches:
	// "claims" (the default) adds requested claims beyond the granted
	// scopes, "scopes" only those a granted scope covers.
	ClaimsParameter string `json:"claims_parameter"`
	// BackchannelTokenDeliveryMode is the client's CIBA delivery mode:
	// "poll" (the default) or "ping", which needs
	// BackchannelClientNotificationEndpoint. BackchannelUserCodeParameter
	// makes its requests carry the user's CIBA user code;
	// BackchannelAuthRequestSigningAlg makes them signed with that
	// algorithm.
	BackchannelTokenDeliveryMode          string `json:"backchannel_token_delivery_mode"`
	BackchannelClientNotificationEndpoint string `json:"backchannel_client_notification_endpoint"`
	BackchannelUserCodeParameter          bool   `json:"backchannel_user_code_parameter"`
	BackchannelAuthRequestSigningAlg      string `json:"backchannel_authentication_request_signing_alg"`
}

// CIBA token delivery modes.
const (
	CIBAPoll = "poll"
	CIBAPing = "ping"
)

// Values of a client's claims_parameter.
const (
	ClaimsBeyondScopes = "claims"
	ClaimsWithinScopes = "scopes"
)

// CheckClaimsParameter is the one check of a client's claims_parameter, for
// the configuration, the admin UI and the test API: empty, claims or scopes.
// The error names the field.
func CheckClaimsParameter(v string) error {
	switch v {
	case "", ClaimsBeyondScopes, ClaimsWithinScopes:
		return nil
	}
	return fmt.Errorf("claims_parameter %q is not one of: claims, scopes", v)
}

// CheckCIBADelivery is the rule for a client's CIBA settings, in the
// configuration, the admin UI and registration: the mode is empty, poll or
// ping; a ping client has an absolute http or https notification endpoint
// without a fragment (a poll client may keep one, which is checked the same
// way). The error names the field.
func CheckCIBADelivery(mode, endpoint string) error {
	switch mode {
	case "", CIBAPoll, CIBAPing:
	case "push":
		return errors.New(`backchannel_token_delivery_mode "push" is not supported; use poll or ping`)
	default:
		return fmt.Errorf("backchannel_token_delivery_mode %q is not one of: poll, ping", mode)
	}
	if mode == CIBAPing && endpoint == "" {
		return errors.New("backchannel_client_notification_endpoint is required for ping mode")
	}
	if !ValidBackchannelLogoutURI(endpoint) {
		return fmt.Errorf("backchannel_client_notification_endpoint %q must be an absolute http or https URI without a fragment", endpoint)
	}
	return nil
}

// CheckCIBASigningAlg is the rule for backchannel_authentication_request_signing_alg,
// in the configuration, the admin UI, registration and the test API: empty,
// or a client JWT algorithm on a client with keys to verify it with.
func CheckCIBASigningAlg(alg string, jwks json.RawMessage, jwksURI string) error {
	switch {
	case alg == "":
		return nil
	case !slices.Contains(jose.ClientAlgs, alg):
		return fmt.Errorf("backchannel_authentication_request_signing_alg %q is not one of: %s", alg, strings.Join(jose.ClientAlgs, ", "))
	case len(jwks) == 0 && jwksURI == "":
		return errors.New("backchannel_authentication_request_signing_alg needs the client's public keys (jwks or jwks_uri) to verify signed requests with")
	}
	return nil
}

// MinCIBAUserCode is the shortest CIBA user code.
const MinCIBAUserCode = 4

// CheckCIBAUserCode is the rule for a user's CIBA user code: empty for
// none, or at least MinCIBAUserCode characters.
func CheckCIBAUserCode(code string) error {
	if code != "" && utf8.RuneCountInString(code) < MinCIBAUserCode {
		return fmt.Errorf("ciba_user_code must be at least %d characters", MinCIBAUserCode)
	}
	return nil
}

// AuthPrivateKeyJWT is the client authentication method with a signed
// assertion (RFC 7523).
const AuthPrivateKeyJWT = "private_key_jwt"

// checkClientKeys checks a client's key set and authentication method.
func checkClientKeys(cl *ClientSeed) error {
	if string(bytes.TrimSpace(cl.JWKS)) == "null" {
		cl.JWKS = nil
	}
	if len(cl.JWKS) > 0 {
		if _, err := jose.ParseClientKeys(cl.JWKS); err != nil {
			return fmt.Errorf("client %q: jwks: %w", cl.ClientID, err)
		}
	}
	switch {
	case cl.JWKSURI != "" && len(cl.JWKS) > 0:
		return fmt.Errorf("client %q: set either jwks or jwks_uri, not both", cl.ClientID)
	case cl.JWKSURI != "" && !ValidJWKSURI(cl.JWKSURI):
		return fmt.Errorf("client %q: jwks_uri %q must be an absolute http or https URL without user info or a fragment", cl.ClientID, cl.JWKSURI)
	}
	if err := CheckRequestURIs(cl.RequestURIs); err != nil {
		return fmt.Errorf("client %q: %w", cl.ClientID, err)
	}
	switch cl.TokenEndpointAuthMethod {
	case "":
	case AuthPrivateKeyJWT:
		switch {
		case cl.Public:
			return fmt.Errorf("client %q: token_endpoint_auth_method private_key_jwt is for confidential clients; remove public", cl.ClientID)
		case cl.ClientSecret != "":
			return fmt.Errorf("client %q: token_endpoint_auth_method private_key_jwt authenticates with a key; remove client_secret", cl.ClientID)
		case len(cl.JWKS) == 0 && cl.JWKSURI == "":
			return fmt.Errorf("client %q: token_endpoint_auth_method private_key_jwt needs the client's public keys in jwks, or their URL in jwks_uri", cl.ClientID)
		}
	case AuthTLSClient, AuthSelfSignedTLSClient:
		// CheckClientMTLS has the rules.
	case AuthClientSecretJWT:
		switch {
		case cl.Public:
			return fmt.Errorf("client %q: token_endpoint_auth_method client_secret_jwt is for confidential clients; remove public", cl.ClientID)
		case len(cl.ClientSecret) < MinSecretJWTLength:
			return fmt.Errorf("client %q: token_endpoint_auth_method client_secret_jwt needs a client_secret of at least %d characters, as HS256 needs a 256-bit key", cl.ClientID, MinSecretJWTLength)
		}
	default:
		return fmt.Errorf("client %q: token_endpoint_auth_method %q is not supported; use private_key_jwt, client_secret_jwt, tls_client_auth or self_signed_tls_client_auth, or leave it out for a client secret", cl.ClientID, cl.TokenEndpointAuthMethod)
	}
	return nil
}

// SPSeed creates a SAML service provider on first start.
type SPSeed struct {
	EntityID              string   `json:"entity_id"`
	Name                  string   `json:"name"`
	ACSURLs               []string `json:"acs_urls"`
	NameIDFormat          string   `json:"nameid_format"`
	MFA                   string   `json:"mfa"`
	SignResponse          bool     `json:"sign_response"`
	Certificate           string   `json:"certificate"`
	RequireSignedRequests bool     `json:"require_signed_requests"`
	Fault                 string   `json:"fault"`
	// Single Logout: the SP's SLO endpoint and binding ("redirect" or "post").
	SLOURL     string `json:"slo_url"`
	SLOBinding string `json:"slo_binding"`
	// SLOSOAPURL, when set, is where the IdP sends this SP's LogoutRequests
	// directly, by the SOAP binding, instead of through the browser.
	SLOSOAPURL string `json:"slo_soap_url"`
	// Encrypted assertions. encryption_certificate defaults to certificate.
	EncryptAssertions     bool   `json:"encrypt_assertions"`
	EncryptionCertificate string `json:"encryption_certificate"`
	// "aes256-gcm" (default), "aes128-gcm", "aes256-cbc" or "aes128-cbc".
	EncryptionMethod string `json:"encryption_method"`
	// "rsa-oaep-mgf1p" (default) or "rsa-oaep".
	KeyTransport string `json:"key_transport"`
	// Encrypted identifiers: the NameID as EncryptedID and each attribute as
	// EncryptedAttribute, with the same certificate and algorithms.
	EncryptNameID     bool `json:"encrypt_nameid"`
	EncryptAttributes bool `json:"encrypt_attributes"`
}

// Load reads, defaults and validates the configuration file at path.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(path, b)
}

// Parse defaults and validates the configuration in b. source names where
// it came from (a file path, or the environment variable) and prefixes every
// error. Errors name settings and quote at most a fragment, never the
// document.
func Parse(source string, b []byte) (*Config, error) {
	return parse(source, b, os.LookupEnv)
}

// noEnv is the environment of a snapshot: no variable is set.
func noEnv(string) (string, bool) { return "", false }

// ParseSnapshot parses a snapshot (a configuration with a snapshot block)
// like Parse, but never reads the environment: a snapshot can be uploaded,
// and its ${NAME} references must not reveal the server's variables.
func ParseSnapshot(source string, b []byte) (*Config, error) {
	c, err := parse(source, b, noEnv)
	if err != nil {
		return nil, err
	}
	if c.Snapshot == nil {
		return nil, fmt.Errorf("%s: not a snapshot: no snapshot block", source)
	}
	return c, nil
}

func parse(source string, b []byte, lookup func(string) (string, bool)) (*Config, error) {
	// The document is decoded twice: first as a plain tree, so environment
	// variables can be substituted in its string values without being able
	// to change its structure, then into Config.
	var tree any
	raw := json.NewDecoder(bytes.NewReader(b))
	raw.UseNumber()
	if err := raw.Decode(&tree); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	// The document is one object. Anything after it would be ignored, so it is
	// an error (the decoder skips whitespace on its own).
	if _, err := raw.Token(); err != io.EOF {
		return nil, fmt.Errorf("%s: unexpected content after the configuration object", source)
	}
	tree, err := substituteEnv(tree, "", lookup)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	if b, err = json.Marshal(tree); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	if err := checkLifetimes(b); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	if err := c.applyDefaults(); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	return &c, nil
}

// checkLifetimes refuses a lifetime that is written in the file with a value
// of zero or less. Once decoded, a lifetime of zero means "not set" and gets
// its default, so the file is read again here to see which ones were written:
// "0s" must be an error, a lifetime that is left out must not.
func checkLifetimes(file []byte) error {
	var raw struct {
		Tokens     map[string]Duration `json:"tokens"`
		DeviceFlow map[string]any      `json:"device_flow"`
		CIBA       map[string]any      `json:"ciba"`
		Signing    struct {
			Rotation map[string]any `json:"rotation"`
		} `json:"signing"`
	}
	// The file has already been decoded once, so this cannot fail.
	_ = json.Unmarshal(file, &raw)
	for _, name := range []string{"access_token_ttl", "id_token_ttl", "refresh_token_ttl", "session_ttl"} {
		if d, written := raw.Tokens[name]; written && d.Duration <= 0 {
			return fmt.Errorf("tokens.%s must be greater than zero, got %q", name, d.String())
		}
	}
	// A device flow timing written as zero would otherwise get its default.
	for _, name := range []string{"interval", "code_lifetime"} {
		if v, written := raw.DeviceFlow[name]; written {
			if s, ok := v.(string); ok {
				if d, err := time.ParseDuration(s); err == nil && d <= 0 {
					return fmt.Errorf("device_flow.%s must be greater than zero, got %q", name, s)
				}
			}
		}
	}
	if v, written := raw.Signing.Rotation["keep_previous"]; written {
		if s, ok := v.(string); ok {
			if d, err := time.ParseDuration(s); err == nil && d <= 0 {
				return fmt.Errorf("signing.rotation.keep_previous must be greater than zero, got %q", s)
			}
		}
	}
	for _, name := range []string{"interval", "request_lifetime"} {
		if v, written := raw.CIBA[name]; written {
			if s, ok := v.(string); ok {
				if d, err := time.ParseDuration(s); err == nil && d <= 0 {
					return fmt.Errorf("ciba.%s must be greater than zero, got %q", name, s)
				}
			}
		}
	}
	return nil
}

func (c *Config) applyDefaults() error {
	if c.Issuer == "" {
		c.Issuer = "http://localhost:8080"
	}
	c.Issuer = strings.TrimRight(c.Issuer, "/")
	u, err := url.Parse(c.Issuer)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("issuer must be an absolute http(s) URL, got %q", c.Issuer)
	}
	if c.Listen == "" {
		c.Listen = ":8080"
	}
	if c.DataDir == "" {
		c.DataDir = "./data"
	}
	if c.Admin.Password != "" && c.Admin.PasswordHash != "" {
		return errors.New("admin: password and password_hash are both set; keep one")
	}
	if c.Admin.PasswordHash != "" && !store.ValidHash(c.Admin.PasswordHash) {
		return errors.New("admin: password_hash is not a stored password hash (pbkdf2-sha256$iterations$salt$key)")
	}
	if c.Admin.Username == "" || (c.Admin.Password == "" && c.Admin.PasswordHash == "") {
		return errors.New("admin.username and admin.password are required")
	}
	if c.Admin.Name == "" {
		c.Admin.Name = "Administrator"
	}
	if c.WebAuthn.RPID == "" {
		c.WebAuthn.RPID = u.Hostname()
	}
	if c.WebAuthn.RPName == "" {
		c.WebAuthn.RPName = "IdPify"
	}
	if len(c.WebAuthn.Origins) == 0 {
		c.WebAuthn.Origins = []string{u.Scheme + "://" + u.Host}
	}
	def := func(d *Duration, v time.Duration) {
		if d.Duration == 0 {
			d.Duration = v
		}
	}
	accessTTL := time.Hour
	if c.Profile() == ProfileGitHub {
		// GitHub's expiring tokens last 8 hours.
		accessTTL = 8 * time.Hour
	}
	def(&c.Tokens.AccessTokenTTL, accessTTL)
	def(&c.Tokens.IDTokenTTL, time.Hour)
	// Entra's refresh tokens last 90 days (from each one's issue), AD
	// FS's 8 hours (on devices that are not registered).
	refreshTTL := 24 * time.Hour
	switch c.Profile() {
	case ProfileEntra:
		refreshTTL = 90 * 24 * time.Hour
	case ProfileADFS:
		refreshTTL = 8 * time.Hour
	case ProfileGitHub:
		// GitHub's refresh tokens last 6 months (15897600 seconds).
		refreshTTL = 15897600 * time.Second
	}
	def(&c.Tokens.RefreshTokenTTL, refreshTTL)
	def(&c.Tokens.SessionTTL, 8*time.Hour)
	def(&c.DeviceFlow.Interval, 5*time.Second)
	def(&c.DeviceFlow.CodeLifetime, 15*time.Minute)
	if c.DeviceFlow.Interval.Duration < time.Second {
		return fmt.Errorf("device_flow.interval must be at least 1s, got %q", c.DeviceFlow.Interval.String())
	}
	if c.DeviceFlow.CodeLifetime.Duration <= c.DeviceFlow.Interval.Duration {
		return fmt.Errorf("device_flow.code_lifetime (%s) must be longer than device_flow.interval (%s)", c.DeviceFlow.CodeLifetime.String(), c.DeviceFlow.Interval.String())
	}
	def(&c.CIBA.Interval, 5*time.Second)
	def(&c.CIBA.RequestLifetime, 5*time.Minute)
	if c.CIBA.Interval.Duration < time.Second {
		return fmt.Errorf("ciba.interval must be at least 1s, got %q", c.CIBA.Interval.String())
	}
	if c.CIBA.RequestLifetime.Duration <= c.CIBA.Interval.Duration {
		return fmt.Errorf("ciba.request_lifetime (%s) must be longer than ciba.interval (%s)", c.CIBA.RequestLifetime.String(), c.CIBA.Interval.String())
	}
	for i := range c.Clients {
		cl := &c.Clients[i]
		if cl.ClientID == "" {
			return errors.New("every client needs a client_id")
		}
		if err := checkClientKeys(cl); err != nil {
			return err
		}
		if err := c.CheckClientMTLS(cl.MTLS()); err != nil {
			return fmt.Errorf("client %q: %w", cl.ClientID, err)
		}
		if !cl.Public && cl.ClientSecret == "" && cl.TokenEndpointAuthMethod != AuthPrivateKeyJWT && !IsMTLSMethod(cl.TokenEndpointAuthMethod) {
			return fmt.Errorf("client %q: client_secret required for confidential clients", cl.ClientID)
		}
		if !ValidBackchannelLogoutURI(cl.BackchannelLogoutURI) {
			return fmt.Errorf("client %q: backchannel_logout_uri %q must be an absolute http or https URI without a fragment", cl.ClientID, cl.BackchannelLogoutURI)
		}
		if !ValidFrontchannelLogoutURI(cl.FrontchannelLogoutURI) {
			return fmt.Errorf("client %q: frontchannel_logout_uri %q must be an absolute http or https URI with a plain host name or IP address, without user info or a fragment", cl.ClientID, cl.FrontchannelLogoutURI)
		}
		if err := CheckAPIScopes(cl.APIScopes); err != nil {
			return fmt.Errorf("client %q: api_scopes: %w", cl.ClientID, err)
		}
		if err := CheckRequiredScopes(cl.RequiredScopes); err != nil {
			return fmt.Errorf("client %q: required_scopes: %w", cl.ClientID, err)
		}
		origins, err := CheckAllowedOrigins(cl.AllowedOrigins, cl.AllowAnyOrigin)
		if err != nil {
			return fmt.Errorf("client %q: %w", cl.ClientID, err)
		}
		cl.AllowedOrigins = origins
		if err := CheckCIBADelivery(cl.BackchannelTokenDeliveryMode, cl.BackchannelClientNotificationEndpoint); err != nil {
			return fmt.Errorf("client %q: %w", cl.ClientID, err)
		}
		if err := CheckClaimsParameter(cl.ClaimsParameter); err != nil {
			return fmt.Errorf("client %q: %w", cl.ClientID, err)
		}
		if err := CheckCIBASigningAlg(cl.BackchannelAuthRequestSigningAlg, cl.JWKS, cl.JWKSURI); err != nil {
			return fmt.Errorf("client %q: %w", cl.ClientID, err)
		}
		if cl.TokenExchange && cl.Public {
			return fmt.Errorf("client %q: token_exchange needs a confidential client (one with a client_secret)", cl.ClientID)
		}
	}
	for _, sp := range c.ServiceProviders {
		if sp.EntityID == "" || len(sp.ACSURLs) == 0 {
			return errors.New("every service provider needs entity_id and acs_urls")
		}
		if !ValidSOAPURL(sp.SLOSOAPURL) {
			return fmt.Errorf("service provider %q: slo_soap_url %q must be an absolute http or https URL", sp.EntityID, sp.SLOSOAPURL)
		}
	}
	if d := c.CORS.MaxAge; d != nil && (d.Duration < 0 || d.Duration > MaxCORSMaxAge || d.Duration%time.Second != 0) {
		return fmt.Errorf("cors.max_age %q must be a whole number of seconds in the range 0 to 24h", d.String())
	}
	switch c.SeedMode {
	case "":
		c.SeedMode = SeedCreate
	case SeedCreate, SeedOverwrite:
	default:
		return fmt.Errorf("seed_mode %q is not one of: %s, %s", c.SeedMode, SeedCreate, SeedOverwrite)
	}
	if k := c.Registration.InitialAccessToken; k != "" {
		if !c.Registration.Enabled {
			return errors.New("registration.initial_access_token is set but registration.enabled is false")
		}
		if len(k) < 16 {
			return fmt.Errorf("registration.initial_access_token must be at least 16 characters, got %d", len(k))
		}
	}
	if err := c.checkSoftwareStatements(); err != nil {
		return err
	}
	if c.Sessions.Persist && c.InMemory {
		return errors.New("sessions.persist needs a data directory; remove in_memory or turn persistence off")
	}
	if k := c.TestMode.APIKey; k != "" && len(k) < 16 {
		return fmt.Errorf("test_mode.api_key must be at least 16 characters, got %d", len(k))
	}
	if c.Entra.TenantID != "" {
		if !guidPattern.MatchString(c.Entra.TenantID) {
			return fmt.Errorf("entra.tenant_id %q must be a GUID such as 6f1c2e4a-0b9d-4c3e-8a7f-123456789abc", c.Entra.TenantID)
		}
		c.Entra.TenantID = strings.ToLower(c.Entra.TenantID)
	}
	if err := c.checkEmulate(); err != nil {
		return err
	}
	if (c.Signing.Key == "") != (c.Signing.Certificate == "") {
		return errors.New("signing.key and signing.certificate must be set together")
	}
	if err := c.checkTLS(); err != nil {
		return err
	}
	if err := c.checkSigning(); err != nil {
		return err
	}
	if err := c.checkRotation(); err != nil {
		return err
	}
	for _, cl := range c.Clients {
		for _, s := range [][2]string{{"id_token_signed_response_alg", cl.IDTokenAlg}, {"access_token_signed_response_alg", cl.AccessTokenAlg}, {"authorization_signed_response_alg", cl.AuthorizationAlg}, {"userinfo_signed_response_alg", cl.UserinfoAlg}} {
			if err := c.CheckClientAlg(s[0], s[1]); err != nil {
				return fmt.Errorf("client %q: %w", cl.ClientID, err)
			}
		}
		if err := CheckIDTokenEncryption(cl.IDTokenEncAlg, cl.IDTokenEncEnc, cl.JWKS, cl.JWKSURI); err != nil {
			return fmt.Errorf("client %q: %w", cl.ClientID, err)
		}
		if err := CheckClientSecretAlgs(cl.Public, cl.TokenEndpointAuthMethod, cl.ClientSecret, cl.IDTokenAlg, cl.Fault); err != nil {
			return fmt.Errorf("client %q: %w", cl.ClientID, err)
		}
		if err := CheckFAPI(cl.FAPISettings(c.Issuer)); err != nil {
			return fmt.Errorf("client %q: %w", cl.ClientID, err)
		}
	}
	if err := c.checkChoices(); err != nil {
		return err
	}
	if err := c.checkIDs(); err != nil {
		return err
	}
	if err := c.checkLockout(); err != nil {
		return err
	}
	if err := c.checkRateLimits(); err != nil {
		return err
	}
	if err := c.checkOutages(); err != nil {
		return err
	}
	if err := c.checkProvisioning(); err != nil {
		return err
	}
	if err := c.checkSnapshot(); err != nil {
		return err
	}
	if err := c.checkPasswordHashing(); err != nil {
		return err
	}
	return c.checkUnique()
}

// checkUnique refuses a configuration that names the same user, client or
// service provider twice. Seeding creates an entry only when none with that
// name exists, so the second one would be dropped without a word. The rules
// match the store: usernames regardless of letter case, IDs exactly.
func (c *Config) checkUnique() error {
	users := map[string]bool{}
	for _, u := range c.Users {
		name := strings.ToLower(u.Username)
		if name == strings.ToLower(c.Admin.Username) {
			return fmt.Errorf("user %q has the admin's username", u.Username)
		}
		if users[name] {
			return fmt.Errorf("duplicate user %q", u.Username)
		}
		if err := CheckCIBAUserCode(u.CIBAUserCode); err != nil {
			return fmt.Errorf("user %q: %w", u.Username, err)
		}
		if err := u.checkCredentials(); err != nil {
			return fmt.Errorf("user %q: %w", u.Username, err)
		}
		users[name] = true
	}
	clients := map[string]bool{}
	for _, cl := range c.Clients {
		if clients[cl.ClientID] {
			return fmt.Errorf("duplicate client %q", cl.ClientID)
		}
		clients[cl.ClientID] = true
	}
	sps := map[string]bool{}
	for _, sp := range c.ServiceProviders {
		if sps[sp.EntityID] {
			return fmt.Errorf("duplicate service provider %q", sp.EntityID)
		}
		sps[sp.EntityID] = true
	}
	return nil
}

var guidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// Seed modes.
const (
	SeedCreate    = "create"
	SeedOverwrite = "overwrite"
)

// checkIDs refuses a fixed user ID that could not be used safely in a URL
// path or as a sub, and two users with the same ID.
func (c *Config) checkIDs() error {
	seen := map[string]bool{}
	check := func(entry, id string) error {
		if id == "" {
			return nil
		}
		if !validID(id) {
			return fmt.Errorf("%s: id %q must be 1 to 64 letters, digits, '.', '_', '~' or '-'", entry, id)
		}
		if seen[id] {
			return fmt.Errorf("duplicate user id %q", id)
		}
		seen[id] = true
		return nil
	}
	if err := check("admin", c.Admin.ID); err != nil {
		return err
	}
	for _, u := range c.Users {
		if err := check(fmt.Sprintf("user %q", u.Username), u.ID); err != nil {
			return err
		}
	}
	return nil
}

func validID(id string) bool {
	if len(id) > 64 {
		return false
	}
	for _, r := range id {
		switch {
		case 'a' <= r && r <= 'z', 'A' <= r && r <= 'Z', '0' <= r && r <= '9', strings.ContainsRune("._~-", r):
		default:
			return false
		}
	}
	return true
}

// ValidBackchannelLogoutURI is the rule for a client's back-channel logout
// URI, in the configuration, the admin UI and registration: empty, or an
// absolute http or https URI with a host and without a fragment.
func ValidBackchannelLogoutURI(s string) bool {
	if s == "" {
		return true
	}
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.Fragment == "" && !strings.HasSuffix(s, "#")
}

// ValidJWKSURI is the rule for a client's jwks_uri, in the configuration,
// the admin UI and registration: an absolute http or https URL with a host,
// without user info or a fragment.
func ValidJWKSURI(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Opaque == "" && u.Host != "" && u.Hostname() != "" &&
		u.User == nil && u.Fragment == "" && !strings.Contains(s, "#")
}

// ValidRequestURI is the rule for a client's registered request URI: an
// absolute http or https URL with a host and without user info. A fragment
// is allowed (OIDC Dynamic Client Registration); it is never fetched.
func ValidRequestURI(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Opaque == "" && u.Host != "" && u.Hostname() != "" && u.User == nil
}

// CheckRequestURIs checks a client's request URIs (the configuration, the
// admin form, the test API and registration).
func CheckRequestURIs(uris []string) error {
	for _, u := range uris {
		if !ValidRequestURI(u) {
			return fmt.Errorf("request_uris: %q must be an absolute http or https URL without user info", u)
		}
	}
	return nil
}

// ValidFrontchannelLogoutURI is the rule for a client's front-channel
// logout URI, in the configuration, the admin UI and registration: empty, or
// an absolute http or https URI without user info or a fragment whose host
// is a name of letters, digits, dots and hyphens, an IPv4 address or a
// bracketed IPv6 address, with an optional port. Go's URL parser accepts
// characters such as ";" and "," in a host; they would end or split the
// frame-src directive the URI's origin is written into, so they are refused
// here.
func ValidFrontchannelLogoutURI(s string) bool {
	if s == "" {
		return true
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" || u.User != nil ||
		u.Fragment != "" || strings.Contains(s, "#") || u.Host == "" {
		return false
	}
	host, port := u.Hostname(), u.Port()
	want := host
	if strings.Contains(host, ":") {
		want = "[" + host + "]"
		if ip := net.ParseIP(host); ip == nil || ip.To4() != nil {
			return false
		}
	} else if !plainHost.MatchString(host) {
		return false
	}
	if port != "" {
		for _, r := range port {
			if r < '0' || r > '9' {
				return false
			}
		}
		want += ":" + port
	}
	return u.Host == want
}

// plainHost is a host name of letters, digits, dots and hyphens that starts
// and ends with a letter or digit (an IPv4 address matches too).
var plainHost = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)

// ValidSOAPURL is the rule for a service provider's SOAP logout URL, in the
// configuration, the admin UI and metadata import: empty, or an absolute
// http or https URL with a host.
func ValidSOAPURL(s string) bool {
	if s == "" {
		return true
	}
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// CheckAPIScopes is the rule for a client's API scope names, in the
// configuration and the admin UI: each non-empty, without whitespace or
// "/", not ".default", and no name twice.
func CheckAPIScopes(names []string) error {
	for i, n := range names {
		switch {
		case n == "":
			return errors.New("a scope name is empty")
		case strings.ContainsFunc(n, unicode.IsSpace):
			return fmt.Errorf("scope name %q contains a space", n)
		case strings.Contains(n, "/"):
			return fmt.Errorf("scope name %q contains a /", n)
		case n == ".default":
			return errors.New(`".default" is reserved for all of an API's scopes`)
		case slices.Contains(names[:i], n):
			return fmt.Errorf("scope name %q is listed twice", n)
		}
	}
	return nil
}

// CheckRequiredScopes is the rule for a client's required_scopes: each a
// scope token of RFC 6749 (printable ASCII without space, " or \\), none
// listed twice.
func CheckRequiredScopes(scopes []string) error {
	for i, sc := range scopes {
		if sc == "" {
			return errors.New("a required scope is empty")
		}
		for _, r := range sc {
			if r <= ' ' || r > '~' || r == '"' || r == '\\' {
				return fmt.Errorf("required scope %q is not a scope name: use printable characters without spaces, \" or \\", sc)
			}
		}
		if slices.Contains(scopes[:i], sc) {
			return fmt.Errorf("required scope %q is listed twice", sc)
		}
	}
	return nil
}

// Secure reports whether the issuer uses https (controls cookie Secure flag).
func (c *Config) Secure() bool { return strings.HasPrefix(c.Issuer, "https://") }

// KeyRotation is signing.rotation: every algorithm's key is rotated Every,
// and the previous keys retired KeepPrevious after each rotation.
type KeyRotation struct {
	Every        Duration `json:"every"`
	KeepPrevious Duration `json:"keep_previous"`
}

// UnmarshalJSON decodes signing.rotation strictly, naming the setting in
// its errors (the file's decoder names only the member).
func (r *KeyRotation) UnmarshalJSON(b []byte) error {
	type plain KeyRotation
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var v plain
	if err := d.Decode(&v); err != nil {
		return fmt.Errorf("signing.rotation: %w", err)
	}
	*r = KeyRotation(v)
	return nil
}

// MinRotation is the shortest signing.rotation.every.
const MinRotation = time.Minute

// KeyRotation gives the rotation schedule: every is 0 without one. keep is
// keep_previous, by default the longer of the access and ID token
// lifetimes, at most every, so tokens signed just before a rotation verify
// until they expire.
func (c *Config) KeyRotation() (every, keep time.Duration) {
	r := c.Signing.Rotation
	if r == nil {
		return 0, 0
	}
	every, keep = r.Every.Duration, r.KeepPrevious.Duration
	if keep == 0 {
		keep = min(max(c.Tokens.AccessTokenTTL.Duration, c.Tokens.IDTokenTTL.Duration), every)
	}
	return every, keep
}

// MaxPreviousKeys is the largest signing.previous_keys.
const MaxPreviousKeys = 5

// PreviousKeys is how many replaced keys each algorithm keeps published.
func (c *Config) PreviousKeys() int {
	if c.Signing.PreviousKeys == nil {
		return 1
	}
	return *c.Signing.PreviousKeys
}

// checkRotation checks signing.rotation.
func (c *Config) checkRotation() error {
	if n := c.PreviousKeys(); n < 1 || n > MaxPreviousKeys {
		return fmt.Errorf("signing.previous_keys must be from 1 to %d, got %d", MaxPreviousKeys, n)
	}
	r := c.Signing.Rotation
	if r == nil {
		return nil
	}
	if r.Every.Duration < MinRotation {
		return fmt.Errorf("signing.rotation.every must be at least %s, such as \"24h\"", MinRotation)
	}
	if n := c.PreviousKeys(); r.KeepPrevious.Duration > time.Duration(n)*r.Every.Duration {
		return fmt.Errorf("signing.rotation.keep_previous (%s) must not be longer than every (%s) times signing.previous_keys (%d): a rotation would drop a previous key that is still kept", r.KeepPrevious.Duration, r.Every.Duration, n)
	}
	return nil
}

// checkSigning refuses an unknown algorithm in signing.algorithms and a
// key in signing.keys that is not for an enabled algorithm with a key of its
// own besides RS256.
func (c *Config) checkSigning() error {
	for _, a := range c.Signing.Algorithms {
		if !slices.Contains(jose.Algs, a) && a != jose.HS256 {
			return fmt.Errorf("signing.algorithms: %q is not one of: %s, %s", a, strings.Join(jose.Algs, ", "), jose.HS256)
		}
	}
	for _, alg := range slices.Sorted(maps.Keys(c.Signing.Keys)) {
		path := c.Signing.Keys[alg]
		switch {
		case alg == jose.HS256:
			return fmt.Errorf("signing.keys: HS256 has no key of its own, as it is keyed with each client's secret; remove %q", path)
		case alg == jose.RS256:
			return fmt.Errorf("signing.keys: RS256 key %q is not accepted here; configure the RS256 key with signing.key and signing.certificate", path)
		case !slices.Contains(jose.Algs, alg):
			return fmt.Errorf("signing.keys: %q is not one of: %s", alg, strings.Join(jose.Algs[1:], ", "))
		case !c.AlgorithmEnabled(alg):
			return fmt.Errorf("signing.keys: key %q for %s, but %s is not in signing.algorithms; add it there or remove the key", path, alg, alg)
		case path == "":
			return fmt.Errorf("signing.keys: the %s key needs the path of a PEM file", alg)
		}
	}
	return nil
}

// CheckIDTokenEncryption checks a client's ID token encryption settings:
// alg one of jose.JWEAlgs, enc one of jose.JWEEncs and only with alg, and
// inline keys (jwks) holding an RSA key with use enc. With jwksURI the key
// is looked for when a token is issued.
func CheckIDTokenEncryption(alg, enc string, jwks json.RawMessage, jwksURI string) error {
	const a, e = "id_token_encrypted_response_alg", "id_token_encrypted_response_enc"
	switch {
	case alg == "" && enc != "":
		return fmt.Errorf("%s %q needs %s; set it to %s", e, enc, a, strings.Join(jose.JWEAlgs, " or "))
	case alg == "":
		return nil
	case !slices.Contains(jose.JWEAlgs, alg):
		return fmt.Errorf("%s %q is not supported; use %s", a, alg, strings.Join(jose.JWEAlgs, " or "))
	case enc != "" && !slices.Contains(jose.JWEEncs, enc):
		return fmt.Errorf("%s %q is not supported; use one of: %s", e, enc, strings.Join(jose.JWEEncs, ", "))
	case jwksURI != "":
		return nil
	case len(jwks) == 0:
		return fmt.Errorf("%s needs the client's encryption key: add an RSA key with use enc to jwks, or set jwks_uri", a)
	}
	ks, err := jose.ParseClientKeys(jwks)
	if err != nil {
		return nil // reported with jwks
	}
	if _, _, ok := ks.EncryptionKey(); !ok {
		return fmt.Errorf("%s needs the client's encryption key: jwks has no RSA key with use enc", a)
	}
	return nil
}

// CheckClientAlg refuses a client's algorithm setting that is not enabled,
// or not RS256 under the Google and Firebase profiles, or HS256 for access
// tokens or under a profile whose provider has no HS256 ID tokens, naming
// the setting and what to use instead.
func (c *Config) CheckClientAlg(setting, alg string) error {
	if alg == jose.HS256 && c.AlgorithmEnabled(alg) {
		switch {
		case setting == "authorization_signed_response_alg" || setting == "userinfo_signed_response_alg":
			what := map[string]string{"authorization_signed_response_alg": "authorization responses", "userinfo_signed_response_alg": "userinfo answers"}[setting]
			return fmt.Errorf("%s %q: %s cannot be HS256, as IdPify signs them with its published keys only; use one of: %s",
				setting, alg, what, strings.Join(c.ClientAlgorithms(), ", "))
		case setting != "id_token_signed_response_alg":
			return fmt.Errorf("%s %q: access tokens cannot be HS256, as the API that checks them cannot know the client's secret; use one of: %s",
				setting, alg, strings.Join(c.ClientAlgorithms(), ", "))
		case !c.hs256Profile():
			return fmt.Errorf("%s %q is not available under the %s profile, as %s does not sign ID tokens with HS256; use one of: %s",
				setting, alg, c.Profile(), profileNames[c.Profile()], strings.Join(c.ClientAlgorithms(), ", "))
		}
		return nil
	}
	if c.AlgorithmEnabled(alg) && (!c.rs256Profile() || alg == "" || alg == jose.RS256) {
		return nil
	}
	if c.AlgorithmEnabled(alg) {
		return fmt.Errorf("%s %q is not available under the %s profile, as %s signs with RS256 only; set RS256 or remove the setting",
			setting, alg, c.Profile(), map[string]string{ProfileGoogle: "Google", ProfileFirebase: "Firebase"}[c.Profile()])
	}
	return fmt.Errorf("%s %q is not an enabled signing algorithm; use one of: %s (enable more in signing.algorithms)",
		setting, alg, strings.Join(c.SigningAlgorithms(), ", "))
}

// SigningAlgorithms returns the enabled signing algorithms with a key, in
// the order of jose.Algs. RS256 is always enabled.
func (c *Config) SigningAlgorithms() []string {
	var out []string
	for _, a := range jose.Algs {
		if c.AlgorithmEnabled(a) {
			out = append(out, a)
		}
	}
	return out
}

// AlgorithmEnabled reports whether tokens can be signed with alg; empty
// means RS256.
func (c *Config) AlgorithmEnabled(alg string) bool {
	return alg == "" || alg == jose.RS256 || slices.Contains(c.Signing.Algorithms, alg)
}

// ClientAlgorithms returns the algorithms a client's ID token and access
// token settings may name: the enabled ones, or only RS256 under the Google,
// Firebase and Apple profiles, as Google and Apple sign with RS256 only.
func (c *Config) ClientAlgorithms() []string {
	if c.rs256Profile() {
		return []string{jose.RS256}
	}
	return c.SigningAlgorithms()
}

// IDTokenAlgorithms returns the algorithms a client's ID token setting may
// name: ClientAlgorithms, and HS256 when it is enabled and the profile's
// provider signs ID tokens with it.
func (c *Config) IDTokenAlgorithms() []string {
	algs := c.ClientAlgorithms()
	if c.AlgorithmEnabled(jose.HS256) && c.hs256Profile() {
		algs = append(slices.Clone(algs), jose.HS256)
	}
	return algs
}

// hs256Profile reports whether the profile allows HS256 ID tokens: no
// profile, and Auth0, which signs them with the client secret. Entra,
// Cognito, Google and Firebase sign with RS256 only, and Okta documents
// HMAC only for client_secret_jwt.
func (c *Config) hs256Profile() bool {
	p := c.Profile()
	return p == ProfileNone || p == ProfileAuth0
}

// profileNames are the providers' names for messages.
var profileNames = map[string]string{ProfileEntra: "Entra", ProfileCognito: "Cognito", ProfileOkta: "Okta",
	ProfileAuth0: "Auth0", ProfileGoogle: "Google", ProfileFirebase: "Firebase", ProfileKeycloak: "Keycloak",
	ProfileApple: "Apple", ProfileB2C: "Azure AD B2C", ProfileADFS: "AD FS", ProfileGitHub: "GitHub"}

// FaultHS256Secret is the client fault that signs with HS256 keyed with
// the client's secret.
const FaultHS256Secret = "alg_hs256_secret"

// CheckClientSecretAlgs refuses what needs a client secret on a client
// without a usable one: an HS256 ID token algorithm (a secret of at least
// MinSecretJWTLength characters) and the alg_hs256_secret fault (which
// also makes no sense on a client whose ID tokens are already HS256).
func CheckClientSecretAlgs(public bool, authMethod, secret, idAlg, fault string) error {
	noSecret := public || authMethod == AuthPrivateKeyJWT || secret == ""
	if idAlg == jose.HS256 {
		switch {
		case noSecret:
			return fmt.Errorf("id_token_signed_response_alg HS256 needs a client secret of at least %d characters, as HS256 ID tokens are keyed with it; make the client confidential with a secret, or choose another algorithm", MinSecretJWTLength)
		case len(secret) < MinSecretJWTLength:
			return fmt.Errorf("id_token_signed_response_alg HS256 needs a client_secret of at least %d characters, as HS256 needs a 256-bit key", MinSecretJWTLength)
		}
	}
	if fault == FaultHS256Secret {
		switch {
		case noSecret:
			return fmt.Errorf("fault %s needs a client secret, as it keys HS256 with it; choose alg_hs256 for a client without one", FaultHS256Secret)
		case idAlg == jose.HS256:
			return fmt.Errorf("fault %s changes nothing here: the client's ID tokens are already HS256 keyed with its secret; use wrong_alg or alg_hs256 instead", FaultHS256Secret)
		}
	}
	return nil
}

// rs256Profile reports whether the profile signs clients' tokens with RS256
// only.
func (c *Config) rs256Profile() bool {
	p := c.Profile()
	return p == ProfileGoogle || p == ProfileFirebase || p == ProfileApple || p == ProfileB2C || p == ProfileADFS || p == ProfileGitHub
}

// AuthClientSecretJWT is the client authentication method with an
// assertion MACed with the client secret (HS256), and MinSecretJWTLength
// the shortest secret it takes.
const (
	AuthClientSecretJWT = "client_secret_jwt"
	MinSecretJWTLength  = 32
)

// SoftwareStatementIssuer is a party whose software statements registration
// trusts: its iss value and its public signing keys.
type SoftwareStatementIssuer struct {
	Issuer string          `json:"issuer"`
	JWKS   json.RawMessage `json:"jwks"`
}

func (c *Config) checkSoftwareStatements() error {
	ss := c.Registration.SoftwareStatements
	if ss.Required && len(ss.Issuers) == 0 {
		return errors.New("registration.software_statements.required needs at least one issuer in registration.software_statements.issuers")
	}
	seen := map[string]bool{}
	for _, is := range ss.Issuers {
		switch {
		case is.Issuer == "":
			return errors.New("registration.software_statements.issuers: every issuer needs an issuer value")
		case seen[is.Issuer]:
			return fmt.Errorf("registration.software_statements.issuers: issuer %q is listed twice", is.Issuer)
		}
		seen[is.Issuer] = true
		ks, err := jose.ParseClientKeys(is.JWKS)
		if err == nil && ks.Len() == 0 {
			err = errors.New("the key set has no keys")
		}
		if err != nil {
			return fmt.Errorf("registration.software_statements.issuers: issuer %q: jwks: %w", is.Issuer, err)
		}
	}
	return nil
}

// LogRequests reports whether each request gets a log line (log.requests,
// true when absent).
func (c *Config) LogRequests() bool { return c.Log.Requests == nil || *c.Log.Requests }
