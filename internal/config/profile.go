package config

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Emulation profile names. ProfileNone is the default, also for an empty
// value.
const (
	ProfileNone    = "none"
	ProfileEntra   = "entra"
	ProfileCognito = "cognito"
	ProfileOkta    = "okta"
)

// Profiles lists the accepted values of emulate.profile.
var Profiles = []string{ProfileNone, ProfileEntra, ProfileCognito, ProfileOkta, ProfileAuth0, ProfileGoogle, ProfileFirebase, ProfileKeycloak, ProfileApple, ProfileB2C, ProfileADFS, ProfileGitHub}

// ProfileFaults are the client faults that only one profile has, by
// profile. A client in the file may name one only with that profile.
var ProfileFaults = map[string][]string{
	ProfileEntra:    {"entra_groups_overage"},
	ProfileCognito:  {"cognito_wrong_token_use"},
	ProfileOkta:     {"okta_scp_string", "okta_missing_groups"},
	ProfileAuth0:    {"auth0_missing_audience", "auth0_missing_permission", "auth0_wrong_org"},
	ProfileGoogle:   {"google_wrong_hd", "google_email_unverified", "google_issuer_without_scheme", "google_no_refresh_token"},
	ProfileFirebase: {"firebase_wrong_project"},
	ProfileKeycloak: {"keycloak_no_audience", "keycloak_missing_roles"},
	ProfileApple:    {"apple_string_booleans", "apple_no_user"},
	ProfileB2C:      {"b2c_wrong_policy", "b2c_acr_policy"},
	ProfileADFS:     {"adfs_access_issuer", "adfs_no_upn"},
	ProfileGitHub:   {"github_null_email", "github_unverified_email"},
}

// FaultProfile names the profile a fault belongs to, or "" for a fault
// every profile has.
func FaultProfile(fault string) string {
	for p, fs := range ProfileFaults {
		if slices.Contains(fs, fault) {
			return p
		}
	}
	return ""
}

// Emulate is the emulate block: the chosen profile and one settings object
// per profile, named after it. Every profile's settings are checked whether
// or not that profile is chosen.
type Emulate struct {
	Profile  string           `json:"profile"`
	Entra    EntraSettings    `json:"entra"`
	Cognito  CognitoSettings  `json:"cognito"`
	Okta     OktaSettings     `json:"okta"`
	Auth0    Auth0Settings    `json:"auth0"`
	Google   GoogleSettings   `json:"google"`
	Firebase FirebaseSettings `json:"firebase"`
	Keycloak KeycloakSettings `json:"keycloak"`
	Apple    AppleSettings    `json:"apple"`
	B2C      B2CSettings      `json:"b2c"`
	ADFS     ADFSSettings     `json:"adfs"`
	GitHub   GitHubSettings   `json:"github"`
}

// CognitoSettings are the Cognito profile's settings.
type CognitoSettings struct {
	UserPoolID string `json:"user_pool_id"`
}

// cognitoPoolPattern is a Cognito user pool ID: a region such as us-east-1
// or us-gov-west-1, an underscore, and letters or digits (aws-jwt-verify's
// rule, without the sovereign-cloud form). Case matters after the
// underscore, so the value is kept as written.
var cognitoPoolPattern = regexp.MustCompile(`^[a-z]{2}-(gov-)?[a-z]+-[0-9]_[A-Za-z0-9]+$`)

// EntraSettings are the Entra profile's settings.
type EntraSettings struct {
	TenantID string `json:"tenant_id"`
	// ExternalID makes the tenant an Entra External ID (external) tenant.
	ExternalID bool `json:"external_id"`
}

// checkEmulate validates the emulate block and its conflict with the
// earlier entra.tenant_id, and stores the tenant ID in lower case.
func (c *Config) checkEmulate() error {
	e := &c.Emulate
	switch e.Profile {
	case "", ProfileNone, ProfileEntra, ProfileCognito, ProfileOkta, ProfileAuth0, ProfileGoogle, ProfileFirebase, ProfileKeycloak, ProfileApple, ProfileB2C, ProfileADFS, ProfileGitHub:
	default:
		return fmt.Errorf("emulate.profile %q is not one of: %s", e.Profile, strings.Join(Profiles, ", "))
	}
	if t := e.Entra.TenantID; t != "" {
		if !guidPattern.MatchString(t) {
			return fmt.Errorf("emulate.entra.tenant_id %q must be a GUID such as 6f1c2e4a-0b9d-4c3e-8a7f-123456789abc", t)
		}
		e.Entra.TenantID = strings.ToLower(t)
	}
	if c.Entra.TenantID != "" && (e.Profile != "" || e.Entra.TenantID != "") {
		return fmt.Errorf("entra.tenant_id cannot be used together with the emulate block; " +
			`move the tenant ID to emulate.entra.tenant_id with emulate.profile "entra" and remove entra.tenant_id`)
	}
	if e.Profile == ProfileEntra && e.Entra.TenantID == "" {
		return fmt.Errorf(`emulate.entra.tenant_id is required with emulate.profile "entra"`)
	}
	if id := e.Cognito.UserPoolID; id != "" && !cognitoPoolPattern.MatchString(id) {
		return fmt.Errorf("emulate.cognito.user_pool_id %q must be a region, an underscore and letters or digits, such as us-east-1_Example1", id)
	}
	if e.Profile == ProfileCognito && e.Cognito.UserPoolID == "" {
		return fmt.Errorf(`emulate.cognito.user_pool_id is required with emulate.profile "cognito"`)
	}
	if err := e.Okta.check(); err != nil {
		return err
	}
	if err := e.Keycloak.check(); err != nil {
		return err
	}
	if err := c.checkGoogle(); err != nil {
		return err
	}
	if err := c.checkADFS(); err != nil {
		return err
	}
	if err := c.checkB2C(); err != nil {
		return err
	}
	if err := c.checkApple(); err != nil {
		return err
	}
	return c.checkAuth0()
}

// Profile is the effective emulation profile: emulate.profile, "entra" for
// the earlier entra.tenant_id, or ProfileNone.
func (c *Config) Profile() string {
	switch {
	case c.Entra.TenantID != "":
		return ProfileEntra
	case c.Emulate.Profile == "":
		return ProfileNone
	}
	return c.Emulate.Profile
}

// EntraTenantID is the tenant ID of the Entra profile, or "" when the Entra
// profile is not chosen.
func (c *Config) EntraTenantID() string {
	switch {
	case c.Entra.TenantID != "":
		return c.Entra.TenantID
	case c.Emulate.Profile == ProfileEntra:
		return c.Emulate.Entra.TenantID
	}
	return ""
}

// LegacyEntra reports whether the Entra profile comes from the deprecated
// entra.tenant_id.
func (c *Config) LegacyEntra() bool { return c.Entra.TenantID != "" }

// CognitoPoolID is the user pool ID of the Cognito profile, or "" when the
// Cognito profile is not chosen.
func (c *Config) CognitoPoolID() string {
	if c.Profile() != ProfileCognito {
		return ""
	}
	return c.Emulate.Cognito.UserPoolID
}

// OktaSettings are the Okta profile's settings: one authorization server
// (a custom one by ID, "default" when empty, or "org"), the access-token
// audience of a custom authorization server, and the filter a group name
// must match in full to be in the groups claim.
type OktaSettings struct {
	AuthorizationServer string `json:"authorization_server"`
	Audience            string `json:"audience"`
	GroupsFilter        string `json:"groups_filter"`
	groups              *regexp.Regexp
}

// OktaOrg is the authorization_server value of the org authorization
// server, whose issuer is the configured issuer.
const OktaOrg = "org"

// oktaServerPattern is a custom authorization server ID: letters and
// digits only, so a route built from it is always literal.
var oktaServerPattern = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)

// check validates the settings and fills in the defaults; it runs whether
// or not the Okta profile is chosen.
func (o *OktaSettings) check() error {
	if o.AuthorizationServer == "" {
		o.AuthorizationServer = "default"
	}
	if !oktaServerPattern.MatchString(o.AuthorizationServer) {
		return fmt.Errorf("emulate.okta.authorization_server %q must be default, org or an authorization server ID of up to 64 letters and digits, such as aus1a2b3c4d5e6f7g8h9", o.AuthorizationServer)
	}
	switch {
	case o.AuthorizationServer == OktaOrg && o.Audience != "":
		return fmt.Errorf(`emulate.okta.audience cannot be set with authorization_server "org": the org authorization server's audience is fixed; remove audience or use a custom authorization server such as "default"`)
	case o.AuthorizationServer != OktaOrg && o.Audience == "":
		o.Audience = "api://default"
	}
	if o.GroupsFilter == "" {
		o.GroupsFilter = ".*"
	}
	re, err := regexp.Compile("^(?:" + o.GroupsFilter + ")$")
	if err != nil {
		return fmt.Errorf("emulate.okta.groups_filter %q is not a valid regular expression: %v", o.GroupsFilter, err)
	}
	o.groups = re
	return nil
}

// OktaAuthorizationServer is the Okta profile's authorization server ID
// ("org" for the org authorization server), or "" when the Okta profile is
// not chosen.
func (c *Config) OktaAuthorizationServer() string {
	if c.Profile() != ProfileOkta {
		return ""
	}
	return c.Emulate.Okta.AuthorizationServer
}

// OktaAudience is the access-token audience of the Okta profile's custom
// authorization server, or "" for the org authorization server and when
// the Okta profile is not chosen.
func (c *Config) OktaAudience() string {
	if c.Profile() != ProfileOkta {
		return ""
	}
	return c.Emulate.Okta.Audience
}

// OktaGroupsFilter matches the group names the Okta profile puts in the
// groups claim (the whole name), or nil when the Okta profile is not chosen.
func (c *Config) OktaGroupsFilter() *regexp.Regexp {
	if c.Profile() != ProfileOkta {
		return nil
	}
	return c.Emulate.Okta.groups
}
