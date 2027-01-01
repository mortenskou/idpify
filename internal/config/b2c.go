package config

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// ProfileB2C is the Azure AD B2C profile's emulate.profile value.
const ProfileB2C = "b2c"

// B2CSettings are the B2C profile's settings: the tenant name (the
// {tenant}.onmicrosoft.com of the paths and API scopes) and ID (the
// issuer's), the user flows or custom policies served, and the claim that
// names the policy.
type B2CSettings struct {
	Tenant      string   `json:"tenant"`
	TenantID    string   `json:"tenant_id"`
	Policies    []string `json:"policies"`
	PolicyClaim string   `json:"policy_claim"`
}

// B2C is the B2C profile's settings, or nil when the B2C profile is not
// chosen.
func (c *Config) B2C() *B2CSettings {
	if c.Profile() != ProfileB2C {
		return nil
	}
	return &c.Emulate.B2C
}

// EntraExternalID reports whether the Entra profile's tenant is an
// External ID (external) tenant.
func (c *Config) EntraExternalID() bool {
	return c.Profile() == ProfileEntra && c.Emulate.Entra.ExternalID
}

var (
	// b2cTenantPattern is a B2C tenant name as in {tenant}.onmicrosoft.com.
	b2cTenantPattern = regexp.MustCompile(`^[a-z0-9]{3,26}$`)
	// b2cPolicyPattern is a user flow (B2C_1_) or custom policy (B2C_1A_)
	// name.
	b2cPolicyPattern = regexp.MustCompile(`^B2C_1A?_[A-Za-z0-9_-]{1,100}$`)
)

// checkB2C validates the B2C settings and fills in the defaults. The
// tenant and its ID are required with the profile only.
func (c *Config) checkB2C() error {
	b := &c.Emulate.B2C
	chosen := c.Emulate.Profile == ProfileB2C
	switch {
	case b.Tenant == "" && chosen:
		return fmt.Errorf(`emulate.b2c.tenant is required with emulate.profile "b2c": the tenant name of {tenant}.onmicrosoft.com, such as contosob2c`)
	case b.Tenant != "" && !b2cTenantPattern.MatchString(b.Tenant):
		return fmt.Errorf("emulate.b2c.tenant %q must be 3 to 26 lower-case letters and digits, the name in {tenant}.onmicrosoft.com", b.Tenant)
	case b.TenantID == "" && chosen:
		return fmt.Errorf(`emulate.b2c.tenant_id is required with emulate.profile "b2c": the tenant's directory ID, a GUID`)
	case b.TenantID != "" && !guidPattern.MatchString(b.TenantID):
		return fmt.Errorf("emulate.b2c.tenant_id %q must be a GUID such as 8a7f1c2e-4a0b-4d9c-8e3a-1234567890ab", b.TenantID)
	}
	b.TenantID = strings.ToLower(b.TenantID)
	if len(b.Policies) == 0 {
		b.Policies = []string{"B2C_1_signupsignin1"}
	}
	var seen []string
	for _, p := range b.Policies {
		if !b2cPolicyPattern.MatchString(p) {
			return fmt.Errorf("emulate.b2c.policies: %q must start with B2C_1_ (a user flow) or B2C_1A_ (a custom policy), followed by letters, digits, _ and -", p)
		}
		if slices.Contains(seen, strings.ToLower(p)) {
			return fmt.Errorf("emulate.b2c.policies: %q is listed twice (policy names ignore case)", p)
		}
		seen = append(seen, strings.ToLower(p))
	}
	switch b.PolicyClaim {
	case "":
		b.PolicyClaim = "tfp"
	case "tfp", "acr":
	default:
		return fmt.Errorf(`emulate.b2c.policy_claim %q must be "tfp" (the default) or "acr" (older policies)`, b.PolicyClaim)
	}
	return nil
}
