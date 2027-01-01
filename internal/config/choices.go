package config

import (
	"errors"
	"fmt"
	"strings"

	"github.com/mortenskou/idpify/internal/saml"
)

// A choice field accepts only these values; empty always means the default.
// The admin UI offers the canonical form of each (a test in internal/server
// checks that every value it offers is accepted here).
type choice struct {
	field    string
	accepted []string // as listed in error messages
	aliases  []string // also accepted, not listed
	fold     bool     // match in any letter case
}

var (
	clientMFA  = choice{field: "mfa", accepted: []string{"optional", "required", "none"}}
	userMFA    = choice{field: "mfa", accepted: []string{"optional", "required"}}
	oidcFaults = choice{field: "fault", accepted: []string{"expired", "wrong_audience", "wrong_issuer", "bad_signature", "missing_nonce", "wrong_nonce", "unknown_kid", "wrong_hash",
		"alg_none", "alg_hs256", "alg_hs256_secret", "wrong_alg", "dpop_wrong_jkt", "dpop_no_cnf", "mtls_wrong_x5t", "mtls_no_cnf", "logout_expired", "logout_wrong_audience", "logout_wrong_issuer", "logout_bad_signature", "logout_nonce",
		"jarm_expired", "jarm_wrong_audience", "jarm_wrong_issuer", "jarm_bad_signature", "jarm_alg_none", "authz_no_iss", "authz_wrong_iss",
		"id_token_unencrypted", "id_token_wrong_key", "userinfo_unsigned", "userinfo_bad_signature",
		"frontchannel_wrong_iss", "frontchannel_wrong_sid", "ciba_ping_wrong_token", "ciba_ping_missing", "cognito_wrong_token_use", "okta_scp_string", "okta_missing_groups",
		"auth0_missing_audience", "auth0_missing_permission", "auth0_wrong_org", "google_wrong_hd", "google_email_unverified", "google_issuer_without_scheme",
		"google_no_refresh_token", "firebase_wrong_project", "entra_groups_overage", "keycloak_no_audience", "keycloak_missing_roles",
		"apple_string_booleans", "apple_no_user", "b2c_wrong_policy", "b2c_acr_policy", "adfs_access_issuer", "adfs_no_upn", "github_null_email", "github_unverified_email"}}
	samlFaults = choice{field: "fault", accepted: []string{"expired", "wrong_audience", "wrong_issuer", "bad_signature", "unsigned"}}
	nameIDs    = choice{field: "nameid_format", accepted: []string{"email", "persistent", "transient", "unspecified"},
		aliases: []string{saml.NameIDEmail, saml.NameIDPersistent, saml.NameIDTransient, saml.NameIDUnspecified}}
	bindings = choice{field: "slo_binding", accepted: []string{"redirect", "post"},
		aliases: []string{saml.BindingRedirect, saml.BindingPOST}, fold: true}
	encMethods = choice{field: "encryption_method", accepted: []string{"aes256-gcm", "aes128-gcm", "aes256-cbc", "aes128-cbc"},
		aliases: []string{saml.EncAES256GCM, saml.EncAES128GCM, saml.EncAES256CBC, saml.EncAES128CBC}}
	scimDeprovision = choice{field: "deprovision", accepted: []string{DeprovisionDisable, DeprovisionDelete}}
	scimPatchStyles = choice{field: "patch_style", accepted: []string{PatchStandard, PatchEntra}}
	scimExternalIDs = choice{field: "external_id", accepted: []string{ExternalIDMailNickname, ExternalIDObjectID}}
	scimFaults      = choice{field: "fault", accepted: []string{SCIMWrongToken, SCIMNoToken}}
	keyTransports   = choice{field: "key_transport", accepted: []string{"rsa-oaep-mgf1p", "rsa-oaep"},
		aliases: []string{saml.KeyRSAOAEPMGF1P, saml.KeyRSAOAEP11}}
)

// check returns an error naming entry, the field and the accepted values
// when v is not accepted.
func (c choice) check(entry, v string) error {
	if v == "" {
		return nil
	}
	for _, a := range append(append([]string{}, c.accepted...), c.aliases...) {
		if v == a || c.fold && strings.EqualFold(v, a) {
			return nil
		}
	}
	return fmt.Errorf("%s: %s %q is not one of: %s", entry, c.field, v, strings.Join(c.accepted, ", "))
}

// CheckClientChoices checks a client's mfa and fault as the configuration
// file does, for the test API; entry names the client in the message.
func CheckClientChoices(entry, mfa, fault string) error {
	return errors.Join(clientMFA.check(entry, mfa), oidcFaults.check(entry, fault))
}

// checkChoices refuses a choice field with a value it does not accept, so
// a misspelling cannot silently become the default.
func (c *Config) checkChoices() error {
	errs := []error{c.checkLog(), userMFA.check("admin", c.Admin.MFA)}
	for _, u := range c.Users {
		errs = append(errs, userMFA.check(fmt.Sprintf("user %q", u.Username), u.MFA))
	}
	for _, cl := range c.Clients {
		entry := fmt.Sprintf("client %q", cl.ClientID)
		errs = append(errs, clientMFA.check(entry, cl.MFA), oidcFaults.check(entry, cl.Fault))
		if p := FaultProfile(cl.Fault); p != "" && p != c.Profile() {
			errs = append(errs, fmt.Errorf("%s: fault %q needs emulate.profile %q", entry, cl.Fault, p))
		}
	}
	for _, sp := range c.ServiceProviders {
		entry := fmt.Sprintf("service provider %q", sp.EntityID)
		errs = append(errs, clientMFA.check(entry, sp.MFA), samlFaults.check(entry, sp.Fault),
			nameIDs.check(entry, sp.NameIDFormat), bindings.check(entry, sp.SLOBinding),
			encMethods.check(entry, sp.EncryptionMethod), keyTransports.check(entry, sp.KeyTransport))
	}
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
