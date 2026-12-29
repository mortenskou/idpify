package config

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The Google and Firebase profiles' emulate.profile values.
const (
	ProfileGoogle   = "google"
	ProfileFirebase = "firebase"
)

// Issuer modes of the Google and Firebase profiles: the provider's own
// issuer (the default), or one on IdPify's configured issuer.
const (
	IssuerProvider = "provider"
	IssuerLocal    = "local"
)

// GoogleSettings are the Google profile's settings, all optional: the
// issuer mode and the Workspace domains whose users get an hd claim.
type GoogleSettings struct {
	Issuer        string   `json:"issuer"`
	HostedDomains []string `json:"hosted_domains"`
}

// FirebaseSettings are the Firebase profile's settings: the project ID
// (required with the profile), the issuer mode and the Identity Toolkit's
// settings: the client whose tokens, MFA policy, origins and fault the
// toolkit uses ("" leaves the toolkit off) and the API key its requests
// must carry ("" accepts any).
type FirebaseSettings struct {
	ProjectID     string `json:"project_id"`
	Issuer        string `json:"issuer"`
	ToolkitClient string `json:"toolkit_client"`
	APIKey        string `json:"api_key"`
	// SignUp lets the toolkit's accounts:signUp create accounts.
	SignUp bool `json:"sign_up"`
	// EmailEnumerationProtection, on unless false, gives every failed
	// toolkit sign-in INVALID_LOGIN_CREDENTIALS; read it with
	// EnumerationProtection.
	EmailEnumerationProtection *bool `json:"email_enumeration_protection"`
}

// EnumerationProtection says whether email enumeration protection is on:
// unless the setting is false, as in Firebase projects since 2023.
func (f *FirebaseSettings) EnumerationProtection() bool {
	return f.EmailEnumerationProtection == nil || *f.EmailEnumerationProtection
}

// firebaseAPIKeyPattern is what an API key may hold: letters, digits, - and _.
var firebaseAPIKeyPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// firebaseProjectPattern is a Google Cloud project ID: 6 to 30 lower-case
// letters, digits and hyphens, starting with a letter and not ending with a
// hyphen. It is a literal path segment, so a route built from it is too.
var firebaseProjectPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)

// firebaseReserved are IdPify's own first path segments that a project ID
// would otherwise be allowed to equal (the shorter ones fail the length
// rule); the route-table test is the backstop.
var firebaseReserved = []string{"static", "account", "consent", "device", "logout", "healthz", "register",
	"authorize", "userinfo", "introspect", "revoke", "bc-authorize"}

// checkIssuerMode fills in and checks an issuer mode setting.
func checkIssuerMode(setting string, v *string) error {
	switch *v {
	case "":
		*v = IssuerProvider
	case IssuerProvider, IssuerLocal:
	default:
		return fmt.Errorf("%s %q must be %s (the provider's own issuer, the default) or %s (the configured issuer)", setting, *v, IssuerProvider, IssuerLocal)
	}
	return nil
}

// checkGoogle validates the Google and Firebase settings whether or not
// their profile is chosen, stores hosted domains in lower case and fills in
// the issuer modes.
func (c *Config) checkGoogle() error {
	g, f := &c.Emulate.Google, &c.Emulate.Firebase
	if err := checkIssuerMode("emulate.google.issuer", &g.Issuer); err != nil {
		return err
	}
	for i, d := range g.HostedDomains {
		if d == "" || strings.ContainsAny(d, "@*/ \t") {
			return fmt.Errorf("emulate.google.hosted_domains: %q must be a domain name such as example.com, without @, * or /", d)
		}
		d = strings.ToLower(d)
		if slices.Contains(g.HostedDomains[:i], d) {
			return fmt.Errorf("emulate.google.hosted_domains: %q is listed twice", d)
		}
		g.HostedDomains[i] = d
	}
	if err := checkIssuerMode("emulate.firebase.issuer", &f.Issuer); err != nil {
		return err
	}
	if id := f.ProjectID; id != "" && (!firebaseProjectPattern.MatchString(id) || slices.Contains(firebaseReserved, id)) {
		if slices.Contains(firebaseReserved, id) {
			return fmt.Errorf("emulate.firebase.project_id %q is one of IdPify's own paths; use the project ID of the Firebase project, such as demo-idpify", id)
		}
		return fmt.Errorf("emulate.firebase.project_id %q must be 6 to 30 lower-case letters, digits and hyphens, start with a letter and not end with a hyphen, such as demo-idpify", id)
	}
	if c.Emulate.Profile == ProfileFirebase && f.ProjectID == "" {
		return fmt.Errorf(`emulate.firebase.project_id is required with emulate.profile "firebase"`)
	}
	if id := f.ToolkitClient; id != "" {
		i := slices.IndexFunc(c.Clients, func(cl ClientSeed) bool { return cl.ClientID == id })
		switch {
		case i < 0:
			return fmt.Errorf("emulate.firebase.toolkit_client %q must be the client_id of a client in the file", id)
		case c.Clients[i].Consent:
			return fmt.Errorf("emulate.firebase.toolkit_client %q asks for consent, which the Identity Toolkit has no page for; choose a client without consent", id)
		}
	}
	if k := f.APIKey; k != "" && !firebaseAPIKeyPattern.MatchString(k) {
		return fmt.Errorf("emulate.firebase.api_key %q must be letters, digits, - and _ only, such as the apiKey of the app's Firebase config", k)
	}
	return nil
}

// Google is the Google profile's settings, or nil when the Google profile
// is not chosen.
func (c *Config) Google() *GoogleSettings {
	if c.Profile() != ProfileGoogle {
		return nil
	}
	return &c.Emulate.Google
}

// Firebase is the Firebase profile's settings, or nil when the Firebase
// profile is not chosen.
func (c *Config) Firebase() *FirebaseSettings {
	if c.Profile() != ProfileFirebase {
		return nil
	}
	return &c.Emulate.Firebase
}
