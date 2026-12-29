package config

import (
	"fmt"
	"regexp"
)

// ProfileKeycloak is the Keycloak profile's emulate.profile value.
const ProfileKeycloak = "keycloak"

// KeycloakSettings are the Keycloak profile's settings: the realm, and the
// client roles each IdPify group gives, by client ID.
type KeycloakSettings struct {
	Realm       string                         `json:"realm"`
	ClientRoles map[string]map[string][]string `json:"client_roles"`
}

// keycloakRealmPattern is a realm name a route can be built from: letters,
// digits, dots, underscores and hyphens, never "." or "..".
var keycloakRealmPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// keycloakNamePattern is a client ID, group or role name in client_roles:
// no spaces or control characters.
var keycloakNamePattern = regexp.MustCompile(`^[^\s\x00-\x1f\x7f]+$`)

// check validates the settings and fills in the default realm; it runs
// whether or not the Keycloak profile is chosen.
func (k *KeycloakSettings) check() error {
	if k.Realm == "" {
		k.Realm = "master"
	}
	if !keycloakRealmPattern.MatchString(k.Realm) || k.Realm == "." || k.Realm == ".." {
		return fmt.Errorf("emulate.keycloak.realm %q must be 1 to 64 letters, digits, dots, underscores or hyphens, such as shop-test", k.Realm)
	}
	for client, groups := range k.ClientRoles {
		if !keycloakNamePattern.MatchString(client) {
			return fmt.Errorf("emulate.keycloak.client_roles has the client ID %q: use the client's ID, without spaces", client)
		}
		for group, roles := range groups {
			if !keycloakNamePattern.MatchString(group) {
				return fmt.Errorf("emulate.keycloak.client_roles.%s has the group %q: use an IdPify group name, without spaces", client, group)
			}
			for _, role := range roles {
				if !keycloakNamePattern.MatchString(role) {
					return fmt.Errorf("emulate.keycloak.client_roles.%s.%s has the role %q: a role name needs at least one character and no spaces", client, group, role)
				}
			}
		}
	}
	return nil
}

// KeycloakRealm is the Keycloak profile's realm, or "" when the Keycloak
// profile is not chosen.
func (c *Config) KeycloakRealm() string {
	if c.Profile() != ProfileKeycloak {
		return ""
	}
	return c.Emulate.Keycloak.Realm
}

// KeycloakClientRoles are the client roles by client ID and then by group,
// or nil when the Keycloak profile is not chosen.
func (c *Config) KeycloakClientRoles() map[string]map[string][]string {
	if c.Profile() != ProfileKeycloak {
		return nil
	}
	return c.Emulate.Keycloak.ClientRoles
}
