package config

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// ProfileADFS is the AD FS profile's emulate.profile value.
const ProfileADFS = "adfs"

// ADFSSettings are the AD FS profile's settings: the domain, the UPN
// suffix of the users (upn is {username}@{domain}).
type ADFSSettings struct {
	Domain string `json:"domain"`
}

// dnsNamePattern is a DNS name of one or more labels.
var dnsNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// ADFS is the AD FS profile's settings, the domain defaulting to the
// issuer's host name, or nil when the AD FS profile is not chosen.
func (c *Config) ADFS() *ADFSSettings {
	if c.Profile() != ProfileADFS {
		return nil
	}
	a := c.Emulate.ADFS
	if a.Domain == "" {
		if u, err := url.Parse(c.Issuer); err == nil {
			a.Domain = strings.ToLower(u.Hostname())
		}
	}
	return &a
}

// checkADFS validates the AD FS settings, with or without the profile.
func (c *Config) checkADFS() error {
	a := &c.Emulate.ADFS
	a.Domain = strings.ToLower(a.Domain)
	if a.Domain != "" && !dnsNamePattern.MatchString(a.Domain) {
		return fmt.Errorf("emulate.adfs.domain %q must be a DNS name such as contoso.com (the UPN suffix)", a.Domain)
	}
	return nil
}
