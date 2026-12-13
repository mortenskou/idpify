package config

import (
	"fmt"
	"slices"
	"strings"
)

// Outage modes: how an outage answers a request of its roles.
const (
	OutageDelay   = "delay"   // the normal answer, late
	OutageStatus  = "status"  // a 5xx answer, the request not handled
	OutageDrop    = "drop"    // the connection closed with no answer
	OutageHang    = "hang"    // no answer until the client gives up
	OutageGarbage = "garbage" // the normal answer with half its body
)

// OutageModes are the modes, in the order the admin form offers them.
var OutageModes = []string{OutageDelay, OutageStatus, OutageDrop, OutageHang, OutageGarbage}

// OutageRoles are the endpoints an outage can make unavailable. Each role
// covers IdPify's root path and the active profile's paths for the same
// endpoint.
var OutageRoles = []string{"discovery", "jwks", "token", "userinfo", "introspect", "revoke", "par", "device_authorization", "saml_metadata"}

// OutageStatuses are the HTTP statuses the status mode may answer.
var OutageStatuses = []int{500, 502, 503, 504}

// Outage limits.
const (
	MaxOutageDelayMS    = 120000 // two minutes
	MaxOutageRetryAfter = 86400  // a day, in seconds
)

// Outage makes endpoints slow or unavailable on purpose, for testing how an
// app copes with a provider that is down. The same type comes from the
// configuration file, the test API and the admin form.
type Outage struct {
	Endpoints []string `json:"endpoints"`
	Mode      string   `json:"mode"`
	// DelayMS is the delay mode's wait in milliseconds.
	DelayMS int `json:"delay_ms,omitempty"`
	// Status and RetryAfter (seconds) are the status mode's answer.
	Status     int  `json:"status,omitempty"`
	RetryAfter *int `json:"retry_after,omitempty"`
	// ClientID, when set, limits the outage to requests naming that client.
	ClientID string `json:"client_id,omitempty"`
	// Count, when set, ends the outage after that many affected requests.
	Count *int `json:"count,omitempty"`
}

// Check reports the first rule the outage breaks, naming the member.
// clientExists says whether a client ID names a client.
func (o Outage) Check(clientExists func(string) bool) error {
	if len(o.Endpoints) == 0 {
		return fmt.Errorf("endpoints must name at least one of: %s", strings.Join(OutageRoles, ", "))
	}
	for i, e := range o.Endpoints {
		if !slices.Contains(OutageRoles, e) {
			return fmt.Errorf("endpoints: %q is not one of: %s", e, strings.Join(OutageRoles, ", "))
		}
		if slices.Contains(o.Endpoints[:i], e) {
			return fmt.Errorf("endpoints: %q is named twice", e)
		}
	}
	if !slices.Contains(OutageModes, o.Mode) {
		return fmt.Errorf("mode %q is not one of: %s", o.Mode, strings.Join(OutageModes, ", "))
	}
	if o.Mode == OutageDelay {
		if o.DelayMS < 1 || o.DelayMS > MaxOutageDelayMS {
			return fmt.Errorf("delay_ms must be from 1 to %d for mode delay, got %d", MaxOutageDelayMS, o.DelayMS)
		}
	} else if o.DelayMS != 0 {
		return fmt.Errorf("delay_ms is only for mode delay")
	}
	if o.Mode == OutageStatus {
		if !slices.Contains(OutageStatuses, o.Status) {
			return fmt.Errorf("status must be 500, 502, 503 or 504 for mode status, got %d", o.Status)
		}
		if o.RetryAfter != nil && (*o.RetryAfter < 0 || *o.RetryAfter > MaxOutageRetryAfter) {
			return fmt.Errorf("retry_after must be from 0 to %d seconds, got %d", MaxOutageRetryAfter, *o.RetryAfter)
		}
	} else {
		if o.Status != 0 {
			return fmt.Errorf("status is only for mode status")
		}
		if o.RetryAfter != nil {
			return fmt.Errorf("retry_after is only for mode status")
		}
	}
	if o.ClientID != "" && !clientExists(o.ClientID) {
		return fmt.Errorf("client_id %q is not a client", o.ClientID)
	}
	if o.Count != nil && *o.Count < 1 {
		return fmt.Errorf("count must be at least 1, got %d", *o.Count)
	}
	return nil
}

// checkOutages checks the configured outages against the configured clients.
func (c *Config) checkOutages() error {
	exists := func(id string) bool {
		return slices.ContainsFunc(c.Clients, func(cl ClientSeed) bool { return cl.ClientID == id })
	}
	for i, o := range c.Outages {
		if err := o.Check(exists); err != nil {
			return fmt.Errorf("outages[%d]: %w", i, err)
		}
	}
	return nil
}
