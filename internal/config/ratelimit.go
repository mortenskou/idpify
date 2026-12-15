package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Rate limit bounds.
const (
	MaxRateLimit     = 1000000
	MinRateWindow    = time.Second
	MaxRateWindow    = 24 * time.Hour
	rateLimitMembers = "endpoints, limit, window and client_id"
)

// RateLimit refuses requests of its endpoint roles over Limit per Window,
// counted per client (only ClientID's requests when set), for testing how
// an app copes with 429 answers. The same type comes from the configuration
// file, the test API and the admin form.
type RateLimit struct {
	Endpoints []string `json:"endpoints"`
	Limit     int      `json:"limit"`
	Window    Duration `json:"window"`
	ClientID  string   `json:"client_id,omitempty"`
}

// UnmarshalJSON decodes a rate limit strictly, naming an unknown member.
func (r *RateLimit) UnmarshalJSON(b []byte) error {
	type plain RateLimit
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var v plain
	if err := d.Decode(&v); err != nil {
		return fmt.Errorf("rate limit: %w (members: %s)", err, rateLimitMembers)
	}
	*r = RateLimit(v)
	return nil
}

// Check reports the first rule the rate limit breaks, naming the member.
func (r RateLimit) Check(clientExists func(string) bool) error {
	if len(r.Endpoints) == 0 {
		return fmt.Errorf("endpoints must name at least one of: %s", strings.Join(OutageRoles, ", "))
	}
	for i, e := range r.Endpoints {
		if !slices.Contains(OutageRoles, e) {
			return fmt.Errorf("endpoints: %q is not one of: %s", e, strings.Join(OutageRoles, ", "))
		}
		if slices.Contains(r.Endpoints[:i], e) {
			return fmt.Errorf("endpoints: %q is named twice", e)
		}
	}
	if r.Limit < 1 || r.Limit > MaxRateLimit {
		return fmt.Errorf("limit must be from 1 to %d requests, got %d", MaxRateLimit, r.Limit)
	}
	if w := r.Window.Duration; w < MinRateWindow || w > MaxRateWindow {
		return fmt.Errorf("window must be from %s to %s, such as \"1m\", got %q", MinRateWindow, MaxRateWindow, w.String())
	}
	if r.ClientID != "" && !clientExists(r.ClientID) {
		return fmt.Errorf("client_id %q is not a client", r.ClientID)
	}
	return nil
}

// checkRateLimits checks the configured rate limits against the configured
// clients.
func (c *Config) checkRateLimits() error {
	exists := func(id string) bool {
		return slices.ContainsFunc(c.Clients, func(cl ClientSeed) bool { return cl.ClientID == id })
	}
	for i, r := range c.RateLimits {
		if err := r.Check(exists); err != nil {
			return fmt.Errorf("rate_limits[%d]: %w", i, err)
		}
	}
	return nil
}
