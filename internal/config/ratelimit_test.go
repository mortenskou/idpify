package config

import (
	"testing"
	"time"
)

// rateConfig is a configuration with client "web" and the given rate limits.
func rateConfig(limits string) string {
	return `{` + minimalAdmin + `, "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["http://app.test/cb"]}], "rate_limits": [` + limits + `]}`
}

func TestRateLimitConfig(t *testing.T) {
	t.Parallel()
	c, err := Load(writeConfig(t, rateConfig(`{"endpoints": ["token", "jwks"], "limit": 10, "window": "1m", "client_id": "web"}`)))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.RateLimits) != 1 {
		t.Fatalf("rate limits %+v", c.RateLimits)
	}
	r := c.RateLimits[0]
	if r.Limit != 10 || r.Window.Duration != time.Minute || r.ClientID != "web" || len(r.Endpoints) != 2 {
		t.Fatalf("rate limit %+v", r)
	}
}

// Spec: fault-injection / Invalid configured rate limit
func TestRateLimitConfigInvalid(t *testing.T) {
	t.Parallel()
	wantLoadErr(t, "window 0s", rateConfig(`{"endpoints": ["token"], "limit": 1, "window": "0s"}`), "rate_limits[0]", "window")
	for name, c := range map[string]struct {
		limit string
		parts []string
	}{
		"unknown role":   {`{"endpoints": ["authorize"], "limit": 1, "window": "1m"}`, []string{"rate_limits[0]", "authorize"}},
		"no role":        {`{"endpoints": [], "limit": 1, "window": "1m"}`, []string{"rate_limits[0]", "endpoints"}},
		"repeated role":  {`{"endpoints": ["token", "token"], "limit": 1, "window": "1m"}`, []string{"rate_limits[0]", "token"}},
		"limit 0":        {`{"endpoints": ["token"], "limit": 0, "window": "1m"}`, []string{"rate_limits[0]", "limit"}},
		"limit too high": {`{"endpoints": ["token"], "limit": 1000001, "window": "1m"}`, []string{"rate_limits[0]", "limit"}},
		"no window":      {`{"endpoints": ["token"], "limit": 1}`, []string{"rate_limits[0]", "window"}},
		"short window":   {`{"endpoints": ["token"], "limit": 1, "window": "500ms"}`, []string{"rate_limits[0]", "window"}},
		"long window":    {`{"endpoints": ["token"], "limit": 1, "window": "25h"}`, []string{"rate_limits[0]", "window"}},
		"unknown client": {`{"endpoints": ["token"], "limit": 1, "window": "1m", "client_id": "nosuch"}`, []string{"rate_limits[0]", "client_id", "nosuch"}},
		"unknown member": {`{"endpoints": ["token"], "limit": 1, "window": "1m", "burst": 2}`, []string{"burst"}},
		"second invalid": {`{"endpoints": ["token"], "limit": 1, "window": "1m"}, {"endpoints": ["token"], "limit": 1, "window": "1s", "limit": -1}`, []string{"rate_limits[1]", "limit"}},
	} {
		wantLoadErr(t, name, rateConfig(c.limit), c.parts...)
	}
}
