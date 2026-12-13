package config

import "testing"

// Outages (openspec change availability-faults).

// outageConfig is a configuration with client "web" and the given outages.
func outageConfig(outages string) string {
	return `{` + minimalAdmin + `, "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["http://app.test/cb"]}], "outages": [` + outages + `]}`
}

// Spec: fault-injection / Invalid configured outage
func TestOutageConfigInvalid(t *testing.T) {
	t.Parallel()
	wantLoadErr(t, "hang with a status", outageConfig(`{"endpoints": ["token"], "mode": "hang", "status": 503}`), "outages[0]", "status")
	for name, c := range map[string]struct {
		outage string
		parts  []string
	}{
		"unknown role":       {`{"endpoints": ["authorize"], "mode": "drop"}`, []string{"outages[0]", "authorize"}},
		"no role":            {`{"endpoints": [], "mode": "drop"}`, []string{"outages[0]", "endpoints"}},
		"unknown mode":       {`{"endpoints": ["token"], "mode": "slow"}`, []string{"outages[0]", "mode", "slow"}},
		"status 404":         {`{"endpoints": ["token"], "mode": "status", "status": 404}`, []string{"outages[0]", "status", "404"}},
		"status missing":     {`{"endpoints": ["token"], "mode": "status"}`, []string{"outages[0]", "status"}},
		"delay missing":      {`{"endpoints": ["token"], "mode": "delay"}`, []string{"outages[0]", "delay_ms"}},
		"delay too long":     {`{"endpoints": ["token"], "mode": "delay", "delay_ms": 120001}`, []string{"outages[0]", "delay_ms", "120000"}},
		"count 0":            {`{"endpoints": ["token"], "mode": "drop", "count": 0}`, []string{"outages[0]", "count"}},
		"negative retry":     {`{"endpoints": ["token"], "mode": "status", "status": 503, "retry_after": -1}`, []string{"outages[0]", "retry_after"}},
		"retry without 5xx":  {`{"endpoints": ["token"], "mode": "drop", "retry_after": 5}`, []string{"outages[0]", "retry_after"}},
		"delay with drop":    {`{"endpoints": ["token"], "mode": "drop", "delay_ms": 5}`, []string{"outages[0]", "delay_ms"}},
		"unknown client":     {`{"endpoints": ["token"], "mode": "drop", "client_id": "nosuch"}`, []string{"outages[0]", "client_id", "nosuch"}},
		"unknown member":     {`{"endpoints": ["token"], "mode": "drop", "slow": true}`, []string{"slow"}},
		"second one invalid": {`{"endpoints": ["token"], "mode": "drop"}, {"endpoints": ["token"], "mode": "x"}`, []string{"outages[1]", "mode"}},
	} {
		wantLoadErr(t, name, outageConfig(c.outage), c.parts...)
	}
}

// Spec: fault-injection / Outage from the configuration file
// The configuration's half: valid outages load as written.
func TestOutageConfigLoads(t *testing.T) {
	t.Parallel()
	c, err := Parse("test", []byte(outageConfig(`
		{"endpoints": ["jwks"], "mode": "status", "status": 503, "retry_after": 30},
		{"endpoints": ["token", "userinfo"], "mode": "delay", "delay_ms": 250, "client_id": "web", "count": 2},
		{"endpoints": ["discovery", "saml_metadata"], "mode": "garbage"},
		{"endpoints": ["introspect", "revoke", "par", "device_authorization"], "mode": "hang"}`)))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Outages) != 4 {
		t.Fatalf("outages %+v", c.Outages)
	}
	a, b := c.Outages[0], c.Outages[1]
	if a.Mode != OutageStatus || a.Status != 503 || a.RetryAfter == nil || *a.RetryAfter != 30 || a.Count != nil {
		t.Errorf("first: %+v", a)
	}
	if b.Mode != OutageDelay || b.DelayMS != 250 || b.ClientID != "web" || b.Count == nil || *b.Count != 2 || len(b.Endpoints) != 2 {
		t.Errorf("second: %+v", b)
	}
}

// Spec: fault-injection / Invalid outage refused
// The rules themselves, as the test API and the admin form use them: the
// client is looked up through the function given.
func TestOutageCheck(t *testing.T) {
	t.Parallel()
	known := func(id string) bool { return id == "web" }
	one := 1
	if err := (Outage{Endpoints: []string{"token"}, Mode: OutageDrop, ClientID: "web", Count: &one}).Check(known); err != nil {
		t.Errorf("valid outage refused: %v", err)
	}
	zero := 0
	for name, o := range map[string]Outage{
		"duplicate role": {Endpoints: []string{"token", "token"}, Mode: OutageDrop},
		"delay 0":        {Endpoints: []string{"token"}, Mode: OutageDelay},
		"count 0":        {Endpoints: []string{"token"}, Mode: OutageDrop, Count: &zero},
		"other client":   {Endpoints: []string{"token"}, Mode: OutageDrop, ClientID: "other"},
		"status garbage": {Endpoints: []string{"token"}, Mode: OutageGarbage, Status: 500},
	} {
		if err := o.Check(known); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
