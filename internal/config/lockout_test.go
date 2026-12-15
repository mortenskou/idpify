package config

import (
	"testing"
	"time"
)

func lockoutConfig(block string) string {
	return `{` + minimalAdmin + `, "lockout": ` + block + `}`
}

// Spec: sign-in / Lockout from the configuration file
func TestLockoutConfig(t *testing.T) {
	t.Parallel()
	c, err := Load(writeConfig(t, lockoutConfig(`{"attempts": 5, "duration": "15m"}`)))
	if err != nil {
		t.Fatal(err)
	}
	if c.Lockout == nil || c.Lockout.Attempts != 5 || c.Lockout.Duration.Duration != 15*time.Minute {
		t.Fatalf("lockout %+v", c.Lockout)
	}
	c, err = Load(writeConfig(t, `{`+minimalAdmin+`}`))
	if err != nil || c.Lockout != nil {
		t.Fatalf("without lockout: %v %+v", err, c.Lockout)
	}
}

// Spec: sign-in / Invalid lockout settings
func TestLockoutConfigInvalid(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		block string
		parts []string
	}{
		"attempts 0":       {`{"attempts": 0, "duration": "1m"}`, []string{"lockout:", "attempts"}},
		"attempts 101":     {`{"attempts": 101, "duration": "1m"}`, []string{"lockout:", "attempts"}},
		"duration short":   {`{"attempts": 3, "duration": "500ms"}`, []string{"lockout:", "duration"}},
		"duration long":    {`{"attempts": 3, "duration": "25h"}`, []string{"lockout:", "duration"}},
		"duration missing": {`{"attempts": 3}`, []string{"lockout:", "duration"}},
		"unknown member":   {`{"attempts": 3, "duration": "1m", "per_ip": true}`, []string{"lockout:", "per_ip"}},
	} {
		wantLoadErr(t, name, lockoutConfig(c.block), c.parts...)
	}
}

// Spec: sign-in / Invalid max_duration
func TestLockoutConfigMaxDuration(t *testing.T) {
	t.Parallel()
	c, err := Load(writeConfig(t, lockoutConfig(`{"attempts": 5, "duration": "1m", "max_duration": "1h"}`)))
	if err != nil || c.Lockout.MaxDuration.Duration != time.Hour {
		t.Fatalf("max_duration: %v %+v", err, c.Lockout)
	}
	wantLoadErr(t, "shorter than duration", lockoutConfig(`{"attempts": 3, "duration": "5m", "max_duration": "1m"}`), "lockout:", "max_duration")
	wantLoadErr(t, "too long", lockoutConfig(`{"attempts": 3, "duration": "5m", "max_duration": "48h"}`), "lockout:", "max_duration")
}
