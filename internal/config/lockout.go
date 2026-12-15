package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
)

// Lockout bounds.
const (
	MaxLockoutAttempts = 100
	MinLockout         = time.Second
	MaxLockout         = 24 * time.Hour
)

// Lockout locks an account for Duration after Attempts wrong passwords in a
// row, so apps can be tested against a provider's lockout answer. Without
// it no account is ever locked.
type Lockout struct {
	Attempts int      `json:"attempts"`
	Duration Duration `json:"duration"`
	// MaxDuration, when set, makes each lockout after the first twice as
	// long as the one before, up to it.
	MaxDuration Duration `json:"max_duration"`
}

// UnmarshalJSON decodes the block strictly, naming an unknown member.
func (l *Lockout) UnmarshalJSON(b []byte) error {
	type plain Lockout
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var v plain
	if err := d.Decode(&v); err != nil {
		return fmt.Errorf("lockout: %w (members: attempts, duration and max_duration)", err)
	}
	*l = Lockout(v)
	return nil
}

func (c *Config) checkLockout() error {
	if c.Lockout == nil {
		return nil
	}
	return c.Lockout.Check()
}

// Check checks the settings, as the configuration file's lockout block and
// the test API's PUT /test/lockout give them.
func (l *Lockout) Check() error {
	if l.Attempts < 1 || l.Attempts > MaxLockoutAttempts {
		return fmt.Errorf("lockout: attempts must be from 1 to %d, got %d", MaxLockoutAttempts, l.Attempts)
	}
	if d := l.Duration.Duration; d < MinLockout || d > MaxLockout {
		return fmt.Errorf("lockout: duration must be from %s to %s, such as \"1m\", got %q", MinLockout, MaxLockout, d.String())
	}
	if m := l.MaxDuration.Duration; m != 0 && (m < l.Duration.Duration || m > MaxLockout) {
		return fmt.Errorf("lockout: max_duration must be from duration (%s) to %s, got %q", l.Duration.Duration, MaxLockout, m.String())
	}
	return nil
}
