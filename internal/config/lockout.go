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
}

// UnmarshalJSON decodes the block strictly, naming an unknown member.
func (l *Lockout) UnmarshalJSON(b []byte) error {
	type plain Lockout
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var v plain
	if err := d.Decode(&v); err != nil {
		return fmt.Errorf("lockout: %w (members: attempts and duration)", err)
	}
	*l = Lockout(v)
	return nil
}

func (c *Config) checkLockout() error {
	l := c.Lockout
	if l == nil {
		return nil
	}
	if l.Attempts < 1 || l.Attempts > MaxLockoutAttempts {
		return fmt.Errorf("lockout: attempts must be from 1 to %d, got %d", MaxLockoutAttempts, l.Attempts)
	}
	if d := l.Duration.Duration; d < MinLockout || d > MaxLockout {
		return fmt.Errorf("lockout: duration must be from %s to %s, such as \"1m\", got %q", MinLockout, MaxLockout, d.String())
	}
	return nil
}
