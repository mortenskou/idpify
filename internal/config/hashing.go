package config

import "fmt"

// The PBKDF2 iterations password_hashing.iterations accepts, and the
// default (the store's).
const (
	MinHashIterations     = 1000
	MaxHashIterations     = 10_000_000
	DefaultHashIterations = 210_000
)

// PasswordHashing is the password_hashing block.
type PasswordHashing struct {
	Iterations int `json:"iterations"`
}

func (c *Config) checkPasswordHashing() error {
	if h := c.PasswordHashing; h != nil && (h.Iterations < MinHashIterations || h.Iterations > MaxHashIterations) {
		return fmt.Errorf("password_hashing.iterations %d must be from %d to %d (the default is %d)", h.Iterations, MinHashIterations, MaxHashIterations, DefaultHashIterations)
	}
	return nil
}

// HashIterations is the configured PBKDF2 cost, 0 for the default.
func (c *Config) HashIterations() int {
	if c.PasswordHashing == nil {
		return 0
	}
	return c.PasswordHashing.Iterations
}

// HashCostLowered reports whether the cost is set below the default.
func (c *Config) HashCostLowered() bool {
	n := c.HashIterations()
	return n != 0 && n < DefaultHashIterations
}
