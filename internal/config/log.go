package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// LogLevels and LogFormats are the accepted values of log.level and
// log.format, and of the flags and environment variables that override
// them.
var (
	LogLevels  = []string{"debug", "info", "warn", "error"}
	LogFormats = []string{"text", "json"}
)

// CheckLogValue refuses a log level or format v that is not in accepted,
// naming the setting, flag or variable name; "" is accepted (not set).
func CheckLogValue(name, v string, accepted []string) error {
	if v == "" || slices.Contains(accepted, v) {
		return nil
	}
	return fmt.Errorf("%s %q is not one of: %s", name, v, strings.Join(accepted, ", "))
}

// checkLog checks the log block.
func (c *Config) checkLog() error {
	return errors.Join(CheckLogValue("log.level", c.Log.Level, LogLevels), CheckLogValue("log.format", c.Log.Format, LogFormats))
}
