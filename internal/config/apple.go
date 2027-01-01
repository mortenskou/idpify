package config

import (
	"fmt"
	"regexp"
)

// ProfileApple is the Sign in with Apple profile's emulate.profile value.
const ProfileApple = "apple"

// AppleSettings are the Apple profile's settings: the team ID (required
// with the profile; client secrets name it as iss and subjects derive from
// it), the issuer mode, and the real_user_status the first authorization's
// ID token carries (nil: none, as Apple gives web apps).
type AppleSettings struct {
	TeamID         string `json:"team_id"`
	Issuer         string `json:"issuer"`
	RealUserStatus *int   `json:"real_user_status"`
}

// Apple is the Apple profile's settings, or nil when the Apple profile is
// not chosen.
func (c *Config) Apple() *AppleSettings {
	if c.Profile() != ProfileApple {
		return nil
	}
	return &c.Emulate.Apple
}

// appleTeamPattern is an Apple Developer team ID: ten upper-case letters
// or digits.
var appleTeamPattern = regexp.MustCompile(`^[A-Z0-9]{10}$`)

// checkApple validates the Apple settings and fills in the issuer mode.
func (c *Config) checkApple() error {
	a := &c.Emulate.Apple
	if err := checkIssuerMode("emulate.apple.issuer", &a.Issuer); err != nil {
		return err
	}
	if a.TeamID != "" && !appleTeamPattern.MatchString(a.TeamID) {
		return fmt.Errorf("emulate.apple.team_id %q must be the ten upper-case letters or digits of an Apple Developer team ID, such as TEAM123456", a.TeamID)
	}
	if c.Emulate.Profile == ProfileApple && a.TeamID == "" {
		return fmt.Errorf(`emulate.apple.team_id is required with emulate.profile "apple"`)
	}
	if v := a.RealUserStatus; v != nil && (*v < 0 || *v > 2) {
		return fmt.Errorf("emulate.apple.real_user_status %d must be 0 (unsupported), 1 (unknown) or 2 (likely real)", *v)
	}
	return nil
}
