package config

// ProfileGitHub is the GitHub profile's emulate.profile value.
const ProfileGitHub = "github"

// GitHubSettings are the GitHub profile's settings: whether OAuth tokens
// expire (8 hours, with refresh tokens), GitHub's default for new OAuth
// apps; unset means true.
type GitHubSettings struct {
	ExpiringTokens *bool `json:"expiring_tokens"`
}

// Expiring reports whether tokens expire and come with refresh tokens.
func (g *GitHubSettings) Expiring() bool { return g.ExpiringTokens == nil || *g.ExpiringTokens }

// GitHub is the GitHub profile's settings, or nil when the GitHub profile
// is not chosen.
func (c *Config) GitHub() *GitHubSettings {
	if c.Profile() != ProfileGitHub {
		return nil
	}
	return &c.Emulate.GitHub
}
