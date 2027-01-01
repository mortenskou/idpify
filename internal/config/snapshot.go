package config

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"time"
)

// SnapshotVersion is the snapshot format this server reads and writes.
const SnapshotVersion = 1

// Snapshot is a configuration's snapshot block: the format version, the
// snapshot's name and time, and its sessions (the sessions file's JSON)
// when they were included.
type Snapshot struct {
	Version   int             `json:"version"`
	Name      string          `json:"name"`
	CreatedAt time.Time       `json:"created_at"`
	Sessions  json.RawMessage `json:"sessions,omitempty"`
}

var reSnapshotName = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$`)

// CheckSnapshotName is the rule for a snapshot's name: 1 to 64 letters,
// digits, ".", "_" or "-", not starting with ".".
func CheckSnapshotName(name string) error {
	if !reSnapshotName.MatchString(name) {
		return fmt.Errorf("snapshot name %q must be 1 to 64 letters, digits, \".\", \"_\" or \"-\", not starting with \".\"", name)
	}
	return nil
}

// checkSnapshot checks the snapshot block and the users' consents.
func (c *Config) checkSnapshot() error {
	if s := c.Snapshot; s != nil {
		if s.Version != SnapshotVersion {
			return fmt.Errorf("snapshot.version %d is not supported: this server reads version %d", s.Version, SnapshotVersion)
		}
		if !reSnapshotName.MatchString(s.Name) {
			return fmt.Errorf("snapshot.name %q must be 1 to 64 letters, digits, \".\", \"_\" or \"-\", not starting with \".\"", s.Name)
		}
	}
	for _, u := range c.Users {
		for id := range u.Consents {
			if !slices.ContainsFunc(c.Clients, func(cl ClientSeed) bool { return cl.ClientID == id }) {
				return fmt.Errorf("user %q: consent for %q, which is not a client", u.Username, id)
			}
		}
	}
	return nil
}
