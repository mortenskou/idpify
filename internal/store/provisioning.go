package store

import (
	"errors"
	"sort"
	"strings"
	"time"
)

// ProvisioningTarget is an app's SCIM 2.0 server that IdPify pushes users
// and groups to.
type ProvisioningTarget struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	// Disabled switches the target off: it receives nothing, and keeps
	// its records.
	Disabled        bool     `json:"disabled,omitempty"`
	BaseURL         string   `json:"base_url"`
	Token           string   `json:"token,omitempty"`
	ScopeGroups     []string `json:"scope_groups,omitempty"`
	ProvisionGroups bool     `json:"provision_groups,omitempty"`
	// Deprovision is "disable" or "delete"; PatchStyle "standard" or
	// "entra"; Fault "", "wrong_token" or "no_token".
	Deprovision string `json:"deprovision,omitempty"`
	PatchStyle  string `json:"patch_style,omitempty"`
	// ExternalID is "mail_nickname" (also when empty) or "object_id".
	ExternalID string `json:"external_id,omitempty"`
	Fault      string `json:"fault,omitempty"`
	// CycleInterval schedules full syncs ("40m"); empty for none.
	CycleInterval string    `json:"cycle_interval,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

// Provisioned is what IdPify provisioned to one target: per IdPify user ID
// the app-side ID and the values last sent, and per group name the
// app-side group ID and its members.
type Provisioned struct {
	Users  map[string]*ProvisionedUser  `json:"users"`
	Groups map[string]*ProvisionedGroup `json:"groups"`
}

// ProvisionedUser is one user as the app has it: its app-side ID and the
// mapped values last sent, by SCIM attribute path.
type ProvisionedUser struct {
	ID   string         `json:"id"`
	Sent map[string]any `json:"sent,omitempty"`
}

// ProvisionedGroup is one group as the app has it: its app-side ID and
// its members, IdPify user ID to app-side user ID.
type ProvisionedGroup struct {
	ID      string            `json:"id"`
	Members map[string]string `json:"members,omitempty"`
}

// ---- Targets ----

func (s *Store) Target(id string) (*ProvisioningTarget, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.d.Targets[id]
	if !ok {
		return nil, ErrNotFound
	}
	return clone(t), nil
}

// Targets returns every target, sorted by ID.
func (s *Store) Targets() []*ProvisioningTarget {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*ProvisioningTarget, 0, len(s.d.Targets))
	for _, t := range s.d.Targets {
		out = append(out, clone(t))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// PutTarget creates or replaces a target. When create is true an existing
// ID is an error; otherwise a missing one is. The records of what was
// provisioned to it are kept.
func (s *Store) PutTarget(t *ProvisioningTarget, create bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(t.ID) == "" {
		return errors.New("target ID is required")
	}
	old, exists := s.d.Targets[t.ID]
	if create && exists {
		return ErrExists
	}
	if !create && !exists {
		return ErrNotFound
	}
	t, err := copyIn(t)
	if err != nil {
		return err
	}
	if exists {
		t.CreatedAt = old.CreatedAt
	} else {
		t.CreatedAt = time.Now().UTC()
	}
	undo := restore(s.d.Targets, t.ID)
	s.d.Targets[t.ID] = t
	return s.commitLocked(undo)
}

// DeleteTarget removes a target and, in the same write, its records.
func (s *Store) DeleteTarget(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.d.Targets[id]; !ok {
		return ErrNotFound
	}
	undoT, undoP := restore(s.d.Targets, id), restore(s.d.Provisioned, id)
	delete(s.d.Targets, id)
	delete(s.d.Provisioned, id)
	return s.commitLocked(func() { undoT(); undoP() })
}

// ---- Records ----

// Provisioned returns a copy of the target's records, with non-nil maps.
func (s *Store) Provisioned(target string) *Provisioned {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var p *Provisioned
	if old := s.d.Provisioned[target]; old != nil {
		p = clone(old)
	} else {
		p = &Provisioned{}
	}
	if p.Users == nil {
		p.Users = map[string]*ProvisionedUser{}
	}
	if p.Groups == nil {
		p.Groups = map[string]*ProvisionedGroup{}
	}
	return p
}

// changeProvisionedLocked applies fn to a copy of the target's records and
// commits it; the target must exist.
func (s *Store) changeProvisionedLocked(target string, fn func(p *Provisioned)) error {
	if _, ok := s.d.Targets[target]; !ok {
		return ErrNotFound
	}
	p := &Provisioned{}
	if old := s.d.Provisioned[target]; old != nil {
		p = clone(old)
	}
	if p.Users == nil {
		p.Users = map[string]*ProvisionedUser{}
	}
	if p.Groups == nil {
		p.Groups = map[string]*ProvisionedGroup{}
	}
	fn(p)
	p, err := copyIn(p)
	if err != nil {
		return err
	}
	undo := restore(s.d.Provisioned, target)
	s.d.Provisioned[target] = p
	return s.commitLocked(undo)
}

// SetProvisionedUser records what the target holds for an IdPify user;
// nil forgets it.
func (s *Store) SetProvisionedUser(target, userID string, rec *ProvisionedUser) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, undoP, err := s.recordsLocked(target)
	if err != nil {
		return err
	}
	return changeEntryLocked(s, p.Users, userID, rec, undoP)
}

// SetProvisionedGroup records what the target holds for a group; nil
// forgets it.
func (s *Store) SetProvisionedGroup(target, name string, rec *ProvisionedGroup) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, undoP, err := s.recordsLocked(target)
	if err != nil {
		return err
	}
	return changeEntryLocked(s, p.Groups, name, rec, undoP)
}

// recordsLocked returns the target's live records, with non-nil maps,
// creating them when the target has none; undo takes a created record
// away again. The target must exist.
func (s *Store) recordsLocked(target string) (p *Provisioned, undo func(), err error) {
	if _, ok := s.d.Targets[target]; !ok {
		return nil, nil, ErrNotFound
	}
	undo = func() {}
	p = s.d.Provisioned[target]
	if p == nil {
		p = &Provisioned{}
		s.d.Provisioned[target] = p
		undo = func() { delete(s.d.Provisioned, target) }
	}
	if p.Users == nil {
		p.Users = map[string]*ProvisionedUser{}
	}
	if p.Groups == nil {
		p.Groups = map[string]*ProvisionedGroup{}
	}
	return p, undo, nil
}

// changeEntryLocked sets (or, for nil, deletes) one record in place and
// commits; only that record is copied, so a change costs the same however
// many records the target has. A failed commit puts the old record back.
func changeEntryLocked[T any](s *Store, m map[string]*T, key string, rec *T, undoP func()) error {
	var in *T
	if rec != nil {
		var err error
		if in, err = copyIn(rec); err != nil {
			undoP()
			return err
		}
	}
	undo := restore(m, key)
	if in == nil {
		delete(m, key)
	} else {
		m[key] = in
	}
	return s.commitLocked(func() { undo(); undoP() })
}

// ForgetProvisioned forgets every record of the target.
func (s *Store) ForgetProvisioned(target string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.changeProvisionedLocked(target, func(p *Provisioned) {
		clear(p.Users)
		clear(p.Groups)
	})
}
