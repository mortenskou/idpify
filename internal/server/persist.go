package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// sessionsFileVersion is the format of the sessions file. Adding fields is
// safe (unknown ones are ignored); anything else needs a new version.
const sessionsFileVersion = 1

type sessionsFile struct {
	Version  int             `json:"version"`
	Sessions json.RawMessage `json:"sessions"`
	Refresh  json.RawMessage `json:"refresh"`
	// Access holds opaque access tokens, under a profile that issues them
	// (persistsOpaque); absent otherwise.
	Access json.RawMessage `json:"access,omitempty"`
}

// loadSessions reads the sessions file into the session and refresh token
// caches and from then on saves it on every change to them. A missing file
// is an empty one; a damaged one stops the start and is left alone.
func (s *Server) loadSessions(path string) error {
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fmt.Errorf("sessions file %s: %w", path, err)
	default:
		if err := s.loadSessionsData(b, s.persistsOpaque()); err != nil {
			return fmt.Errorf("sessions file %s: %v; delete it to start without sessions", path, err)
		}
	}
	s.endAtStart(true)
	s.sessionsPath = path
	s.sessions.onChange = s.saveSessions
	s.refresh.onChange = s.saveSessions
	if s.persistsOpaque() {
		s.opaque.onChange = s.saveSessions
	}
	// Writing now drops what expired while the server was stopped.
	s.saveSessions()
	return nil
}

// loadSessionsData puts a sessions file's sessions and refresh tokens into
// their caches, and its opaque access tokens when opaque is set.
func (s *Server) loadSessionsData(b []byte, opaque bool) error {
	var f sessionsFile
	err := json.Unmarshal(b, &f)
	if err == nil && f.Version != sessionsFileVersion {
		err = fmt.Errorf("version %d, want %d", f.Version, sessionsFileVersion)
	}
	if err == nil && f.Sessions != nil {
		err = s.sessions.load(f.Sessions)
	}
	if err == nil && f.Refresh != nil {
		err = s.refresh.load(f.Refresh)
	}
	if err == nil && f.Access != nil && opaque {
		err = s.opaque.load(f.Access)
	}
	return err
}

// endAtStart applies the start rules to loaded sessions and tokens. With
// earlierRule, what was issued before its user was created goes too; a
// snapshot's sessions are loaded without it, as they belong with the
// snapshot's own records.
func (s *Server) endAtStart(earlierRule bool) {
	// A missing or disabled user's sessions end, as when an administrator
	// disables or deletes the user, but without notifying anyone: the
	// apps may not be running yet (the final save below writes it). So
	// does everything issued before its user was created: it belonged to
	// an earlier user under the same ID (a configured one, seeded again).
	gone := func(id string) bool { u, err := s.store.User(id); return err != nil || u.Disabled }
	earlier := func(id string, t time.Time) bool {
		u, err := s.store.User(id)
		return earlierRule && err == nil && !t.IsZero() && t.Before(u.CreatedAt)
	}
	var ended, refresh, opaque []string
	s.sessions.each(func(k string, x *Session) {
		if gone(x.UserID) || earlier(x.UserID, x.Created) {
			ended = append(ended, k)
		}
	})
	s.refresh.each(func(k string, g *refreshGrant) {
		if g.UserID != "" && earlier(g.UserID, g.Issued) {
			refresh = append(refresh, k)
		}
	})
	s.opaque.each(func(k string, g *opaqueGrant) {
		if g.UserID != "" && earlier(g.UserID, g.IssuedAt) {
			opaque = append(opaque, k)
		}
	})
	for _, k := range ended {
		s.sessions.del(k)
	}
	for _, k := range refresh {
		s.refresh.del(k)
	}
	for _, k := range opaque {
		s.opaque.del(k)
	}
	// A user removed while the server was stopped keeps no tokens, nor
	// does a disabled one, also once enabled again, unless the profile
	// keeps a disabled user's refresh tokens.
	s.endUserTokens(gone, func(id string) bool {
		u, err := s.store.User(id)
		return err != nil || (u.Disabled && !s.prof.reenableKeepsRefresh)
	})
}

// saveSessions writes the sessions file, when sessions are persisted. A
// failed write is logged: the state in memory is right, and the next save
// brings the file up to date.
func (s *Server) saveSessions() {
	if s.sessionsPath == "" {
		return
	}
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	if err := s.writeSessions(); err != nil {
		s.log.Error("saving sessions", "file", s.sessionsPath, "err", err)
	}
}

func (s *Server) writeSessions() error {
	sess, err := s.sessions.marshal()
	if err != nil {
		return err
	}
	ref, err := s.refresh.marshal()
	if err != nil {
		return err
	}
	file := sessionsFile{Version: sessionsFileVersion, Sessions: sess, Refresh: ref}
	if s.persistsOpaque() {
		if file.Access, err = s.opaque.marshal(); err != nil {
			return err
		}
	}
	b, err := json.Marshal(file)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.sessionsPath), 0o700); err != nil {
		return err
	}
	tmp := s.sessionsPath + ".tmp"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, s.sessionsPath)
}

// persistsOpaque reports whether opaque access tokens are saved with the
// sessions: under a profile that issues any (opaqueAccess, or an
// accessToken hook such as Auth0's).
func (s *Server) persistsOpaque() bool {
	return s.prof.opaqueAccess || s.prof.accessToken != nil
}
