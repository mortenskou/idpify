package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// State snapshots: the current state saved under a name, in memory, and
// restored later (openspec change state-snapshots). A snapshot is a
// configuration document (the export with credentials, with a snapshot
// block), so it can be downloaded, uploaded and used as a configuration.

const (
	// maxSnapshots is how many snapshots are kept at most.
	maxSnapshots = 20
	// maxSnapshotSize is the largest snapshot document, saved or uploaded.
	maxSnapshotSize = 8 << 20
)

var (
	errSnapshotMissing  = errors.New("no snapshot with that name")
	errSnapshotTooMany  = fmt.Errorf("at most %d snapshots are kept: delete one first", maxSnapshots)
	errSnapshotTooLarge = fmt.Errorf("a snapshot is at most %d MiB", maxSnapshotSize>>20)
)

// savedSnapshot is one snapshot: its document and what the list shows.
type savedSnapshot struct {
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	Size      int       `json:"size"`
	Sessions  bool      `json:"sessions"`
	doc       []byte
}

// snapshotList is the snapshots by name. It is not a cache: reset and
// restore keep it, and only a restart loses it.
type snapshotList struct {
	mu sync.Mutex
	m  map[string]*savedSnapshot
}

// put keeps sn, replacing a snapshot of the same name.
func (l *snapshotList) put(sn *savedSnapshot) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string]*savedSnapshot{}
	}
	if _, ok := l.m[sn.Name]; !ok && len(l.m) >= maxSnapshots {
		return errSnapshotTooMany
	}
	l.m[sn.Name] = sn
	return nil
}

func (l *snapshotList) get(name string) (*savedSnapshot, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	sn, ok := l.m[name]
	return sn, ok
}

func (l *snapshotList) del(name string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.m[name]
	delete(l.m, name)
	return ok
}

// list returns the snapshots by name.
func (l *snapshotList) list() []savedSnapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]savedSnapshot, 0, len(l.m))
	for _, sn := range l.m {
		out = append(out, *sn)
	}
	slices.SortFunc(out, func(a, b savedSnapshot) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// saveSnapshot saves the current state under name, with the sessions,
// refresh tokens and opaque access tokens when sessions is set.
func (s *Server) saveSnapshot(name string, sessions bool) (*savedSnapshot, error) {
	if err := config.CheckSnapshotName(name); err != nil {
		return nil, badRequest{err}
	}
	doc, _, err := s.exportConfig(exportOptions{credentials: true, state: true, sessions: sessions, name: name})
	if err != nil {
		return nil, err
	}
	if len(doc) > maxSnapshotSize {
		return nil, badRequest{errSnapshotTooLarge}
	}
	sn := &savedSnapshot{Name: name, CreatedAt: s.now().UTC(), Size: len(doc), Sessions: sessions, doc: doc}
	if err := s.snapshots.put(sn); err != nil {
		return nil, conflict{err}
	}
	return sn, nil
}

// uploadSnapshot keeps doc under name once it checks out as a snapshot
// this server can restore.
func (s *Server) uploadSnapshot(name string, doc []byte) (*savedSnapshot, error) {
	if err := config.CheckSnapshotName(name); err != nil {
		return nil, badRequest{err}
	}
	if len(doc) > maxSnapshotSize {
		return nil, badRequest{errSnapshotTooLarge}
	}
	plan, err := s.snapshotPlan(doc)
	if err != nil {
		return nil, badRequest{err}
	}
	sn := &savedSnapshot{Name: name, CreatedAt: plan.cfg.Snapshot.CreatedAt, Size: len(doc), Sessions: len(plan.sessions) > 0, doc: doc}
	if sn.CreatedAt.IsZero() {
		sn.CreatedAt = s.now().UTC()
	}
	if err := s.snapshots.put(sn); err != nil {
		return nil, conflict{err}
	}
	return sn, nil
}

// restorePlan is a checked snapshot: the records, in a configuration made
// of this server's settings, and the sessions to load.
type restorePlan struct {
	cfg      *config.Config
	sessions []byte
}

// snapshotPlan checks doc as a snapshot and puts its records into this
// server's settings, so they are checked against those (the algorithms
// enabled here, the profile's faults); nothing changes yet. The snapshot's
// own settings are never used. The admin block stays this server's (it is
// authoritative), with the snapshot's user ID when the username is the
// same, so the admin's sessions in the snapshot stay the admin's.
func (s *Server) snapshotPlan(doc []byte) (*restorePlan, error) {
	snap, err := config.ParseSnapshot("snapshot", doc)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(s.cfg)
	if err != nil {
		return nil, err
	}
	var c config.Config
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	admin, err := s.managedUser()
	if err != nil {
		return nil, err
	}
	c.Admin.ID, c.Admin.Password, c.Admin.PasswordHash = admin.ID, "", admin.PasswordHash
	if snap.Admin.Username == c.Admin.Username && snap.Admin.ID != "" {
		c.Admin.ID = snap.Admin.ID
	}
	c.Users, c.Clients, c.ServiceProviders, c.Provisioning = snap.Users, snap.Clients, snap.ServiceProviders, snap.Provisioning
	c.Outages, c.RateLimits, c.Lockout = snap.Outages, snap.RateLimits, snap.Lockout
	c.Snapshot = &config.Snapshot{Version: config.SnapshotVersion, Name: snap.Snapshot.Name, CreatedAt: snap.Snapshot.CreatedAt}
	merged, err := config.Marshal(&c, nil)
	if err != nil {
		return nil, err
	}
	checked, err := config.ParseSnapshot("snapshot", merged)
	if err != nil {
		return nil, err
	}
	plan := &restorePlan{cfg: checked, sessions: snap.Snapshot.Sessions}
	if len(plan.sessions) > 0 {
		if err := checkSessionsData(plan.sessions); err != nil {
			return nil, fmt.Errorf("snapshot.sessions: %w", err)
		}
	}
	return plan, nil
}

// managedUser is the stored admin of the config file.
func (s *Server) managedUser() (*store.User, error) {
	for _, u := range s.store.Users() {
		if u.Managed {
			return u, nil
		}
	}
	return nil, errors.New("no admin user is stored")
}

// checkSessionsData decodes a sessions file without loading it, so a
// restore fails before anything changes.
func checkSessionsData(b []byte) error {
	var f struct {
		Version  int                                     `json:"version"`
		Sessions map[string]persistedItem[*Session]      `json:"sessions"`
		Refresh  map[string]persistedItem[*refreshGrant] `json:"refresh"`
		Access   map[string]persistedItem[*opaqueGrant]  `json:"access"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return err
	}
	if f.Version != sessionsFileVersion {
		return fmt.Errorf("version %d, want %d", f.Version, sessionsFileVersion)
	}
	return nil
}

// restoreSnapshot makes the snapshot named name the current state: the
// store's records are replaced (all or nothing), every cache is cleared
// as by reset, the snapshot's outages, rate limits and lockout settings
// are put in force and its sessions loaded. The signing keys, the
// settings, the test clock and the snapshots stay. Nobody is notified.
func (s *Server) restoreSnapshot(name string) error {
	sn, ok := s.snapshots.get(name)
	if !ok {
		return errSnapshotMissing
	}
	plan, err := s.snapshotPlan(sn.doc)
	if err != nil {
		return badRequest{err}
	}
	if err := s.store.Replace(func(st *store.Store) error { return s.seedFrom(st, plan.cfg) }); err != nil {
		return err
	}
	s.clearState()
	s.setOutages(plan.cfg.Outages)
	s.setRateLimits(plan.cfg.RateLimits)
	s.lockout.set(plan.cfg.Lockout)
	if len(plan.sessions) > 0 {
		// Checked by snapshotPlan; loading cannot fail now.
		if err := s.loadSessionsData(plan.sessions, true); err != nil {
			return err
		}
		s.endAtStart(false)
	}
	s.saveSessions()
	return nil
}

// setOutages makes outs the only outages in effect (a snapshot's).
func (s *Server) setOutages(outs []config.Outage) {
	s.clearOutages()
	for _, o := range outs {
		s.outages.add(o, false)
	}
}

// setRateLimits makes rls the only rate limits, with no requests counted.
func (s *Server) setRateLimits(rls []config.RateLimit) {
	s.clearRateLimits()
	for _, r := range rls {
		s.rates.add(r, false)
	}
}

// snapshotSessions is the sessions, refresh tokens and opaque access
// tokens as a sessions file.
func (s *Server) snapshotSessions() (json.RawMessage, error) {
	sess, err := s.sessions.marshal()
	if err != nil {
		return nil, err
	}
	ref, err := s.refresh.marshal()
	if err != nil {
		return nil, err
	}
	acc, err := s.opaque.marshal()
	if err != nil {
		return nil, err
	}
	return json.Marshal(sessionsFile{Version: sessionsFileVersion, Sessions: sess, Refresh: ref, Access: acc})
}

// loadSnapshotSessions loads the sessions of a snapshot file the server
// was started with, unless a persisted sessions file exists (it wins).
func (s *Server) loadSnapshotSessions(persisted bool) error {
	if s.cfg.Snapshot == nil || len(s.cfg.Snapshot.Sessions) == 0 || persisted {
		return nil
	}
	if err := s.loadSessionsData(s.cfg.Snapshot.Sessions, true); err != nil {
		return fmt.Errorf("snapshot.sessions: %w", err)
	}
	s.endAtStart(false)
	s.saveSessions()
	return nil
}

// badRequest and conflict mark errors the handlers answer with 400 and 409.
type badRequest struct{ error }
type conflict struct{ error }

func (e badRequest) Unwrap() error { return e.error }
func (e conflict) Unwrap() error   { return e.error }

// snapshotStatus is the HTTP status for a snapshot error.
func snapshotStatus(err error) int {
	var br badRequest
	var cf conflict
	switch {
	case errors.Is(err, errSnapshotMissing):
		return http.StatusNotFound
	case errors.As(err, &br):
		return http.StatusBadRequest
	case errors.As(err, &cf):
		return http.StatusConflict
	}
	return http.StatusInternalServerError
}

// snapshotError answers a test API request with err.
func (s *Server) snapshotError(w http.ResponseWriter, r *http.Request, err error) {
	st := snapshotStatus(err)
	if st == http.StatusInternalServerError {
		s.log.ErrorContext(r.Context(), "snapshot failed", "err", err)
		testAPIError(w, st, "the snapshot failed, nothing was changed; see the log")
		return
	}
	testAPIError(w, st, err.Error())
}

// handleTestSnapshotSave is POST /test/snapshots.
func (s *Server) handleTestSnapshotSave(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string `json:"name"`
		Sessions bool   `json:"sessions"`
	}
	if !decodeTestBody(w, r, &req, false) {
		return
	}
	sn, err := s.saveSnapshot(req.Name, req.Sessions)
	if err != nil {
		s.snapshotError(w, r, err)
		return
	}
	s.log.InfoContext(r.Context(), "snapshot saved", "name", sn.Name, "sessions", sn.Sessions)
	writeJSON(w, http.StatusCreated, sn)
}

// handleTestSnapshots is GET /test/snapshots.
func (s *Server) handleTestSnapshots(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"snapshots": s.snapshots.list()})
}

// handleTestSnapshotGet is GET /test/snapshots/{name}: the document.
func (s *Server) handleTestSnapshotGet(w http.ResponseWriter, r *http.Request) {
	sn, ok := s.snapshots.get(r.PathValue("name"))
	if !ok {
		s.snapshotError(w, r, errSnapshotMissing)
		return
	}
	writeSnapshot(w, sn)
}

// writeSnapshot sends a snapshot's document as a download.
func writeSnapshot(w http.ResponseWriter, sn *savedSnapshot) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Content-Disposition", `attachment; filename="`+sn.Name+`.json"`)
	h.Set("Cache-Control", "no-store")
	w.Write(sn.doc)
}

// handleTestSnapshotPut is PUT /test/snapshots/{name}: an upload.
func (s *Server) handleTestSnapshotPut(w http.ResponseWriter, r *http.Request) {
	doc, err := readSnapshotBody(w, r)
	if err != nil {
		s.snapshotError(w, r, badRequest{err})
		return
	}
	sn, err := s.uploadSnapshot(r.PathValue("name"), doc)
	if err != nil {
		s.snapshotError(w, r, err)
		return
	}
	s.log.InfoContext(r.Context(), "snapshot uploaded", "name", sn.Name)
	writeJSON(w, http.StatusCreated, sn)
}

// readSnapshotBody reads an uploaded snapshot (the middleware allows the
// upload paths maxSnapshotSize).
func readSnapshotBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSnapshotSize))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return nil, errSnapshotTooLarge
	}
	if err != nil {
		return nil, fmt.Errorf("reading the body: %w", err)
	}
	return b, nil
}

// handleTestSnapshotRestore is POST /test/snapshots/{name}/restore.
func (s *Server) handleTestSnapshotRestore(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := s.restoreSnapshot(name); err != nil {
		s.snapshotError(w, r, err)
		return
	}
	s.log.InfoContext(r.Context(), "snapshot restored", "name", name)
	w.WriteHeader(http.StatusNoContent)
}

// handleTestSnapshotDelete is DELETE /test/snapshots/{name}.
func (s *Server) handleTestSnapshotDelete(w http.ResponseWriter, r *http.Request) {
	if !s.snapshots.del(r.PathValue("name")) {
		s.snapshotError(w, r, errSnapshotMissing)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// largeUpload reports whether r is a snapshot upload or a user import,
// whose body may be up to maxSnapshotSize (maxImportSize, the same) plus a
// form's overhead.
func largeUpload(r *http.Request) bool {
	if r.Method == http.MethodPut {
		return strings.HasPrefix(r.URL.Path, "/test/snapshots/")
	}
	return r.Method == http.MethodPost && slices.Contains([]string{"/admin/snapshots/upload", "/test/users/import", "/admin/users/import"}, r.URL.Path)
}

// The admin section: the list, the save and upload forms, and per snapshot
// download, restore and delete.

// snapshotForm is what the snapshot pages show.
type snapshotForm struct {
	Snapshots []savedSnapshot
	Max       int
	Name      string
	Sessions  bool
}

func (s *Server) handleAdminSnapshots(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	f := &snapshotForm{Snapshots: s.snapshots.list(), Max: maxSnapshots}
	s.render(w, 200, "admin_snapshots", s.adminPage(r, sess, u, "snapshots", "Snapshots", f))
}

func (s *Server) handleAdminSnapshotForm(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	s.render(w, 200, "admin_snapshot", s.adminPage(r, sess, u, "snapshots", "Save snapshot", &snapshotForm{}))
}

func (s *Server) handleAdminSnapshotSave(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	f := &snapshotForm{Name: strings.TrimSpace(r.PostFormValue("name")), Sessions: r.PostFormValue("sessions") != ""}
	sn, err := s.saveSnapshot(f.Name, f.Sessions)
	if err != nil {
		s.adminSnapshotError(w, r, sess, u, "admin_snapshot", "Save snapshot", f, "The snapshot was not saved", err)
		return
	}
	s.log.InfoContext(r.Context(), "snapshot saved", "name", sn.Name, "sessions", sn.Sessions, "by", u.Username)
	redirectMsg(w, r, "/admin/snapshots", "snapshot-saved")
}

func (s *Server) handleAdminSnapshotUploadForm(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	s.render(w, 200, "admin_snapshot_upload", s.adminPage(r, sess, u, "snapshots", "Upload snapshot", &snapshotForm{}))
}

func (s *Server) handleAdminSnapshotUpload(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	f := &snapshotForm{Name: strings.TrimSpace(r.PostFormValue("name"))}
	doc, err := readSnapshotFile(r)
	if err == nil {
		var sn *savedSnapshot
		if sn, err = s.uploadSnapshot(f.Name, doc); err == nil {
			s.log.InfoContext(r.Context(), "snapshot uploaded", "name", sn.Name, "by", u.Username)
			redirectMsg(w, r, "/admin/snapshots", "snapshot-uploaded")
			return
		}
	}
	s.adminSnapshotError(w, r, sess, u, "admin_snapshot_upload", "Upload snapshot", f, "The snapshot was not uploaded", err)
}

// readSnapshotFile reads the upload form's file (the CSRF check parsed the
// form; the middleware limits the body).
func readSnapshotFile(r *http.Request) ([]byte, error) {
	file, _, err := r.FormFile("file")
	if err != nil {
		return nil, badRequest{errors.New("choose a snapshot file to upload")}
	}
	defer file.Close()
	doc, err := io.ReadAll(io.LimitReader(file, maxSnapshotSize+1))
	if err != nil {
		return nil, badRequest{fmt.Errorf("reading the file: %w", err)}
	}
	return doc, nil
}

// adminSnapshotError shows a form again with what went wrong.
func (s *Server) adminSnapshotError(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User, tmpl, title string, f *snapshotForm, what string, err error) {
	st := snapshotStatus(err)
	msg := what + ": " + err.Error() + "."
	if st == http.StatusInternalServerError {
		s.log.ErrorContext(r.Context(), "snapshot failed", "err", err)
		msg = what + ". Nothing was changed; the log has the reason."
	}
	p := s.adminPage(r, sess, u, "snapshots", title, f)
	p.Error, p.Flash = msg, ""
	s.render(w, st, tmpl, p)
}

func (s *Server) handleAdminSnapshotDownload(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	sn, ok := s.snapshots.get(r.PathValue("name"))
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "No such snapshot", "It may have been deleted. The Snapshots page lists the ones kept.")
		return
	}
	writeSnapshot(w, sn)
}

func (s *Server) handleAdminSnapshotRestore(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	name := r.PathValue("name")
	if err := s.restoreSnapshot(name); err != nil {
		if snapshotStatus(err) == http.StatusInternalServerError {
			s.log.ErrorContext(r.Context(), "snapshot restore failed", "name", name, "err", err)
			s.renderError(w, r, http.StatusInternalServerError, "The snapshot was not restored", "Nothing was changed; the log has the reason.")
			return
		}
		s.renderError(w, r, snapshotStatus(err), "The snapshot was not restored", err.Error()+".")
		return
	}
	s.log.InfoContext(r.Context(), "snapshot restored", "name", name, "by", u.Username)
	redirectMsg(w, r, "/admin/snapshots", "snapshot-restored")
}

func (s *Server) handleAdminSnapshotDelete(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	// A snapshot already gone is not an error.
	s.snapshots.del(r.PathValue("name"))
	redirectMsg(w, r, "/admin/snapshots", "snapshot-deleted")
}
