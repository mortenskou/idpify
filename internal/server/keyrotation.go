package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

// Signing keys. The server holds an immutable snapshot of the current key
// and, after a rotation and until retirement, the previous one. Each request
// loads one snapshot, so it never mixes keys while a rotation happens;
// rotations and retirements are serialised by keyMu.

// signingKey is one RSA key with its self-signed certificate.
type signingKey struct {
	key     *rsa.PrivateKey
	certDER []byte
	signer  *jose.Signer
}

// keySnapshot is the published keys: the RS256 keys, which SAML also signs
// with (previous newest first, none without a rotation), and the keys of
// the other enabled algorithms.
type keySnapshot struct {
	current  *signingKey
	previous []*signingKey
	others   map[string]jose.Pair
	set      jose.KeySet
	// rotated is when the current keys were made by a rotation, or the
	// start when there was none (or it is not stored): the schedule's base.
	rotated time.Time
	// replaced gives, per previous key index (0 the newest), when the
	// rotation that replaced it happened; the algorithms rotate together.
	replaced []time.Time
}

// replacedAt is when previous key i was replaced; rotated when that is
// not known (a rotation record from before several previous keys).
func (ks *keySnapshot) replacedAt(i int) time.Time {
	if i < len(ks.replaced) {
		return ks.replaced[i]
	}
	return ks.rotated
}

// depth is the number of previous keys of the algorithm with the most.
func (ks *keySnapshot) depth() int {
	n := len(ks.previous)
	for _, p := range ks.others {
		n = max(n, len(p.Previous))
	}
	return n
}

// hasPrevious reports whether any algorithm publishes a previous key.
func (ks *keySnapshot) hasPrevious() bool {
	if len(ks.previous) > 0 {
		return true
	}
	for _, p := range ks.others {
		if len(p.Previous) > 0 {
			return true
		}
	}
	return false
}

func newSigningKey(key *rsa.PrivateKey, certDER []byte) (*signingKey, error) {
	signer, err := jose.NewSigner(key)
	if err != nil {
		return nil, err
	}
	return &signingKey{key: key, certDER: certDER, signer: signer}, nil
}

func newKeySnapshot(current *signingKey, previous []*signingKey, others map[string]jose.Pair) *keySnapshot {
	ks := &keySnapshot{current: current, previous: previous, others: others, set: jose.KeySet{Current: current.signer, Others: others}}
	for _, p := range previous {
		ks.set.Previous = append(ks.set.Previous, p.signer)
	}
	return ks
}

// keys returns the current key snapshot.
func (s *Server) keys() *keySnapshot { return s.keySnap.Load() }

// certificates returns the published certificates, current first, then
// the previous ones newest first.
func (ks *keySnapshot) certificates() [][]byte {
	out := [][]byte{ks.current.certDER}
	for _, p := range ks.previous {
		out = append(out, p.certDER)
	}
	return out
}

// keepPrevious puts cur in front of prev and keeps at most n keys.
func keepPrevious[K any](cur K, prev []K, n int) []K {
	out := append([]K{cur}, prev...)
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// rotateKeys gives every enabled algorithm a new signing key and keeps its
// current one as the previous key, dropping any older one. Nothing changes,
// for any algorithm, if saving fails.
func (s *Server) rotateKeys() (*keySnapshot, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	return s.rotateLocked()
}

// rotateLocked is rotateKeys with keyMu held.
func (s *Server) rotateLocked() (*keySnapshot, error) {
	old := s.keys()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	der, err := selfSignedCert(key, s.keyCN)
	if err != nil {
		return nil, err
	}
	next, err := newSigningKey(key, der)
	if err != nil {
		return nil, err
	}
	others := map[string]jose.Pair{}
	for alg, p := range old.others {
		cur, err := generateAlgKey(alg)
		if err != nil {
			return nil, err
		}
		others[alg] = jose.Pair{Current: cur, Previous: keepPrevious(p.Current, p.Previous, s.previousKeys())}
	}
	snap := newKeySnapshot(next, keepPrevious(old.current, old.previous, s.previousKeys()), others)
	snap.rotated = s.now()
	var times []time.Time
	for i := range old.depth() {
		times = append(times, old.replacedAt(i))
	}
	snap.replaced = keepPrevious(snap.rotated, times, s.previousKeys())
	if err := s.saveKeys(snap); err != nil {
		return nil, err
	}
	s.keySnap.Store(snap)
	s.log.Info("signing keys rotated", "keys", keyIDs(snap)["keys"])
	return snap, nil
}

// retireKey stops publishing the previous keys of every algorithm that has
// any. The algorithms need not agree: after a restart a configured RS256
// key has lost its rotation while generated keys of other algorithms kept
// theirs. Only when no algorithm has a previous key does nothing change.
func (s *Server) retireKey() (*keySnapshot, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	return s.retireLocked(0)
}

// retireLocked is retireKey with keyMu held, keeping the newest keep
// previous keys of each algorithm (0 for none).
func (s *Server) retireLocked(keep int) (*keySnapshot, error) {
	old := s.keys()
	var retired []string
	for _, p := range old.previous[min(keep, len(old.previous)):] {
		retired = append(retired, p.signer.KID)
	}
	others := map[string]jose.Pair{}
	for alg, p := range old.others {
		n := min(keep, len(p.Previous))
		for _, k := range p.Previous[n:] {
			retired = append(retired, k.KID)
		}
		others[alg] = jose.Pair{Current: p.Current, Previous: p.Previous[:n:n]}
	}
	if len(retired) == 0 {
		return old, nil
	}
	snap := newKeySnapshot(old.current, old.previous[:min(keep, len(old.previous)):min(keep, len(old.previous))], others)
	snap.rotated = old.rotated
	snap.replaced = old.replaced[:min(keep, len(old.replaced)):min(keep, len(old.replaced))]
	if err := s.saveKeys(snap); err != nil {
		return nil, err
	}
	s.keySnap.Store(snap)
	s.log.Info("previous signing keys retired", "kids", retired)
	return snap, nil
}

// Key files in the data directory. The current key keeps the names it always
// had; the previous ones, after a rotation, have their own pairs: the newest
// these names, older ones with _2, _3 and on (prevName).
const (
	keyFile      = "signing_key.pem"
	certFile     = "signing_cert.pem"
	prevKeyFile  = "signing_key_previous.pem"
	prevCertFile = "signing_cert_previous.pem"
	// rotationFile holds the time of the last rotation, for the schedule.
	rotationFile = "signing_rotation.json"
)

// saveKeys writes the key files for snap: the RS256 pair when generated
// keys live in the data directory (s.keyDir), and each other algorithm's
// keys when they are generated and on disk (s.algDir, not configured);
// configured and in-memory keys are not saved. Every file is replaced
// through a temporary file. If any step fails, the files changed so far
// are put back, so a failure changes nothing, for any algorithm.
func (s *Server) saveKeys(snap *keySnapshot) error {
	type change struct {
		name string
		data []byte // nil: remove the file
		mode os.FileMode
	}
	var changes []change
	if s.keyDir != "" {
		// The previous pairs first, oldest first: a crash before the
		// current pair is written leaves previous == current, which
		// startup ignores. Indexes past the list are removed.
		for i := config.MaxPreviousKeys - 1; i >= 0; i-- {
			if i >= len(snap.previous) {
				changes = append(changes, change{prevName(prevKeyFile, i), nil, 0}, change{prevName(prevCertFile, i), nil, 0})
				continue
			}
			pk, err := keyPEM(snap.previous[i].key)
			if err != nil {
				return err
			}
			changes = append(changes, change{prevName(prevKeyFile, i), pk, 0o600}, change{prevName(prevCertFile, i), certPEM(snap.previous[i].certDER), 0o644})
		}
		if len(snap.previous) > 0 {
			ck, err := keyPEM(snap.current.key)
			if err != nil {
				return err
			}
			changes = append(changes, change{keyFile, ck, 0o600}, change{certFile, certPEM(snap.current.certDER), 0o644})
		}
		if !snap.rotated.IsZero() {
			rec := rotationRecord{Rotated: snap.rotated.UTC()}
			for _, t := range snap.replaced {
				rec.Replaced = append(rec.Replaced, t.UTC())
			}
			b, err := json.Marshal(rec)
			if err != nil {
				return err
			}
			changes = append(changes, change{rotationFile, append(b, '\n'), 0o644})
		}
	}
	for _, alg := range jose.Algs {
		p, ok := snap.others[alg]
		if !ok || s.algDir == "" || s.algConfigured[alg] {
			continue
		}
		for i := config.MaxPreviousKeys - 1; i >= 0; i-- {
			if i >= len(p.Previous) {
				changes = append(changes, change{algPrevKeyFile(alg, i), nil, 0})
				continue
			}
			pk, err := algKeyPEM(p.Previous[i])
			if err != nil {
				return err
			}
			changes = append(changes, change{algPrevKeyFile(alg, i), pk, 0o600})
		}
		if len(p.Previous) == 0 {
			continue
		}
		ck, err := algKeyPEM(p.Current)
		if err != nil {
			return err
		}
		changes = append(changes, change{algKeyFile(alg), ck, 0o600})
	}
	dir := s.keyDir
	if dir == "" {
		dir = s.algDir
	}

	type saved struct {
		path string
		data []byte // nil: did not exist
		mode os.FileMode
	}
	var done []saved
	undo := func() {
		for i := len(done) - 1; i >= 0; i-- {
			d := done[i]
			if d.data == nil {
				os.Remove(d.path)
			} else {
				writeFileAtomic(d.path, d.data, d.mode)
			}
		}
	}
	for _, c := range changes {
		path := filepath.Join(dir, c.name)
		old := saved{path: path}
		if b, err := os.ReadFile(path); err == nil {
			old.data, old.mode = b, 0o644
			if fi, err := os.Stat(path); err == nil {
				old.mode = fi.Mode().Perm()
			}
		} else if !os.IsNotExist(err) {
			undo()
			return err
		}
		var err error
		if c.data == nil {
			if err = os.Remove(path); os.IsNotExist(err) {
				err = nil
			}
		} else {
			err = writeFileAtomic(path, c.data, c.mode)
		}
		if err != nil {
			undo()
			return fmt.Errorf("saving %s: %w", c.name, err)
		}
		done = append(done, old)
	}
	return nil
}

// writeFileAtomic replaces path with data through a temporary file in the
// same directory.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(data)
	cerr := f.Close()
	if err := errors.Join(werr, cerr, os.Chmod(tmp, mode)); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func keyPEM(key *rsa.PrivateKey) ([]byte, error) {
	b, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}), nil
}

func certPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// loadPreviousKeys reads the previous RS256 keys from dir, newest first,
// until a key file is missing, keeping at most keep; cut reports that more
// were stored.
func loadPreviousKeys(dir, commonName string, current *rsa.PrivateKey, keep int) (out []*signingKey, cut bool, err error) {
	for i := range config.MaxPreviousKeys {
		k, found, err := loadPreviousKey(dir, commonName, current, i)
		if err != nil {
			return nil, false, err
		}
		if !found {
			break
		}
		if k == nil {
			continue
		}
		if len(out) == keep {
			return out, true, nil
		}
		out = append(out, k)
	}
	return out, false, nil
}

// loadPreviousKey reads previous key i (0 the newest) and its certificate
// from dir; found is false without its key file. A key that cannot be used
// stops startup and is left alone; a missing or mismatched certificate is
// rebuilt. A previous key equal to the current one (a rotation cut short)
// is ignored (nil, found).
func loadPreviousKey(dir, commonName string, current *rsa.PrivateKey, i int) (_ *signingKey, found bool, _ error) {
	k, err := loadPreviousKeyFile(dir, commonName, current, prevName(prevKeyFile, i), prevName(prevCertFile, i))
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	return k, true, err
}

func loadPreviousKeyFile(dir, commonName string, current *rsa.PrivateKey, keyName, certName string) (*signingKey, error) {
	keyPath, certPath := filepath.Join(dir, keyName), filepath.Join(dir, certName)
	b, err := os.ReadFile(keyPath)
	if os.IsNotExist(err) {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, fmt.Errorf("signing key %s: %v", keyPath, err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("signing key %s: no PEM block", keyPath)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("signing key %s: %w", keyPath, err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("signing key %s: not an RSA key", keyPath)
	}
	if key.Equal(current) {
		return nil, nil
	}
	var der []byte
	if cb, err := os.ReadFile(certPath); err == nil {
		if cblk, _ := pem.Decode(cb); cblk != nil {
			if c, err := x509.ParseCertificate(cblk.Bytes); err == nil {
				if pub, ok := c.PublicKey.(*rsa.PublicKey); ok && pub.Equal(&key.PublicKey) {
					der = cblk.Bytes
				}
			}
		}
	}
	if der == nil {
		if der, err = selfSignedCert(key, commonName); err != nil {
			return nil, err
		}
		if err := writeFileAtomic(certPath, certPEM(der), 0o644); err != nil {
			return nil, fmt.Errorf("signing certificate %s: %w", certPath, err)
		}
	}
	return newSigningKey(key, der)
}

// handleAdminKeys rotates or retires from the admin overview.
func (s *Server) handleAdminKeys(op func() (*keySnapshot, error), msg string) func(http.ResponseWriter, *http.Request, *Session, *store.User) {
	return func(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
		if _, err := op(); err != nil {
			s.log.ErrorContext(r.Context(), "signing key change failed", "err", err)
			s.renderError(w, r, http.StatusInternalServerError, "Could not save the signing keys",
				"Nothing was changed. Check that the data directory is writable: "+err.Error())
			return
		}
		redirectMsg(w, r, "/admin", msg)
	}
}

// keyIDs is the answer of the key endpoints of the test API: current,
// previous (the newest previous key) and older (the other previous keys,
// newest first, when there are any) are the RS256 key IDs, and keys maps
// every enabled algorithm to the same members.
func keyIDs(ks *keySnapshot) map[string]any {
	var out map[string]any
	keys := map[string]map[string]any{}
	for _, k := range ks.algKeys() {
		m := map[string]any{"current": k.Current}
		if k.Previous != "" {
			m["previous"] = k.Previous
		}
		if len(k.Older) > 0 {
			m["older"] = k.Older
		}
		keys[k.Alg] = m
		if k.Alg == jose.RS256 {
			out = map[string]any{}
			for n, v := range m {
				out[n] = v
			}
		}
	}
	out["keys"] = keys
	return out
}

// algKeyRow is one algorithm's key IDs, for the admin overview: the
// newest previous key and the older ones, newest first.
type algKeyRow struct {
	Alg, Current, Previous string
	Older                  []string
}

// algKeys lists every enabled algorithm's key IDs, in publishing order.
func (ks *keySnapshot) algKeys() []algKeyRow {
	var out []algKeyRow
	for _, alg := range ks.set.Enabled() {
		p, _ := ks.set.Pair(alg)
		k := algKeyRow{Alg: alg, Current: p.Current.KID}
		for i, prev := range p.Previous {
			if i == 0 {
				k.Previous = prev.KID
			} else {
				k.Older = append(k.Older, prev.KID)
			}
		}
		out = append(out, k)
	}
	return out
}

// rotationRecord is the content of rotationFile: the last rotation and,
// per previous key index, when it was replaced (absent in older files).
type rotationRecord struct {
	Rotated  time.Time   `json:"rotated"`
	Replaced []time.Time `json:"replaced,omitempty"`
}

// loadRotated reads the rotation record from dir; ok is false when none is
// stored. A file that cannot be read stops startup.
func loadRotated(dir string) (r rotationRecord, ok bool, err error) {
	b, err := os.ReadFile(filepath.Join(dir, rotationFile))
	if os.IsNotExist(err) {
		return r, false, nil
	}
	if err != nil {
		return r, false, err
	}
	if err := json.Unmarshal(b, &r); err != nil || r.Rotated.IsZero() {
		return rotationRecord{}, false, fmt.Errorf("%s: not a rotation record (%v); remove the file to start the rotation schedule again", filepath.Join(dir, rotationFile), err)
	}
	return r, true, nil
}

// rotationDue gives the schedule for ks: when the next rotation is due and,
// while a previous key is published, when the oldest will be retired. Both
// are zero without a schedule.
func (s *Server) rotationDue(ks *keySnapshot) (next, retire time.Time) {
	every, keep := s.cfg.KeyRotation()
	if every == 0 {
		return
	}
	next = ks.rotated.Add(every)
	if n := ks.depth(); n > 0 {
		retire = ks.replacedAt(n - 1).Add(keep)
	}
	return
}

// retireDue is how many previous keys per algorithm the schedule keeps at
// now: those replaced less than keep_previous ago.
func (s *Server) retireDue(ks *keySnapshot, now time.Time) int {
	_, keep := s.cfg.KeyRotation()
	n := 0
	for n < ks.depth() && now.Before(ks.replacedAt(n).Add(keep)) {
		n++
	}
	return n
}

// rotationTick rotates or retires when the schedule says so: at most one
// of them per call, as a rotation restarts the schedule. A failure is logged
// and tried again a minute later. The rotation loop calls it every second;
// tests call it after moving the clock.
func (s *Server) rotationTick() {
	if every, _ := s.cfg.KeyRotation(); every == 0 {
		return
	}
	now := s.now()
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if now.Before(s.rotationRetry) {
		return
	}
	next, retire := s.rotationDue(s.keys())
	switch {
	case !now.Before(next):
		if _, err := s.rotateLocked(); err != nil {
			s.rotationRetry = now.Add(time.Minute)
			s.log.Error("scheduled key rotation failed, nothing was changed; trying again in a minute", "err", err)
		}
	case !retire.IsZero() && !now.Before(retire):
		if _, err := s.retireLocked(s.retireDue(s.keys(), now)); err != nil {
			s.rotationRetry = now.Add(time.Minute)
			s.log.Error("scheduled retirement of the previous keys failed, nothing was changed; trying again in a minute", "err", err)
		}
	}
}

// previousKeys is how many previous keys each algorithm keeps.
func (s *Server) previousKeys() int { return s.cfg.PreviousKeys() }

// rotationLoop runs the schedule until the server closes.
func (s *Server) rotationLoop() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s.rotationTick()
		case <-s.done:
			return
		}
	}
}

// rotationView is the schedule for the admin overview, nil without one.
type rotationView struct {
	Every        string
	Next, Retire time.Time
}

func (s *Server) rotationView(ks *keySnapshot) *rotationView {
	every, _ := s.cfg.KeyRotation()
	if every == 0 {
		return nil
	}
	next, retire := s.rotationDue(ks)
	return &rotationView{Every: shortDuration(every), Next: next, Retire: retire}
}

// shortDuration writes d without zero minutes and seconds: 24h, 1h30m, 90s
// as 1m30s.
func shortDuration(d time.Duration) string {
	v := d.String()
	if strings.HasSuffix(v, "m0s") {
		v = strings.TrimSuffix(v, "0s")
	}
	if strings.HasSuffix(v, "h0m") {
		v = strings.TrimSuffix(v, "0m")
	}
	return v
}

// keyAnswer is keyIDs with the schedule, as RFC 3339 times.
func (s *Server) keyAnswer(ks *keySnapshot) map[string]any {
	out := keyIDs(ks)
	next, retire := s.rotationDue(ks)
	if !next.IsZero() {
		out["next_rotation"] = next.UTC().Format(time.RFC3339)
	}
	if !retire.IsZero() {
		out["previous_retires"] = retire.UTC().Format(time.RFC3339)
	}
	return out
}

func (s *Server) handleTestKeys(op func() (*keySnapshot, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		snap, err := op()
		if err != nil {
			s.log.ErrorContext(r.Context(), "signing key change failed", "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error", "error_description": "the keys could not be saved, nothing was changed: " + err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, s.keyAnswer(snap))
	}
}
