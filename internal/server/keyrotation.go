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

// keySnapshot is the published keys: the RS256 pair, which SAML also signs
// with (previous is nil when there is none), and the keys of the other
// enabled algorithms.
type keySnapshot struct {
	current, previous *signingKey
	others            map[string]jose.Pair
	set               jose.KeySet
	// rotated is when the current keys were made by a rotation, or the
	// start when there was none (or it is not stored): the schedule's base.
	rotated time.Time
}

// hasPrevious reports whether any algorithm publishes a previous key.
func (ks *keySnapshot) hasPrevious() bool {
	if ks.previous != nil {
		return true
	}
	for _, p := range ks.others {
		if p.Previous != nil {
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

func newKeySnapshot(current, previous *signingKey, others map[string]jose.Pair) *keySnapshot {
	ks := &keySnapshot{current: current, previous: previous, others: others, set: jose.KeySet{Current: current.signer, Others: others}}
	if previous != nil {
		ks.set.Previous = previous.signer
	}
	return ks
}

// keys returns the current key snapshot.
func (s *Server) keys() *keySnapshot { return s.keySnap.Load() }

// certificates returns the published certificates, current first.
func (ks *keySnapshot) certificates() [][]byte {
	if ks.previous == nil {
		return [][]byte{ks.current.certDER}
	}
	return [][]byte{ks.current.certDER, ks.previous.certDER}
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
		others[alg] = jose.Pair{Current: cur, Previous: p.Current}
	}
	snap := newKeySnapshot(next, old.current, others)
	snap.rotated = s.now()
	if err := s.saveKeys(snap); err != nil {
		return nil, err
	}
	s.keySnap.Store(snap)
	s.log.Info("signing keys rotated", "keys", keyIDs(snap)["keys"])
	return snap, nil
}

// retireKey stops publishing the previous key of every algorithm that has
// one. The algorithms need not agree: after a restart a configured RS256
// key has lost its rotation while generated keys of other algorithms kept
// theirs. Only when no algorithm has a previous key does nothing change.
func (s *Server) retireKey() (*keySnapshot, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	return s.retireLocked()
}

// retireLocked is retireKey with keyMu held.
func (s *Server) retireLocked() (*keySnapshot, error) {
	old := s.keys()
	var retired []string
	if old.previous != nil {
		retired = append(retired, old.previous.signer.KID)
	}
	others := map[string]jose.Pair{}
	for alg, p := range old.others {
		if p.Previous != nil {
			retired = append(retired, p.Previous.KID)
		}
		others[alg] = jose.Pair{Current: p.Current}
	}
	if len(retired) == 0 {
		return old, nil
	}
	snap := newKeySnapshot(old.current, nil, others)
	snap.rotated = old.rotated
	if err := s.saveKeys(snap); err != nil {
		return nil, err
	}
	s.keySnap.Store(snap)
	s.log.Info("previous signing keys retired", "kids", retired)
	return snap, nil
}

// Key files in the data directory. The current key keeps the names it always
// had; the previous one, after a rotation, has its own pair.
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
		if snap.previous != nil {
			// The previous pair first: a crash before the current pair is
			// written leaves previous == current, which startup ignores.
			pk, err := keyPEM(snap.previous.key)
			if err != nil {
				return err
			}
			changes = append(changes, change{prevKeyFile, pk, 0o600}, change{prevCertFile, certPEM(snap.previous.certDER), 0o644})
			ck, err := keyPEM(snap.current.key)
			if err != nil {
				return err
			}
			changes = append(changes, change{keyFile, ck, 0o600}, change{certFile, certPEM(snap.current.certDER), 0o644})
		} else {
			changes = append(changes, change{prevKeyFile, nil, 0}, change{prevCertFile, nil, 0})
		}
		if !snap.rotated.IsZero() {
			b, err := json.Marshal(rotationRecord{Rotated: snap.rotated.UTC()})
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
		if p.Previous == nil {
			changes = append(changes, change{algPrevKeyFile(alg), nil, 0})
			continue
		}
		pk, err := algKeyPEM(p.Previous)
		if err != nil {
			return err
		}
		ck, err := algKeyPEM(p.Current)
		if err != nil {
			return err
		}
		changes = append(changes, change{algPrevKeyFile(alg), pk, 0o600}, change{algKeyFile(alg), ck, 0o600})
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

// loadPreviousKey reads the previous key and certificate from dir, if there
// is a previous key file. A key that cannot be used stops startup and is
// left alone; a missing or mismatched certificate is rebuilt. A previous key
// equal to the current one (a rotation cut short) is ignored.
func loadPreviousKey(dir, commonName string, current *rsa.PrivateKey) (*signingKey, error) {
	keyPath, certPath := filepath.Join(dir, prevKeyFile), filepath.Join(dir, prevCertFile)
	b, err := os.ReadFile(keyPath)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("signing key %s: %w", keyPath, err)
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
			s.log.Error("signing key change failed", "err", err)
			s.renderError(w, r, http.StatusInternalServerError, "Could not save the signing keys",
				"Nothing was changed. Check that the data directory is writable: "+err.Error())
			return
		}
		redirectMsg(w, r, "/admin", msg)
	}
}

// keyIDs is the answer of the key endpoints of the test API: current and
// previous are the RS256 key IDs, keys maps every enabled algorithm to its
// current and previous key IDs.
func keyIDs(ks *keySnapshot) map[string]any {
	out := map[string]any{"current": ks.current.signer.KID}
	if ks.previous != nil {
		out["previous"] = ks.previous.signer.KID
	}
	keys := map[string]map[string]string{}
	for _, k := range ks.algKeys() {
		m := map[string]string{"current": k.Current}
		if k.Previous != "" {
			m["previous"] = k.Previous
		}
		keys[k.Alg] = m
	}
	out["keys"] = keys
	return out
}

// algKeyRow is one algorithm's key IDs, for the admin overview.
type algKeyRow struct{ Alg, Current, Previous string }

// algKeys lists every enabled algorithm's key IDs, in publishing order.
func (ks *keySnapshot) algKeys() []algKeyRow {
	var out []algKeyRow
	for _, alg := range ks.set.Enabled() {
		p, _ := ks.set.Pair(alg)
		k := algKeyRow{Alg: alg, Current: p.Current.KID}
		if p.Previous != nil {
			k.Previous = p.Previous.KID
		}
		out = append(out, k)
	}
	return out
}

// rotationRecord is the content of rotationFile.
type rotationRecord struct {
	Rotated time.Time `json:"rotated"`
}

// loadRotated reads the last rotation's time from dir; ok is false when
// none is stored. A file that cannot be read stops startup.
func loadRotated(dir string) (rotated time.Time, ok bool, err error) {
	b, err := os.ReadFile(filepath.Join(dir, rotationFile))
	if os.IsNotExist(err) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	var r rotationRecord
	if err := json.Unmarshal(b, &r); err != nil || r.Rotated.IsZero() {
		return time.Time{}, false, fmt.Errorf("%s: not a rotation record (%v); remove the file to start the rotation schedule again", filepath.Join(dir, rotationFile), err)
	}
	return r.Rotated, true, nil
}

// rotationDue gives the schedule for ks: when the next rotation is due and,
// while a previous key is published, when it will be retired. Both are zero
// without a schedule.
func (s *Server) rotationDue(ks *keySnapshot) (next, retire time.Time) {
	every, keep := s.cfg.KeyRotation()
	if every == 0 {
		return
	}
	next = ks.rotated.Add(every)
	if ks.hasPrevious() {
		retire = ks.rotated.Add(keep)
	}
	return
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
		if _, err := s.retireLocked(); err != nil {
			s.rotationRetry = now.Add(time.Minute)
			s.log.Error("scheduled retirement of the previous keys failed, nothing was changed; trying again in a minute", "err", err)
		}
	}
}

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
			s.log.Error("signing key change failed", "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error", "error_description": "the keys could not be saved, nothing was changed: " + err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, s.keyAnswer(snap))
	}
}
