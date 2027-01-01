package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The store file reaches the disk before it replaces the old one (openspec
// change store-fsync).

// Spec: operation / The store file is synced before it replaces the old one
func TestStoreSyncsBeforeRename(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "store.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var synced []string
	s.sync = func(f *os.File) error {
		if _, err := os.Stat(path); err == nil {
			b, _ := os.ReadFile(path)
			synced = append(synced, string(b))
		} else {
			synced = append(synced, "")
		}
		return nil
	}
	if _, err := s.CreateUser(&User{Username: "a"}); err != nil {
		t.Fatal(err)
	}
	if len(synced) != 1 {
		t.Fatalf("%d syncs for one change, want 1", len(synced))
	}
	if b, _ := os.ReadFile(path); string(b) == synced[0] {
		t.Fatal("the file was already in place when it was synced, so the sync came after the rename")
	}

	// A failed sync is a failed write: nothing changes, and the file keeps
	// the earlier state.
	before, _ := os.ReadFile(path)
	s.sync = func(*os.File) error { return errors.New("disk full") }
	if _, err := s.CreateUser(&User{Username: "b"}); err == nil {
		t.Fatal("a change whose sync failed succeeded")
	}
	if _, err := s.UserByUsername("b"); err == nil {
		t.Fatal("the change stayed in memory after the sync failed")
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatal("the file changed although its sync failed")
	}
	if _, err := os.Stat(path + ".tmp"); err == nil {
		t.Fatal("the temporary file was left behind")
	}
}
