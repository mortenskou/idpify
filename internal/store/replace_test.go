package store

import (
	"errors"
	"path/filepath"
	"testing"
)

// Replace swaps in a whole new state in one write (openspec change
// test-control-api, used by the test API's reset).
func TestReplace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	old, err := s.CreateUser(&User{Username: "old"})
	if err != nil {
		t.Fatal(err)
	}
	fill := func(tmp *Store) error {
		if _, err := tmp.CreateUser(&User{ID: "new-1", Username: "new"}); err != nil {
			return err
		}
		return tmp.PutClient(&Client{ID: "app", Public: true}, true)
	}

	// A failed save keeps the old state, in memory and on disk.
	unblock := blockWrites(t, path)
	if err := s.Replace(fill); err == nil {
		t.Fatal("Replace reported success while the store could not be written")
	}
	unblock()
	if _, err := s.User(old.ID); err != nil {
		t.Fatalf("old user gone after a failed replace: %v", err)
	}
	if _, err := s.UserByUsername("new"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("new user present after a failed replace: %v", err)
	}

	// An error from fn changes nothing either.
	if err := s.Replace(func(*Store) error { return errors.New("boom") }); err == nil {
		t.Fatal("error from fn not returned")
	}
	if _, err := s.User(old.ID); err != nil {
		t.Fatal("old user gone after fn failed")
	}

	// Success: exactly the new state, saved.
	if err := s.Replace(fill); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range []*Store{s, reopened} {
		if _, err := st.User(old.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("old user kept: %v", err)
		}
		if u, err := st.User("new-1"); err != nil || u.Username != "new" {
			t.Fatalf("new user: %+v %v", u, err)
		}
		if _, err := st.Client("app"); err != nil {
			t.Fatalf("new client: %v", err)
		}
	}
}
