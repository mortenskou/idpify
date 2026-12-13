package store

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
)

// A change that cannot be saved must leave the running store as it was, so
// that memory and the file never differ (openspec change
// fix-store-failed-writes).

// snapshot is everything the store holds, for before/after comparison.
func snapshot(t *testing.T, s *Store) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"users": s.Users(), "clients": s.Clients(), "sps": s.SPs()})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// blockWrites makes every save of the store at path fail, by putting a
// directory where the temporary file goes. The returned func undoes it.
func blockWrites(t *testing.T, path string) (unblock func()) {
	t.Helper()
	if err := os.Mkdir(path+".tmp", 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := os.Remove(path + ".tmp"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFailedWriteLeavesMemoryUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	alice := mustCreateUser(t, s, &User{Username: "alice", Email: "a@x.test"})
	if err := s.PutClient(&Client{ID: "web", Name: "Web"}, true); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"sp1", "sp-to-delete"} {
		if err := s.PutSP(&ServiceProvider{EntityID: id, Name: "One"}, "", true); err != nil {
			t.Fatal(err)
		}
	}
	before := snapshot(t, s)
	file, _ := os.ReadFile(path)
	unblock := blockWrites(t, path)

	// Each change must report an error and leave the whole store as it was.
	changes := []struct {
		scenario, name string
		do             func() error
	}{
		// Spec: operation / Failed change is not visible
		{"create", "user", func() error {
			u, err := s.CreateUser(&User{Username: "bob"})
			if u != nil && err != nil {
				t.Error("CreateUser returned an entry beside its error")
			}
			return err
		}},
		{"create", "client", func() error { return s.PutClient(&Client{ID: "api"}, true) }},
		{"create", "service provider", func() error { return s.PutSP(&ServiceProvider{EntityID: "sp2"}, "", true) }},
		// Spec: operation / Failed update keeps the old value
		{"update", "user", func() error {
			u, err := s.UpdateUser(alice.ID, func(u *User) error { u.Email, u.Disabled = "changed@x.test", true; return nil })
			if u != nil && err != nil {
				t.Error("UpdateUser returned an entry beside its error")
			}
			return err
		}},
		{"update", "client", func() error { return s.PutClient(&Client{ID: "web", Name: "Changed"}, false) }},
		{"update", "service provider", func() error { return s.PutSP(&ServiceProvider{EntityID: "sp1", Name: "Changed"}, "sp1", false) }},
		// Spec: operation / Failed rename of a service provider
		{"rename", "service provider", func() error { return s.PutSP(&ServiceProvider{EntityID: "sp1-renamed", Name: "One"}, "sp1", false) }},
		// Spec: operation / Failed delete keeps the entry
		{"delete", "user", func() error { return s.DeleteUser(alice.ID) }},
		{"delete", "client", func() error { return s.DeleteClient("web") }},
		{"delete", "service provider", func() error { return s.DeleteSP("sp-to-delete") }},
	}
	for _, c := range changes {
		if err := c.do(); err == nil {
			t.Fatalf("test bug: %s %s did not fail", c.scenario, c.name)
		}
		if after := snapshot(t, s); after != before {
			t.Errorf("failed %s of a %s changed the running store:\n got %s\nwant %s", c.scenario, c.name, after, before)
			before = after // report each change once
		}
	}
	if _, err := s.UserByUsername("bob"); err == nil {
		t.Error("user exists in memory although creating it failed")
	}
	if _, err := s.SP("sp1-renamed"); err == nil {
		t.Error("service provider found under the new entity ID although renaming it failed")
	}
	if _, err := s.SP("sp1"); err != nil {
		t.Error("service provider lost its old entity ID although renaming it failed")
	}
	if now, _ := os.ReadFile(path); string(now) != string(file) {
		t.Error("store file changed by failed writes")
	}

	// Spec: operation / Recovery without a restart
	unblock()
	for _, c := range changes {
		if err := c.do(); err != nil {
			t.Errorf("%s %s after writes work again: %v", c.scenario, c.name, err)
		}
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if onDisk, inMemory := snapshot(t, reopened), snapshot(t, s); onDisk != inMemory {
		t.Errorf("file and running store differ after recovery:\n file   %s\n memory %s", onDisk, inMemory)
	}
}

// Spec: operation / Value that cannot be stored
func TestUnstorableValueDoesNotBreakLaterWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	u := mustCreateUser(t, s, &User{Username: "alice", Claims: map[string]any{"tier": "gold"}})
	before := snapshot(t, s)
	file, _ := os.ReadFile(path)
	nan := map[string]any{"score": math.NaN()} // NaN has no JSON representation
	if got, err := s.UpdateUser(u.ID, func(u *User) error { u.Claims = nan; return nil }); err == nil || got != nil {
		t.Fatalf("update with a NaN claim: %v %v", got, err)
	}
	if got, err := s.CreateUser(&User{Username: "carol", Claims: nan}); err == nil || got != nil {
		t.Fatalf("create with a NaN claim: %v %v", got, err)
	}
	if after := snapshot(t, s); after != before {
		t.Errorf("refused value changed the running store:\n got %s\nwant %s", after, before)
	}
	if now, _ := os.ReadFile(path); string(now) != string(file) {
		t.Error("store file changed by a refused value")
	}
	if _, err := s.CreateUser(&User{Username: "bob"}); err != nil {
		t.Errorf("unrelated change after the refused one: %v", err)
	}
}

// Spec: operation / Value that cannot be stored, in memory
func TestUnstorableValueInMemory(t *testing.T) {
	s, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	u := mustCreateUser(t, s, &User{Username: "alice", Email: "a@x.test"})
	before := snapshot(t, s)
	nan := map[string]any{"score": math.NaN()}
	if got, err := s.UpdateUser(u.ID, func(u *User) error { u.Claims = nan; return nil }); err == nil || got != nil {
		t.Errorf("update with a NaN claim: %v %v", got, err)
	}
	if got, err := s.CreateUser(&User{Username: "carol", Claims: nan}); err == nil || got != nil {
		t.Errorf("create with a NaN claim: %v %v", got, err)
	}
	// Every stored user still reads back complete.
	if got, err := s.User(u.ID); err != nil || got.Username != "alice" || got.Email != "a@x.test" {
		t.Errorf("alice after the refused change: %+v %v", got, err)
	}
	if after := snapshot(t, s); after != before {
		t.Errorf("refused value changed the running store:\n got %s\nwant %s", after, before)
	}
}
