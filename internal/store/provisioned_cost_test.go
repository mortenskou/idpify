package store

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Changing one provisioning record costs the same however many records the
// target has (openspec change scim-bulk-linear).

// Spec: operation / A provisioning record is changed on its own
// Not parallel: testing.AllocsPerRun refuses to run in a parallel test.
func TestProvisionedRecordChangedAlone(t *testing.T) {
	s, _ := Open("")
	if err := s.PutTarget(&ProvisioningTarget{ID: "app"}, true); err != nil {
		t.Fatal(err)
	}
	for i := range 2000 {
		if err := s.SetProvisionedUser("app", fmt.Sprintf("u%d", i), &ProvisionedUser{ID: fmt.Sprintf("app-%d", i), Sent: map[string]any{"userName": fmt.Sprintf("u%d", i)}}); err != nil {
			t.Fatal(err)
		}
	}
	rec := &ProvisionedUser{ID: "app-x", Sent: map[string]any{"userName": "x"}}
	if a := testing.AllocsPerRun(10, func() { s.SetProvisionedUser("app", "x", rec) }); a > 200 {
		t.Fatalf("one record change made %v allocations: every record of the target is copied", a)
	}
	// What was set is what is read, and the other records stay.
	p := s.Provisioned("app")
	if len(p.Users) != 2001 || p.Users["x"].ID != "app-x" || p.Users["u7"].ID != "app-7" {
		t.Fatalf("records: %d, x=%+v", len(p.Users), p.Users["x"])
	}
	// The stored record is a copy: changing rec afterwards changes nothing.
	rec.ID = "changed"
	if s.Provisioned("app").Users["x"].ID != "app-x" {
		t.Fatal("the store kept the caller's record")
	}
	// nil forgets; a group record is set the same way.
	if err := s.SetProvisionedUser("app", "x", nil); err != nil || s.Provisioned("app").Users["x"] != nil {
		t.Fatalf("forget: %v", err)
	}
	if err := s.SetProvisionedGroup("app", "g", &ProvisionedGroup{ID: "grp"}); err != nil || s.Provisioned("app").Groups["g"].ID != "grp" {
		t.Fatalf("group: %v", err)
	}
	if err := s.SetProvisionedUser("none", "x", rec); err != ErrNotFound {
		t.Fatalf("unknown target: %v", err)
	}
}

// A record change whose save fails leaves the records as they were in
// memory: a changed record, a new one, and a target's first.
func TestProvisionedRecordFailedSaveUndone(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "store.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"app", "fresh"} {
		if err := s.PutTarget(&ProvisioningTarget{ID: id}, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetProvisionedUser("app", "u1", &ProvisionedUser{ID: "42"}); err != nil {
		t.Fatal(err)
	}
	// A non-empty directory in place of the file makes the rename fail.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if s.SetProvisionedUser("app", "u1", &ProvisionedUser{ID: "changed"}) == nil ||
		s.SetProvisionedUser("app", "u2", &ProvisionedUser{ID: "43"}) == nil ||
		s.SetProvisionedUser("app", "u1", nil) == nil ||
		s.SetProvisionedGroup("fresh", "g", &ProvisionedGroup{ID: "g1"}) == nil {
		t.Fatal("a change reported success although the save failed")
	}
	if p := s.Provisioned("app"); len(p.Users) != 1 || p.Users["u1"].ID != "42" {
		t.Errorf("app records after failed saves: %+v", p.Users)
	}
	s.mu.RLock()
	_, kept := s.d.Provisioned["fresh"]
	s.mu.RUnlock()
	if kept {
		t.Error("a failed first record left an empty record set for the target")
	}
}
