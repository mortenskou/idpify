package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// Provisioning targets and what was provisioned to them (openspec change
// scim-provisioning).

func TestProvisioningTargetCRUD(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "store.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Target("app"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing target: %v", err)
	}
	app := &ProvisioningTarget{ID: "app", Name: "App", BaseURL: "http://app.test/scim", Token: "s3cret", ScopeGroups: []string{"g"},
		ProvisionGroups: true, Deprovision: "delete", PatchStyle: "entra", Fault: "no_token"}
	if err := s.PutTarget(app, true); err != nil {
		t.Fatal(err)
	}
	if err := s.PutTarget(&ProvisioningTarget{ID: "app"}, true); !errors.Is(err, ErrExists) {
		t.Fatalf("second create: %v", err)
	}
	if err := s.PutTarget(&ProvisioningTarget{ID: "nope"}, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update of a missing target: %v", err)
	}
	if err := s.PutTarget(&ProvisioningTarget{ID: " "}, true); err == nil {
		t.Fatal("blank ID accepted")
	}
	// The argument is copied in, and what comes out is a copy.
	app.Name = "changed"
	got, err := s.Target("app")
	if err != nil || got.Name != "App" || got.Token != "s3cret" || got.CreatedAt.IsZero() || !got.ProvisionGroups {
		t.Fatalf("read back %+v %v", got, err)
	}
	got.ScopeGroups[0] = "x"
	if again, _ := s.Target("app"); again.ScopeGroups[0] != "g" {
		t.Fatal("a read value shares memory with the store")
	}
	created := got.CreatedAt
	if err := s.PutTarget(&ProvisioningTarget{ID: "app", Name: "App 2", BaseURL: "http://b.test/scim", Disabled: true}, false); err != nil {
		t.Fatal(err)
	}
	if err := s.PutTarget(&ProvisioningTarget{ID: "aaa", BaseURL: "http://a.test/scim"}, true); err != nil {
		t.Fatal(err)
	}
	list := s.Targets()
	if len(list) != 2 || list[0].ID != "aaa" || list[1].Name != "App 2" || !list[1].Disabled || !list[1].CreatedAt.Equal(created) {
		t.Fatalf("list %+v", list)
	}
	// Survives a reopen.
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s2.Target("app"); err != nil || got.BaseURL != "http://b.test/scim" {
		t.Fatalf("after reopen %+v %v", got, err)
	}
	if err := s.DeleteTarget("aaa"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteTarget("aaa"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
	if len(s.Targets()) != 1 {
		t.Fatal("deleted target still listed")
	}
}

func TestProvisionedRecords(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "store.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"app", "other"} {
		if err := s.PutTarget(&ProvisioningTarget{ID: id, BaseURL: "http://app.test/scim"}, true); err != nil {
			t.Fatal(err)
		}
	}
	if p := s.Provisioned("app"); p == nil || len(p.Users) != 0 || len(p.Groups) != 0 || p.Users == nil || p.Groups == nil {
		t.Fatalf("empty record %+v", p)
	}
	if err := s.SetProvisionedUser("nope", "u1", &ProvisionedUser{ID: "1"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("record for a missing target: %v", err)
	}
	sent := map[string]any{"userName": "alice", "active": true}
	if err := s.SetProvisionedUser("app", "u1", &ProvisionedUser{ID: "42", Sent: sent}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetProvisionedUser("other", "u1", &ProvisionedUser{ID: "7"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetProvisionedGroup("app", "admins", &ProvisionedGroup{ID: "g1", Members: map[string]string{"u1": "42"}}); err != nil {
		t.Fatal(err)
	}
	sent["userName"] = "changed"
	p := s.Provisioned("app")
	if u := p.Users["u1"]; u == nil || u.ID != "42" || !reflect.DeepEqual(u.Sent, map[string]any{"userName": "alice", "active": true}) {
		t.Fatalf("user record %+v", p.Users["u1"])
	}
	if g := p.Groups["admins"]; g == nil || g.ID != "g1" || g.Members["u1"] != "42" {
		t.Fatalf("group record %+v", p.Groups["admins"])
	}
	// Records survive a reopen, with JSON values.
	s2, _ := Open(path)
	if u := s2.Provisioned("app").Users["u1"]; u == nil || u.Sent["active"] != true {
		t.Fatalf("after reopen %+v", u)
	}

	// Forgetting one record, then all of a target's.
	if err := s.SetProvisionedUser("app", "u1", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SetProvisionedGroup("app", "admins", nil); err != nil {
		t.Fatal(err)
	}
	if p := s.Provisioned("app"); len(p.Users) != 0 || len(p.Groups) != 0 {
		t.Fatalf("forgotten records %+v", p)
	}
	if err := s.SetProvisionedUser("app", "u2", &ProvisionedUser{ID: "43"}); err != nil {
		t.Fatal(err)
	}
	if err := s.ForgetProvisioned("app"); err != nil {
		t.Fatal(err)
	}
	if p := s.Provisioned("app"); len(p.Users) != 0 {
		t.Fatalf("after forgetting all %+v", p)
	}
	if p := s.Provisioned("other"); p.Users["u1"] == nil {
		t.Fatal("forgetting one target's records forgot another's")
	}
}

func TestDeleteTargetRemovesRecords(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "store.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutTarget(&ProvisioningTarget{ID: "app", BaseURL: "http://app.test/scim"}, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetProvisionedUser("app", "u1", &ProvisionedUser{ID: "42"}); err != nil {
		t.Fatal(err)
	}
	// A delete that cannot be saved keeps the target and its records.
	unblock := blockWrites(t, path)
	if err := s.DeleteTarget("app"); err == nil {
		t.Fatal("delete with a blocked store succeeded")
	}
	if _, err := s.Target("app"); err != nil || s.Provisioned("app").Users["u1"] == nil {
		t.Fatal("a failed delete changed the store")
	}
	unblock()
	if err := s.DeleteTarget("app"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	var prov map[string]any
	json.Unmarshal(doc["provisioned"], &prov)
	if _, ok := prov["app"]; ok {
		t.Fatalf("records of the deleted target are still saved: %s", doc["provisioned"])
	}
	if len(s.Provisioned("app").Users) != 0 {
		t.Fatal("records of the deleted target are still held")
	}
}

func TestProvisioningFailedWritesChangeNothing(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "store.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutTarget(&ProvisioningTarget{ID: "app", Name: "App", BaseURL: "http://app.test/scim"}, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetProvisionedUser("app", "u1", &ProvisionedUser{ID: "42"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetProvisionedGroup("app", "g", &ProvisionedGroup{ID: "g1"}); err != nil {
		t.Fatal(err)
	}
	state := func() string {
		b, _ := json.Marshal(map[string]any{"targets": s.Targets(), "app": s.Provisioned("app")})
		return string(b)
	}
	before := state()
	file, _ := os.ReadFile(path)
	unblock := blockWrites(t, path)
	defer unblock()
	for name, do := range map[string]func() error{
		"create target": func() error { return s.PutTarget(&ProvisioningTarget{ID: "b", BaseURL: "http://b.test"}, true) },
		"update target": func() error { return s.PutTarget(&ProvisioningTarget{ID: "app", Name: "X"}, false) },
		"set user":      func() error { return s.SetProvisionedUser("app", "u1", &ProvisionedUser{ID: "99"}) },
		"add user":      func() error { return s.SetProvisionedUser("app", "u2", &ProvisionedUser{ID: "100"}) },
		"forget user":   func() error { return s.SetProvisionedUser("app", "u1", nil) },
		"set group":     func() error { return s.SetProvisionedGroup("app", "g", &ProvisionedGroup{ID: "g2"}) },
		"forget group":  func() error { return s.SetProvisionedGroup("app", "g", nil) },
		"forget all":    func() error { return s.ForgetProvisioned("app") },
		"value w/o JSON": func() error {
			return s.SetProvisionedUser("app", "u1", &ProvisionedUser{ID: "1", Sent: map[string]any{"x": func() {}}})
		},
	} {
		if err := do(); err == nil {
			t.Errorf("%s: no error", name)
		}
		if got := state(); got != before {
			t.Errorf("%s changed the store:\n%s\n%s", name, before, got)
		}
	}
	if after, _ := os.ReadFile(path); string(after) != string(file) {
		t.Error("the file changed")
	}
}
