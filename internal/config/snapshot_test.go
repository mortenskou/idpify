package config

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The snapshot block and consents in seeds (openspec change
// state-snapshots).

func TestSnapshotBlock(t *testing.T) {
	t.Parallel()
	c, err := Load(writeConfig(t, `{"snapshot": {"version": 1, "name": "base", "created_at": "2027-01-01T10:00:00Z", "sessions": {"version": 1, "sessions": {}, "refresh": {}}}, `+minimalAdmin+`}`))
	if err != nil {
		t.Fatal(err)
	}
	if s := c.Snapshot; s == nil || s.Version != 1 || s.Name != "base" || !s.CreatedAt.Equal(time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)) || len(s.Sessions) == 0 {
		t.Fatalf("snapshot block %+v", c.Snapshot)
	}
	for _, c := range []struct{ block, want string }{
		{`{"version": 2, "name": "x"}`, "snapshot.version 2 is not supported"},
		{`{"name": "x"}`, "snapshot.version 0 is not supported"},
		{`{"version": 1, "name": "../x"}`, `snapshot.name "../x"`},
		{`{"version": 1, "name": ""}`, `snapshot.name ""`},
	} {
		if _, err := Load(writeConfig(t, `{"snapshot": `+c.block+`, `+minimalAdmin+`}`)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want %q", c.block, err, c.want)
		}
	}
}

func TestSeedConsents(t *testing.T) {
	t.Parallel()
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`,
	  "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["https://app.test/cb"]}],
	  "users": [{"username": "alice", "password": "p", "created_at": "2026-05-01T00:00:00Z", "consents": {"web": ["openid", "profile"]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if u := c.Users[0]; len(u.Consents["web"]) != 2 || u.CreatedAt.Year() != 2026 {
		t.Fatalf("seed %+v", u)
	}
	_, err = Load(writeConfig(t, `{`+minimalAdmin+`, "users": [{"username": "alice", "password": "p", "consents": {"nope": ["openid"]}}]}`))
	if err == nil || !strings.Contains(err.Error(), `user "alice": consent for "nope", which is not a client`) {
		t.Errorf("consent for an unknown client: %v", err)
	}
}

// A snapshot's sessions are JSON inside the configuration, so their text
// goes through the ${NAME} substitution too: Marshal escapes it.
func TestMarshalRawMessage(t *testing.T) {
	t.Parallel()
	raw := `{"version":1,"sessions":{"k":{"value":{"state":"a${HOME}b","n":12345678901234567890}}}}`
	c := &Config{Admin: Admin{Username: "admin", Password: "p"}, Snapshot: &Snapshot{Version: 1, Name: "x", Sessions: []byte(raw)}}
	doc, err := Marshal(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse("snapshot", doc)
	if err != nil {
		t.Fatalf("%v\n%s", err, doc)
	}
	var want, got any
	json.Unmarshal([]byte(raw), &want)
	json.Unmarshal(back.Snapshot.Sessions, &got)
	if !reflect.DeepEqual(want, got) || !strings.Contains(string(back.Snapshot.Sessions), "12345678901234567890") {
		t.Errorf("sessions after the round trip: %s", back.Snapshot.Sessions)
	}
}

// A snapshot (uploaded, or restored) never reads the server's environment:
// its ${NAME} references are not set.
func TestParseSnapshotNoEnv(t *testing.T) {
	t.Setenv("IDPIFY_SNAPSHOT_CANARY", "canary-value")
	// Not parallel: t.Setenv.
	doc := func(name string) []byte {
		return []byte(`{"snapshot": {"version": 1, "name": "x"}, ` + minimalAdmin + `, "users": [{"username": "u", "password": "p", "name": "` + name + `"}]}`)
	}
	if c, err := Parse("file", doc("${IDPIFY_SNAPSHOT_CANARY}")); err != nil || c.Users[0].Name != "canary-value" {
		t.Fatalf("a configuration reads the environment: %v", err)
	}
	if _, err := ParseSnapshot("snapshot", doc("${IDPIFY_SNAPSHOT_CANARY}")); err == nil || !strings.Contains(err.Error(), "IDPIFY_SNAPSHOT_CANARY is not set") {
		t.Errorf("a snapshot read the environment: %v", err)
	}
	if c, err := ParseSnapshot("snapshot", doc("${IDPIFY_SNAPSHOT_CANARY:-plain}")); err != nil || c.Users[0].Name != "plain" {
		t.Errorf("a default in a snapshot: %v", err)
	}
	if _, err := ParseSnapshot("snapshot", []byte(`{`+minimalAdmin+`}`)); err == nil || !strings.Contains(err.Error(), "no snapshot block") {
		t.Errorf("a configuration without a snapshot block: %v", err)
	}
}

// Spec: operation / Cost out of range
func TestPasswordHashing(t *testing.T) {
	t.Parallel()
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`}`))
	if err != nil || c.HashIterations() != 0 || c.HashCostLowered() {
		t.Fatalf("default: %v %d", err, c.HashIterations())
	}
	c, err = Load(writeConfig(t, `{`+minimalAdmin+`, "password_hashing": {"iterations": 1000}}`))
	if err != nil || c.HashIterations() != 1000 || !c.HashCostLowered() {
		t.Fatalf("1000: %v", err)
	}
	for _, n := range []string{"999", "10000001", "0"} {
		if _, err := Load(writeConfig(t, `{`+minimalAdmin+`, "password_hashing": {"iterations": `+n+`}}`)); err == nil || !strings.Contains(err.Error(), "password_hashing.iterations") {
			t.Errorf("%s: %v", n, err)
		}
	}
}

// Spec: operation / Import refused as a whole
func TestCheckUserSeeds(t *testing.T) {
	t.Parallel()
	base, err := Load(writeConfig(t, `{`+minimalAdmin+`, "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["https://app.test/cb"]}], "users": [{"username": "alice", "password": "p"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	got, err := CheckUserSeeds(base, []UserSeed{{Username: "zed", Password: "${HOME}", MFA: "required", Consents: map[string][]string{"web": {"openid"}}}})
	if err != nil || len(got) != 1 || got[0].Password != "${HOME}" || got[0].MFA != "required" {
		t.Fatalf("checked: %v %+v", err, got)
	}
	for _, c := range []struct {
		users []UserSeed
		want  string
	}{
		{[]UserSeed{{Username: "zed", MFA: "sometimes"}}, "sometimes"},
		{[]UserSeed{{Username: "admin"}}, `user "admin" has the admin's username`},
		{[]UserSeed{{Username: "zed"}, {Username: "ZED"}}, `duplicate user "ZED"`},
		{[]UserSeed{{Username: "zed", Consents: map[string][]string{"app": nil}}}, `consent for "app"`},
	} {
		if _, err := CheckUserSeeds(base, c.users); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("error %v, want %q", err, c.want)
		}
	}
}
