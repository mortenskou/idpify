package server

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// Title, manager and mailNickname as externalId (openspec change
// scim-entra-attributes).

const scimManagerPath = scimEntSchema + ":manager"

// Spec: provisioning / Title changed
func TestSCIMTitleChanged(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	id := s.provisioned("alice", func(v url.Values) { v.Set("claims", `{"job_title": "Engineer"}`) })
	s.saveUser("alice", func(v url.Values) { v.Set("claims", `{"job_title": "Lead"}`) })
	wantLines(t, f, "PATCH /Users/"+id)
	wantOps(t, f.received()[0], `replace title="Lead"`)
}

func TestSCIMExternalID(t *testing.T) {
	t.Parallel()
	// Spec: provisioning / Nickname from the username
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	s.createUser("alice@example.com", nil)
	if got := postBody(t, f)["externalId"]; got != "alice" {
		t.Errorf("externalId %v, want alice", got)
	}

	// Spec: provisioning / Nickname from the claim
	f = newFakeSCIM(t)
	s = newSCIMEnv(t, f, nil)
	s.createUser("alice", func(v url.Values) { v.Set("claims", `{"mail_nickname": "asmith"}`) })
	if got := postBody(t, f)["externalId"]; got != "asmith" {
		t.Errorf("externalId %v, want asmith", got)
	}

	// Spec: provisioning / Object ID setting
	f = newFakeSCIM(t)
	s = newSCIMEnv(t, f, func(p *config.ProvisioningSeed) { p.ExternalID = config.ExternalIDObjectID })
	s.createUser("alice", nil)
	if got := postBody(t, f)["externalId"]; got != s.user("alice").ID {
		t.Errorf("externalId %v, want the user ID %s", got, s.user("alice").ID)
	}

	// Spec: provisioning / Setting changed on a provisioned user
	f.forget()
	res, _ := s.a.post("/admin/provisioning/app", s.targetForm("app", "external_id", config.ExternalIDMailNickname, "token", "s3cret"))
	if res.StatusCode != 303 {
		t.Fatalf("save target: %d", res.StatusCode)
	}
	res, _ = s.a.post("/admin/provisioning/app/provision", url.Values{"csrf": {s.csrf}, "username": {"alice"}})
	if res.StatusCode != 303 {
		t.Fatalf("provision on demand: %d", res.StatusCode)
	}
	wantLines(t, f, "PATCH /Users/"+s.recorded(s.user("alice").ID))
	wantOps(t, f.received()[0], `replace externalId="alice"`)
}

func TestSCIMExternalIDInvalid(t *testing.T) {
	t.Parallel()
	// Spec: provisioning / Unknown external ID setting
	_, err := config.Parse("config.json", []byte(`{"issuer": "http://idp.test", "in_memory": true, "admin": {"username": "admin", "password": "admin-pass"},
	  "provisioning": [{"id": "app", "base_url": "http://app.test/scim", "external_id": "upn"}]}`))
	wantErr(t, "external_id upn", err, "external_id")
	if !strings.Contains(err.Error(), "mail_nickname") || !strings.Contains(err.Error(), "object_id") {
		t.Errorf("error %v does not list the accepted values", err)
	}

	// Spec: provisioning / Unknown setting on the admin form
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	res, body := s.a.post("/admin/provisioning/app", s.targetForm("app", "external_id", "upn", "token", "s3cret"))
	if res.StatusCode != 400 || !strings.Contains(body, "External ID") {
		t.Fatalf("save with upn: %d", res.StatusCode)
	}
	if tg, _ := s.srv.store.Target("app"); tg.ExternalID != "" {
		t.Fatalf("stored %q", tg.ExternalID)
	}
	// The form offers both values and they load from a file.
	_, page := s.a.get("/admin/provisioning/app")
	for _, v := range []string{config.ExternalIDMailNickname, config.ExternalIDObjectID} {
		if !strings.Contains(page, `value="`+v+`"`) {
			t.Errorf("the form does not offer %s", v)
		}
	}
	res, _ = s.a.post("/admin/provisioning/app", s.targetForm("app", "external_id", config.ExternalIDObjectID, "token", "s3cret"))
	if tg, _ := s.srv.store.Target("app"); res.StatusCode != 303 || tg.ExternalID != config.ExternalIDObjectID {
		t.Fatalf("save object_id: %d %q", res.StatusCode, tg.ExternalID)
	}
}

// manager returns the enterprise manager of the app's only POST body.
func managerIn(t *testing.T, body map[string]any) any {
	t.Helper()
	ent, _ := body[scimEntSchema].(map[string]any)
	return ent["manager"]
}

func TestSCIMManager(t *testing.T) {
	t.Parallel()
	// Spec: provisioning / Manager already provisioned
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	bobID := s.provisioned("bob", nil)
	s.createUser("alice", func(v url.Values) { v.Set("claims", `{"manager": "bob"}`) })
	if m, _ := json.Marshal(managerIn(t, postBody(t, f))); string(m) != `{"value":"`+bobID+`"}` {
		t.Fatalf("manager %s, want bob's app ID %s", m, bobID)
	}

	// Spec: provisioning / Manager claim cleared
	f.forget()
	s.saveUser("alice", func(v url.Values) { v.Set("claims", `{}`) })
	wantLines(t, f, "PATCH /Users/"+s.recorded(s.user("alice").ID))
	wantOps(t, f.received()[0], "remove "+scimManagerPath)

	// Spec: provisioning / Manager claim names nobody
	f.forget()
	s.createUser("carol", func(v url.Values) { v.Set("claims", `{"manager": "nobody"}`) })
	if m := managerIn(t, postBody(t, f)); m != nil {
		t.Fatalf("manager %v for an unknown username", m)
	}
	if id, _ := f.user("carol"); id == "" {
		t.Fatal("carol was not created")
	}
	// A user who names themself gets no manager either.
	f.forget()
	s.createUser("dave", func(v url.Values) { v.Set("claims", `{"manager": "dave"}`) })
	if m := managerIn(t, postBody(t, f)); m != nil {
		t.Fatalf("manager %v for themself", m)
	}
}

// Spec: provisioning / Manager provisioned later
func TestSCIMManagerLater(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, func(p *config.ProvisioningSeed) { p.ScopeGroups = []string{"staff"} })
	s.createUser("bob", nil) // out of scope: not created
	s.createUser("alice", func(v url.Values) {
		v.Set("groups", "staff")
		v.Set("claims", `{"manager": "bob"}`)
	})
	if m := managerIn(t, postBody(t, f)); m != nil {
		t.Fatalf("manager %v before bob is in the app", m)
	}
	aliceID := s.recorded(s.user("alice").ID)
	f.forget()
	s.saveUser("bob", func(v url.Values) { v.Set("groups", "staff") })
	bobID := s.recorded(s.user("bob").ID)
	lines := f.lines()
	if len(lines) != 3 || lines[0] != "GET /Users?filter=userName eq \"bob\"" || lines[1] != "POST /Users" || lines[2] != "PATCH /Users/"+aliceID {
		t.Fatalf("the app received %v", lines)
	}
	wantOps(t, f.received()[2], "replace "+scimManagerPath+`={"value":"`+bobID+`"}`)
}

// Spec: provisioning / Manager in the Entra PATCH style
func TestSCIMManagerEntraStyle(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, func(p *config.ProvisioningSeed) {
		p.PatchStyle = config.PatchEntra
		p.ScopeGroups = []string{"staff"}
	})
	s.createUser("bob", nil)
	s.createUser("alice", func(v url.Values) {
		v.Set("groups", "staff")
		v.Set("claims", `{"manager": "bob"}`)
	})
	f.forget()
	s.saveUser("bob", func(v url.Values) { v.Set("groups", "staff") })
	bobID := s.recorded(s.user("bob").ID)
	last := f.received()[len(f.received())-1]
	wantOps(t, last, `Add manager=[{"$ref":"`+f.base+`/Users/`+bobID+`","value":"`+bobID+`"}]`)
}

// Spec: provisioning / Manager removed from the app
func TestSCIMManagerDeleted(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, func(p *config.ProvisioningSeed) { p.Deprovision = config.DeprovisionDelete })
	bobID := s.provisioned("bob", nil)
	aliceID := s.provisioned("alice", func(v url.Values) { v.Set("claims", `{"manager": "bob"}`) })
	s.deleteUser("bob")
	wantLines(t, f, "DELETE /Users/"+bobID, "PATCH /Users/"+aliceID)
	wantOps(t, f.received()[1], "remove "+scimManagerPath)
}

// A manager deprovisioned with disable stays in the app, and so does the
// reference.
func TestSCIMManagerDisabled(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	bobID := s.provisioned("bob", nil)
	s.provisioned("alice", func(v url.Values) { v.Set("claims", `{"manager": "bob"}`) })
	s.saveUser("bob", func(v url.Values) { v.Set("disabled", "on") })
	wantLines(t, f, "PATCH /Users/"+bobID)
}
