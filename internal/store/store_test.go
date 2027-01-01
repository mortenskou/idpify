package store

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// eachMode runs fn against an in-memory store and a file-backed one.
func eachMode(t *testing.T, fn func(t *testing.T, s *Store)) {
	t.Run("memory", func(t *testing.T) {
		s, err := Open("")
		if err != nil {
			t.Fatal(err)
		}
		fn(t, s)
	})
	t.Run("file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "store.json")
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		fn(t, s)
		assertValidFile(t, path)
	})
}

// assertValidFile checks that the file on disk is complete JSON with the
// expected top-level shape and that no temporary file is left behind.
func assertValidFile(t *testing.T, path string) map[string]map[string]json.RawMessage {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]map[string]json.RawMessage
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("store file is not valid JSON: %v\n%s", err, b)
	}
	for _, k := range []string{"users", "clients", "service_providers"} {
		if doc[k] == nil {
			t.Errorf("store file has no %q object", k)
		}
	}
	if _, err := os.Stat(path + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("temporary file left behind: %v", err)
	}
	return doc
}

func mustCreateUser(t *testing.T, s *Store, u *User) *User {
	t.Helper()
	out, err := s.CreateUser(u)
	if err != nil {
		t.Fatalf("CreateUser(%q): %v", u.Username, err)
	}
	return out
}

// ---- Users ----

// Spec: operation / User rules
func TestUserCRUD(t *testing.T) {
	eachMode(t, func(t *testing.T, s *Store) {
		before := time.Now().UTC().Add(-time.Second)
		alice := mustCreateUser(t, s, &User{Username: "Alice", Email: "alice@example.test", Name: "Alice A",
			Groups: []string{"dev"}, Claims: map[string]any{"dept": "R&D"}, Admin: true})
		if len(alice.ID) != 24 {
			t.Errorf("generated ID %q", alice.ID)
		}
		if alice.CreatedAt.Before(before) || alice.CreatedAt.After(time.Now().UTC().Add(time.Second)) || alice.CreatedAt.Location() != time.UTC {
			t.Errorf("CreatedAt %v", alice.CreatedAt)
		}
		bob := mustCreateUser(t, s, &User{ID: "fixed-id", Username: "bob"})
		if bob.ID != "fixed-id" {
			t.Errorf("preset ID replaced by %q", bob.ID)
		}

		// Lookups.
		got, err := s.User(alice.ID)
		if err != nil || !reflect.DeepEqual(got, alice) {
			t.Errorf("User: %+v, %v", got, err)
		}
		for _, name := range []string{"Alice", "alice", "ALICE"} {
			got, err := s.UserByUsername(name)
			if err != nil || got.ID != alice.ID {
				t.Errorf("UserByUsername(%q): %+v, %v", name, got, err)
			}
		}
		if _, err := s.User("missing"); !errors.Is(err, ErrNotFound) {
			t.Errorf("User(missing): %v", err)
		}
		if _, err := s.UserByUsername("carol"); !errors.Is(err, ErrNotFound) {
			t.Errorf("UserByUsername(carol): %v", err)
		}
		if _, err := s.UserByUsername(""); !errors.Is(err, ErrNotFound) {
			t.Errorf("UserByUsername(\"\"): %v", err)
		}

		// Duplicates are detected case-insensitively; blank names are refused.
		for _, name := range []string{"alice", "ALICE", "Bob"} {
			if _, err := s.CreateUser(&User{Username: name}); !errors.Is(err, ErrExists) {
				t.Errorf("CreateUser(%q): %v, want ErrExists", name, err)
			}
		}
		for _, name := range []string{"", "   ", "\t\n"} {
			if u, err := s.CreateUser(&User{Username: name}); err == nil || errors.Is(err, ErrExists) || u != nil {
				t.Errorf("CreateUser(%q): %v, %v", name, u, err)
			}
		}

		// Listing is sorted by username, ignoring case.
		mustCreateUser(t, s, &User{Username: "aaron"})
		mustCreateUser(t, s, &User{Username: "Zed"})
		var names []string
		for _, u := range s.Users() {
			names = append(names, u.Username)
		}
		if want := []string{"aaron", "Alice", "bob", "Zed"}; !reflect.DeepEqual(names, want) {
			t.Errorf("Users() order %v, want %v", names, want)
		}

		// Update.
		upd, err := s.UpdateUser(alice.ID, func(u *User) error {
			u.Email = "new@example.test"
			u.Disabled = true
			u.TOTPLastStep = 42
			return nil
		})
		if err != nil || upd.Email != "new@example.test" || !upd.Disabled || upd.TOTPLastStep != 42 {
			t.Fatalf("UpdateUser: %+v, %v", upd, err)
		}
		got, _ = s.User(alice.ID)
		if !reflect.DeepEqual(got, upd) || !got.CreatedAt.Equal(alice.CreatedAt) {
			t.Errorf("stored user after update: %+v", got)
		}
		// Changing only the case of one's own username is not a conflict.
		if _, err := s.UpdateUser(alice.ID, func(u *User) error { u.Username = "ALICE"; return nil }); err != nil {
			t.Errorf("case-only rename: %v", err)
		}

		// Update failures leave the stored user untouched.
		boom := errors.New("boom")
		failures := []struct {
			name string
			id   string
			fn   func(*User) error
			want error
		}{
			{"unknown id", "missing", func(*User) error { t.Error("fn called for unknown user"); return nil }, ErrNotFound},
			{"callback error", alice.ID, func(u *User) error { u.Email = "x"; return boom }, boom},
			{"name taken", alice.ID, func(u *User) error { u.Email = "x"; u.Username = "BOB"; return nil }, ErrExists},
			{"blank name", alice.ID, func(u *User) error { u.Email = "x"; u.Username = "  "; return nil }, nil},
		}
		for _, f := range failures {
			u, err := s.UpdateUser(f.id, f.fn)
			if err == nil || u != nil {
				t.Errorf("%s: got %+v, %v", f.name, u, err)
			}
			if f.want != nil && !errors.Is(err, f.want) {
				t.Errorf("%s: error %v, want %v", f.name, err, f.want)
			}
			if f.want == nil && !strings.Contains(err.Error(), "username is required") {
				t.Errorf("%s: error %v", f.name, err)
			}
		}
		got, _ = s.User(alice.ID)
		if got.Username != "ALICE" || got.Email != "new@example.test" {
			t.Errorf("failed updates changed the user: %+v", got)
		}

		// Delete.
		if err := s.DeleteUser("missing"); !errors.Is(err, ErrNotFound) {
			t.Errorf("DeleteUser(missing): %v", err)
		}
		if err := s.DeleteUser(bob.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.User(bob.ID); !errors.Is(err, ErrNotFound) {
			t.Errorf("deleted user still there: %v", err)
		}
		if err := s.DeleteUser(bob.ID); !errors.Is(err, ErrNotFound) {
			t.Errorf("second delete: %v", err)
		}
		// The name is free again.
		mustCreateUser(t, s, &User{Username: "BOB"})
	})
}

// Spec: operation / Managed admin
func TestManagedAdminCannotBeDeleted(t *testing.T) {
	eachMode(t, func(t *testing.T, s *Store) {
		admin := mustCreateUser(t, s, &User{Username: "admin", Admin: true, Managed: true})
		err := s.DeleteUser(admin.ID)
		if err == nil || errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "cannot be deleted") {
			t.Fatalf("DeleteUser(managed): %v", err)
		}
		got, err := s.User(admin.ID)
		if err != nil || !got.Managed || !got.Admin {
			t.Fatalf("managed admin after delete attempt: %+v, %v", got, err)
		}
		// Once it is no longer managed it is an ordinary user.
		if _, err := s.UpdateUser(admin.ID, func(u *User) error { u.Managed = false; return nil }); err != nil {
			t.Fatal(err)
		}
		if err := s.DeleteUser(admin.ID); err != nil {
			t.Errorf("DeleteUser(unmanaged): %v", err)
		}
	})
}

func TestUserByPasskey(t *testing.T) {
	eachMode(t, func(t *testing.T, s *Store) {
		used := time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC)
		alice := mustCreateUser(t, s, &User{Username: "alice", Passkeys: []Passkey{
			{ID: "cred-a1", Name: "Laptop", PublicKey: []byte{1, 2, 3}, Alg: -7, SignCount: 7, AAGUID: "00", UserVerified: true, Backup: true, LastUsed: used},
			{ID: "cred-a2", Name: "Phone", Alg: -8},
		}})
		mustCreateUser(t, s, &User{Username: "bob", Passkeys: []Passkey{{ID: "cred-b1", Alg: -257}}})
		mustCreateUser(t, s, &User{Username: "carol"})

		for id, want := range map[string]string{"cred-a1": "alice", "cred-a2": "alice", "cred-b1": "bob"} {
			u, err := s.UserByPasskey(id)
			if err != nil || u.Username != want {
				t.Errorf("UserByPasskey(%s): %+v, %v", id, u, err)
			}
		}
		for _, id := range []string{"", "cred-a", "CRED-A1", "cred-zz"} {
			if u, err := s.UserByPasskey(id); !errors.Is(err, ErrNotFound) || u != nil {
				t.Errorf("UserByPasskey(%q): %+v, %v", id, u, err)
			}
		}
		// All passkey fields survive storage.
		got, _ := s.User(alice.ID)
		want := Passkey{ID: "cred-a1", Name: "Laptop", PublicKey: []byte{1, 2, 3}, Alg: -7, SignCount: 7, AAGUID: "00", UserVerified: true, Backup: true, LastUsed: used}
		if !reflect.DeepEqual(got.Passkeys[0], want) {
			t.Errorf("stored passkey %+v", got.Passkeys[0])
		}
	})
}

func TestHasSecondFactor(t *testing.T) {
	cases := []struct {
		u    User
		want bool
	}{
		{User{}, false},
		{User{TOTPSecret: "JBSWY3DPEHPK3PXP"}, false}, // secret stored but not confirmed
		{User{MFA: MFARequired}, false},
		{User{TOTPEnabled: true}, true},
		{User{Passkeys: []Passkey{{ID: "x"}}}, true},
		{User{TOTPEnabled: true, Passkeys: []Passkey{{ID: "x"}}}, true},
		{User{Passkeys: []Passkey{}}, false},
	}
	for i, c := range cases {
		if got := c.u.HasSecondFactor(); got != c.want {
			t.Errorf("case %d: HasSecondFactor() = %v, want %v", i, got, c.want)
		}
	}
}

// Values handed out by the store, and values handed to it, must not share
// memory with the stored state.
// Spec: operation / Copies
func TestUserCloneIsolation(t *testing.T) {
	eachMode(t, func(t *testing.T, s *Store) {
		in := &User{Username: "alice", Groups: []string{"dev"}, Claims: map[string]any{"k": "v"},
			Passkeys: []Passkey{{ID: "cred", PublicKey: []byte{1, 2, 3}}}}
		created := mustCreateUser(t, s, in)
		if in.ID != "" || !in.CreatedAt.IsZero() {
			t.Errorf("CreateUser modified its argument: %+v", in)
		}
		scribble := func(u *User) {
			u.Username = "mallory"
			u.Admin = true
			u.Groups[0] = "root"
			u.Groups = append(u.Groups, "extra")
			u.Claims["k"] = "changed"
			u.Claims["new"] = true
			u.Passkeys[0].ID = "other"
			u.Passkeys[0].PublicKey[0] = 0xff
		}
		check := func(step string) {
			t.Helper()
			got, err := s.User(created.ID)
			if err != nil {
				t.Fatalf("%s: %v", step, err)
			}
			if got.Username != "alice" || got.Admin || !reflect.DeepEqual(got.Groups, []string{"dev"}) ||
				!reflect.DeepEqual(got.Claims, map[string]any{"k": "v"}) ||
				got.Passkeys[0].ID != "cred" || !reflect.DeepEqual(got.Passkeys[0].PublicKey, []byte{1, 2, 3}) {
				t.Fatalf("%s leaked into the store: %+v", step, got)
			}
		}
		scribble(in)
		check("mutating the CreateUser argument")
		scribble(created)
		check("mutating the CreateUser result")

		u, _ := s.User(created.ID)
		scribble(u)
		check("mutating a User() result")
		u, _ = s.UserByUsername("alice")
		scribble(u)
		check("mutating a UserByUsername() result")
		u, _ = s.UserByPasskey("cred")
		scribble(u)
		check("mutating a UserByPasskey() result")
		scribble(s.Users()[0])
		check("mutating a Users() element")

		// A failed update must not leak the callback's changes either.
		if _, err := s.UpdateUser(created.ID, func(u *User) error { scribble(u); return errors.New("no") }); err == nil {
			t.Fatal("update error swallowed")
		}
		check("a failed UpdateUser callback")

		upd, err := s.UpdateUser(created.ID, func(u *User) error { u.Name = "A"; return nil })
		if err != nil {
			t.Fatal(err)
		}
		scribble(upd)
		check("mutating the UpdateUser result")
	})
}

// ---- Clients ----

// Spec: operation / Client rules
func TestClientCRUD(t *testing.T) {
	eachMode(t, func(t *testing.T, s *Store) {
		web := &Client{ID: "web", Secret: "shh", Name: "Web", RedirectURIs: []string{"https://app/cb"},
			PostLogoutRedirectURIs: []string{"https://app/"}, MFA: MFAOptional, Fault: "expired"}
		if err := s.PutClient(web, true); err != nil {
			t.Fatal(err)
		}
		if !web.CreatedAt.IsZero() {
			t.Error("PutClient modified its argument")
		}
		got, err := s.Client("web")
		if err != nil {
			t.Fatal(err)
		}
		created := got.CreatedAt
		if created.IsZero() || time.Since(created) > time.Minute {
			t.Errorf("CreatedAt %v", created)
		}
		want := *web
		want.CreatedAt = created
		if !reflect.DeepEqual(*got, want) {
			t.Errorf("stored client %+v, want %+v", *got, want)
		}

		if err := s.PutClient(&Client{ID: "web"}, true); !errors.Is(err, ErrExists) {
			t.Errorf("duplicate create: %v", err)
		}
		if err := s.PutClient(&Client{ID: "nope"}, false); !errors.Is(err, ErrNotFound) {
			t.Errorf("update of unknown client: %v", err)
		}
		for _, id := range []string{"", "  "} {
			for _, create := range []bool{true, false} {
				err := s.PutClient(&Client{ID: id}, create)
				if err == nil || !strings.Contains(err.Error(), "client_id is required") {
					t.Errorf("PutClient(%q, %v): %v", id, create, err)
				}
			}
		}
		if _, err := s.Client("nope"); !errors.Is(err, ErrNotFound) {
			t.Errorf("Client(nope): %v", err)
		}
		// IDs are case-sensitive.
		if _, err := s.Client("WEB"); !errors.Is(err, ErrNotFound) {
			t.Errorf("Client(WEB): %v", err)
		}

		// An update replaces every field but keeps the creation time, even
		// when the caller supplies a different one.
		err = s.PutClient(&Client{ID: "web", Name: "Web 2", Public: true, MFA: MFARequired, CreatedAt: time.Unix(1, 0)}, false)
		if err != nil {
			t.Fatal(err)
		}
		got, _ = s.Client("web")
		if got.Name != "Web 2" || !got.Public || got.Secret != "" || got.MFA != MFARequired || got.Fault != "" || len(got.RedirectURIs) != 0 {
			t.Errorf("updated client %+v", got)
		}
		if !got.CreatedAt.Equal(created) {
			t.Errorf("CreatedAt changed on update: %v -> %v", created, got.CreatedAt)
		}

		// Listing is sorted by ID.
		for _, id := range []string{"zeta", "alpha", "Beta"} {
			if err := s.PutClient(&Client{ID: id}, true); err != nil {
				t.Fatal(err)
			}
		}
		var ids []string
		for _, c := range s.Clients() {
			ids = append(ids, c.ID)
		}
		if want := []string{"Beta", "alpha", "web", "zeta"}; !reflect.DeepEqual(ids, want) {
			t.Errorf("Clients() order %v, want %v", ids, want)
		}

		// Clone isolation.
		got, _ = s.Client("alpha")
		got.Name = "changed"
		s.Clients()[0].Name = "changed"
		web.RedirectURIs[0] = "https://evil/cb"
		if c, _ := s.Client("alpha"); c.Name != "" {
			t.Errorf("mutation of a Client() result leaked: %+v", c)
		}
		if c, _ := s.Client("Beta"); c.Name != "" {
			t.Errorf("mutation of a Clients() element leaked: %+v", c)
		}

		if err := s.DeleteClient("nope"); !errors.Is(err, ErrNotFound) {
			t.Errorf("DeleteClient(nope): %v", err)
		}
		if err := s.DeleteClient("web"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Client("web"); !errors.Is(err, ErrNotFound) {
			t.Errorf("deleted client still there: %v", err)
		}
		if len(s.Clients()) != 3 {
			t.Errorf("%d clients left, want 3", len(s.Clients()))
		}
	})
}

// Spec: operation / Copies
func TestPutClientArgumentIsCopied(t *testing.T) {
	s, _ := Open("")
	in := &Client{ID: "web", RedirectURIs: []string{"https://app/cb"}}
	if err := s.PutClient(in, true); err != nil {
		t.Fatal(err)
	}
	in.RedirectURIs[0] = "https://evil/cb"
	in.Secret = "changed"
	got, _ := s.Client("web")
	if got.RedirectURIs[0] != "https://app/cb" || got.Secret != "" {
		t.Errorf("stored client shares memory with the argument: %+v", got)
	}
}

// ---- Service providers ----

// Spec: operation / Service provider rules
func TestSPCRUD(t *testing.T) {
	eachMode(t, func(t *testing.T, s *Store) {
		const id = "https://sp.example.test/metadata"
		sp := &ServiceProvider{EntityID: id, Name: "SP", ACSURLs: []string{"https://sp.example.test/acs"},
			NameIDFormat: "email", MFA: MFANone, SignResponse: true, Certificate: "CERT", RequireSignedRequests: true,
			Fault: "unsigned", SLOURL: "https://sp.example.test/slo", SLOBinding: "post", EncryptAssertions: true,
			EncryptionCertificate: "ENC", EncryptionMethod: "aes128-cbc", KeyTransport: "rsa-oaep"}
		if err := s.PutSP(sp, "", true); err != nil {
			t.Fatal(err)
		}
		got, err := s.SP(id)
		if err != nil {
			t.Fatal(err)
		}
		created := got.CreatedAt
		if created.IsZero() || time.Since(created) > time.Minute {
			t.Errorf("CreatedAt %v", created)
		}
		want := *sp
		want.CreatedAt = created
		if !reflect.DeepEqual(*got, want) {
			t.Errorf("stored SP %+v, want %+v", *got, want)
		}

		if err := s.PutSP(&ServiceProvider{EntityID: id}, "", true); !errors.Is(err, ErrExists) {
			t.Errorf("duplicate create: %v", err)
		}
		if err := s.PutSP(&ServiceProvider{EntityID: "x"}, "nope", false); !errors.Is(err, ErrNotFound) {
			t.Errorf("update of unknown SP: %v", err)
		}
		if err := s.PutSP(&ServiceProvider{EntityID: "x"}, "", false); !errors.Is(err, ErrNotFound) {
			t.Errorf("update with empty old ID: %v", err)
		}
		for _, create := range []bool{true, false} {
			err := s.PutSP(&ServiceProvider{EntityID: " "}, id, create)
			if err == nil || !strings.Contains(err.Error(), "entity ID is required") {
				t.Errorf("blank entity ID (create=%v): %v", create, err)
			}
		}
		if _, err := s.SP("nope"); !errors.Is(err, ErrNotFound) {
			t.Errorf("SP(nope): %v", err)
		}

		// Update in place keeps the creation time.
		if err := s.PutSP(&ServiceProvider{EntityID: id, Name: "SP 2", ACSURLs: []string{"https://sp/acs2"}, CreatedAt: time.Unix(1, 0)}, id, false); err != nil {
			t.Fatal(err)
		}
		got, _ = s.SP(id)
		if got.Name != "SP 2" || got.Certificate != "" || got.SignResponse || !reflect.DeepEqual(got.ACSURLs, []string{"https://sp/acs2"}) {
			t.Errorf("updated SP %+v", got)
		}
		if !got.CreatedAt.Equal(created) {
			t.Errorf("CreatedAt changed on update")
		}

		// Rename: the old entity ID disappears, the creation time moves along.
		if err := s.PutSP(&ServiceProvider{EntityID: "urn:b"}, "", true); err != nil {
			t.Fatal(err)
		}
		if err := s.PutSP(&ServiceProvider{EntityID: "urn:b", Name: "clash"}, id, false); !errors.Is(err, ErrExists) {
			t.Errorf("rename onto existing SP: %v", err)
		}
		if got, err := s.SP(id); err != nil || got.Name != "SP 2" {
			t.Errorf("failed rename changed the SP: %+v, %v", got, err)
		}
		if got, _ := s.SP("urn:b"); got.Name != "" {
			t.Errorf("failed rename overwrote the target: %+v", got)
		}
		if err := s.PutSP(&ServiceProvider{EntityID: "urn:a", Name: "renamed"}, id, false); err != nil {
			t.Fatal(err)
		}
		if _, err := s.SP(id); !errors.Is(err, ErrNotFound) {
			t.Errorf("old entity ID still present after rename: %v", err)
		}
		got, err = s.SP("urn:a")
		if err != nil || got.Name != "renamed" || !got.CreatedAt.Equal(created) {
			t.Errorf("renamed SP %+v, %v", got, err)
		}

		// Listing is sorted by entity ID.
		if err := s.PutSP(&ServiceProvider{EntityID: "https://c"}, "", true); err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, sp := range s.SPs() {
			ids = append(ids, sp.EntityID)
		}
		if want := []string{"https://c", "urn:a", "urn:b"}; !reflect.DeepEqual(ids, want) {
			t.Errorf("SPs() order %v, want %v", ids, want)
		}

		// Clone isolation.
		got, _ = s.SP("urn:a")
		got.Name = "changed"
		s.SPs()[2].Name = "changed"
		sp.ACSURLs[0] = "https://evil/acs"
		if x, _ := s.SP("urn:a"); x.Name != "renamed" {
			t.Errorf("mutation of an SP() result leaked: %+v", x)
		}
		if x, _ := s.SP("urn:b"); x.Name != "" {
			t.Errorf("mutation of an SPs() element leaked: %+v", x)
		}

		if err := s.DeleteSP("nope"); !errors.Is(err, ErrNotFound) {
			t.Errorf("DeleteSP(nope): %v", err)
		}
		if err := s.DeleteSP("urn:a"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.SP("urn:a"); !errors.Is(err, ErrNotFound) {
			t.Errorf("deleted SP still there: %v", err)
		}
		if len(s.SPs()) != 2 {
			t.Errorf("%d SPs left, want 2", len(s.SPs()))
		}
	})
}

func TestPutSPArgumentIsCopied(t *testing.T) {
	s, _ := Open("")
	in := &ServiceProvider{EntityID: "urn:sp", ACSURLs: []string{"https://sp/acs"}}
	if err := s.PutSP(in, "", true); err != nil {
		t.Fatal(err)
	}
	in.ACSURLs[0] = "https://evil/acs"
	if got, _ := s.SP("urn:sp"); got.ACSURLs[0] != "https://sp/acs" {
		t.Errorf("stored SP shares memory with the argument: %+v", got)
	}
}

func TestSPKey(t *testing.T) {
	for _, id := range []string{"https://sp.example.test/saml/metadata?x=1&y=2", "urn:example:sp", "sp with spaces/+~", "ÆØÅ", ""} {
		key := SPKey(id)
		if strings.ContainsAny(key, "+/=?&# ") {
			t.Errorf("SPKey(%q) = %q is not URL-path safe", id, key)
		}
		back, err := base64.RawURLEncoding.DecodeString(key)
		if err != nil || string(back) != id {
			t.Errorf("SPKey(%q) = %q does not decode back: %q, %v", id, key, back, err)
		}
		if got := (&ServiceProvider{EntityID: id}).Key(); got != key {
			t.Errorf("Key() = %q, SPKey = %q", got, key)
		}
	}
	// Known value: base64url without padding.
	if got := SPKey("https://sp/?"); got != "aHR0cHM6Ly9zcC8_" {
		t.Errorf("SPKey = %q", got)
	}
}

// ---- Persistence ----

// Spec: operation / State survives a reopen
func TestPersistenceAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "dir", "store.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	// Spec: operation / First start
	// Opening creates the directory and an empty but valid file right away.
	doc := assertValidFile(t, path)
	if len(doc["users"]) != 0 || len(doc["clients"]) != 0 || len(doc["service_providers"]) != 0 {
		t.Errorf("fresh store is not empty: %v", doc)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("store file mode: %v, %v", fi.Mode().Perm(), err)
	}
	if fi, err := os.Stat(filepath.Dir(path)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("store directory mode: %v, %v", fi.Mode().Perm(), err)
	}

	hash, err := HashPassword("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	alice := mustCreateUser(t, s, &User{Username: "alice", Email: "a@example.test", Name: "Alice", Groups: []string{"dev", "ops"},
		Claims: map[string]any{"dept": "R&D", "level": float64(3), "tags": []any{"a", "b"}}, PasswordHash: hash,
		Admin: true, MFA: MFARequired, TOTPSecret: "JBSWY3DPEHPK3PXP", TOTPEnabled: true, TOTPLastStep: 55555,
		Passkeys:  []Passkey{{ID: "cred", Name: "Key", PublicKey: []byte{0, 1, 2, 255}, Alg: -7, SignCount: 9, UserVerified: true}},
		Managed:   true,
		LastLogin: time.Date(2025, 1, 2, 3, 4, 5, 6, time.UTC)})
	bob := mustCreateUser(t, s, &User{Username: "bob", Disabled: true})
	gone := mustCreateUser(t, s, &User{Username: "gone"})
	if err := s.PutClient(&Client{ID: "web", Secret: "shh", RedirectURIs: []string{"https://app/cb"}, MFA: MFAOptional}, true); err != nil {
		t.Fatal(err)
	}
	if err := s.PutClient(&Client{ID: "tmp"}, true); err != nil {
		t.Fatal(err)
	}
	if err := s.PutSP(&ServiceProvider{EntityID: "urn:old", ACSURLs: []string{"https://sp/acs"}, SignResponse: true}, "", true); err != nil {
		t.Fatal(err)
	}
	if err := s.PutSP(&ServiceProvider{EntityID: "urn:tmp"}, "", true); err != nil {
		t.Fatal(err)
	}
	// Every kind of mutation must reach the disk.
	if _, err := s.UpdateUser(bob.ID, func(u *User) error { u.Name = "Bob B"; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(gone.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.PutClient(&Client{ID: "web", Secret: "new", RedirectURIs: []string{"https://app/cb2"}, MFA: MFAOptional}, false); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteClient("tmp"); err != nil {
		t.Fatal(err)
	}
	if err := s.PutSP(&ServiceProvider{EntityID: "urn:new", ACSURLs: []string{"https://sp/acs"}, SignResponse: true}, "urn:old", false); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteSP("urn:tmp"); err != nil {
		t.Fatal(err)
	}

	doc = assertValidFile(t, path)
	if len(doc["users"]) != 2 || len(doc["clients"]) != 1 || len(doc["service_providers"]) != 1 {
		t.Errorf("file contents: %d users, %d clients, %d SPs", len(doc["users"]), len(doc["clients"]), len(doc["service_providers"]))
	}

	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	wantAlice, _ := s.User(alice.ID)
	gotAlice, err := s2.User(alice.ID)
	if err != nil || !reflect.DeepEqual(gotAlice, wantAlice) {
		t.Errorf("alice after reopen:\n got %+v\nwant %+v (%v)", gotAlice, wantAlice, err)
	}
	if gotAlice.PasswordHash != hash || !CheckPassword(gotAlice.PasswordHash, "correct horse") {
		t.Error("password hash did not survive the reopen")
	}
	if !gotAlice.CreatedAt.Equal(alice.CreatedAt) || !gotAlice.LastLogin.Equal(time.Date(2025, 1, 2, 3, 4, 5, 6, time.UTC)) {
		t.Errorf("timestamps after reopen: %v %v", gotAlice.CreatedAt, gotAlice.LastLogin)
	}
	if u, err := s2.UserByUsername("BOB"); err != nil || u.Name != "Bob B" || !u.Disabled {
		t.Errorf("bob after reopen: %+v, %v", u, err)
	}
	if u, err := s2.UserByPasskey("cred"); err != nil || u.ID != alice.ID {
		t.Errorf("passkey lookup after reopen: %+v, %v", u, err)
	}
	if _, err := s2.User(gone.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted user came back: %v", err)
	}
	if c, err := s2.Client("web"); err != nil || c.Secret != "new" || !reflect.DeepEqual(c.RedirectURIs, []string{"https://app/cb2"}) {
		t.Errorf("client after reopen: %+v, %v", c, err)
	}
	if _, err := s2.Client("tmp"); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted client came back: %v", err)
	}
	if sp, err := s2.SP("urn:new"); err != nil || !sp.SignResponse {
		t.Errorf("SP after reopen: %+v, %v", sp, err)
	}
	for _, id := range []string{"urn:old", "urn:tmp"} {
		if _, err := s2.SP(id); !errors.Is(err, ErrNotFound) {
			t.Errorf("SP %s came back: %v", id, err)
		}
	}
	// The managed flag is persisted, so the admin stays protected.
	if err := s2.DeleteUser(alice.ID); err == nil {
		t.Error("managed admin deletable after reopen")
	}
	// Uniqueness rules apply to loaded data too.
	if _, err := s2.CreateUser(&User{Username: "ALICE"}); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate after reopen: %v", err)
	}
}

// Spec: operation / Existing and hand-written files
func TestOpenExistingFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Missing or null sections become empty, usable maps.
	for name, body := range map[string]string{
		"empty-object.json": `{}`,
		"null.json":         `null`,
		"null-maps.json":    `{"users": null, "clients": null, "service_providers": null}`,
		"partial.json":      `{"clients": {}}`,
	} {
		s, err := Open(write(name, body))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(s.Users()) != 0 || len(s.Clients()) != 0 || len(s.SPs()) != 0 {
			t.Errorf("%s: store not empty", name)
		}
		if _, err := s.CreateUser(&User{Username: "u"}); err != nil {
			t.Errorf("%s: CreateUser: %v", name, err)
		}
		if err := s.PutClient(&Client{ID: "c"}, true); err != nil {
			t.Errorf("%s: PutClient: %v", name, err)
		}
		if err := s.PutSP(&ServiceProvider{EntityID: "sp"}, "", true); err != nil {
			t.Errorf("%s: PutSP: %v", name, err)
		}
	}

	// A hand-written file is read as is.
	p := write("hand.json", `{
		"users": {"u1": {"id": "u1", "username": "alice", "password_hash": "x", "created_at": "2024-01-02T03:04:05Z", "last_login": "0001-01-01T00:00:00Z"}},
		"clients": {"web": {"client_id": "web", "name": "Web", "redirect_uris": ["https://app/cb"], "mfa": "optional", "created_at": "2024-01-02T03:04:05Z"}},
		"service_providers": {"urn:sp": {"entity_id": "urn:sp", "name": "SP", "acs_urls": ["https://sp/acs"], "nameid_format": "", "mfa": "", "created_at": "2024-01-02T03:04:05Z"}}
	}`)
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	u, err := s.User("u1")
	if err != nil || u.Username != "alice" || !u.CreatedAt.Equal(time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Errorf("user from file: %+v, %v", u, err)
	}
	if c, err := s.Client("web"); err != nil || c.Name != "Web" {
		t.Errorf("client from file: %+v, %v", c, err)
	}
	if sp, err := s.SP("urn:sp"); err != nil || sp.Name != "SP" {
		t.Errorf("SP from file: %+v, %v", sp, err)
	}
}

// Spec: operation / Corrupt file
func TestOpenCorruptFile(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"garbage.json":   "this is not json",
		"empty.json":     "",
		"truncated.json": `{"users": {"u1": {"id": "u1", "usern`,
		"array.json":     `[]`,
		"wrongtype.json": `{"users": []}`,
		"badtime.json":   `{"users": {"u1": {"id": "u1", "username": "a", "created_at": "yesterday"}}}`,
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := Open(p)
		if err == nil || s != nil {
			t.Errorf("%s: opened without error", name)
			continue
		}
		if !strings.Contains(err.Error(), p) {
			t.Errorf("%s: error %q does not name the file", name, err)
		}
		// The corrupt file is left alone for inspection.
		if b, _ := os.ReadFile(p); string(b) != body {
			t.Errorf("%s: file was modified", name)
		}
	}
}

// Spec: operation / Unreadable path
func TestOpenUnreadablePath(t *testing.T) {
	dir := t.TempDir()
	// The path is a directory: reading fails with something other than
	// "does not exist", which must be reported rather than overwritten.
	if s, err := Open(dir); err == nil || s != nil {
		t.Errorf("Open(directory): %v, %v", s, err)
	}
	// The parent "directory" is a regular file.
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(filepath.Join(file, "store.json")); err == nil {
		t.Errorf("Open(below a regular file): %v, %v", s, err)
	}
	if s, err := Open(filepath.Join(file, "sub", "store.json")); err == nil {
		t.Errorf("Open(deep below a regular file): %v, %v", s, err)
	}
	if b, _ := os.ReadFile(file); string(b) != "x" {
		t.Error("unrelated file was modified")
	}
}

// When a write fails, the error is reported and the previous file contents
// stay intact (writes go to a temporary file that is renamed into place).
// Spec: operation / Write fails
func TestSaveFailureKeepsOldFile(t *testing.T) {
	t.Run("temporary file cannot be written", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "store.json")
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		mustCreateUser(t, s, &User{Username: "alice"})
		before, _ := os.ReadFile(path)
		// Block the temporary file name with a directory.
		if err := os.Mkdir(path+".tmp", 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CreateUser(&User{Username: "bob"}); err == nil {
			t.Error("CreateUser reported success although nothing was written")
		}
		if err := s.PutClient(&Client{ID: "web"}, true); err == nil {
			t.Error("PutClient reported success although nothing was written")
		}
		if err := s.PutSP(&ServiceProvider{EntityID: "sp"}, "", true); err == nil {
			t.Error("PutSP reported success although nothing was written")
		}
		after, _ := os.ReadFile(path)
		if string(after) != string(before) {
			t.Errorf("store file changed by failed writes:\n%s", after)
		}
		if err := os.Remove(path + ".tmp"); err != nil {
			t.Fatal(err)
		}
		s2, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(s2.Users()); n != 1 {
			t.Errorf("%d users on disk, want 1", n)
		}
	})

	t.Run("rename fails", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "store.json")
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		// Replace the store file with a non-empty directory so the final
		// rename cannot succeed.
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(path, "child"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := s.PutClient(&Client{ID: "web"}, true); err == nil {
			t.Error("PutClient reported success although the rename failed")
		}
		if err := s.DeleteClient("web"); err == nil {
			t.Error("DeleteClient reported success although the rename failed")
		}
	})

	t.Run("directory vanished and cannot be recreated", func(t *testing.T) {
		base := t.TempDir()
		dir := filepath.Join(base, "data")
		path := filepath.Join(dir, "store.json")
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		u := mustCreateUser(t, s, &User{Username: "alice"})
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir, []byte("in the way"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := s.UpdateUser(u.ID, func(u *User) error { u.Name = "A"; return nil }); err == nil {
			t.Error("UpdateUser reported success although the directory is gone")
		}
		if err := s.DeleteUser(u.ID); err == nil {
			t.Error("DeleteUser reported success although the directory is gone")
		}
		if err := s.DeleteSP("nope"); !errors.Is(err, ErrNotFound) {
			t.Errorf("DeleteSP(nope): %v", err)
		}
	})

	// Spec: operation / Directory removed while running
	t.Run("directory removed is recreated", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "data")
		path := filepath.Join(dir, "store.json")
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
		mustCreateUser(t, s, &User{Username: "alice"})
		doc := assertValidFile(t, path)
		if len(doc["users"]) != 1 {
			t.Errorf("users on disk: %d", len(doc["users"]))
		}
	})

	t.Run("state cannot be encoded", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "store.json")
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		u := mustCreateUser(t, s, &User{Username: "alice"})
		before, _ := os.ReadFile(path)
		// NaN has no JSON representation.
		_, err = s.UpdateUser(u.ID, func(u *User) error {
			u.Claims = map[string]any{"score": math.NaN()}
			return nil
		})
		if err == nil {
			t.Error("UpdateUser reported success although the state cannot be written")
		}
		after, _ := os.ReadFile(path)
		if string(after) != string(before) {
			t.Errorf("store file changed by a failed write:\n%s", after)
		}
		assertValidFile(t, path)
		// The user is as it was, also in memory.
		if got, err := s.User(u.ID); err != nil || got.Username != "alice" || len(got.Claims) != 0 {
			t.Errorf("user after the refused change: %+v %v", got, err)
		}
	})
}

// Spec: operation / Concurrent use
func TestConcurrentAccess(t *testing.T) {
	eachMode(t, func(t *testing.T, s *Store) {
		const workers, perWorker = 8, 5
		seed := mustCreateUser(t, s, &User{Username: "seed"})
		var wg sync.WaitGroup
		errs := make(chan error, workers*perWorker*4)
		for w := range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range perWorker {
					name := fmt.Sprintf("w%d-%d", w, i)
					if _, err := s.CreateUser(&User{Username: name}); err != nil {
						errs <- err
					}
					if err := s.PutClient(&Client{ID: name}, true); err != nil {
						errs <- err
					}
					if err := s.PutSP(&ServiceProvider{EntityID: name}, "", true); err != nil {
						errs <- err
					}
					if _, err := s.UpdateUser(seed.ID, func(u *User) error { u.TOTPLastStep++; return nil }); err != nil {
						errs <- err
					}
					s.Users()
					s.Clients()
					s.SPs()
					if _, err := s.UserByUsername("seed"); err != nil {
						errs <- err
					}
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Error(err)
		}
		const total = workers * perWorker
		if n := len(s.Users()); n != total+1 {
			t.Errorf("%d users, want %d", n, total+1)
		}
		if n := len(s.Clients()); n != total {
			t.Errorf("%d clients, want %d", n, total)
		}
		if n := len(s.SPs()); n != total {
			t.Errorf("%d SPs, want %d", n, total)
		}
		// UpdateUser is atomic: no increment was lost.
		if u, _ := s.User(seed.ID); u.TOTPLastStep != total {
			t.Errorf("counter %d, want %d", u.TOTPLastStep, total)
		}
	})
}

// ---- Identifiers ----

func TestNewID(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		id := NewID()
		b, err := hex.DecodeString(id)
		if err != nil || len(b) != 12 || id != strings.ToLower(id) {
			t.Fatalf("NewID() = %q", id)
		}
		if seen[id] {
			t.Fatalf("NewID() repeated %q", id)
		}
		seen[id] = true
	}
}

func TestRandomToken(t *testing.T) {
	for _, n := range []int{0, 1, 16, 32, 33} {
		a, b := RandomToken(n), RandomToken(n)
		raw, err := base64.RawURLEncoding.DecodeString(a)
		if err != nil || len(raw) != n {
			t.Errorf("RandomToken(%d) = %q: %d bytes, %v", n, a, len(raw), err)
		}
		if strings.ContainsAny(a, "+/=") {
			t.Errorf("RandomToken(%d) = %q is not URL-safe", n, a)
		}
		if n >= 16 && a == b {
			t.Errorf("RandomToken(%d) repeated %q", n, a)
		}
	}
}

// ---- Passwords ----

// Spec: operation / Hash format
func TestHashPasswordFormat(t *testing.T) {
	const pw = "correct horse battery staple"
	hash, err := HashPassword(pw)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(hash, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		t.Fatalf("hash format: %q", hash)
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter != 210000 {
		t.Errorf("iterations %q, want 210000", parts[1])
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) != 16 {
		t.Fatalf("salt %q: %d bytes, %v", parts[2], len(salt), err)
	}
	dk, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(dk) != 32 {
		t.Fatalf("derived key %q: %d bytes, %v", parts[3], len(dk), err)
	}
	// The stored key is plain PBKDF2-HMAC-SHA256 as computed by crypto/pbkdf2.
	want, err := pbkdf2.Key(sha256.New, pw, salt, iter, 32)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(dk, want) {
		t.Errorf("derived key %x, crypto/pbkdf2 gives %x", dk, want)
	}

	if !CheckPassword(hash, pw) {
		t.Error("correct password rejected")
	}
	if CheckPassword(hash, pw+" ") {
		t.Error("wrong password accepted")
	}

	// Salts are random: the same password hashes differently each time.
	hash2, err := HashPassword(pw)
	if err != nil {
		t.Fatal(err)
	}
	if hash2 == hash || strings.Split(hash2, "$")[2] == parts[2] {
		t.Error("two hashes of the same password share a salt")
	}
}

// TestCheckPasswordKnownAnswer uses the widely published PBKDF2-HMAC-SHA256
// test vector P="password", S="salt", c=4096, dkLen=32.
// Spec: operation / Known answer
func TestCheckPasswordKnownAnswer(t *testing.T) {
	dk, _ := hex.DecodeString("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")
	enc := base64.RawStdEncoding
	hash := "pbkdf2-sha256$4096$" + enc.EncodeToString([]byte("salt")) + "$" + enc.EncodeToString(dk)
	if !CheckPassword(hash, "password") {
		t.Error("known-answer vector rejected")
	}
	for _, pw := range []string{"", "Password", "password ", "passwor"} {
		if CheckPassword(hash, pw) {
			t.Errorf("wrong password %q accepted", pw)
		}
	}
	// A shorter stored key is compared at its own length (first 20 bytes of
	// the same derivation), and one flipped bit is enough to fail.
	short := "pbkdf2-sha256$4096$" + enc.EncodeToString([]byte("salt")) + "$" + enc.EncodeToString(dk[:20])
	if !CheckPassword(short, "password") {
		t.Error("truncated known-answer vector rejected")
	}
	bad := append([]byte(nil), dk...)
	bad[31] ^= 1
	if CheckPassword("pbkdf2-sha256$4096$"+enc.EncodeToString([]byte("salt"))+"$"+enc.EncodeToString(bad), "password") {
		t.Error("tampered hash accepted")
	}
	if CheckPassword("pbkdf2-sha256$4095$"+enc.EncodeToString([]byte("salt"))+"$"+enc.EncodeToString(dk), "password") {
		t.Error("hash with a different iteration count accepted")
	}
	if CheckPassword("pbkdf2-sha256$4096$"+enc.EncodeToString([]byte("pepper"))+"$"+enc.EncodeToString(dk), "password") {
		t.Error("hash with a different salt accepted")
	}
}

// Spec: operation / Malformed hash
func TestCheckPasswordMalformedHash(t *testing.T) {
	enc := base64.RawStdEncoding
	salt := enc.EncodeToString([]byte("salt"))
	dk1, _ := pbkdf2.Key(sha256.New, "password", []byte("salt"), 1, 32)
	dk999, _ := pbkdf2.Key(sha256.New, "password", []byte("salt"), 999, 32)
	dk4096 := "xeR41ZKIyEGqUw22hFxMjZYok6ABzk4RpJY4c6qYE0o"
	cases := map[string]string{
		"empty":                  "",
		"plaintext":              "password",
		"too few fields":         "pbkdf2-sha256$4096$" + salt,
		"too many fields":        "pbkdf2-sha256$4096$" + salt + "$" + dk4096 + "$",
		"other scheme":           "pbkdf2-sha1$4096$" + salt + "$" + dk4096,
		"scheme case":            "PBKDF2-SHA256$4096$" + salt + "$" + dk4096,
		"iterations not numeric": "pbkdf2-sha256$lots$" + salt + "$" + dk4096,
		"iterations empty":       "pbkdf2-sha256$$" + salt + "$" + dk4096,
		"iterations negative":    "pbkdf2-sha256$-4096$" + salt + "$" + dk4096,
		"iterations zero":        "pbkdf2-sha256$0$" + salt + "$" + dk4096,
		"one iteration":          "pbkdf2-sha256$1$" + salt + "$" + enc.EncodeToString(dk1),
		"below minimum":          "pbkdf2-sha256$999$" + salt + "$" + enc.EncodeToString(dk999),
		"salt not base64":        "pbkdf2-sha256$4096$!!!$" + dk4096,
		"salt padded":            "pbkdf2-sha256$4096$" + salt + "==$" + dk4096,
		"key not base64":         "pbkdf2-sha256$4096$" + salt + "$***",
		"key url alphabet":       "pbkdf2-sha256$4096$" + salt + "$" + strings.NewReplacer("+", "-", "/", "_").Replace(dk4096) + "-_",
		// An empty stored key must never match (nothing to compare against).
		"empty key": "pbkdf2-sha256$4096$" + salt + "$",
	}
	// Sanity check of the fixture: the well-formed variant is accepted.
	if !CheckPassword("pbkdf2-sha256$4096$"+salt+"$"+dk4096, "password") {
		t.Fatal("fixture hash rejected")
	}
	for name, hash := range cases {
		for _, pw := range []string{"password", ""} {
			if CheckPassword(hash, pw) {
				t.Errorf("%s: CheckPassword(%q, %q) = true", name, hash, pw)
			}
		}
	}
}

// Spec: operation / Dummy check
func TestDummyCheck(t *testing.T) {
	// The dummy hash is a real hash (so checking it costs real time) of a
	// password nobody can type by accident.
	parts := strings.Split(dummyHash, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" || parts[1] != "210000" {
		t.Fatalf("dummy hash %q", dummyHash)
	}
	if CheckPassword(dummyHash, "x") || CheckPassword(dummyHash, "") {
		t.Error("dummy hash matches a trivial password")
	}
	DummyCheck() // must not panic
}

func TestDeleteClientRemovesConsents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutClient(&Client{ID: "web", Consent: true}, true); err != nil {
		t.Fatal(err)
	}
	alice := mustCreateUser(t, s, &User{Username: "alice", Consents: map[string]Consent{
		"web": {Scopes: []string{"openid"}}, "other": {Scopes: []string{"email"}}}})

	// A delete that cannot be saved keeps the client and the consents.
	unblock := blockWrites(t, path)
	if err := s.DeleteClient("web"); err == nil {
		t.Fatal("delete with a blocked store succeeded")
	}
	if u, _ := s.User(alice.ID); len(u.Consents) != 2 {
		t.Fatalf("consents after a failed delete: %v", u.Consents)
	}
	unblock()

	if err := s.DeleteClient("web"); err != nil {
		t.Fatal(err)
	}
	u, _ := s.User(alice.ID)
	if _, ok := u.Consents["web"]; ok || len(u.Consents) != 1 {
		t.Fatalf("consents after deleting web: %v", u.Consents)
	}
}

func TestUserByEmail(t *testing.T) {
	t.Parallel()
	s, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []*User{{Username: "zed", Email: "Shared@X.test"}, {Username: "amy", Email: "shared@x.test"}, {Username: "bo"}} {
		if _, err := s.CreateUser(u); err != nil {
			t.Fatal(err)
		}
	}
	// Any letter case; with two users on one address, the first by username.
	if u, err := s.UserByEmail("SHARED@x.TEST"); err != nil || u.Username != "amy" {
		t.Fatalf("shared address: %v %v", u, err)
	}
	for _, missing := range []string{"", "nobody@x.test"} {
		if _, err := s.UserByEmail(missing); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q: %v", missing, err)
		}
	}
}

// Spec: oauth-clients / FAPI client in the configuration
func TestClientFAPIStored(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "store.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for id, mode := range map[string]string{"bank": "2.0-message-signing", "web": ""} {
		if err := s.PutClient(&Client{ID: id, FAPI: mode}, true); err != nil {
			t.Fatal(err)
		}
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	bank, _ := s.Client("bank")
	web, _ := s.Client("web")
	if bank.FAPI != "2.0-message-signing" || !bank.IsFAPI() || !bank.FAPIMessageSigning() {
		t.Errorf("bank: %q %v %v", bank.FAPI, bank.IsFAPI(), bank.FAPIMessageSigning())
	}
	if web.IsFAPI() || web.FAPIMessageSigning() {
		t.Error("web is FAPI")
	}
	raw, _ := os.ReadFile(path)
	if strings.Count(string(raw), `"fapi"`) != 1 {
		t.Errorf("fapi written for a client without it: %s", raw)
	}
}

// Spec: operation / Lower cost
func TestHashPasswordCost(t *testing.T) {
	for _, iter := range []int{1000, 5000} {
		hash, err := HashPasswordCost("pw", iter)
		if err != nil {
			t.Fatal(err)
		}
		if parts := strings.Split(hash, "$"); parts[1] != strconv.Itoa(iter) || !CheckPassword(hash, "pw") || CheckPassword(hash, "px") {
			t.Errorf("cost %d: %q", iter, hash)
		}
	}
	if hash, _ := HashPasswordCost("pw", 0); strings.Split(hash, "$")[1] != "210000" {
		t.Errorf("cost 0 is not the default: %q", hash)
	}
}

// Spec: operation / Import refused as a whole
func TestCreateUsers(t *testing.T) {
	st, _ := Open("")
	if _, err := st.CreateUser(&User{ID: "alice-1", Username: "alice"}); err != nil {
		t.Fatal(err)
	}
	created, err := st.CreateUsers([]*User{{Username: "bob"}, {ID: "carl-1", Username: "carl"}})
	if err != nil || len(created) != 2 || created[0].ID == "" || created[1].ID != "carl-1" || created[0].CreatedAt.IsZero() {
		t.Fatalf("create: %v %+v", err, created)
	}
	for _, c := range []struct {
		batch []*User
		want  string
	}{
		{[]*User{{Username: "dana"}, {Username: "ALICE"}}, `user "ALICE": already exists`},
		{[]*User{{Username: "dana"}, {Username: "Dana"}}, `user "Dana": already exists`},
		{[]*User{{Username: "dana"}, {ID: "alice-1", Username: "erin"}}, `user "erin": id "alice-1" already exists`},
		{[]*User{{Username: "dana", ID: "x"}, {ID: "x", Username: "erin"}}, `user "erin": id "x" already exists`},
		{[]*User{{Username: "dana"}, {Username: " "}}, "username is required"},
	} {
		if _, err := st.CreateUsers(c.batch); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("error %v, want %q", err, c.want)
		}
		if _, err := st.UserByUsername("dana"); err == nil {
			t.Fatalf("a refused batch (%q) left dana", c.want)
		}
	}
	if len(st.Users()) != 3 {
		t.Errorf("%d users", len(st.Users()))
	}
	// The batch is saved.
	path := filepath.Join(t.TempDir(), "store.json")
	fs, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs.CreateUsers([]*User{{Username: "x1"}, {Username: "x2"}}); err != nil {
		t.Fatal(err)
	}
	again, err := Open(path)
	if err != nil || len(again.Users()) != 2 {
		t.Errorf("after opening the file again: %v, %d users", err, len(again.Users()))
	}
}
