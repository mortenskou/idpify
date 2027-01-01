package store

import (
	"fmt"
	"strings"
	"testing"
)

// Finding users scans without copying every user (openspec change
// find-user-without-copies).

// Spec: operation / Finding a user copies only the match
// Not parallel: testing.AllocsPerRun refuses to run in a parallel test.
func TestFindUser(t *testing.T) {
	s, _ := Open("")
	for i := range 1000 {
		if _, err := s.CreateUser(&User{Username: fmt.Sprintf("u%04d", i), Email: fmt.Sprintf("team%d@x.test", i%3)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.CreateUser(&User{Username: "Bob", Email: "shared@x.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser(&User{Username: "alice", Email: "SHARED@x.test"}); err != nil {
		t.Fatal(err)
	}
	shared := func(u *User) bool { return strings.EqualFold(u.Email, "shared@x.test") }

	// The first match by username, ignoring case, as a scan of Users() finds.
	u, err := s.FindUser(shared)
	if err != nil || u.Username != "alice" {
		t.Fatalf("FindUser: %v %v, want alice", u, err)
	}
	if _, err := s.FindUser(func(*User) bool { return false }); err != ErrNotFound {
		t.Fatalf("no match: %v", err)
	}
	// The result is a copy.
	u.Email = "changed@x.test"
	if v, _ := s.FindUser(shared); v == nil || v.Username != "alice" {
		t.Fatal("changing the result changed the store")
	}
	// Every match, in username order.
	if all := s.MatchUsers(shared); len(all) != 2 || all[0].Username != "alice" || all[1].Username != "Bob" {
		t.Fatalf("MatchUsers: %v", all)
	}
	if n := s.UserCount(); n != 1002 {
		t.Fatalf("UserCount %d", n)
	}
	// Only the match is copied: a scan of 1002 users allocates about as
	// much as copying one.
	if a := testing.AllocsPerRun(20, func() { s.FindUser(shared) }); a > 100 {
		t.Fatalf("FindUser made %v allocations, as if it copied every user", a)
	}
	if a := testing.AllocsPerRun(20, func() { s.UserCount() }); a != 0 {
		t.Fatalf("UserCount made %v allocations", a)
	}
}
