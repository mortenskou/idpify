package server

import (
	"strings"
	"testing"
	"time"
)

// A bulk import is provisioned in one run per target: every new user, then
// each of their groups once (openspec change scim-bulk-linear).

// countLines counts the requests that start with prefix.
func countLines(f *fakeSCIM, prefix string) int {
	n := 0
	for _, l := range f.lines() {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

// Spec: operation / An import is provisioned in one run per target
func TestBulkProvisionedInOneRun(t *testing.T) {
	t.Parallel()
	t.Run("groups once", func(t *testing.T) {
		t.Parallel()
		f := newFakeSCIM(t)
		s := newSCIMEnv(t, f, withGroups, withAPI)
		if st, body := s.testAPICall("POST", "/test/users/generate", apiKey, `{"count": 30, "username": "load{n}", "groups": ["load"]}`); st != 201 {
			t.Fatalf("generate: %d %s", st, body)
		}
		if n := countLines(f, "POST /Users"); n != 30 {
			t.Errorf("%d users created, want 30", n)
		}
		if n := countLines(f, "POST /Groups") + countLines(f, "PATCH /Groups/"); n != 2 {
			t.Errorf("%d group requests, want 2 (create, then add the 30 members):\n%s", n, strings.Join(f.lines(), "\n"))
		}
		if _, g := f.group("load"); g == nil || len(g.Members) != 30 {
			t.Fatalf("group at the app: %+v", g)
		}
	})
	// Spec: operation / An unreachable app costs one timeout per import
	t.Run("unreachable app costs one timeout", func(t *testing.T) {
		t.Parallel()
		f := newFakeSCIM(t)
		s := newSCIMEnv(t, f, nil, withAPI)
		s.srv.scimTimeout.Store(int64(200 * time.Millisecond))
		f.answer("POST /Users", scimAnswer{status: 201, delay: 3 * time.Second})
		if st, body := s.testAPICall("POST", "/test/users/generate", apiKey, `{"count": 5, "username": "down{n}"}`); st != 201 || strings.Contains(body, `"failed":0`) {
			t.Fatalf("generate: %d %s", st, body)
		}
		if n := countLines(f, "POST /Users"); n != 1 {
			t.Errorf("%d creations sent to an app that timed out, want 1", n)
		}
	})
}
