package server

import (
	"sync/atomic"
	"testing"

	"github.com/mortenskou/idpify/internal/store"
)

// Every refused password costs one hash at the configured cost (openspec
// change password-check-cost).

// Spec: sign-in / Every refused password costs one hash
func TestPasswordCheckCostsOneHash(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withLockout(1))
	var n atomic.Int32
	e.srv.setHooks(func(h *testHooks) { h.hashChecked = func() { n.Add(1) } })
	try := func(what, user, pw string) {
		t.Helper()
		b := e.browser()
		_, body := b.follow(b.get("/account"))
		n.Store(0)
		b.password(body, user, pw)
		if got := n.Load(); got != 1 {
			t.Errorf("%s: %d hash checks, want 1", what, got)
		}
	}
	try("unknown user", "nobody", "x")
	if _, err := e.srv.store.UpdateUser(e.user("bob").ID, func(u *store.User) error { u.PasswordHash = ""; return nil }); err != nil {
		t.Fatal(err)
	}
	try("user without a password", "bob", "x")
	try("wrong password", "alice", "wrong")
	try("locked account", "alice", "alice-pass")
}
