package server

import "github.com/mortenskou/idpify/internal/store"

// hashPassword hashes a password (or CIBA user code) with the configured
// cost (password_hashing.iterations). Every hash the server makes goes
// through it (TestHashPasswordThroughServer).
func (s *Server) hashPassword(pw string) (string, error) {
	return store.HashPasswordCost(pw, s.cfg.HashIterations())
}

// dummyCheck costs about as much as checking a real password, for an
// unknown username: its hash has the configured cost too, so the time
// does not tell which usernames exist.
func (s *Server) dummyCheck() { s.hashCheck("", "") }

// hashCheck checks pw against hash, or, for an empty hash (a user
// without a password), checks the dummy hash and fails, so every check
// costs one hash at the configured cost.
func (s *Server) hashCheck(hash, pw string) bool {
	s.hook(func(h *testHooks) func() { return h.hashChecked })
	if hash == "" {
		store.CheckPassword(s.dummyHash, "x")
		return false
	}
	return store.CheckPassword(hash, pw)
}
