package server

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// Seeding never adopts an account made through self sign-up (openspec
// change seed-signed-up).

// signedUpEnv is a Firebase server with sign-up and its store on disk, in
// which taken@example.com signed up.
func signedUpEnv(t *testing.T) *env {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	e := newToolkit(t, `, "sign_up": true`, func(c *config.Config) { c.InMemory, c.DataDir = false, dir })
	if st, _, out := e.toolkit(toolkitSignUp+"?key=k", signUpBody("email", "taken@example.com", "password", "secret1"), nil); st != 200 {
		t.Fatalf("sign-up: %d %v", st, out)
	}
	return e
}

// Spec: operation / Seed names a signed-up account
func TestSeedRefusesSignedUpAccount(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*config.Config){
		"admin block": func(c *config.Config) { c.Admin.Username = "Taken@Example.com" },
		"overwrite seed": func(c *config.Config) {
			withOverwrite(c)
			c.Users = append(c.Users, config.UserSeed{Username: "taken@example.com", Password: "seeded-pass", Admin: true})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := signedUpEnv(t)
			err := e.restart(change)
			if err == nil || !strings.Contains(err.Error(), "taken@example.com") || !strings.Contains(err.Error(), "sign-up") {
				t.Fatalf("start: %v, want a refusal naming the signed-up account", err)
			}
		})
	}
	// A seed without overwrite leaves the account alone and starts.
	e := signedUpEnv(t)
	if err := e.restart(func(c *config.Config) {
		c.Users = append(c.Users, config.UserSeed{Username: "taken@example.com", Password: "seeded-pass", Admin: true})
	}); err != nil {
		t.Fatalf("start with a create-only seed: %v", err)
	}
	if u := e.user("taken@example.com"); u.Admin {
		t.Fatal("the signed-up account became an admin")
	}
}
