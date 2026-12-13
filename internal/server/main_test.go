package server

import (
	"os"
	"testing"

	"github.com/mortenskou/idpify/internal/store"
)

// The server tests seed hundreds of servers, each hashing its users'
// passwords. They hash with the store's test cost; the store's own
// tests check the production cost.
func TestMain(m *testing.M) {
	store.FastHashesForTests()
	os.Exit(m.Run())
}
