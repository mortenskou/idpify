package server

import (
	"os"
	"testing"

	"github.com/mortenskou/idpify/internal/store"
)

// The server tests seed hundreds of servers, each hashing its users'
// passwords. They hash with the store's test cost; the store's own
// tests check the production cost. Their RSA keys come from fastRSAKeys.
func TestMain(m *testing.M) {
	store.FastHashesForTests()
	newRSAKey = fastRSAKeys()
	os.Exit(m.Run())
}
