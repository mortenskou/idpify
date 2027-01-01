package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/store"
)

// Seeds with stored credentials (openspec change config-export).

// testPasskeyKey is a PKIX P-256 public key, base64 as JSON writes []byte.
func testPasskeyKey(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func TestSeedCredentials(t *testing.T) {
	t.Parallel()
	hash, _ := store.HashPassword("alice-pass")
	code, _ := store.HashPassword("1234")
	admin, _ := store.HashPassword("admin-pass")
	key := testPasskeyKey(t)
	c, err := Load(writeConfig(t, `{"admin": {"username": "admin", "password_hash": "`+admin+`"},
	  "users": [{"username": "alice", "password_hash": "`+hash+`", "ciba_user_code_hash": "`+code+`",
	    "passkeys": [{"id": "cred-1", "name": "Laptop", "public_key": "`+key+`", "alg": -7, "sign_count": 3, "user_verified": true}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	u := c.Users[0]
	if u.PasswordHash != hash || u.CIBAUserCodeHash != code || len(u.Passkeys) != 1 || u.Passkeys[0].ID != "cred-1" ||
		u.Passkeys[0].Alg != -7 || u.Passkeys[0].SignCount != 3 || len(u.Passkeys[0].PublicKey) == 0 || c.Admin.PasswordHash != admin {
		b, _ := json.Marshal(c.Users)
		t.Fatalf("seeds %s, admin hash %q", b, c.Admin.PasswordHash)
	}
}

// Spec: operation / Seed credential refused
func TestSeedCredentialsRefused(t *testing.T) {
	t.Parallel()
	hash, _ := store.HashPassword("alice-pass")
	key := testPasskeyKey(t)
	for _, c := range []struct{ name, users, admin, want string }{
		{"both forms", `{"username": "alice", "password": "p", "password_hash": "` + hash + `"}`, "", `user "alice": password and password_hash`},
		{"plain hash", `{"username": "alice", "password_hash": "plain"}`, "", `user "alice": password_hash`},
		{"both CIBA forms", `{"username": "alice", "ciba_user_code": "1234", "ciba_user_code_hash": "` + hash + `"}`, "", `user "alice": ciba_user_code and ciba_user_code_hash`},
		{"passkey key", `{"username": "alice", "passkeys": [{"id": "c", "public_key": "AAAA", "alg": -7}]}`, "", `user "alice": passkey "c"`},
		{"passkey alg", `{"username": "alice", "passkeys": [{"id": "c", "public_key": "` + key + `", "alg": -999}]}`, "", `user "alice": passkey "c"`},
		{"passkey id", `{"username": "alice", "passkeys": [{"public_key": "` + key + `", "alg": -7}]}`, "", `user "alice": passkey ""`},
		{"admin both", "", `"password": "p", "password_hash": "` + hash + `"`, "admin: password and password_hash"},
		{"admin plain hash", "", `"password_hash": "plain"`, "admin: password_hash"},
	} {
		admin := `"password": "pw"`
		if c.admin != "" {
			admin = c.admin
		}
		users := ""
		if c.users != "" {
			users = `, "users": [` + c.users + `]`
		}
		_, err := Load(writeConfig(t, `{"admin": {"username": "admin", `+admin+`}`+users+`}`))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want %q", c.name, err, c.want)
		}
	}
}
