package config

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

// config.Marshal (openspec change config-export).

// Spec: operation / Literal text that looks like a variable
func TestMarshalRoundTrip(t *testing.T) {
	t.Parallel()
	example, err := os.ReadFile("../../config.example.json")
	if err != nil {
		t.Fatal(err)
	}
	docs := map[string]string{
		"config.example.json": string(example),
		"rich": `{"issuer": "https://idp.test", "admin": {"username": "admin", "password": "pw", "mfa": "required"},
		  "emulate": {"profile": "github", "github": {"expiring_tokens": false}},
		  "tokens": {"access_token_ttl": "2h"},
		  "signing": {"rotation": {"every": "24h"}, "previous_keys": 2},
		  "lockout": {"attempts": 3, "duration": "1m"},
		  "rate_limits": [{"endpoints": ["token"], "limit": 5, "window": "1m"}],
		  "users": [{"id": "u-1", "username": "alice", "password": "a$${b}", "name": "Price $${AMOUNT}", "claims": {"note": "x $${Y} <&>", "n": 3, "list": [1, "two"]}, "groups": ["a"]}],
		  "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["https://app.test/cb"], "consent": true}]}`,
	}
	for name, doc := range docs {
		c1, err := Parse(name, []byte(doc))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out, err := Marshal(c1, nil)
		if err != nil {
			t.Fatalf("%s: Marshal: %v", name, err)
		}
		c2, err := Parse(name+" marshalled", out)
		if err != nil {
			t.Fatalf("%s: the marshalled document does not load: %v\n%s", name, err, out)
		}
		if !reflect.DeepEqual(c1, c2) {
			t.Errorf("%s: round trip changed the configuration\n%s", name, out)
		}
	}
	c, _ := Parse("rich", []byte(docs["rich"]))
	out, _ := Marshal(c, nil)
	s := string(out)
	// Zero values are left out, an explicit false behind a pointer is kept,
	// and literal ${ is escaped.
	for _, want := range []string{`"expiring_tokens": false`, `"name": "Price $${AMOUNT}"`, `"note": "x $${Y} <&>"`} {
		if !strings.Contains(s, want) {
			t.Errorf("marshalled document lacks %s:\n%s", want, s)
		}
	}
	if strings.Contains(s, `"public": false`) || strings.Contains(s, `"post_logout_redirect_uris"`) {
		t.Errorf("zero values written:\n%s", s)
	}
	// A reference given to Marshal is written as ${NAME}, not escaped.
	c.Users[0].Password = "\x00ref-1"
	out, _ = Marshal(c, map[string]string{"\x00ref-1": "IDP_USER_ALICE_PASSWORD"})
	if !strings.Contains(string(out), `"password": "${IDP_USER_ALICE_PASSWORD}"`) {
		t.Errorf("reference not written:\n%s", out)
	}
}
