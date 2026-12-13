package config

import (
	"strings"
	"testing"
	"time"
)

// Mistakes in the configuration file that used to load silently (openspec
// change fix-config-validation).

// Spec: operation / Negative or zero lifetime
func TestLoadRejectsNonPositiveLifetimes(t *testing.T) {
	for _, field := range []string{"access_token_ttl", "id_token_ttl", "refresh_token_ttl", "session_ttl"} {
		for _, v := range []string{"-1h", "0s", "0h", "-1ns"} {
			_, err := Load(writeConfig(t, `{"tokens": {"`+field+`": "`+v+`"}, `+minimalAdmin+`}`))
			if err == nil {
				t.Errorf("%s %q accepted", field, v)
			} else if !strings.Contains(err.Error(), "tokens."+field+" must be greater than zero") {
				t.Errorf("%s %q: error %q does not name the setting", field, v, err)
			}
		}
	}
}

// Spec: operation / Lifetime left out
func TestLoadLifetimeLeftOut(t *testing.T) {
	c, err := Load(writeConfig(t, `{"tokens": {"id_token_ttl": "5m"}, `+minimalAdmin+`}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Tokens.IDTokenTTL.Duration != 5*time.Minute || c.Tokens.AccessTokenTTL.Duration != time.Hour ||
		c.Tokens.RefreshTokenTTL.Duration != 24*time.Hour || c.Tokens.SessionTTL.Duration != 8*time.Hour {
		t.Fatalf("lifetimes: %+v", c.Tokens)
	}
	// An empty tokens block, and the smallest positive lifetime.
	if c, err = Load(writeConfig(t, `{"tokens": {}, `+minimalAdmin+`}`)); err != nil || c.Tokens.SessionTTL.Duration != 8*time.Hour {
		t.Fatalf("empty tokens block: %+v %v", c, err)
	}
	if c, err = Load(writeConfig(t, `{"tokens": {"session_ttl": "1ns"}, `+minimalAdmin+`}`)); err != nil || c.Tokens.SessionTTL.Duration != 1 {
		t.Fatalf("1ns lifetime: %+v %v", c, err)
	}
}

// Spec: operation / Content after the JSON object
func TestLoadRejectsTrailingContent(t *testing.T) {
	for _, tail := range []string{`{"issuer": "http://other.test"}`, `garbage`, `]`, `}`, `null`, `,`} {
		_, err := Load(writeConfig(t, `{`+minimalAdmin+`}`+"\n"+tail))
		if err == nil {
			t.Errorf("trailing %q accepted", tail)
		} else if !strings.Contains(err.Error(), "unexpected content after the configuration object") {
			t.Errorf("trailing %q: error %q", tail, err)
		}
	}
}

// Spec: operation / Whitespace after the JSON object
func TestLoadAcceptsTrailingWhitespace(t *testing.T) {
	for _, tail := range []string{"", "\n", " \t\r\n\n  "} {
		if _, err := Load(writeConfig(t, " \n{"+minimalAdmin+"}"+tail)); err != nil {
			t.Errorf("trailing %q: %v", tail, err)
		}
	}
}

// Spec: operation / Duplicate username
// Spec: operation / User with the admin's username
// Spec: operation / Duplicate client or service provider
func TestLoadRejectsDuplicateEntries(t *testing.T) {
	for name, c := range map[string]struct{ body, want string }{
		"users":          {`"users": [{"username": "alice"}, {"username": "bob"}, {"username": "alice"}]`, `duplicate user "alice"`},
		"users by case":  {`"users": [{"username": "alice"}, {"username": "Alice"}]`, `duplicate user "Alice"`},
		"admin's name":   {`"users": [{"username": "admin"}]`, `user "admin" has the admin's username`},
		"admin by case":  {`"users": [{"username": "ADMIN"}]`, `user "ADMIN" has the admin's username`},
		"clients":        {`"clients": [{"client_id": "web", "public": true}, {"client_id": "web", "client_secret": "s"}]`, `duplicate client "web"`},
		"service provs.": {`"service_providers": [{"entity_id": "http://sp", "acs_urls": ["http://sp/a"]}, {"entity_id": "http://sp", "acs_urls": ["http://sp/b"]}]`, `duplicate service provider "http://sp"`},
	} {
		_, err := Load(writeConfig(t, `{`+minimalAdmin+`, `+c.body+`}`))
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q, want %q", name, err, c.want)
		}
	}
	// Spec: operation / Distinct entries
	// Client IDs and entity IDs are compared exactly, as the store does.
	ok := `"users": [{"username": "alice"}, {"username": "bob"}],
		"clients": [{"client_id": "web", "public": true}, {"client_id": "Web", "public": true}],
		"service_providers": [{"entity_id": "http://sp", "acs_urls": ["http://sp/a"]}, {"entity_id": "http://SP", "acs_urls": ["http://sp/a"]}]`
	if _, err := Load(writeConfig(t, `{`+minimalAdmin+`, `+ok+`}`)); err != nil {
		t.Errorf("distinct entries: %v", err)
	}
}
