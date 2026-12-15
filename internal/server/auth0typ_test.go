package server

import (
	"net/url"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// Spec: emulation-profiles / Auth0 opaque token survives a restart
func TestAuth0OpaqueTokenPersisted(t *testing.T) {
	t.Parallel()
	e, _ := persistEnv(t, func(c *config.Config) {
		c.Emulate.Profile = config.ProfileAuth0
		auth0Clients(c)
	})
	at := e.testToken("web", "alice", "openid email")["access_token"].(string)
	if st, _ := e.userinfo(at); st != 200 {
		t.Fatalf("before the restart: %d", st)
	}
	e.crashRestart(nil)
	if st, out := e.userinfo(at); st != 200 || out["email"] != "alice@x.test" {
		t.Fatalf("after a restart: %d %v", st, out)
	}
}

// Spec: emulation-profiles / Auth0 token profile access token
func TestAuth0AccessTokenTypJWT(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Block, nil)
	tok := e.auth0Flow("alice", "alice-pass", url.Values{"audience": {"api"}, "scope": {"openid read:messages"}})
	at := tok["access_token"].(string)
	if h := jwtHeader(t, at); h["typ"] != "JWT" {
		t.Fatalf("typ %v", h["typ"])
	}
	if c := e.idClaims(at); c["azp"] != "web" || c["jti"] == nil {
		t.Fatalf("claims %v", c)
	}
	if st, _ := e.userinfo(at); st != 200 {
		t.Fatalf("userinfo: %d", st)
	}
}

// Spec: emulation-profiles / RFC 9068 token profile access token
func TestAuth0AccessTokenTypRFC9068(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Block, auth0Set(func(a *config.Auth0Settings) {
		a.AccessTokenProfiles = map[string]string{"api": "rfc9068"}
	}))
	tok := e.auth0Flow("alice", "alice-pass", url.Values{"audience": {"api"}, "scope": {"openid read:messages"}})
	at := tok["access_token"].(string)
	if h := jwtHeader(t, at); h["typ"] != "at+jwt" {
		t.Fatalf("typ %v", h["typ"])
	}
	if c := e.idClaims(at); c["azp"] != nil || c["client_id"] != "web" || c["jti"] == nil {
		t.Fatalf("claims %v", c)
	}
	if st, _ := e.userinfo(at); st != 200 {
		t.Fatalf("userinfo: %d", st)
	}
}

// Spec: emulation-profiles / ID token refused as an access token
func TestAuth0IDTokenNotAccessToken(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Block, func(c *config.Config) {
		c.Users[0].Claims = map[string]any{"jti": "custom-jti", "client_id": "web"}
	})
	tok := e.auth0Flow("alice", "alice-pass", url.Values{"audience": {"api"}, "scope": {"openid read:messages"}})
	id := tok["id_token"].(string)
	if c := e.idClaims(id); c["jti"] != nil {
		t.Fatalf("ID token has jti %v", c["jti"])
	}
	if st, _ := e.userinfo(id); st != 401 {
		t.Fatalf("ID token at userinfo: %d", st)
	}
	if st, info := e.userinfo(tok["access_token"].(string)); st != 200 || info["jti"] != nil {
		t.Fatalf("userinfo: %d %v", st, info)
	}
}
