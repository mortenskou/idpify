package server

import (
	"testing"
)

// Spec: emulation-profiles / Google v2 userinfo
func TestGoogleUserinfoV2(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleBlock, nil)
	tok := e.testToken("web", "alice", "openid email profile")
	sub := e.claimsOf(tok, "id_token")["sub"]
	for _, p := range []string{"/oauth2/v2/userinfo", "/userinfo/v2/me"} {
		st, _, out := e.call("GET", p, nil, bearer(tok["access_token"].(string)))
		if st != 200 || out["id"] != sub || out["email"] != "alice@x.test" || out["verified_email"] != true || out["name"] != "Alice" {
			t.Errorf("%s: %d %v", p, st, out)
		}
		if _, ok := out["sub"]; ok {
			t.Errorf("%s has sub", p)
		}
		if _, ok := out["email_verified"]; ok {
			t.Errorf("%s has email_verified", p)
		}
	}
}

// Spec: emulation-profiles / v2 userinfo without the email scope
func TestGoogleUserinfoV2NoEmail(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleBlock, nil)
	tok := e.testToken("web", "alice", "openid profile")
	st, _, out := e.call("GET", "/oauth2/v2/userinfo", nil, bearer(tok["access_token"].(string)))
	if st != 200 || out["id"] == nil || out["name"] != "Alice" || out["email"] != nil || out["verified_email"] != nil {
		t.Fatalf("%d %v", st, out)
	}
}

// Spec: emulation-profiles / v2 userinfo with a bad token
func TestGoogleUserinfoV2BadToken(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleBlock, nil)
	st, h, _ := e.call("GET", "/oauth2/v2/userinfo", nil, bearer("ya29.not-a-token"))
	wantInvalidToken(t, "v2 userinfo", st, h)
}
