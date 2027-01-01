package server

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/store"
)

// A waiting request follows its application's MFA policy as it is when
// the request is answered (openspec change mfa-policy-at-resume).

// wantEnrollment fails unless the page is the enrollment of a second
// factor, not an answer to the application.
func wantEnrollment(t *testing.T, what string, code int, body string) {
	t.Helper()
	if code != 200 || !strings.Contains(body, "Set up two-step verification") {
		t.Fatalf("%s: want the enrollment page, got %d:\n%s", what, code, body)
	}
}

// Spec: sign-in / Policy raised while the request waits
func TestMFAPolicyRaisedWhileWaiting(t *testing.T) {
	t.Parallel()
	t.Run("oidc", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		b := e.browser()
		q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid"}}
		_, body := b.follow(b.get("/authorize?" + q.Encode()))
		if _, err := e.srv.store.UpdateClient("web", func(c *store.Client) error { c.MFA = store.MFARequired; return nil }); err != nil {
			t.Fatal(err)
		}
		res, body := b.follow(b.password(body, "alice", "alice-pass"))
		wantEnrollment(t, "oidc", res.StatusCode, body)
	})
	t.Run("saml", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		b := e.browser()
		req := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req7" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" AssertionConsumerServiceURL="http://sp.test/acs"><saml:Issuer>http://sp.test/metadata</saml:Issuer></samlp:AuthnRequest>`
		var buf bytes.Buffer
		w, _ := flate.NewWriter(&buf, flate.DefaultCompression)
		w.Write([]byte(req))
		w.Close()
		_, body := b.follow(b.get("/saml/sso?" + url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(buf.Bytes())}}.Encode()))
		sp, _ := e.srv.store.SP("http://sp.test/metadata")
		sp.MFA = store.MFARequired
		if err := e.srv.store.PutSP(sp, sp.EntityID, false); err != nil {
			t.Fatal(err)
		}
		res, body := b.follow(b.password(body, "alice", "alice-pass"))
		wantEnrollment(t, "saml", res.StatusCode, body)
	})
	t.Run("device", func(t *testing.T) {
		t.Parallel()
		e := newEnvCfg(t, withDevice)
		uc := e.deviceCode("openid")["user_code"].(string)
		b := e.browser()
		_, body := b.device(uc)
		if _, err := e.srv.store.UpdateClient("cli", func(c *store.Client) error { c.MFA = store.MFARequired; return nil }); err != nil {
			t.Fatal(err)
		}
		res, body := b.follow(b.password(body, "alice", "alice-pass"))
		wantEnrollment(t, "device", res.StatusCode, body)
	})
}
