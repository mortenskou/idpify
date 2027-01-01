package server

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// spLogoutAt sends the SP's unsigned LogoutRequest for alice's session with
// the given NotOnOrAfter attribute and returns the answer's status and body.
func (e *env) spLogoutAt(idx, notOnOrAfter string) (int, string) {
	e.t.Helper()
	lr := `<samlp:LogoutRequest ` + samlNS + ` ID="_lr" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" NotOnOrAfter="` + notOnOrAfter + `"><saml:Issuer>` + spEntity +
		`</saml:Issuer><saml:NameID>alice@x.test</saml:NameID><samlp:SessionIndex>` + idx + `</samlp:SessionIndex></samlp:LogoutRequest>`
	res, body := e.browser().get("/saml/slo?" + url.Values{"SAMLRequest": {deflateB64(lr)}}.Encode())
	return res.StatusCode, body
}

// Spec: saml / LogoutRequest with an unreadable expiry
// Spec: saml / Expired LogoutRequest without a time zone
// Spec: saml / Valid LogoutRequest without a time zone
func TestSAMLLogoutRequestExpiry(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, value string
		status      int
		want        string
	}{
		{"not a time", "tomorrow", 400, "NotOnOrAfter"},
		{"zone-less, expired", time.Now().UTC().Add(-time.Hour).Format("2006-01-02T15:04:05"), 400, "expired"},
		{"zone-less, valid", time.Now().UTC().Add(time.Hour).Format("2006-01-02T15:04:05"), 303, ""},
	} {
		e := newEnv(t)
		idx := e.samlAndWeb()
		st, body := e.spLogoutAt(idx, c.value)
		if st != c.status || !strings.Contains(body, c.want) {
			t.Errorf("%s: %d\n%s", c.name, st, body)
		}
		if live := len(e.sessionsOf("alice")) > 0; live != (c.status != 303) {
			t.Errorf("%s: session live %v after status %d", c.name, live, st)
		}
	}
}
