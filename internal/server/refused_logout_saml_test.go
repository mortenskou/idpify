package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
)

// A sign-out refused for its return address still tells the session's SAML
// service providers (openspec change refused-logout-saml).

// Spec: saml / Refused sign-out still logs out at the service providers
func TestRefusedLogoutTellsSAMLProviders(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := newSOAPSP(t, "http://soap-r.test/metadata")
	e.addSOAPSP(p, nil)
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.SLOURL = "http://sp.test/slo" })
	b, _ := e.samlSignIn(p.entity, spEntity)
	res, _ := b.signOut("/logout?client_id=web&post_logout_redirect_uri=" + url.QueryEscape("http://evil.test/"))
	if r := p.request(e); r == nil || r.NameID.Value != "alice@x.test" {
		t.Fatalf("SOAP provider's LogoutRequest %+v", r)
	}
	loc, _ := url.Parse(res.Header.Get("Location"))
	if res.StatusCode != http.StatusSeeOther || loc.Host != "sp.test" || loc.Query().Get("SAMLRequest") == "" {
		t.Fatalf("browser sent to %d %s, want the front-channel provider's LogoutRequest", res.StatusCode, loc)
	}
	data, _ := saml.DecodeRedirect(loc.Query().Get("SAMLRequest"))
	req, err := saml.ParseLogoutRequest(data)
	if err != nil {
		t.Fatal(err)
	}
	answer := saml.BuildLogoutResponse(spEntity, e.ts.URL+"/saml/slo", req.ID, saml.StatusSuccess, "", time.Now()).Canonical()
	res, body := b.get("/saml/slo?" + url.Values{"SAMLResponse": {deflateB64(answer)}, "RelayState": {loc.Query().Get("RelayState")}}.Encode())
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "post_logout_redirect_uri") || strings.Contains(body, "evil.test/\"") {
		t.Fatalf("last page %d, want the refusal:\n%s", res.StatusCode, body)
	}
	if b.holdsSession() {
		t.Fatal("session still exists")
	}
}
