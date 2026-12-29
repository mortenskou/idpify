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

// Tests added while writing the baseline specs (openspec change
// baseline-specs) for SAML scenarios that had no test.

func TestSAMLSignatureCheckedEvenWhenNotRequired(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, spCert := spKeyPair(t)
	otherKey, _ := spKeyPair(t)
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.Certificate, sp.RequireSignedRequests = spCert, false })

	// Spec: saml / Invalid signature when not required
	res, body := e.browser().get("/saml/sso?" + signedQuery(t, "SAMLRequest", authnRequest("_a", "", ""), "", otherKey))
	wantStatus(t, "wrong-key signature, signing optional", res, body, 400, "Request signature invalid")
}

// A parameter name can be percent-encoded. The handlers read decoded names,
// so a forged message under "SAMLReques%74" placed ahead of a genuinely
// signed "SAMLRequest" is the one they would act on. The signature check
// must refuse such a query (openspec change fix-redirect-signature-bypass).

// Spec: saml / Forged AuthnRequest at the sign-on endpoint
func TestSAMLRedirectForgedAuthnRequestBesideSignedOne(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	spKey, spCert := spKeyPair(t)
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.Certificate, sp.RequireSignedRequests = spCert, true })
	genuine := signedQuery(t, "SAMLRequest", authnRequest("_genuine", "", ""), "", spKey)

	// The genuine link works.
	res, _ := e.browser().get("/saml/sso?" + genuine)
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/saml/resume?req=") {
		t.Fatalf("genuine signed request: %d %s", res.StatusCode, res.Header.Get("Location"))
	}

	forged := "SAMLReques%74=" + url.QueryEscape(deflateB64(authnRequest("_forged", `ForceAuthn="true"`, "")))
	for where, q := range map[string]string{"before": forged + "&" + genuine, "after": genuine + "&" + forged} {
		b := e.browser()
		res, body := b.get("/saml/sso?" + q)
		wantStatus(t, "forged AuthnRequest "+where+" the signed one", res, body, 400, "Request signature invalid")
		n := 0
		e.srv.pending.each(func(string, *Pending) { n++ })
		if n != 1 { // the genuine request above
			t.Fatalf("forged AuthnRequest %s the signed one started a sign-in (%d pending)", where, n)
		}
	}

	// The same for an unsigned RelayState slipped in under an encoded name.
	res, body := e.browser().get("/saml/sso?" + genuine + "&RelayStat%65=evil")
	wantStatus(t, "forged RelayState", res, body, 400, "Request signature invalid")
}

// Spec: saml / Forged LogoutRequest at the logout endpoint
func TestSAMLRedirectForgedLogoutRequestBesideSignedOne(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	spKey, spCert := spKeyPair(t)
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.Certificate, sp.RequireSignedRequests = spCert, true })
	b, _ := e.signIn("alice", "alice-pass")
	if res, _ := b.follow(b.get("/saml/idp-init?sp=" + url.QueryEscape(spEntity))); res.StatusCode != 200 {
		t.Fatalf("sign-in at the SP: %d", res.StatusCode)
	}
	logoutReq := func(nameID string) string {
		return saml.BuildLogoutRequest(spEntity, e.ts.URL+"/saml/slo", nameID, saml.NameIDEmail, "", time.Now()).Canonical()
	}
	// A signed LogoutRequest from the SP that names nobody who is signed in.
	genuine := signedQuery(t, "SAMLRequest", logoutReq("nobody@x.test"), "", spKey)
	forged := "SAMLReques%74=" + url.QueryEscape(deflateB64(logoutReq("alice@x.test")))

	for where, q := range map[string]string{"before": forged + "&" + genuine, "after": genuine + "&" + forged} {
		res, body := b.get("/saml/slo?" + q)
		wantStatus(t, "forged LogoutRequest "+where+" the signed one", res, body, 400, "Logout request signature invalid")
		if !b.holdsSession() {
			t.Fatalf("forged LogoutRequest %s the signed one ended the session", where)
		}
	}

	// Sanity: the forged message would end the session if it were accepted,
	// which is what a correctly signed one for alice does.
	res, _ := b.get("/saml/slo?" + signedQuery(t, "SAMLRequest", logoutReq("alice@x.test"), "", spKey))
	if res.StatusCode != 200 || b.holdsSession() {
		t.Fatalf("signed LogoutRequest for alice: %d, session alive=%v", res.StatusCode, b.holdsSession())
	}
}
