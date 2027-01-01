package server

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
)

// SAML responses through the test API (openspec change
// saml-test-response).

type testSAMLAnswer struct {
	SAMLResponse string `json:"saml_response"`
	ACSURL       string `json:"acs_url"`
	RelayState   string `json:"relay_state"`
	SessionIndex string `json:"session_index"`
	NameID       string `json:"name_id"`
}

// testSAML asks the test API for a SAML Response and returns the answer
// and the decoded XML, failing unless the status is 200.
func (e *env) testSAML(body string) (testSAMLAnswer, string) {
	e.t.Helper()
	st, out := e.testAPICall("POST", "/test/saml/response", apiKey, body)
	if st != 200 {
		e.t.Fatalf("SAML response: %d %s", st, out)
	}
	var a testSAMLAnswer
	if err := json.Unmarshal([]byte(out), &a); err != nil {
		e.t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(a.SAMLResponse)
	if err != nil {
		e.t.Fatalf("saml_response is not base64: %v", err)
	}
	return a, string(raw)
}

func attrOf(xml, name, attr string) string {
	m := regexp.MustCompile(`<` + name + `[^>]* ` + attr + `="([^"]*)"`).FindStringSubmatch(xml)
	if m == nil {
		return ""
	}
	return m[1]
}

// Spec: operation / SAML response for a service provider
func TestTestSAMLResponse(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	a, xml := e.testSAML(`{"entity_id": "` + spEntity + `", "username": "alice"}`)
	if a.ACSURL != "http://sp.test/acs" || attrOf(xml, "samlp:Response", "Destination") != a.ACSURL {
		t.Errorf("acs_url %q, Destination %q", a.ACSURL, attrOf(xml, "samlp:Response", "Destination"))
	}
	if strings.Contains(xml, "InResponseTo=") {
		t.Error("the Response has an InResponseTo")
	}
	if !strings.Contains(xml, "<saml:Audience>"+spEntity+"</saml:Audience>") {
		t.Error("the SP is not the Audience")
	}
	if m := reNameID.FindStringSubmatch(xml); m == nil || m[2] != "alice@x.test" || a.NameID != "alice@x.test" {
		t.Errorf("NameID %v, name_id %q", m, a.NameID)
	}
	if got := samlAttrs(xml)["amr"]; got != "pwd" {
		t.Errorf("amr %q", got)
	}
	if !strings.Contains(xml, saml.ACPasswordProtected) {
		t.Error("not the PasswordProtectedTransport context")
	}
	if a.SessionIndex == "" || attrOf(xml, "saml:AuthnStatement", "SessionIndex") != a.SessionIndex {
		t.Errorf("session_index %q, SessionIndex %q", a.SessionIndex, attrOf(xml, "saml:AuthnStatement", "SessionIndex"))
	}
	if err := saml.VerifyXMLSignature([]byte(reAssertion.FindString(xml)), e.idpCert()); err != nil {
		t.Errorf("assertion signature: %v", err)
	}
}

// Spec: operation / SAML response options carried
func TestTestSAMLResponseOptions(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.ACSURLs = append(sp.ACSURLs, "http://sp.test/acs2") })
	a, xml := e.testSAML(`{"entity_id": "` + spEntity + `", "username": "alice", "acs_url": "http://sp.test/acs2",
		"in_response_to": "_req1", "relay_state": "back-to-page", "session_index": "_idx1", "amr": ["pwd", "otp"]}`)
	if got := attrOf(xml, "samlp:Response", "Destination"); got != "http://sp.test/acs2" || a.ACSURL != got {
		t.Errorf("Destination %q, acs_url %q", got, a.ACSURL)
	}
	if got := attrOf(xml, "samlp:Response", "InResponseTo"); got != "_req1" {
		t.Errorf("InResponseTo %q", got)
	}
	if got := attrOf(xml, "saml:AuthnStatement", "SessionIndex"); got != "_idx1" || a.SessionIndex != "_idx1" {
		t.Errorf("SessionIndex %q, session_index %q", got, a.SessionIndex)
	}
	if !strings.Contains(xml, saml.ACRefedsMFA) {
		t.Error("not the REFEDS MFA context")
	}
	if a.RelayState != "back-to-page" {
		t.Errorf("relay_state %q", a.RelayState)
	}
}

// Spec: operation / Service provider settings apply to test responses
func TestTestSAMLResponseSPSettings(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	spKey, spCert := spKeyPair(t)
	e.addSAMLSP("http://enc.test/metadata", func(sp *store.ServiceProvider) {
		sp.EncryptAssertions, sp.EncryptionCertificate = true, spCert
		sp.EncryptionMethod, sp.KeyTransport = saml.EncAES256GCM, saml.KeyRSAOAEPMGF1P
	})
	_, xml := e.testSAML(`{"entity_id": "http://enc.test/metadata", "username": "alice"}`)
	if strings.Contains(xml, "<saml:Assertion") || !strings.Contains(xml, "<saml:EncryptedAssertion") {
		t.Fatal("assertion not encrypted")
	}
	cvs := regexp.MustCompile(`<xenc:CipherValue>([^<]+)</xenc:CipherValue>`).FindAllStringSubmatch(xml, -1)
	if len(cvs) != 2 {
		t.Fatalf("want 2 CipherValues, got %d", len(cvs))
	}
	encKey, _ := base64.StdEncoding.DecodeString(cvs[0][1])
	data, _ := base64.StdEncoding.DecodeString(cvs[1][1])
	plain, err := saml.DecryptAssertion(saml.EncAES256GCM, saml.KeyRSAOAEPMGF1P, encKey, data, spKey)
	if err != nil || !strings.Contains(string(plain), ">alice@x.test</saml:NameID>") {
		t.Fatalf("decrypted: %v %.200s", err, plain)
	}

	e.addSAMLSP("http://bad.test/metadata", func(sp *store.ServiceProvider) { sp.Fault = "bad_signature" })
	_, xml = e.testSAML(`{"entity_id": "http://bad.test/metadata", "username": "alice"}`)
	if err := saml.VerifyXMLSignature([]byte(reAssertion.FindString(xml)), e.idpCert()); err == nil {
		t.Error("the bad_signature assertion verifies")
	}
}

// Spec: operation / No session from a test response
func TestTestSAMLResponseNoSession(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	e.testSAML(`{"entity_id": "` + spEntity + `", "username": "alice"}`)
	n := 0
	e.srv.sessions.each(func(string, *Session) { n++ })
	if n != 0 {
		t.Errorf("%d sessions", n)
	}
}

// Spec: operation / Refused SAML response requests
func TestTestSAMLResponseRefused(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	if _, err := e.srv.store.UpdateUser(e.user("bob").ID, func(u *store.User) error { u.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	sp := `"entity_id": "` + spEntity + `", `
	for _, c := range []struct {
		body   string
		status int
		want   string
	}{
		{`{"entity_id": "http://nobody.test", "username": "alice"}`, 404, "http://nobody.test"},
		{`{` + sp + `"username": "nobody"}`, 404, "nobody"},
		{`{` + sp + `"username": "bob"}`, 400, "disabled"},
		{`{` + sp + `"username": "alice", "acs_url": "http://evil.test/acs"}`, 400, "acs_url"},
		{`{` + sp + `"username": "alice", "amr": ["face"]}`, 400, "amr"},
		{`{` + sp + `"username": "alice", "in_response_to": "` + strings.Repeat("a", 257) + `"}`, 400, "in_response_to"},
		{`{` + sp + `"username": "alice", "relay_state": "` + strings.Repeat("r", 8193) + `"}`, 400, "relay_state"},
		{`{` + sp + `"username": "alice", "session_index": "a\nb"}`, 400, "session_index"},
		{`not json`, 400, "JSON"},
	} {
		st, out := e.testAPICall("POST", "/test/saml/response", apiKey, c.body)
		var body map[string]string
		json.Unmarshal([]byte(out), &body)
		if st != c.status || !strings.Contains(body["error_description"], c.want) {
			t.Errorf("%.60s: %d %s", c.body, st, out)
		}
	}
	if st, _ := e.testAPICall("POST", "/test/saml/response", "", `{`+sp+`"username": "alice"}`); st != 401 {
		t.Errorf("without the key: %d", st)
	}
}
