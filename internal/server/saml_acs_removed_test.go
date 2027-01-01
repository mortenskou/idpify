package server

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

// A stored SAML request answers only an ACS URL the service provider still
// has (openspec change saml-acs-registered).

// Spec: saml / A stored request answers only a registered ACS URL
func TestSAMLStoredRequestRemovedACS(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	sp, err := e.srv.store.SP("http://sp.test/metadata")
	if err != nil {
		t.Fatal(err)
	}
	sp.ACSURLs = append(sp.ACSURLs, "http://sp.test/old-acs")
	if err := e.srv.store.PutSP(sp, sp.EntityID, false); err != nil {
		t.Fatal(err)
	}
	b := e.browser()
	req := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req9" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" AssertionConsumerServiceURL="http://sp.test/old-acs"><saml:Issuer>http://sp.test/metadata</saml:Issuer></samlp:AuthnRequest>`
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.DefaultCompression)
	w.Write([]byte(req))
	w.Close()
	_, body := b.follow(b.get("/saml/sso?" + url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(buf.Bytes())}}.Encode()))

	sp, _ = e.srv.store.SP("http://sp.test/metadata")
	sp.ACSURLs = []string{"http://sp.test/acs"}
	if err := e.srv.store.PutSP(sp, sp.EntityID, false); err != nil {
		t.Fatal(err)
	}
	res, body := b.follow(b.password(body, "alice", "alice-pass"))
	if res.StatusCode != 400 || strings.Contains(body, "old-acs\"") || strings.Contains(body, "SAMLResponse") {
		t.Fatalf("answer to a removed ACS URL: %d %s", res.StatusCode, body)
	}
}
