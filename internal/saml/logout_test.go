package saml

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

var idRe = regexp.MustCompile(`^_[0-9a-f]{40}$`)

func TestLogoutRequestRoundTrip(t *testing.T) {
	before := time.Now()
	n := BuildLogoutRequest("https://idp.test/metadata", "https://sp.test/slo?x=1&y=2", "a&b <alice>", NameIDPersistent, "_sess<1>", time.Now())
	x := n.Canonical()
	if !strings.HasPrefix(x, `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Destination="https://sp.test/slo?x=1&amp;y=2" ID="_`) {
		t.Fatalf("unexpected start: %.140s", x)
	}
	if n.Attr("Version") != "2.0" || !idRe.MatchString(n.Attr("ID")) {
		t.Fatalf("attributes: %+v", n.Attrs)
	}
	issued, err := time.Parse(time.RFC3339, n.Attr("IssueInstant"))
	if err != nil || issued.Before(before.Add(-2*time.Second)) || issued.After(time.Now().Add(2*time.Second)) {
		t.Fatalf("IssueInstant %q", n.Attr("IssueInstant"))
	}
	// Valid for five minutes.
	exp, err := time.Parse(time.RFC3339, n.Attr("NotOnOrAfter"))
	if err != nil || exp.Sub(issued) != 5*time.Minute {
		t.Fatalf("NotOnOrAfter %q (issued %v)", n.Attr("NotOnOrAfter"), issued)
	}
	// Schema order: Issuer, NameID, SessionIndex.
	if len(n.Children) != 3 || n.Children[0].Name != "saml:Issuer" || n.Children[1].Name != "saml:NameID" || n.Children[2].Name != "samlp:SessionIndex" {
		t.Fatalf("children: %s", x)
	}

	r, err := ParseLogoutRequest([]byte(x))
	if err != nil {
		t.Fatal(err)
	}
	if r.ID != n.Attr("ID") || r.Version != "2.0" || r.Destination != "https://sp.test/slo?x=1&y=2" || r.NotOnOrAfter != n.Attr("NotOnOrAfter") {
		t.Fatalf("attributes: %+v", r)
	}
	if r.Issuer != "https://idp.test/metadata" || r.NameID.Value != "a&b <alice>" || r.NameID.Format != NameIDPersistent {
		t.Fatalf("issuer/NameID: %+v", r)
	}
	if len(r.SessionIndexes) != 1 || r.SessionIndexes[0] != "_sess<1>" {
		t.Fatalf("SessionIndexes: %v", r.SessionIndexes)
	}

	// Without a session index the element is omitted.
	n = BuildLogoutRequest("idp", "https://sp.test/slo", "alice", NameIDEmail, "", time.Now())
	if strings.Contains(n.Canonical(), "SessionIndex") || len(n.Children) != 2 {
		t.Fatalf("unexpected SessionIndex: %s", n.Canonical())
	}
	r, err = ParseLogoutRequest([]byte(n.Canonical()))
	if err != nil || len(r.SessionIndexes) != 0 || r.NameID.Value != "alice" {
		t.Fatalf("no session index: %+v %v", r, err)
	}
	if m := BuildLogoutRequest("idp", "https://sp.test/slo", "alice", NameIDEmail, "", time.Now()); m.Attr("ID") == n.Attr("ID") {
		t.Fatal("ID reused")
	}
}

const logoutOpen = `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" `

func TestParseLogoutRequestDetails(t *testing.T) {
	// Several session indexes, whitespace around values, no NotOnOrAfter.
	x := logoutOpen + `ID="_lr1" Version="2.0">` + "\n  <saml:Issuer>\n   https://sp.test/metadata </saml:Issuer>\n" +
		`  <saml:NameID Format="` + NameIDEmail + `">  alice@example.test` + "\n</saml:NameID>" +
		`<samlp:SessionIndex>_s1</samlp:SessionIndex><samlp:SessionIndex>_s2</samlp:SessionIndex></samlp:LogoutRequest>`
	r, err := ParseLogoutRequest([]byte(x))
	if err != nil {
		t.Fatal(err)
	}
	if r.Issuer != "https://sp.test/metadata" || r.NameID.Value != "alice@example.test" || r.NotOnOrAfter != "" {
		t.Fatalf("trimming: %+v", r)
	}
	if strings.Join(r.SessionIndexes, ",") != "_s1,_s2" {
		t.Fatalf("SessionIndexes: %v", r.SessionIndexes)
	}

	withExpiry := func(ts time.Time) string {
		return logoutOpen + `ID="_lr1" Version="2.0" NotOnOrAfter="` + ts.UTC().Format(time.RFC3339) + `"><saml:Issuer>sp</saml:Issuer><saml:NameID>a</saml:NameID></samlp:LogoutRequest>`
	}
	// Still valid, and expired but inside the one-minute clock-skew grace.
	for _, d := range []time.Duration{time.Hour, time.Second, -30 * time.Second} {
		if _, err := ParseLogoutRequest([]byte(withExpiry(time.Now().Add(d)))); err != nil {
			t.Errorf("NotOnOrAfter now%+v rejected: %v", d, err)
		}
	}
	for _, d := range []time.Duration{-2 * time.Minute, -24 * time.Hour} {
		r, err := ParseLogoutRequest([]byte(withExpiry(time.Now().Add(d))))
		if err == nil || !strings.Contains(err.Error(), "expired") || r != nil {
			t.Errorf("NotOnOrAfter now%+v: %+v %v", d, r, err)
		}
	}
	// Fractional seconds and a numeric zone are valid xs:dateTime.
	frac := strings.Replace(withExpiry(time.Now().Add(-time.Hour)), `Z">`, `.123+00:00">`, 1)
	if !strings.Contains(frac, ".123+00:00") {
		t.Fatal("test bug: timestamp not rewritten")
	}
	if _, err := ParseLogoutRequest([]byte(frac)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("fractional expired timestamp: %v", err)
	}
}

func TestParseLogoutRequestErrors(t *testing.T) {
	body := `<saml:Issuer>sp</saml:Issuer><saml:NameID>a</saml:NameID></samlp:LogoutRequest>`
	cases := []struct{ name, xml, want string }{
		{"not_xml", `garbage`, "invalid LogoutRequest"},
		{"empty", ``, "invalid LogoutRequest"},
		{"truncated", logoutOpen + `ID="_1" Version="2.0"><saml:Issuer>sp`, "invalid LogoutRequest"},
		{"doctype", `<!DOCTYPE x SYSTEM "http://evil/x.dtd">` + logoutOpen + `ID="_1" Version="2.0">` + body, "DTDs are not allowed"},
		{"entity", logoutOpen + `ID="_1" Version="2.0"><!ENTITY x "y">` + body, "DTDs are not allowed"},
		{"wrong_root", strings.ReplaceAll(logoutOpen+`ID="_1" Version="2.0">`+body, "LogoutRequest", "LogoutResponse"), "invalid LogoutRequest"},
		{"wrong_namespace", strings.Replace(logoutOpen+`ID="_1" Version="2.0">`+body, "urn:oasis:names:tc:SAML:2.0:protocol", "urn:other", 1), "invalid LogoutRequest"},
		{"missing_id", logoutOpen + `Version="2.0">` + body, "needs ID and Issuer"},
		{"missing_issuer", logoutOpen + `ID="_1" Version="2.0"><saml:NameID>a</saml:NameID></samlp:LogoutRequest>`, "needs ID and Issuer"},
		{"blank_issuer", logoutOpen + `ID="_1" Version="2.0"><saml:Issuer> </saml:Issuer></samlp:LogoutRequest>`, "needs ID and Issuer"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err := ParseLogoutRequest([]byte(c.xml))
			wantErr(t, err, c.want)
			if r != nil {
				t.Fatalf("a request was returned together with an error: %+v", r)
			}
		})
	}
}

func TestLogoutResponseRoundTrip(t *testing.T) {
	n := BuildLogoutResponse("https://idp.test/metadata", "https://sp.test/slo", "_req7", StatusSuccess, StatusPartialLogout, time.Now())
	x := n.Canonical()
	if n.Attr("Version") != "2.0" || !idRe.MatchString(n.Attr("ID")) || n.Attr("Destination") != "https://sp.test/slo" || n.Attr("InResponseTo") != "_req7" {
		t.Fatalf("attributes: %+v", n.Attrs)
	}
	if issued, err := time.Parse(time.RFC3339, n.Attr("IssueInstant")); err != nil || time.Since(issued) > time.Minute || time.Until(issued) > time.Minute {
		t.Fatalf("IssueInstant %q", n.Attr("IssueInstant"))
	}
	// The second-level code is nested inside the top-level one.
	want := `<samlp:Status><samlp:StatusCode Value="` + StatusSuccess + `"><samlp:StatusCode Value="` + StatusPartialLogout + `"></samlp:StatusCode></samlp:StatusCode></samlp:Status>`
	if !strings.Contains(x, want) {
		t.Fatalf("status: %s", x)
	}
	if strings.Index(x, "<saml:Issuer") > strings.Index(x, "<samlp:Status>") {
		t.Fatal("Issuer must precede Status")
	}
	r, err := ParseLogoutResponse([]byte(x))
	if err != nil {
		t.Fatal(err)
	}
	// The parser reports the top-level code, not the nested one.
	if r.ID != n.Attr("ID") || r.InResponseTo != "_req7" || r.Issuer != "https://idp.test/metadata" || r.Status.Code.Value != StatusSuccess {
		t.Fatalf("parsed: %+v", r)
	}

	// No second-level code and no InResponseTo.
	n = BuildLogoutResponse("idp", "https://sp.test/slo", "", StatusResponder, "", time.Now())
	x = n.Canonical()
	if strings.Contains(x, "InResponseTo") || strings.Count(x, "<samlp:StatusCode") != 1 {
		t.Fatalf("optional content present: %s", x)
	}
	r, err = ParseLogoutResponse([]byte(x))
	if err != nil || r.InResponseTo != "" || r.Status.Code.Value != StatusResponder || r.Issuer != "idp" {
		t.Fatalf("parsed: %+v %v", r, err)
	}

	// An SP-style response: default namespace, whitespace around the issuer.
	sp := `<LogoutResponse xmlns="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r" Version="2.0" InResponseTo="_q">` +
		`<Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">` + "\n sp \n" + `</Issuer><Status><StatusCode Value="` + StatusRequester + `"/></Status></LogoutResponse>`
	r, err = ParseLogoutResponse([]byte(sp))
	if err != nil || r.Issuer != "sp" || r.InResponseTo != "_q" || r.Status.Code.Value != StatusRequester {
		t.Fatalf("SP-style: %+v %v", r, err)
	}
}

func TestParseLogoutResponseErrors(t *testing.T) {
	good := BuildLogoutResponse("idp", "https://sp.test/slo", "_q", StatusSuccess, "", time.Now()).Canonical()
	cases := []struct{ name, xml, want string }{
		{"not_xml", `garbage`, "invalid LogoutResponse"},
		{"truncated", good[:len(good)-10], "invalid LogoutResponse"},
		{"doctype", `<!DOCTYPE x [<!ELEMENT x ANY>]>` + good, "DTDs are not allowed"},
		{"entity", strings.Replace(good, "<saml:Issuer", `<!ENTITY x "y"><saml:Issuer`, 1), "DTDs are not allowed"},
		{"wrong_root", strings.ReplaceAll(good, "LogoutResponse", "LogoutRequest"), "invalid LogoutResponse"},
		{"wrong_namespace", strings.Replace(good, `xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"`, `xmlns:samlp="urn:other"`, 1), "invalid LogoutResponse"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err := ParseLogoutResponse([]byte(c.xml))
			wantErr(t, err, c.want)
			if r != nil {
				t.Fatalf("a response was returned together with an error: %+v", r)
			}
		})
	}
}

// A signed LogoutRequest/LogoutResponse from the IdP verifies independently,
// and parsing the signed form gives the same values.
func TestSignedLogoutMessages(t *testing.T) {
	id := rsaID(t, 0)
	req := BuildLogoutRequest("idp", "https://sp.test/slo", "alice", NameIDEmail, "_s1", time.Now())
	resp := BuildLogoutResponse("idp", "https://sp.test/slo", "_q", StatusSuccess, StatusPartialLogout, time.Now())
	for _, n := range []*Node{req, resp} {
		if err := Sign(n, id.key, id.der); err != nil {
			t.Fatal(err)
		}
		if n.Children[0].Name != "saml:Issuer" || n.Children[1].Name != "ds:Signature" {
			t.Fatalf("%s: signature not directly after Issuer", n.Name)
		}
		x := n.Canonical()
		if err := checkBuiltSignature(x, &id.key.PublicKey); err != nil {
			t.Fatalf("%s: %v", n.Name, err)
		}
		if err := VerifyXMLSignature([]byte(x), id.cert); err != nil {
			t.Fatalf("%s: %v", n.Name, err)
		}
	}
	r, err := ParseLogoutRequest([]byte(req.Canonical()))
	if err != nil || r.NameID.Value != "alice" || r.SessionIndexes[0] != "_s1" {
		t.Fatalf("signed request: %+v %v", r, err)
	}
	rr, err := ParseLogoutResponse([]byte(resp.Canonical()))
	if err != nil || rr.InResponseTo != "_q" || rr.Status.Code.Value != StatusSuccess {
		t.Fatalf("signed response: %+v %v", rr, err)
	}
}

func TestRedirectURL(t *testing.T) {
	id := rsaID(t, 0)
	msg := BuildLogoutRequest("https://idp.test/metadata", "https://sp.test/slo", "alice@example.test", NameIDEmail, "_s1", time.Now()).Canonical()
	relay := "state with spaces & symbols=+/?"
	for _, c := range []struct {
		name, endpoint, param, relay, wantPrefix string
	}{
		{"request_with_relay", "https://sp.test/slo", "SAMLRequest", relay, "https://sp.test/slo?SAMLRequest="},
		{"response_without_relay", "https://sp.test/slo", "SAMLResponse", "", "https://sp.test/slo?SAMLResponse="},
		{"endpoint_with_query", "https://sp.test/slo?tenant=a%20b", "SAMLRequest", relay, "https://sp.test/slo?tenant=a%20b&SAMLRequest="},
	} {
		t.Run(c.name, func(t *testing.T) {
			u, err := RedirectURL(c.endpoint, c.param, msg, c.relay, id.key)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(u, c.wantPrefix) {
				t.Fatalf("URL %.80s does not start with %s", u, c.wantPrefix)
			}
			parsed, err := url.Parse(u)
			if err != nil {
				t.Fatal(err)
			}
			q := parsed.Query()
			// The payload is base64(raw DEFLATE(message)).
			raw, err := base64.StdEncoding.DecodeString(q.Get(c.param))
			if err != nil {
				t.Fatal(err)
			}
			if got := string(inflate(t, raw)); got != msg {
				t.Fatalf("payload does not inflate to the message: %.80s", got)
			}
			if got, err := DecodeRedirect(q.Get(c.param)); err != nil || string(got) != msg {
				t.Fatalf("DecodeRedirect: %v", err)
			}
			if q.Get("RelayState") != c.relay || q.Has("RelayState") != (c.relay != "") {
				t.Fatalf("RelayState %q", q.Get("RelayState"))
			}
			if q.Get("SigAlg") != "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" {
				t.Fatalf("SigAlg %q", q.Get("SigAlg"))
			}

			// Independent check: RSA-SHA256 over the octets
			// "SAMLxxx=..[&RelayState=..]&SigAlg=.." exactly as they appear
			// in the URL, in that order, with Signature last.
			rawQuery := parsed.RawQuery
			start := strings.Index(rawQuery, c.param+"=")
			end := strings.Index(rawQuery, "&Signature=")
			if start < 0 || end < 0 || strings.Contains(rawQuery[end+1:], "&") {
				t.Fatalf("unexpected query layout: %s", rawQuery)
			}
			signed := rawQuery[start:end]
			wantOrder := c.param + "=" + url.QueryEscape(q.Get(c.param))
			if c.relay != "" {
				wantOrder += "&RelayState=" + url.QueryEscape(c.relay)
			}
			wantOrder += "&SigAlg=" + url.QueryEscape(q.Get("SigAlg"))
			if signed != wantOrder {
				t.Fatalf("signed octets\n got %s\nwant %s", signed, wantOrder)
			}
			sig, err := base64.StdEncoding.DecodeString(q.Get("Signature"))
			if err != nil {
				t.Fatal(err)
			}
			d := sha256.Sum256([]byte(signed))
			if err := rsa.VerifyPKCS1v15(&id.key.PublicKey, crypto.SHA256, d[:], sig); err != nil {
				t.Fatal("Redirect signature does not verify with crypto/rsa")
			}
			if err := rsa.VerifyPKCS1v15(&rsaID(t, 1).key.PublicKey, crypto.SHA256, d[:], sig); err == nil {
				t.Fatal("Redirect signature verifies with another key")
			}
			// And through the package, including after tampering.
			if ok, err := VerifyRedirectSignature(rawQuery, id.cert); !ok || err != nil {
				t.Fatalf("VerifyRedirectSignature: %v %v", ok, err)
			}
			if _, err := VerifyRedirectSignature(strings.Replace(rawQuery, c.param+"=", c.param+"=A", 1), id.cert); err == nil {
				t.Fatal("tampered URL accepted")
			}
			if _, err := VerifyRedirectSignature(rawQuery, rsaID(t, 1).cert); err == nil {
				t.Fatal("wrong certificate accepted")
			}
		})
	}
	if u, err := RedirectURL("https://sp.test/slo", "SAMLRequest", msg, "", brokenRSAKey(t)); err == nil || u != "" {
		t.Fatalf("unusable key: %q %v", u, err)
	}
}

func TestLogoutBuildersWriteTheGivenTime(t *testing.T) {
	at := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	req := BuildLogoutRequest("idp", "https://sp.test/slo", "alice", NameIDEmail, "", at)
	if req.Attr("IssueInstant") != "2030-01-02T03:04:05Z" || req.Attr("NotOnOrAfter") != "2030-01-02T03:09:05Z" {
		t.Fatalf("request times %s %s", req.Attr("IssueInstant"), req.Attr("NotOnOrAfter"))
	}
	if resp := BuildLogoutResponse("idp", "https://sp.test/slo", "_q", StatusSuccess, "", at); resp.Attr("IssueInstant") != "2030-01-02T03:04:05Z" {
		t.Fatalf("response time %s", resp.Attr("IssueInstant"))
	}
}
