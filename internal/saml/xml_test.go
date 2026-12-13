package saml

import (
	"encoding/xml"
	"fmt"
	"testing"
)

func TestNodeBuilder(t *testing.T) {
	n := El("samlp:Response", "Version", "2.0", "ID", "_1", "dangling")
	// A trailing name without a value is dropped.
	if len(n.Attrs) != 2 || n.Attr("Version") != "2.0" || n.Attr("ID") != "_1" {
		t.Fatalf("attrs: %+v", n.Attrs)
	}
	if n.Attr("missing") != "" || n.Attr("dangling") != "" {
		t.Fatal("absent attribute has a value")
	}
	issuer := El("saml:Issuer").T("idp")
	status := El("samlp:Status")
	if got := n.Add(issuer, nil, status, nil); got != n {
		t.Fatal("Add must return its receiver")
	}
	if len(n.Children) != 2 {
		t.Fatalf("nil children must be skipped: %d", len(n.Children))
	}
	if n.Find("saml:Issuer") != issuer || n.Find("samlp:Status") != status {
		t.Fatal("Find did not return the child")
	}
	if n.Find("saml:Assertion") != nil || n.Find("Issuer") != nil {
		t.Fatal("Find returned a node for an absent name")
	}
	// Find looks at direct children only and returns the first match.
	status.Add(El("saml:Issuer").T("nested"))
	first := El("samlp:Extensions")
	n.Add(first, El("samlp:Extensions"))
	if n.Find("saml:Issuer") != issuer || n.Find("samlp:Extensions") != first {
		t.Fatal("Find is not first-direct-child")
	}
	if issuer.T("other") != issuer || issuer.Text != "other" {
		t.Fatal("T must set the text and return its receiver")
	}
}

func TestNodeStringAndCanonical(t *testing.T) {
	n := El("samlp:Response", "Version", "2.0", "ID", "_1", "Destination", "https://sp/acs?a=1&b=\"2\"<>\t\n\r").Add(
		El("saml:Issuer").T("a&b<c>d\"e'\r\n\t"),
		El("ds:Signature").Add(El("ds:SignedInfo")),
		El("saml:Assertion", "ID", "_2").Add(
			El("saml:Issuer").T("x"),
			El("ds:Signature"),
			El("saml:EncryptedAssertion").Add(El("xenc:EncryptedData").Add(El("xenc11:MGF"))),
		),
		El("md:EntityDescriptor"),
	)
	// Attributes sorted by name; attribute and text escaping as c14n
	// requires (> is escaped in text only, quotes in attributes only, tab and
	// LF as character references in attributes only, CR everywhere); each
	// namespace declared where first visibly used and not again below it.
	want := `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Destination="https://sp/acs?a=1&amp;b=&quot;2&quot;&lt;>&#x9;&#xA;&#xD;" ID="_1" Version="2.0">` +
		`<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">a&amp;b&lt;c&gt;d"e'&#xD;` + "\n\t" + `</saml:Issuer>` +
		`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo></ds:SignedInfo></ds:Signature>` +
		`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_2"><saml:Issuer>x</saml:Issuer>` +
		`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"></ds:Signature>` +
		`<saml:EncryptedAssertion><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"><xenc11:MGF xmlns:xenc11="http://www.w3.org/2009/xmlenc11#"></xenc11:MGF></xenc:EncryptedData></saml:EncryptedAssertion>` +
		`</saml:Assertion>` +
		`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"></md:EntityDescriptor>` +
		`</samlp:Response>`
	if got := n.Canonical(); got != want {
		t.Fatalf("Canonical\n got %s\nwant %s", got, want)
	}
	if n.String() != want {
		t.Fatal("String differs from Canonical")
	}
	// Node is a fmt.Stringer.
	if got := fmt.Sprint(n); got != want {
		t.Fatalf("fmt.Sprint: %s", got)
	}
	// The output is well-formed and already in exc-c14n form according to
	// the general canonicalizer.
	if err := xml.Unmarshal([]byte(want), new(struct{})); err != nil {
		t.Fatalf("not well-formed: %v", err)
	}
	tree, err := parseTree([]byte(want))
	if err != nil {
		t.Fatal(err)
	}
	m, _ := modeFor(ExcC14N, "")
	if got := string(canonicalize(tree, nil, m)); got != want {
		t.Fatalf("not canonical:\n%s", got)
	}
	// Rendering must not reorder the caller's attributes.
	if n.Attrs[0].Name != "Version" || n.Attrs[2].Name != "Destination" {
		t.Fatalf("Canonical reordered Attrs in place: %+v", n.Attrs)
	}
	// Children win over text (no mixed content).
	mixed := El("saml:Issuer").T("ignored").Add(El("saml:NameID").T("kept"))
	if got := mixed.String(); got != `<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:NameID>kept</saml:NameID></saml:Issuer>` {
		t.Fatalf("mixed content: %s", got)
	}
	// An unprefixed name gets no namespace declaration.
	if got := El("plain", "a", "1").T("x").String(); got != `<plain a="1">x</plain>` {
		t.Fatalf("unprefixed: %s", got)
	}
	if prefixOf("saml:Issuer") != "saml" || prefixOf("Issuer") != "" {
		t.Fatal("prefixOf")
	}
}
