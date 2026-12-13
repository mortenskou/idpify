package saml

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

func nested(depth int) []byte {
	return []byte(strings.Repeat("<a>", depth) + strings.Repeat("</a>", depth))
}

// The namespace-aware parser refuses input nested deeper than maxDepth while
// reading, so a deeply nested message costs time linear in its size.
func TestParseTreeDepthLimit(t *testing.T) {
	t.Parallel()
	if _, err := parseTree(nested(maxDepth)); err != nil {
		t.Fatalf("%d levels: %v", maxDepth, err)
	}
	for _, depth := range []int{maxDepth + 1, (1 << 20) / 7} { // the second is about 1 MiB
		_, err := parseTree(nested(depth))
		if err == nil || !strings.Contains(err.Error(), "nested too deeply") {
			t.Errorf("%d levels: err = %v, want nested too deeply", depth, err)
		}
	}
	// The limit counts open elements, not elements in total.
	wide := "<a>" + strings.Repeat("<b><c/></b>", 10000) + "</a>"
	if _, err := parseTree([]byte(wide)); err != nil {
		t.Errorf("wide document: %v", err)
	}
	// Every parser built on it refuses too.
	deepLogout := `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_x" Version="2.0">` +
		string(nested(maxDepth)) + `</samlp:LogoutRequest>`
	if _, err := ParseLogoutRequest([]byte(deepLogout)); err == nil || !strings.Contains(err.Error(), "nested too deeply") {
		t.Errorf("ParseLogoutRequest: err = %v", err)
	}
	soap := `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>` + string(nested(maxDepth)) + `</s:Body></s:Envelope>`
	if _, err := ParseSOAP([]byte(soap)); err == nil || !strings.Contains(err.Error(), "nested too deeply") {
		t.Errorf("ParseSOAP: err = %v", err)
	}
}

func authnRequestWithID(id string) []byte {
	return []byte(`<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="` +
		id + `" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>http://sp.test/metadata</saml:Issuer></samlp:AuthnRequest>`)
}

func TestRequestIDLimit(t *testing.T) {
	t.Parallel()
	ok := "_" + strings.Repeat("a", MaxRequestID-1)
	if _, err := ParseAuthnRequest(authnRequestWithID(ok)); err != nil {
		t.Fatalf("%d-byte ID: %v", len(ok), err)
	}
	if _, err := ParseAuthnRequest(authnRequestWithID(ok + "a")); err == nil || !strings.Contains(err.Error(), "ID is longer") {
		t.Errorf("%d-byte ID: err = %v", len(ok)+1, err)
	}
	logout := func(id string) []byte {
		return []byte(`<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="` +
			id + `" Version="2.0"><saml:Issuer>http://sp.test/metadata</saml:Issuer><saml:NameID>alice</saml:NameID></samlp:LogoutRequest>`)
	}
	if _, err := ParseLogoutRequest(logout(ok)); err != nil {
		t.Fatalf("LogoutRequest %d-byte ID: %v", len(ok), err)
	}
	if _, err := ParseLogoutRequest(logout(ok + "a")); err == nil || !strings.Contains(err.Error(), "ID is longer") {
		t.Errorf("LogoutRequest %d-byte ID: err = %v", len(ok)+1, err)
	}
}

// Not parallel: it measures the bytes the parse allocates, which other
// tests running at the same time would add to.
func TestParseTreeTextLinear(t *testing.T) {
	// Adjacent CDATA sections merge into one text node; merging them by
	// string concatenation copied the text so far for every section.
	const n, size = 4000, 64
	doc := "<a>" + strings.Repeat("<![CDATA["+strings.Repeat("x", size-12)+"]]>", n) + "</a>"
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	root, err := parseTree([]byte(doc))
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(root.children[0].text); got != n*(size-12) {
		t.Fatalf("merged text is %d bytes, want %d", got, n*(size-12))
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > uint64(40*len(doc)) {
		t.Errorf("parsing %d bytes allocated %d bytes: not linear", len(doc), alloc)
	}
}

// Not parallel: it checks a wall-clock limit.
func TestParseTreeManyAttributes(t *testing.T) {
	// Each attribute was compared with every earlier one to find
	// duplicates.
	var b strings.Builder
	b.WriteString("<a")
	for i := range 40000 {
		fmt.Fprintf(&b, " a%d='x'", i)
	}
	b.WriteString("/>")
	start := time.Now()
	if _, err := parseTree([]byte(b.String())); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("40000 attributes took %v", d)
	}
	if _, err := parseTree([]byte(`<a x="1" y="2" x="3"/>`)); err == nil || !strings.Contains(err.Error(), "duplicate attribute") {
		t.Errorf("duplicate attribute: err = %v", err)
	}
}
