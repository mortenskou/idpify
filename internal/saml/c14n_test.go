package saml

import (
	"strings"
	"testing"
)

func findLocal(n *xnode, local string) *xnode {
	if n.kind == nElem && n.local == local {
		return n
	}
	for _, c := range n.children {
		if f := findLocal(c, local); f != nil {
			return f
		}
	}
	return nil
}

// TestCanonicalizeAgainstLibxml2 compares our canonicalizer with canonical
// forms produced independently by libxml2 (lxml's
// etree.tostring(el, method="c14n", exclusive=..., with_comments=...,
// inclusive_ns_prefixes=...)). The want strings are libxml2's output, not
// ours.
// Spec: saml / Agreement with a reference implementation
func TestCanonicalizeAgainstLibxml2(t *testing.T) {
	const (
		piDoc      = `<root b="2" a="1"><?target data?><?empty?><!-- c -->x<![CDATA[<y>]]>z</root>`
		attrDoc    = `<a:r xmlns:a="urn:a" xmlns:b="urn:b" xmlns:xml="http://www.w3.org/XML/1998/namespace" b:y="2" a:z="1" xml:lang="en" plain="0"><a:c b:q="1"/></a:r>`
		defaultDoc = `<r xmlns="urn:d"><c xmlns=""><d xmlns="urn:d"/><e/></c></r>`
		prefixDoc  = `<p:r xmlns="urn:d" xmlns:p="urn:p" xmlns:xs="urn:xs"><p:c><u/></p:c></p:r>`
		subtreeDoc = `<p:r xmlns:p="urn:p" xmlns:q="urn:q" xmlns:z="urn:z"><q:c><p:d/></q:c></p:r>`
		escapeDoc  = `<r a="&lt;&quot;&#9;&#10;&#13;&amp;&gt;">&gt;&#13;&amp;&lt;"</r>`
		wsDoc      = "<p:r xmlns:p=\"urn:p\" xmlns:q=\"urn:q\" a=\"x\n&#10;\t&#9;\r&#13;y\" p:b='1\r\n2'> t\n\tu <q:c d=\"=\n\t'\"/></p:r>"
	)
	cases := []struct {
		name, xml, apex, alg, prefixes, want string
	}{
		// Processing instructions, CDATA merged into text, comments dropped.
		{"pi_cdata_inclusive", piDoc, "", C14N10, "",
			`<root a="1" b="2"><?target data?><?empty?>x&lt;y&gt;z</root>`},
		{"pi_cdata_inclusive_comments", piDoc, "", C14N10WithComments, "",
			`<root a="1" b="2"><?target data?><?empty?><!-- c -->x&lt;y&gt;z</root>`},
		{"pi_cdata_exclusive", piDoc, "", ExcC14N, "",
			`<root a="1" b="2"><?target data?><?empty?>x&lt;y&gt;z</root>`},
		{"pi_cdata_exclusive_comments", piDoc, "", ExcC14NWithComment, "",
			`<root a="1" b="2"><?target data?><?empty?><!-- c -->x&lt;y&gt;z</root>`},
		// Attribute order (namespace URI, then local name), an explicit
		// xmlns:xml declaration that must not be emitted, prefixed attributes.
		{"attrs_inclusive", attrDoc, "", C14N10, "",
			`<a:r xmlns:a="urn:a" xmlns:b="urn:b" plain="0" xml:lang="en" a:z="1" b:y="2"><a:c b:q="1"></a:c></a:r>`},
		{"attrs_exclusive", attrDoc, "", ExcC14N, "",
			`<a:r xmlns:a="urn:a" xmlns:b="urn:b" plain="0" xml:lang="en" a:z="1" b:y="2"><a:c b:q="1"></a:c></a:r>`},
		// xmlns="" is emitted only to undo a rendered default namespace.
		{"undeclare_default_inclusive", defaultDoc, "", C14N10, "",
			`<r xmlns="urn:d"><c xmlns=""><d xmlns="urn:d"></d><e></e></c></r>`},
		{"undeclare_default_exclusive", defaultDoc, "", ExcC14N, "",
			`<r xmlns="urn:d"><c xmlns=""><d xmlns="urn:d"></d><e></e></c></r>`},
		// InclusiveNamespaces PrefixList: xs is forced out even though it is
		// unused; an undeclared prefix in the list is ignored.
		{"prefixlist_exclusive", prefixDoc, "", ExcC14N, "xs nope",
			`<p:r xmlns:p="urn:p" xmlns:xs="urn:xs"><p:c><u xmlns="urn:d"></u></p:c></p:r>`},
		{"no_prefixlist_exclusive", prefixDoc, "", ExcC14N, "",
			`<p:r xmlns:p="urn:p"><p:c><u xmlns="urn:d"></u></p:c></p:r>`},
		// A PrefixList is meaningless for inclusive canonicalization.
		{"prefixlist_ignored_inclusive", prefixDoc, "", C14N10, "xs",
			`<p:r xmlns="urn:d" xmlns:p="urn:p" xmlns:xs="urn:xs"><p:c><u></u></p:c></p:r>`},
		// A subtree (as SignedInfo is): inclusive inherits every namespace in
		// scope, exclusive only what is visibly used.
		{"subtree_inclusive", subtreeDoc, "c", C14N10, "",
			`<q:c xmlns:p="urn:p" xmlns:q="urn:q" xmlns:z="urn:z"><p:d></p:d></q:c>`},
		{"subtree_exclusive", subtreeDoc, "c", ExcC14N, "",
			`<q:c xmlns:q="urn:q"><p:d xmlns:p="urn:p"></p:d></q:c>`},
		{"escaping", escapeDoc, "", ExcC14N, "",
			`<r a="&lt;&quot;&#x9;&#xA;&#xD;&amp;>">&gt;&#xD;&amp;&lt;"</r>`},
		// Literal tabs and line breaks inside attribute values are spaces
		// (attribute-value normalization); character references are not.
		{"attr_whitespace_inclusive", wsDoc, "", C14N10, "",
			"<p:r xmlns:p=\"urn:p\" xmlns:q=\"urn:q\" a=\"x &#xA; &#x9; &#xD;y\" p:b=\"1 2\"> t\n\tu <q:c d=\"=  '\"></q:c></p:r>"},
		{"attr_whitespace_exclusive", wsDoc, "", ExcC14N, "",
			"<p:r xmlns:p=\"urn:p\" a=\"x &#xA; &#x9; &#xD;y\" p:b=\"1 2\"> t\n\tu <q:c xmlns:q=\"urn:q\" d=\"=  '\"></q:c></p:r>"},
		{"attr_whitespace_subtree", wsDoc, "c", ExcC14N, "",
			"<q:c xmlns:q=\"urn:q\" d=\"=  '\"></q:c>"},
		// Line endings in text are normalized to LF by the parser.
		{"crlf_text", "<r>a\r\nb</r>", "", ExcC14N, "", "<r>a\nb</r>"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root, err := parseTree([]byte(c.xml))
			if err != nil {
				t.Fatal(err)
			}
			apex := root
			if c.apex != "" {
				if apex = findLocal(root, c.apex); apex == nil {
					t.Fatalf("no element %q", c.apex)
				}
			}
			m, err := modeFor(c.alg, c.prefixes)
			if err != nil {
				t.Fatal(err)
			}
			if got := string(canonicalize(apex, nil, m)); got != c.want {
				t.Fatalf("canonical form differs from libxml2\n got: %s\nwant: %s", got, c.want)
			}
		})
	}
}

// "#default" in a PrefixList makes the default namespace behave as in
// inclusive canonicalization (exc-c14n section 3, rule 3). This expectation
// comes from the specification, not from libxml2.
func TestCanonicalizeDefaultInPrefixList(t *testing.T) {
	root, err := parseTree([]byte(`<p:r xmlns="urn:d" xmlns:p="urn:p"><p:c><u/></p:c></p:r>`))
	if err != nil {
		t.Fatal(err)
	}
	m, err := modeFor(ExcC14N, "#default")
	if err != nil {
		t.Fatal(err)
	}
	want := `<p:r xmlns="urn:d" xmlns:p="urn:p"><p:c><u></u></p:c></p:r>`
	if got := string(canonicalize(root, nil, m)); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestCanonicalizeExcludesSubtree(t *testing.T) {
	root, err := parseTree([]byte(`<r><a>1</a><b><c/></b><d>2</d></r>`))
	if err != nil {
		t.Fatal(err)
	}
	m, _ := modeFor(ExcC14N, "")
	if got := string(canonicalize(root, findLocal(root, "b"), m)); got != `<r><a>1</a><d>2</d></r>` {
		t.Fatalf("got %s", got)
	}
}

func TestModeFor(t *testing.T) {
	for alg, want := range map[string]c14nMode{
		C14N10:             {},
		C14N10WithComments: {comments: true},
		ExcC14N:            {exclusive: true},
		ExcC14NWithComment: {exclusive: true, comments: true},
	} {
		got, err := modeFor(alg, "")
		if err != nil || got.exclusive != want.exclusive || got.comments != want.comments || got.inclusive != nil {
			t.Errorf("%s: %+v %v", alg, got, err)
		}
	}
	m, err := modeFor(ExcC14N, " a  #default\tb ")
	if err != nil || len(m.inclusive) != 3 || !m.inclusive["a"] || !m.inclusive["b"] || !m.inclusive[""] {
		t.Errorf("prefix list: %+v %v", m, err)
	}
	if m, _ := modeFor(C14N10, "a b"); m.inclusive != nil {
		t.Errorf("inclusive c14n must ignore the prefix list: %+v", m)
	}
	for _, alg := range []string{"", "http://www.w3.org/2006/12/xml-c14n11", "http://www.w3.org/2001/10/xml-exc-c14n"} {
		if _, err := modeFor(alg, ""); err == nil || !strings.Contains(err.Error(), "unsupported canonicalization") {
			t.Errorf("%q: %v", alg, err)
		}
	}
}

func TestParseTreeErrors(t *testing.T) {
	cases := []struct{ name, xml, want string }{
		// Spec: saml / DTD in a signed message
		{"doctype", `<!DOCTYPE r [<!ELEMENT r ANY>]><r/>`, "DTDs are not allowed"},
		{"entity", `<r><!ENTITY x "y"></r>`, "DTDs are not allowed"},
		{"other_directive", `<!ATTLIST r a CDATA #IMPLIED><r/>`, "DTDs are not allowed"},
		{"syntax", `<r><`, "malformed XML"},
		{"undefined_entity", `<r>&bogus;</r>`, "malformed XML"},
		{"duplicate_attribute", `<r a="1" a="2"/>`, "duplicate attribute"},
		{"duplicate_prefixed_attribute", `<r xmlns:p="urn:p" p:a="1" p:a="2"/>`, "duplicate attribute"},
		{"two_roots", `<r/><s/>`, "multiple root elements"},
		{"mismatched_end", `<r></s>`, "mismatched end tag"},
		{"mismatched_end_prefix", `<p:r xmlns:p="urn:p" xmlns:q="urn:p"></q:r>`, "mismatched end tag"},
		{"stray_end", `</r>`, "mismatched end tag"},
		{"text_after_root", `<r/>trailing`, "text outside the root element"},
		{"text_before_root", `leading<r/>`, "text outside the root element"},
		{"unclosed", `<r><s></s>`, "incomplete XML document"},
		{"empty", ``, "incomplete XML document"},
		{"only_whitespace", " \n ", "incomplete XML document"},
		{"unbound_element_prefix", `<p:r/>`, `unbound namespace prefix "p"`},
		{"unbound_child_prefix", `<r><q:c/></r>`, `unbound namespace prefix "q"`},
		{"unbound_attribute_prefix", `<r p:a="1"/>`, `unbound namespace prefix "p"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root, err := parseTree([]byte(c.xml))
			wantErr(t, err, c.want)
			// VerifyXMLSignature must refuse the same input.
			if err := VerifyXMLSignature([]byte(c.xml), rsaID(t, 0).cert); err == nil || err == ErrNotSigned {
				t.Fatalf("VerifyXMLSignature: %v (tree %v)", err, root)
			}
		})
	}
}

func TestParseTreeStructure(t *testing.T) {
	doc := "<?xml version=\"1.0\"?>\n<!-- before -->\n" +
		`<p:r xmlns:p="urn:p" xmlns="urn:d" xml:lang="en" ID="x"><c>a<![CDATA[b]]>c</c><!--in--><?pi d?></p:r>` + "\n<!-- after -->\n<?after?>\n"
	root, err := parseTree([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if root.prefix != "p" || root.local != "r" || root.uri() != "urn:p" || root.parent != nil {
		t.Fatalf("root: %+v", root)
	}
	if v, ok := root.attr("ID"); !ok || v != "x" {
		t.Fatalf("ID: %q %v", v, ok)
	}
	// attr only matches unprefixed attributes, and reports absence.
	if _, ok := root.attr("lang"); ok {
		t.Fatal("xml:lang matched as an unprefixed attribute")
	}
	if _, ok := root.attr("missing"); ok {
		t.Fatal("missing attribute reported present")
	}
	if u, ok := root.lookupNS("xml"); !ok || u != xmlNamespace {
		t.Fatalf("xml prefix: %q %v", u, ok)
	}
	if _, ok := root.lookupNS("nope"); ok {
		t.Fatal("undeclared prefix resolved")
	}
	// Comments and PIs outside the root are dropped; inside they are kept.
	if len(root.children) != 3 || root.children[1].kind != nComment || root.children[2].kind != nPI {
		t.Fatalf("children: %+v", root.children)
	}
	c := root.children[0]
	if c.uri() != "urn:d" || c.textContent() != "abc" || len(c.children) != 1 {
		t.Fatalf("child: uri %q text %q children %d", c.uri(), c.textContent(), len(c.children))
	}
	if got := root.elems("urn:d", "c"); len(got) != 1 || got[0] != c {
		t.Fatalf("elems: %v", got)
	}
	if got := root.elems("urn:other", "c"); len(got) != 0 {
		t.Fatal("elems ignored the namespace")
	}
	if _, err := root.one("urn:d", "nope"); err == nil || !strings.Contains(err.Error(), "expected exactly one nope in r, found 0") {
		t.Fatalf("one: %v", err)
	}
	// Without a default namespace an unprefixed element is in no namespace.
	plain, err := parseTree([]byte(`<r><c/></r>`))
	if err != nil {
		t.Fatal(err)
	}
	if u, ok := plain.lookupNS(""); !ok || u != "" || plain.uri() != "" {
		t.Fatalf("no-namespace root: %q %v", u, ok)
	}
	if _, ok := declaredInScope(plain.children[0], "p"); ok {
		t.Fatal("undeclared prefix reported in scope")
	}
	if u, ok := declaredInScope(c, "p"); !ok || u != "urn:p" {
		t.Fatalf("declaredInScope: %q %v", u, ok)
	}
}

func TestCountID(t *testing.T) {
	root, err := parseTree([]byte(`<r ID="a"><b Id="a"/><c id="a">text</c><d xmlns:x="urn:x" x:ID="a"/><e ID="b" other="a"/><!-- ID="a" --></r>`))
	if err != nil {
		t.Fatal(err)
	}
	if n := countID(root, "a"); n != 4 {
		t.Fatalf("countID(a) = %d, want 4", n)
	}
	if n := countID(root, "b"); n != 1 {
		t.Fatalf("countID(b) = %d, want 1", n)
	}
	if n := countID(root, "zzz"); n != 0 {
		t.Fatalf("countID(zzz) = %d, want 0", n)
	}
}
