package saml

import (
	"bytes"
	"fmt"
	"maps"
	"math/rand/v2"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// Not parallel: it measures the bytes canonicalization allocates, which
// other tests running at the same time would add to.
func TestCanonicalizeLinear(t *testing.T) {
	// Canonicalization runs before the signature is checked. Each element
	// collected every namespace declaration in scope, and copied the set
	// rendered so far when it declared one more, so a few thousand
	// declarations on the root and a few thousand children cost millions of
	// map operations.
	const decls, children = 2000, 2000
	var all, prefixes strings.Builder
	for i := range decls {
		fmt.Fprintf(&all, ` xmlns:p%d="urn:%d"`, i, i)
		fmt.Fprintf(&prefixes, " p%d", i)
	}
	empty := "<r" + all.String() + ">" + strings.Repeat("<c/>", children) + "</r>"
	var redeclare strings.Builder
	redeclare.WriteString("<r" + all.String() + ">")
	for i := range children {
		fmt.Fprintf(&redeclare, `<c xmlns:q%d="urn:q"/>`, i)
	}
	redeclare.WriteString("</r>")
	// Escaping each attribute value and text node built its escaper anew,
	// kilobytes each.
	var attrs strings.Builder
	attrs.WriteString("<r")
	for i := range 20000 {
		fmt.Fprintf(&attrs, ` a%d="&amp;"`, i)
	}
	attrs.WriteString(">" + strings.Repeat("<c>x</c>", 5000) + "</r>")
	for _, c := range []struct{ name, doc, alg, prefixes string }{
		{"inclusive", empty, C14N10, ""},
		{"exclusive with every prefix listed", empty, ExcC14N, prefixes.String()},
		{"inclusive, each child declaring one more", redeclare.String(), C14N10, ""},
		{"exclusive, each child declaring one more", redeclare.String(), ExcC14N, prefixes.String()},
		{"many attributes and text nodes", attrs.String(), ExcC14N, ""},
	} {
		root, err := parseTree([]byte(c.doc))
		if err != nil {
			t.Fatal(err)
		}
		m, err := modeFor(c.alg, c.prefixes)
		if err != nil {
			t.Fatal(err)
		}
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		out := canonicalize(root, nil, m)
		runtime.ReadMemStats(&after)
		if len(out) == 0 {
			t.Fatal("no output")
		}
		alloc := after.TotalAlloc - before.TotalAlloc
		t.Logf("%s: %d bytes allocated for %d bytes", c.name, alloc, len(c.doc))
		if alloc > uint64(64*len(c.doc)) {
			t.Errorf("%s: canonicalizing %d bytes allocated %d bytes: not linear", c.name, len(c.doc), alloc)
		}
	}
}

// The linear canonicalizer gives byte for byte what the one before it gave,
// on random documents with namespace declarations and undeclarations at
// every level, prefixed attributes, PrefixLists, every element as the apex
// and every element as the excluded subtree. The libxml2 vectors and the
// cross-check script check that output against independent implementations.
func TestCanonicalizeMatchesReference(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(1, 2))
	uris := []string{"urn:x", "urn:y", "urn:z"}
	pfx := []string{"a", "b", "c"}
	var gen func(b *strings.Builder, depth int)
	gen = func(b *strings.Builder, depth int) {
		name := "e"
		if p := rng.IntN(4); p < 3 {
			name = pfx[p] + ":e"
		}
		b.WriteString("<" + name)
		if depth == 0 {
			for _, p := range pfx {
				fmt.Fprintf(b, ` xmlns:%s="%s"`, p, uris[rng.IntN(3)])
			}
		}
		for _, p := range pfx {
			if rng.IntN(4) == 0 {
				fmt.Fprintf(b, ` xmlns:%s="%s"`, p, uris[rng.IntN(3)])
			}
		}
		switch rng.IntN(5) {
		case 0:
			b.WriteString(` xmlns=""`)
		case 1, 2:
			fmt.Fprintf(b, ` xmlns="%s"`, uris[rng.IntN(3)])
		}
		for i := range rng.IntN(3) {
			if p := rng.IntN(4); p < 3 {
				fmt.Fprintf(b, ` %s:t%d="v"`, pfx[p], i)
			} else {
				fmt.Fprintf(b, ` t%d="v"`, i)
			}
		}
		b.WriteString(">")
		if depth < 4 {
			for range rng.IntN(4) {
				gen(b, depth+1)
			}
		}
		b.WriteString("</" + name + ">")
	}
	var elems func(n *xnode, out []*xnode) []*xnode
	elems = func(n *xnode, out []*xnode) []*xnode {
		if n.kind != nElem {
			return out
		}
		out = append(out, n)
		for _, c := range n.children {
			out = elems(c, out)
		}
		return out
	}
	lists := []string{"", "a", "b c", "#default", "#default a b c", "d"}
	compared := 0
	for range 300 {
		var b strings.Builder
		gen(&b, 0)
		root, err := parseTree([]byte(b.String()))
		if err != nil {
			t.Fatalf("%s: %v", b.String(), err)
		}
		all := elems(root, nil)
		for _, apex := range all {
			exclude := all[rng.IntN(len(all))]
			if rng.IntN(3) == 0 {
				exclude = nil
			}
			for _, alg := range []string{C14N10, ExcC14N} {
				m, err := modeFor(alg, lists[rng.IntN(len(lists))])
				if err != nil {
					t.Fatal(err)
				}
				got, want := canonicalize(apex, exclude, m), canonicalizeReference(apex, exclude, m)
				if !bytes.Equal(got, want) {
					t.Fatalf("%s, apex %s:%s:\ngot  %s\nwant %s\ndocument %s", alg, apex.prefix, apex.local, got, want, b.String())
				}
				compared++
			}
		}
	}
	if compared < 1000 {
		t.Fatalf("only %d comparisons", compared)
	}
}

// canonicalizeReference is the canonicalizer as it was before it was made
// linear: every element collected the declarations of all its ancestors and
// copied the rendered set. Its output is the reference the linear one must
// match byte for byte.
func canonicalizeReference(apex, exclude *xnode, m c14nMode) []byte {
	var b bytes.Buffer
	c14nNodeReference(&b, apex, exclude, m, map[string]string{})
	return b.Bytes()
}

func c14nNodeReference(b *bytes.Buffer, n, exclude *xnode, m c14nMode, rendered map[string]string) {
	switch n.kind {
	case nText:
		b.WriteString(escapeText(n.text))
		return
	case nComment:
		if m.comments {
			b.WriteString("<!--" + n.text + "-->")
		}
		return
	case nPI:
		b.WriteString("<?" + n.local)
		if n.text != "" {
			b.WriteString(" " + n.text)
		}
		b.WriteString("?>")
		return
	}
	if n == exclude {
		return
	}

	// Candidate namespace prefixes for this element.
	cands := map[string]bool{}
	if m.exclusive {
		cands[n.prefix] = true // visibly utilized (incl. default when unprefixed)
		for _, a := range n.attrs {
			if a.prefix != "" && a.prefix != "xml" {
				cands[a.prefix] = true
			}
		}
		for p := range m.inclusive {
			if _, declared := declaredInScope(n, p); declared {
				cands[p] = true
			}
		}
	} else {
		for e := n; e != nil; e = e.parent {
			for p := range e.ns {
				cands[p] = true
			}
		}
		cands[n.prefix] = true
	}
	next := rendered
	var decls []nsDecl
	for p := range cands {
		if p == "xml" {
			continue
		}
		u, _ := n.lookupNS(p)
		prev, had := rendered[p]
		if p == "" && u == "" {
			// Emit xmlns="" only to undo a default rendered by an ancestor.
			if had && prev != "" {
				decls = append(decls, nsDecl{"", ""})
			} else {
				continue
			}
		} else if had && prev == u {
			continue
		} else {
			decls = append(decls, nsDecl{p, u})
		}
	}
	if len(decls) > 0 {
		next = make(map[string]string, len(rendered)+len(decls))
		maps.Copy(next, rendered)
		for _, d := range decls {
			next[d.prefix] = d.uri
		}
	}
	sort.Slice(decls, func(i, j int) bool { return decls[i].prefix < decls[j].prefix })

	type sattr struct{ uri, qname, local, value string }
	attrs := make([]sattr, 0, len(n.attrs))
	for _, a := range n.attrs {
		u := ""
		q := a.local
		if a.prefix != "" {
			u, _ = n.lookupNS(a.prefix)
			q = a.prefix + ":" + a.local
		}
		attrs = append(attrs, sattr{u, q, a.local, a.value})
	}
	sort.Slice(attrs, func(i, j int) bool {
		if attrs[i].uri != attrs[j].uri {
			return attrs[i].uri < attrs[j].uri
		}
		return attrs[i].local < attrs[j].local
	})

	qname := n.local
	if n.prefix != "" {
		qname = n.prefix + ":" + n.local
	}
	b.WriteString("<" + qname)
	for _, d := range decls {
		if d.prefix == "" {
			b.WriteString(` xmlns="` + escapeAttr(d.uri) + `"`)
		} else {
			b.WriteString(` xmlns:` + d.prefix + `="` + escapeAttr(d.uri) + `"`)
		}
	}
	for _, a := range attrs {
		b.WriteString(" " + a.qname + `="` + escapeAttr(a.value) + `"`)
	}
	b.WriteString(">")
	for _, c := range n.children {
		c14nNodeReference(b, c, exclude, m, next)
	}
	b.WriteString("</" + qname + ">")
}

// declaredInScope reports whether prefix has an explicit declaration in scope.

// declaredInScope reports whether prefix has an explicit declaration in scope.
func declaredInScope(n *xnode, prefix string) (string, bool) {
	for e := n; e != nil; e = e.parent {
		if u, ok := e.ns[prefix]; ok {
			return u, true
		}
	}
	return "", false
}
