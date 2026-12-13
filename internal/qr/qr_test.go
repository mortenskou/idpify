package qr

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCodewordTable(t *testing.T) {
	for v := 1; v <= 20; v++ {
		s := levelM[v]
		total := s.b1*(s.d1+s.ec) + s.b2*(s.d2+s.ec)
		if total != rawCodewords(v) {
			t.Errorf("version %d: table has %d codewords, geometry has %d", v, total, rawCodewords(v))
		}
	}
}

func TestVersionSelection(t *testing.T) {
	cases := map[int]int{1: 1, 14: 1, 15: 2, 150: 8, 213: 10, 214: 11}
	for n, want := range cases {
		c, err := Encode(strings.Repeat("a", n))
		if err != nil {
			t.Fatal(err)
		}
		if c.Version != want {
			t.Errorf("%d bytes: version %d, want %d", n, c.Version, want)
		}
	}
	if _, err := Encode(strings.Repeat("a", 700)); err == nil {
		t.Error("oversized input accepted")
	}
}

// TestWriteSamples writes SVGs + PBM bitmaps for an external decoder when
// QR_OUT is set (used to cross-check with OpenCV).
func TestWriteSamples(t *testing.T) {
	dir := os.Getenv("QR_OUT")
	if dir == "" {
		t.Skip("QR_OUT not set")
	}
	samples := []string{
		"hello",
		"otpauth://totp/Test%20IdP:alice?algorithm=SHA1&digits=6&issuer=Test+IdP&period=30&secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
		strings.Repeat("0123456789abcdef", 12),
		strings.Repeat("The quick brown fox jumps over the lazy dog. ", 9),
		strings.Repeat("x", 600),
	}
	for i, s := range samples {
		c, err := Encode(s)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, fmt.Sprintf("s%d.txt", i)), []byte(s), 0o644)
		// PBM with quiet zone, 4px per module.
		q, sc := 4, 4
		n := (c.Size + 2*q) * sc
		var b strings.Builder
		fmt.Fprintf(&b, "P1\n%d %d\n", n, n)
		for py := range n {
			for px := range n {
				x, y := px/sc-q, py/sc-q
				dark := x >= 0 && y >= 0 && x < c.Size && y < c.Size && c.Modules[y][x]
				if dark {
					b.WriteString("1 ")
				} else {
					b.WriteString("0 ")
				}
			}
			b.WriteByte('\n')
		}
		os.WriteFile(filepath.Join(dir, fmt.Sprintf("s%d.pbm", i)), []byte(b.String()), 0o644)
		t.Logf("sample %d: %d bytes -> version %d mask %d", i, len(s), c.Version, c.Mask)
	}
}
