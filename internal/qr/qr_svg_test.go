package qr

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var (
	svgHead = regexp.MustCompile(`^<svg xmlns="http://www\.w3\.org/2000/svg" viewBox="0 0 (\d+) (\d+)" shape-rendering="crispEdges" role="img" aria-label="QR code"><rect width="(\d+)" height="(\d+)" fill="#fff"/><path fill="#000" d="([^"]*)"/></svg>$`)
	svgRun  = regexp.MustCompile(`M(\d+) (\d+)h(\d+)v1h-(\d+)z`)
)

// modulesFromSVG rasterises the path data back into a module grid, without
// the quiet zone, so the drawing can be compared with Code.Modules.
func modulesFromSVG(t *testing.T, svg string, size int) [][]bool {
	t.Helper()
	m := svgHead.FindStringSubmatch(svg)
	if m == nil {
		t.Fatalf("unexpected SVG structure: %.200s", svg)
	}
	const quiet = 4
	for _, dim := range m[1:5] {
		if dim != strconv.Itoa(size+2*quiet) {
			t.Fatalf("SVG dimension %s, want %d (size %d plus a 4-module quiet zone on each side)", dim, size+2*quiet, size)
		}
	}
	grid := make([][]bool, size)
	for y := range grid {
		grid[y] = make([]bool, size)
	}
	path := m[5]
	runs := svgRun.FindAllStringSubmatch(path, -1)
	if strings.Join(func() []string {
		var all []string
		for _, r := range runs {
			all = append(all, r[0])
		}
		return all
	}(), "") != path {
		t.Fatalf("path data contains something other than horizontal runs: %.200s", path)
	}
	for _, r := range runs {
		x, _ := strconv.Atoi(r[1])
		y, _ := strconv.Atoi(r[2])
		w, _ := strconv.Atoi(r[3])
		back, _ := strconv.Atoi(r[4])
		if w != back || w < 1 {
			t.Fatalf("run %s is not a closed rectangle", r[0])
		}
		x, y = x-quiet, y-quiet
		if x < 0 || y < 0 || y >= size || x+w > size {
			t.Fatalf("run %s reaches into the quiet zone", r[0])
		}
		for i := x; i < x+w; i++ {
			if grid[y][i] {
				t.Fatalf("module (%d,%d) drawn twice", i, y)
			}
			grid[y][i] = true
		}
		// Runs are maximal: the modules on either side are light.
		if x > 0 && grid[y][x-1] {
			t.Fatalf("run %s touches the previous run", r[0])
		}
	}
	return grid
}

func TestSVGDrawsExactlyTheModules(t *testing.T) {
	for _, text := range []string{
		"",
		"hello",
		"otpauth://totp/Test%20IdP:alice?algorithm=SHA1&digits=6&issuer=Test+IdP&period=30&secret=JBSWY3DPEHPK3PXP",
		strings.Repeat("0123456789abcdef", 12),
		strings.Repeat("x", 600),
	} {
		c, err := Encode(text)
		if err != nil {
			t.Fatal(err)
		}
		if c.Size != 17+4*c.Version || len(c.Modules) != c.Size {
			t.Fatalf("%d bytes: version %d, size %d, %d rows", len(text), c.Version, c.Size, len(c.Modules))
		}
		got := modulesFromSVG(t, c.SVG(), c.Size)
		dark := 0
		for y := range c.Size {
			for x := range c.Size {
				if got[y][x] != c.Modules[y][x] {
					t.Fatalf("%d bytes: module (%d,%d) is %v in the SVG, %v in the code", len(text), x, y, got[y][x], c.Modules[y][x])
				}
				if c.Modules[y][x] {
					dark++
				}
			}
		}
		// A masked symbol is roughly half dark; an empty or solid drawing
		// would mean the comparison above compared nothing.
		if dark < c.Size*c.Size/4 || dark > c.Size*c.Size*3/4 {
			t.Errorf("%d bytes: %d of %d modules dark", len(text), dark, c.Size*c.Size)
		}
		// The convenience wrapper renders the same symbol.
		if SVG(text) != c.SVG() {
			t.Errorf("%d bytes: SVG(text) differs from Encode(text).SVG()", len(text))
		}
	}
}

func TestSVGFixedPatterns(t *testing.T) {
	c, err := Encode("hello")
	if err != nil {
		t.Fatal(err)
	}
	if c.Version != 1 || c.Size != 21 {
		t.Fatalf("version %d size %d", c.Version, c.Size)
	}
	svg := c.SVG()
	if !strings.HasPrefix(svg, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 29 29"`) {
		t.Errorf("SVG head: %.80s", svg)
	}
	// Top edges of the three finder patterns: 7-module runs at the corners,
	// offset by the quiet zone. No inline style or script (strict CSP).
	for _, run := range []string{"M4 4h7v1h-7z", "M18 4h7v1h-7z", "M4 18h7v1h-7z"} {
		if !strings.Contains(svg, run) {
			t.Errorf("finder pattern edge %s missing", run)
		}
	}
	for _, banned := range []string{"style", "<script", "onload", "\n"} {
		if strings.Contains(svg, banned) {
			t.Errorf("SVG contains %q", banned)
		}
	}
	// Finder patterns in the module grid itself: 7x7 ring with a 3x3 centre.
	for _, o := range [][2]int{{0, 0}, {14, 0}, {0, 14}} {
		for dy := range 7 {
			for dx := range 7 {
				ring := dx == 0 || dx == 6 || dy == 0 || dy == 6
				centre := dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4
				if got := c.Modules[o[1]+dy][o[0]+dx]; got != (ring || centre) {
					t.Errorf("finder at %v: module (%d,%d) = %v", o, dx, dy, got)
				}
			}
		}
	}
	// The dark module next to the bottom-left finder (ISO 18004: (8, 4V+9)).
	if !c.Modules[4*c.Version+9][8] {
		t.Error("dark module missing")
	}
}

func TestSVGTooLong(t *testing.T) {
	// ISO 18004 capacity table: version 20-M holds 666 bytes in byte mode.
	if c, err := Encode(strings.Repeat("a", 666)); err != nil || c.Version != 20 {
		t.Errorf("666 bytes: %v", err)
	}
	c, err := Encode(strings.Repeat("a", 667))
	if err == nil || c != nil || !strings.Contains(err.Error(), "data too long") {
		t.Errorf("667 bytes: accepted=%v, %v", c != nil, err)
	}
	if got := SVG(strings.Repeat("a", 667)); got != "" {
		t.Errorf("SVG of oversized input: %.60s", got)
	}
	if got := SVG(strings.Repeat("a", 666)); !strings.HasPrefix(got, "<svg ") || !strings.Contains(got, fmt.Sprintf(`viewBox="0 0 %d %d"`, 97+8, 97+8)) {
		t.Errorf("SVG of largest input: %.120s", got)
	}
}
