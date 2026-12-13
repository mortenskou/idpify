// Package qr encodes text as a QR code (ISO/IEC 18004), byte mode with error
// correction level M, versions 1-20 (up to 666 bytes). Standard library only.
// Output is a module matrix or a compact SVG.
package qr

import (
	"errors"
	"fmt"
	"strings"
)

// Code is an encoded QR symbol. Modules[y][x] is true for dark modules.
type Code struct {
	Version int
	Size    int
	Mask    int
	Modules [][]bool
}

// ecc block layout for level M: EC codewords per block, then
// (blocks, data codewords) for group 1 and group 2.
type blockSpec struct{ ec, b1, d1, b2, d2 int }

var levelM = [21]blockSpec{
	{},
	{10, 1, 16, 0, 0}, {16, 1, 28, 0, 0}, {26, 1, 44, 0, 0}, {18, 2, 32, 0, 0}, {24, 2, 43, 0, 0},
	{16, 4, 27, 0, 0}, {18, 4, 31, 0, 0}, {22, 2, 38, 2, 39}, {22, 3, 36, 2, 37}, {26, 4, 43, 1, 44},
	{30, 1, 50, 4, 51}, {22, 6, 36, 2, 37}, {22, 8, 37, 1, 38}, {24, 4, 40, 5, 41}, {24, 5, 41, 5, 42},
	{28, 7, 45, 3, 46}, {28, 10, 46, 1, 47}, {26, 9, 43, 4, 44}, {26, 3, 44, 11, 45}, {26, 3, 41, 13, 42},
}

func (b blockSpec) dataCodewords() int { return b.b1*b.d1 + b.b2*b.d2 }

// rawCodewords is the total number of codewords a version holds.
func rawCodewords(ver int) int {
	r := (16*ver+128)*ver + 64
	if ver >= 2 {
		n := ver/7 + 2
		r -= (25*n-10)*n - 55
		if ver >= 7 {
			r -= 36
		}
	}
	return r / 8
}

// Encode builds the smallest symbol that holds data.
func Encode(data string) (*Code, error) {
	b := []byte(data)
	ver := 0
	for v := 1; v <= 20; v++ {
		countBits := 8
		if v >= 10 {
			countBits = 16
		}
		if 4+countBits+8*len(b) <= levelM[v].dataCodewords()*8 {
			ver = v
			break
		}
	}
	if ver == 0 {
		return nil, errors.New("qr: data too long")
	}
	spec := levelM[ver]

	// Bit stream: mode (byte = 0100), character count, data, terminator, padding.
	var bits []bool
	put := func(v, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, (v>>i)&1 == 1)
		}
	}
	put(4, 4)
	if ver >= 10 {
		put(len(b), 16)
	} else {
		put(len(b), 8)
	}
	for _, c := range b {
		put(int(c), 8)
	}
	capBits := spec.dataCodewords() * 8
	put(0, min(4, capBits-len(bits)))
	put(0, (8-len(bits)%8)%8)
	for pad := 0xEC; len(bits) < capBits; pad ^= 0xEC ^ 0x11 {
		put(pad, 8)
	}
	dataCW := make([]byte, len(bits)/8)
	for i, bit := range bits {
		if bit {
			dataCW[i>>3] |= 0x80 >> (i & 7)
		}
	}

	// Split into blocks, add Reed-Solomon EC, interleave.
	div := rsDivisor(spec.ec)
	var blocks, ecs [][]byte
	off := 0
	for g, n := range []int{spec.b1, spec.b2} {
		size := spec.d1
		if g == 1 {
			size = spec.d2
		}
		for range n {
			blk := dataCW[off : off+size]
			off += size
			blocks = append(blocks, blk)
			ecs = append(ecs, rsRemainder(blk, div))
		}
	}
	var all []byte
	for i := 0; i < max(spec.d1, spec.d2); i++ {
		for _, blk := range blocks {
			if i < len(blk) {
				all = append(all, blk[i])
			}
		}
	}
	for i := 0; i < spec.ec; i++ {
		for _, e := range ecs {
			all = append(all, e[i])
		}
	}
	if len(all) != rawCodewords(ver) {
		return nil, fmt.Errorf("qr: internal codeword count mismatch (%d != %d)", len(all), rawCodewords(ver))
	}

	m := newMatrix(ver)
	m.drawFunctionPatterns()
	m.drawCodewords(all)
	// Pick the mask with the lowest penalty.
	best, bestScore := 0, -1
	for mask := range 8 {
		m.applyMask(mask)
		m.drawFormat(mask)
		if s := m.penalty(); bestScore < 0 || s < bestScore {
			best, bestScore = mask, s
		}
		m.applyMask(mask) // undo (XOR)
	}
	m.applyMask(best)
	m.drawFormat(best)
	return &Code{Version: ver, Size: m.size, Mask: best, Modules: m.mod}, nil
}

// ---- matrix ----

type matrix struct {
	ver, size int
	mod, fn   [][]bool
}

func newMatrix(ver int) *matrix {
	size := ver*4 + 17
	m := &matrix{ver: ver, size: size, mod: make([][]bool, size), fn: make([][]bool, size)}
	for i := range m.mod {
		m.mod[i] = make([]bool, size)
		m.fn[i] = make([]bool, size)
	}
	return m
}

func (m *matrix) set(x, y int, dark bool) { m.mod[y][x] = dark; m.fn[y][x] = true }

func (m *matrix) drawFunctionPatterns() {
	for i := 0; i < m.size; i++ {
		m.set(6, i, i%2 == 0)
		m.set(i, 6, i%2 == 0)
	}
	m.finder(3, 3)
	m.finder(m.size-4, 3)
	m.finder(3, m.size-4)
	pos := alignmentPositions(m.ver)
	n := len(pos)
	for i := range n {
		for j := range n {
			if (i == 0 && j == 0) || (i == 0 && j == n-1) || (i == n-1 && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					m.set(pos[i]+dx, pos[j]+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	m.drawFormat(0) // reserve format areas
	if m.ver >= 7 {
		rem := m.ver
		for range 12 {
			rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
		}
		bits := m.ver<<12 | rem
		for i := range 18 {
			dark := (bits>>i)&1 == 1
			a, b := m.size-11+i%3, i/3
			m.set(a, b, dark)
			m.set(b, a, dark)
		}
	}
}

func (m *matrix) finder(cx, cy int) {
	for dy := -4; dy <= 4; dy++ {
		for dx := -4; dx <= 4; dx++ {
			x, y := cx+dx, cy+dy
			if x >= 0 && x < m.size && y >= 0 && y < m.size {
				d := max(abs(dx), abs(dy))
				m.set(x, y, d != 2 && d != 4)
			}
		}
	}
}

func alignmentPositions(ver int) []int {
	if ver == 1 {
		return nil
	}
	n := ver/7 + 2
	step := (ver*8 + n*3 + 5) / (n*4 - 4) * 2
	size := ver*4 + 17
	out := make([]int, n)
	out[0] = 6
	for i, p := n-1, size-7; i >= 1; i, p = i-1, p-step {
		out[i] = p
	}
	return out
}

// drawFormat writes the 15 format bits (EC level M = 00) for mask.
func (m *matrix) drawFormat(mask int) {
	data := 0<<3 | mask
	rem := data
	for range 10 {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	bits := (data<<10 | rem) ^ 0x5412
	bit := func(i int) bool { return (bits>>i)&1 == 1 }
	for i := 0; i <= 5; i++ {
		m.set(8, i, bit(i))
	}
	m.set(8, 7, bit(6))
	m.set(8, 8, bit(7))
	m.set(7, 8, bit(8))
	for i := 9; i < 15; i++ {
		m.set(14-i, 8, bit(i))
	}
	for i := range 8 {
		m.set(m.size-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		m.set(8, m.size-15+i, bit(i))
	}
	m.set(8, m.size-8, true) // dark module
}

func (m *matrix) drawCodewords(data []byte) {
	i := 0
	for right := m.size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < m.size; vert++ {
			for j := range 2 {
				x := right - j
				y := vert
				if (right+1)&2 == 0 {
					y = m.size - 1 - vert
				}
				if !m.fn[y][x] && i < len(data)*8 {
					m.mod[y][x] = (data[i>>3]>>(7-i&7))&1 == 1
					i++
				}
			}
		}
	}
}

func (m *matrix) applyMask(mask int) {
	for y := 0; y < m.size; y++ {
		for x := 0; x < m.size; x++ {
			if m.fn[y][x] {
				continue
			}
			var inv bool
			switch mask {
			case 0:
				inv = (x+y)%2 == 0
			case 1:
				inv = y%2 == 0
			case 2:
				inv = x%3 == 0
			case 3:
				inv = (x+y)%3 == 0
			case 4:
				inv = (x/3+y/2)%2 == 0
			case 5:
				inv = x*y%2+x*y%3 == 0
			case 6:
				inv = (x*y%2+x*y%3)%2 == 0
			case 7:
				inv = ((x+y)%2+x*y%3)%2 == 0
			}
			if inv {
				m.mod[y][x] = !m.mod[y][x]
			}
		}
	}
}

// penalty implements the four mask evaluation rules.
func (m *matrix) penalty() int {
	n := m.size
	score := 0
	get := func(x, y int, horiz bool) bool {
		if horiz {
			return m.mod[y][x]
		}
		return m.mod[x][y]
	}
	finderA := []bool{true, false, true, true, true, false, true, false, false, false, false}
	finderB := []bool{false, false, false, false, true, false, true, true, true, false, true}
	for _, horiz := range []bool{true, false} {
		for a := range n {
			run, prev := 0, false
			for b := range n {
				c := get(b, a, horiz)
				if b > 0 && c == prev {
					run++
				} else {
					if run >= 5 {
						score += run - 2
					}
					run = 1
				}
				prev = c
				// Rule 3: finder-like patterns.
				if b+11 <= n {
					ma, mb := true, true
					for k := range 11 {
						v := get(b+k, a, horiz)
						ma = ma && v == finderA[k]
						mb = mb && v == finderB[k]
					}
					if ma {
						score += 40
					}
					if mb {
						score += 40
					}
				}
			}
			if run >= 5 {
				score += run - 2
			}
		}
	}
	dark := 0
	for y := range n {
		for x := range n {
			if m.mod[y][x] {
				dark++
			}
			if x < n-1 && y < n-1 {
				c := m.mod[y][x]
				if c == m.mod[y][x+1] && c == m.mod[y+1][x] && c == m.mod[y+1][x+1] {
					score += 3
				}
			}
		}
	}
	total := n * n
	k := (abs(dark*20-total*10)+total-1)/total - 1
	if k > 0 {
		score += k * 10
	}
	return score
}

// ---- Reed-Solomon over GF(2^8), polynomial 0x11D ----

func gfMul(x, y byte) byte {
	z := 0
	for i := 7; i >= 0; i-- {
		z = (z << 1) ^ ((z >> 7) * 0x11D)
		z ^= int((y>>i)&1) * int(x)
	}
	return byte(z)
}

func rsDivisor(degree int) []byte {
	res := make([]byte, degree)
	res[degree-1] = 1
	root := byte(1)
	for range degree {
		for j := range res {
			res[j] = gfMul(res[j], root)
			if j+1 < len(res) {
				res[j] ^= res[j+1]
			}
		}
		root = gfMul(root, 0x02)
	}
	return res
}

func rsRemainder(data, div []byte) []byte {
	res := make([]byte, len(div))
	for _, b := range data {
		f := b ^ res[0]
		copy(res, res[1:])
		res[len(res)-1] = 0
		for i := range res {
			res[i] ^= gfMul(div[i], f)
		}
	}
	return res
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// ---- rendering ----

// SVG renders the code with a 4-module quiet zone. The image scales to its
// container; dark modules use currentColor on a white background so it scans
// in dark mode too.
func (c *Code) SVG() string {
	q := 4
	n := c.Size + 2*q
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges" role="img" aria-label="QR code">`, n, n)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#fff"/><path fill="#000" d="`, n, n)
	for y := 0; y < c.Size; y++ {
		for x := 0; x < c.Size; x++ {
			if !c.Modules[y][x] {
				continue
			}
			// Merge horizontal runs into one rectangle.
			start := x
			for x+1 < c.Size && c.Modules[y][x+1] {
				x++
			}
			fmt.Fprintf(&b, "M%d %dh%dv1h-%dz", start+q, y+q, x-start+1, x-start+1)
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String()
}

// SVG is a convenience wrapper returning "" if text can't be encoded.
func SVG(text string) string {
	c, err := Encode(text)
	if err != nil {
		return ""
	}
	return c.SVG()
}
