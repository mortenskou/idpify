package cbor

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func ints(vs ...int64) []any {
	out := make([]any, len(vs))
	for i, v := range vs {
		out[i] = v
	}
	return out
}

// TestDecodeRFC8949 checks the decoder against the examples in RFC 8949
// Appendix A (Table 6). Tags are unwrapped, so tagged items decode to their
// content.
func TestDecodeRFC8949(t *testing.T) {
	oneTo25 := make([]any, 25)
	for i := range oneTo25 {
		oneTo25[i] = int64(i + 1)
	}
	cases := []struct {
		hex  string
		want any
	}{
		// Unsigned and negative integers.
		{"00", int64(0)},
		{"01", int64(1)},
		{"0a", int64(10)},
		{"17", int64(23)},
		{"1818", int64(24)},
		{"1819", int64(25)},
		{"1864", int64(100)},
		{"1903e8", int64(1000)},
		{"1a000f4240", int64(1000000)},
		{"1b000000e8d4a51000", int64(1000000000000)},
		{"20", int64(-1)},
		{"29", int64(-10)},
		{"3863", int64(-100)},
		{"3903e7", int64(-1000)},
		// Half, single and double precision floats.
		{"f90000", 0.0},
		{"f93c00", 1.0},
		{"fb3ff199999999999a", 1.1},
		{"f93e00", 1.5},
		{"f97bff", 65504.0},
		{"fa47c35000", 100000.0},
		{"fa7f7fffff", 3.4028234663852886e+38},
		{"fb7e37e43c8800759c", 1.0e+300},
		{"f90001", 5.960464477539063e-8},
		{"f90400", 0.00006103515625},
		{"f9c400", -4.0},
		{"fbc010666666666666", -4.1},
		{"f97c00", math.Inf(1)},
		{"f9fc00", math.Inf(-1)},
		{"fa7f800000", math.Inf(1)},
		{"faff800000", math.Inf(-1)},
		{"fb7ff0000000000000", math.Inf(1)},
		{"fbfff0000000000000", math.Inf(-1)},
		// Simple values.
		{"f4", false},
		{"f5", true},
		{"f6", nil},
		{"f7", nil},
		// Tags (content is returned, the tag number is dropped).
		{"c074323031332d30332d32315432303a30343a30305a", "2013-03-21T20:04:00Z"},
		{"c11a514b67b0", int64(1363896240)},
		{"c1fb41d452d9ec200000", 1363896240.5},
		{"d74401020304", []byte{1, 2, 3, 4}},
		{"d818456449455446", []byte("dIETF")},
		{"d82076687474703a2f2f7777772e6578616d706c652e636f6d", "http://www.example.com"},
		{"c249010000000000000000", []byte{1, 0, 0, 0, 0, 0, 0, 0, 0}},
		{"c349010000000000000000", []byte{1, 0, 0, 0, 0, 0, 0, 0, 0}},
		// Byte and text strings.
		{"40", []byte{}},
		{"4401020304", []byte{1, 2, 3, 4}},
		{"60", ""},
		{"6161", "a"},
		{"6449455446", "IETF"},
		{"62225c", `"\`},
		{"62c3bc", "ü"},
		{"63e6b0b4", "水"},
		{"64f0908591", "\U00010151"},
		// Arrays and maps.
		{"80", []any{}},
		{"83010203", ints(1, 2, 3)},
		{"8301820203820405", []any{int64(1), ints(2, 3), ints(4, 5)}},
		{"98190102030405060708090a0b0c0d0e0f101112131415161718181819", oneTo25},
		{"a0", map[any]any{}},
		{"a201020304", map[any]any{int64(1): int64(2), int64(3): int64(4)}},
		{"a26161016162820203", map[any]any{"a": int64(1), "b": ints(2, 3)}},
		{"826161a161626163", []any{"a", map[any]any{"b": "c"}}},
		{"a56161614161626142616361436164614461656145", map[any]any{"a": "A", "b": "B", "c": "C", "d": "D", "e": "E"}},
	}
	for _, c := range cases {
		data := unhex(t, c.hex)
		got, n, err := Decode(data)
		if err != nil {
			t.Errorf("%s: %v", c.hex, err)
			continue
		}
		if n != len(data) {
			t.Errorf("%s: consumed %d of %d bytes", c.hex, n, len(data))
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %#v (%T), want %#v (%T)", c.hex, got, got, c.want, c.want)
		}
	}
}

func TestDecodeSpecialFloats(t *testing.T) {
	// RFC 8949 Appendix A: NaN in all three widths.
	for _, h := range []string{"f97e00", "fa7fc00000", "fb7ff8000000000000"} {
		v, _, err := Decode(unhex(t, h))
		f, ok := v.(float64)
		if err != nil || !ok || !math.IsNaN(f) {
			t.Errorf("%s: got %v, %v; want NaN", h, v, err)
		}
	}
	// -0.0 must keep its sign.
	v, _, err := Decode(unhex(t, "f98000"))
	f, ok := v.(float64)
	if err != nil || !ok || f != 0 || !math.Signbit(f) {
		t.Errorf("f98000: got %v, %v; want -0.0", v, err)
	}
	// Largest subnormal and smallest negative subnormal half floats.
	if v, _, _ := Decode(unhex(t, "f903ff")); v != 1023*math.Pow(2, -24) {
		t.Errorf("f903ff: got %v", v)
	}
	if v, _, _ := Decode(unhex(t, "f98001")); v != -math.Pow(2, -24) {
		t.Errorf("f98001: got %v", v)
	}
}

// Every half-precision bit pattern must agree with an independent conversion
// that widens the half float to a single float bit by bit.
func TestHalfFloatExhaustive(t *testing.T) {
	widen := func(h uint16) float64 {
		sign := uint32(h>>15) << 31
		exp := uint32(h>>10) & 0x1f
		mant := uint32(h) & 0x3ff
		switch exp {
		case 0:
			if mant == 0 {
				return float64(math.Float32frombits(sign))
			}
			// Normalise the subnormal.
			e := uint32(127 - 15 + 1)
			for mant&0x400 == 0 {
				mant <<= 1
				e--
			}
			return float64(math.Float32frombits(sign | e<<23 | (mant&0x3ff)<<13))
		case 31:
			return float64(math.Float32frombits(sign | 0xff<<23 | mant<<13))
		}
		return float64(math.Float32frombits(sign | (exp+127-15)<<23 | mant<<13))
	}
	for i := 0; i <= 0xffff; i++ {
		h := uint16(i)
		v, n, err := Decode([]byte{0xf9, byte(h >> 8), byte(h)})
		got, ok := v.(float64)
		if err != nil || n != 3 || !ok {
			t.Fatalf("%04x: %v, %d, %v", h, v, n, err)
		}
		want := widen(h)
		if math.IsNaN(want) {
			if !math.IsNaN(got) {
				t.Fatalf("%04x: got %v, want NaN", h, got)
			}
			continue
		}
		if got != want || math.Signbit(got) != math.Signbit(want) {
			t.Fatalf("%04x: got %v, want %v", h, got, want)
		}
	}
}

func TestDecodeIntegerLimits(t *testing.T) {
	v, _, err := Decode(unhex(t, "1b7fffffffffffffff"))
	if err != nil || v != int64(math.MaxInt64) {
		t.Errorf("max int64: %v, %v", v, err)
	}
	v, _, err = Decode(unhex(t, "3b7fffffffffffffff"))
	if err != nil || v != int64(math.MinInt64) {
		t.Errorf("min int64: %v, %v", v, err)
	}
	// RFC 8949 Appendix A: 18446744073709551615 and -18446744073709551616 do
	// not fit in an int64 and must be rejected rather than wrapped.
	for _, h := range []string{"1bffffffffffffffff", "3bffffffffffffffff", "1b8000000000000000", "3b8000000000000000"} {
		v, _, err := Decode(unhex(t, h))
		if err == nil || !strings.Contains(err.Error(), "overflow") {
			t.Errorf("%s: got %v, %v; want overflow error", h, v, err)
		}
	}
}

func TestDecodeConsumed(t *testing.T) {
	// Only the first item is decoded; the count tells the caller where it ends.
	v, n, err := Decode(unhex(t, "83010203f5ff"))
	if err != nil || n != 4 || !reflect.DeepEqual(v, ints(1, 2, 3)) {
		t.Fatalf("got %v, %d, %v", v, n, err)
	}
	v, n, err = Decode(unhex(t, "a1616101"+"00"))
	if err != nil || n != 4 || !reflect.DeepEqual(v, map[any]any{"a": int64(1)}) {
		t.Fatalf("got %v, %d, %v", v, n, err)
	}
}

func TestDecodeByteStringIsCopied(t *testing.T) {
	data := unhex(t, "4401020304")
	v, _, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	data[1] = 0xff
	if !bytes.Equal(v.([]byte), []byte{1, 2, 3, 4}) {
		t.Errorf("decoded bytes alias the input: %x", v)
	}
}

func TestDecodeTruncated(t *testing.T) {
	cases := []string{
		"",                 // nothing at all
		"18",               // uint8 argument missing
		"1903",             // uint16 argument short
		"1a000f42",         // uint32 argument short
		"1b000000e8d4a510", // uint64 argument short
		"38",               // negative int argument missing
		"44010203",         // byte string one byte short
		"5803",             // byte string, length says 3, none present
		"64494554",         // text string one byte short
		"83",               // array announces more items than bytes left
		"8201",             // array of 2 with a single item
		"821818",           // second array item missing
		"828118",           // nested item truncated
		"a1",               // map announces more entries than bytes left
		"a201",             // map of 2 with one byte left
		"a101",             // key present, value missing
		"a118",             // key truncated
		"a1616118",         // value truncated
		"c0",               // tag without content
		"d818",             // tag number, no content
		"d8",               // tag number missing
		"f9",               // half float missing
		"f93c",             // half float short
		"fa47c350",         // single float short
		"fb3ff19999999999", // double float short
		"5b0000000100000000",
		"7bffffffffffffffff41", // length far beyond the data (and beyond int)
		"9b00000001000000000102",
		"bbffffffffffffffff0102",
	}
	for _, h := range cases {
		v, _, err := Decode(unhex(t, h))
		if !errors.Is(err, ErrTruncated) {
			t.Errorf("%q: got %v, %v; want ErrTruncated", h, v, err)
		}
	}
}

func TestDecodeUnsupported(t *testing.T) {
	cases := []struct{ hex, wantErr string }{
		// RFC 8949 Appendix A indefinite-length examples: not supported.
		{"5f42010243030405ff", "additional info 31"},
		{"7f657374726561646d696e67ff", "additional info 31"},
		{"9fff", "additional info 31"},
		{"9f018202039f0405ffff", "additional info 31"},
		{"83018202039f0405ff", "additional info 31"},
		{"bf61610161629f0203ffff", "additional info 31"},
		{"826161bf61626163ff", "additional info 31"},
		{"bf6346756ef563416d7421ff", "additional info 31"},
		// Reserved additional information values.
		{"1c", "additional info 28"},
		{"3d", "additional info 29"},
		{"5e", "additional info 30"},
		{"dc00", "additional info 28"},
		// Simple values other than false/true/null/undefined.
		{"f0", "simple value 16"},
		{"e0", "simple value 0"},
		{"f8ff", "simple value 24"},
		{"fc", "simple value 28"},
		{"ff", "simple value 31"}, // a lone "break"
		// Map keys must be integers or text.
		{"a1f501", "map key type bool"},
		{"a1410102", "map key type []uint8"},
		{"a1800102", "map key type []interface"},
		{"a1f93c0001", "map key type float64"},
		{"a1f601", "map key type <nil>"},
		// Duplicate keys.
		{"a201020103", "duplicate map key"},
		{"a2616101616102", "duplicate map key"},
	}
	for _, c := range cases {
		v, _, err := Decode(unhex(t, c.hex))
		if err == nil || !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("%s: got %v, %v; want error containing %q", c.hex, v, err, c.wantErr)
		}
		if errors.Is(err, ErrTruncated) {
			t.Errorf("%s: reported as truncated", c.hex)
		}
	}
}

func TestDecodeMapKeyTypesAreDistinct(t *testing.T) {
	// The integer 1 and the text "1" are different keys.
	v, _, err := Decode(unhex(t, "a20102613103"))
	want := map[any]any{int64(1): int64(2), "1": int64(3)}
	if err != nil || !reflect.DeepEqual(v, want) {
		t.Fatalf("got %v, %v", v, err)
	}
}

func TestDecodeNestingLimit(t *testing.T) {
	nested := func(depth int, prefix byte) []byte {
		return append(bytes.Repeat([]byte{prefix}, depth), 0x00)
	}
	// maxDepth nested containers around an integer are fine.
	v, n, err := Decode(nested(maxDepth, 0x81))
	if err != nil || n != maxDepth+1 {
		t.Fatalf("depth %d: %v, %d, %v", maxDepth, v, n, err)
	}
	for range maxDepth {
		arr, ok := v.([]any)
		if !ok || len(arr) != 1 {
			t.Fatalf("unexpected shape %#v", v)
		}
		v = arr[0]
	}
	if v != int64(0) {
		t.Fatalf("innermost value %#v", v)
	}
	// One more level is rejected, for arrays, maps (as values) and tags alike.
	for _, data := range [][]byte{
		nested(maxDepth+1, 0x81),
		nested(maxDepth+1, 0xc0),
		append(bytes.Repeat([]byte{0xa1, 0x00}, maxDepth+1), 0x00),
		bytes.Repeat([]byte{0x81}, 1000),
	} {
		_, _, err := Decode(data)
		if err == nil || !strings.Contains(err.Error(), "nesting too deep") {
			t.Errorf("%x...: got %v; want nesting error", data[:4], err)
		}
	}
}

// TestAppendRFC8949 checks the encoder against the RFC 8949 Appendix A
// encodings (shortest-form heads).
func TestAppendRFC8949(t *testing.T) {
	oneTo25 := make([]any, 25)
	for i := range oneTo25 {
		oneTo25[i] = i + 1
	}
	cases := []struct {
		v    any
		want string
	}{
		{0, "00"},
		{1, "01"},
		{10, "0a"},
		{23, "17"},
		{24, "1818"},
		{25, "1819"},
		{100, "1864"},
		{1000, "1903e8"},
		{1000000, "1a000f4240"},
		{int64(1000000000000), "1b000000e8d4a51000"},
		{-1, "20"},
		{-10, "29"},
		{-100, "3863"},
		{-1000, "3903e7"},
		{int64(-1000), "3903e7"},
		{false, "f4"},
		{true, "f5"},
		{nil, "f6"},
		{[]byte{}, "40"},
		{[]byte{1, 2, 3, 4}, "4401020304"},
		{"", "60"},
		{"a", "6161"},
		{"IETF", "6449455446"},
		{`"\`, "62225c"},
		{"ü", "62c3bc"},
		{"水", "63e6b0b4"},
		{"\U00010151", "64f0908591"},
		{[]any{}, "80"},
		{[]any{1, 2, 3}, "83010203"},
		{[]any{1, []any{2, 3}, []any{4, 5}}, "8301820203820405"},
		{oneTo25, "98190102030405060708090a0b0c0d0e0f101112131415161718181819"},
		{OrderedMap{}, "a0"},
		{OrderedMap{{1, 2}, {3, 4}}, "a201020304"},
		{OrderedMap{{"a", 1}, {"b", []any{2, 3}}}, "a26161016162820203"},
		{[]any{"a", OrderedMap{{"b", "c"}}}, "826161a161626163"},
		{OrderedMap{{"a", "A"}, {"b", "B"}, {"c", "C"}, {"d", "D"}, {"e", "E"}}, "a56161614161626142616361436164614461656145"},
		// Head width boundaries.
		{255, "18ff"},
		{256, "190100"},
		{65535, "19ffff"},
		{65536, "1a00010000"},
		{int64(4294967295), "1affffffff"},
		{int64(4294967296), "1b0000000100000000"},
		{int64(math.MaxInt64), "1b7fffffffffffffff"},
		{-24, "37"},
		{-25, "3818"},
		{-256, "38ff"},
		{-257, "390100"},
		{-65537, "3a00010000"},
		{int64(math.MinInt64), "3b7fffffffffffffff"},
	}
	for _, c := range cases {
		if got := hex.EncodeToString(Append(nil, c.v)); got != c.want {
			t.Errorf("Append(%#v) = %s, want %s", c.v, got, c.want)
		}
	}
}

func TestAppendKeepsPrefixAndOrder(t *testing.T) {
	// Output is appended to dst, and OrderedMap keys keep the given order.
	got := Append([]byte{0xde, 0xad}, OrderedMap{{"b", 1}, {"a", 2}})
	if want := "dead" + "a2" + "616201" + "616102"; hex.EncodeToString(got) != want {
		t.Errorf("got %x, want %s", got, want)
	}
}

func TestAppendLongStrings(t *testing.T) {
	// 24, 256 and 65536 byte payloads need 1, 2 and 4 byte length arguments.
	for _, c := range []struct {
		n    int
		head string
	}{{23, "57"}, {24, "5818"}, {256, "590100"}, {65536, "5a00010000"}} {
		payload := bytes.Repeat([]byte{0xab}, c.n)
		enc := Append(nil, payload)
		head := unhex(t, c.head)
		if !bytes.HasPrefix(enc, head) || len(enc) != len(head)+c.n {
			t.Errorf("%d bytes: head %x, len %d", c.n, enc[:len(head)], len(enc))
		}
		v, n, err := Decode(enc)
		if err != nil || n != len(enc) || !bytes.Equal(v.([]byte), payload) {
			t.Errorf("%d bytes: round trip failed: %d, %v", c.n, n, err)
		}
		// Dropping the last byte must be detected.
		if _, _, err := Decode(enc[:len(enc)-1]); !errors.Is(err, ErrTruncated) {
			t.Errorf("%d bytes truncated: %v", c.n, err)
		}
	}
}

func TestAppendUnsupportedTypePanics(t *testing.T) {
	for _, v := range []any{1.5, uint(1), map[any]any{}, struct{}{}, []any{1, 2.5}} {
		func() {
			defer func() {
				r := recover()
				s, _ := r.(string)
				if !strings.Contains(s, "cbor: cannot encode") {
					t.Errorf("Append(%#v): recovered %v, want encode panic", v, r)
				}
			}()
			Append(nil, v)
		}()
	}
}

// Not parallel: it measures the bytes Decode allocates, which other tests
// running at the same time would add to.
func TestDecodeAllocationBoundedByInput(t *testing.T) {
	// Nested arrays and maps each declare as many elements as there are
	// bytes left, then the innermost item is invalid. Containers sized from
	// the declared lengths reserved memory at every level before decoding
	// a single element.
	const size = 1 << 20
	for _, tc := range []struct {
		name string
		head byte // major type with 4-byte length
	}{{"arrays", 0x9a}, {"maps", 0xba}} {
		// Each level declares exactly the bytes after its header, the most
		// the decoder lets a length claim.
		data := make([]byte, size)
		for i := range maxDepth + 1 {
			data[5*i] = tc.head
			binary.BigEndian.PutUint32(data[5*i+1:], uint32(size-5*(i+1)))
		}
		data[5*(maxDepth+1)] = 0xff // unsupported simple value: decoding stops here

		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, _, err := Decode(data)
		runtime.ReadMemStats(&after)
		if err == nil {
			t.Fatalf("%s: decoded invalid input", tc.name)
		}
		if got := after.TotalAlloc - before.TotalAlloc; got > uint64(len(data)) {
			t.Errorf("%s: decoding %d bytes allocated %d bytes, want at most the input size", tc.name, len(data), got)
		}
	}
	// Containers still grow to what they hold.
	arr := make([]any, 5000)
	for i := range arr {
		arr[i] = int64(i)
	}
	if v, _, err := Decode(Append(nil, arr)); err != nil || !reflect.DeepEqual(v, arr) {
		t.Errorf("5000-element array: err = %v, equal = %v", err, reflect.DeepEqual(v, arr))
	}
	var om OrderedMap
	for i := range 5000 {
		om = append(om, [2]any{int64(i), "v"})
	}
	v, _, err := Decode(Append(nil, om))
	if m, ok := v.(map[any]any); err != nil || !ok || len(m) != 5000 || m[int64(4999)] != "v" {
		t.Errorf("5000-entry map: err = %v, got %T of %d", err, v, len(m))
	}
}
