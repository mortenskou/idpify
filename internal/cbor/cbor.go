// Package cbor is a minimal RFC 8949 decoder, sufficient for WebAuthn
// attestation objects and COSE keys. Definite-length items only.
package cbor

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

const maxDepth = 16

// maxPrealloc is the most elements an array or map reserves room for before
// they are decoded. A declared length is only a claim: larger containers
// grow as their elements arrive, so memory stays proportional to the input
// that was actually decoded, at every nesting level.
const maxPrealloc = 16

var ErrTruncated = errors.New("cbor: unexpected end of data")

// Decode decodes the first item in data and returns it with the number of
// bytes consumed. Types: uint/negative ints -> int64, byte strings -> []byte,
// text -> string, arrays -> []any, maps -> map[any]any (keys int64 or string),
// bools, nil, float64. Tags are unwrapped.
func Decode(data []byte) (any, int, error) {
	d := decoder{data: data}
	v, err := d.item(0)
	return v, d.pos, err
}

type decoder struct {
	data []byte
	pos  int
}

func (d *decoder) byte() (byte, error) {
	if d.pos >= len(d.data) {
		return 0, ErrTruncated
	}
	b := d.data[d.pos]
	d.pos++
	return b, nil
}

func (d *decoder) take(n uint64) ([]byte, error) {
	if n > uint64(len(d.data)-d.pos) {
		return nil, ErrTruncated
	}
	b := d.data[d.pos : d.pos+int(n)]
	d.pos += int(n)
	return b, nil
}

func (d *decoder) arg(info byte) (uint64, error) {
	switch {
	case info < 24:
		return uint64(info), nil
	case info == 24:
		b, err := d.take(1)
		if err != nil {
			return 0, err
		}
		return uint64(b[0]), nil
	case info == 25:
		b, err := d.take(2)
		if err != nil {
			return 0, err
		}
		return uint64(binary.BigEndian.Uint16(b)), nil
	case info == 26:
		b, err := d.take(4)
		if err != nil {
			return 0, err
		}
		return uint64(binary.BigEndian.Uint32(b)), nil
	case info == 27:
		b, err := d.take(8)
		if err != nil {
			return 0, err
		}
		return binary.BigEndian.Uint64(b), nil
	}
	return 0, fmt.Errorf("cbor: unsupported additional info %d (indefinite length?)", info)
}

func (d *decoder) item(depth int) (any, error) {
	if depth > maxDepth {
		return nil, errors.New("cbor: nesting too deep")
	}
	ib, err := d.byte()
	if err != nil {
		return nil, err
	}
	major, info := ib>>5, ib&0x1f

	if major == 7 {
		return d.simple(info)
	}
	n, err := d.arg(info)
	if err != nil {
		return nil, err
	}
	switch major {
	case 0:
		if n > math.MaxInt64 {
			return nil, errors.New("cbor: integer overflow")
		}
		return int64(n), nil
	case 1:
		if n > math.MaxInt64 {
			return nil, errors.New("cbor: integer overflow")
		}
		return -1 - int64(n), nil
	case 2:
		b, err := d.take(n)
		if err != nil {
			return nil, err
		}
		out := make([]byte, len(b))
		copy(out, b)
		return out, nil
	case 3:
		b, err := d.take(n)
		if err != nil {
			return nil, err
		}
		return string(b), nil
	case 4:
		if n > uint64(len(d.data)-d.pos) {
			return nil, ErrTruncated
		}
		arr := make([]any, 0, min(n, maxPrealloc))
		for range n {
			v, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		return arr, nil
	case 5:
		if n > uint64(len(d.data)-d.pos) {
			return nil, ErrTruncated
		}
		m := make(map[any]any, min(n, maxPrealloc))
		for range n {
			k, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			switch k.(type) {
			case int64, string:
			default:
				return nil, fmt.Errorf("cbor: unsupported map key type %T", k)
			}
			v, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			if _, dup := m[k]; dup {
				return nil, errors.New("cbor: duplicate map key")
			}
			m[k] = v
		}
		return m, nil
	case 6:
		return d.item(depth + 1) // ignore tag, return content
	}
	return nil, fmt.Errorf("cbor: unknown major type %d", major)
}

func (d *decoder) simple(info byte) (any, error) {
	switch info {
	case 20:
		return false, nil
	case 21:
		return true, nil
	case 22, 23:
		return nil, nil
	case 25:
		b, err := d.take(2)
		if err != nil {
			return nil, err
		}
		return halfToFloat(binary.BigEndian.Uint16(b)), nil
	case 26:
		b, err := d.take(4)
		if err != nil {
			return nil, err
		}
		return float64(math.Float32frombits(binary.BigEndian.Uint32(b))), nil
	case 27:
		b, err := d.take(8)
		if err != nil {
			return nil, err
		}
		return math.Float64frombits(binary.BigEndian.Uint64(b)), nil
	}
	return nil, fmt.Errorf("cbor: unsupported simple value %d", info)
}

func halfToFloat(h uint16) float64 {
	exp := int((h >> 10) & 0x1f)
	mant := float64(h & 0x3ff)
	var v float64
	switch exp {
	case 0:
		v = mant * math.Pow(2, -24)
	case 31:
		if mant == 0 {
			v = math.Inf(1)
		} else {
			v = math.NaN()
		}
	default:
		v = (1 + mant/1024) * math.Pow(2, float64(exp-15))
	}
	if h&0x8000 != 0 {
		v = -v
	}
	return v
}

// Encoder helpers (used by tests and by anything needing simple CBOR output).

// Append encodes v (int, int64, []byte, string, []any, map[any]any, bool, nil).
// Map keys are emitted in the order given by keys when v is OrderedMap.
func Append(dst []byte, v any) []byte {
	switch t := v.(type) {
	case int:
		return appendInt(dst, int64(t))
	case int64:
		return appendInt(dst, t)
	case []byte:
		dst = appendHead(dst, 2, uint64(len(t)))
		return append(dst, t...)
	case string:
		dst = appendHead(dst, 3, uint64(len(t)))
		return append(dst, t...)
	case []any:
		dst = appendHead(dst, 4, uint64(len(t)))
		for _, e := range t {
			dst = Append(dst, e)
		}
		return dst
	case OrderedMap:
		dst = appendHead(dst, 5, uint64(len(t)))
		for _, kv := range t {
			dst = Append(dst, kv[0])
			dst = Append(dst, kv[1])
		}
		return dst
	case bool:
		if t {
			return append(dst, 0xf5)
		}
		return append(dst, 0xf4)
	case nil:
		return append(dst, 0xf6)
	}
	panic(fmt.Sprintf("cbor: cannot encode %T", v))
}

// OrderedMap is a map with deterministic key order for encoding.
type OrderedMap [][2]any

func appendInt(dst []byte, v int64) []byte {
	if v >= 0 {
		return appendHead(dst, 0, uint64(v))
	}
	return appendHead(dst, 1, uint64(-1-v))
}

func appendHead(dst []byte, major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return append(dst, m|byte(n))
	case n <= 0xff:
		return append(dst, m|24, byte(n))
	case n <= 0xffff:
		return binary.BigEndian.AppendUint16(append(dst, m|25), uint16(n))
	case n <= 0xffffffff:
		return binary.BigEndian.AppendUint32(append(dst, m|26), uint32(n))
	}
	return binary.BigEndian.AppendUint64(append(dst, m|27), n)
}
