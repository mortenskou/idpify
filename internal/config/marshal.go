package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// Marshal writes v (a Config, or any part of one) as a configuration
// document with two-space indentation. It leaves out zero values, except
// behind a non-nil pointer (an explicit false is kept), and writes every
// string so that loading gives it back: a literal "${" becomes "$${". A
// string that is a key of refs is written as the reference ${refs[key]}
// instead.
func Marshal(v any, refs map[string]string) ([]byte, error) {
	var b bytes.Buffer
	m := marshaler{refs: refs}
	if err := m.value(&b, reflect.ValueOf(v), ""); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := json.Indent(&out, b.Bytes(), "", "  "); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}

type marshaler struct{ refs map[string]string }

var jsonMarshaler = reflect.TypeFor[json.Marshaler]()

// value writes v; path names it in errors.
func (m marshaler) value(b *bytes.Buffer, v reflect.Value, path string) error {
	if !v.IsValid() {
		b.WriteString("null")
		return nil
	}
	if v.Kind() == reflect.Interface || v.Kind() == reflect.Pointer {
		if v.IsNil() {
			b.WriteString("null")
			return nil
		}
		if v.Kind() == reflect.Interface {
			return m.value(b, v.Elem(), path)
		}
		if !v.Type().Implements(jsonMarshaler) {
			return m.value(b, v.Elem(), path)
		}
	}
	if raw, ok := v.Interface().(json.RawMessage); ok && len(raw) > 0 {
		// JSON inside the document (a snapshot's sessions) is substituted
		// on loading like the rest, so its strings are escaped as well.
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		var tree any
		if err := d.Decode(&tree); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		return m.value(b, reflect.ValueOf(&tree).Elem(), path)
	}
	if v.Type().Implements(jsonMarshaler) && v.Kind() != reflect.String {
		// Durations and times; their text has no "${".
		raw, err := json.Marshal(v.Interface())
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		b.Write(raw)
		return nil
	}
	switch v.Kind() {
	case reflect.String:
		if n, ok := v.Interface().(json.Number); ok {
			b.WriteString(n.String())
			return nil
		}
		s := v.String()
		if name, ok := m.refs[s]; ok {
			return writeJSONString(b, "${"+name+"}")
		}
		return writeJSONString(b, strings.ReplaceAll(s, "${", "$${"))
	case reflect.Struct:
		return m.object(b, v, path)
	case reflect.Map:
		keys := v.MapKeys()
		slices.SortFunc(keys, func(a, c reflect.Value) int { return strings.Compare(a.String(), c.String()) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			// Keys are not substituted at load, so they are written as
			// they are.
			if err := writeJSONString(b, k.String()); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := m.value(b, v.MapIndex(k), path+"."+k.String()); err != nil {
				return err
			}
		}
		b.WriteByte('}')
		return nil
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			raw, err := json.Marshal(v.Interface()) // base64, as json reads it
			if err != nil {
				return err
			}
			b.Write(raw)
			return nil
		}
		b.WriteByte('[')
		for i := range v.Len() {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := m.value(b, v.Index(i), fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
		b.WriteByte(']')
		return nil
	default:
		raw, err := json.Marshal(v.Interface())
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		b.Write(raw)
		return nil
	}
}

// object writes a struct's exported fields under their JSON names, leaving
// out zero values and fields tagged "-".
func (m marshaler) object(b *bytes.Buffer, v reflect.Value, path string) error {
	b.WriteByte('{')
	first := true
	t := v.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		fv := v.Field(i)
		if fv.IsZero() || ((fv.Kind() == reflect.Slice || fv.Kind() == reflect.Map) && fv.Len() == 0) {
			continue
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		if err := writeJSONString(b, name); err != nil {
			return err
		}
		b.WriteByte(':')
		if err := m.value(b, fv, strings.TrimPrefix(path+"."+name, ".")); err != nil {
			return err
		}
	}
	b.WriteByte('}')
	return nil
}

// writeJSONString writes s as a JSON string without HTML escaping, so the
// document stays readable.
func writeJSONString(b *bytes.Buffer, s string) error {
	enc := json.NewEncoder(b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return err
	}
	b.Truncate(b.Len() - 1) // Encode ends with a newline
	return nil
}
