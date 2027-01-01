package config

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// substituteEnv replaces environment-variable references in every string
// value of a decoded JSON tree. Object keys, numbers and booleans are left
// alone. where is the path of v in the file, for error messages; lookup
// gives a variable's value (os.LookupEnv, or none for a snapshot).
func substituteEnv(v any, where string, lookup func(string) (string, bool)) (any, error) {
	switch v := v.(type) {
	case string:
		return expandEnv(v, where, lookup)
	case []any:
		for i, e := range v {
			out, err := substituteEnv(e, where+"["+strconv.Itoa(i)+"]", lookup)
			if err != nil {
				return nil, err
			}
			v[i] = out
		}
	case map[string]any:
		// Sorted, so the first error reported does not depend on map order.
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			path := k
			if where != "" {
				path = where + "." + k
			}
			out, err := substituteEnv(v[k], path, lookup)
			if err != nil {
				return nil, err
			}
			v[k] = out
		}
	}
	return v, nil
}

// expandEnv replaces ${NAME} with the variable NAME and ${NAME:-default}
// with NAME or, when NAME is unset or empty, default. $${ is a literal ${.
// A $ that does not start one of these is kept as it is, so a password
// such as "pa$word" needs no escaping. Defaults are literal text.
func expandEnv(s, where string, lookup func(string) (string, bool)) (string, error) {
	if !strings.Contains(s, "${") {
		return s, nil
	}
	var out strings.Builder
	for i := 0; i < len(s); {
		rest := s[i:]
		switch {
		case strings.HasPrefix(rest, "$${"):
			out.WriteString("${")
			i += 3
		case strings.HasPrefix(rest, "${"):
			end := strings.IndexByte(rest, '}')
			if end < 0 {
				return "", fmt.Errorf("%s: %q is not closed with }", where, rest)
			}
			ref := rest[:end+1]
			name, def, hasDef := strings.Cut(rest[2:end], ":-")
			if !validEnvName(name) {
				return "", fmt.Errorf("%s: %q is not a valid environment variable reference; write $${ for a literal ${", where, ref)
			}
			val, set := lookup(name)
			switch {
			case hasDef && val == "":
				val = def
			case !set:
				return "", fmt.Errorf("%s: environment variable %s is not set (use ${%s:-default} to give a default)", where, name, name)
			}
			out.WriteString(val)
			i += end + 1
		default:
			out.WriteByte(s[i])
			i++
		}
	}
	return out.String(), nil
}

// validEnvName reports whether name is letters, digits and underscores,
// starting with a letter or underscore.
func validEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i, r := range name {
		switch {
		case r == '_', 'a' <= r && r <= 'z', 'A' <= r && r <= 'Z':
		case '0' <= r && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}
