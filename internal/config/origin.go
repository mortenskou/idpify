package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// DefaultCORSMaxAge is cors.max_age when the file leaves it out, and
// MaxCORSMaxAge the largest value it may have.
const (
	DefaultCORSMaxAge = 600 * time.Second
	MaxCORSMaxAge     = 24 * time.Hour
)

// CORSMaxAge is how long a browser may cache a preflight answer; zero
// means no Access-Control-Max-Age header.
func (c *Config) CORSMaxAge() time.Duration {
	if c.CORS.MaxAge == nil {
		return DefaultCORSMaxAge
	}
	return c.CORS.MaxAge.Duration
}

// AnyOrigin is the allowed_origins entry that stands for every origin. It
// is accepted only for a client with allow_any_origin.
const AnyOrigin = "*"

// NormalizeOrigin checks one allowed_origins entry and returns it in the
// form browsers send in the Origin header: an http or https scheme and
// host in lower case, the port only when it is not the scheme's default,
// no path, query or fragment. A trailing "/" is dropped. "*" and "null"
// are not origins and are refused here.
func NormalizeOrigin(s string) (string, error) {
	u, err := parseOrigin(s)
	if err != nil {
		return "", err
	}
	if (u.Path != "" && u.Path != "/") || u.RawPath != "" {
		return "", errors.New("an origin has no path")
	}
	if u.RawQuery != "" || u.ForceQuery || strings.Contains(s, "?") {
		return "", errors.New("an origin has no query")
	}
	if u.Fragment != "" || strings.Contains(s, "#") {
		return "", errors.New("an origin has no fragment")
	}
	return originOf(u), nil
}

// RedirectOrigin returns the origin of a redirect URI, ignoring its path,
// query and fragment. A redirect URI that is not an http or https URL with
// a plain host (a native app's custom scheme, for example) has no origin;
// that is not an error.
func RedirectOrigin(uri string) (string, bool) {
	u, err := parseOrigin(uri)
	if err != nil {
		return "", false
	}
	return originOf(u), true
}

// parseOrigin parses s and checks the parts an origin is made of: an http
// or https scheme, a host of letters, digits, dots and hyphens, an IP
// address, an optional numeric port and no user information.
func parseOrigin(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || u.Opaque != "" || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("an origin is an http or https URL with a host")
	}
	if u.User != nil {
		return nil, errors.New("an origin has no user information")
	}
	host, port := u.Hostname(), u.Port()
	want := host
	if strings.Contains(host, ":") {
		want = "[" + host + "]"
		if ip := net.ParseIP(host); ip == nil || ip.To4() != nil {
			return nil, errors.New("the host is not a valid IPv6 address")
		}
	} else if !plainHost.MatchString(host) {
		return nil, errors.New("the host must be a name of letters, digits, dots and hyphens, or an IP address")
	}
	if port != "" {
		for _, r := range port {
			if r < '0' || r > '9' {
				return nil, errors.New("the port must be a number")
			}
		}
		want += ":" + port
	}
	if u.Host != want {
		return nil, errors.New("the host and port are not valid")
	}
	return u, nil
}

// originOf is scheme://host[:port] of a checked URL, in lower case and
// without the scheme's default port.
func originOf(u *url.URL) string {
	scheme, host, port := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), u.Port()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" && !(scheme == "http" && port == "80") && !(scheme == "https" && port == "443") {
		host += ":" + port
	}
	return scheme + "://" + host
}

// OriginError is CheckAllowedOrigins' error: the entry that is refused,
// and why. NeedsAnyOrigin is set for "*" without allow_any_origin.
type OriginError struct {
	Value          string
	NeedsAnyOrigin bool
	Reason         error
}

func (e *OriginError) Error() string {
	if e.NeedsAnyOrigin {
		return fmt.Sprintf("allowed_origins %q needs allow_any_origin: turn allow_any_origin on to let every origin call this client", e.Value)
	}
	return fmt.Sprintf("allowed_origins %q is not an origin (%v): write it as scheme://host[:port] without a path, for example http://localhost:5173", e.Value, e.Reason)
}

// CheckAllowedOrigins is the rule for a client's allowed_origins, in the
// configuration, the admin UI and registration. It returns the entries
// normalized, or an *OriginError for the first bad one. "*" is accepted
// only with allow_any_origin.
func CheckAllowedOrigins(list []string, anyOrigin bool) ([]string, error) {
	var out []string
	for _, v := range list {
		if v == AnyOrigin {
			if !anyOrigin {
				return nil, &OriginError{Value: v, NeedsAnyOrigin: true}
			}
			out = append(out, v)
			continue
		}
		o, err := NormalizeOrigin(v)
		if err != nil {
			return nil, &OriginError{Value: v, Reason: err}
		}
		out = append(out, o)
	}
	return out, nil
}
