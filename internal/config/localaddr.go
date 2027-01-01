package config

import (
	"net/netip"
	"net/url"
	"strings"
)

// localPrefixes are the address ranges only the host or its network can
// reach, beyond what netip's predicates name: "this network" and the
// shared address space (some clouds' metadata services live there).
var localPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
}

// LocalAddr reports whether a is a loopback, private, link-local,
// multicast or unspecified address, or in localPrefixes. An IPv4 address
// mapped into IPv6 counts as the IPv4 address.
func LocalAddr(a netip.Addr) bool {
	a = a.Unmap()
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return true
	}
	for _, p := range localPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// LocalURL reports whether the URL's host is a local address (LocalAddr)
// or the name localhost or a name below it. Other names are checked when
// IdPify connects, against the address they resolve to then.
func LocalURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	a, err := netip.ParseAddr(host)
	return err == nil && LocalAddr(a)
}
