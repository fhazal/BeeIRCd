package irc

import (
	"net/netip"
	"strings"
)

// MatchHost matches a host mask against host: a glob like *.example.org,
// or a CIDR range like 10.0.0.0/8 or 2001:db8::/32 (which only matches IPs).
func MatchHost(mask, host string) bool {
	if strings.Contains(mask, "/") {
		p, err := netip.ParsePrefix(mask)
		if err != nil {
			return false
		}
		a, err := netip.ParseAddr(host)
		if err != nil {
			return false
		}
		return p.Contains(a.Unmap())
	}
	return Match(mask, host)
}

// MatchUserHost matches a user@host mask against ident at any of hosts.
func MatchUserHost(mask, ident string, hosts ...string) bool {
	user, host, ok := strings.Cut(mask, "@")
	if !ok || !Match(user, ident) {
		return false
	}
	for _, h := range hosts {
		if h != "" && MatchHost(host, h) {
			return true
		}
	}
	return false
}

// IsCIDR reports whether mask is a valid CIDR range.
func IsCIDR(mask string) bool {
	_, err := netip.ParsePrefix(mask)
	return err == nil
}

// CloneKey is what connections from ip are counted under for session
// limits and the connect throttle. One home or one VPS usually gets a whole
// IPv6 /64, so counting each IPv6 address on its own would let one person
// open as many connections as they like: an IPv6 address is cut to its
// first bits and written as a range, like 2001:db8:1:2::/64. IPv4 (also
// written as ::ffff:a.b.c.d), bits of 128 or more, and anything that is not
// an IP stay as they are.
func CloneKey(ip string, bits int) string {
	if bits <= 0 || bits >= 128 {
		return ip
	}
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Unmap().Is4() {
		return ip
	}
	p, err := a.WithZone("").Prefix(bits)
	if err != nil {
		return ip
	}
	return p.String()
}
