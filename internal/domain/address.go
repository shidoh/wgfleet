package domain

import (
	"net/netip"
	"strings"
)

// ParseBareIP parses s as an IP address without a zone. A zone is free text to
// netip — it accepts any character there, a line break included — and means
// nothing outside the host that named it, so no address the fleet passes between
// machines may carry one.
func ParseBareIP(s string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr, true
}

// ValidHost reports whether s is something a client can be told to dial: a bare
// IP address or a DNS name. A name whose last label is all digits is refused: no
// such top-level domain exists, and it is what a mistyped IPv4 address looks like.
func ValidHost(s string) bool {
	if _, ok := ParseBareIP(s); ok {
		return true
	}
	name := strings.TrimSuffix(s, ".")
	if len(name) > 253 {
		return false
	}
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if !validDNSLabel(l) {
			return false
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

func validDNSLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for _, r := range l {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-':
		default:
			return false
		}
	}
	return true
}
