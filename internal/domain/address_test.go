package domain

import (
	"strings"
	"testing"
)

func TestValidHost(t *testing.T) {
	for host, want := range map[string]bool{
		"192.0.2.5":                         true,
		"2001:db8::5":                       true,
		"master-1.example.net":              true,
		"master-1.example.net.":             true,
		"MASTER-1":                          true,
		"xn--e1afmkfd.example":              true,
		"":                                  false,
		".":                                 false,
		"a..example.net":                    false,
		"-a.example.net":                    false,
		"a-.example.net":                    false,
		"a b.example.net":                   false,
		"192.0.2.999":                       false,
		"192.0.2.5:443":                     false,
		"fe80::1%eth0":                      false,
		"master-1.example.net\nPostUp":      false,
		strings.Repeat("a", 64) + ".net":    false,
		strings.Repeat("a.", 126) + "a":     true,
		strings.Repeat("a.", 126) + "a.net": false,
	} {
		if got := ValidHost(host); got != want {
			t.Errorf("ValidHost(%q) = %v, want %v", host, got, want)
		}
	}
}
