package domain

import (
	"net/url"
	"testing"
)

func TestEndpointForResolvesDefaults(t *testing.T) {
	cv := ClientVLESSServerSpec{ListenPort: 49443, ServerName: "www.python.org", AllowEmptySNI: true}
	e := cv.EndpointFor("203.0.113.1", "PBK", VLESSClient{Name: "a", UUID: "u", ShortID: "sid"})
	if e.Port != 49443 || e.XHTTPPath != "/" || e.XHTTPMode != "packet-up" || e.Vision {
		t.Errorf("defaults not resolved: %+v", e)
	}
	if e.Fingerprint != ClientVLESSFingerprintDefault {
		t.Errorf("fingerprint = %q", e.Fingerprint)
	}
	if e.MihomoServerName() != "203.0.113.1" {
		t.Errorf("empty SNI must be spelled as the server IP for mihomo, got %q", e.MihomoServerName())
	}
}

func TestEndpointLinkVision(t *testing.T) {
	cv := ClientVLESSServerSpec{ListenPort: 1, ServerName: "sni.example", Mode: RealityModeVision}
	u, err := url.Parse(cv.EndpointFor("h", "p", VLESSClient{Name: "b", UUID: "u", ShortID: "s"}).Link("m-b"))
	if err != nil {
		t.Fatal(err)
	}
	if q := u.Query(); q.Get("type") != "tcp" || q.Get("flow") != "xtls-rprx-vision" || q.Get("sni") != "sni.example" {
		t.Errorf("vision link: %v", q)
	}
	if u.Fragment != "m-b" {
		t.Errorf("fragment = %q", u.Fragment)
	}
}

// "No SNI" can only be spelled where the client dials an IP literal: uTLS omits
// the extension for one and sends anything else as is. A named host therefore
// sends the camouflage SNI, which the inbound always accepts; its own name the
// inbound refuses.
func TestEndpointServerNamePerHost(t *testing.T) {
	const camouflage = "www.python.org"
	tests := []struct {
		name, host       string
		emptySNI         bool
		wantMihomo, link string
	}{
		{"ipv4, no SNI", "203.0.113.10", true, "203.0.113.10", ""},
		{"ipv6, no SNI", "2001:db8::10", true, "2001:db8::10", ""},
		{"dns name, no SNI", "master-1.example.net", true, camouflage, camouflage},
		{"ipv4, SNI", "203.0.113.10", false, camouflage, camouflage},
		{"ipv6, SNI", "2001:db8::10", false, camouflage, camouflage},
		{"dns name, SNI", "master-1.example.net", false, camouflage, camouflage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cv := ClientVLESSServerSpec{ListenPort: 49443, ServerName: camouflage, AllowEmptySNI: tt.emptySNI}
			e := cv.EndpointFor(tt.host, "PBK", VLESSClient{Name: "a", UUID: "u", ShortID: "sid"})
			if got := e.MihomoServerName(); got != tt.wantMihomo {
				t.Errorf("mihomo servername = %q, want %q", got, tt.wantMihomo)
			}
			u, err := url.Parse(e.Link("a"))
			if err != nil {
				t.Fatal(err)
			}
			if sni, ok := u.Query()["sni"]; !ok || sni[0] != tt.link {
				t.Errorf("link sni = %q, want %q", sni, tt.link)
			}
			if u.Hostname() != tt.host {
				t.Errorf("link host = %q, want %q", u.Hostname(), tt.host)
			}
		})
	}
}
