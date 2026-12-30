package keybroker

import (
	"context"
	"slices"
	"testing"

	"github.com/shidoh/wgfleet/internal/domain"
)

const (
	injectedAddr = "192.0.2.5\nPostUp = touch /tmp/x"
	// A zone is free text to netip, so this one parses as an address.
	injectedZone = "2001:db8::7%x\nPostUp = touch /tmp/x"
)

// An exit's resolver address goes to three places that must agree: the client's
// DNS, the master resolver's upstream and the exit's own bind.
func TestExitResolverAddress(t *testing.T) {
	for _, tc := range []struct {
		name, manifest, reported, want string
	}{
		{"reported only", "", "192.0.2.5", "192.0.2.5"},
		{"reported ipv6", "", "2001:db8::5", "2001:db8::5"},
		{"manifest wins over a different report", "192.0.2.10", "192.0.2.5", "192.0.2.10"},
		{"manifest covers a bad stored row", "192.0.2.10", injectedAddr, "192.0.2.10"},
		{"bad stored row", "", injectedAddr, ""},
		{"bad stored zone", "", injectedZone, ""},
		{"stored name", "", "exit-de-1.example.net", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var want []string
			if tc.want != "" {
				want = []string{tc.want}
			}
			for _, masterDNS := range []bool{false, true} {
				fleet := testFleet()
				fleet.Masters[0].DNSFilter = masterDNS
				fleet.Exits[0].MgmtAddr = tc.manifest
				b, st := newBrokerWithFleet(t, fleet)
				seedNode(t, st, "master-xa-1", "10.20.25.254", "203.0.113.1", "FmJoBTB+ew7wVUxXhRs6xCNPjPi9SQJRU6vIVW4Igyc=", domain.RoleMaster)
				seedNode(t, st, "exit-de-1", tc.reported, "198.51.100.7", "A/3Hs1FWpM4iZiG09od1cESePk+PiG2Tg1jKlvX3BFY=", domain.RoleExit)

				master, err := b.RenderNodeSpec(context.Background(), "master-xa-1")
				if err != nil {
					t.Fatalf("render master: %v", err)
				}
				got, what := master.Master.Compose.ClientDNS, "client DNS"
				if masterDNS {
					got, what = master.DNS.Upstreams, "master resolver upstreams"
				}
				if !slices.Equal(got, want) {
					t.Errorf("%s = %q, want %q", what, got, want)
				}
				exit, err := b.RenderNodeSpec(context.Background(), "exit-de-1")
				if err != nil {
					t.Fatalf("render exit: %v", err)
				}
				if exit.DNS.MgmtAddr != tc.want {
					t.Errorf("exit resolver binds %q, want %q", exit.DNS.MgmtAddr, tc.want)
				}
			}
		})
	}
}

// The stored public_ip is the endpoint of last resort for a master the manifest
// gives none; a name there is legitimate, anything else is not.
func TestStoredPublicIPAsClientEndpoint(t *testing.T) {
	for stored, want := range map[string]string{
		"203.0.113.1":          "203.0.113.1",
		"2001:db8::1":          "2001:db8::1",
		"master-1.example.net": "master-1.example.net",
		injectedAddr:           "",
		injectedZone:           "",
	} {
		b, st := newBroker(t)
		seedNode(t, st, "master-xa-1", "10.20.25.254", stored, "FmJoBTB+ew7wVUxXhRs6xCNPjPi9SQJRU6vIVW4Igyc=", domain.RoleMaster)
		spec, err := b.RenderNodeSpec(context.Background(), "master-xa-1")
		if err != nil {
			t.Fatalf("render: %v", err)
		}
		if got := spec.Master.Compose.PublicIP; got != want {
			t.Errorf("stored %q: client endpoint = %q, want %q", stored, got, want)
		}
	}
}

func TestExitEndpointHostRefusesAStoredZone(t *testing.T) {
	b, st := newBroker(t)
	seedNode(t, st, "exit-de-1", "192.0.2.5", injectedZone, "", domain.RoleExit)
	got, err := b.ExitEndpointHost(context.Background(), "exit-de-1")
	if err != nil {
		t.Fatalf("ExitEndpointHost() error = %v", err)
	}
	if got != "" {
		t.Errorf("ExitEndpointHost() = %q, want none", got)
	}
}
