package web

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"testing"

	yaml "go.yaml.in/yaml/v3"

	"github.com/shidoh/wgfleet/internal/config"
	"github.com/shidoh/wgfleet/internal/controller/keybroker"
	"github.com/shidoh/wgfleet/internal/domain"
)

// clashDownload is the part of the downloaded file these tests read.
type clashDownload struct {
	DNS struct {
		Nameserver            []string `yaml:"nameserver"`
		ProxyServerNameserver []string `yaml:"proxy-server-nameserver"`
	} `yaml:"dns"`
	Proxies []struct {
		Server     string `yaml:"server"`
		ServerName string `yaml:"servername"`
	} `yaml:"proxies"`
}

// lateRenderer takes its broker after the handler has opened the store both share.
type lateRenderer struct{ *keybroker.Broker }

// clashFleet is one master with client VLESS and two exits, no resolver anywhere.
func clashFleet() config.FleetSection {
	return config.FleetSection{
		Masters: []config.MasterConfig{{
			Name: "master-1", MgmtAddr: "10.20.0.10", PublicIP: "203.0.113.10",
			ClientAWG:   config.ClientAWGConfig{AddressPool: "10.80.0.0/24"},
			ClientVLESS: config.ClientVLESSConfig{Enabled: true, SNI: "www.python.org"},
		}},
		Exits: []config.ExitConfig{
			{Name: "exit-de-1", AddressPool: "10.81.0.0/24"},
			{Name: "exit-nl-1", AddressPool: "10.82.0.0/24"},
		},
	}
}

// downloadClash issues a credential and downloads its file from a handler backed
// by the real broker: the resolver list is the broker's answer, not a stub's.
func downloadClash(t *testing.T, fleet config.FleetSection) clashDownload {
	t.Helper()
	ctx := context.Background()
	r := &lateRenderer{}
	h, st := newTestHandler(t, r)
	r.Broker = keybroker.New(st, fleet, slog.New(slog.NewTextHandler(io.Discard, nil)))
	seed(t, st, domain.Node{ID: "master-1", Name: "master-1", Role: domain.RoleMaster, MgmtAddr: "10.20.0.10", PublicIP: "203.0.113.10",
		ClientVLESSPublicKey: "PBK"})
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, MgmtAddr: "10.20.0.21", PublicIP: "198.51.100.21"})
	seed(t, st, domain.Node{ID: "exit-nl-1", Name: "exit-nl-1", Role: domain.RoleExit, MgmtAddr: "10.20.0.22", PublicIP: "198.51.100.22"})
	if _, err := r.IssueVLESSClient(ctx, "master-1", "alice"); err != nil {
		t.Fatal(err)
	}
	res, body := get(t, h, "/nodes/master-1/clients/alice/clash")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", res.StatusCode, body)
	}
	var out clashDownload
	if err := yaml.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("download is not YAML: %v\n%s", err, body)
	}
	if len(out.Proxies) != 1 {
		t.Fatalf("proxies = %+v", out.Proxies)
	}
	return out
}

// The file names the resolvers the master's clients are handed everywhere else:
// an address with nothing on :53 is a tunnel that is up and resolves no name.
func TestClashDownloadNamesTheClientResolvers(t *testing.T) {
	public := []string{"1.1.1.1", "8.8.8.8"}
	tests := []struct {
		name  string
		setup func(*config.FleetSection)
		want  []string
	}{
		{"master runs a resolver", func(f *config.FleetSection) { f.Masters[0].DNSFilter = true },
			[]string{"tcp://10.80.0.1:53#wgfleet"}},
		{"no resolver anywhere", func(*config.FleetSection) {}, public},
		{"one exit runs a resolver", func(f *config.FleetSection) { f.Exits[0].DNSFilter = true },
			[]string{"tcp://10.20.0.21:53#wgfleet"}},
		{"both exits run a resolver", func(f *config.FleetSection) { f.Exits[0].DNSFilter, f.Exits[1].DNSFilter = true, true },
			[]string{"tcp://10.20.0.21:53#wgfleet", "tcp://10.20.0.22:53#wgfleet"}},
		{"explicit client DNS wins", func(f *config.FleetSection) {
			f.Masters[0].DNSFilter = true
			f.Masters[0].ClientAWG.DNS = []string{"192.0.2.53", "2001:db8::53"}
		}, []string{"tcp://192.0.2.53:53#wgfleet", "tcp://[2001:db8::53]:53#wgfleet"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fleet := clashFleet()
			tt.setup(&fleet)
			got := downloadClash(t, fleet)
			if !reflect.DeepEqual(got.DNS.Nameserver, tt.want) {
				t.Errorf("nameserver = %v, want %v", got.DNS.Nameserver, tt.want)
			}
			if got.DNS.ProxyServerNameserver != nil {
				t.Errorf("an IP endpoint needs no proxy-server-nameserver, got %v", got.DNS.ProxyServerNameserver)
			}
		})
	}
}

// With a DNS name in public_ip the file must dial it with an SNI the inbound
// accepts, and resolve it outside the tunnel: mihomo otherwise asks the
// nameserver, which is behind the very proxy it is resolving.
func TestClashDownloadForAMasterGivenByName(t *testing.T) {
	fleet := clashFleet()
	fleet.Masters[0].PublicIP = "master-1.example.net"
	fleet.Masters[0].DNSFilter = true
	got := downloadClash(t, fleet)
	if p := got.Proxies[0]; p.Server != "master-1.example.net" || p.ServerName != "www.python.org" {
		t.Errorf("server/servername = %q/%q, want the name and the camouflage SNI", p.Server, p.ServerName)
	}
	if want := []string{"77.88.8.8", "1.1.1.1"}; !reflect.DeepEqual(got.DNS.ProxyServerNameserver, want) {
		t.Errorf("proxy-server-nameserver = %v, want %v", got.DNS.ProxyServerNameserver, want)
	}
}
