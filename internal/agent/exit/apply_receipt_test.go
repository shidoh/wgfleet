package exit

import (
	"path/filepath"
	"testing"

	"github.com/shidoh/wgfleet/internal/agent/reconcile/reconciletest"
	"github.com/shidoh/wgfleet/internal/agent/wgiface"
	"github.com/shidoh/wgfleet/internal/domain"
	"github.com/shidoh/wgfleet/internal/egress"
	"github.com/shidoh/wgfleet/internal/wg"
)

// The exit's services whose config is a file and whose loading of it is a separate
// command.
func TestAnExitServiceIsRetriedUntilItHasLoadedItsConfig(t *testing.T) {
	reconciletest.RunServiceCases(t, map[string]func(t *testing.T) reconciletest.ServiceCase{
		"xray": func(t *testing.T) reconciletest.ServiceCase {
			p := bridgePlanner(t, true)
			h := reconciletest.NewHost(t, p.configPath)
			p.up = h.Up
			after := bridgeExitSpec()
			after.Reality.Bridge.Portals[0].ServerName = "a.example"
			return reconciletest.ServiceCase{Host: h, Planner: p, Before: bridgeExitSpec(), After: after}
		},
		"blocky": func(t *testing.T) reconciletest.ServiceCase {
			dir := t.TempDir()
			p := dnsPlanner{configPath: filepath.Join(dir, "config.yml"), composePath: filepath.Join(dir, "docker-compose.yml")}
			h := reconciletest.NewHost(t, p.configPath)
			p.up = h.Up
			before := domain.NodeSpec{DNS: domain.DNSFilterSpec{Enabled: true, MgmtAddr: "192.0.2.5"}}
			after := domain.NodeSpec{DNS: domain.DNSFilterSpec{Enabled: true, MgmtAddr: "192.0.2.6"}}
			return reconciletest.ServiceCase{Host: h, Planner: p, Before: before, After: after}
		},
		"awg0": func(t *testing.T) reconciletest.ServiceCase {
			before, priv := exitSpec(t)
			p := wgPlanner{path: filepath.Join(t.TempDir(), "awg0.conf"), privateKey: priv}
			h := reconciletest.NewHost(t, p.path)
			p.up = h.Up
			p.endpoints = func(string) (map[string]string, bool) { return nil, false }
			p.dump = func(string) ([]wg.DumpPeer, bool) { return nil, false }
			after := before
			after.WGServer.MTU = before.WGServer.MTU - 20
			return reconciletest.ServiceCase{Host: h, Planner: p, Before: before, After: after}
		},
		"wgcf": func(t *testing.T) reconciletest.ServiceCase {
			dir := t.TempDir()
			p := warpPlanner{path: filepath.Join(dir, "wgcf.conf"), dir: dir, warp: &egress.WARPConfig{
				PrivateKey: "priv", PeerPublicKey: "pub", Endpoint: "192.0.2.9:2408", Address4: "172.16.0.2/32"}}
			h := reconciletest.NewHost(t, p.path)
			p.up = h.Up
			before := domain.NodeSpec{EgressChain: []domain.EgressMethod{domain.EgressWARP}, WARPMTU: 1400}
			after := before
			after.WARPMTU = 1320
			return reconciletest.ServiceCase{Host: h, Planner: p, Before: before, After: after}
		},
		"lifeline": func(t *testing.T) reconciletest.ServiceCase {
			peer := lifelinePeer(t, "phone", "10.98.77.2/32")
			p := lifelinePlannerFor(t, true)
			h := reconciletest.NewHost(t, p.confPath)
			p.up = h.Up
			p.ifacePeers = func(string) ([]string, error) { return []string{peer.PublicKey}, nil }
			after := lifelineNodeSpec(peer)
			after.Lifeline.MTU = 1360
			return reconciletest.ServiceCase{Host: h, Planner: p, Before: lifelineNodeSpec(peer), After: after,
				Verdict: wgiface.DeferredPath(p.confPath)}
		},
	})
}
