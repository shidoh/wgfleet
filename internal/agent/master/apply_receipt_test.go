package master

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/shidoh/wgfleet/internal/agent/reconcile"
	"github.com/shidoh/wgfleet/internal/agent/reconcile/reconciletest"
	"github.com/shidoh/wgfleet/internal/domain"
	"github.com/shidoh/wgfleet/internal/mihomo"
)

// withMaster returns spec with a changed copy of its master block.
func withMaster(spec domain.NodeSpec, change func(ms *domain.MasterSpec)) domain.NodeSpec {
	ms := *spec.Master
	change(&ms)
	spec.Master = &ms
	return spec
}

// mihomoOn is a mihomo planner whose reload and restart act on h. A reload that finds
// the host broken gets no answer, like an API that is down.
func mihomoOn(t *testing.T, paths Paths, key string) (mihomoPlanner, *reconciletest.Host) {
	t.Helper()
	h := reconciletest.NewHost(t, paths.MihomoConfig)
	return mihomoPlanner{paths: paths, privateKey: key,
		reload: func(ctx context.Context, _, _ string, cfg []byte) error {
			if ctx.Err() != nil || h.Broken() {
				return fmt.Errorf("%w: connection refused", mihomo.ErrUnreachable)
			}
			h.Load(t, cfg)
			return nil
		}}, h
}

// The master's services whose config is a file and whose loading of it is a separate
// step.
func TestAMasterServiceIsRetriedUntilItHasLoadedItsConfig(t *testing.T) {
	reconciletest.RunServiceCases(t, map[string]func(t *testing.T) reconciletest.ServiceCase{
		"client vless": func(t *testing.T) reconciletest.ServiceCase {
			paths := testPaths(t)
			h := reconciletest.NewHost(t, paths.ClientVLESS)
			p := clientVlessPlanner{configPath: paths.ClientVLESS, composePath: paths.ClientVLESSYML, privateKey: "PRIV", up: h.Up}
			spec, _ := masterSpec(t)
			client := domain.VLESSClient{Name: "alice", UUID: "11111111-1111-4111-8111-111111111111", ShortID: "0badc0de"}
			before := withMaster(spec, func(ms *domain.MasterSpec) {
				ms.ClientVLESS = &domain.ClientVLESSServerSpec{
					ListenPort: 49443, ServerName: "www.python.org", Dest: "www.python.org:443",
					SocksPort: domain.ClientVLESSSocksPort, Clients: []domain.VLESSClient{client},
				}
			})
			after := withMaster(before, func(ms *domain.MasterSpec) {
				cv := *ms.ClientVLESS
				cv.Clients = []domain.VLESSClient{{Name: "bob", UUID: "22222222-2222-4222-8222-222222222222", ShortID: "0badc0df"}}
				ms.ClientVLESS = &cv
			})
			return reconciletest.ServiceCase{Host: h, Planner: p, Before: before, After: after}
		},
		"reality portal": func(t *testing.T) reconciletest.ServiceCase {
			r := newPortalRig(t)
			h := reconciletest.NewHost(t, r.paths.RealityPortal)
			r.p.up = h.Up
			before := portalSpec(t)
			after := withMaster(before, func(ms *domain.MasterSpec) {
				portal := *ms.RealityPortal
				portal.Clients = []domain.RealityPortalClient{{Exit: "exit-de-1", UUID: "22222222-0000-4000-8000-000000000002", ShortID: "0c0d"}}
				ms.RealityPortal = &portal
			})
			return reconciletest.ServiceCase{Host: h, Planner: r.p, Before: before, After: after}
		},
		"blocky": func(t *testing.T) reconciletest.ServiceCase {
			paths := testPaths(t)
			h := reconciletest.NewHost(t, paths.DNS)
			p := dnsPlanner{configPath: paths.DNS, composePath: paths.DNSCompose, up: h.Up, nonlocalBind: func() bool { return true }}
			before := masterDNSSpec(t)
			after := before
			after.DNS.Upstreams = []string{"192.0.2.7"}
			return reconciletest.ServiceCase{Host: h, Planner: p, Before: before, After: after}
		},
		"wg0": func(t *testing.T) reconciletest.ServiceCase {
			p := clientPlanner(t, true)
			h := reconciletest.NewHost(t, p.confPath)
			p.up = h.Up
			before := managedSpec(t)
			live := before.Master.ClientWG.Clients[0].PublicKey
			p.ifacePeers = func(string) ([]string, error) { return []string{live}, nil }
			after := withMaster(before, func(ms *domain.MasterSpec) {
				cw := *ms.ClientWG
				cw.MTU = 1280
				ms.ClientWG = &cw
			})
			return reconciletest.ServiceCase{Host: h, Planner: p, Before: before, After: after, Verdict: p.deferredPath()}
		},
		"mihomo restart": func(t *testing.T) reconciletest.ServiceCase {
			before, key := masterSpec(t)
			p, h := mihomoOn(t, testPaths(t), key)
			after := withMaster(before, func(ms *domain.MasterSpec) {
				ms.ExitTunnels = append([]domain.ExitTunnel(nil), ms.ExitTunnels...)
				ms.ExitTunnels[0].Endpoint = "198.51.100.8:51820"
			})
			return reconciletest.ServiceCase{Host: h, Planner: p, Before: before, After: after}
		},
		"mihomo reload": func(t *testing.T) reconciletest.ServiceCase {
			before, key := masterSpec(t)
			p, h := mihomoOn(t, testPaths(t), key)
			return reconciletest.ServiceCase{Host: h, Planner: p, Before: before, After: skipSniffing(before, "+.example.com")}
		},
	})
}

// skipSniffing changes something a hot reload applies in place.
func skipSniffing(spec domain.NodeSpec, domains ...string) domain.NodeSpec {
	return withMaster(spec, func(ms *domain.MasterSpec) { ms.SnifferSkip = domains })
}

// mihomoRig counts what reaches a mihomo that answers a reload with err.
type mihomoRig struct {
	p                 mihomoPlanner
	reloads, restarts int
	err, restartErr   error
}

func newMihomoRig(t *testing.T) (*mihomoRig, domain.NodeSpec) {
	t.Helper()
	spec, key := masterSpec(t)
	r := &mihomoRig{}
	r.p = mihomoPlanner{paths: testPaths(t), privateKey: key,
		reload:  func(context.Context, string, string, []byte) error { r.reloads++; return r.err },
		restart: func(context.Context) error { r.restarts++; return r.restartErr }}
	if err := r.pass(spec); err != nil {
		t.Fatal(err)
	}
	r.reloads, r.restarts = 0, 0
	return r, spec
}

func (r *mihomoRig) pass(spec domain.NodeSpec) error {
	_, err := reconcile.NewEngine(nil, r.p).Reconcile(context.Background(), spec, reconcile.ModeApply)
	return err
}

func (r *mihomoRig) want(t *testing.T, reloads, restarts int) {
	t.Helper()
	if r.reloads != reloads || r.restarts != restarts {
		t.Errorf("reloads=%d restarts=%d, want %d and %d", r.reloads, r.restarts, reloads, restarts)
	}
}

// A config mihomo refuses is offered once per pass and never restarted into. Taking
// it back out of the spec leaves a mihomo that already runs what is on disk.
func TestARejectedConfigCostsOneReloadAPassAndNoRestart(t *testing.T) {
	r, good := newMihomoRig(t)
	disk, err := os.ReadFile(r.p.paths.MihomoConfig)
	if err != nil {
		t.Fatal(err)
	}
	r.err = errors.New("controller rejected config (HTTP 400)")
	for pass := 1; pass <= 3; pass++ {
		if r.pass(skipSniffing(good, "+.example.com")) == nil {
			t.Fatalf("pass %d: the rejection was not reported", pass)
		}
		r.want(t, pass, 0)
	}
	if now, _ := os.ReadFile(r.p.paths.MihomoConfig); string(now) != string(disk) {
		t.Error("the previous config is not back on disk")
	}
	if err := r.pass(good); err != nil {
		t.Fatal(err)
	}
	r.want(t, 3, 0)
}

// The same when only direct-networks.yaml moved and the config itself is the one
// already on disk: refused, it must not turn into a restart on the next pass.
func TestARejectedDirectNetworksChangeIsNotRestartedInto(t *testing.T) {
	r, good := newMihomoRig(t)
	r.err = errors.New("controller rejected config (HTTP 400)")
	bad := withMaster(good, func(ms *domain.MasterSpec) { ms.DirectCIDRs = []string{"203.0.113.0/24"} })
	for pass := 1; pass <= 2; pass++ {
		if r.pass(bad) == nil {
			t.Fatalf("pass %d: the rejection was not reported", pass)
		}
		r.want(t, pass, 0)
	}
	if err := r.pass(good); err != nil {
		t.Fatal(err)
	}
	r.want(t, 2, 0)
}

// A restart that never happened is still owed when the next change is one a reload
// would do for: a reload does not re-init the proxy the first change was about.
func TestAnOwedRestartIsNotPaidWithAReload(t *testing.T) {
	r, spec := newMihomoRig(t)
	moved := withMaster(spec, func(ms *domain.MasterSpec) {
		ms.ExitTunnels = append([]domain.ExitTunnel(nil), ms.ExitTunnels...)
		ms.ExitTunnels[0].Endpoint = "198.51.100.8:51820"
	})
	r.restartErr = errors.New("daemon busy")
	if r.pass(moved) == nil {
		t.Fatal("a failed restart was reported as success")
	}
	r.restartErr = nil
	if err := r.pass(skipSniffing(moved, "+.example.com")); err != nil {
		t.Fatal(err)
	}
	r.want(t, 0, 2)
}
