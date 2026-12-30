package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	egressfo "github.com/shidoh/wgfleet/internal/agent/egress"
	"github.com/shidoh/wgfleet/internal/agent/exit"
	"github.com/shidoh/wgfleet/internal/agent/health"
	"github.com/shidoh/wgfleet/internal/agent/reconcile"
	"github.com/shidoh/wgfleet/internal/domain"
	"github.com/shidoh/wgfleet/internal/routing/routingtest"
)

func TestMain(m *testing.M) {
	routingtest.RunCommand()
	os.Exit(m.Run())
}

const exitClient = "10.81.0.7"

// brokenPlanner is a component that has nothing to do with the egress and fails.
type brokenPlanner struct{}

func (brokenPlanner) Component() string { return "dns filter (blocky)" }
func (brokenPlanner) Plan(context.Context, domain.NodeSpec) ([]reconcile.Action, error) {
	return nil, errors.New("render dns filter: no such upstream")
}

// failoverNode is an exit on a fake host: each pass selects the egress, runs the real
// interface and routing planners and judges the egress, as reconcile does.
type failoverNode struct {
	t     *testing.T
	host  *routingtest.Host
	a     *agent
	spec  domain.NodeSpec
	extra []reconcile.Planner
	last  []domain.HealthCheck
}

func newFailoverNode(t *testing.T, chain ...domain.EgressMethod) *failoverNode {
	t.Helper()
	spec := domain.NodeSpec{
		Role: domain.RoleExit, Egress: chain[0], EgressChain: chain,
		WGServer: domain.WGServerSpec{ListenPort: 51820, AddressPool: "10.81.0.0/24", Address: "10.81.0.1", MTU: 1440},
		Routing:  domain.RoutingSpec{MasterIP: "203.0.113.1"},
	}
	if chain[0] == domain.EgressWARP {
		spec.Routing.EgressInterface = "wgcf"
	}
	return &failoverNode{t: t, spec: spec,
		host: routingtest.NewHost(t, spec.WGServer.AddressPool, 0),
		a: &agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), role: domain.RoleExit,
			paths: exit.PathsUnder(t.TempDir())}}
}

// pass returns the egress the pass ran on.
func (n *failoverNode) pass() domain.EgressMethod {
	n.t.Helper()
	ctx := context.Background()
	active := n.a.egressSel.Active(n.spec.EgressMethods())
	spec := egressfo.EffectiveSpec(n.spec, active)
	planners := append([]reconcile.Planner(nil), n.extra...)
	for _, p := range exit.Planners(exit.Input{Paths: n.a.paths, PrivateKey: "test", WARP: n.a.readWARPProfile()}) {
		switch p.Component() {
		case "amneziawg interface", "warp egress (wgcf)", "policy routing", "warp route (wgcf)":
			planners = append(planners, p)
		}
	}
	report, err := reconcile.NewEngine(n.a.log, planners...).Reconcile(ctx, spec, reconcile.ModeApply)
	state, results := health.Evaluate(ctx, err, health.ExitChecks(spec,
		health.ExitProbes{WARPEgress: health.DefaultExitProbes(spec, "").WARPEgress}))
	_, n.last = n.a.judgeEgress(ctx, spec, active, report, state, results)
	return active
}

// passesUntil runs passes until one runs on want, and returns how many ran on
// something else first.
func (n *failoverNode) passesUntil(want domain.EgressMethod, limit int) int {
	n.t.Helper()
	for i := range limit {
		if n.pass() == want {
			return i
		}
	}
	n.t.Fatalf("no pass out of %d ran on %q; commands:\n%s", limit, want, n.host.Calls())
	return 0
}

func (n *failoverNode) wantClients(path string) {
	n.t.Helper()
	if got := n.host.ClientPath(exitClient, routingtest.Internet); got != path {
		n.t.Errorf("a client packet goes to %q, want %q; commands:\n%s", got, path, n.host.Calls())
	}
}

// WARP that cannot come up at all is a WARP that does not work. With `direct` in the
// chain the exit has to get there, or the floor that holds its clients holds them for
// good; and it has to come back once WARP works.
func TestAWARPThatCannotComeUpFailsOverAndReturns(t *testing.T) {
	for _, broken := range []string{"wgcf register", "wg-quick up", "sysctl -w net.ipv4.conf.wgcf"} {
		t.Run(broken, func(t *testing.T) {
			n := newFailoverNode(t, domain.EgressWARP, domain.EgressDirect)
			n.host.Break(broken)

			failed := n.passesUntil(domain.EgressDirect, 10)
			if failed < health.EgressBlockThreshold {
				t.Errorf("failed over after %d passes: one bad pass must not be enough", failed)
			}
			n.wantClients(routingtest.Uplink)
			if broken == "sysctl -w net.ipv4.conf.wgcf" {
				return // WARP itself answers; there is no failed state to stay in
			}
			for range 5 {
				if got := n.pass(); got != domain.EgressDirect {
					t.Fatalf("back on %q with WARP still down", got)
				}
			}

			n.host.Repair(broken)
			if on := n.passesUntil(domain.EgressWARP, 10); on < egressfo.DefaultRecoverPasses {
				t.Errorf("returned to WARP after %d passes: recovery must be sustained", on)
			}
			n.wantClients("wgcf")
		})
	}
}

// The reason reaches the node's status, and does not blame the network for a tool that
// failed on the node.
func TestAFailedWARPComponentIsReportedAsTheReason(t *testing.T) {
	n := newFailoverNode(t, domain.EgressWARP, domain.EgressDirect)
	n.host.Break("wgcf register")
	for range health.EgressBlockThreshold {
		n.pass()
	}
	for _, c := range n.last {
		if c.Name == domain.CheckEgressReachability {
			if c.OK || !strings.Contains(c.Detail, "wgcf register") || strings.Contains(c.Detail, "on the way to Cloudflare") {
				t.Errorf("check = %+v, want a failure naming the component's error", c)
			}
			return
		}
	}
	t.Errorf("no %s check among %+v", domain.CheckEgressReachability, n.last)
}

// Without a fallback there is nowhere to go: the clients are held, not released.
func TestAWARPOnlyExitHoldsItsClients(t *testing.T) {
	n := newFailoverNode(t, domain.EgressWARP)
	n.host.Break("wgcf register")
	for range 6 {
		if got := n.pass(); got != domain.EgressWARP {
			t.Fatalf("an exit with no fallback moved to %q", got)
		}
		n.wantClients(routingtest.Dropped)
	}
}

// A component that has nothing to do with the egress is failing on every pass.
func TestAnUnrelatedFailureNeitherTriggersNorBlocksFailover(t *testing.T) {
	n := newFailoverNode(t, domain.EgressWARP, domain.EgressDirect)
	n.extra = []reconcile.Planner{brokenPlanner{}}
	for range 6 {
		if got := n.pass(); got != domain.EgressWARP {
			t.Fatalf("moved to %q over a failure that is not WARP's", got)
		}
	}
	n.wantClients("wgcf")

	// Now WARP goes silent as well: every component converges but the broken one.
	n.host.Break("curl")
	n.host.Break("wg show")
	n.passesUntil(domain.EgressDirect, 10)
	n.wantClients(routingtest.Uplink)

	n.host.Repair("curl")
	n.host.Repair("wg show")
	n.passesUntil(domain.EgressWARP, 10)
	n.wantClients("wgcf")
}

// A pass that ran out of time says nothing about WARP.
func TestACancelledPassIsNoVerdictOnWARP(t *testing.T) {
	n := newFailoverNode(t, domain.EgressWARP, domain.EgressDirect)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	report := reconcile.Report{Plans: []reconcile.Plan{{Component: "warp egress (wgcf)", Err: ctx.Err()}}}
	for range 5 {
		n.a.judgeEgress(ctx, n.spec, domain.EgressWARP, report, domain.StateError, nil)
	}
	if got := n.a.egressSel.Active(n.spec.EgressMethods()); got != domain.EgressWARP {
		t.Errorf("moved to %q on passes that never finished", got)
	}
}
