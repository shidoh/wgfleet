package exit

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/shidoh/wgfleet/internal/agent/reconcile"
	"github.com/shidoh/wgfleet/internal/domain"
	"github.com/shidoh/wgfleet/internal/egress"
	"github.com/shidoh/wgfleet/internal/routing"
	"github.com/shidoh/wgfleet/internal/routing/routingtest"
	"github.com/shidoh/wgfleet/internal/xray"
)

func TestMain(m *testing.M) {
	routingtest.RunCommand()
	os.Exit(m.Run())
}

// egressNode is an exit with WARP egress on a fake host, reconciled by the real
// planners in their real order. Only the planners that touch interfaces and routing
// run: the rest write outside a temporary directory.
type egressNode struct {
	t     *testing.T
	host  *routingtest.Host
	paths Paths
	priv  string
}

const testClient = "10.81.0.7"

func newEgressNode(t *testing.T) (egressNode, domain.NodeSpec) {
	t.Helper()
	spec, priv := exitSpec(t)
	spec.EgressChain = []domain.EgressMethod{domain.EgressWARP, domain.EgressDirect}
	spec.EnabledTransports = []domain.MasterTransport{domain.TransportAWG, domain.TransportRealityXHTTP}
	spec.WGServer.AWG = nil
	n := egressNode{t: t, paths: testPaths(t), priv: priv,
		host: routingtest.NewHost(t, spec.WGServer.AddressPool, xray.EgressMark)}
	n.paths.WARPDir = filepath.Join(t.TempDir(), "warp")
	return n, spec
}

// pass runs one reconcile pass the way the agent does, the WARP profile read first.
func (n egressNode) pass(spec domain.NodeSpec) (reconcile.Report, error) {
	n.t.Helper()
	in := Input{Paths: n.paths, PrivateKey: n.priv}
	if raw, err := os.ReadFile(filepath.Join(n.paths.WARPDir, "wgcf-profile.conf")); err == nil {
		cfg, err := egress.ParseWGCFProfile(raw)
		if err != nil {
			n.t.Fatal(err)
		}
		in.WARP = &cfg
	}
	var planners []reconcile.Planner
	for _, p := range Planners(in) {
		switch p.Component() {
		case "amneziawg interface", "warp egress (wgcf)", "policy routing", "warp route (wgcf)":
			planners = append(planners, p)
		}
	}
	return reconcile.NewEngine(nil, planners...).Reconcile(context.Background(), spec, reconcile.ModeApply)
}

// converge runs passes until WARP carries clients.
func (n egressNode) converge(spec domain.NodeSpec) {
	n.t.Helper()
	_, _ = n.pass(spec) // registers WARP; wgcf comes up on the next one
	if _, err := n.pass(spec); err != nil {
		n.t.Fatalf("the exit did not converge: %v\n%s", err, n.host.Calls())
	}
	n.wantClients("wgcf")
	n.host.ForgetCalls()
}

func (n egressNode) wantClients(path string) {
	n.t.Helper()
	if got := n.host.ClientPath(testClient, routingtest.Internet); got != path {
		n.t.Errorf("a client packet goes to %q, want %q; commands:\n%s", got, path, n.host.Calls())
	}
	if got := n.host.MarkedPath(xray.EgressMark, routingtest.Internet); got != path {
		n.t.Errorf("a REALITY client's packet goes to %q, want %q; commands:\n%s", got, path, n.host.Calls())
	}
}

func (n egressNode) wantNoLeak() {
	n.t.Helper()
	if leaks := n.host.Leaks(); len(leaks) != 0 {
		n.t.Errorf("clients could leave by the uplink after %q; commands:\n%s", leaks, n.host.Calls())
	}
}

func failedOver(spec domain.NodeSpec) domain.NodeSpec {
	spec.Egress = domain.EgressDirect
	spec.Routing.EgressInterface = ""
	return spec
}

// WARP cannot come up: registration is refused, or the interface is. Clients of this
// exit have nowhere to go, and the uplink is not somewhere: it shows them to the
// world under the node's own address.
func TestClientsAreHeldWhileWARPCannotComeUp(t *testing.T) {
	for name, broken := range map[string]string{
		"registration fails": "wgcf register",
		"wg-quick fails":     "wg-quick up",
	} {
		t.Run(name, func(t *testing.T) {
			n, spec := newEgressNode(t)
			n.host.Break(broken)
			for pass := 1; pass <= 3; pass++ {
				if _, err := n.pass(spec); err == nil {
					t.Fatalf("pass %d: WARP is down and the pass reported success", pass)
				}
				n.wantClients(routingtest.Dropped)
			}
			n.wantNoLeak()

			// Nothing but client traffic is held.
			for what, dst := range map[string]string{"the master": "203.0.113.1", "a direct CIDR": "10.0.0.9"} {
				if got := n.host.ClientPath(testClient, dst); got != routingtest.Uplink {
					t.Errorf("client traffic to %s goes to %q, want the main table", what, got)
				}
			}
			if got := n.host.HostPath(routingtest.Internet); got != routingtest.Uplink {
				t.Errorf("the node's own traffic goes to %q, want the main table", got)
			}

			n.host.Repair(broken)
			n.converge(spec)
			n.wantNoLeak()
		})
	}
}

// wgcf goes away under a converged exit — an endpoint or MTU change bounces it, and
// the bring-up after it may fail. Its route goes with it.
func TestClientsAreHeldWhileWGCFIsBounced(t *testing.T) {
	n, spec := newEgressNode(t)
	n.converge(spec)

	spec.WARPMTU = 1320
	n.host.Break("wg-quick up")
	if _, err := n.pass(spec); err == nil {
		t.Fatal("wgcf did not come back and the pass reported success")
	}
	n.wantClients(routingtest.Dropped)

	n.host.Repair("wg-quick up")
	if _, err := n.pass(spec); err != nil {
		t.Fatal(err)
	}
	n.wantClients("wgcf")
	n.wantNoLeak()
}

// A route that comes back is one route: the rules it hangs under were never gone, and
// rewriting them would open the uplink between the delete and the add.
func TestAReturningWGCFGetsOnlyItsRouteBack(t *testing.T) {
	n, spec := newEgressNode(t)
	n.converge(spec)
	n.host.Run("wg-quick", "down", "wgcf.conf")
	n.host.Run("wg-quick", "up", "wgcf.conf")
	n.host.ForgetCalls()

	if _, err := n.pass(spec); err != nil {
		t.Fatal(err)
	}
	n.wantClients("wgcf")
	for _, unwanted := range []string{"ip rule", "conntrack"} {
		if strings.Contains(n.host.Calls(), unwanted) {
			t.Errorf("restoring the route also ran %q:\n%s", unwanted, n.host.Calls())
		}
	}
}

// After a reboot the kernel holds nothing. awg0 must not come up, and with it the
// first client packet, before there is a floor under it.
func TestTheFloorIsInPlaceBeforeClientsCanSend(t *testing.T) {
	for name, stateLost := range map[string]bool{"state file on tmpfs": true, "state file survived": false} {
		t.Run(name, func(t *testing.T) {
			n, spec := newEgressNode(t)
			n.converge(spec)
			n.host.Reboot()
			if stateLost {
				if err := os.Remove(n.paths.RoutingState); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := n.pass(spec); err != nil {
				t.Fatal(err)
			}
			n.wantClients("wgcf")
			n.wantNoLeak()
		})
	}
}

// Somebody flushed the table or a rule by hand.
func TestAMissingFloorOrRuleIsDrift(t *testing.T) {
	for name, damage := range map[string][]string{
		"the floor":        {"ip", "route", "flush", "table", "51820"},
		"the client rule":  {"ip", "rule", "del", "pref", "300"},
		"the REALITY rule": {"ip", "rule", "del", "pref", "310"},
	} {
		t.Run(name, func(t *testing.T) {
			n, spec := newEgressNode(t)
			n.converge(spec)
			n.host.Run(damage...)
			if _, err := n.pass(spec); err != nil {
				t.Fatal(err)
			}
			n.wantClients("wgcf")
			n.host.Run("wg-quick", "down", "wgcf.conf")
			n.wantClients(routingtest.Dropped)

			n.host.Run("wg-quick", "up", "wgcf.conf")
			if _, err := n.pass(spec); err != nil {
				t.Fatal(err)
			}
			report, err := n.pass(spec)
			if err != nil || len(report.ChangedComponents()) != 0 {
				t.Errorf("a converged exit still plans work (err %v):\n%s", err, report)
			}
		})
	}
}

// An exit converged by an agent that knew no floor has every rule and the route. The
// first pass of the new agent adds the floor and leaves the rest, live flows included.
func TestTheFloorIsAddedToARunningExitWithoutTouchingItsRules(t *testing.T) {
	n, spec := newEgressNode(t)
	n.converge(spec)
	n.host.Run("ip", "route", "flush", "table", "51820")
	n.host.Run("ip", "route", "replace", "default", "dev", "wgcf", "table", "51820")
	old := strings.Join([]string{
		"sysctl -w net.ipv4.conf.wgcf.rp_filter=0",
		"conntrack -D",
		"ip rule add to 203.0.113.1 lookup main pref 100",
		"ip rule add to 10.0.0.0/8 lookup main pref 110",
		"ip rule add fwmark 0x1 lookup main pref 200",
		"ip rule add from 10.81.0.0/24 lookup 51820 pref 300",
		"ip rule add fwmark 0x33 lookup 51820 pref 310",
		"ip route replace default dev wgcf table 51820",
	}, "\n") + "\n"
	if err := os.WriteFile(n.paths.RoutingState, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	n.host.ForgetCalls()

	if _, err := n.pass(spec); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(n.host.Calls(), "ip rule") || strings.Contains(n.host.Calls(), "conntrack") {
		t.Errorf("rules that were already right were rewritten:\n%s", n.host.Calls())
	}
	n.host.Run("wg-quick", "down", "wgcf.conf")
	n.wantClients(routingtest.Dropped)
	n.wantNoLeak()
}

// A new direct CIDR arrives with every node that joins the fleet. It must not open the
// uplink to clients for the moment the client rule is rewritten.
func TestAChangedDirectListLeavesTheClientRuleInPlace(t *testing.T) {
	n, spec := newEgressNode(t)
	n.converge(spec)
	spec.Routing.DirectCIDRs = append(slices.Clone(spec.Routing.DirectCIDRs), "203.0.113.2/32")
	if _, err := n.pass(spec); err != nil {
		t.Fatal(err)
	}
	if got := n.host.ClientPath(testClient, "203.0.113.2"); got != routingtest.Uplink {
		t.Errorf("the new direct destination goes to %q", got)
	}
	n.wantNoLeak()
}

// The pass that was to undo WARP routing wrote its state file and got no further.
// Clients of an exit on direct egress were then still routed into WARP, or into its
// floor, and nothing looked again.
func TestAnInterruptedTeardownIsFinishedByALaterPass(t *testing.T) {
	n, spec := newEgressNode(t)
	n.converge(spec)
	direct := failedOver(spec)

	n.host.Break("ip")
	_, _ = n.pass(direct)
	n.host.Repair("ip")
	n.wantClients("wgcf")

	if _, err := n.pass(direct); err != nil {
		t.Fatal(err)
	}
	n.wantClients(routingtest.Uplink)
	n.host.Run("wg-quick", "down", "wgcf.conf")
	n.wantClients(routingtest.Uplink)
	n.host.Run("wg-quick", "up", "wgcf.conf")

	n.host.ForgetCalls()
	if _, err := n.pass(direct); err != nil {
		t.Fatal(err)
	}
	if calls := n.host.Calls(); calls != "" {
		t.Errorf("a converged direct exit still acts:\n%s", calls)
	}
}

// Table 51820 is also what wg-quick picks for a tunnel of the operator's own. On a
// direct exit it is not ours to empty.
func TestDirectEgressLeavesAnotherToolsTableAlone(t *testing.T) {
	n, spec := newEgressNode(t)
	direct := failedOver(spec)
	direct.EgressChain = []domain.EgressMethod{domain.EgressDirect}
	if _, err := n.pass(direct); err != nil {
		t.Fatal(err)
	}
	n.host.Run("wg-quick", "up", "vpn0.conf")
	n.host.Run("ip", "route", "replace", "default", "dev", "vpn0", "table", "51820")
	n.host.Run("ip", "rule", "add", "fwmark", "0x99", "lookup", "51820", "pref", "32000")
	n.host.ForgetCalls()
	if _, err := n.pass(direct); err != nil {
		t.Fatal(err)
	}
	if calls := n.host.Calls(); calls != "" {
		t.Errorf("acted on a table that is not ours:\n%s", calls)
	}
}

// A lifeline follows its own egress: held with the exit's clients when it is WARP,
// untouched when it is direct.
func TestTheFloorCoversALifelineRoutedToWARPOnly(t *testing.T) {
	for egressMethod, want := range map[domain.EgressMethod]string{
		domain.EgressWARP:   routingtest.Dropped,
		domain.EgressDirect: routingtest.Uplink,
	} {
		t.Run(string(egressMethod), func(t *testing.T) {
			n, spec := newEgressNode(t)
			spec.Lifeline = &domain.LifelineSpec{Egress: egressMethod}
			spec.Lifeline.AddressPool = "10.98.77.0/24"
			n.host.Break("wgcf register")
			_, _ = n.pass(spec)
			if got := n.host.ClientPath("10.98.77.7", routingtest.Internet); got != want {
				t.Errorf("a reserve client's packet goes to %q, want %q", got, want)
			}
		})
	}
}

// Traffic stops being WARP's, and the pass that says so fails to delete its rule. With
// the floor that rule is no longer harmless: once WARP is down it drops what the
// operator has just sent direct.
func TestALeftoverEgressRuleIsRemovedByALaterPass(t *testing.T) {
	const reserve = "10.98.77.7"
	for name, tc := range map[string]struct {
		pref   string
		change func(*domain.NodeSpec)
		path   func(*routingtest.Host) string
	}{
		"the lifeline moves to direct": {"305",
			func(s *domain.NodeSpec) {
				lifeline := *s.Lifeline
				lifeline.Egress = domain.EgressDirect
				s.Lifeline = &lifeline
			},
			func(h *routingtest.Host) string { return h.ClientPath(reserve, routingtest.Internet) }},
		"REALITY is removed": {"310",
			func(s *domain.NodeSpec) { s.EnabledTransports = []domain.MasterTransport{domain.TransportAWG} },
			func(h *routingtest.Host) string { return h.MarkedPath(xray.EgressMark, routingtest.Internet) }},
	} {
		t.Run(name, func(t *testing.T) {
			n, spec := newEgressNode(t)
			spec.Lifeline = &domain.LifelineSpec{Egress: domain.EgressWARP}
			spec.Lifeline.AddressPool = "10.98.77.0/24"
			n.converge(spec)

			tc.change(&spec)
			del := "ip rule del pref " + tc.pref
			n.host.Break(del)
			_, _ = n.pass(spec)
			n.host.Repair(del)
			if got := tc.path(n.host); got != "wgcf" {
				t.Fatalf("the rule was meant to be left behind, and its traffic goes to %q", got)
			}

			if _, err := n.pass(spec); err != nil {
				t.Fatal(err)
			}
			n.host.Run("wg-quick", "down", "wgcf.conf")
			if got := tc.path(n.host); got != routingtest.Uplink {
				t.Errorf("with WARP down, traffic that is direct now goes to %q; commands:\n%s", got, n.host.Calls())
			}
			if got := n.host.ClientPath(testClient, routingtest.Internet); got != routingtest.Dropped {
				t.Errorf("a client that is still WARP's goes to %q", got)
			}

			n.host.Run("wg-quick", "up", "wgcf.conf")
			if _, err := n.pass(spec); err != nil {
				t.Fatal(err)
			}
			if report, err := n.pass(spec); err != nil || len(report.ChangedComponents()) != 0 {
				t.Errorf("a converged exit still plans work (err %v):\n%s", err, report)
			}
		})
	}
}

// More direct CIDRs than there are priorities for is warned about, not refused, so the
// exit gets them. It is an error in the routing intent: neither a reason to let clients
// out of the uplink, nor WARP's fault.
func TestTooManyDirectCIDRsNeitherReleaseClientsNorBlameWARP(t *testing.T) {
	n, spec := newEgressNode(t)
	spec.Routing.DirectCIDRs = nil
	for i := range routing.MaxDirectCIDRs + 1 {
		spec.Routing.DirectCIDRs = append(spec.Routing.DirectCIDRs, fmt.Sprintf("192.0.2.%d/32", 100+i))
	}

	var report reconcile.Report
	for range 2 { // WARP registers on the first pass and comes up on the second
		var err error
		if report, err = n.pass(spec); err == nil || !strings.Contains(err.Error(), "81 direct CIDRs") {
			t.Errorf("the pass must name the CIDRs it could not apply, got: %v", err)
		}
		n.wantNoLeak()
	}

	n.wantClients("wgcf")
	if got := n.host.ClientPath(testClient, "192.0.2.179"); got != routingtest.Uplink {
		t.Errorf("a direct CIDR that fits goes to %q, want %q", got, routingtest.Uplink)
	}
	if err := WARPFailure(report); err != nil {
		t.Errorf("WARP carries clients and is blamed: %v", err)
	}
}
