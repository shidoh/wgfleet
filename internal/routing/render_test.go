package routing

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/shidoh/wgfleet/internal/domain"
)

func argvJoin(steps []Step) string {
	var b strings.Builder
	for _, s := range steps {
		b.WriteString(strings.Join(s.Argv, " "))
		b.WriteString("\n")
	}
	return b.String()
}

func TestRenderWARPRouting(t *testing.T) {
	steps, err := Render(domain.RoutingSpec{
		EgressInterface: "wgcf",
		DirectCIDRs:     []string{"10.0.0.0/8", "192.168.0.0/16"},
		MasterIP:        "203.0.113.1",
		FwMark:          0x1,
		ClientCIDR:      "10.81.0.0/24",
	})
	if err != nil {
		t.Fatal(err)
	}
	all := argvJoin(steps)

	// rp_filter relaxed on all AND the egress interface (the kernel takes
	// max(all, iface), so a host drop-in pinning the iface to 2 would otherwise win).
	if !strings.Contains(all, "sysctl -w net.ipv4.conf.all.rp_filter=0") {
		t.Errorf("missing all.rp_filter=0:\n%s", all)
	}
	if !strings.Contains(all, "sysctl -w net.ipv4.conf.wgcf.rp_filter=0") {
		t.Errorf("missing per-egress-iface rp_filter=0:\n%s", all)
	}
	// Conntrack flushed.
	if !strings.Contains(all, "conntrack -D") {
		t.Errorf("missing conntrack flush:\n%s", all)
	}
	// Master kept on main table.
	if !strings.Contains(all, "ip rule add to 203.0.113.1 lookup main") {
		t.Errorf("master not kept direct:\n%s", all)
	}
	// Direct CIDRs.
	if !strings.Contains(all, "ip rule add to 10.0.0.0/8 lookup main") {
		t.Errorf("direct cidr missing:\n%s", all)
	}
	// Fwmark kept on main (NOT CONNMARK).
	if !strings.Contains(all, "ip rule add fwmark 0x1 lookup main") {
		t.Errorf("fwmark rule missing:\n%s", all)
	}
	// Egress default route in the dedicated table.
	if !strings.Contains(all, "ip route replace default dev wgcf table 51820") {
		t.Errorf("egress default route missing:\n%s", all)
	}
	// The egress rule MUST be scoped to the client source subnet, never
	// `from all` — else the host's own traffic is pulled into WARP and the node is
	// cut off when WARP is down.
	if !strings.Contains(all, "ip rule add from 10.81.0.0/24 lookup 51820") {
		t.Errorf("egress rule not scoped to client subnet:\n%s", all)
	}
	if strings.Contains(all, "ip rule add lookup 51820") {
		t.Errorf("egress rule is `from all` (no source scope) — would cut the host off WARP:\n%s", all)
	}
}

// TestRenderNoClientCIDROmitsEgress: with no client source subnet, Render must
// NOT emit the egress rule/route at all (it must never fall back to `from all`).
func TestRenderNoClientCIDROmitsEgress(t *testing.T) {
	steps, err := Render(domain.RoutingSpec{EgressInterface: "wgcf", MasterIP: "203.0.113.1"})
	if err != nil {
		t.Fatal(err)
	}
	all := argvJoin(steps)
	if strings.Contains(all, "lookup 51820") || strings.Contains(all, "table 51820") {
		t.Errorf("no ClientCIDR ⇒ no egress rule/route, got:\n%s", all)
	}
	// The host-direct safety rules (master/fwmark) must still be present.
	if !strings.Contains(all, "fwmark 0x1 lookup main") {
		t.Errorf("safety rules missing:\n%s", all)
	}
}

func TestIpRuleDeleteThenAdd(t *testing.T) {
	steps, _ := Render(domain.RoutingSpec{
		EgressInterface: "wgcf",
		MasterIP:        "203.0.113.1",
		DirectCIDRs:     []string{"10.0.0.0/8"},
	})

	// Every `ip rule add ... pref N` must be immediately preceded by a best-effort
	// `ip rule del pref N`, so a changed selector at that pref is replaced cleanly
	// rather than leaking a duplicate across reconciles.
	for i, s := range steps {
		if len(s.Argv) >= 3 && s.Argv[0] == "ip" && s.Argv[1] == "rule" && s.Argv[2] == "add" {
			pref := s.Argv[len(s.Argv)-1]
			if i == 0 {
				t.Fatalf("add at index 0 has no preceding delete: %v", s.Argv)
			}
			del := steps[i-1]
			wantDel := []string{"ip", "rule", "del", "pref", pref}
			if strings.Join(del.Argv, " ") != strings.Join(wantDel, " ") {
				t.Errorf("add %v not preceded by `%s`, got `%s`", s.Argv,
					strings.Join(wantDel, " "), strings.Join(del.Argv, " "))
			}
			if !del.BestEffort {
				t.Errorf("delete step %v must be best-effort (rule may not exist)", del.Argv)
			}
		}
	}
}

func TestRenderDirectEgressIsNoop(t *testing.T) {
	// No egress interface ⇒ direct egress, nothing to policy-route.
	steps, err := Render(domain.RoutingSpec{DirectCIDRs: []string{"10.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(steps) != 0 {
		t.Errorf("direct egress should produce no steps, got %d", len(steps))
	}
}

func TestRenderRejectsTooManyDirectCIDRs(t *testing.T) {
	over := make([]string, MaxDirectCIDRs+1)
	for i := range over {
		over[i] = "10.0.0.0/8"
	}
	_, err := Render(domain.RoutingSpec{EgressInterface: "wgcf", DirectCIDRs: over})
	if err == nil {
		t.Fatal("expected error when direct CIDRs exceed the cap (would collide with fwmark rule)")
	}

	// The last direct-CIDR priority must stay strictly below the fwmark priority.
	steps, err := Render(domain.RoutingSpec{
		EgressInterface: "wgcf",
		DirectCIDRs:     over[:MaxDirectCIDRs],
	})
	if err != nil {
		t.Fatalf("at the cap should render: %v", err)
	}
	if !strings.Contains(argvJoin(steps), "fwmark") {
		t.Error("fwmark rule missing at the cap")
	}
}

func TestRenderDefaultsFwmark(t *testing.T) {
	steps, _ := Render(domain.RoutingSpec{EgressInterface: "wgcf"})
	if !strings.Contains(argvJoin(steps), "fwmark 0x1 lookup main") {
		t.Error("expected default fwmark 0x1 when unset")
	}
}

func TestManagedPrefsMatchRenderedRules(t *testing.T) {
	spec := domain.RoutingSpec{
		EgressInterface: "wgcf",
		MasterIP:        "203.0.113.1",
		DirectCIDRs:     []string{"10.0.0.0/8", "192.168.0.0/16"},
		ClientCIDR:      "10.81.0.0/24",
	}
	prefs := ManagedPrefs(spec)
	// master + 2 direct CIDRs + fwmark + egress = 5 priorities.
	if len(prefs) != 5 {
		t.Fatalf("expected 5 managed prefs, got %d (%v)", len(prefs), prefs)
	}
	want := []int{prefMaster, prefDirect0, prefDirect0 + 1, prefFwmark, prefEgress}
	for i, p := range want {
		if prefs[i] != p {
			t.Errorf("pref[%d] = %d, want %d", i, prefs[i], p)
		}
	}
	// Direct-egress spec installs nothing.
	if got := ManagedPrefs(domain.RoutingSpec{}); got != nil {
		t.Errorf("direct egress should manage no prefs, got %v", got)
	}
}

func TestKernelReflects(t *testing.T) {
	spec := domain.RoutingSpec{
		EgressInterface: "wgcf",
		MasterIP:        "203.0.113.1",
		DirectCIDRs:     []string{"10.0.0.0/8"},
		ClientCIDR:      "10.81.0.0/24",
	}
	// All four managed prefs (100 master, 110 direct, 200 fwmark, 300 egress).
	fullRules := "0:\tfrom all lookup local\n" +
		"100:\tfrom all to 203.0.113.1 lookup main\n" +
		"110:\tfrom all to 10.0.0.0/8 lookup main\n" +
		"200:\tfrom all fwmark 0x1 lookup main\n" +
		"300:\tfrom 10.81.0.0/24 lookup 51820\n" +
		"32766:\tfrom all lookup main\n"
	floor := "blackhole default metric 1000 \n"
	egressRoute := "default dev wgcf scope link \n" + floor

	tests := []struct {
		name   string
		rules  string
		routes string
		want   bool
	}{
		{"all present", fullRules, egressRoute, true},
		{"egress rule flushed", strings.Replace(fullRules, "300:\tfrom 10.81.0.0/24 lookup 51820\n", "", 1), egressRoute, false},
		{"direct rule flushed", strings.Replace(fullRules, "110:\tfrom all to 10.0.0.0/8 lookup main\n", "", 1), egressRoute, false},
		// A pass that stopped between the state file and the rule: the priority is
		// taken, by the rule of the previous pool.
		{"egress rule of another pool", strings.Replace(fullRules, "10.81.0.0/24", "10.82.0.0/24", 1), egressRoute, false},
		{"egress rule into another table", strings.Replace(fullRules, "lookup 51820", "lookup main", 1), egressRoute, false},
		{"floor gone", fullRules, "default dev wgcf scope link \n", false},
		{"egress table empty", fullRules, "", false},
		// The route through wgcf comes and goes with wgcf: EgressRouteReflects.
		{"only the floor", fullRules, floor, true},
		{"empty kernel", "", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := KernelReflects(spec, tc.rules, tc.routes); got != tc.want {
				t.Errorf("KernelReflects = %v, want %v", got, tc.want)
			}
		})
	}

	// Direct-egress spec is trivially reflected regardless of kernel state.
	if !KernelReflects(domain.RoutingSpec{}, "", "") {
		t.Error("direct egress spec should always be reflected")
	}
}

// TestKernelReflectsLifelineOnly: a WARP exit with a lifeline pool but no
// primary ClientCIDR still gets the floor and an egress default route from Render —
// both must be checked rather than short-circuiting to true just because ClientCIDR
// is unset.
func TestKernelReflectsLifelineOnly(t *testing.T) {
	spec := domain.RoutingSpec{
		EgressInterface: "wgcf",
		LifelineCIDR:    "10.98.77.0/24",
	}
	rulesWithLifeline := "0:\tfrom all lookup local\n" +
		"200:\tfrom all fwmark 0x1 lookup main\n" +
		"305:\tfrom 10.98.77.0/24 lookup 51820\n" +
		"32766:\tfrom all lookup main\n"

	if got := KernelReflects(spec, rulesWithLifeline, ""); got {
		t.Error("lifeline-only spec with no floor in the egress table should NOT be reflected")
	}
	if got := KernelReflects(spec, rulesWithLifeline, "blackhole default metric 1000 \n"); !got {
		t.Error("lifeline-only spec with the floor present should be reflected")
	}
	if EgressRouteReflects(spec, "blackhole default metric 1000 \n") {
		t.Error("lifeline-only spec with no route through wgcf should NOT read as routed")
	}
}

func TestEgressRouteReflects(t *testing.T) {
	const floor = "blackhole default metric 1000 \n"
	pool := domain.RoutingSpec{EgressInterface: "wgcf", ClientCIDR: "10.81.0.0/24"}
	reality := domain.RoutingSpec{EgressInterface: "wgcf", RealityEgressMark: 0x33}
	for _, tc := range []struct {
		name   string
		spec   domain.RoutingSpec
		routes string
		want   bool
	}{
		{"through wgcf", pool, "default dev wgcf scope link \n" + floor, true},
		{"default route gone", pool, floor, false},
		{"wrong egress iface", pool, "default dev eth0 scope link \n" + floor, false},
		{"a longer interface name", pool, "default dev wgcf2 scope link \n" + floor, false},
		{"REALITY alone needs the route too", reality, floor, false},
		{"nothing is sent to the table", domain.RoutingSpec{EgressInterface: "wgcf"}, "", true},
		{"direct egress", domain.RoutingSpec{}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := EgressRouteReflects(tc.spec, tc.routes); got != tc.want {
				t.Errorf("EgressRouteReflects = %v, want %v", got, tc.want)
			}
		})
	}
}

// Nothing that needs wgcf may stand in front of what must hold without it.
func TestRenderInstallsTheFloorThenTheRulesThenTheEgressRoute(t *testing.T) {
	steps, err := Render(domain.RoutingSpec{EgressInterface: "wgcf", MasterIP: "203.0.113.1",
		ClientCIDR: "10.81.0.0/24", LifelineCIDR: "10.98.77.0/24", RealityEgressMark: 0x33})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(steps[0].Argv, " "), "ip route replace blackhole default metric 1000 table 51820"; got != want {
		t.Errorf("the first step is %q, want the floor %q", got, want)
	}
	first := indexOfArgvContains(steps, "wgcf")
	for _, rule := range []string{"from 10.81.0.0/24 lookup 51820", "from 10.98.77.0/24 lookup 51820", "fwmark 0x33 lookup 51820"} {
		if i := indexOfArgvContains(steps, rule); i < 0 || i > first {
			t.Errorf("rule %q is step %d, behind step %d, which fails without wgcf", rule, i, first)
		}
	}
	if last := strings.Join(steps[len(steps)-1].Argv, " "); last != "ip route replace default dev wgcf table 51820" {
		t.Errorf("the last step is %q, want the route through wgcf", last)
	}
	for _, s := range PolicySteps(steps) {
		if strings.Contains(strings.Join(s.Argv, " "), "wgcf") {
			t.Errorf("%q needs wgcf and is not marked so", s.Argv)
		}
	}
	if got := len(PolicySteps(steps)) + len(EgressRouteSteps(steps)); got != len(steps) {
		t.Errorf("the two halves hold %d of %d steps", got, len(steps))
	}
}

func TestPendingLeavesWhatTheKernelHolds(t *testing.T) {
	const floor = "blackhole default metric 1000 \n"
	const rules = "100:\tfrom all to 203.0.113.1 lookup main\n" +
		"110:\tfrom all to 198.51.100.4 lookup main\n" +
		"200:\tfrom all fwmark 0x1 lookup main\n" +
		"300:\tfrom 10.81.0.0/24 lookup 51820\n"
	steps, err := Render(warpSpec("198.51.100.4/32"))
	if err != nil {
		t.Fatal(err)
	}
	steps = PolicySteps(steps)
	for _, tc := range []struct {
		name, rules, routes string
		want                []string // the steps besides the floor, which is always restated
	}{
		{"everything there", rules, floor, nil},
		{"the floor missing under a live route", rules, "default dev wgcf scope link \n", nil},
		// Clients were on the uplink, and their flows remember its address.
		{"an empty table", rules, "", []string{"conntrack -D"}},
		{"the client rule missing", strings.Replace(rules, "300:", "299:", 1), floor,
			[]string{"ip rule del pref 300", "ip rule add from 10.81.0.0/24 lookup 51820 pref 300", "conntrack -D"}},
		{"a direct rule missing", strings.Replace(rules, "110:", "109:", 1), floor,
			[]string{"ip rule del pref 110", "ip rule add to 198.51.100.4/32 lookup main pref 110"}},
		{"a second rule at the priority", rules + "300:\tfrom 10.82.0.0/24 lookup 51820\n", floor,
			[]string{"ip rule del pref 300", "ip rule add from 10.81.0.0/24 lookup 51820 pref 300", "conntrack -D"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Split(strings.TrimSpace(argvJoin(Pending(steps, tc.rules, tc.routes))), "\n")[1:]
			if !slices.Equal(got, tc.want) {
				t.Errorf("pending = %q, want %q", got, tc.want)
			}
		})
	}
	if got := Pending(steps, "", ""); len(got) != len(steps) {
		t.Errorf("an unreadable kernel left %d of %d steps", len(got), len(steps))
	}
}

func TestEgressLeftovers(t *testing.T) {
	for _, tc := range []struct {
		name, rules, routes string
		want                bool
	}{
		{"clean", "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n", "", false},
		{"the client rule", "300:\tfrom 10.81.0.0/24 lookup 51820\n", "", true},
		{"the lifeline rule", "305:\tfrom 10.98.77.0/24 lookup 51820\n", "", true},
		{"the REALITY rule", "310:\tfrom all fwmark 0x33 lookup 51820\n", "", true},
		{"the floor", "", "blackhole default metric 1000 \n", true},
		// `lookup main` rules change nothing on an exit where everything is in main.
		{"the master rule", "100:\tfrom all to 203.0.113.1 lookup main\n", "", false},
		// Somebody else's: the table number is wg-quick's default as well.
		{"another tool's rule and route", "300:\tfrom 172.17.0.0/16 lookup 99\n32764:\tnot from all fwmark 0xca6c lookup 51820\n",
			"default dev vpn0 scope link \n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := EgressLeftovers(tc.rules, tc.routes); got != tc.want {
				t.Errorf("EgressLeftovers = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRenderRealityEgressMark(t *testing.T) {
	steps, err := Render(domain.RoutingSpec{
		EgressInterface:   "wgcf",
		ClientCIDR:        "10.81.0.0/24",
		RealityEgressMark: 0x33,
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	script := Script(steps)
	if !strings.Contains(script, "ip rule add fwmark 0x33 lookup 51820") {
		t.Errorf("missing reality egress fwmark rule:\n%s", script)
	}
	if !strings.Contains(script, "ip route replace default dev wgcf table 51820") {
		t.Errorf("missing egress default route:\n%s", script)
	}
	prefs := ManagedPrefs(domain.RoutingSpec{EgressInterface: "wgcf", ClientCIDR: "10.81.0.0/24", RealityEgressMark: 0x33})
	found := false
	for _, p := range prefs {
		if p == prefRealityEgress {
			found = true
		}
	}
	if !found {
		t.Errorf("ManagedPrefs missing reality egress pref %d: %v", prefRealityEgress, prefs)
	}
}

// TestRenderLifelineEgress: when the exit's egress is WARP and a lifeline pool
// is configured, the lifeline's client traffic must also be sent to the egress
// table — the same fail-safe scoping (`from <LifelineCIDR>`, never `from all`)
// that ClientCIDR gets, rendered after prefEgress and before prefRealityEgress.
func TestRenderLifelineEgress(t *testing.T) {
	steps, err := Render(domain.RoutingSpec{
		EgressInterface: "wgcf",
		ClientCIDR:      "10.81.0.0/24",
		LifelineCIDR:    "10.98.77.0/24",
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	script := Script(steps)
	if !strings.Contains(script, "ip rule add from 10.98.77.0/24 lookup 51820") {
		t.Errorf("missing lifeline egress rule:\n%s", script)
	}
	if !strings.Contains(script, "ip route replace default dev wgcf table 51820") {
		t.Errorf("missing egress default route:\n%s", script)
	}

	// Ordering: the lifeline rule must land after prefEgress and before
	// prefRealityEgress.
	stepsWithReality, err := Render(domain.RoutingSpec{
		EgressInterface:   "wgcf",
		ClientCIDR:        "10.81.0.0/24",
		LifelineCIDR:      "10.98.77.0/24",
		RealityEgressMark: 0x33,
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	idxEgress := indexOfArgvContains(stepsWithReality, "ip rule add from 10.81.0.0/24 lookup 51820")
	idxLifeline := indexOfArgvContains(stepsWithReality, "ip rule add from 10.98.77.0/24 lookup 51820")
	idxReality := indexOfArgvContains(stepsWithReality, "ip rule add fwmark 0x33 lookup 51820")
	if idxEgress < 0 || idxLifeline < 0 || idxReality < 0 {
		t.Fatalf("expected all three egress rules present: egress=%d lifeline=%d reality=%d", idxEgress, idxLifeline, idxReality)
	}
	if !(idxEgress < idxLifeline && idxLifeline < idxReality) {
		t.Errorf("lifeline rule out of order: egress=%d lifeline=%d reality=%d", idxEgress, idxLifeline, idxReality)
	}
}

func indexOfArgvContains(steps []Step, substr string) int {
	for i, s := range steps {
		if strings.Contains(strings.Join(s.Argv, " "), substr) {
			return i
		}
	}
	return -1
}

// TestRenderLifelineWithoutEgressInterfaceIsNoop: LifelineCIDR set but no
// egress interface ⇒ direct egress, nothing to policy-route (Render's existing
// early-return must keep winning).
func TestRenderLifelineWithoutEgressInterfaceIsNoop(t *testing.T) {
	steps, err := Render(domain.RoutingSpec{LifelineCIDR: "10.98.77.0/24"})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if len(steps) != 0 {
		t.Errorf("no egress interface should render no steps, got %d", len(steps))
	}
}

// TestRenderLifelineAloneRendersEgressDefaultRoute: the egress table's default
// route must be rendered even when the LIFELINE pool is the only thing routed
// into it (no ClientCIDR, no RealityEgressMark).
func TestRenderLifelineAloneRendersEgressDefaultRoute(t *testing.T) {
	steps, err := Render(domain.RoutingSpec{
		EgressInterface: "wgcf",
		LifelineCIDR:    "10.98.77.0/24",
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	script := Script(steps)
	if !strings.Contains(script, "ip rule add from 10.98.77.0/24 lookup 51820") {
		t.Errorf("missing lifeline egress rule:\n%s", script)
	}
	if !strings.Contains(script, "ip route replace default dev wgcf table 51820") {
		t.Errorf("missing egress default route when only lifeline routes into the table:\n%s", script)
	}
}

func TestManagedPrefsIncludesLifeline(t *testing.T) {
	spec := domain.RoutingSpec{
		EgressInterface: "wgcf",
		ClientCIDR:      "10.81.0.0/24",
		LifelineCIDR:    "10.98.77.0/24",
	}
	prefs := ManagedPrefs(spec)
	found := false
	for _, p := range prefs {
		if p == prefLifeline {
			found = true
		}
	}
	if !found {
		t.Errorf("ManagedPrefs missing lifeline pref %d: %v", prefLifeline, prefs)
	}
	// Not present when LifelineCIDR is unset.
	prefsNoLifeline := ManagedPrefs(domain.RoutingSpec{EgressInterface: "wgcf", ClientCIDR: "10.81.0.0/24"})
	for _, p := range prefsNoLifeline {
		if p == prefLifeline {
			t.Errorf("ManagedPrefs should not include lifeline pref %d when LifelineCIDR is unset: %v", prefLifeline, prefsNoLifeline)
		}
	}
}

func TestTeardownActionsIncludesLifelineDel(t *testing.T) {
	steps := TeardownActions()
	want := []string{"ip", "rule", "del", "pref", "305"}
	found := false
	for _, s := range steps {
		if strings.Join(s.Argv, " ") == strings.Join(want, " ") {
			found = true
			if !s.BestEffort {
				t.Errorf("lifeline egress rule delete must be best-effort: %v", s.Argv)
			}
		}
	}
	if !found {
		t.Errorf("TeardownActions missing delete of lifeline egress rule (pref 305): %v", steps)
	}
}

func TestRenderRealityEgressMarkDirectEgressNoop(t *testing.T) {
	// Direct egress (no interface) renders nothing even with a reality mark set.
	steps, err := Render(domain.RoutingSpec{RealityEgressMark: 0x33})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if len(steps) != 0 {
		t.Errorf("direct egress should render no steps, got %d", len(steps))
	}
}

// TeardownActions runs on the WARP→direct failover path, on a node that may never
// have had WARP rules at all — `ip rule del` answers non-zero when the rule is not
// there, and an intolerant step would fail the whole reconcile pass of every
// direct-egress exit. The doc comment always claimed the deletes tolerate that;
// the BestEffort flag that makes it true was never set.
func TestTeardownActionsTolerateAbsentRules(t *testing.T) {
	steps := TeardownActions()
	if len(steps) == 0 {
		t.Fatal("TeardownActions() returned nothing")
	}
	for _, s := range steps {
		if !s.BestEffort {
			t.Errorf("teardown step %q is not best-effort; it will fail the pass on a node with no WARP rules", s.Summary)
		}
	}
}

// Teardown must reverse everything Render installed, not the first thing it finds.
//
// Render can point TWO rules at the egress table — prefEgress (`from <pool>`) and
// prefRealityEgress (`fwmark <mark>`) — and a bare `ip rule del lookup <table>`
// deletes one match. On a WARP→direct failover on an exit that carries REALITY, one
// rule survived; the table was flushed so lookups fell through, but the kernel no
// longer matched what ManagedPrefs and the next ipRuleReplace believed about it,
// while the comment called this "the exact inverse of Render".
func TestTeardownActionsRemovesEveryEgressRule(t *testing.T) {
	steps := TeardownActions()
	var dels int
	for _, s := range steps {
		if len(s.Argv) >= 3 && s.Argv[0] == "ip" && s.Argv[1] == "rule" && s.Argv[2] == "del" {
			dels++
		}
	}
	// One delete per priority Render can install against the egress table.
	if want := 2; dels < want {
		t.Errorf("teardown issues %d rule deletions, want at least %d — Render can install "+
			"prefEgress AND prefRealityEgress against the same table", dels, want)
	}
	// And every one of them must be by PRIORITY, not by table: `del lookup <table>`
	// removes a single match and cannot say which.
	for _, s := range steps {
		if len(s.Argv) >= 3 && s.Argv[1] == "rule" && s.Argv[2] == "del" {
			joined := strings.Join(s.Argv, " ")
			if !strings.Contains(joined, "pref ") {
				t.Errorf("rule deletion is not pinned to a priority: %s", joined)
			}
		}
	}
}

func warpSpec(direct ...string) domain.RoutingSpec {
	return domain.RoutingSpec{EgressInterface: "wgcf", MasterIP: "203.0.113.1",
		ClientCIDR: "10.81.0.0/24", DirectCIDRs: direct}
}

func scriptOf(t *testing.T, spec domain.RoutingSpec) string {
	t.Helper()
	steps, err := Render(spec)
	if err != nil {
		t.Fatal(err)
	}
	return Script(steps)
}

func TestOnlyDirectRulesDiffer(t *testing.T) {
	base := scriptOf(t, warpSpec("10.0.0.0/8"))
	cases := []struct {
		name string
		next domain.RoutingSpec
		want bool
	}{
		{"a direct rule appended", warpSpec("10.0.0.0/8", "203.0.113.2/32"), true},
		{"a direct rule removed", warpSpec(), true},
		// Every rule after the insert moves one priority down: many lines differ,
		// and all of them are direct rules.
		{"a direct rule inserted mid-list", warpSpec("203.0.113.2/32", "10.0.0.0/8"), true},
		{"nothing changed", warpSpec("10.0.0.0/8"), false},
		{"the client pool changed", func() domain.RoutingSpec { s := warpSpec("10.0.0.0/8"); s.ClientCIDR = "10.82.0.0/24"; return s }(), false},
		{"the egress interface changed", func() domain.RoutingSpec { s := warpSpec("10.0.0.0/8"); s.EgressInterface = "wgcf2"; return s }(), false},
		{"the master changed", func() domain.RoutingSpec { s := warpSpec("10.0.0.0/8"); s.MasterIP = "203.0.113.9"; return s }(), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := OnlyDirectRulesDiffer(base, scriptOf(t, c.next)); got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
	if OnlyDirectRulesDiffer("", base) {
		t.Error("a first apply has nothing to compare with and must take the full set")
	}
}

func TestWithoutConntrackFlush(t *testing.T) {
	steps, err := Render(warpSpec("10.0.0.0/8"))
	if err != nil {
		t.Fatal(err)
	}
	kept := WithoutConntrackFlush(steps)
	if len(kept) != len(steps)-1 {
		t.Fatalf("kept %d of %d steps, want exactly the flush dropped", len(kept), len(steps))
	}
	for _, s := range kept {
		if s.Argv[0] == "conntrack" {
			t.Errorf("the flush survived: %v", s.Argv)
		}
	}
}

// DirectCIDRsChanged names the destinations whose route moved, whatever happened
// to the priorities around them.
func TestDirectCIDRsChanged(t *testing.T) {
	base := scriptOf(t, warpSpec("10.0.0.0/8", "192.168.0.0/16"))
	cases := []struct {
		name string
		next domain.RoutingSpec
		want []string
	}{
		{"appended", warpSpec("10.0.0.0/8", "192.168.0.0/16", "203.0.113.2/32"), []string{"203.0.113.2/32"}},
		{"removed", warpSpec("10.0.0.0/8"), []string{"192.168.0.0/16"}},
		// Every rule after the insert moves to the next priority; only one
		// destination changed its route.
		{"inserted mid-list", warpSpec("10.0.0.0/8", "203.0.113.2/32", "192.168.0.0/16"), []string{"203.0.113.2/32"}},
		{"one swapped for another", warpSpec("10.0.0.0/8", "198.51.100.0/24"), []string{"192.168.0.0/16", "198.51.100.0/24"}},
		{"unchanged", warpSpec("10.0.0.0/8", "192.168.0.0/16"), nil},
		// The master's own rule and the client pool are not direct CIDRs.
		{"the master changed", func() domain.RoutingSpec {
			s := warpSpec("10.0.0.0/8", "192.168.0.0/16")
			s.MasterIP = "203.0.113.9"
			return s
		}(), nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := DirectCIDRsChanged(base, scriptOf(t, c.next)); !slices.Equal(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

// A priority that carried a rule in the previous script and carries none in the
// next one has to be deleted by hand: rules are replaced by priority, and nothing
// replaces these.
func TestRulePrefsDropped(t *testing.T) {
	render := func(spec domain.RoutingSpec) string {
		t.Helper()
		steps, err := Render(spec)
		if err != nil {
			t.Fatal(err)
		}
		return Script(steps)
	}
	base := domain.RoutingSpec{EgressInterface: "wgcf", ClientCIDR: "10.81.0.0/24", MasterIP: "203.0.113.1",
		DirectCIDRs: []string{"10.0.0.0/8", "192.168.0.0/16", "203.0.113.2/32"}}
	shorter := base
	shorter.DirectCIDRs = base.DirectCIDRs[:1]
	noMaster := base
	noMaster.MasterIP = ""
	cases := []struct {
		name       string
		prev, next string
		want       []int
	}{
		{"nothing changed", render(base), render(base), nil},
		{"first apply", "", render(base), nil},
		{"two direct rules gone", render(base), render(shorter), []int{111, 112}},
		{"a rule added", render(shorter), render(base), nil},
		{"the master address gone", render(base), render(noMaster), []int{100}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RulePrefsDropped(tc.prev, tc.next)
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Fatalf("RulePrefsDropped = %v, want %v", got, tc.want)
			}
		})
	}
}

// A rule of ours that the intent no longer asks for and that is still in the
// kernel: the one-shot delete at the change missed it (the pass failed half-way,
// or an older agent made the change), and nothing else would ever notice — every
// rule the intent DOES ask for is present.
func TestStrayRules(t *testing.T) {
	spec := domain.RoutingSpec{EgressInterface: "wgcf", ClientCIDR: "10.81.0.0/24", MasterIP: "203.0.113.1",
		DirectCIDRs: []string{"10.0.0.0/8", "192.168.0.0/16"}}
	const base = "0:\tfrom all lookup local\n" +
		"100:\tfrom all to 203.0.113.1 lookup main\n" +
		"110:\tfrom all to 10.0.0.0/8 lookup main\n" +
		"111:\tfrom all to 192.168.0.0/16 lookup main\n" +
		"200:\tfrom all fwmark 0x1 lookup main\n" +
		"300:\tfrom 10.81.0.0/24 lookup 51820\n" +
		"32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n"
	noMaster := spec
	noMaster.MasterIP = ""
	direct := domain.RoutingSpec{}
	cases := []struct {
		name  string
		spec  domain.RoutingSpec
		rules string
		want  []StrayRule
	}{
		{"nothing stray", spec, base, nil},
		{"a direct rule past the end of the list", spec, base + "112:\tfrom all to 203.0.113.2 lookup main\n",
			[]StrayRule{{Pref: 112, To: "203.0.113.2"}}},
		{"the master rule with no master address", noMaster, base, []StrayRule{{Pref: 100, To: "203.0.113.1"}}},
		{"egress rules for traffic that is not the egress table's any more", spec,
			base + "305:\tfrom 10.98.77.0/24 lookup 51820\n310:\tfrom all fwmark 0x33 lookup 51820\n",
			[]StrayRule{{Pref: 305}, {Pref: 310}}},
		{"a foreign rule at an egress priority is left alone", spec, base + "305:\tfrom 172.17.0.0/16 lookup 99\n", nil},
		// Not ours: another tool's rule in the same range, in a shape we never write.
		{"a foreign rule in the range is left alone", spec, base + "150:\tfrom 172.17.0.0/16 lookup 99\n", nil},
		// Direct egress installs no rules at all; TeardownActions owns that cleanup.
		{"direct egress is not judged here", direct, base, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := StrayRules(tc.spec, tc.rules)
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Fatalf("StrayRules = %v, want %v", got, tc.want)
			}
		})
	}
}
