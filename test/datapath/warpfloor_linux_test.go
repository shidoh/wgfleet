package datapath

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/shidoh/wgfleet/internal/domain"
	"github.com/shidoh/wgfleet/internal/netfw"
	"github.com/shidoh/wgfleet/internal/routing"
)

// An exit with WARP egress whose wgcf is missing. A lookup in an empty routing table is
// not a drop: it goes on to the next rule, and the last one leads out of the uplink
// under the node's own address. So this forwards a real client packet through the
// rendered rules and the rendered firewall, and asks a counter on each way out which
// one it took — before the floor, over it, and with wgcf coming and going.
const (
	floorNS       = "wgf-floortest"
	floorClientNS = "wgf-floorcli"
	floorPool     = "10.81.0.0/24"
	floorDst      = "203.0.113.5"
	floorMaster   = "203.0.113.1"
	floorDirect   = "198.51.100.5"
	floorMark     = 0x33
)

func floorSpec() domain.RoutingSpec {
	return domain.RoutingSpec{
		EgressInterface: "wgcf",
		ClientCIDR:      floorPool,
		MasterIP:        floorMaster,
		// A host route and a CIDR with host bits: the kernel prints both back in its own
		// way, and the comparison has to see through that.
		DirectCIDRs:       []string{"192.0.2.77/32", "198.51.100.9/24"},
		RealityEgressMark: floorMark,
	}
}

func TestWithoutWGCFClientTrafficIsDroppedNotSentDirect(t *testing.T) {
	requirePrivileges(t)
	requireNFT(t)
	newFloorNS(t)
	steps, err := routing.Render(floorSpec())
	if err != nil {
		t.Fatal(err)
	}
	policy, egressRoute := routing.PolicySteps(steps), routing.EgressRouteSteps(steps)

	// The premise: this packet does get out when nothing holds it. Rules without a floor
	// are the state an exit was in whenever wgcf went away.
	inNS(t, floorNS, nil, "ip", "rule", "add", "from", floorPool, "lookup", "51820", "pref", "300")
	wantWayOut(t, "a rule into an empty table", sendFromClient(t, floorDst), "up0")
	inNS(t, floorNS, nil, "ip", "rule", "del", "pref", "300")

	if err := applySteps(policy); err != nil {
		t.Fatalf("the policy must apply with no wgcf on the node: %v", err)
	}
	if err := applySteps(egressRoute); err == nil {
		t.Fatal("test premise: the egress route cannot be applied without wgcf")
	}
	if !routing.KernelReflects(floorSpec(), rules(t), routes(t)) {
		t.Errorf("the kernel holds what was just applied and reads as drifted:\n%s%s", rules(t), routes(t))
	}

	wantWayOut(t, "a client packet without wgcf", sendFromClient(t, floorDst), "")
	wantWayOut(t, "a REALITY packet without wgcf", sendFromHost(t, floorDst, floorMark), "")
	// What must not be held: the client's way to the master and to the direct CIDRs, and
	// everything the node sends for itself.
	wantWayOut(t, "a client packet to the master", sendFromClient(t, floorMaster), "up0")
	wantWayOut(t, "a client packet to a direct CIDR", sendFromClient(t, floorDirect), "up0")
	wantWayOut(t, "the node's own packet", sendFromHost(t, floorDst, 0), "up0")

	for round := 1; round <= 2; round++ {
		addDummy(t, "wgcf", "172.16.0.2/32")
		if err := applySteps(egressRoute); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		if !routing.EgressRouteReflects(floorSpec(), routes(t)) {
			t.Errorf("round %d: the route through wgcf is there and is not seen:\n%s", round, routes(t))
		}
		wantWayOut(t, "a client packet with wgcf up", sendFromClient(t, floorDst), "wgcf")
		wantWayOut(t, "a REALITY packet with wgcf up", sendFromHost(t, floorDst, floorMark), "wgcf")

		// Bounced: the kernel withdraws the route with the device, and only that.
		inNS(t, floorNS, nil, "ip", "link", "del", "wgcf")
		if !routing.KernelReflects(floorSpec(), rules(t), routes(t)) {
			t.Errorf("round %d: the floor went away with wgcf:\n%s%s", round, rules(t), routes(t))
		}
		wantWayOut(t, "a client packet after wgcf went away", sendFromClient(t, floorDst), "")
	}

	// Failover to direct.
	if !routing.EgressLeftovers(rules(t), routes(t)) {
		t.Error("the rules and the floor are in the kernel and are not seen as left over")
	}
	_ = applySteps(routing.TeardownActions())
	if routing.EgressLeftovers(rules(t), routes(t)) {
		t.Errorf("the teardown left something behind:\n%s%s", rules(t), routes(t))
	}
	wantWayOut(t, "a client packet on direct egress", sendFromClient(t, floorDst), "up0")
	wantWayOut(t, "a REALITY packet on direct egress", sendFromHost(t, floorDst, floorMark), "up0")
}

// TestFloorSender is not a test of its own: it is the sender, re-entered inside a
// namespace by the test above, and it skips unless asked.
func TestFloorSender(t *testing.T) {
	dst := os.Getenv("WGF_FLOOR_DST")
	if dst == "" {
		t.Skip("not the sender")
	}
	mark, _ := strconv.Atoi(os.Getenv("WGF_FLOOR_MARK"))
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			if mark != 0 {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
			}
		}); err != nil {
			return err
		}
		return serr
	}}
	conn, err := d.Dial("udp4", net.JoinHostPort(dst, "53"))
	if errors.Is(err, syscall.EINVAL) {
		return // how the kernel tells a local sender about a blackhole route
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
}

func sendFromClient(t *testing.T, dst string) string { return wayOut(t, floorClientNS, dst, 0) }

func sendFromHost(t *testing.T, dst string, mark int) string { return wayOut(t, floorNS, dst, mark) }

// wayOut sends one packet from ns and returns the interface of the exit it left by, ""
// when it left by none.
func wayOut(t *testing.T, ns, dst string, mark int) string {
	t.Helper()
	inNS(t, floorNS, nil, "nft", "reset", "counters", "table", "inet", "floorprobe")
	inNS(t, ns, []string{"WGF_FLOOR_DST=" + dst, "WGF_FLOOR_MARK=" + strconv.Itoa(mark)},
		os.Args[0], "-test.run", "^TestFloorSender$")
	var out []string
	for _, iface := range []string{"up0", "wgcf"} {
		listed := inNS(t, floorNS, nil, "nft", "list", "counter", "inet", "floorprobe", iface)
		if !strings.Contains(listed, "packets 0 ") {
			out = append(out, iface)
		}
	}
	return strings.Join(out, "+")
}

func wantWayOut(t *testing.T, what, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s left by %q, want %q", what, got, want)
	}
}

func rules(t *testing.T) string { return inNS(t, floorNS, nil, "ip", "rule", "list") }

func routes(t *testing.T) string {
	t.Helper()
	// Non-zero for a table nothing was ever put in, as on a node with direct egress.
	out, _ := exec.Command("ip", "netns", "exec", floorNS, "ip", "route", "show", "table", strconv.Itoa(routing.EgressTable)).Output()
	return string(out)
}

// applySteps runs steps as the engine does: a failed one stops the rest, unless it is
// best-effort.
func applySteps(steps []routing.Step) error {
	for _, s := range steps {
		out, err := exec.Command("ip", append([]string{"netns", "exec", floorNS}, s.Argv...)...).CombinedOutput()
		if err != nil && !s.BestEffort {
			return errors.New(strings.Join(s.Argv, " ") + ": " + err.Error() + ": " + string(out))
		}
	}
	return nil
}

// newFloorNS builds the exit and one client behind its awg0, with the firewall the agent
// renders for such an exit and a counter on each way out.
func newFloorNS(t *testing.T) {
	t.Helper()
	for _, ns := range []string{floorNS, floorClientNS} {
		_ = exec.Command("ip", "netns", "del", ns).Run()
		if out, err := exec.Command("ip", "netns", "add", ns).CombinedOutput(); err != nil {
			t.Skipf("cannot create a network namespace here (%v): %s", err, out)
		}
		t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
		inNS(t, ns, nil, "ip", "link", "set", "lo", "up")
	}
	for _, argv := range [][]string{
		{"sysctl", "-w", "net.ipv4.ip_forward=1"},
		{"ip", "link", "add", "awg0", "type", "veth", "peer", "name", "cli0", "netns", floorClientNS},
		{"ip", "addr", "add", "10.81.0.1/24", "dev", "awg0"},
		{"ip", "link", "set", "awg0", "up"},
	} {
		inNS(t, floorNS, nil, argv...)
	}
	for _, argv := range [][]string{
		{"ip", "addr", "add", "10.81.0.7/24", "dev", "cli0"},
		{"ip", "link", "set", "cli0", "up"},
		{"ip", "route", "add", "default", "via", "10.81.0.1"},
	} {
		inNS(t, floorClientNS, nil, argv...)
	}
	addDummy(t, "up0", "192.0.2.1/24")
	inNS(t, floorNS, nil, "ip", "route", "add", "default", "dev", "up0")

	ruleset, err := netfw.RenderRuleset(netfw.RenderInput{
		Role: domain.RoleExit, Firewall: domain.FirewallSpec{WGPort: 51820},
		ClientCIDR: floorPool, WGInterface: "awg0", EgressInterface: "wgcf",
		WGReplyMark: routing.EffectiveFwMark(floorSpec()),
	})
	if err != nil {
		t.Fatal(err)
	}
	counters := `table inet floorprobe {
	counter up0 {}
	counter wgcf {}
	chain out {
		type filter hook postrouting priority 300; policy accept;
		meta l4proto udp udp dport 53 oifname "up0" counter name "up0"
		meta l4proto udp udp dport 53 oifname "wgcf" counter name "wgcf"
	}
}
`
	for name, content := range map[string]string{"exit.nft": ruleset, "probe.nft": counters} {
		path := t.TempDir() + "/" + name
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		inNS(t, floorNS, nil, "nft", "-f", path)
	}
}

// addDummy adds an interface that swallows what it is handed: the verdict is in the
// counter, not in a reply.
func addDummy(t *testing.T, name, addr string) {
	t.Helper()
	inNS(t, floorNS, nil, "ip", "link", "add", name, "type", "dummy")
	inNS(t, floorNS, nil, "ip", "addr", "add", addr, "dev", name)
	inNS(t, floorNS, nil, "ip", "link", "set", name, "up")
}

func inNS(t *testing.T, ns string, env []string, argv ...string) string {
	t.Helper()
	cmd := exec.Command("ip", append([]string{"netns", "exec", ns}, argv...)...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %v\n%s", argv, err, out)
	}
	return string(out)
}
