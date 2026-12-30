package exit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"

	"github.com/shidoh/wgfleet/internal/agent/reconcile"
	"github.com/shidoh/wgfleet/internal/domain"
	"github.com/shidoh/wgfleet/internal/routing"
	"github.com/shidoh/wgfleet/internal/xray"
)

// Policy routing is two components, because its two halves fail for different
// reasons. The rules and the floor under them need nothing but the kernel, and go in
// before a client packet can arrive. The route through wgcf needs wgcf, and is tried
// on every pass until there is one. As one component, a missing wgcf took the rules
// down with it, and an exit whose WARP was dead sent its clients out of the uplink.

// directEgressMarker is the routing state-file content for a direct-egress exit.
// It is deliberately a comment line that can never appear in a routing Script
// (which holds ip rule/route/conntrack commands), so the WARP↔direct
// transition is always a content change the FileAction gate detects.
const directEgressMarker = "# direct egress: no policy routing\n"

// routingIntent is the policy routing this exit needs, with the parts that are not
// wire fields filled in from the rest of the spec.
func routingIntent(spec domain.NodeSpec) domain.RoutingSpec {
	// Scope the egress rule to THIS exit's client pool so only client traffic is
	// WARP-routed — never the host's own.
	rspec := spec.Routing
	rspec.ClientCIDR = spec.WGServer.AddressPool
	// When this exit runs the REALITY transport, its xray inbound dials from the
	// host and marks its sockets so policy routing sends them through WARP, not the
	// host default route. Mirror that mark into the routing intent so
	// the matching `fwmark <mark> lookup <egress-table>` rule is rendered (ADR-0025).
	// Only meaningful with a WARP egress; routing.Render no-ops for direct egress.
	if spec.HasTransport(domain.TransportRealityXHTTP) {
		rspec.RealityEgressMark = xray.EgressMark
	}
	// The lifeline pool follows the same rule as the primary one, and only when the
	// lifeline itself egresses through WARP. The two are separately switchable on
	// purpose (LifelineSpec.Egress is its own field): the reserve leg is the one
	// that has to keep working when the egress the primary pool uses is what got
	// blocked, so a direct lifeline must not be dragged into WARP behind it.
	if spec.Lifeline != nil && spec.Lifeline.Egress == domain.EgressWARP {
		rspec.LifelineCIDR = spec.Lifeline.AddressPool
	}
	// Past the cap the rest is left out rather than the whole intent refused: with no
	// rules and no floor every client would leave by the uplink (overflowActions).
	if len(rspec.DirectCIDRs) > routing.MaxDirectCIDRs {
		rspec.DirectCIDRs = rspec.DirectCIDRs[:routing.MaxDirectCIDRs]
	}
	return rspec
}

// overflowActions fails the component, once all that fits is applied, when spec has
// more direct CIDRs than there are rule priorities for: clients reach those through the
// egress.
func overflowActions(spec domain.NodeSpec) []reconcile.Action {
	n := len(spec.Routing.DirectCIDRs)
	if n <= routing.MaxDirectCIDRs {
		return nil
	}
	err := fmt.Errorf("%d direct CIDRs exceed the max of %d: only the first %d are routed direct", n, routing.MaxDirectCIDRs, routing.MaxDirectCIDRs)
	return []reconcile.Action{reconcile.CustomAction(reconcile.ActionExec, "policy routing",
		"refuse the direct CIDRs that do not fit", err.Error(), func(context.Context) error { return err })}
}

// kernelRouting is the live policy routing as `ip rule list` and `ip route show table
// <EgressTable>` print it.
type kernelRouting struct{ rules, routes string }

// readKernelRouting captures it. An error means the rules could not be read (no
// iproute2, a non-Linux dev box). `ip route show` answers non-zero for a table nothing
// was ever put in, so with the rules readable that is an empty table.
func readKernelRouting(ctx context.Context) (kernelRouting, error) {
	rules, err := exec.CommandContext(ctx, "ip", "rule", "list").Output()
	if err != nil {
		return kernelRouting{}, fmt.Errorf("ip rule list: %w", err)
	}
	routes, err := exec.CommandContext(ctx, "ip", "route", "show", "table", strconv.Itoa(routing.EgressTable)).Output()
	if exit := (*exec.ExitError)(nil); err != nil && !errors.As(err, &exit) {
		return kernelRouting{}, fmt.Errorf("ip route show: %w", err)
	}
	return kernelRouting{rules: string(rules), routes: string(routes)}, nil
}

// routingPlanner keeps the policy rules and the floor of the egress table in force.
type routingPlanner struct {
	statePath string
	// kernel reads the live policy routing; nil ⇒ readKernelRouting.
	kernel func(context.Context) (kernelRouting, error)
}

func (routingPlanner) Component() string { return "policy routing" }

func (p routingPlanner) readKernel(ctx context.Context) (kernelRouting, error) {
	if p.kernel != nil {
		return p.kernel(ctx)
	}
	return readKernelRouting(ctx)
}

func (p routingPlanner) Plan(ctx context.Context, spec domain.NodeSpec) ([]reconcile.Action, error) {
	actions, err := p.plan(ctx, routingIntent(spec))
	if err != nil || spec.Routing.EgressInterface == "" {
		return actions, err
	}
	return append(actions, overflowActions(spec)...), nil
}

func (p routingPlanner) plan(ctx context.Context, rspec domain.RoutingSpec) ([]reconcile.Action, error) {
	rendered, err := routing.Render(rspec)
	if err != nil {
		return nil, err
	}
	kernel, kernelErr := p.readKernel(ctx)
	steps := routing.PolicySteps(rendered)
	if len(steps) == 0 {
		return p.planDirect(kernel, kernelErr)
	}

	// Gate the routing commands on a state file describing the desired intent.
	// The kernel keeps applied rules until reboot, so re-running `ip rule add` /
	// `conntrack -D` every pass is both wasteful and wrong: conntrack must be
	// flushed on route CHANGE, not on a timer. The state file lives on tmpfs
	// (/run), so a reboot clears it alongside the kernel rules and the next pass
	// re-applies from scratch.
	script := routing.Script(steps)
	prev, _ := os.ReadFile(p.statePath) // absent on a first apply: "" takes the full set
	file, err := reconcile.FileAction(p.statePath, []byte(script), 0o644, nil)
	if err != nil {
		return nil, err
	}
	// An unreadable kernel holds nothing as far as Pending can tell, so a changed
	// intent is then applied in full.
	pending := routing.Pending(steps, kernel.rules, kernel.routes)
	switch {
	case file.Changes():
		return append([]reconcile.Action{file}, changeActions(string(prev), script, pending)...), nil
	case kernelErr != nil:
		// Not a reason to rewrite rules that are most likely fine: each rewrite opens
		// the uplink to clients for a moment.
		return nil, fmt.Errorf("cannot compare policy routing with the kernel: %w", kernelErr)
	case !routing.KernelReflects(rspec, kernel.rules, kernel.routes):
		// Intent unchanged but the live kernel no longer reflects it — someone
		// flushed or edited `ip rule`/`ip route` by hand, or the pass that wrote the
		// file stopped half-way. Apply what is missing (ADR-0015 live-kernel
		// drift repair). Against an empty script every direct rule in it is a change.
		return append([]reconcile.Action{file}, changeActions("", routing.Script(pending), pending)...), nil
	}
	return append([]reconcile.Action{file}, strayActions(routing.StrayRules(rspec, kernel.rules))...), nil
}

// changeActions applies pending, the steps of the script next the kernel does not
// satisfy yet, and clears what the script prev left behind.
func changeActions(prev, next string, pending []routing.Step) []reconcile.Action {
	if routing.OnlyDirectRulesDiffer(prev, next) {
		// Only `to <cidr> lookup main` rules came or went — another master's
		// address, say. Flushing all of conntrack for that would stall every
		// long-lived flow on the exit over a change that touches almost none of them.
		pending = routing.WithoutConntrackFlush(pending)
	}
	actions := routingExecActions(pending)
	// A rule at a priority the new intent no longer uses is replaced by nothing and
	// would outlive the change. Deleted AFTER the rules are re-added: a shortened
	// list shifts its later CIDRs down, and deleting the old tail first would
	// leave one of them with no rule until its new priority is written.
	for _, pref := range routing.RulePrefsDropped(prev, next) {
		actions = append(actions, routingExecActions([]routing.Step{routing.DeleteRuleStep(pref)})...)
	}
	if len(routing.WithoutConntrackFlush(pending)) != len(pending) {
		return actions // every flow is forgotten already
	}
	// The flows TO a direct destination that came or went did change path, and a
	// forwarded client flow keeps the source NAT of the path it used to take: forget
	// those, once the rules are in, and nothing else.
	for _, cidr := range routing.DirectCIDRsChanged(prev, next) {
		actions = append(actions, forgetFlowsTo(cidr))
	}
	return actions
}

// strayActions removes rules of ours the intent does not name. The delete at the
// change is one-shot, so one that pass left behind would otherwise stay until reboot,
// keeping client traffic to its destination off the egress, or traffic that is direct
// now on it.
func strayActions(strays []routing.StrayRule) []reconcile.Action {
	if len(strays) == 0 {
		return []reconcile.Action{reconcile.NoChangeAction("policy routing", "intent unchanged; kernel reflects it")}
	}
	var actions []reconcile.Action
	for _, r := range strays {
		actions = append(actions, routingExecActions([]routing.Step{routing.DeleteRuleStep(r.Pref)})...)
		if r.To != "" {
			actions = append(actions, forgetFlowsTo(r.To))
		}
	}
	return actions
}

// forgetFlowsTo is best-effort like the global flush: `conntrack -D` exits non-zero
// when it matched no flow, which is the ordinary case for a new destination.
func forgetFlowsTo(cidr string) reconcile.Action {
	return reconcile.BestEffortExecAction("forget flows to "+cidr+": its route changed", "conntrack", "-D", "-d", cidr)
}

// planDirect plans an exit whose egress is direct. It runs no policy routing, but the
// kernel may still hold WARP's, and rendering nothing is not the same as undoing
// something: with the rules left in place every client packet goes on into the tunnel
// the failover (ADR-0017) has just declared dead — warpPlanner keeps wgcf up on
// purpose — or into the floor.
//
// The state file says when the intent changed; whether anything is left is asked of
// the kernel, on every pass. Every teardown step is best-effort, so a pass in which
// they failed, or never ran, reports nothing by itself.
func (p routingPlanner) planDirect(kernel kernelRouting, kernelErr error) ([]reconcile.Action, error) {
	file, err := reconcile.FileAction(p.statePath, []byte(directEgressMarker), 0o644, nil)
	if err != nil {
		return nil, err
	}
	// Unreadable ⇒ nothing left: a delete is never issued on a guess.
	left := kernelErr == nil && routing.EgressLeftovers(kernel.rules, kernel.routes)
	if !file.Changes() && !left {
		return []reconcile.Action{file, reconcile.NoChangeAction("policy routing", "direct egress, no policy routing")}, nil
	}
	return append([]reconcile.Action{file}, routingExecActions(routing.TeardownActions())...), nil
}

// egressRoutePlanner puts the route through wgcf over the floor. While wgcf is missing
// it fails, on every pass: the clients are held by the floor, and the failure is what
// moves the exit to its fallback (WARPFailure).
type egressRoutePlanner struct{}

const egressRouteComponent = "warp route (wgcf)"

func (egressRoutePlanner) Component() string { return egressRouteComponent }

func (egressRoutePlanner) Plan(ctx context.Context, spec domain.NodeSpec) ([]reconcile.Action, error) {
	rspec := routingIntent(spec)
	rendered, err := routing.Render(rspec)
	if err != nil {
		return nil, err
	}
	steps := routing.EgressRouteSteps(rendered)
	if len(steps) == 0 {
		return nil, nil // nothing is sent to the egress table
	}
	// Every step is idempotent and drops nothing, so an unreadable kernel is no reason
	// not to run them.
	if kernel, err := readKernelRouting(ctx); err == nil && routing.EgressRouteReflects(rspec, kernel.routes) {
		return []reconcile.Action{reconcile.NoChangeAction("warp route", "the egress table leads into wgcf")}, nil
	}
	return routingExecActions(steps), nil
}

// WARPFailure returns why WARP did not converge in a pass, nil when it did. Only the
// components WARP cannot carry clients without count: the interface and the route into
// it. The endpoint fallback and the MTU probe only tune a tunnel that may be working.
func WARPFailure(report reconcile.Report) error {
	for _, plan := range report.Plans {
		if plan.Err != nil && (plan.Component == warpComponent || plan.Component == egressRouteComponent) {
			return plan.Err
		}
	}
	return nil
}

// routingExecActions wraps routing steps as reconcile exec actions, honoring the
// best-effort flag (e.g. `ip rule del` of a rule that is not there yet).
func routingExecActions(steps []routing.Step) []reconcile.Action {
	out := make([]reconcile.Action, 0, len(steps))
	for _, s := range steps {
		if s.BestEffort {
			out = append(out, reconcile.BestEffortExecAction(s.Summary, s.Argv...))
		} else {
			out = append(out, reconcile.ExecAction(s.Summary, s.Argv...))
		}
	}
	return out
}
