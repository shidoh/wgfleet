package routing

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/shidoh/wgfleet/internal/domain"
)

// This file compares the routing intent with the kernel, given the raw output of
// `ip rule list` and `ip route show table <EgressTable>`. Everything in it is pure:
// the exec that captures the two outputs lives in the agent.

// selector is what one ip rule matches and where it sends it.
type selector struct {
	from, to, fwmark, table string
}

// parseSelector reads the `key value` pairs of a rule, in the form `ip rule add` takes
// and in the one `ip rule list` prints. ok is false for a rule with anything else in
// it: such a rule is never one of ours.
func parseSelector(fields []string) (sel selector, ok bool) {
	if len(fields)%2 != 0 {
		return selector{}, false
	}
	for i := 0; i < len(fields); i += 2 {
		value := fields[i+1]
		switch fields[i] {
		case "from":
			sel.from = canonicalCIDR(value)
		case "to":
			sel.to = canonicalCIDR(value)
		case "fwmark":
			sel.fwmark = value
		case "lookup":
			sel.table = value
		case "pref":
		default:
			return selector{}, false
		}
	}
	return sel, true
}

// canonicalCIDR writes a prefix one way, whichever way it was given: the kernel prints
// a /32 as a bare address. "all" is no restriction.
func canonicalCIDR(s string) string {
	if s == "all" {
		return ""
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(addr, addr.BitLen()).String()
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().String()
	}
	return s
}

// kernelRules is the rules in `ip rule list` output by priority. A rule that is not of
// a shape we write is kept as the zero selector, which matches nothing we render.
func kernelRules(ruleList string) map[int][]selector {
	out := make(map[int][]selector)
	for _, line := range strings.Split(ruleList, "\n") {
		field, rest, found := strings.Cut(strings.TrimSpace(line), ":")
		if !found {
			continue
		}
		pref, err := strconv.Atoi(field)
		if err != nil {
			continue
		}
		sel, _ := parseSelector(strings.Fields(rest))
		out[pref] = append(out[pref], sel)
	}
	return out
}

// ruleOf returns the rule a step installs, and at which priority.
func ruleOf(s Step) (pref int, sel selector, ok bool) {
	if len(s.Argv) < 3 || s.Argv[0] != "ip" || s.Argv[1] != "rule" || s.Argv[2] != "add" {
		return 0, selector{}, false
	}
	sel, ok = parseSelector(s.Argv[3:])
	if !ok {
		return 0, selector{}, false
	}
	pref, err := strconv.Atoi(s.Argv[len(s.Argv)-1])
	return pref, sel, err == nil
}

// holdsRule reports whether the kernel has exactly this rule at its priority, alone.
func holdsRule(kernel map[int][]selector, pref int, sel selector) bool {
	return len(kernel[pref]) == 1 && kernel[pref][0] == sel
}

func hasFloor(egressRoutes string) bool {
	return hasRoute(egressRoutes, "blackhole", "default", "metric", floorMetric)
}

// hasRoute reports whether some line of `ip route show` starts with these fields.
func hasRoute(routes string, want ...string) bool {
	for _, line := range strings.Split(routes, "\n") {
		f := strings.Fields(line)
		if len(f) >= len(want) && strings.Join(f[:len(want)], " ") == strings.Join(want, " ") {
			return true
		}
	}
	return false
}

// KernelReflects reports whether the live kernel holds the rules spec asks for and the
// floor under them. A direct-egress spec asks for nothing. It says nothing about the
// route through the egress interface: that one comes and goes with the interface
// (EgressRouteReflects). When it returns false the planner applies what is Pending —
// this catches drift the state-file gate cannot (the file still matches the intent
// while someone flushed or edited the kernel by hand, or while the pass that wrote it
// stopped half-way).
func KernelReflects(spec domain.RoutingSpec, ruleList, egressRoutes string) bool {
	steps, err := Render(spec)
	if err != nil {
		return false
	}
	if usesEgressTable(spec) && !hasFloor(egressRoutes) {
		return false
	}
	kernel := kernelRules(ruleList)
	for _, s := range steps {
		if pref, sel, ok := ruleOf(s); ok && !holdsRule(kernel, pref, sel) {
			return false
		}
	}
	return true
}

// EgressRouteReflects reports whether the egress table sends traffic through spec's
// egress interface. A spec that sends nothing to the table has nothing to verify.
func EgressRouteReflects(spec domain.RoutingSpec, egressRoutes string) bool {
	return !usesEgressTable(spec) || hasRoute(egressRoutes, "default", "dev", spec.EgressInterface)
}

// EgressLeftovers reports whether the kernel still sends traffic to the egress table,
// or still holds its floor, on a node whose egress is direct. Only what Render
// installs counts: the table number is also wg-quick's default, and a tunnel of the
// operator's own there is not ours to remove.
func EgressLeftovers(ruleList, egressRoutes string) bool {
	kernel := kernelRules(ruleList)
	for _, pref := range []int{prefEgress, prefLifeline, prefRealityEgress} {
		for _, sel := range kernel[pref] {
			if sel.table == strconv.Itoa(EgressTable) {
				return true
			}
		}
	}
	return hasFloor(egressRoutes)
}

// Pending is steps without the ones the kernel already satisfies.
//
// A rule is replaced by deleting it and adding it again, and between the two its
// traffic follows the main table: for the client rule that is the uplink. So a rule
// that is already right is left alone. And with it the conntrack flush, which stalls
// every flow on the node: it is for flows that remember another path, and only a rule
// that changed (direct-CIDR rules aside, see DirectCIDRsChanged) or a table that had
// no default at all gave them one.
func Pending(steps []Step, ruleList, egressRoutes string) []Step {
	kernel := kernelRules(ruleList)
	rerouted := !strings.Contains(egressRoutes, "default")
	kept := make([]Step, 0, len(steps))
	for _, s := range steps {
		pref, sel, isRule := ruleOf(s)
		switch {
		case isRule && holdsRule(kernel, pref, sel):
			kept = kept[:len(kept)-1] // and the delete ipRuleReplace put before it
			continue
		case isRule && !isDirectRule(strings.Join(s.Argv, " ")):
			rerouted = true
		}
		kept = append(kept, s)
	}
	if rerouted {
		return kept
	}
	return WithoutConntrackFlush(kept)
}
