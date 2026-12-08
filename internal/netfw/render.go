// Package netfw renders nftables rulesets from the desired FirewallSpec. On MVP
// we render a .nft script and apply it atomically with `nft -f`: the rendered text is easy to review in dry-run and mirrors what
// we wrote by hand. Native netlink is a later milestone.
package netfw

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/shidoh/wgfleet/internal/domain"
)

// Well-known ports kept open on every managed node's input chain.
const (
	sshPort      = 22
	ZeroTierPort = 9993 // ZeroTier control/data (UDP)
)

// mgmtOverlayIface is the nft iifname glob matching the management-overlay
// interfaces (ZeroTier's ztXXXXXXXX). Inbound on the overlay is accepted wholesale:
// it is the trust boundary for all management — admin UI, metrics, controller gRPC,
// fleet-internal DNS — and the operator reaches nodes over it.
// Accepting the interface is a fail-safe so a missing mgmt entry in the whitelist
// can never lock management out (the failure mode that left a rebooted node
// unreachable until ZeroTier re-converged). If the mgmt overlay is ever abstracted
// off ZeroTier (open question #5), change it here.
const mgmtOverlayIface = "zt*"

// MgmtOverlayIptablesIface is mgmtOverlayIface spelled for iptables, whose
// interface wildcard is "+" rather than nft's "*". Change the two together.
const MgmtOverlayIptablesIface = "zt+"

// baselineTable is the bootstrap firewall table name (provisioner/templates.go).
// The exit firewall deletes it on apply, superseding it without a global flush.
const baselineTable = "wgfleet_baseline"

// ExitTable is the per-node input-firewall nft table name. Both roles reuse it
// (a node is exactly one role, so there is no collision): the exit's full ruleset
// and the master's input filter both render into `inet wgfleet`. The master's NAT
// lives in a separate table (MasterNATTable, family ip). Exported so the agent can
// probe the live kernel for it (live-kernel reload gate) using the exact name the
// renderer emits.
const ExitTable = "wgfleet"

// RenderInput is the context needed to render a node's firewall.
type RenderInput struct {
	Firewall domain.FirewallSpec
	Role     domain.Role
	// WGReplyMark, when non-zero, renders an nft mangle rule that marks this node's
	// WG-server reply/handshake packets (source port = Firewall.WGPort) with the
	// mark, so the routing `ip rule fwmark <mark> lookup main` keeps them OFF the
	// egress (WARP) interface (otherwise clients/the master see a
	// Cloudflare source and drop the peer). Set only on egress-routed nodes; the
	// value must equal routing.EffectiveFwMark for the same spec.
	WGReplyMark int
	// ClientCIDR is the exit's WG client pool. When set (exit role), a nat
	// postrouting chain MASQUERADEs client-sourced traffic on egress so packets
	// leaving WARP/wgcf carry the egress interface's address — without it client
	// packets exit with a private source (the master's tunnel IP) and Cloudflare
	// drops them / cannot route the reply back ("empty reply from server").
	ClientCIDR string
	// WGInterface is the exit's WG interface (e.g. "awg0"); the MASQUERADE excludes
	// it (`oifname != <wg>`) so only client→egress traffic is SNAT'd, never replies
	// looping back to clients.
	WGInterface string
	// LifelineCIDR is the exit's lifeline client pool (domain.LifelineSpec) — the
	// reserve client-facing AmneziaWG interface's pool, kept warm so the fleet
	// survives the master being blocked (product.md boundary 3). It gets exactly
	// the same treatment as ClientCIDR — its UDP port accepted on input, its own
	// MASQUERADE + egress leak guard — rendered ALONGSIDE the primary pool's rules,
	// never instead of them: an exit can carry both a normal client pool and a
	// lifeline pool at once. Empty ⇒ this exit carries no lifeline (the default).
	LifelineCIDR string
	// LifelineInterface is the exit's lifeline interface, mirroring WGInterface's
	// role for the primary pool. Empty defaults to domain.LifelineInterface
	// ("awgl0") — the constant every LifelineSpec renders under, so leaving this
	// unset is equivalent to naming it explicitly.
	LifelineInterface string
	// LifelineDNSPort / LifelineDoTPort, when > 0 and paired with LifelineCIDR, open
	// the exit's OWN resolver to the reserve client pool — plain DNS (UDP+TCP) and
	// DNS-over-TLS (TCP) respectively — scoped to the lifeline interface. They are
	// the exit-side twin of the master's ClientDNSPort and exist for the same
	// reason: with no explicit `lifeline.dns` the controller hands reserve clients
	// the lifeline GATEWAY as their nameserver, blocky binds that address, and the
	// query therefore lands on this node's INPUT hook, where the drop policy eats it
	// — a reserve interface that comes up, handshakes, and resolves nothing. The DoT
	// port is not optional politeness: clients have been observed dialing :853
	// regardless of the bare-IP nameserver they were handed (see NetnsHostIface
	// above). 0 ⇒ that protocol stays closed, which is what an exit running no
	// resolver at all must render.
	LifelineDNSPort int
	LifelineDoTPort int
	// EgressInterface is the WARP/wgcf interface. When set, an MSS clamp is rendered
	// in the forward chain so TLS through the double encapsulation (client→master→
	// exit→WARP) does not stall when PMTU discovery is blocked (the classic
	// `clamp-mss-to-pmtu` remedy).
	EgressInterface string
	// UplinkAddr is the address the master's outbound traffic leaves with (master
	// role; IPv4 only). When set, the master counts the TCP handshakes on it — see
	// renderUplinkCounters. Zero ⇒ no counters.
	UplinkAddr netip.Addr
	// OverlayMSS, when > 0, renders a postrouting MSS clamp on the management overlay
	// interface (`zt*`), in BOTH directions: every TCP SYN crossing ZeroTier — leaving
	// over it or arriving on it and forwarded onward — has its MSS capped to this
	// fixed value. It is insurance for the control plane (the agent↔controller
	// mTLS channel rides the overlay): if the ZeroTier MTU is left/reset at its 2800
	// default while the underlay path is smaller, large TLS-handshake records (the
	// server certificate) get black-holed and `register` fails with a handshake
	// deadline — exactly the failure we hit. A FIXED clamp (not `rt mtu`, which would
	// read the wrong 2800 interface MTU) keeps the channel working regardless. The
	// clamp only lowers an MSS, so it is a no-op when the overlay MTU is already
	// correct. Agent-local (not from the wire) so it cannot depend on the very
	// channel it protects.
	//
	// It is equally the clamp for TRANSIT into the overlay — a client reaching a host
	// that sits behind a ZeroTier member. Neither end knows about the 1280-byte
	// middle (the client sees its own tunnel leg, the far host its Ethernet), and the
	// node forwarding between them is the only place that does, so the clamp has to
	// live here rather than come from the ZeroTier controller, which pushes MTU only.
	OverlayMSS int
	// RedirMark identifies the master's client→mihomo redirect for the input chain.
	// On the master, client TCP is DNAT'd in prerouting to the mihomo redir port at
	// the master's OWN address (BindAddress) ⇒ after DNAT the packet routes to the
	// INPUT hook, not FORWARD. With the drop-policy input chain (ADR-0020) the
	// redirected SYN matches no accept rule and is dropped — clients then get pings
	// and DNS (ICMP/forwarded) but no web (every TCP black-holes before mihomo even
	// sees it). When RedirPort > 0 (master role) an accept for
	// `iifname <RedirInterface> tcp dport <RedirPort>` lets the redirect through.
	RedirPort int
	// RedirInterface is the client-facing WG interface whose DNAT'd TCP must reach
	// the local mihomo redir port (master role; defaults to "wg0"). Scoping the
	// accept to this interface keeps clients off the master's other local services
	// (Clash API, admin UIs) — only the redirect port is opened, only from clients.
	RedirInterface string
	// ClientAdminPorts are TCP ports (master role) the client pool is allowed to
	// reach on the master's own address: the admin UIs (controller Web UI, mihomo
	// dashboard) that bind the mgmt overlay only. Each renders an accept scoped to
	// the client interface (RedirInterface, default "wg0"), opt-in per master. Empty
	// ⇒ the strict default where only the mgmt overlay reaches admin services.
	ClientAdminPorts []int
	// ClientDNSPort, when > 0 (master role), opens the client-facing resolver port
	// (blocky on the master, ADR-0024) to the client pool — UDP and TCP — scoped to
	// the client interface (RedirInterface, default "wg0"). The master-tier blocky
	// binds the client-pool gateway, so a client's DNS query lands on the master's
	// INPUT hook; without this accept the drop policy swallows it (clients get web
	// but no DNS). 0 ⇒ clients use some other resolver (the pre-ADR-0024 default
	// where clients pointed at the exit blockys directly).
	ClientDNSPort int
	// NetnsHostIface is the host end of the veth to mihomo's network namespace, set
	// only once client interception has moved there. Traffic from the namespace to
	// this host — the fleet resolver, the local services mihomo depends on — arrives
	// on it, and a drop-policy input chain with nothing accepting it silently
	// isolates the namespace. That also broke the readiness gate itself: `nsenter
	// --net` changes only the network namespace, so `getent` inside still reads the
	// HOST's resolv.conf, sends the query to the gateway, and had it dropped here.
	NetnsHostIface string
	// PortalSocks is the reality portal's SOCKS inbound on the host end of the
	// namespace link (ADR-0038). Set ⇒ mihomo in its namespace may reach exactly
	// that address and port, TCP and UDP. Zero ⇒ no rule.
	PortalSocks netip.AddrPort
	// PortalUDPRelay is the port range xray picks a SOCKS UDP relay port from —
	// the host's ephemeral range: xray answers each ASSOCIATE with a fresh port,
	// not the SOCKS port. Zero ⇒ Linux's default 32768-60999.
	PortalUDPRelay [2]uint16
	// TProxyMark, when > 0 (master role), makes the input chain accept packets the
	// TPROXY chain marked. It has to key on the MARK and not on a port: tproxy hands
	// the datagram to a transparent socket without rewriting it, so it reaches INPUT
	// still addressed to whatever the client asked for. An accept on the tproxy port
	// would match nothing and the drop policy would eat every intercepted datagram —
	// pings and DNS fine, all other client UDP silently gone (the shape).
	TProxyMark int
	// ClampMSS, when > 0 (exit role), clamps forwarded TCP SYN/SYN-ACK MSS in BOTH
	// directions to this value. Client traffic crosses the master↔exit tunnel
	// (WGServer.MTU, e.g. 1360) AND the egress (WARP). The egress leg alone is NOT
	// the binding hop: clamping only there (the old `oifname <egress> rt mtu` rule)
	// let the server advertise an MSS sized for the looser egress, so its response
	// segments black-holed on the RETURN through the tighter master↔exit tunnel —
	// the classic "connects but empty reply / timeouts" PMTU blackhole
	// (a fixed clamp of 1320 cures it). A fixed value
	// (= min(tunnel, egress) − 40) bounds both directions; `rt mtu` cannot, since it only sees the
	// immediate egress interface, not the tighter return hop.
	ClampMSS int
	// ClientMSS, when > 0 (master role), clamps TCP MSS on traffic leaving toward the
	// client interface (RedirInterface, default "wg0") to this fixed value. The master
	// is the only node that sees ALL client traffic AND knows the true client MTU (the
	// minimum across every hop — client↔master, master↔exit, exit→WARP — i.e.
	// spec.WGServer.MTU). The exit's ClampMSS only bounds the exit/WARP hops, so it can
	// advertise an MSS sized for the looser 1360 master↔exit tunnel that then
	// black-holes on the tighter 1320 client hop; and master-LOCAL traffic (SSH to the
	// master host, the mgmt-bound admin UIs) is forwarded by nothing and so is clamped
	// nowhere. Without this, large server→client segments (SSH KEX, dashboard HTML, any
	// sustained download) black-hole while pings/DNS/short requests survive — the
	// "connects but hangs / can't SSH to the master / throughput stalls" symptom.
	// A postrouting clamp catches both forwarded and locally
	// originated SYN/SYN-ACK toward the client; it only lowers an MSS, so it is a no-op
	// when nothing exceeds it. Value = spec.WGServer.MTU − 40.
	ClientMSS int
	// ASBlacklistV4 / ASBlacklistV6 are scanner-ASN prefixes to drop, sourced from
	// the daily-refreshed feed cache (internal/asnfeed). They populate the
	// as_blacklist / as_blacklist_v6 sets only when the feed is in use
	// (Firewall.ASBlacklist or Firewall.ASBlacklistObserve).
	// Every element is re-validated and re-emitted from its parsed form here (never
	// trusted verbatim), so a corrupt/hostile cache cannot inject nft syntax into a
	// ruleset applied as root. Empty leaves the set(s) empty — fail-open, so a
	// not-yet-fetched feed never blocks the WG port.
	ASBlacklistV4 []string
	ASBlacklistV6 []string
}

// canonicalSetElems re-parses prefixes, keeps only the requested family, masks to
// canonical form, de-duplicates and sorts. Invalid or wrong-family entries are
// dropped silently (the feed parser already validated them; this is defense in
// depth before `nft -f` runs as root). Mirrors canonicalPrefix's re-emit guard.
func canonicalSetElems(prefixes []string, wantV4 bool) []string {
	if len(prefixes) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(prefixes))
	out := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		pre, err := netip.ParsePrefix(strings.TrimSpace(p))
		if err != nil || pre.Addr().Is4() != wantV4 {
			continue
		}
		c := pre.Masked().String()
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	return out
}

// RenderRuleset renders an nftables script for in. The input chain defaults to
// drop: only established/related, loopback, the management overlay (ZeroTier
// interface, fail-safe), the whitelist, SSH, the ZeroTier transport port and the
// WG port are accepted. AS-blacklist sets (v4 + v6) are declared and dropped early
// (before the WG/SSH accepts, so scanners never see those ports) when enabled;
// their elements come from the daily-refreshed scanner feed cache (ASBlacklistV4/
// V6), re-validated here. Empty sets are fail-open, so a not-yet-fetched feed
// never blocks legitimate traffic.
// mssClampExpr renders the nft match+statement that clamps the TCP MSS of SYN /
// SYN-ACK packets DOWN to mss. The `tcp option maxseg size > mss` guard is ESSENTIAL:
// nft's `tcp option maxseg size set` is UNCONDITIONAL (unlike iptables
// --clamp-mss-to-pmtu), so without the guard it RAISES a peer's already-smaller MSS
// up to mss. That black-holes large segments whenever the real path is tighter than
// mss — seen when the client MTU was lowered to 1280 (advertising
// MSS ~1240) and the clamp set it back to 1280/1320, so TLS certs and downloads died
// while ping/DNS survived. With the guard the rule only ever lowers — a true clamp.
func mssClampExpr(mss int) string {
	return fmt.Sprintf("tcp flags syn / syn,rst tcp option maxseg size > %d tcp option maxseg size set %d", mss, mss)
}

// normalizePorts drops out-of-range entries, dedupes and sorts a port list so the
// rendered ruleset is byte-stable regardless of manifest order. Stability matters:
// the firewall planner re-applies whenever the rendered file changes, so an
// order-dependent render would reload nftables on every reconcile pass forever.
func normalizePorts(ports []int) []int {
	if len(ports) == 0 {
		return nil
	}
	seen := make(map[int]struct{}, len(ports))
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if p <= 0 || p > 65535 {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// lifelineIfaceName resolves the interface the lifeline rules are scoped to: the
// caller's name, else the constant every LifelineSpec renders under. One helper
// so the input accepts and the postrouting pair can never disagree about which
// interface they are talking about.
func lifelineIfaceName(in RenderInput) string {
	if in.LifelineInterface != "" {
		return in.LifelineInterface
	}
	return domain.LifelineInterface
}

func RenderRuleset(in RenderInput) (string, error) {
	if in.Firewall.WGPort <= 0 || in.Firewall.WGPort > 65535 {
		return "", fmt.Errorf("netfw render: invalid WG port %d", in.Firewall.WGPort)
	}
	// A lifeline pool and its listener port must arrive together — a listener with
	// no hole opened for it is unreachable, and a hole opened for no listener is a
	// silent extra exposure. Either half missing is a manifest inconsistency and
	// must fail the render rather than render one half of the pair silently.
	if in.LifelineCIDR != "" && in.Firewall.LifelinePort <= 0 {
		return "", fmt.Errorf("netfw render: LifelineCIDR %q set without Firewall.LifelinePort (a listener with no hole)", in.LifelineCIDR)
	}
	if in.Firewall.LifelinePort > 0 && in.LifelineCIDR == "" {
		return "", fmt.Errorf("netfw render: Firewall.LifelinePort %d set without LifelineCIDR (a hole with no listener)", in.Firewall.LifelinePort)
	}
	v4Whitelist, err := splitWhitelist(in.Firewall.Whitelist)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString("#!/usr/sbin/nft -f\n")
	b.WriteString("# Rendered by wgfleet — do not edit by hand.\n")
	// Supersede the bootstrap baseline (its allow-set is a subset of this firewall)
	// and atomically replace our own table — WITHOUT `flush ruleset`, which would
	// also wipe unrelated tables (e.g. the master NAT on a co-located node, or this
	// table on a re-provision that re-applies the baseline). `table X` ensures the
	// table exists so the following `delete` never fails; the whole script is one
	// atomic nft transaction, so there is no window with no firewall.
	fmt.Fprintf(&b, "table inet %s\n", baselineTable)
	fmt.Fprintf(&b, "delete table inet %s\n", baselineTable)
	fmt.Fprintf(&b, "table inet %s\n", ExitTable)
	fmt.Fprintf(&b, "delete table inet %s\n\n", ExitTable)
	fmt.Fprintf(&b, "table inet %s {\n", ExitTable)

	if in.Firewall.ASBlacklistActive() {
		// One counter for both families, read by internal/metrics as
		// wgfleet_fw_as_blacklist_hits_total. In observe mode it is the whole point;
		// in enforce mode it says how much the drop is doing.
		fmt.Fprintf(&b, "\tcounter %s {\n\t}\n\n", ASBlacklistHitsCounter)
		// auto-merge is ESSENTIAL: the scanner feeds contain overlapping prefixes
		// (e.g. a /22 and a /23 inside it, or 2a00:1148::/29 and ::/32), and an
		// `interval` set rejects overlaps with "conflicting intervals specified",
		// failing the whole `nft -f`. auto-merge folds overlapping/adjacent ranges at
		// load instead of erroring — exactly what an externally-sourced list needs.
		v4 := canonicalSetElems(in.ASBlacklistV4, true)
		b.WriteString("\tset as_blacklist {\n")
		b.WriteString("\t\ttype ipv4_addr\n")
		b.WriteString("\t\tflags interval\n")
		b.WriteString("\t\tauto-merge\n")
		if len(v4) > 0 {
			fmt.Fprintf(&b, "\t\telements = { %s }\n", strings.Join(v4, ", "))
		} else {
			b.WriteString("\t\t# empty: scanner feed not yet fetched (fail-open)\n")
		}
		b.WriteString("\t}\n\n")

		v6 := canonicalSetElems(in.ASBlacklistV6, false)
		b.WriteString("\tset as_blacklist_v6 {\n")
		b.WriteString("\t\ttype ipv6_addr\n")
		b.WriteString("\t\tflags interval\n")
		b.WriteString("\t\tauto-merge\n")
		if len(v6) > 0 {
			fmt.Fprintf(&b, "\t\telements = { %s }\n", strings.Join(v6, ", "))
		} else {
			b.WriteString("\t\t# empty: scanner feed not yet fetched (fail-open)\n")
		}
		b.WriteString("\t}\n\n")
	}

	b.WriteString("\tset whitelist {\n")
	b.WriteString("\t\ttype ipv4_addr\n")
	b.WriteString("\t\tflags interval\n")
	if len(v4Whitelist) > 0 {
		fmt.Fprintf(&b, "\t\telements = { %s }\n", strings.Join(v4Whitelist, ", "))
	}
	b.WriteString("\t}\n\n")

	b.WriteString("\tchain input {\n")
	b.WriteString("\t\ttype filter hook input priority 0; policy drop;\n")
	b.WriteString("\t\tct state established,related accept\n")
	b.WriteString("\t\tct state invalid drop\n")
	b.WriteString("\t\tiif \"lo\" accept\n")
	// Trust the management overlay wholesale (fail-safe; see mgmtOverlayIface).
	fmt.Fprintf(&b, "\t\tiifname %q accept\n", mgmtOverlayIface)
	// And the veth to mihomo's namespace — but only for what mihomo needs from this
	// host, which is the resolver. blocky answers on plain DNS (:53) AND DNS-over-TLS
	// (:853, TCP), and both must be admitted: a packet capture on a master
	// showed EVERY REALITY client's DNS arriving on :853 and none on :53. The DoT is
	// the client app's own doing (v2rayTun / Clash dial DoT regardless of a bare-IP
	// nameserver) — not our VLESS/Clash config, which merely names the address — so
	// mihomo proxies the client's :853 connection here DIRECT. Admitting only :53
	// silently black-holes those clients while plain traffic still flows.
	//
	// It used to be a wholesale accept, on the argument that the far end is a
	// container this agent created on a /30 that exists nowhere else, so there is no
	// third party to keep out. The argument holds for the container and not for what
	// passes THROUGH it: the rule at pref 400 routes client traffic into that
	// namespace, and whatever it forwards back arrives here on this interface. A
	// wholesale accept therefore offered every client a path to the controller's API
	// and web panel and to ztnet — services whose own exposure was decided very
	// deliberately elsewhere. (Not to sshd: this ruleset accepts tcp/22 from
	// everywhere already, on its own argument. Measured on a test stand, which is how
	// the first draft of this comment turned out to be wrong about it.)
	//
	// Replies to connections this host opened INTO the namespace (the agent steering
	// mihomo's control API, the health probes) are not affected: they are matched by
	// the established/related rule above, before this one.
	if in.NetnsHostIface != "" {
		fmt.Fprintf(&b, "\t\tiifname %q udp dport 53 accept\n", in.NetnsHostIface)
		fmt.Fprintf(&b, "\t\tiifname %q tcp dport 53 accept\n", in.NetnsHostIface)
		fmt.Fprintf(&b, "\t\tiifname %q tcp dport 853 accept\n", in.NetnsHostIface)
		// mihomo dials the reality portal's SOCKS inbound for every exit that dials
		// this master (ADR-0038): TCP for streams, UDP for ASSOCIATE datagrams.
		if in.PortalSocks.IsValid() {
			relay := in.PortalUDPRelay
			if relay[0] == 0 || relay[1] < relay[0] {
				relay = [2]uint16{32768, 60999}
			}
			fmt.Fprintf(&b, "\t\tiifname %q ip daddr %s tcp dport %d accept\n",
				in.NetnsHostIface, in.PortalSocks.Addr(), in.PortalSocks.Port())
			fmt.Fprintf(&b, "\t\tiifname %q ip daddr %s udp dport { %d, %d-%d } accept\n",
				in.NetnsHostIface, in.PortalSocks.Addr(), in.PortalSocks.Port(), relay[0], relay[1])
		}
	}
	b.WriteString("\t\tip saddr @whitelist accept\n")
	// Whitelist accept precedes the blacklist drop, so an explicitly trusted source
	// (mgmt overlay, master IP) is never caught by a scanner feed.
	writeASBlacklistRules(&b, in.Firewall)
	fmt.Fprintf(&b, "\t\ttcp dport %d accept\n", sshPort)
	fmt.Fprintf(&b, "\t\tudp dport %d accept\n", ZeroTierPort)
	fmt.Fprintf(&b, "\t\tudp dport %d accept\n", in.Firewall.WGPort)
	// The lifeline's own listener port (see LifelineCIDR) — a second, independent
	// client-facing AWG interface, so it needs its own accept beside WGPort's.
	if in.Firewall.LifelinePort > 0 {
		fmt.Fprintf(&b, "\t\tudp dport %d accept\n", in.Firewall.LifelinePort)
	}
	// And the resolver those reserve clients were handed (see LifelineDNSPort).
	// Scoped to the lifeline interface exactly as the master scopes ClientDNSPort to
	// its client interface: this opens :53/:853 to the reserve pool and to nobody
	// else, so the exit's blocky stays off the public interface.
	if in.LifelineCIDR != "" {
		lifelineIface := lifelineIfaceName(in)
		if in.LifelineDNSPort > 0 {
			fmt.Fprintf(&b, "\t\tiifname %q udp dport %d accept\n", lifelineIface, in.LifelineDNSPort)
			fmt.Fprintf(&b, "\t\tiifname %q tcp dport %d accept\n", lifelineIface, in.LifelineDNSPort)
		}
		if in.LifelineDoTPort > 0 {
			fmt.Fprintf(&b, "\t\tiifname %q tcp dport %d accept\n", lifelineIface, in.LifelineDoTPort)
		}
	}
	// REALITY/XHTTP inbound (xray) listens on TCP, not UDP (ADR-0025). Open it so the
	// master can dial the reality transport; 0 ⇒ the exit does not run reality.
	if in.Firewall.RealityPort > 0 {
		fmt.Fprintf(&b, "\t\ttcp dport %d accept\n", in.Firewall.RealityPort)
	}
	// World-facing TCP services (FirewallSpec.PublicTCPPorts) — no iifname scope, so
	// these are reachable from any source the drop policy would otherwise block.
	// Role-agnostic by design: the same knob serves a master and an exit.
	for _, port := range normalizePorts(in.Firewall.PublicTCPPorts) {
		fmt.Fprintf(&b, "\t\ttcp dport %d accept\n", port)
	}
	// World-facing UDP services (FirewallSpec.PublicUDPPorts) — the UDP sibling of
	// the loop above, same rationale: no iifname scope, role-agnostic. Note this
	// deliberately does NOT cross-check WGPort or ZeroTierPort above: a duplicate
	// accept is harmless in nft, and special-casing would make the render depend on
	// which knob a port arrived through.
	for _, port := range normalizePorts(in.Firewall.PublicUDPPorts) {
		fmt.Fprintf(&b, "\t\tudp dport %d accept\n", port)
	}
	// Master only: let client TCP that prerouting DNAT'd to the local mihomo redir
	// port reach mihomo. After DNAT the destination is the master's own address, so
	// the packet hits this INPUT chain; without this accept the drop policy swallows
	// every redirected web connection while ICMP/DNS still work.
	if in.Role == domain.RoleMaster {
		redirIface := in.RedirInterface
		if redirIface == "" {
			redirIface = "wg0"
		}
		if in.RedirPort > 0 {
			fmt.Fprintf(&b, "\t\tiifname %q tcp dport %d accept\n", redirIface, in.RedirPort)
		}
		// Client UDP intercepted by TPROXY. See TProxyMark: the mark is the only thing
		// that still identifies these packets by the time they reach INPUT.
		//
		// Scoped to UDP arriving on the client interface, because an unscoped
		// `meta mark 0x2 accept` is a hole in a drop policy that anything able to set
		// that mark can walk through. The mark itself is now written only after a
		// successful tproxy (see master_nat.go), so the two halves agree: a packet
		// reaching INPUT with this mark was intercepted, on this interface, over UDP.
		if in.TProxyMark > 0 {
			fmt.Fprintf(&b, "\t\tiifname %q meta l4proto udp meta mark %#x accept\n", redirIface, in.TProxyMark)
		}
		// Client-facing resolver (master-tier blocky, ADR-0024): clients query the
		// master gateway for DNS, which lands on INPUT. Open it UDP+TCP, scoped to the
		// client interface only.
		if in.ClientDNSPort > 0 {
			fmt.Fprintf(&b, "\t\tiifname %q udp dport %d accept\n", redirIface, in.ClientDNSPort)
			fmt.Fprintf(&b, "\t\tiifname %q tcp dport %d accept\n", redirIface, in.ClientDNSPort)
		}
		// Opt-in: expose admin UIs (controller Web UI, mihomo dashboard) bound to the
		// mgmt overlay to the client pool. Without these the drop policy swallows
		// client TCP to those ports (clients get pings/DNS/web but no dashboards). The
		// destination must also bypass the client→mihomo DNAT, which it does when the
		// mgmt address sits under the master's DirectCIDRs (e.g. 172.16.0.0/12).
		//
		// Once mihomo lives in its namespace, a VLESS client's connection to these
		// ports is dialled DIRECT from there and arrives on the veth, not on the
		// client interface — so the same opt-in is rendered for the veth, or the
		// portal is unreachable exactly when AWG is blocked and VLESS carries the
		// device.
		for _, port := range in.ClientAdminPorts {
			if port <= 0 || port > 65535 {
				continue
			}
			fmt.Fprintf(&b, "\t\tiifname %q tcp dport %d accept\n", redirIface, port)
			if in.NetnsHostIface != "" {
				fmt.Fprintf(&b, "\t\tiifname %q tcp dport %d accept\n", in.NetnsHostIface, port)
			}
		}
	}
	b.WriteString("\t\ticmp type echo-request accept\n")
	b.WriteString("\t\ticmpv6 type { echo-request, nd-neighbor-solicit, nd-router-advert, nd-neighbor-advert } accept\n")
	b.WriteString("\t}\n\n")

	b.WriteString("\tchain forward {\n")
	b.WriteString("\t\ttype filter hook forward priority 0; policy accept;\n")
	// Drop transit packets conntrack cannot tie to a tracked flow. netfilter applies
	// NAT per CONNECTION, not per packet: an INVALID packet has no conntrack entry, so
	// it also has no NAT binding and the masquerade below never runs on it. Forwarded
	// as-is, it leaves the egress carrying the master's PRIVATE tunnel source.
	//
	// That leak is not cosmetic. Traced end to end: a late FIN (its entry already
	// expired under heavy connection churn) escaped with the private tunnel source;
	// WARP then held a return path for that private address, so subsequent replies came
	// back addressed to it. Conntrack reads such a reply as a NEW connection whose reply
	// tuple collides with the still-live flow, and resolves the collision the only way
	// it can — by rewriting the SOURCE PORT. The master then receives server data on a
	// port it never dialed, has no matching connection, and resets it: long streams die
	// mid-response while short requests finish before the poison lands.
	//
	// The input chain has carried this rule from the start; forward did not, and an exit
	// is nothing BUT forwarding.
	b.WriteString("\t\tct state invalid drop\n")
	// MSS clamp for TLS/large transfers through the nested encapsulation
	// (client→master→exit→WARP). Clamp BOTH directions to a fixed size bounded by the
	// tightest tunnel along the client path — not just the egress (see ClampMSS).
	if in.ClampMSS > 0 {
		fmt.Fprintf(&b, "\t\t%s\n", mssClampExpr(in.ClampMSS))
	}
	b.WriteString("\t}\n\n")

	b.WriteString("\tchain output {\n")
	b.WriteString("\t\ttype filter hook output priority 0; policy accept;\n")
	b.WriteString("\t}\n")

	// Clear DSCP on what leaves our AmneziaWG ports (see renderAWGDSCPScrub).
	renderAWGDSCPScrub(&b, in)

	// Mark WG-server reply/handshake packets so source routing keeps them direct.
	// `type route hook output` re-runs the route lookup after the
	// mark is set, so the routing `ip rule fwmark` actually diverts them to the main
	// table instead of the egress (WARP) interface. Only emitted on egress-routed
	// nodes (WGReplyMark != 0).
	if in.WGReplyMark != 0 {
		b.WriteString("\n\tchain mangle_output {\n")
		b.WriteString("\t\ttype route hook output priority mangle; policy accept;\n")
		if in.Firewall.LifelinePort > 0 {
			// One rule, an anonymous set of both server ports: the lifeline is a second
			// independent AWG listener whose replies need the exact same fwmark
			// treatment as the primary WGPort's, for the exact same reason. A second standalone rule would work too, but this keeps the mangle
			// chain to one line per node regardless of how many listener ports it runs.
			fmt.Fprintf(&b, "\t\tmeta l4proto udp udp sport { %d, %d } meta mark set 0x%x\n",
				in.Firewall.WGPort, in.Firewall.LifelinePort, in.WGReplyMark)
		} else {
			fmt.Fprintf(&b, "\t\tmeta l4proto udp udp sport %d meta mark set 0x%x\n", in.Firewall.WGPort, in.WGReplyMark)
		}
		b.WriteString("\t}\n")
	}

	// Clamp TCP MSS on the management overlay (control-plane insurance, see
	// OverlayMSS). Postrouting catches locally-originated SYNs (the agent dialing the
	// controller) as well as any forwarded traffic. A FIXED size, not `rt mtu`: the
	// whole point is to survive a too-large ZeroTier interface MTU, so reading the
	// interface MTU would defeat it.
	//
	// BOTH directions across the overlay, for the same reason the client clamp is
	// two-sided (see ClientMSS). `oifname` bounds what the FAR host sends: it rewrites
	// the SYN heading into the overlay, so the host behind a ZeroTier member answers
	// with segments that fit. `iifname` bounds what the NEAR side sends: the far
	// host's SYN-ACK arrives over the overlay and leaves on another interface, where
	// the client-facing clamp would otherwise write the client-leg MSS (1320 on the
	// master) — and the client then pushes 1320-byte segments back into a 1280-byte
	// overlay. That asymmetry reads as a working link that stalls only on the first
	// full-size upload: pings fine, small requests fine, a POST or a push hangs.
	// ZeroTier itself cannot do this: the controller pushes interface MTU, which the
	// kernel applies to locally-originated flows only, never to what we forward.
	if in.OverlayMSS > 0 {
		b.WriteString("\n\tchain mgmt_overlay_mss {\n")
		b.WriteString("\t\ttype filter hook postrouting priority mangle; policy accept;\n")
		fmt.Fprintf(&b, "\t\toifname %q %s\n", mgmtOverlayIface, mssClampExpr(in.OverlayMSS))
		fmt.Fprintf(&b, "\t\tiifname %q %s\n", mgmtOverlayIface, mssClampExpr(in.OverlayMSS))
		b.WriteString("\t}\n")
	}

	// Clamp TCP MSS toward the client interface to the true client-path MTU (master
	// role; see ClientMSS). The master is the single choke point that sees every
	// client flow — to the internet via an exit, to the master's own services, and to
	// the mgmt overlay — and the only one that knows the tightest hop. Postrouting on
	// the client interface catches the master→client SYN-ACK for ALL of them
	// (locally-terminated and forwarded), so large segments never black-hole on the
	// tight client tunnel. Without it the exit's own clamp is too loose for the client
	// hop and master-local traffic is unclamped entirely.
	//
	// Clamp in BOTH directions across the client interface. Postrouting (oifname)
	// rewrites the master→client SYN-ACK MSS — bounding what the CLIENT sends — while
	// prerouting (iifname) rewrites the client→master SYN MSS, bounding what the MASTER
	// sends back. Both are needed: the reported black-hole is large MASTER→client
	// segments (download data, the SSH server's KEX, dashboard HTML), which are limited
	// by the MSS the CLIENT advertised in its SYN, so that incoming SYN must be clamped
	// too. A forward-hook clamp (as on the exit) would catch forwarded traffic but miss
	// master-LOCAL connections (sshd, the admin UIs) that terminate on the host and
	// never traverse FORWARD; prerouting+postrouting covers local and forwarded alike.
	if in.Role == domain.RoleMaster && in.ClientMSS > 0 {
		clientIface := in.RedirInterface
		if clientIface == "" {
			clientIface = "wg0"
		}
		b.WriteString("\n\tchain client_mss_in {\n")
		b.WriteString("\t\ttype filter hook prerouting priority mangle; policy accept;\n")
		fmt.Fprintf(&b, "\t\tiifname %q %s\n", clientIface, mssClampExpr(in.ClientMSS))
		b.WriteString("\t}\n")
		b.WriteString("\n\tchain client_mss_out {\n")
		b.WriteString("\t\ttype filter hook postrouting priority mangle; policy accept;\n")
		fmt.Fprintf(&b, "\t\toifname %q %s\n", clientIface, mssClampExpr(in.ClientMSS))
		b.WriteString("\t}\n")
	}

	if in.Role == domain.RoleMaster {
		renderUplinkCounters(&b, in)
	}

	// MASQUERADE client-sourced traffic on egress (exit role). The exit forwards
	// client traffic out WARP/wgcf (or, on a direct/failover exit, the uplink); the
	// packets arrive with the master's tunnel IP as source (a private address), so
	// without SNAT they leave with a private source and the upstream (Cloudflare for
	// WARP) drops them and cannot route the reply back — the symptom is a TCP that
	// connects but returns nothing. Scoped to the client pool and excluding the WG
	// interface so only client→egress is translated, never replies back to clients.
	if in.Role == domain.RoleExit && (in.ClientCIDR != "" || in.LifelineCIDR != "") {
		var postrouting, guard strings.Builder

		// renderPoolPair appends one pool's masquerade + leak-guard rule pair to the
		// two chain bodies being built. The lifeline pool (see LifelineCIDR) gets
		// EXACTLY this treatment a second time, scoped to its own interface, appended
		// AFTER the primary pool's rules — an exit can carry both pools live at once,
		// so neither rule set replaces the other.
		renderPoolPair := func(cidr, iface, label string) error {
			// Canonicalize the pool from its parsed form so a malformed or crafted CIDR
			// can never inject nft syntax into the rendered ruleset (it is run as root
			// via `nft -f`). Mirrors splitWhitelist's parse-and-re-emit.
			pool, err := canonicalPrefix(cidr)
			if err != nil {
				return fmt.Errorf("netfw render: invalid %s CIDR %q: %w", label, cidr, err)
			}
			fmt.Fprintf(&postrouting, "\t\tip saddr %s oifname != %q masquerade\n", pool, iface)

			// Enforce the invariant the masquerade above is supposed to guarantee:
			// nothing leaves this node for the outside world still carrying this pool's
			// source. This chain runs AFTER srcnat, so every packet NAT actually
			// translated no longer matches — a pool address surviving to here is by
			// definition one NAT never saw.
			//
			// Deliberately redundant with `ct state invalid drop` in forward. That rule
			// fixes the known cause; this one asserts the outcome, and so also covers
			// causes we have not met yet (a future rule ordering mistake, a conntrack
			// table exhaustion, a packet path that bypasses forward). The two mirror
			// each other exactly — same pool, same `oifname != <iface>` scope as the
			// masquerade — so a leak has to defeat both to reach the wire.
			//
			// Two exclusions keep the counter meaningful. Without them it counted the
			// node talking to itself and read as half a million caught leaks on a
			// healthy exit — every single event was a locally
			// generated ICMP unreachable on `lo` carrying the node's own ZeroTier path
			// probes. A number that alarming, and wrong, is worse than no number: it
			// sends the next reader chasing a leak that is not happening.
			//
			//   oifname != "lo"    — a packet on loopback is not leaving the box, so it
			//                        cannot be an egress leak by definition.
			//   ip saddr != <gw>   — the node's own address sits inside the pool.
			//                        Traffic from it is the node's, not a client's.
			guardSrc := ""
			if gw, err := gatewayAddr(pool); err == nil {
				guardSrc = fmt.Sprintf(" ip saddr != %s", gw)
			}
			fmt.Fprintf(&guard, "\t\tip saddr %s%s oifname != %q oifname != \"lo\" counter drop\n", pool, guardSrc, iface)
			return nil
		}

		if in.ClientCIDR != "" {
			wg := in.WGInterface
			if wg == "" {
				wg = "awg0"
			}
			if err := renderPoolPair(in.ClientCIDR, wg, "client"); err != nil {
				return "", err
			}
		}
		if in.LifelineCIDR != "" {
			if err := renderPoolPair(in.LifelineCIDR, lifelineIfaceName(in), "lifeline"); err != nil {
				return "", err
			}
		}

		b.WriteString("\n\tchain postrouting {\n")
		b.WriteString("\t\ttype nat hook postrouting priority srcnat; policy accept;\n")
		b.WriteString(postrouting.String())
		b.WriteString("\t}\n")

		b.WriteString("\n\tchain egress_leak_guard {\n")
		b.WriteString("\t\ttype filter hook postrouting priority srcnat + 10; policy accept;\n")
		b.WriteString(guard.String())
		b.WriteString("\t}\n")
	}

	b.WriteString("}\n")
	return b.String(), nil
}

// splitWhitelist separates IPv4 entries (the MVP set type) from IPv6, erroring
// on anything unparseable so a typo — or a crafted value that would inject nft
// syntax into the rendered ruleset — fails the render rather than being written
// verbatim into `elements = { ... }`. Each entry is parsed as an IP address or a
// CIDR prefix and re-emitted from the parsed value (canonical form), so only
// well-formed addresses ever reach the ruleset. IPv6 is parsed and skipped (a
// dedicated set is a follow-up), never passed through.
func splitWhitelist(entries []string) ([]string, error) {
	var v4 []string
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		canonical, is4, err := parseWhitelistEntry(e)
		if err != nil {
			return nil, fmt.Errorf("netfw render: invalid whitelist entry %q: %w", e, err)
		}
		if !is4 {
			// IPv6 — a dedicated set is a follow-up; skip with intent, not silently.
			continue
		}
		v4 = append(v4, canonical)
	}
	return v4, nil
}

// canonicalPrefix parses a CIDR string and returns its canonical masked form
// (e.g. "10.81.0.7/24" → "10.81.0.0/24"). Re-emitting the parsed value — never
// the raw input — guarantees the rendered nft rule cannot contain injected
// syntax. Shared by the exit MASQUERADE (ClientCIDR) and the master NAT guards.
func canonicalPrefix(cidr string) (string, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return "", err
	}
	return p.Masked().String(), nil
}

// parseWhitelistEntry parses a single whitelist entry as either a bare IP address
// or a CIDR prefix and returns its canonical string form plus whether it is IPv4.
// Re-emitting the parsed value (not the raw input) guarantees the rendered nft
// element cannot contain anything but a valid address/prefix.
func parseWhitelistEntry(e string) (canonical string, isV4 bool, err error) {
	if strings.Contains(e, "/") {
		p, perr := netip.ParsePrefix(e)
		if perr != nil {
			return "", false, perr
		}
		return p.Masked().String(), p.Addr().Is4(), nil
	}
	a, aerr := netip.ParseAddr(e)
	if aerr != nil {
		return "", false, aerr
	}
	return a.String(), a.Is4(), nil
}

// ASBlacklistHitsCounter names the counter on the scanner-feed rule.
const ASBlacklistHitsCounter = "as_blacklist_hits"

// writeASBlacklistRules emits the scanner-feed match into the input chain. It
// sits after the established/related accept and the whitelist, so it only ever
// sees the first packets of connections someone ELSE opened toward this node:
// replies to what the node or its clients dialled out never reach it, which is
// why a feed full of Russian networks does not cut clients off Russian sites.
//
// Observe renders the same match without a verdict, so the packet falls through
// to the port accepts exactly as if the rule were absent, and only the counter
// moves.
func writeASBlacklistRules(b *strings.Builder, fw domain.FirewallSpec) {
	if !fw.ASBlacklistActive() {
		return
	}
	verdict := ""
	if fw.ASBlacklist {
		verdict = " drop"
	}
	fmt.Fprintf(b, "\t\tip saddr @as_blacklist counter name %q%s\n", ASBlacklistHitsCounter, verdict)
	fmt.Fprintf(b, "\t\tip6 saddr @as_blacklist_v6 counter name %q%s\n", ASBlacklistHitsCounter, verdict)
}
