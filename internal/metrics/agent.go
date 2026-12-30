package metrics

import (
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/shidoh/wgfleet/internal/domain"
)

// AgentMetrics is the agent's own instrumentation, updated each reconcile pass
// and exposed on the agent's /metrics endpoint. Unlike the controller's
// store-projection, these are real counters/gauges the agent maintains.
type AgentMetrics struct {
	reconcileTotal    *prometheus.CounterVec // by result: success|error
	reconcileDuration prometheus.Histogram
	stateInfo         *prometheus.GaugeVec   // info metric: current state as a label
	checkUp           *prometheus.GaugeVec   // per self-check: 1 ok, 0 failing
	driftTotal        *prometheus.CounterVec // per component: drift repairs since start
	driftResources    prometheus.Gauge       // components repaired in the last pass
	egressReach       *prometheus.GaugeVec   // info: current egress reachability as a label
	egressActive      *prometheus.GaugeVec   // info: currently active egress method as a label
	transportActive   *prometheus.GaugeVec   // info: active master↔exit transport as a label (ADR-0025)
	// Exit-tier state, master-only (see the role gate in NewAgentMetrics). These
	// are the only record of WHY an exit is or is not carrying traffic: the
	// multi-destination verdict lives in the agent's memory, and mihomo's own view
	// (exported by the controller as wgfleet_exit_tunnel_*) shows the effect
	// without the cause.
	exitHeldOut      *prometheus.GaugeVec   // per exit: 1 while its new connections go to other exits
	exitProbeUsable  *prometheus.GaugeVec   // per exit of the active tier: the last probe result
	selectionFailed  prometheus.Gauge       // mihomo does not route the way the exit gate wants
	noWitness        prometheus.Gauge       // exits failed and none was judged
	exitHoldouts     *prometheus.CounterVec // per exit: hold-outs begun since start
	heldMu           sync.Mutex
	wasHeld          map[string]bool        // last pass's hold-outs, to count each one as it begins
	reserveTier      prometheus.Gauge       // 1 when wg-best routes to the reserve tier
	standbyUsable    prometheus.Gauge       // inactive tier: members the warm probe found usable
	standbyTotal     prometheus.Gauge       // inactive tier: members the warm probe could sample
	standbyMember    *prometheus.GaugeVec   // per exit of the INACTIVE tier: is it usable
	standbyTransport *prometheus.GaugeVec   // per exit: is its INACTIVE transport usable
	egressThroughput prometheus.Gauge       // last measured egress throughput, bytes/sec
	camouflageExpiry *prometheus.GaugeVec   // per domain: unix NotAfter of the own-domain site's certificate
	camouflageOwn    *prometheus.GaugeVec   // per domain: 1 while the REALITY inbounds use the own site as target
	guardDrops       *prometheus.GaugeVec   // per nft guard chain: packets it has dropped
	udpReturnSocket  *prometheus.GaugeVec   // per UDP port: can a TPROXY reply socket still be opened
	udpReturnKnown   *prometheus.GaugeVec   // per UDP port: is a blocked port one we have decided about
	mihomoErrors     prometheus.Counter     // error lines mihomo wrote about itself
	certRenew        *prometheus.CounterVec // by result: success|error — outcomes of this node's own cert rotation
	mihomoStart      prometheus.Gauge       // when mihomo's container last started (master-only)
	selfHealRestarts *prometheus.GaugeVec   // per service: self-heal restarts since agent start (master-only)
	selfHealThrottle *prometheus.GaugeVec   // per service: 1 while the governor refuses restarts (master-only)
	clientPathOK     *prometheus.GaugeVec   // per probe: does the client path work end to end
	netnsMoveState   *prometheus.GaugeVec   // where the namespace migration is
	netnsMoveTries   prometheus.Gauge       // reverts spent out of the allowance
	reconcileChanges prometheus.Gauge       // resources changed in the last pass
	checkLatency     *prometheus.GaugeVec   // per self-check: probe latency, seconds
	startTime        prometheus.Gauge

	node string
	role domain.Role
}

// NewAgentMetrics builds and registers the agent metrics on reg. Every series
// carries the node + role as constant labels, so a Prometheus that scrapes each
// node's /metrics over its ZT address still groups cleanly by node in dashboards
// (no reliance on the instance address). now stamps the process start time.
func NewAgentMetrics(reg *prometheus.Registry, node string, role domain.Role, now time.Time) *AgentMetrics {
	cl := prometheus.Labels{"node": node, "role": string(role)}
	m := &AgentMetrics{
		node: node,
		role: role,
		reconcileTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Subsystem: "agent", Name: "reconcile_total",
			Help: "Reconcile passes by result.", ConstLabels: cl,
		}, []string{"result"}),
		reconcileDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Namespace: namespace, Subsystem: "agent", Name: "reconcile_duration_seconds",
			Help: "Duration of a reconcile pass.", Buckets: prometheus.DefBuckets, ConstLabels: cl,
		}),
		stateInfo: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "state_info",
			Help: "Current node lifecycle state as a label; value is always 1.", ConstLabels: cl,
		}, []string{"state"}),
		checkUp: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "health_check",
			Help: "Result of a self-check: 1 ok, 0 failing.", ConstLabels: cl,
		}, []string{"check"}),
		checkLatency: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "health_check_latency_seconds",
			Help: "Latency of a self-check's probe in seconds (e.g. egress RTT, DNS resolve).", ConstLabels: cl,
		}, []string{"check"}),
		driftTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Subsystem: "agent", Name: "drift_total",
			Help: "Components repaired after convergence (config drift), by component.", ConstLabels: cl,
		}, []string{"component"}),
		driftResources: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "drift_resources",
			Help: "Components that drifted and were repaired in the last reconcile pass.", ConstLabels: cl,
		}),
		reconcileChanges: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "reconcile_changes",
			Help: "Resources changed in the last reconcile pass (0 on a steady, fully-converged node).", ConstLabels: cl,
		}),
		egressReach: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "egress_reachability",
			Help: "Current egress reachability classification as a label (ok|degraded|blocked); value is always 1. 'blocked' is the censorship-block signal.", ConstLabels: cl,
		}, []string{"state"}),
		egressActive: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "egress_active",
			Help: "Currently active egress method as a label (warp|direct|...); value is always 1. Differs from the preferred egress while failed over (ADR-0017).", ConstLabels: cl,
		}, []string{"method"}),
		egressThroughput: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "egress_throughput_bytes",
			Help: "Last measured egress throughput in bytes/sec (ADR-0021). A sustained collapse below the configured floor auto-suspends the exit from the LB.", ConstLabels: cl,
		}),
		camouflageExpiry: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "camouflage_cert_expiry_timestamp_seconds",
			Help: "Unix time the certificate of the own-domain camouflage site expires; 0 while it could not be read. Absent on a node without camouflage.", ConstLabels: cl,
		}, []string{"domain"}),
		camouflageOwn: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "camouflage_target_own",
			Help: "1 while the node's REALITY inbounds use its own-domain site as target and peers are told the domain; 0 while they are on the fleet-default target (site not ready or down). Absent on a node without camouflage.", ConstLabels: cl,
		}, []string{"domain"}),
		startTime: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "start_time_seconds",
			Help: "Unix time the agent process started.", ConstLabels: cl,
		}),
		udpReturnSocket: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "udp_return_socket",
			Help: "1 when a TPROXY reply socket can still be opened for this destination port; 0 when a socket this namespace already holds makes it impossible, so client traffic to that port gets no replies.", ConstLabels: cl,
		}, []string{"port"}),
		clientPathOK: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "client_path_ok",
			Help: "1 when the master's own client can send and receive over this protocol through the full client path (interface, firewall, proxy, exit); 0 when it cannot. The only signal that measures the sentence every component metric misses.", ConstLabels: cl,
		}, []string{"probe"}),
		netnsMoveState: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "netns_move_state",
			Help: "1 for the state the client-interception migration is currently in (waiting, attached, gave_up), 0 for the others. Where a master is in the move, which until now existed only in a log line nobody greps.", ConstLabels: cl,
		}, []string{"state"}),
		netnsMoveTries: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "netns_move_attempts",
			Help: "Reverts this master has spent out of its allowance. Rising means the namespace is being tried and failing; at the limit the node stops trying and stays on the host path until someone looks.", ConstLabels: cl,
		}),
		certRenew: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Subsystem: "agent", Name: "cert_renew_total",
			Help: "Outcomes of this node's own mTLS certificate rotations. Renewal travels over the channel the certificate opens, so a node that keeps failing is heading for a state it cannot repair from — and until this counter existed the only record was a log line on the node itself, readable over exactly the channel that is about to close.", ConstLabels: cl,
		}, []string{"result"}),
		mihomoErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: namespace, Subsystem: "agent", Name: "mihomo_errors_total",
			Help: "Error lines mihomo has written about itself. Deliberately unclassified: the next failure of this kind will have a different message, and the signal is that the data plane is complaining at all.", ConstLabels: cl,
		}),
		guardDrops: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "guard_drops_packets",
			Help: "Packets each firewall guard chain has dropped since its ruleset was applied. These chains assert what must never happen — a client address on the wire, a client packet on a path nobody chose — so any value above zero is a fact somebody has to explain. Without it the counters are readable only by hand, and dropped client packets are found only by somebody looking.", ConstLabels: cl,
		}, []string{"chain"}),
		udpReturnKnown: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "udp_return_known",
			Help: "1 when a port whose replies cannot come back is one we have decided about (refused by rule, or a declared loss); 0 marks a silent black hole.", ConstLabels: cl,
		}, []string{"port"}),
	}
	// transport_active is exit-only (the active master↔exit transport, ADR-0025).
	// Registering it on a master would expose an empty series, so absent()-based
	// alerts fire on masters that have no transport at all; gate it on the role.
	if role == domain.RoleExit {
		m.transportActive = prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "transport_active",
			Help: "Active master↔exit transport as a label (awg|reality-xhttp); value is always 1 (ADR-0025). Exit nodes only.", ConstLabels: cl,
		}, []string{"transport"})
	}
	// The tier series are the mirror image: only a master has a tier decision, and
	// registering them on every exit would leave empty series that absent()-based
	// rules read as a fleet-wide fault.
	if role == domain.RoleMaster {
		m.exitHeldOut = prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "exit_held_out",
			Help: "1 while the master sends new connections of this exit to other exits because its multi-destination probe kept failing, as mihomo itself reports it; else 0. Exits of the active tier only. Connections that were already open stay on the exit. Master nodes only.", ConstLabels: cl,
		}, []string{"exit"})
		m.exitHoldouts = prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Subsystem: "agent", Name: "exit_holdouts_total",
			Help: "Times the master took this exit out of rotation (see exit_held_out). An exit that was out when the agent started counts once more. Master nodes only.", ConstLabels: cl,
		}, []string{"exit"})
		m.wasHeld = map[string]bool{}
		m.exitProbeUsable = prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "exit_probe_usable",
			Help: "1 when the last multi-destination probe through this exit of the active tier reached enough destinations, 0 when it did not. Not a statement about traffic: 0 with exit_held_out 0 means clients are still sent through it. Absent means no recent result. Master nodes only.", ConstLabels: cl,
		}, []string{"exit"})
		m.selectionFailed = prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "exit_selection_failed",
			Help: "1 while mihomo does not route the way the master wants: its API did not accept a change of exits in rotation, or an override replaced proxy-groups. Master nodes only.", ConstLabels: cl,
		})
		m.noWitness = prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "exit_probe_no_witness",
			Help: "1 when exits of the active tier failed the last probe and no exit did well enough to rule out the master's uplink or the probe destinations, so the pass counted against none of them. Master nodes only.", ConstLabels: cl,
		})
		m.reserveTier = prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "reserve_tier_active",
			Help: "1 when wg-best routes to the reserve exit tier (ADR-0029), else 0. Master nodes only.", ConstLabels: cl,
		})
		m.standbyUsable = prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "standby_tier_usable",
			Help: "Exits of the INACTIVE tier that the last warm probe found usable. Master nodes only.", ConstLabels: cl,
		})
		m.standbyTotal = prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "standby_tier_total",
			Help: "Exits of the INACTIVE tier that the last warm probe could sample. 0 means the standby has not been measured — a failover would be blind. Master nodes only.", ConstLabels: cl,
		})
		m.mihomoStart = prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "mihomo_start_time_seconds",
			Help: "Unix time mihomo's container last started, as docker reports it. Steps forward on every restart — ours, docker's or a crash — so changes() over it is the restart count no single restarter can see. Master nodes only.", ConstLabels: cl,
		})
		m.selfHealRestarts = prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "self_heal_restarts",
			Help: "Self-heal restarts the agent has applied to this service since it started (monotonic; read with increase()). Master nodes only.", ConstLabels: cl,
		}, []string{"service"})
		m.selfHealThrottle = prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "self_heal_throttled",
			Help: "1 while the restart governor is refusing further self-heal restarts of this service because they keep being needed. The defect is still there; only the symptom is muted. Master nodes only.", ConstLabels: cl,
		}, []string{"service"})
		m.standbyMember = prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "standby_tier_member_usable",
			Help: "1 when the last warm probe found this member of the INACTIVE exit tier able to reach the internet, 0 when it could not. Absent means never sampled, which is not the same as healthy. Master nodes only.", ConstLabels: cl,
		}, []string{"exit"})
		m.standbyTransport = prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "agent", Name: "standby_transport_usable",
			Help: "1 when the last probe found this exit's INACTIVE transport able to reach the internet, 0 when it could not. Absent means never measured, which is not the same as healthy. Master nodes only.", ConstLabels: cl,
		}, []string{"exit", "transport"})
	}

	m.startTime.Set(float64(now.Unix()))
	// Create both children up front. A CounterVec materialises a child only on its
	// first WithLabelValues, so an agent that has never had a SUCCESSFUL pass since it
	// started exposes result="error" alone — and WgfleetReconcileErrors is written as
	// `increase(...{result!="success"}) > N and ignoring(result) increase(...{result="success"}) == 0`,
	// which needs both sides to exist. Without this the alert is not quieter but DEAD
	// in the case it was written for: an agent restarted by an upgrade or a reboot
	// that then cannot converge at all.
	m.reconcileTotal.WithLabelValues("success")
	m.reconcileTotal.WithLabelValues("error")
	// Same for renewal, only more so: a rotation happens once in months, so without
	// this the series do not exist for nearly the whole life of an agent.
	m.certRenew.WithLabelValues("success")
	m.certRenew.WithLabelValues("error")

	reg.MustRegister(m.reconcileTotal, m.reconcileDuration, m.stateInfo, m.checkUp, m.checkLatency,
		m.driftTotal, m.driftResources, m.reconcileChanges, m.egressReach, m.egressActive,
		m.egressThroughput, m.camouflageExpiry, m.camouflageOwn, m.startTime, m.udpReturnSocket, m.udpReturnKnown, m.mihomoErrors, m.clientPathOK,
		m.certRenew, newCertReloadCollector(cl),
		m.guardDrops,
		m.netnsMoveState, m.netnsMoveTries)
	if m.transportActive != nil {
		reg.MustRegister(m.transportActive)
	}
	if m.exitHeldOut != nil {
		reg.MustRegister(m.exitHeldOut, m.exitHoldouts, m.exitProbeUsable, m.selectionFailed, m.noWitness, m.reserveTier, m.standbyUsable, m.standbyTotal, m.standbyMember, m.standbyTransport,
			m.mihomoStart, m.selfHealRestarts, m.selfHealThrottle)
	}
	return m
}

// ObserveReconcile records the outcome of one reconcile pass: duration, the number
// of resources changed, result, the derived state, and per-check results + latency.
func (m *AgentMetrics) ObserveReconcile(d time.Duration, changes int, state domain.NodeState, checks []domain.HealthCheck, reconcileErr error) {
	m.reconcileDuration.Observe(d.Seconds())
	m.reconcileChanges.Set(float64(changes))
	if reconcileErr != nil {
		m.reconcileTotal.WithLabelValues("error").Inc()
	} else {
		m.reconcileTotal.WithLabelValues("success").Inc()
	}

	// state_info is single-valued: reset then set the current state to 1.
	m.stateInfo.Reset()
	m.stateInfo.WithLabelValues(string(state)).Set(1)

	for _, c := range checks {
		m.checkUp.WithLabelValues(c.Name).Set(boolToFloat(c.OK))
		if c.Latency > 0 {
			m.checkLatency.WithLabelValues(c.Name).Set(c.Latency.Seconds())
		}
	}
}

// ObserveEgress records the current egress reachability classification as a
// single-valued info gauge (ok|degraded|blocked). A no-op for the empty class
// (egress not WARP / nothing classified).
func (m *AgentMetrics) ObserveEgress(reach domain.EgressReachability) {
	if reach == "" {
		return
	}
	m.egressReach.Reset()
	m.egressReach.WithLabelValues(string(reach)).Set(1)
}

// ObserveEgressActive records the currently active egress method as a
// single-valued info gauge. A no-op for the empty method.
func (m *AgentMetrics) ObserveEgressActive(method domain.EgressMethod) {
	if method == "" {
		return
	}
	m.egressActive.Reset()
	m.egressActive.WithLabelValues(string(method)).Set(1)
}

// ObserveTransport records the exit's active master↔exit transport as a
// single-valued info gauge (ADR-0025). A no-op for the empty transport.
func (m *AgentMetrics) ObserveTransport(t domain.MasterTransport) {
	// transportActive is nil on non-exit roles (never registered), so guard it —
	// a master must never touch this exit-only series.
	if t == "" || m.transportActive == nil {
		return
	}
	m.transportActive.Reset()
	m.transportActive.WithLabelValues(string(t)).Set(1)
}

// ObserveTier records the master's exit-tier state for this pass: which tier
// carries traffic, which of its exits get no new connections because our
// multi-destination probe kept failing through them, and how the inactive tier looked to the last warm
// probe. A no-op on a non-master (the series are never registered there).
//
// rotation is REPLACED, not merged: an exit that left the active tier — drained,
// or the tier flipped — must stop reporting rather than freeze at its last value,
// because a stale 1 reads as an outage nothing will ever clear.
func (m *AgentMetrics) ObserveTier(reserveActive bool, rotation map[string]bool, standbyUsable, standbyTotal int) {
	if m.exitHeldOut == nil {
		return
	}
	m.exitHeldOut.Reset()
	for exit, held := range rotation {
		m.exitHeldOut.WithLabelValues(exit).Set(boolToFloat(held))
	}
	m.countHoldouts(rotation)
	m.reserveTier.Set(boolToFloat(reserveActive))
	m.standbyUsable.Set(float64(standbyUsable))
	m.standbyTotal.Set(float64(standbyTotal))
}

// ObserveExitGate records what is behind exit_held_out: the last probe result of every
// exit of the active tier that has a recent one (replaced, not merged, like the rest),
// and the two states in which a failing exit is not taken out. A no-op on a non-master.
func (m *AgentMetrics) ObserveExitGate(usable map[string]bool, selectionFailed, noWitness bool) {
	if m.exitProbeUsable == nil {
		return
	}
	m.exitProbeUsable.Reset()
	for exit, ok := range usable {
		m.exitProbeUsable.WithLabelValues(exit).Set(boolToFloat(ok))
	}
	m.selectionFailed.Set(boolToFloat(selectionFailed))
	m.noWitness.Set(boolToFloat(noWitness))
}

// countHoldouts adds one per exit that is held out now and was not when last
// seen. Every exit seen starts at 0, so increase() over a window sees the first
// one. An exit absent from this pass keeps its last state: back and still held
// after a tier flip is the same hold-out.
func (m *AgentMetrics) countHoldouts(rotation map[string]bool) {
	m.heldMu.Lock()
	defer m.heldMu.Unlock()
	next := make(map[string]bool, len(m.wasHeld)+len(rotation))
	for exit, held := range m.wasHeld {
		next[exit] = held
	}
	for exit, held := range rotation {
		c := m.exitHoldouts.WithLabelValues(exit)
		if held && !m.wasHeld[exit] {
			c.Inc()
		}
		next[exit] = held
	}
	m.wasHeld = next
}

// ObserveStandbyMembers records, per exit of the INACTIVE tier, whether the warm
// probe found it usable. A no-op on a non-master.
//
// It exists because the tally next to it (standby_tier_usable/total) cannot be
// acted on: one dead reserve exit hides inside "2 of 3", so the alert stays quiet
// until the last member dies and nothing ever names the one that is broken.
//
// REPLACED, not merged, for the same reason as the transport set: an exit that
// leaves the reserve tier must leave the series rather than freeze at a 0 that
// pages forever about a fallback nobody is waiting on.
func (m *AgentMetrics) ObserveStandbyMembers(usable map[string]bool) {
	if m.standbyMember == nil {
		return
	}
	m.standbyMember.Reset()
	for exit, ok := range usable {
		m.standbyMember.WithLabelValues(exit).Set(boolToFloat(ok))
	}
}

// StandbyTransport identifies one exit's inactive transport — the path an
// operator would switch that exit onto (ADR-0025). The transport is a label
// because "exit-a's standby is broken" and "which of the two is it" are the same
// question at 4am.
type StandbyTransport struct {
	Exit      string
	Transport string
}

// ObserveStandbyTransports records, per exit, whether its INACTIVE transport
// could reach the internet on the last probe. A no-op on a non-master.
//
// The set is REPLACED, not merged: an exit that stops having a standby — its
// second transport disabled, or the node drained — must leave the series rather
// than freeze at its last value, or a stale 0 pages forever about a fallback
// nobody is waiting on.
func (m *AgentMetrics) ObserveStandbyTransports(usable map[StandbyTransport]bool) {
	if m.standbyTransport == nil {
		return
	}
	m.standbyTransport.Reset()
	for t, ok := range usable {
		m.standbyTransport.WithLabelValues(t.Exit, t.Transport).Set(boolToFloat(ok))
	}
}

// ObserveEgressThroughput records the last measured egress throughput (bytes/sec).
func (m *AgentMetrics) ObserveEgressThroughput(bytesPerSec float64) {
	m.egressThroughput.Set(bytesPerSec)
}

// ObserveCamouflage records the own-domain site of the pass: whether it is the
// REALITY target and when its certificate expires (zero ⇒ not read). An empty
// domain (no camouflage) removes both series.
func (m *AgentMetrics) ObserveCamouflage(domainName string, ownTarget bool, notAfter time.Time) {
	m.camouflageExpiry.Reset()
	m.camouflageOwn.Reset()
	if domainName == "" {
		return
	}
	own := 0.0
	if ownTarget {
		own = 1
	}
	m.camouflageOwn.WithLabelValues(domainName).Set(own)
	expiry := 0.0
	if !notAfter.IsZero() {
		expiry = float64(notAfter.Unix())
	}
	m.camouflageExpiry.WithLabelValues(domainName).Set(expiry)
}

// ObserveDrift records that, on an unchanged desired spec, the named components
// had diverged and were repaired — i.e. real config drift, as opposed to a spec
// change the agent is rolling out. Call with the components changed on a pass
// whose spec matched the previous applied pass; pass nil/empty for no drift.
func (m *AgentMetrics) ObserveDrift(components []string) {
	m.driftResources.Set(float64(len(components)))
	for _, c := range components {
		m.driftTotal.WithLabelValues(c).Inc()
	}
}

// ObserveGuardDrops records what each guard chain has caught.
//
// A guard chain is an assertion written in nftables: "no client address reaches
// the wire", "no client packet leaves by a path nobody chose". A counter above
// zero means the assertion fired, which is either a fault somewhere else or a
// mistake in the guard — and both need looking at. Reported as a gauge rather than
// a counter because the value belongs to the RULESET: a re-apply starts it at zero
// again, and a counter that goes backwards is worse than a gauge that steps down.
func (m *AgentMetrics) ObserveGuardDrops(drops map[string]int) {
	m.guardDrops.Reset()
	for chain, n := range drops {
		m.guardDrops.WithLabelValues(chain).Set(float64(n))
	}
}

// ObserveUDPReturn records, per destination port, whether a TPROXY reply socket is
// still possible and whether a port that blocks one is a decision rather than an
// accident.
//
// It is the raw observation behind the udp-return-path check, and both series are
// needed: the check answers "is this safe", the metric answers "what is actually
// true". Without the second an operator cannot tell a black hole we have fixed
// from one that was never there, and the alert has nothing to compare against.
//
// Reset first: a port that no longer has a socket must stop being reported rather
// than freeze at its last value.
func (m *AgentMetrics) ObserveUDPReturn(bindable, known map[int]bool) {
	m.udpReturnSocket.Reset()
	m.udpReturnKnown.Reset()
	for port, ok := range bindable {
		label := strconv.Itoa(port)
		m.udpReturnSocket.WithLabelValues(label).Set(boolToFloat(ok))
		m.udpReturnKnown.WithLabelValues(label).Set(boolToFloat(known[port]))
	}
}

// ObserveMihomoErrors adds the error lines mihomo wrote since the last look.
//
// Unclassified on purpose. Alerting on a specific message ("listenLocalConn")
// catches only the failure already understood and fixed; the next one of this
// class will say something else. What generalises is that the data plane is
// complaining at all — tens of thousands of error lines with no metric is what
// lets a dead protocol look healthy.
func (m *AgentMetrics) ObserveMihomoErrors(n int) {
	if n > 0 {
		m.mihomoErrors.Add(float64(n))
	}
}

// ObserveMihomoStart records when mihomo's container last started. No-op on an
// exit, which runs no mihomo.
func (m *AgentMetrics) ObserveMihomoStart(started time.Time) {
	if m.mihomoStart == nil {
		return
	}
	m.mihomoStart.Set(float64(started.Unix()))
}

// SelfHealStats is one service's self-heal history as the restart governor sees
// it: how many restarts the agent has applied, and whether it has stopped.
type SelfHealStats struct {
	Restarts  int
	Throttled bool
}

// ObserveSelfHeal publishes the governor's snapshot. REPLACED, not merged: a
// service the governor has forgotten (a long healthy run) must drop out rather
// than freeze at its last value. No-op on an exit.
func (m *AgentMetrics) ObserveSelfHeal(stats map[string]SelfHealStats) {
	if m.selfHealRestarts == nil {
		return
	}
	m.selfHealRestarts.Reset()
	m.selfHealThrottle.Reset()
	for service, st := range stats {
		m.selfHealRestarts.WithLabelValues(service).Set(float64(st.Restarts))
		m.selfHealThrottle.WithLabelValues(service).Set(boolToFloat(st.Throttled))
	}
}

// ObserveClientPath records, per probe, whether the master's own client could
// send and receive through the full client path.
//
// Reset first: a probe that stops being taken must stop being reported rather
// than freeze at its last value. A frozen green is exactly the shape of the
// failure this metric exists to catch — every other signal was green for eight
// days while client QUIC was dead, because each of them was measuring something
// that was genuinely fine.
func (m *AgentMetrics) ObserveClientPath(results map[string]bool) {
	m.clientPathOK.Reset()
	for probe, ok := range results {
		m.clientPathOK.WithLabelValues(probe).Set(boolToFloat(ok))
	}
}

// NetnsMoveStates are the states the migration can be in, and the label set the
// metric always publishes. All of them, every pass: a state gauge that only emits
// the CURRENT state leaves the others at their last value, so a dashboard reading
// "attached" and "gave_up" as both true is indistinguishable from one where the
// series simply stopped being written.
var NetnsMoveStates = []string{"waiting", "attached", "gave_up"}

// ObserveNetnsMove records where the client-interception migration is and how
// much of its allowance it has spent.
//
// Until this existed the whole machine reported itself in one Debug log line: an
// operator could see that clients had moved only by reading the journal, and
// could not see at all that a node had quietly given up and parked itself on the
// host path — which is the state that most needs a human.
func (m *AgentMetrics) ObserveNetnsMove(state string, attempts int) {
	for _, s := range NetnsMoveStates {
		m.netnsMoveState.WithLabelValues(s).Set(boolToFloat(s == state))
	}
	m.netnsMoveTries.Set(float64(attempts))
}

// ObserveCertRenew records the outcome of one certificate rotation attempt.
func (m *AgentMetrics) ObserveCertRenew(err error) {
	result := "success"
	if err != nil {
		result = "error"
	}
	m.certRenew.WithLabelValues(result).Inc()
}
