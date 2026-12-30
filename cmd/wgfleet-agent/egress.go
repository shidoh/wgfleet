package main

import (
	"context"

	egressfo "github.com/shidoh/wgfleet/internal/agent/egress"
	"github.com/shidoh/wgfleet/internal/agent/exit"
	"github.com/shidoh/wgfleet/internal/agent/health"
	"github.com/shidoh/wgfleet/internal/agent/reconcile"
	"github.com/shidoh/wgfleet/internal/domain"
)

// judgeEgress decides, after an exit's pass, which egress the next one runs on
// (ADR-0017, ADR-0021), and adds what it saw to the pass's state and self-checks.
//
// It runs after a failed pass too. An exit whose WARP cannot come up holds its clients
// and fails every pass, so a decision that waited for a clean one would never move it
// to the fallback; and a component that has nothing to do with the egress must not keep
// a blocked one in use.
func (a *agent) judgeEgress(ctx context.Context, spec domain.NodeSpec, active domain.EgressMethod, report reconcile.Report, state domain.NodeState, results []domain.HealthCheck) (domain.NodeState, []domain.HealthCheck) {
	// A pass that was cancelled or ran out of time says nothing about WARP: its
	// components were cut short, and every probe would fail on the same context.
	if a.role == domain.RoleMaster || ctx.Err() != nil {
		return state, results
	}
	probes := health.DefaultExitProbes(spec, a.paths.LifelineConf)
	warpErr := exit.WARPFailure(report)

	class, results := a.classifyEgress(ctx, spec, probes, warpErr, results)

	// Throughput watchdog (ADR-0021): measure the ACTIVE egress's real bandwidth.
	// mihomo's url-test is latency-only, so a throttled-but-reachable exit (low
	// throughput, fine RTT — the exit-3 case) is invisible to it. A sustained
	// collapse (hysteresis-smoothed) drives both the failover below and the
	// controller's LB auto-suspend (which reads the reported egress-throughput
	// check). 0 floor ⇒ watchdog disabled. A WARP that is not up has no throughput.
	var throttled bool
	a.throughput.MinBytesPerSec = float64(spec.EgressThroughputMinBps)
	if spec.EgressThroughputMinBps > 0 && (warpErr == nil || active != domain.EgressWARP) {
		var chk domain.HealthCheck
		throttled, chk = a.watchThroughput(ctx, spec)
		results = append(results, chk)
		// A reachable-but-throttled exit passes warp-egress, so Evaluate would call
		// it Ready; surface the throughput collapse as Degraded so it shows in the
		// node list/metrics, matching the LB auto-suspend the controller applies.
		if throttled && state == domain.StateReady {
			state = domain.StateDegraded
		}
	}

	// Failover decision (ADR-0017 + ADR-0021): demote to a fallback on a confirmed
	// block, a WARP that does not come up, OR a sustained throughput collapse; promote
	// back to the preferred egress after sustained recovery. The choice takes effect
	// next pass via EffectiveSpec.
	next := a.egressSel.Step(ctx, spec.EgressMethods(), class, throttled, func(c context.Context) bool {
		return warpErr == nil && warpWorks(c, spec, probes)
	})
	if next != active {
		a.log.Info("egress failover", "from", active, "to", next, "chain", spec.EgressMethods())
	}
	if a.metrics != nil {
		a.metrics.ObserveEgressActive(next)
	}
	return state, append(results, domain.HealthCheck{Name: domain.CheckEgressActive, OK: true, Detail: string(next)})
}

// classifyEgress is the egress reachability classification (detect-only
// censorship-block signal): on a persistent warp-egress failure it actively confirms
// whether the WARP path itself is reachable, telling an ISP/DPI block from a transient
// blip. It adds an egress-reachability self-check (crosses the wire ⇒ UI badge +
// metric) but does NOT change the lifecycle state — the node is already Degraded on a
// failed egress check, or Error on a failed component; this only adds the reason.
func (a *agent) classifyEgress(ctx context.Context, spec domain.NodeSpec, probes health.ExitProbes, warpErr error, results []domain.HealthCheck) (domain.EgressReachability, []domain.HealthCheck) {
	var class domain.EgressReachability
	var chk *domain.HealthCheck
	if spec.Egress == domain.EgressWARP && warpErr != nil {
		class, chk = a.egress.Fail(warpErr)
	} else {
		results = withWARPCheck(ctx, spec, probes, results)
		class, chk = a.egress.Classify(ctx, results, probes.EgressConfirm)
	}
	if chk == nil {
		return class, results
	}
	if class == domain.EgressReachBlocked {
		a.log.Warn("egress classified blocked (WARP is not up, or gets no handshake: a block on the path or the host's own network)",
			"detail", chk.Detail)
	}
	if a.metrics != nil {
		a.metrics.ObserveEgress(class)
	}
	return class, append(results, *chk)
}

// withWARPCheck runs the warp-egress self-check when the pass did not: self-checks are
// skipped after a failed component, whichever it was.
func withWARPCheck(ctx context.Context, spec domain.NodeSpec, probes health.ExitProbes, results []domain.HealthCheck) []domain.HealthCheck {
	for _, r := range results {
		if r.Name == health.CheckWARPEgress {
			return results
		}
	}
	_, checked := health.Evaluate(ctx, nil, health.ExitChecks(domain.NodeSpec{Egress: spec.Egress},
		health.ExitProbes{WARPEgress: probes.WARPEgress}))
	return append(results, checked...)
}

func (a *agent) watchThroughput(ctx context.Context, spec domain.NodeSpec) (bool, domain.HealthCheck) {
	// Passive measurement first: real traffic already on the egress interface
	// proves the exit's throughput. A link saturated by a legitimate heavy
	// download reads high here, so the watchdog never actively probes it — that
	// is what stops a busy-but-healthy exit from being falsely auto-suspended.
	passive := a.passiveEgressBytesPerSec(spec.Routing.EgressInterface)
	probe := health.NewThroughputProbe(spec.Routing.EgressInterface, spec.EgressThroughputProbeURL, float64(spec.EgressThroughputMinBps))
	throttled, chk := a.throughput.Observe(ctx, passive, probe)
	// Re-baseline the byte counter AFTER the probe so the probe's own downloads
	// (when it ran) are not counted as "live traffic" in next pass's passive
	// measurement — the watchdog must not measure its own probe (network review H1).
	a.resnapshotEgressBytes(spec.Routing.EgressInterface)
	if throttled {
		a.log.Warn("egress throughput-degraded (throttled path)", "detail", chk.Detail)
	}
	if a.metrics != nil {
		a.metrics.ObserveEgressThroughput(a.throughput.LastBytesPerSec())
	}
	return throttled, chk
}

// warpWorks tests the still-up wgcf interface for BOTH reachability and throughput, so
// a still-throttled WARP is not promoted back.
func warpWorks(ctx context.Context, spec domain.NodeSpec, probes health.ExitProbes) bool {
	if !probes.WARPEgress(ctx).OK {
		return false
	}
	if spec.EgressThroughputMinBps <= 0 {
		return true
	}
	floor := float64(spec.EgressThroughputMinBps)
	sample, err := health.NewThroughputProbe(egressfo.WARPInterface, spec.EgressThroughputProbeURL, floor)(ctx)
	return err == nil && sample.BytesPerSec >= floor
}
