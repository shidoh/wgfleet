package master

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Tier-selection defaults. Deliberately asymmetric: leaving the primary tier is
// cheap to get wrong (a reserve known to be dead is never chosen), coming back is
// expensive (returning to a still-broken primary re-breaks every client), so
// recovery demands more consecutive evidence than failure does.
const (
	// defaultTierFailStreak is how many consecutive passes must find the primary
	// tier unusable before failing over.
	defaultTierFailStreak = 2
	// defaultTierRecoverStreak is how many consecutive passes must find it usable
	// again before failing back.
	defaultTierRecoverStreak = 4
	// defaultTierMinHold is how long the reserve carries traffic before clients go
	// back to a recovered primary. The floor on churn: each flip rewrites config.yaml
	// and reloads mihomo, and a reload resets every group's health state — so a
	// flapping exit could otherwise drive a feedback loop where instability causes
	// reloads and reloads deepen instability (without it a sick fleet can reload
	// mihomo dozens of times a day).
	//
	// It gates that one direction only. A hold on the way OUT of a dead tier buys
	// fewer reloads with an outage for every client.
	defaultTierMinHold = 10 * time.Minute
	// defaultTierMaxHold caps the hold, which doubles each time the primary fails
	// again soon after a return (a block that client traffic sets off does exactly
	// that). "Soon" is this same hour: a primary that has carried traffic for as long
	// as the longest hold has proven itself, and the next hold is the short one again.
	defaultTierMaxHold = time.Hour
	// defaultReserveFresh is how long a probe of a reserve member counts as knowledge
	// about it. Several warm sweeps long, because dead members eat the probing budget
	// and a sweep then reaches only two or so of them.
	defaultReserveFresh = 5 * time.Minute
	// defaultMinReachable is how many probe destinations a member must reach to
	// count as usable. Above 1 on purpose: a member that answers exactly one
	// destination is the signature of a destination-scoped block, not of health.
	defaultMinReachable = 2
	// defaultWarmEvery is how often (in reconcile passes) the INACTIVE tier is
	// probed. At the 30s reconcile interval this is once a minute.
	//
	// It exists because the flat-group rendering (ADR-0029 rev 2) leaves the
	// inactive tier's proxies configured but in no group, so mihomo never dials
	// them. Without warming, an AWG reserve exit goes Degraded within a couple of
	// hours on `wg-handshake — stale handshake` while every other check passes. Two problems, and the second is the
	// real one:
	//
	//  1. An idle reserve exit LOOKS broken, which is noise at best and blocks a
	//     rolling update at worst (its gate requires Ready).
	//  2. The reserve goes COLD. WireGuard re-handshakes about every 2 minutes
	//     under traffic; with no traffic the tunnel must be built from scratch at
	//     the exact moment failover needs it — latency added precisely when it
	//     hurts. A warm standby that is only warm on paper is not a standby.
	//
	// Probing the inactive tier fixes both and is the only source of health data
	// about the tier we would fail over TO: a reserve found dead is not failed over
	// to (see reserveKnownDead).
	defaultWarmEvery = 2
	// defaultStandbyEvery is how often (in reconcile passes) the STANDBY TRANSPORTS
	// are probed — the inactive half of a dual-transport exit (ADR-0025), which is
	// drained on purpose and therefore in no tier, so nothing else ever dials it.
	//
	// Much rarer than defaultWarmEvery, and for a different reason. Warming the
	// standby TIER is about keeping tunnels hot for a failover that happens on its
	// own; this is about knowing whether the transport an operator would switch to
	// works at all. Once every 10 passes (5 minutes at the 30s cadence) answers that
	// while keeping a path we deliberately keep quiet quiet: it carries no traffic,
	// so every probe on it is pure cost.
	//
	// Without this sweep no standby transport is ever health-checked. Untested
	// proxies report alive=1 — mihomo's default for an untested proxy, not a
	// measurement — so the fleet shows a confident green on no evidence at all,
	// and others sit frozen on verdicts that are hours old.
	// ADR-0025's plan item 6 promised "per-transport reachability"; the
	// active-transport metric shipped and this half did not.
	defaultStandbyEvery = 10
	// defaultSweepWidth is how many members a sweep probes at once. A dead member takes
	// a whole timeout to say so, and one after another four of them would not fit into
	// the probing budget.
	defaultSweepWidth = 4
)

// memberProbe reports how many of the probe destinations `name` could reach, and
// how many were attempted. An error means the sample is untrustworthy (the Clash
// API is unreachable, or the phase had no budget left to ask), NOT that the member
// is down. Every caller here must treat a non-nil error as "hold the current
// verdict" — judging on it is how a member nobody asked ends up out of rotation.
// A sweep calls it from several goroutines at once.
//
// The ctx passed per call may be ignored by the implementation: budgetedProbe (the
// production one) substitutes its own, because handing a probe a deadline that can
// expire mid-flight is what evicts healthy exits from wg-best.
type memberProbe func(ctx context.Context, name string) (ok, total int, err error)

// memberSample is the last probe result of one tier member, and when it was taken.
type memberSample struct {
	reachable int
	probed    int
	at        time.Time
	// reasked: the exit failed its probe in this pass, and this is the one after it.
	reasked bool
}

// ExitVerdict is the master's own judgement on one exit of the tier that carries
// traffic, in the three facts an operator asks for in that order: is it out, on what
// evidence, and since when.
type ExitVerdict struct {
	// HeldOut is what mihomo runs: no new connection goes through this exit, because
	// the exit gate sends its share to others. Failing is the last probe result alone.
	// An exit can fail and still carry traffic: for the first passes, when it is the
	// only one, or when no other exit does better.
	HeldOut bool
	Failing bool
	// Reachable/Probed are the last multi-destination probe result. Probed == 0 means
	// there is none from the last few minutes, which is not evidence of health.
	Reachable int
	Probed    int
	// Since is when the exit was taken out. Zero when it is not held out.
	Since time.Time
}

// TierSelector decides whether the master routes to the reserve tier, with
// hysteresis so a flapping exit cannot churn the data plane.
//
// It exists because mihomo cannot make this decision itself: a `fallback` group
// over nested `load-balance` tiers reduces "is the tier up" to "is one hash-picked
// member up", and real client failures never reach the parent's choice (see
// mihomo.wgBestGroups). Moving the decision here also lets it rest on evidence a
// single lightweight probe cannot produce — reachability across several
// independent destinations, which is what exposes a censored-but-"healthy" exit.
//
// Not safe for concurrent use; the reconcile loop is single-threaded per pass.
type TierSelector struct {
	log *slog.Logger

	failStreak    int
	recoverStreak int
	minHold       time.Duration
	maxHold       time.Duration
	reserveFresh  time.Duration
	minReachable  int
	warmEvery     int
	sweepWidth    int
	now           func() time.Time

	// samples is the last probe result of every member of either tier; swept holds
	// those taken in the current pass.
	samples map[string]memberSample
	swept   map[string]memberSample
	// gate takes single exits of the active tier out of rotation.
	gate *exitGate
	// inRotation is the tier whose members wg-best actually routes through, as of
	// the last decision. Kept so Rotation() can answer without probing.
	inRotation []string
	// idleReserve is the reserve tier while it carries no traffic, else empty: what
	// the Standby* readings are about.
	idleReserve []string
	// standbyTransport is the last verdict per standby-transport proxy: can it
	// reach enough destinations. Absent ⇒ never sampled.
	standbyTransport map[string]bool
	standbyEvery     int

	// state carried across reconcile passes
	reserveActive bool
	consecFail    int // passes in a row that found the primary tier unusable
	consecOK      int // passes in a row that found it usable
	reserveFail   int // passes in a row that found the ACTIVE reserve unusable
	lastFlip      time.Time
	repeats       int // failovers that came soon after a return; see returnHold
	pass          int
	// reserveFirst gives the reserve the probing budget before the primary; see
	// probeTiers.
	reserveFirst bool

	// state is where the decision survives a restart of the agent; see tierState.
	state tierState
}

func NewTierSelector(log *slog.Logger) *TierSelector {
	s := &TierSelector{
		log:           log,
		failStreak:    defaultTierFailStreak,
		recoverStreak: defaultTierRecoverStreak,
		minHold:       defaultTierMinHold,
		maxHold:       defaultTierMaxHold,
		reserveFresh:  defaultReserveFresh,
		minReachable:  defaultMinReachable,
		warmEvery:     defaultWarmEvery,
		sweepWidth:    defaultSweepWidth,
		standbyEvery:  defaultStandbyEvery,
		now:           time.Now,
		samples:       map[string]memberSample{},
		swept:         map[string]memberSample{},
	}
	s.gate = &exitGate{log: log, now: func() time.Time { return s.now() },
		exits: map[string]*gatedExit{}, heldOut: map[string]time.Time{}}
	return s
}

// StandbyHealth reports what the warm probe knows about the idle reserve tier: how
// many of its members were usable, out of how many have a fresh result. total == 0
// means it has not been sampled, or that it is not idle: a reserve that carries
// traffic is judged like any active tier and reported by Rotation().
func (s *TierSelector) StandbyHealth() (usable, total int) {
	for _, ok := range s.StandbyMemberHealth() {
		total++
		if ok {
			usable++
		}
	}
	return usable, total
}

// ReserveIsActive reads the last tier decision. It takes no decision and runs no
// probe — the reconcile pass owns that; this is for reporting.
func (s *TierSelector) ReserveIsActive() bool { return s.reserveActive }

// ProbeStandbyTransports keeps a verdict on each STANDBY transport: the inactive
// half of a dual-transport exit, drained on purpose and therefore in no tier, so
// no other probe in this file ever reaches it (see defaultStandbyEvery for what
// that costs).
//
// It is deliberately NOT part of any decision. Nothing here fails over on a
// standby's condition — the switch is the operator's, by explicit design
// (ADR-0025: "no auto-failover") — so this only answers the question that
// decision needs and that nothing else could answer: does the path we would move
// this exit onto work.
//
// Writing mihomo's `alive` as a side effect of probing, which is what made a
// failing exit flap out of the load balancer, is harmless here for the one reason
// that matters: a standby proxy is in no group, so its alive flag steers nothing.
//
// members is the CURRENT standby set (mihomo.StandbyProxies); anything absent
// from it is forgotten rather than left frozen at its last verdict.
func (s *TierSelector) ProbeStandbyTransports(ctx context.Context, probe memberProbe, members []string) {
	if len(members) == 0 {
		s.standbyTransport = nil
		return
	}
	// Drop exits that no longer have a standby before the cadence check, so a
	// vanished one stops being reported immediately rather than at the next probe.
	kept := make(map[string]bool, len(members))
	for _, m := range members {
		if v, ok := s.standbyTransport[m]; ok {
			kept[m] = v
		}
	}
	s.standbyTransport = kept

	if s.standbyEvery <= 0 || s.pass%s.standbyEvery != 0 {
		return
	}
	for _, m := range members {
		ok, total, err := probe(ctx, m)
		if err != nil {
			continue // blind: keep whatever we last knew rather than inventing a failure
		}
		usable := s.reaches(ok, total)
		if was, seen := s.standbyTransport[m]; s.log != nil && (!seen || was != usable) {
			// Logged as "proxy", not "exit": a standby's proxy name always carries the
			// transport suffix, so calling it an exit prints a node that does not exist.
			// The metric does the join and labels the real node.
			if usable {
				s.log.Info("standby transport usable", "proxy", m, "reachable", ok, "probed", total)
			} else {
				// Worth a warning on its own: the fallback this exit is supposed to have
				// is not there, and the switch that needs it is an emergency action.
				s.log.Warn("standby transport unusable — switching to it would not restore this exit",
					"proxy", m, "reachable", ok, "probed", total)
			}
		}
		s.standbyTransport[m] = usable
	}
}

// StandbyTransportHealth reports the last verdict per standby-transport proxy.
// An absent entry means never sampled, which is NOT the same as healthy — the
// distinction that is lost when untested proxies report mihomo's default alive=1.
func (s *TierSelector) StandbyTransportHealth() map[string]bool {
	out := make(map[string]bool, len(s.standbyTransport))
	for k, v := range s.standbyTransport {
		out[k] = v
	}
	return out
}

// Rotation reports, for each exit in the tier that currently carries traffic, whether
// it is held out: whether mihomo, by its own account, gives it no new connections
// because the exit gate took it out. Empty before the first decision.
//
// It covers the ACTIVE tier only. An idle reserve member is not in the group at
// all, so "held out" says nothing about it, and publishing one would invite an
// alert on an exit that carries no traffic by design.
func (s *TierSelector) Rotation() map[string]bool {
	out := make(map[string]bool, len(s.inRotation))
	for m, v := range s.RotationVerdicts() {
		out[m] = v.HeldOut
	}
	return out
}

// RotationVerdicts is Rotation() with the evidence attached: for every exit in the
// tier that carries traffic, whether it is held out and since when, and what the last
// probe through it found. The agent puts it in the status report, so the console can
// say WHY an exit stopped carrying instead of only that it did.
func (s *TierSelector) RotationVerdicts() map[string]ExitVerdict {
	out := make(map[string]ExitVerdict, len(s.inRotation))
	for _, m := range s.inRotation {
		since, held := s.gate.heldOut[m]
		v := ExitVerdict{HeldOut: held, Since: since}
		if r, fresh := s.freshSample(m); fresh {
			v.Reachable, v.Probed, v.Failing = r.reachable, r.probed, !s.usable(r)
		}
		out[m] = v
	}
	return out
}

// ExitGateHealth reports what keeps the exit gate from doing its job. unapplied:
// mihomo does not route the way the gate wants. noWitness: exits failed the last pass,
// but none did well enough to tell a bad exit from a bad uplink, so none was judged.
func (s *TierSelector) ExitGateHealth() (unapplied, noWitness bool) {
	return s.gate.unapplied, s.gate.noWitness
}

// warmStandby probes every member of the idle reserve so its tunnels stay
// established and its health is known. A dead reserve never pushes clients off the
// primary; it only stops a failover that would land them on it.
//
// The members sampled longest ago go first: a dead one costs a whole timeout, so a
// large sweep may run out of budget, and a fixed order would never reach the last ones.
func (s *TierSelector) warmStandby(ctx context.Context, probe memberProbe, members []string) {
	order := slices.Clone(members)
	slices.SortStableFunc(order, func(a, b string) int {
		return s.samples[a].at.Compare(s.samples[b].at)
	})
	// A blind sample leaves the last result standing until it is stale.
	s.sweep(ctx, probe, order)
	if s.log != nil && s.reserveKnownDead(members) {
		// Worth a warning on its own: there is nowhere to go if the primary fails.
		s.log.Warn("standby tier has no usable member", "members", len(members))
	}
}

// sweep probes the members, several at once, and records the results. Members are
// started in the order given, so the ones the budget does not reach are the last ones.
func (s *TierSelector) sweep(ctx context.Context, probe memberProbe, members []string) {
	type result struct {
		ok, total int
		err       error
	}
	results := make([]result, len(members))
	var next atomic.Int64
	var wg sync.WaitGroup
	for range min(s.sweepWidth, len(members)) {
		wg.Go(func() {
			for {
				i := int(next.Add(1)) - 1
				if i >= len(members) {
					return
				}
				ok, total, err := probe(ctx, members[i])
				results[i] = result{ok, total, err}
			}
		})
	}
	wg.Wait()
	for i, r := range results {
		if r.err == nil {
			s.record(members[i], memberSample{reachable: r.ok, probed: r.total})
		}
	}
}

// record keeps the last probe result of a member.
func (s *TierSelector) record(member string, r memberSample) {
	r.at = s.now()
	s.samples[member], s.swept[member] = r, r
}

// usable reports whether a probe result counts as working.
func (s *TierSelector) usable(r memberSample) bool { return s.reaches(r.reachable, r.probed) }

// knownDown reports whether the last result of a member, if recent, was a failure.
func (s *TierSelector) knownDown(member string) bool {
	r, fresh := s.freshSample(member)
	return fresh && !s.usable(r)
}

// freshSample is the member's last probe result, if recent enough to act on.
func (s *TierSelector) freshSample(member string) (memberSample, bool) {
	r, ok := s.samples[member]
	return r, ok && s.now().Sub(r.at) <= s.reserveFresh
}

// reserveKnownDead reports whether every member of the reserve has a fresh probe
// result and none of them is usable. One member nobody could ask is enough to say
// no: it is unknown, not down, and an unknown reserve beats a dead primary.
func (s *TierSelector) reserveKnownDead(reserve []string) bool {
	for _, m := range reserve {
		if !s.knownDown(m) {
			return false
		}
	}
	return len(reserve) > 0
}

// reserveKnownUsable reports whether a fresh result shows a usable reserve member.
func (s *TierSelector) reserveKnownUsable(reserve []string) bool {
	return slices.ContainsFunc(reserve, func(m string) bool {
		r, fresh := s.freshSample(m)
		return fresh && s.usable(r)
	})
}

// StandbyVerdicts reports the last warm-probe result for each member of the idle
// reserve, by name. A member absent from it has no fresh result, which is not the
// same as healthy; it is empty while the reserve carries traffic.
//
// It is what turns "the standby tier is 2 of 3 usable" — a number nobody can act
// on — into an exit an operator can go and look at.
func (s *TierSelector) StandbyVerdicts() map[string]ExitVerdict {
	out := make(map[string]ExitVerdict, len(s.idleReserve))
	for _, m := range s.idleReserve {
		if r, fresh := s.freshSample(m); fresh {
			// HeldOut stays false on purpose. This member is in no rotation, so there is
			// no rotation to be held out of; what we have is evidence, not a verdict.
			out[m] = ExitVerdict{Reachable: r.reachable, Probed: r.probed, Failing: !s.usable(r)}
		}
	}
	return out
}

// StandbyMemberHealth is StandbyVerdicts reduced to the pass/fail the metric and
// the alert read: did this member reach enough destinations to count as usable.
func (s *TierSelector) StandbyMemberHealth() map[string]bool {
	verdicts := s.StandbyVerdicts()
	out := make(map[string]bool, len(verdicts))
	for m, v := range verdicts {
		out[m] = !v.Failing
	}
	return out
}

// ReserveActive returns the tier decision for this pass: true routes wg-best to
// the reserve tier. With no reserve configured it always returns false: there is nowhere
// to fail over to. The exits are still probed if there are two or more, because the
// same results tell the exit gate which of them to take out of rotation.
func (s *TierSelector) ReserveActive(ctx context.Context, probe memberProbe, primary, reserve []string) (active bool) {
	s.pass++
	clear(s.swept)
	if s.pass == 1 {
		s.restoreState(primary, reserve)
	}
	s.forgetDeparted(primary, reserve)
	// Record which tier this decision puts in front of client traffic, at whichever
	// of the several exits below we leave by. Rotation() then answers without
	// probing — a metrics read must never burn Clash API calls or move hysteresis.
	defer func() {
		s.inRotation, s.idleReserve = primary, reserve
		if active {
			s.inRotation, s.idleReserve = reserve, nil
		}
		s.gate.step(s.inRotation, s.swept, s.usable)
		s.saveState()
	}()
	if len(reserve) == 0 {
		// Nowhere to fail over to. Reset the streaks so a reserve tier added later
		// starts from a clean slate rather than inheriting a stale count.
		s.consecFail, s.consecOK, s.reserveFail = 0, 0, 0
		s.reserveActive = false
		if len(primary) > 1 {
			s.tierUsable(ctx, probe, primary)
		}
		return false
	}
	if len(primary) == 0 {
		// Primary is STARVED, not merely unhealthy — every member is drained
		// (ADR-0010), so there is nothing left to probe and nothing to decide.
		//
		// This must report the RESERVE, not the primary. wgBestGroups falls back to
		// whatever tier is non-empty, so an empty primary already puts live traffic on
		// the reserve; returning false here would make the selector's own view of
		// where traffic goes disagree with what it just rendered, and the reserve would
		// be probed and reported as an idle tier while it carries every client.
		//
		// Streaks reset because there is no primary health signal to accumulate; when
		// primary members return, the normal recovery streak governs the way back.
		s.consecFail, s.consecOK = 0, 0
		s.reserveActive = true
		s.checkActiveReserve(ctx, probe, reserve)
		return true
	}

	usable, known := s.probeTiers(ctx, probe, primary, reserve)
	if !known {
		// Unreachable API: hold the current decision. Flipping on a blind sample is
		// how a control-plane hiccup turns into a data-plane outage.
		return s.reserveActive
	}

	if usable {
		s.consecOK++
		s.consecFail = 0
	} else {
		s.consecFail++
		s.consecOK = 0
	}
	if s.log != nil {
		s.log.Debug("tier decision", "primary_usable", usable, "reserve_active", s.reserveActive,
			"consec_fail", s.consecFail, "consec_ok", s.consecOK, "reserve_fail", s.reserveFail,
			"held_out", len(s.gate.heldOut))
	}

	switch {
	case !s.reserveActive && s.consecFail >= s.failStreak:
		s.failOver(reserve)
	case s.reserveActive && s.consecOK >= s.recoverStreak:
		s.failBack()
	}
	return s.reserveActive
}

// probeTiers takes this pass's samples of both tiers and returns the verdict on the
// primary, whose health decides the next move from either side: "must we leave" or
// "can we go home yet". The active reserve is checked every pass like any tier that
// carries traffic, the idle one is swept on the warm cadence.
//
// Both share one budget, and a dead tier can spend all of it before the other gets
// a single sample. Always in the same order, the second tier would stay unknown for
// as long as the first is dead — a recovered primary never noticed behind a dead
// reserve. So a tier that got nothing goes first next time.
func (s *TierSelector) probeTiers(ctx context.Context, probe memberProbe, primary, reserve []string) (usable, known bool) {
	checkPrimary := func() { usable, known = s.tierUsable(ctx, probe, primary) }
	if !s.reserveActive && !s.sweepDue() {
		checkPrimary()
		return usable, known
	}
	checkReserve := func() {
		if s.reserveActive {
			s.checkActiveReserve(ctx, probe, reserve)
			return
		}
		s.warmStandby(ctx, probe, reserve)
	}

	first, second := checkPrimary, checkReserve
	if s.reserveFirst {
		first, second = checkReserve, checkPrimary
	}
	first()
	firstSamples := len(s.swept)
	second()
	secondStarved := firstSamples > 0 && len(s.swept) == firstSamples

	switch {
	case s.reserveActive:
		if secondStarved {
			s.reserveFirst = !s.reserveFirst
		}
	default:
		// On the primary the reserve goes first only for one sweep, and only while a
		// failover would not already know it has somewhere to go: its dead members
		// must not slow down the verdict on a dying primary.
		s.reserveFirst = secondStarved && !s.reserveFirst && !s.reserveKnownUsable(reserve)
	}
	return usable, known
}

// sweepDue reports whether the idle reserve is probed this pass: on the cadence, on
// the first pass (a fresh process knows nothing about the tier it may need in a
// minute), and right after a sweep that got no budget.
func (s *TierSelector) sweepDue() bool {
	return s.warmEvery > 0 && (s.pass == 1 || s.pass%s.warmEvery == 0 || s.reserveFirst)
}

// checkActiveReserve judges the reserve tier while it carries traffic, by the same
// rules as the primary.
func (s *TierSelector) checkActiveReserve(ctx context.Context, probe memberProbe, reserve []string) {
	usable, known := s.tierUsable(ctx, probe, reserve)
	switch {
	case !known:
	case usable:
		s.reserveFail = 0
	default:
		s.reserveFail++
	}
}

// tierUsable probes every member of the tier and reports whether ANY of them can reach
// enough destinations. One is enough: the exit gate takes the others out of rotation,
// so a tier is "down" only when every member is. known=false means the caller must not
// act on the result: nothing was sampled, or the only hope is a member nobody asked.
//
// Every member, every pass, even though the first good answer settles this question:
// the exit gate needs a result for each of them. mihomo's own check cannot replace it,
// because an exit under a block often still answers the one small URL that check uses.
//
// The order rotates, and members whose last result was a failure go last. A dead one
// costs a whole timeout, so when the budget does not cover a large tier it is the dead
// that go unasked, not a healthy exit whose answer keeps the tier up.
func (s *TierSelector) tierUsable(ctx context.Context, probe memberProbe, members []string) (usable, known bool) {
	start := s.pass % len(members)
	order := slices.Concat(members[start:], members[:start])
	down := make(map[string]bool, len(members))
	for _, m := range members {
		down[m] = s.knownDown(m)
	}
	slices.SortStableFunc(order, func(a, b string) int {
		switch {
		case down[a] == down[b]:
			return 0
		case down[a]:
			return 1
		}
		return -1
	})
	scout := order[0]
	probe, second := s.withSecondChance(probe, scout, down[scout])
	s.sweep(ctx, probe, order)

	works := func(m string) bool { r, asked := s.swept[m]; return asked && s.usable(r) }
	if r, asked := second(); asked && !slices.ContainsFunc(order, works) {
		if s.usable(r) && s.log != nil {
			s.log.Info("exit failed one probe and answered the re-ask",
				"exit", scout, "first", s.swept[scout].reachable, "reask", r.reachable, "of", r.probed)
		}
		s.record(scout, r)
	}
	asked, unknown := false, false
	for _, m := range order {
		r, now := s.swept[m]
		switch {
		case now:
			asked = true
			usable = usable || s.usable(r)
			s.logTurn(m, r, down[m])
		case !down[m]:
			// A member the phase budget never reached is UNKNOWN, not down. Counting it
			// as down lets a tier fail over while a healthy member was never even asked.
			// One that failed when it was last asked keeps that verdict instead, which is
			// what still lets a genuinely dead tier fail over when one pass cannot cover
			// every member.
			unknown = true
		}
	}
	return usable, asked && (usable || !unknown)
}

// logTurn reports a member whose probe result has turned since the last one. It says
// nothing about traffic: whether the exit leaves the rotation is up to the exit gate.
func (s *TierSelector) logTurn(m string, r memberSample, wasDown bool) {
	switch {
	case s.log == nil || wasDown == !s.usable(r):
	case wasDown:
		s.log.Info("exit passes the probe again", "exit", m, "reachable", r.reachable, "probed", r.probed)
	default:
		s.log.Warn("exit failed the probe", "exit", m, "reachable", r.reachable, "probed", r.probed)
	}
}

// reaches reports whether a probe result counts as usable: enough destinations
// answered, with the threshold clamped to how many were actually tried.
func (s *TierSelector) reaches(ok, total int) bool {
	return total > 0 && ok >= min(s.minReachable, total)
}

// withSecondChance wraps the probe of a sweep so that the scout, the first member, is
// asked once more right after it fails, unless another member has worked by then. second
// returns that result once the sweep is over; it counts only if the whole tier failed.
// down says the scout had already failed the time before; then there is no surprise to
// double-check.
//
// One failed sample is weak evidence, and here acting on it moves every client to
// another tier. A single download can fill a master's link, so that one probe of each
// exit reaches 1 of 4 destinations; a member that answers the moment it is asked again
// was never down, it lost a race with a full queue. One member is enough to ask: a
// second timeout for each would only slow the failover a dead tier needs. And it is
// asked during the sweep, not after it, because a large tier that times out leaves no
// budget for one more probe.
//
// With a single exit in the tier there are no slots, and the re-ask also undoes the
// damage of the first one: the failed `delay` call has written alive=false on a member
// of wg-best, and a passing one writes it back within seconds.
//
// A blind sample or re-ask (the phase is out of budget) changes nothing.
func (s *TierSelector) withSecondChance(probe memberProbe, scout string, down bool) (wrapped memberProbe, second func() (memberSample, bool)) {
	var works atomic.Bool
	var again atomic.Pointer[memberSample]
	wrapped = func(ctx context.Context, name string) (int, int, error) {
		ok, total, err := probe(ctx, name)
		switch {
		case err != nil:
			return ok, total, err
		case s.reaches(ok, total):
			works.Store(true)
		case name == scout && !down && !works.Load():
			if ok2, total2, err2 := probe(ctx, name); err2 == nil {
				again.Store(&memberSample{reachable: ok2, probed: total2, reasked: true})
			}
		}
		return ok, total, nil
	}
	second = func() (memberSample, bool) {
		if r := again.Load(); r != nil {
			return *r, true
		}
		return memberSample{}, false
	}
	return wrapped, second
}

// forgetDeparted drops the samples of members that are in neither tier any more — a
// transport switch renames every proxy, and the old names are never probed again.
func (s *TierSelector) forgetDeparted(primary, reserve []string) {
	current := make(map[string]bool, len(primary)+len(reserve))
	for _, m := range primary {
		current[m] = true
	}
	for _, m := range reserve {
		current[m] = true
	}
	for m := range s.samples {
		if !current[m] {
			delete(s.samples, m)
		}
	}
}
