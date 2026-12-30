package master

import (
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/shidoh/wgfleet/internal/mihomo"
)

// The rules that take one exit of the active tier out of rotation. They were chosen by
// simulation: with them steady health, even at 5% probe loss, changes nothing, and an
// exit under a block loses its traffic in about a minute.
const (
	// gateFailStreak is how many counted bad passes in a row take an exit out.
	gateFailStreak = 3
	// gateMassStreak is the same once more than half of a tier would be out. One
	// overloaded exit after another looks like a spreading block, and taking them out
	// quickly only overloads the rest.
	gateMassStreak = 10
	// gateMassTier is the smallest tier with a half to protect: of two exits either
	// may go.
	gateMassTier = 3
	// gateRecoverStreak is how many good passes in a row bring it back.
	gateRecoverStreak = 4
	// gateWitness is how many destinations ANOTHER exit must reach for a bad pass to
	// count. When nobody gets that far, the fault is the master's uplink or the probe
	// destinations, not the exit. An answer to a re-ask is no witness: the exit it is
	// compared with was asked once, before it, over an uplink that may have been full.
	gateWitness = 3
	// gateMinHold is how long an exit stays out, doubled for each time it was taken
	// out in the last gateMemory, up to gateMaxHold.
	gateMinHold = 10 * time.Minute
	gateMaxHold = time.Hour
	gateMemory  = 6 * time.Hour
	// gateFailOpen is how many passes without a usable exit in rotation put every
	// exit back.
	gateFailOpen = 2
)

// exitGate decides which exits of the active tier get new connections. The tier switch
// answers "does any exit work"; this answers "which of them do not" — a tier with one
// blocked exit is up, and without the gate that exit keeps its share of every client's
// sites for as long as the block lasts.
//
// It keeps no file. What is out of rotation is written in mihomo itself, in the slots
// of each exit (mihomo.SlotNames), and a restarted agent reads it back from there.
type exitGate struct {
	log *slog.Logger
	now func() time.Time

	members []string // the active tier, in its own order
	exits   map[string]*gatedExit
	// failOpen counts the passes in a row that found no usable exit in rotation.
	failOpen int
	// noWitness: some exits failed this pass and no bad pass could be counted.
	noWitness bool

	// adopted is set once this process has read what the previous one left in mihomo.
	adopted bool
	// heldOut is what mihomo runs, not what the gate wants: the exits that get no new
	// connections, and since when.
	heldOut map[string]time.Time
	// unapplied: the last read found mihomo routing differently from what is wanted.
	unapplied bool
}

// gatedExit is one exit in the eyes of the gate.
type gatedExit struct {
	bad, good int
	out       *exclusion
	past      []time.Time // when it was taken out, over gateMemory
	asked     bool        // the last pass has a probe result for it
	reached   int
	usable    bool
}

// failed is a bad result, as opposed to none.
func (e *gatedExit) failed() bool { return e.asked && !e.usable }

// works is a good one.
func (e *gatedExit) works() bool { return e.asked && e.usable }

type exclusion struct {
	since, until time.Time
	// standIns get the exit's slots, one each; empty means not chosen yet.
	standIns []string
}

// step takes one pass's probe results of the active tier. An exit without one keeps
// everything it had.
func (g *exitGate) step(members []string, samples map[string]memberSample, usable func(memberSample) bool) {
	g.enter(members)
	g.noWitness = false
	if len(members) < 2 {
		return
	}
	witness, anyFailed := false, false
	for _, m := range members {
		e := g.exits[m]
		var s memberSample
		s, e.asked = samples[m]
		e.usable = e.asked && usable(s)
		e.reached = s.reachable
		witness = witness || e.works() && !s.reasked && s.reachable >= min(gateWitness, s.probed)
		anyFailed = anyFailed || e.failed()
	}
	g.noWitness = anyFailed && !witness
	for _, m := range members {
		switch e := g.exits[m]; {
		case e.works():
			e.good++
			e.bad = 0
		case e.failed():
			e.good = 0
			if witness {
				e.bad++
			}
		}
	}
	g.giveBack()
	g.openUp()
	g.exclude()
}

// enter follows the tier: an exit that is not in it any more, drained or on the idle
// side of a tier switch, has nothing to be held out of. When it was taken out is
// remembered, or a switch there and back would start the holds over.
func (g *exitGate) enter(members []string) {
	g.members = slices.Clone(members)
	oldest := g.now().Add(-gateMemory)
	for m, e := range g.exits {
		e.past = slices.DeleteFunc(e.past, func(t time.Time) bool { return !t.After(oldest) })
		if len(members) > 1 && slices.Contains(members, m) {
			continue
		}
		delete(g.heldOut, m)
		if len(e.past) == 0 {
			delete(g.exits, m)
			continue
		}
		g.exits[m] = &gatedExit{past: e.past}
	}
	for _, m := range members {
		if g.exits[m] == nil {
			g.exits[m] = &gatedExit{}
		}
	}
	if len(members) < 2 {
		// No slots, so there is nothing to adopt, now or later: what mihomo restores with
		// the other tier is an old choice.
		g.failOpen, g.unapplied, g.adopted = 0, false, true
	}
	// The last exit in rotation may have been the one that left.
	if len(members) > 0 && len(g.included()) == 0 {
		g.putAllBack("no exit left in rotation")
	}
}

// included lists the exits that keep their own slots, in tier order.
func (g *exitGate) included() []string {
	return slices.DeleteFunc(slices.Clone(g.members), func(m string) bool { return g.exits[m].out != nil })
}

func (g *exitGate) giveBack() {
	for _, m := range g.members {
		e := g.exits[m]
		if e.out != nil && e.good >= gateRecoverStreak && !g.now().Before(e.out.until) {
			e.out = nil
		}
	}
}

// openUp puts every exit back when none of those in rotation works: a slot pointed at
// a dead exit is no better than its own, and if the tier has a working exit left it is
// one of those held out. Which tier to use is the tier switch's decision.
func (g *exitGate) openUp() {
	unknown := false
	for _, m := range g.included() {
		if g.exits[m].works() {
			g.failOpen = 0
			return
		}
		unknown = unknown || !g.exits[m].asked
	}
	if unknown {
		return
	}
	if g.failOpen++; g.failOpen >= gateFailOpen {
		g.putAllBack("no exit in rotation passes the probe")
	}
}

func (g *exitGate) putAllBack(why string) {
	for _, m := range g.members {
		if e := g.exits[m]; e.out != nil {
			e.out, e.bad, e.good = nil, 0, 0
			if g.log != nil {
				g.log.Warn("putting a held-out exit back into rotation", "exit", m, "why", why)
			}
		}
	}
}

// exclude takes out the exits that have failed for long enough, the longest first, for
// as long as another one in rotation works.
func (g *exitGate) exclude() {
	order := slices.Clone(g.members)
	slices.SortStableFunc(order, func(a, b string) int { return g.exits[b].bad - g.exits[a].bad })
	for _, m := range order {
		e := g.exits[m]
		if e.out != nil || !e.failed() || !slices.ContainsFunc(g.included(), func(o string) bool { return g.exits[o].works() }) {
			continue
		}
		need := gateFailStreak
		if out := len(g.members) - len(g.included()) + 1; len(g.members) >= gateMassTier && 2*out > len(g.members) {
			need = gateMassStreak
		}
		if e.bad >= need {
			g.takeOut(m, nil)
		}
	}
}

// takeOut starts an exclusion. standIns is what the slots already point at, if they do.
func (g *exitGate) takeOut(m string, standIns []string) {
	e, now := g.exits[m], g.now()
	hold := gateMinHold
	for range e.past {
		hold = min(2*hold, gateMaxHold)
	}
	if standIns == nil {
		standIns = make([]string, len(mihomo.SlotNames(m)))
	}
	e.past = append(e.past, now)
	e.out = &exclusion{since: now, until: now.Add(hold), standIns: standIns}
	e.bad, e.good = 0, 0
}

// chooseStandIns fills the slots of the exits that are out. A choice stands until the
// exit behind it fails, leaves the tier or is taken out itself: every change moves
// clients to another address. The one exception is a share that went to a single exit
// for want of another; it is split again once there is a steady one.
func (g *exitGate) chooseStandIns(spread bool) {
	included := g.included()
	pool := slices.DeleteFunc(slices.Clone(included), func(m string) bool { return !g.exits[m].works() })
	if len(pool) == 0 {
		pool = included
	}
	if len(pool) == 0 {
		return
	}
	load := map[string]int{}
	for _, m := range included {
		load[m] = len(mihomo.SlotNames(m))
	}
	lightest := func() string {
		if !spread {
			return pool[0]
		}
		return slices.MinFunc(pool, func(a, b string) int { return load[a] - load[b] })
	}
	stands := func(m string) bool {
		return slices.Contains(included, m) && (slices.Contains(pool, m) || !g.exits[m].failed())
	}
	var out []*exclusion
	for _, m := range g.members {
		if x := g.exits[m].out; x != nil {
			out = append(out, x)
			for i, s := range x.standIns {
				if !stands(s) {
					x.standIns[i] = ""
				} else {
					load[s]++
				}
			}
		}
	}
	for _, x := range out {
		for i := range x.standIns {
			if x.standIns[i] == "" {
				x.standIns[i] = lightest()
				load[x.standIns[i]]++
			}
		}
		// Both slots went to one exit while there was no other. Split them again when that
		// evens the load, but not onto an exit that passes one probe and fails the next.
		first, last := x.standIns[0], len(x.standIns)-1
		to := lightest()
		if spread && x.standIns[last] == first && load[first]-load[to] >= 2 && g.exits[to].good >= gateRecoverStreak {
			load[first]--
			load[to]++
			x.standIns[last] = to
		}
	}
}

// slotChange is one selector to set.
type slotChange struct{ slot, target string }

// review compares what mihomo runs with what the gate wants, and returns the
// difference. It is also where the gate learns what mihomo runs: what a previous agent
// took out, and whether its own exclusions are in effect.
func (g *exitGate) review(sel mihomo.Selection, spread bool) (changes []slotChange) {
	g.unapplied = false
	if len(g.members) < 2 {
		return nil
	}
	g.adopt(sel)
	g.chooseStandIns(spread)
	for _, m := range g.members {
		e := g.exits[m]
		g.observe(m, sel)
		targets, ok := sel.Slots(m)
		if !ok {
			g.unapplied = g.unapplied || e.out != nil
			continue
		}
		for i, slot := range mihomo.SlotNames(m) {
			want := m
			if e.out != nil {
				want = e.out.standIns[i]
			}
			if targets[i] != want {
				changes = append(changes, slotChange{slot: slot, target: want})
			}
		}
	}
	g.unapplied = g.unapplied || len(changes) > 0
	return changes
}

// adopt takes over what the previous process left: an exit whose slots point elsewhere
// is out, with a fresh hold, because there is no telling how much of the old one is
// left. Without it a restart would send clients straight back to a blocked exit.
//
// Once only. Later, a slot that points elsewhere on its own is a stale choice mihomo
// has restored for a tier that came back, and it is set right.
func (g *exitGate) adopt(sel mihomo.Selection) {
	if g.adopted {
		return
	}
	left := map[string][]string{}
	for _, m := range g.members {
		targets, ok := sel.Slots(m)
		if !ok {
			continue
		}
		g.adopted = true
		if g.exits[m].out == nil && slices.ContainsFunc(targets, func(t string) bool { return t != m }) {
			left[m] = targets
		}
	}
	if len(left) >= len(g.included()) {
		return // it would leave no exit in rotation
	}
	for _, m := range slices.Sorted(maps.Keys(left)) {
		g.takeOut(m, left[m])
		if !sel.Routes(m) {
			g.heldOut[m] = g.now()
		}
		if g.log != nil {
			g.log.Info("exit was out of rotation before the agent restarted; keeping it out",
				"exit", m, "until", g.exits[m].out.until)
		}
	}
}

// observe records whether mihomo gives the exit new connections.
func (g *exitGate) observe(m string, sel mihomo.Selection) {
	e := g.exits[m]
	_, was := g.heldOut[m]
	if _, slotted := sel.Slots(m); !slotted || sel.Routes(m) {
		delete(g.heldOut, m)
		if was && g.log != nil {
			g.log.Warn("exit returned to rotation", "exit", m)
		}
		return
	}
	if was {
		return
	}
	g.heldOut[m] = g.now()
	if e.out != nil {
		g.heldOut[m] = e.out.since
		if g.log != nil {
			g.log.Warn("exit taken out of rotation; its share of new connections goes to other exits",
				"exit", m, "reachable", e.reached, "stand_ins", e.out.standIns, "until", e.out.until)
		}
	}
}

// unread is a pass that could not ask mihomo: nothing changes, but an exclusion nobody
// has confirmed is not in effect.
func (g *exitGate) unread() {
	g.unapplied = slices.ContainsFunc(g.members, func(m string) bool {
		_, held := g.heldOut[m]
		return held != (g.exits[m].out != nil)
	})
}
