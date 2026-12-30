package master

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shidoh/wgfleet/internal/domain"
	"github.com/shidoh/wgfleet/internal/mihomo"
)

// --- exclusion ---

// An exit that reaches 1 destination of 4 answers mihomo's own check and keeps its
// share of every client's sites. The master must take the share away after three bad
// passes, without a reload, and without moving anybody else's.
func TestPartiallyBlockedExitStopsCarryingTraffic(t *testing.T) {
	r := newGateRig(t, 3, 0)
	config := r.config()
	before := r.m.groups["wg-best"].Proxies

	r.reach(1, "exit-de-2")
	r.passes(2)
	r.wantOut("after two bad passes")
	r.pass()
	r.wantOut("after three bad passes", "exit-de-2")

	if got, want := r.m.shares(), map[string]int{"exit-de-1": 3, "exit-de-3": 3}; !maps.Equal(got, want) {
		t.Errorf("shares = %v, want the two of exit-de-2 spread over the others: %v", got, want)
	}
	// The hash picks a member by its position, so an unchanged list whose other members
	// still point at their own exits moves no other site.
	if !slices.Equal(r.m.groups["wg-best"].Proxies, before) {
		t.Errorf("wg-best members changed from %v to %v", before, r.m.groups["wg-best"].Proxies)
	}
	for _, member := range before {
		if !strings.Contains(member, "exit-de-2") && !strings.Contains(member, r.m.now(member)) {
			t.Errorf("%s, which is not about exit-de-2, now points at %s", member, r.m.now(member))
		}
	}
	if changed := r.config() != config; changed || r.m.reloads != 0 {
		t.Errorf("%d reloads, config changed = %v; want neither", r.m.reloads, changed)
	}
	if !r.in.Tier.Rotation()["exit-de-2"] {
		t.Errorf("the exclusion is not reported: %v", r.in.Tier.Rotation())
	}
}

// Whatever does not make an exit bad changes nothing: no reload, no selection call.
func TestExitGateLeavesTheRotationAlone(t *testing.T) {
	for name, drive := range map[string]func(*gateRig){
		"steady health": func(r *gateRig) { r.passes(200) },
		"half the destinations is still usable": func(r *gateRig) {
			r.reach(2, "exit-de-2")
			r.passes(50)
		},
		"two bad passes, then a good one, over and over": func(r *gateRig) {
			for range 20 {
				r.reach(1, "exit-de-2")
				r.passes(2)
				r.reach(4, "exit-de-2")
				r.pass()
			}
		},
		"every exit bad": func(r *gateRig) {
			r.reach(1, "exit-de-1", "exit-de-2", "exit-de-3")
			r.passes(50)
		},
		// The others reach half of the destinations: that is the uplink or the
		// destinations, not the one exit that does a little worse.
		"no other exit does well": func(r *gateRig) {
			r.reach(1, "exit-de-2")
			r.reach(2, "exit-de-1", "exit-de-3")
			r.passes(50)
		},
		"the API does not answer": func(r *gateRig) {
			r.reach(1, "exit-de-2")
			r.passes(2)
			r.m.down.Store(true)
			r.passes(50)
			r.m.down.Store(false)
			r.reach(4, "exit-de-2")
			r.passes(5)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newGateRig(t, 3, 0)
			drive(r)
			r.wantOut("at the end")
			if r.m.selects != 0 || r.m.reloads != 0 {
				t.Errorf("%d selection calls and %d reloads, want none", r.m.selects, r.m.reloads)
			}
			if out := r.in.Tier.Rotation(); out["exit-de-1"] || out["exit-de-2"] || out["exit-de-3"] {
				t.Errorf("reported as held out: %v", out)
			}
		})
	}
}

// A download that fills the master's link makes every exit fail its first probe, and the
// one that is asked again answers. That exit works, but it is no witness against the
// others: they were asked while the link was full, it was asked a moment later.
func TestAFullUplinkTakesNoExitOut(t *testing.T) {
	for _, n := range []int{2, 3, 5} {
		t.Run(fmt.Sprintf("%d exits", n), func(t *testing.T) {
			r := newGateRig(t, n, 0)
			r.m.lossy = true
			for pass := 1; pass <= 40; pass++ {
				r.pass()
				r.wantOut(fmt.Sprintf("after %d passes over a full uplink", pass))
			}
			if _, noWitness := r.in.Tier.ExitGateHealth(); !noWitness {
				t.Error("exits fail with nobody to compare them with, and nothing says so")
			}
		})
	}
}

// The same with a blocked exit already out: the exit left in rotation answers when it is
// asked again, so clients stay on it rather than go back to the blocked one.
func TestAFullUplinkDoesNotBringABlockedExitBack(t *testing.T) {
	r := newGateRig(t, 2, 0)
	r.reach(1, "exit-de-2")
	r.passes(3)
	r.wantOut("after three bad passes", "exit-de-2")
	r.m.lossy = true
	for pass := 1; pass <= 40; pass++ {
		r.pass()
		r.wantOut(fmt.Sprintf("after %d passes over a full uplink", pass), "exit-de-2")
	}
}

// A pass that could not ask is neither good nor bad: the count goes on after it.
func TestBlindPassesFreezeTheCount(t *testing.T) {
	r := newGateRig(t, 3, 0)
	r.reach(1, "exit-de-2")
	r.passes(2)
	r.m.down.Store(true)
	r.passes(10)
	r.wantOut("while the API is down")
	r.m.down.Store(false)
	r.pass()
	r.wantOut("after the third pass that counts", "exit-de-2")
}

// The last exit that works keeps its traffic, whatever happens to the others and
// however it does itself afterwards.
func TestLastWorkingExitIsNeverTakenOut(t *testing.T) {
	for _, n := range []int{2, 5} {
		t.Run(fmt.Sprintf("%d exits", n), func(t *testing.T) {
			r := newGateRig(t, n, 0)
			var others []string
			for i := 2; i <= n; i++ {
				others = append(others, fmt.Sprintf("exit-de-%d", i))
			}
			r.reach(0, others...)
			r.passes(40)
			r.wantOut("with one exit left", others...)
			if got := r.m.shares()["exit-de-1"]; got != 2*n {
				t.Errorf("exit-de-1 has %d shares of %d", got, 2*n)
			}
			r.reach(0, "exit-de-1")
			for range 40 {
				r.pass()
				if len(r.m.shares()) == 0 || !r.carries("exit-de-1") {
					t.Fatalf("the last exit lost its traffic: %v", r.m.shares())
				}
			}
		})
	}
}

// What counts is that another exit IN ROTATION works at this moment: one that is held
// out takes no clients, and one that has just failed cannot take them.
func TestExitStaysWhenTheRestOfTheRotationFails(t *testing.T) {
	r := newGateRig(t, 3, 0)
	r.reach(1, "exit-de-3")
	r.passes(3)
	r.reach(4, "exit-de-3") // works again, but its hold is not over
	r.reach(1, "exit-de-2")
	r.passes(9)
	r.reach(0, "exit-de-1")
	r.pass() // the tenth bad pass of exit-de-2
	r.wantOut("with nobody left to take its clients", "exit-de-3")
}

// Draining the only exit in rotation brings the held-out ones back at once.
func TestDrainingTheLastExitInRotationPutsTheOthersBack(t *testing.T) {
	r := newGateRig(t, 3, 0)
	r.reach(1, "exit-de-1", "exit-de-2")
	r.passes(10)
	r.wantOut("after ten bad passes", "exit-de-1", "exit-de-2")
	r.tunnel("exit-de-3").Drained = true
	r.pass()
	r.wantOut("after the drain")
	if out := r.in.Tier.Rotation(); out["exit-de-1"] || out["exit-de-2"] {
		t.Errorf("reported as held out: %v", out)
	}
	if unapplied, _ := r.in.Tier.ExitGateHealth(); unapplied {
		t.Error("still wants an exclusion that mihomo cannot apply")
	}
}

// More than half of a tier leaves only on much longer evidence.
func TestSecondHalfOfTheTierNeedsMoreEvidence(t *testing.T) {
	r := newGateRig(t, 5, 0)
	bad := []string{"exit-de-1", "exit-de-2", "exit-de-3"}
	r.reach(1, bad...)
	r.passes(3)
	r.wantOut("after 3 bad passes", bad[:2]...)
	r.passes(6)
	r.wantOut("after 9 bad passes", bad[:2]...)
	r.pass()
	r.wantOut("after 10 bad passes", bad...)
}

// Every exclusion in the last six hours doubles the next hold, up to an hour.
func TestExitHoldDoublesUpToAnHour(t *testing.T) {
	r := newGateRig(t, 3, 0)
	var holds []time.Duration
	exclusion := func() {
		r.reach(1, "exit-de-2")
		r.passes(3)
		r.wantOut("after three bad passes", "exit-de-2")
		r.reach(4, "exit-de-2")
		holds = append(holds, time.Duration(r.passesUntilBack("exit-de-2", 200))*30*time.Second)
	}
	for range 5 {
		exclusion()
	}
	r.clock = r.clock.Add(6 * time.Hour)
	exclusion()
	want := []time.Duration{10 * time.Minute, 20 * time.Minute, 40 * time.Minute, time.Hour, time.Hour, 10 * time.Minute}
	if !slices.Equal(holds, want) {
		t.Errorf("holds = %v, want %v", holds, want)
	}
	if r.m.reloads != 0 {
		t.Errorf("%d reloads, want none", r.m.reloads)
	}
}

// Once the hold is over the exit still has to pass four probes in a row.
func TestExitReturnsOnlyAfterFourGoodPasses(t *testing.T) {
	r := newGateRig(t, 3, 0)
	r.reach(1, "exit-de-2")
	r.passes(60) // half an hour, three times the hold
	r.wantOut("still blocked after the hold", "exit-de-2")
	r.reach(4, "exit-de-2")
	r.passes(3)
	r.reach(1, "exit-de-2")
	r.pass()
	r.reach(4, "exit-de-2")
	if got := r.passesUntilBack("exit-de-2", 10); got != 4 {
		t.Errorf("back after %d good passes, want 4", got)
	}
	want := map[string]int{"exit-de-1": 2, "exit-de-2": 2, "exit-de-3": 2}
	if got := r.m.shares(); !maps.Equal(got, want) {
		t.Errorf("shares = %v, want everybody's own back: %v", got, want)
	}
}

// When the exits left in rotation fail too, a held-out one that works is the better
// place for clients, whatever is left of its hold.
func TestHeldOutExitsReturnWhenNoOtherWorks(t *testing.T) {
	r := newGateRig(t, 2, 0)
	r.reach(1, "exit-de-2")
	r.passes(3)
	r.wantOut("after three bad passes", "exit-de-2")
	r.reach(4, "exit-de-2")
	r.reach(0, "exit-de-1")
	r.pass()
	r.wantOut("after one pass without a working exit in rotation", "exit-de-2")
	r.pass()
	r.wantOut("after two")
	r.passes(2)
	r.wantOut("once the dead one has failed long enough", "exit-de-1")
}

// url-test and fallback send everything through one exit, so there is no load to split.
func TestSingleExitStrategiesUseTheFirstWorkingStandIn(t *testing.T) {
	for _, balance := range []string{"url-test", "fallback"} {
		t.Run(balance, func(t *testing.T) {
			r := newGateRig(t, 4, 0)
			r.spec.Master.Balance = balance
			r.passes(5)
			if out := r.in.Tier.Rotation(); out["exit-de-1"] || out["exit-de-2"] || out["exit-de-3"] || out["exit-de-4"] {
				t.Errorf("healthy exits that are not the chosen one read as held out: %v", out)
			}
			r.reach(1, "exit-de-1")
			r.passes(3)
			if out := r.in.Tier.Rotation(); !maps.Equal(out, map[string]bool{"exit-de-1": true, "exit-de-2": false, "exit-de-3": false, "exit-de-4": false}) {
				t.Errorf("rotation = %v, want only exit-de-1 out", out)
			}
			if got, want := r.m.shares(), map[string]int{"exit-de-2": 4, "exit-de-3": 2, "exit-de-4": 2}; !maps.Equal(got, want) {
				t.Errorf("shares = %v, want %v", got, want)
			}
		})
	}
}

// --- the reserve tier ---

// The reserve is judged by the same rules while it carries traffic, and going back to
// the primary starts clean even though mihomo remembers the old choices.
func TestExitGateFollowsTheActiveTier(t *testing.T) {
	r := newGateRig(t, 2, 3)
	r.reach(1, "exit-de-2")
	r.passes(3)
	r.wantOut("on the primary", "exit-de-2")

	r.reach(0, "exit-de-1", "exit-de-2")
	r.passes(4)
	if !r.in.Tier.ReserveIsActive() {
		t.Fatal("the whole primary is down and the reserve is not in use")
	}
	r.wantOut("on the reserve")
	r.reach(1, "exit-nl-2")
	r.passes(3)
	r.wantOut("on the reserve, with one of it blocked", "exit-nl-2")
	if out := r.in.Tier.Rotation(); !maps.Equal(out, map[string]bool{"exit-nl-1": false, "exit-nl-2": true, "exit-nl-3": false}) {
		t.Errorf("rotation = %v", out)
	}

	r.reach(4, "exit-de-1", "exit-de-2")
	for range 60 {
		if r.pass(); !r.in.Tier.ReserveIsActive() {
			r.pass()
			r.wantOut("back on the healthy primary")
			return
		}
	}
	t.Fatal("never returned to the primary")
}

// --- restarts ---

// What is out of rotation is written in mihomo, so a new agent process finds it there:
// it must not send clients back, and it holds nobody else out.
func TestAgentRestartKeepsTheExitOut(t *testing.T) {
	r := newGateRig(t, 3, 0)
	r.reach(1, "exit-de-2")
	r.passes(3)
	r.passes(10) // half of the hold
	before := maps.Clone(r.m.cache)

	r.restartAgent()
	r.reach(4, "exit-de-2")
	r.m.selects = 0
	r.pass()
	r.wantOut("right after the restart", "exit-de-2")
	if !r.in.Tier.Rotation()["exit-de-2"] {
		t.Errorf("the exclusion is not reported after a restart: %v", r.in.Tier.Rotation())
	}
	r.passes(19)
	r.wantOut("until a whole new hold has passed", "exit-de-2")
	if r.m.selects != 0 || !maps.Equal(r.m.cache, before) {
		t.Errorf("%d selection calls after the restart, want none", r.m.selects)
	}
	r.pass()
	r.wantOut("after the hold")
}

// The same with a restart while the tier has a single exit, which has no slots to read:
// what mihomo restores when the other tier comes back is old, not an exclusion.
func TestAgentRestartOnASingleExitAdoptsNoOldChoice(t *testing.T) {
	r := newGateRig(t, 3, 1)
	r.reach(1, "exit-de-2")
	r.passes(3)
	r.wantOut("on the primary", "exit-de-2")
	r.reach(0, "exit-de-1", "exit-de-2", "exit-de-3")
	r.passes(4)
	r.wantOut("on the reserve")
	r.restartAgent()
	r.reach(4, "exit-de-1", "exit-de-2", "exit-de-3")
	for range 60 {
		if r.pass(); !r.in.Tier.ReserveIsActive() {
			r.wantOut("back on the healthy primary")
			return
		}
	}
	t.Fatal("never returned to the primary")
}

func TestAgentRestartHoldsNoHealthyExitOut(t *testing.T) {
	r := newGateRig(t, 3, 0)
	r.passes(5)
	r.restartAgent()
	r.passes(30)
	r.wantOut("after a restart in steady health")
	if r.m.selects != 0 || r.m.reloads != 0 {
		t.Errorf("%d selection calls and %d reloads, want none", r.m.selects, r.m.reloads)
	}
}

// Every slot pointing elsewhere cannot be an exclusion: somebody has to be in rotation.
func TestAgentRestartNeverAdoptsAnEmptyRotation(t *testing.T) {
	r := newGateRig(t, 2, 0)
	for exit, other := range map[string]string{"exit-de-1": "exit-de-2", "exit-de-2": "exit-de-1"} {
		for _, slot := range mihomo.SlotNames(exit) {
			r.m.cache[slot] = other
		}
	}
	r.restartAgent()
	r.pass()
	r.wantOut("after the restart")
	for slot, exit := range r.m.cache {
		if !strings.Contains(slot, exit) {
			t.Errorf("%s still points at %s", slot, exit)
		}
	}
}

// mihomo that lost its cache starts with every slot on its own exit.
func TestSelectionIsSetAgainAfterMihomoLosesIt(t *testing.T) {
	r := newGateRig(t, 3, 0)
	r.reach(1, "exit-de-2")
	r.passes(3)
	clear(r.m.cache)
	r.wantOut("mihomo forgot")
	r.pass()
	r.wantOut("one pass later", "exit-de-2")
}

// --- stand-ins ---

func TestStandInIsReplacedInTheSamePass(t *testing.T) {
	setup := func(t *testing.T) *gateRig {
		r := newGateRig(t, 4, 0)
		r.reach(1, "exit-de-1")
		r.passes(3)
		if got, want := r.m.shares(), map[string]int{"exit-de-2": 3, "exit-de-3": 3, "exit-de-4": 2}; !maps.Equal(got, want) {
			t.Fatalf("shares = %v, want %v", got, want)
		}
		return r
	}
	t.Run("it fails the probe", func(t *testing.T) {
		r := setup(t)
		r.reach(0, "exit-de-3")
		r.pass()
		if got, want := r.m.shares(), map[string]int{"exit-de-2": 3, "exit-de-3": 2, "exit-de-4": 3}; !maps.Equal(got, want) {
			t.Errorf("shares = %v, want exit-de-3 down to its own: %v", got, want)
		}
	})
	t.Run("it is drained", func(t *testing.T) {
		r := setup(t)
		r.tunnel("exit-de-3").Drained = true
		r.pass()
		if got, want := r.m.shares(), map[string]int{"exit-de-2": 3, "exit-de-4": 3}; !maps.Equal(got, want) {
			t.Errorf("shares = %v, want %v", got, want)
		}
	})
}

// With one exit left both shares go there; the first one to return takes its part.
func TestSharesSplitAgainWhenAnExitReturns(t *testing.T) {
	r := newGateRig(t, 3, 0)
	r.reach(1, "exit-de-1", "exit-de-2")
	r.passes(10)
	if got, want := r.m.shares(), map[string]int{"exit-de-3": 6}; !maps.Equal(got, want) {
		t.Fatalf("shares = %v, want %v", got, want)
	}
	r.reach(4, "exit-de-1")
	r.passesUntilBack("exit-de-1", 30)
	if got, want := r.m.shares(), map[string]int{"exit-de-1": 3, "exit-de-3": 3}; !maps.Equal(got, want) {
		t.Errorf("shares = %v, want %v", got, want)
	}
}

// An exit that fails every other pass stops being a stand-in and does not become one
// again: every change gives the clients of that share another address.
func TestUnsteadyExitDoesNotGetItsShareBack(t *testing.T) {
	r := newGateRig(t, 3, 0)
	r.reach(1, "exit-de-1")
	r.passes(3)
	r.m.selects = 0
	for range 10 {
		r.reach(1, "exit-de-2")
		r.pass()
		r.reach(4, "exit-de-2")
		r.pass()
	}
	if r.m.selects != 1 {
		t.Errorf("%d selection calls while one stand-in fails every other pass, want 1", r.m.selects)
	}
	r.passes(4)
	if got, want := r.m.shares(), map[string]int{"exit-de-2": 3, "exit-de-3": 3}; !maps.Equal(got, want) {
		t.Errorf("shares = %v once it is steady, want %v", got, want)
	}
}

// --- when mihomo does not do as told ---

// An exclusion that is not in effect must not be reported as one: the operator would
// read that clients are safe while they still go through the blocked exit.
func TestExclusionMihomoDoesNotApplyIsNotReported(t *testing.T) {
	for name, tc := range map[string]struct {
		breakIt, fixIt func(*gateRig)
	}{
		"no such slot":  {func(r *gateRig) { r.m.refuse = http.StatusNotFound }, func(r *gateRig) { r.m.refuse = 0 }},
		"wrong secret":  {func(r *gateRig) { r.m.refuse = http.StatusUnauthorized }, func(r *gateRig) { r.m.refuse = 0 }},
		"no read right": {func(r *gateRig) { r.m.unread = http.StatusUnauthorized }, func(r *gateRig) { r.m.unread = 0 }},
		"groups are overridden": {
			func(r *gateRig) {
				r.spec.Master.Custom.Overrides = map[string]any{"proxy-groups": []any{map[string]any{
					"name": "wg-best", "type": "load-balance", "proxies": []any{"exit-de-1", "exit-de-2", "exit-de-3"}}}}
			},
			func(r *gateRig) { r.spec.Master.Custom = domain.CustomConfig{} },
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newGateRig(t, 3, 0)
			tc.breakIt(r)
			r.reach(1, "exit-de-2")
			r.passes(5)
			r.wantOut("mihomo routes as before")
			if v := r.in.Tier.RotationVerdicts()["exit-de-2"]; v.HeldOut || !v.Failing {
				t.Errorf("verdict = %+v, want failing and still in rotation", v)
			}
			if unapplied, _ := r.in.Tier.ExitGateHealth(); !unapplied {
				t.Error("nothing says that the exclusion is not in effect")
			}

			tc.fixIt(r)
			r.pass()
			r.wantOut("once mihomo does as told", "exit-de-2")
			if unapplied, _ := r.in.Tier.ExitGateHealth(); unapplied || !r.in.Tier.Rotation()["exit-de-2"] {
				t.Errorf("unapplied = %v, rotation = %v", unapplied, r.in.Tier.Rotation())
			}
		})
	}
}

// An exclusion that WAS in effect stays reported while the API is silent: mihomo keeps
// the selection whether or not it answers.
func TestExclusionStaysReportedWhileTheAPIIsDown(t *testing.T) {
	r := newGateRig(t, 3, 0)
	r.reach(1, "exit-de-2")
	r.passes(3)
	r.m.down.Store(true)
	r.passes(30)
	r.wantOut("API down", "exit-de-2")
	if !r.in.Tier.Rotation()["exit-de-2"] {
		t.Errorf("rotation = %v", r.in.Tier.Rotation())
	}
	r.m.down.Store(false)
	r.m.selects = 0
	r.pass()
	r.wantOut("API back", "exit-de-2")
	if r.m.selects != 0 {
		t.Errorf("%d selection calls after the silence, want none", r.m.selects)
	}
}

// --- the sweep ---

// Ten dead exits cost sixty seconds one after another. Every one is asked, inside the
// budget of the probing phase (pass fails the test when it is overrun).
func TestSweepOfADeadTierFitsTheBudget(t *testing.T) {
	var exits []string
	for i := range 10 {
		exits = append(exits, fmt.Sprintf("exit-de-%d", i+1))
	}
	sim := newTierSim(t, exits, nil)
	sim.set(0, exits...)
	sim.pass()
	for exit, v := range sim.sel.RotationVerdicts() {
		if v.Probed == 0 {
			t.Errorf("%s was not asked", exit)
		}
	}
	if sim.spent < simDeadCost {
		t.Errorf("the pass took %v, less than one dead exit does", sim.spent)
	}
}

// --- what is reported ---

func TestMissingWitnessIsReported(t *testing.T) {
	r := newGateRig(t, 3, 0)
	r.reach(1, "exit-de-1", "exit-de-2", "exit-de-3")
	r.pass()
	if _, noWitness := r.in.Tier.ExitGateHealth(); !noWitness {
		t.Error("three failing exits and nobody to compare them with, and nothing says so")
	}
	r.reach(4, "exit-de-1")
	r.pass()
	if _, noWitness := r.in.Tier.ExitGateHealth(); noWitness {
		t.Error("exit-de-1 passes, so the others are judged")
	}
}
