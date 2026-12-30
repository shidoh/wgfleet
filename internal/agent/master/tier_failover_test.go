package master

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	yaml "go.yaml.in/yaml/v3"

	"github.com/shidoh/wgfleet/internal/agent/reconcile"
	"github.com/shidoh/wgfleet/internal/domain"
	"github.com/shidoh/wgfleet/internal/mihomo"
)

// tierSim drives a selector the way the agent does: one pass every 30 s, and a
// probing phase where every member costs time out of one shared budget. The time
// matters. A dead member takes a whole timeout to say so, which is what leaves the
// tier probed second with no sample at all — a table-driven probe answers for free and
// cannot show it. Each pass runs in a synctest bubble, so members probed at once cost
// the time of one, on a clock that waits for nobody.
type tierSim struct {
	t       *testing.T
	sel     *TierSelector
	now     time.Time
	reach   map[string]int  // destinations reached, out of 4
	blind   map[string]bool // members whose probe errors
	lossy   map[string]bool // members that miss the first probe of every pass
	apiDown bool
	primary []string
	reserve []string
	flips   int
	spent   time.Duration // what the last pass spent on probing
}

const (
	simInterval  = 30 * time.Second
	simDeadCost  = 6 * time.Second // the delay test's own timeout
	simAliveCost = 50 * time.Millisecond
)

func newTierSim(t *testing.T, primary, reserve []string) *tierSim {
	t.Helper()
	sim := &tierSim{t: t, now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		reach: map[string]int{}, blind: map[string]bool{}, lossy: map[string]bool{}, primary: primary, reserve: reserve}
	sim.set(4, primary...)
	sim.set(4, reserve...)
	sim.use(NewTierSelector(nil))
	return sim
}

func (sim *tierSim) use(sel *TierSelector) {
	sel.now = func() time.Time { return sim.now }
	sim.sel = sel
}

func (sim *tierSim) set(reach int, members ...string) {
	for _, m := range members {
		sim.reach[m] = reach
	}
}

// pass runs one reconcile pass and moves the clock to the start of the next one.
func (sim *tierSim) pass() (active bool) {
	sim.t.Helper()
	start, was := sim.now, sim.sel.ReserveIsActive()
	synctest.Test(sim.t, func(*testing.T) {
		began := time.Now()
		var mu sync.Mutex
		missed := map[string]bool{}
		sim.sel.now = func() time.Time { return start.Add(time.Since(began)) }
		probe := budgetedProbe(context.Background(), began.Add(mihomo.ProbePhaseBudget), mihomo.ProbeAttemptBudget,
			func(_ context.Context, name string) (int, int, error) {
				if sim.apiDown || sim.blind[name] {
					return 0, 0, errors.New("clash API unreachable")
				}
				mu.Lock()
				lost := sim.lossy[name] && !missed[name]
				missed[name] = true
				mu.Unlock()
				if lost {
					time.Sleep(simDeadCost)
					return 1, 4, nil
				}
				if sim.reach[name] < 4 {
					time.Sleep(simDeadCost)
				} else {
					time.Sleep(simAliveCost)
				}
				return sim.reach[name], 4, nil
			})
		active = sim.sel.ReserveActive(context.Background(), probe, sim.primary, sim.reserve)
		sim.spent = time.Since(began)
	})
	if active != was {
		sim.flips++
	}
	if sim.spent > mihomo.ProbePhaseBudget {
		sim.t.Fatalf("probing took %v, over the %v budget", sim.spent, mihomo.ProbePhaseBudget)
	}
	sim.now = start.Add(simInterval)
	sim.sel.now = func() time.Time { return sim.now }
	return active
}

func (sim *tierSim) run(d time.Duration) (active bool) {
	sim.t.Helper()
	for range int(d / simInterval) {
		active = sim.pass()
	}
	return active
}

// passesUntil counts passes until the tier is the wanted one; limit is a failure.
func (sim *tierSim) passesUntil(reserveActive bool, limit int) int {
	sim.t.Helper()
	for i := 1; i <= limit; i++ {
		if sim.pass() == reserveActive {
			return i
		}
	}
	sim.t.Fatalf("reserve active is still %v after %d passes", !reserveActive, limit)
	return 0
}

// returnsAfter asserts how long the return to the primary takes from here. A switch
// is stamped when its probes are done, some seconds into the pass, so a hold ends on
// the pass after the round number.
func (sim *tierSim) returnsAfter(want time.Duration) {
	sim.t.Helper()
	got := time.Duration(sim.passesUntil(false, 200)) * simInterval
	if got < want || got > want+simInterval {
		sim.t.Fatalf("returned to the primary after %v, want %v", got, want)
	}
}

var (
	simPrimary = []string{"exit-de-1", "exit-de-2", "exit-de-3"}
	simOne     = []string{"exit-de-1"}
	simReserve = []string{"exit-nl-1"}
)

// --- the reserve is known to be dead ---

func TestTierStaysOffAReserveItsWarmProbeFoundDead(t *testing.T) {
	for _, members := range [][]string{simOne, simPrimary} {
		sim := newTierSim(t, members, simReserve)
		sim.set(0, simReserve...)
		sim.run(5 * time.Minute)

		// A download fills the master's link: every primary answers one destination.
		sim.set(1, members...)
		for i := range 4 {
			if sim.pass() {
				t.Fatalf("%d primaries, pass %d: moved every client to a tier known to be dead", len(members), i)
			}
		}
		sim.set(4, members...)
		if sim.run(15 * time.Minute); sim.flips != 0 {
			t.Fatalf("%d primaries: %d tier changes, want none", len(members), sim.flips)
		}
	}
}

// Dead primaries eat the whole probing budget, so the reserve gets no sample. That
// must neither erase the verdict that it is dead nor hide that it has recovered.
func TestTierBothDeadHoldsAndFollowsWhicheverRecovers(t *testing.T) {
	reserve := []string{"exit-nl-1", "exit-nl-2", "exit-nl-3"}
	t.Run("reserve first", func(t *testing.T) {
		sim := newTierSim(t, simPrimary, reserve)
		sim.set(0, reserve...)
		sim.run(5 * time.Minute)
		sim.set(0, simPrimary...)
		if sim.run(time.Hour); sim.flips != 0 {
			t.Fatalf("%d tier changes with both tiers dead, want none", sim.flips)
		}
		sim.set(4, "exit-nl-3")
		if n := sim.passesUntil(true, 12); n > 6 {
			t.Errorf("took %d passes to use the recovered reserve, want at most 6", n)
		}
	})
	t.Run("primary first", func(t *testing.T) {
		sim := newTierSim(t, simPrimary, reserve)
		sim.set(0, simPrimary...)
		sim.passesUntil(true, 6)
		sim.set(0, reserve...)
		if sim.run(time.Hour); sim.flips != 1 {
			t.Fatalf("%d tier changes, want only the first failover", sim.flips)
		}
		sim.set(4, "exit-de-3")
		if n := sim.passesUntil(false, 20); n > 12 {
			t.Errorf("took %d passes to use the recovered primary, want at most 12", n)
		}
	})
}

func TestTierUnknownOrStaleReserveDoesNotBlockFailover(t *testing.T) {
	t.Run("never sampled", func(t *testing.T) {
		sim := newTierSim(t, simOne, simReserve)
		sim.blind[simReserve[0]] = true
		sim.run(5 * time.Minute)
		sim.set(0, simOne...)
		sim.passesUntil(true, defaultTierFailStreak)
	})
	t.Run("stale", func(t *testing.T) {
		sim := newTierSim(t, simOne, simReserve)
		sim.set(0, simReserve...)
		sim.run(5 * time.Minute)
		sim.blind[simReserve[0]] = true
		sim.run(10 * time.Minute)
		sim.set(0, simOne...)
		sim.passesUntil(true, defaultTierFailStreak)
	})
	t.Run("one member never sampled", func(t *testing.T) {
		sim := newTierSim(t, simOne, []string{"exit-nl-1", "exit-nl-2"})
		sim.set(0, "exit-nl-1")
		sim.blind["exit-nl-2"] = true
		sim.run(5 * time.Minute)
		sim.set(0, simOne...)
		sim.passesUntil(true, defaultTierFailStreak)
	})
}

// --- the reserve dies while it carries traffic ---

func TestTierLeavesADeadReserveWithoutWaitingForTheHold(t *testing.T) {
	sim := newTierSim(t, simPrimary, simReserve)
	sim.set(0, simPrimary...)
	sim.passesUntil(true, 6)
	sim.set(4, "exit-de-2") // one primary is back, two still burn budget
	if !sim.run(4 * time.Minute) {
		t.Fatal("returned inside the hold with a healthy reserve")
	}
	sim.set(0, simReserve...)
	if n := sim.passesUntil(false, 10); n < defaultTierFailStreak || n > 6 {
		t.Errorf("left the dead reserve after %d passes, want %d to 6", n, defaultTierFailStreak)
	}
}

func TestTierOneBadPassDoesNotLeaveTheReserve(t *testing.T) {
	sim := newTierSim(t, simOne, simReserve)
	sim.set(0, simOne...)
	sim.passesUntil(true, 3)
	sim.set(4, simOne...)
	sim.run(3 * time.Minute)
	sim.set(0, simReserve...)
	sim.pass()
	sim.set(4, simReserve...)
	if !sim.run(2 * time.Minute) {
		t.Error("one failed pass on the reserve must not move clients")
	}
}

// Whatever the size of the tiers and whichever members are dead, clients end up on a
// tier that works when there is one, from either side, inside the probing budget.
func TestTierEndsOnAWorkingTierWhateverTheShape(t *testing.T) {
	names := func(prefix string, n int) (out []string) {
		for i := range n {
			out = append(out, fmt.Sprintf("%s-%d", prefix, i+1))
		}
		return out
	}
	for size := range 5 * 5 * 3 * 3 * 2 {
		nPrimary, nReserve := size%5+1, size/5%5+1
		primaryAlive, reserveAlive := min(size/25%3, nPrimary), min(size/75%3, nReserve)
		fromReserve := size/225 == 1
		sim := newTierSim(t, names("exit-de", nPrimary), names("exit-nl", nReserve))
		sim.run(2 * time.Minute)
		if fromReserve {
			sim.set(0, sim.primary...)
			sim.passesUntil(true, 20)
		}
		sim.set(4, sim.primary...)
		sim.set(0, sim.primary[primaryAlive:]...)
		sim.set(0, sim.reserve[reserveAlive:]...)
		onReserve := sim.run(20 * time.Minute)

		if primaryAlive == 0 && reserveAlive == 0 {
			continue
		}
		if onReserve != (primaryAlive == 0) {
			t.Errorf("primary %d/%d alive, reserve %d/%d alive, started on reserve=%v: on reserve=%v",
				primaryAlive, nPrimary, reserveAlive, nReserve, fromReserve, onReserve)
		}
	}
}

// A download that fills the master's link makes every exit miss one probe, each by a
// whole timeout. An exit that answers when asked again keeps the tier, however large it
// is: the second chance must fit into the budget the first round has eaten into.
func TestTierSurvivesALostProbeOfEveryExit(t *testing.T) {
	for n := 1; n <= 10; n++ {
		var exits []string
		for i := range n {
			exits = append(exits, fmt.Sprintf("exit-de-%d", i+1))
		}
		sim := newTierSim(t, exits, simReserve)
		sim.run(2 * time.Minute)
		for _, e := range exits {
			sim.lossy[e] = true
		}
		sim.run(10 * time.Minute)
		if sim.flips != 0 {
			t.Errorf("%d exits: %d tier switches, want none", n, sim.flips)
		}
	}
}

// Dead members of a reserve that has a usable one must not take probing time from
// the verdict on a dying primary: that would only prolong the outage.
func TestTierPartlyDeadReserveDoesNotSlowFailover(t *testing.T) {
	failover := func(deadReserve ...string) int {
		sim := newTierSim(t, []string{"exit-de-1", "exit-de-2", "exit-de-3", "exit-de-4", "exit-de-5", "exit-de-6"},
			[]string{"exit-nl-1", "exit-nl-2", "exit-nl-3"})
		sim.set(0, deadReserve...)
		sim.run(5 * time.Minute)
		sim.set(0, sim.primary...)
		return sim.passesUntil(true, 30)
	}
	healthy, partly := failover(), failover("exit-nl-1", "exit-nl-2")
	if partly > healthy {
		t.Errorf("failover took %d passes with a partly dead reserve, %d with a healthy one", partly, healthy)
	}
}

// A dead reserve that carries traffic is reported as a tier in rotation, not as an
// idle standby; back on the primary it is the other way round.
func TestTierReportsTheReserveByWhatItIsDoing(t *testing.T) {
	sim := newTierSim(t, simOne, simReserve)
	sim.run(time.Minute)
	if _, total := sim.sel.StandbyHealth(); total != 1 {
		t.Fatalf("idle reserve: %d members sampled, want 1", total)
	}
	sim.set(0, simOne...)
	sim.passesUntil(true, 3)
	sim.set(0, simReserve...)
	sim.pass()
	if _, total := sim.sel.StandbyHealth(); total != 0 {
		t.Errorf("active reserve is still reported as a standby of %d", total)
	}
	// The only exit of a tier keeps its traffic whatever the probe says.
	if v := sim.sel.RotationVerdicts()["exit-nl-1"]; !v.Failing || v.HeldOut {
		t.Errorf("a dead only member of the active reserve must read as failing and not as held out, got %+v", v)
	}
	sim.set(4, simOne...)
	sim.passesUntil(false, 10)
	if usable, total := sim.sel.StandbyHealth(); usable != 0 || total != 1 {
		t.Errorf("standby = %d/%d after leaving the dead reserve, want 0/1", usable, total)
	}
}

// --- the hold ---

func TestTierHoldDoesNotDelayLeavingADeadPrimary(t *testing.T) {
	sim := newTierSim(t, simOne, simReserve)
	sim.set(0, simOne...)
	sim.passesUntil(true, 3)
	sim.set(4, simOne...)
	sim.passesUntil(false, 30)
	sim.run(time.Minute)
	sim.set(0, simOne...)
	sim.passesUntil(true, defaultTierFailStreak)
}

// A block that client traffic triggers comes back after every return. Each repeat
// must keep clients on the reserve longer, up to a cap.
func TestTierRepeatedReturnsLengthenTheHoldUpToACap(t *testing.T) {
	sim := newTierSim(t, simOne, simReserve)
	want := []time.Duration{10 * time.Minute, 20 * time.Minute, 40 * time.Minute, time.Hour, time.Hour}
	for _, hold := range want {
		sim.set(0, simOne...)
		sim.passesUntil(true, defaultTierFailStreak)
		sim.set(4, simOne...)
		sim.returnsAfter(hold)
		sim.run(2 * time.Minute)
	}

	// A primary that then carries traffic for longer than the cap has proven itself.
	sim.run(2 * time.Hour)
	sim.set(0, simOne...)
	sim.passesUntil(true, defaultTierFailStreak)
	sim.set(4, simOne...)
	sim.returnsAfter(10 * time.Minute)
}

func TestTierSteadyHealthNeverFlips(t *testing.T) {
	for name, tc := range map[string]struct {
		dead  []string
		flips int
	}{
		"all healthy":             {nil, 0},
		"dead reserve":            {simReserve, 0},
		"one primary left":        {[]string{"exit-de-1", "exit-de-3"}, 0},
		"dead primary":            {simPrimary, 1},
		"one primary and reserve": {[]string{"exit-de-1", "exit-nl-1"}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			sim := newTierSim(t, simPrimary, simReserve)
			sim.set(0, tc.dead...)
			if sim.run(24 * time.Hour); sim.flips != tc.flips {
				t.Errorf("%d tier changes in a day, want %d", sim.flips, tc.flips)
			}
		})
	}
}

// --- restart ---

// newRestartSim is a simulation whose selector survives restarts through a file.
func newRestartSim(t *testing.T, primary, reserve []string) (*tierSim, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state", "exit-tier.json")
	sim := newTierSim(t, primary, reserve)
	sim.use(NewTierSelectorAt(nil, path))
	return sim, path
}

func (sim *tierSim) restart(path string) { sim.use(NewTierSelectorAt(nil, path)) }

func TestTierRestartOnTheReserveStaysThere(t *testing.T) {
	sim, path := newRestartSim(t, simPrimary, simReserve)
	sim.set(0, simPrimary...)
	sim.passesUntil(true, 6)
	sim.run(3 * time.Minute)

	sim.restart(path)
	for i := range 40 {
		if !sim.pass() {
			t.Fatalf("pass %d after the restart sent clients back to a dead primary", i+1)
		}
	}
}

func TestTierRestartWithAnUnreachableAPIKeepsTheReserve(t *testing.T) {
	sim, path := newRestartSim(t, simOne, simReserve)
	sim.set(0, simOne...)
	sim.passesUntil(true, 3)
	sim.restart(path)
	sim.apiDown = true
	if !sim.pass() {
		t.Error("a blind first pass must keep the tier that was active")
	}
}

func TestTierRestartKeepsWhatIsLeftOfTheHold(t *testing.T) {
	sim, path := newRestartSim(t, simOne, simReserve)
	sim.set(0, simOne...)
	sim.passesUntil(true, 3)
	sim.set(4, simOne...)
	sim.run(6 * time.Minute)

	sim.restart(path)
	sim.returnsAfter(4 * time.Minute)
}

func TestTierRestartKeepsTheLengthenedHold(t *testing.T) {
	sim, path := newRestartSim(t, simOne, simReserve)
	for range 2 {
		sim.set(0, simOne...)
		sim.passesUntil(true, 3)
		sim.restart(path)
		sim.set(4, simOne...)
		sim.passesUntil(false, 60)
		sim.restart(path)
		sim.pass()
	}
	sim.set(0, simOne...)
	sim.passesUntil(true, 3)
	sim.restart(path)
	sim.set(4, simOne...)
	sim.returnsAfter(40 * time.Minute)
}

func TestTierRestartOnThePrimaryStaysThere(t *testing.T) {
	sim, path := newRestartSim(t, simOne, simReserve)
	sim.run(5 * time.Minute)
	sim.restart(path)
	if sim.run(5 * time.Minute); sim.flips != 0 {
		t.Fatalf("%d tier changes on a healthy fleet, want none", sim.flips)
	}
	sim.set(0, simOne...)
	sim.passesUntil(true, defaultTierFailStreak)
}

func TestTierRestartWithBothTiersDead(t *testing.T) {
	sim, path := newRestartSim(t, simPrimary, simReserve)
	sim.set(0, simPrimary...)
	sim.passesUntil(true, 6)
	sim.set(0, simReserve...)
	sim.run(5 * time.Minute)
	sim.restart(path)
	if !sim.run(10 * time.Minute) {
		t.Fatal("moved to a primary that is dead too")
	}
	sim.set(4, "exit-de-1")
	sim.passesUntil(false, 12)
}

func TestTierUnusableStateFallsBackToThePrimary(t *testing.T) {
	const onReserve = `{"reserve_active":true,"members":["exit-nl-1"],"last_switch":"2026-01-01T00:00:00Z","repeats":0}`
	for name, tc := range map[string]struct {
		state   string
		reserve []string
	}{
		"missing":                 {"", simReserve},
		"empty":                   {"\n", simReserve},
		"corrupt":                 {`{"reserve_active":tr`, simReserve},
		"members left the tier":   {onReserve, []string{"exit-fi-1"}},
		"reserve tier is gone":    {onReserve, nil},
		"no members recorded":     {`{"reserve_active":true}`, simReserve},
		"member is a primary now": {`{"reserve_active":true,"members":["exit-de-1"]}`, simReserve},
	} {
		t.Run(name, func(t *testing.T) {
			sim, path := newRestartSim(t, simOne, tc.reserve)
			if tc.state != "" {
				writeTierState(t, path, tc.state)
			}
			if sim.pass() {
				t.Fatal("must start on the primary tier")
			}
			if tc.reserve == nil {
				return
			}
			sim.set(4, tc.reserve...)
			sim.set(0, simOne...)
			sim.passesUntil(true, defaultTierFailStreak)
		})
	}
}

// A node whose clock was ahead when it wrote the file must not hold for as long as
// the clock was wrong.
func TestTierStateFromTheFutureHoldsNoLongerThanTheHold(t *testing.T) {
	sim, path := newRestartSim(t, simOne, simReserve)
	writeTierState(t, path, `{"reserve_active":true,"members":["exit-nl-1"],"last_switch":"2031-01-01T00:00:00Z"}`)
	if !sim.pass() {
		t.Fatal("the recorded tier is still in the manifest and must be kept")
	}
	sim.returnsAfter(10*time.Minute - simInterval) // the first pass is already spent
}

// A dry run on a failed-over master must show the reserve and leave no trace; a
// master that has never failed over has nothing to remember.
func TestTierStateIsWrittenOnlyWhenThereIsSomethingToRemember(t *testing.T) {
	sim, path := newRestartSim(t, simOne, simReserve)
	sim.run(5 * time.Minute)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a master that never failed over wrote a state file (stat: %v)", err)
	}
	sim.set(0, simOne...)
	sim.passesUntil(true, 3)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the failover was not saved: %v", err)
	}

	sim.use(NewReadOnlyTierSelectorAt(nil, path))
	if !sim.pass() {
		t.Error("a dry run must start from the tier that is active")
	}
	sim.set(4, simOne...)
	sim.passesUntil(false, 60)
	if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
		t.Errorf("a read-only selector changed the file: %s (err %v)", after, err)
	}
}

// The same restart through the planner that renders wg-best: the config of the first
// pass must route to the reserve, with the primary answering nothing.
func TestMihomoPlannerRendersTheReserveOnTheFirstPassAfterARestart(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"delay":0}`))
	}))
	defer srv.Close()
	paths := PathsUnder(t.TempDir())
	state := filepath.Join(t.TempDir(), "exit-tier.json")
	writeTierState(t, state, `{"reserve_active":true,"members":["exit-nl-1"],"last_switch":"2026-01-01T00:00:00Z"}`)
	noop := func(context.Context) error { return nil }
	p := mihomoPlanner{paths: paths, privateKey: testKey(t), tier: NewTierSelectorAt(nil, state), restart: noop,
		reload: func(ctx context.Context, _, _ string, _ []byte) error { return noop(ctx) }}
	spec := domain.NodeSpec{Role: domain.RoleMaster, Master: &domain.MasterSpec{
		BindAddress:        "10.80.0.1",
		ExternalController: srv.Listener.Addr().String(),
		ExitTunnels: []domain.ExitTunnel{
			{Name: "exit-de-1", Endpoint: "203.0.113.1:51820", ServerPublicKey: "k1", TunnelIP: "10.81.0.2", MTU: 1360},
			{Name: "exit-nl-1", Endpoint: "203.0.113.2:51820", ServerPublicKey: "k2", TunnelIP: "10.82.0.2", MTU: 1360, Reserve: true},
		},
	}}

	engine := reconcile.NewEngine(slog.New(slog.DiscardHandler), p)
	if _, err := engine.Reconcile(context.Background(), spec, reconcile.ModeApply); err != nil {
		t.Fatalf("Reconcile() = %v", err)
	}
	cfg, err := os.ReadFile(paths.MihomoConfig)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Groups []struct {
			Name    string   `yaml:"name"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal(cfg, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Groups) != 1 || !slices.Equal(doc.Groups[0].Proxies, simReserve) {
		t.Errorf("wg-best = %+v, want the reserve tier %v", doc.Groups, simReserve)
	}
}

func writeTierState(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
