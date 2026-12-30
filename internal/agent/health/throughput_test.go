package health

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/shidoh/wgfleet/internal/domain"
)

// constProbe returns a fixed rate (and no error) every call.
func constProbe(rate float64) ThroughputProbe {
	return func(context.Context) (ThroughputSample, error) { return ThroughputSample{BytesPerSec: rate}, nil }
}

func TestThroughputWatchdogHysteresis(t *testing.T) {
	w := &ThroughputWatchdog{MinBytesPerSec: 256000, DegradeAfter: 3, RecoverAfter: 2}
	ctx := context.Background()
	slow := constProbe(25 * 1024)   // 25 KB/s — well below the 250 KB/s floor
	fast := constProbe(5000 * 1024) // 5 MB/s — well above

	// Idle link (passive 0), below floor but under the streak: NOT yet degraded.
	for i := 1; i < 3; i++ {
		deg, chk := w.Observe(ctx, 0, slow)
		if deg || !chk.OK {
			t.Fatalf("probe %d: degraded too early (deg=%v ok=%v)", i, deg, chk.OK)
		}
	}
	// Third consecutive below-floor probe trips degraded.
	deg, chk := w.Observe(ctx, 0, slow)
	if !deg || chk.OK || chk.Name != domain.CheckEgressThroughput {
		t.Fatalf("expected degraded after 3 slow probes, got deg=%v chk=%+v", deg, chk)
	}

	// One fast probe is not enough to recover (RecoverAfter=2).
	if deg, _ := w.Observe(ctx, 0, fast); !deg {
		t.Fatal("recovered after a single fast probe (should need 2)")
	}
	// Second consecutive fast probe recovers.
	if deg, chk := w.Observe(ctx, 0, fast); deg || !chk.OK {
		t.Fatalf("expected recovery after 2 fast probes, got deg=%v ok=%v", deg, chk.OK)
	}
}

func TestThroughputWatchdogStaysHealthyAboveFloor(t *testing.T) {
	w := &ThroughputWatchdog{MinBytesPerSec: 256000}
	for i := 0; i < 5; i++ {
		if deg, chk := w.Observe(context.Background(), 0, constProbe(1024*1024)); deg || !chk.OK {
			t.Fatalf("healthy throughput must never degrade, got deg=%v ok=%v", deg, chk.OK)
		}
	}
}

func TestThroughputWatchdogProbeErrorCountsAsBad(t *testing.T) {
	w := &ThroughputWatchdog{MinBytesPerSec: 256000, DegradeAfter: 2}
	errProbe := ThroughputProbe(func(context.Context) (ThroughputSample, error) {
		return ThroughputSample{}, context.DeadlineExceeded
	})
	w.Observe(context.Background(), 0, errProbe)
	deg, chk := w.Observe(context.Background(), 0, errProbe)
	if !deg || chk.OK {
		t.Fatalf("probe errors must count toward degradation, got deg=%v ok=%v", deg, chk.OK)
	}
}

func TestThroughputWatchdogPassiveRescuesBusyLink(t *testing.T) {
	// A link saturated by real client traffic (passive 5 MB/s) is healthy WITHOUT
	// running the active probe — the operator's false-positive scenario: a busy exit
	// must not be auto-suspended just because a competing probe would read low.
	w := &ThroughputWatchdog{MinBytesPerSec: 256000}
	neverProbe := ThroughputProbe(func(context.Context) (ThroughputSample, error) {
		t.Fatal("active probe must not run when live traffic already meets the floor")
		return ThroughputSample{}, nil
	})
	for i := 0; i < 5; i++ {
		if deg, chk := w.Observe(context.Background(), 5000*1024, neverProbe); deg || !chk.OK {
			t.Fatalf("busy link must read healthy via live traffic, got deg=%v ok=%v", deg, chk.OK)
		}
	}
}

func TestThroughputWatchdogIdleHealthyViaProbe(t *testing.T) {
	// Idle link (no real traffic) but a fast probe ⇒ healthy: the probe is uncontended
	// and accurately reflects the path's capacity.
	w := &ThroughputWatchdog{MinBytesPerSec: 256000, DegradeAfter: 2}
	for i := 0; i < 4; i++ {
		if deg, _ := w.Observe(context.Background(), 0, constProbe(5000*1024)); deg {
			t.Fatal("idle link with a fast probe must stay healthy")
		}
	}
}

func TestParseThroughput(t *testing.T) {
	cases := map[string]struct {
		out  string
		rate float64
		ok   bool
	}{
		"healthy":           {"200 262144 0.1", 2621440, true},
		"range honoured":    {"206 262144 0.1", 2621440, true},
		"throttled":         {"200 204800 8.0", 25600, true},
		"aborted pre-reply": {"000 0 10.0", 0, true}, // max-time hit before headers: a slow path, not an error
		"forbidden page":    {"403 262144 0.1", 0, false},
		"not found":         {"404 1024 0.05", 0, false},
		"bad gateway":       {"502 512 0.05", 0, false},
		"zero time":         {"200 262144 0", 0, false},
		"empty":             {"", 0, false},
		"two fields":        {"262144 0.1", 0, false},
		"non-numeric":       {"200 abc def", 0, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			rate, ok := parseThroughput(c.out)
			if ok != c.ok || (ok && rate != c.rate) {
				t.Errorf("parseThroughput(%q) = %v,%v want %v,%v", c.out, rate, ok, c.rate, c.ok)
			}
		})
	}
}

// fakeTargets answers from a table; a target missing from it gives no verdict.
func fakeTargets(rates map[string]float64, calls *[]string) func(context.Context, string) (float64, error) {
	return func(_ context.Context, u string) (float64, error) {
		*calls = append(*calls, u)
		rate, ok := rates[u]
		if !ok {
			return 0, errors.New("error page")
		}
		return rate, nil
	}
}

func TestProbeQuorum(t *testing.T) {
	const floor = 1000
	six := []string{"a", "b", "c", "d", "e", "f"}
	cases := map[string]struct {
		urls  []string
		rates map[string]float64
		rate  float64 // the second-best verdict, or the only one
		calls int
	}{
		"two clear at once":                    {six, map[string]float64{"a": 5000, "b": 3000}, 3000, 2},
		"one slow target is outvoted":          {six, map[string]float64{"a": 10, "b": 5000, "c": 3000}, 3000, 3},
		"two dead targets are outvoted":        {six, map[string]float64{"a": 0, "b": 0, "c": 5000, "d": 3000}, 3000, 4},
		"one fast target cannot carry it":      {six, map[string]float64{"a": 9000, "b": 0, "c": 20, "d": 10, "e": 9000}, 20, 4},
		"a dead path stops at three misses":    {six, map[string]float64{"a": 0, "b": 0, "c": 0, "d": 9000, "e": 9000}, 0, 3},
		"error pages do not vote":              {six, map[string]float64{"c": 5000, "f": 3000}, 3000, 6},
		"one clear and one miss is not enough": {six, map[string]float64{"b": 5000, "e": 10}, 10, 6},
		"a lone verdict decides":               {six, map[string]float64{"d": 5000}, 5000, 6},
		"single target clears":                 {[]string{"a"}, map[string]float64{"a": 5000}, 5000, 1},
		"single target misses":                 {[]string{"a"}, map[string]float64{"a": 10}, 10, 1},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			var calls []string
			got, err := probeQuorum(context.Background(), floor, c.urls, fakeTargets(c.rates, &calls))
			if err != nil || got.BytesPerSec != c.rate {
				t.Errorf("rate = %v, %v; want %v", got.BytesPerSec, err, c.rate)
			}
			if len(calls) != c.calls {
				t.Errorf("asked %v, want %d targets", calls, c.calls)
			}
		})
	}
}

func TestProbeQuorumErrsOnlyWithoutAnyVerdict(t *testing.T) {
	var calls []string
	if _, err := probeQuorum(context.Background(), 1000, []string{"a", "b"}, fakeTargets(nil, &calls)); err == nil {
		t.Fatal("no verdict from any target must be an error")
	}
	if len(calls) != 2 {
		t.Errorf("gave up before asking every target: %v", calls)
	}
}

// The check detail is what an operator reads to tell a bad target from a bad path.
func TestThroughputWatchdogDetailNamesTheMissedTargets(t *testing.T) {
	w := &ThroughputWatchdog{MinBytesPerSec: 256000}
	urls := []string{"https://a.example/f", "https://b.example/f", "https://c.example/f"}
	probe := func(ctx context.Context) (ThroughputSample, error) {
		var calls []string
		return probeQuorum(ctx, w.MinBytesPerSec, urls, fakeTargets(map[string]float64{urls[0]: 9e6, urls[1]: 0}, &calls))
	}
	_, chk := w.Observe(context.Background(), 0, probe)
	for _, want := range []string{"1 of 2 targets cleared", "b.example 0 KiB/s", "no verdict: c.example"} {
		if !strings.Contains(chk.Detail, want) {
			t.Errorf("detail %q lacks %q", chk.Detail, want)
		}
	}
}

func TestRotatedKeepsEveryTarget(t *testing.T) {
	in := []string{"a", "b", "c"}
	if got := rotated(in, 1); !slices.Equal(got, []string{"b", "c", "a"}) {
		t.Errorf("rotated = %v", got)
	}
	if !slices.Equal(in, []string{"a", "b", "c"}) {
		t.Errorf("input modified: %v", in)
	}
}

// Through real curl: what counts as a verdict and what does not.
func TestThroughputProbeVerdicts(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	t.Setenv("no_proxy", "*") // the targets are local; a developer's proxy must not answer for them
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/file" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		_, _ = w.Write(make([]byte, probeRangeBytes))
	}))
	defer srv.Close()
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()

	cases := map[string]struct {
		url     string
		verdict bool
		moved   bool
	}{
		"download":           {srv.URL + "/file", true, true},
		"error page":         {srv.URL + "/other", false, false},
		"refused connection": {closed.URL, true, false},
		"unresolvable name":  {"http://target.invalid/file", false, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := NewThroughputProbe("", c.url, 1000)(context.Background())
			if (err == nil) != c.verdict || (got.BytesPerSec > 0) != c.moved {
				t.Errorf("got %+v, %v; want verdict=%v moved=%v", got, err, c.verdict, c.moved)
			}
		})
	}
}
