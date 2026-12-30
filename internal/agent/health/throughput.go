package health

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"github.com/shidoh/wgfleet/internal/domain"
)

// Throughput watchdog defaults. Demotion is faster than recovery so a transient
// dip doesn't pull an exit out, but a flapping path doesn't bounce back in either
// (mirrors the egress failover Selector's asymmetric hysteresis, ADR-0017).
const (
	// DefaultThroughputDegradeAfter is the consecutive below-floor probes before
	// the watchdog reports the egress throughput-degraded.
	DefaultThroughputDegradeAfter = 3
	// DefaultThroughputRecoverAfter is the consecutive at-or-above-floor probes
	// before the watchdog clears the degraded state.
	DefaultThroughputRecoverAfter = 2
	// probeRangeBytes bounds every probe download to the same 256 KiB, whatever the
	// size of the file behind the URL. It is enough to separate a throttled path
	// (tens of KB/s) from a healthy one (MB/s) while costing little data.
	probeRangeBytes = 262144
	// throughputQuorum is how many targets must clear the floor for a healthy
	// verdict, out of at most throughputPanel that gave one. Two of four: one fast
	// target cannot vouch for a path that is dead elsewhere, and two bad targets
	// cannot condemn a good one.
	throughputQuorum = 2
	throughputPanel  = 4
	// probeConnectTimeoutSeconds bounds name lookup, TCP and TLS together, so a path
	// that connects nowhere is settled without spending the whole probeTimeout on
	// every target.
	probeConnectTimeoutSeconds = 4
	// curlResolveFailed is curl's exit code for a hostname that did not resolve.
	curlResolveFailed = 6
)

// DefaultThroughputProbeURLs are the targets the watchdog polls, each run starting
// at a random one. They belong to six operators in six networks, because a
// measurement of one target is a measurement of that target, not of the path.
//
// None is served by Cloudflare. Traffic to a Cloudflare-hosted site never leaves
// the network a WARP egress enters, so it stays fast while everything beyond is
// unreachable — the failure the watchdog is there to see. Files are ones their
// operators publish for automated download, at URLs that carry no version.
var DefaultThroughputProbeURLs = []string{
	"https://fsn1-speed.hetzner.com/100MB.bin",
	"https://deb.debian.org/debian/dists/stable/main/Contents-amd64.gz",                                 // Fastly
	"https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip",                                          // CloudFront
	"https://fra-de-ping.vultr.com/vultr.com.100MB.bin",                                                 // Vultr
	"https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb",                         // Google
	"https://download.oracle.com/otn_software/linux/instantclient/instantclient-basiclite-linuxx64.zip", // Akamai
}

// ThroughputSample is one probe's answer: the rate to hold against the floor and
// how the targets voted, for the operator reading the check.
type ThroughputSample struct {
	BytesPerSec float64
	Detail      string
}

// ThroughputProbe measures the egress throughput, or returns an error if no target
// gave a verdict. A throttled-but-reachable path returns a low rate with no error
// (the watchdog thresholds it).
type ThroughputProbe func(ctx context.Context) (ThroughputSample, error)

// NewThroughputProbe builds the real throughput probe: it downloads through iface
// (empty ⇒ default route) from the default targets and returns the rate a quorum of
// them reached. An explicit override URL (the fleet's egress_throughput_probe_url)
// replaces the default list rather than joining it: an operator who names a target
// means that target, and its verdict alone decides. Exported so the agent can build
// one for the active egress (the watchdog) and a separate one for wgcf (the failover
// recovery probe, which must test the preferred egress's throughput, not just its
// reachability).
func NewThroughputProbe(iface, override string, floor float64) ThroughputProbe {
	return func(ctx context.Context) (ThroughputSample, error) {
		// A random start spreads the load over the targets and keeps the same few
		// from deciding every pass.
		urls := rotated(DefaultThroughputProbeURLs, rand.IntN(len(DefaultThroughputProbeURLs)))
		if override != "" {
			urls = []string{override}
		}
		return probeQuorum(ctx, floor, urls, func(ctx context.Context, target string) (float64, error) {
			return measureThroughput(ctx, iface, target)
		})
	}
}

// rotated returns a copy of urls starting at index n.
func rotated(urls []string, n int) []string {
	return slices.Concat(urls[n:], urls[:n])
}

// probeQuorum is the voting half, free of curl so it is testable. It asks targets in
// order until throughputQuorum of them clear floor or so many miss that no panel of
// throughputPanel could reach the quorum. A target that gives no verdict is replaced
// by the next one. The rate returned is the quorum-th best, which is at or above
// floor exactly when the quorum cleared it; with fewer verdicts than the quorum, all
// of them must clear. Sequential on purpose — concurrent downloads on a genuinely
// 2 Mbit path would each read a fraction of it and fail a healthy exit.
func probeQuorum(ctx context.Context, floor float64, urls []string, measure func(ctx context.Context, target string) (float64, error)) (ThroughputSample, error) {
	var (
		rates            []float64
		missed, abstains []string
		firstErr         error
	)
	for _, u := range urls {
		cleared := len(rates) - len(missed)
		if ctx.Err() != nil || cleared == throughputQuorum || len(missed) > throughputPanel-throughputQuorum {
			break
		}
		rate, err := measure(ctx, u)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			abstains = append(abstains, targetHost(u))
			continue
		}
		rates = append(rates, rate)
		if rate < floor {
			missed = append(missed, targetHost(u)+" "+kbPerSec(rate))
		}
	}
	if len(rates) == 0 {
		if firstErr == nil {
			firstErr = errors.New("no target was asked")
		}
		return ThroughputSample{}, fmt.Errorf("throughput probe: no verdict from any target: %w", firstErr)
	}

	detail := fmt.Sprintf("%d of %d targets cleared", len(rates)-len(missed), len(rates))
	if len(missed) > 0 {
		detail += "; missed: " + strings.Join(missed, ", ")
	}
	if len(abstains) > 0 {
		detail += "; no verdict: " + strings.Join(abstains, ", ")
	}
	slices.Sort(rates)
	quorum := min(throughputQuorum, len(rates))
	return ThroughputSample{BytesPerSec: rates[len(rates)-quorum], Detail: detail}, nil
}

// targetHost names a target in the check detail.
func targetHost(target string) string {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return target
	}
	return u.Host
}

// measureThroughput downloads target through iface (empty ⇒ default route, e.g.
// direct egress) and returns the achieved bytes/sec. It tolerates a timeout: curl
// still reports the partial size_download/time_total, which for a throttled path is
// exactly the low rate we want to detect. A connection that never opens is a rate of
// zero for the same reason. An error is a target that says nothing about the path:
// an HTTP error status, or a name that does not resolve.
func measureThroughput(ctx context.Context, iface, target string) (float64, error) {
	args := []string{"-s", "-o", "/dev/null", "-w", "%{http_code} %{size_download} %{time_total}",
		"--connect-timeout", strconv.Itoa(probeConnectTimeoutSeconds),
		"--max-time", strconv.Itoa(int(probeTimeout.Seconds())),
		// A server without Range support sends the whole file; the rate still holds,
		// only the data cost is higher.
		"-r", "0-" + strconv.Itoa(probeRangeBytes-1)}
	if iface != "" {
		args = append(args, "--interface", iface)
	}
	args = append(args, target)
	// Any other exit code is ignored: a timeout (exit 28) on a throttled path still
	// prints a valid line on stdout, which is the slow rate we want.
	out, err := exec.CommandContext(ctx, "curl", args...).Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == curlResolveFailed {
		return 0, fmt.Errorf("%s did not resolve", targetHost(target))
	}
	rate, ok := parseThroughput(string(out))
	if !ok {
		return 0, fmt.Errorf("%s via %s gave no measurement", targetHost(target), ifaceOrDefault(iface))
	}
	return rate, nil
}

func ifaceOrDefault(iface string) string {
	if iface == "" {
		return "default route"
	}
	return iface
}

// parseThroughput parses curl's "<http_code> <size_download> <time_total>" write-out into a
// bytes/sec rate. An error status or a zero or missing time yields no measurement (false).
func parseThroughput(out string) (float64, bool) {
	fields := strings.Fields(strings.TrimSpace(out))
	if len(fields) != 3 {
		return 0, false
	}
	// A body that is an error page — a 403 from the target, a 502 from a proxy on
	// the way — downloads fast and measures nothing about the path. 000 (aborted
	// before any reply) stays a measurement: on a throttled path it is the result.
	if code := fields[0]; code != "000" && !strings.HasPrefix(code, "2") {
		return 0, false
	}
	size, err1 := strconv.ParseFloat(fields[1], 64)
	secs, err2 := strconv.ParseFloat(fields[2], 64)
	if err1 != nil || err2 != nil || secs <= 0 {
		return 0, false
	}
	return size / secs, true
}

// ThroughputWatchdog turns a sequence of throughput measurements into a stable
// "egress throughput-degraded" signal with asymmetric hysteresis. It distinguishes
// a sustained throttle (which mihomo's latency-only url-test cannot see) from a
// one-off dip. Hold one instance per agent; Observe mutates the streak.
type ThroughputWatchdog struct {
	// MinBytesPerSec is the throughput floor. Observe must not be called when this
	// is <= 0 (watchdog disabled); the agent gates on it.
	MinBytesPerSec float64
	// DegradeAfter / RecoverAfter override the defaults when > 0 (tests use small values).
	DegradeAfter int
	RecoverAfter int

	bad, good int
	degraded  bool
	lastRate  float64
}

// LastBytesPerSec returns the most recent measured egress throughput (0 before the
// first Observe or on a probe error), for the agent's rate gauge.
func (w *ThroughputWatchdog) LastBytesPerSec() float64 { return w.lastRate }

// Observe decides health from the BEST evidence of throughput and updates the
// streak. passiveBytesPerSec is the real traffic already moving on the active
// egress this pass (rx+tx delta / elapsed, measured by the agent); probe is a lazy
// active download. A link saturated by legitimate client traffic proves itself
// passively, so the active probe is SKIPPED for it — that avoids falsely degrading
// a busy-but-healthy exit (the probe would lose the bandwidth race and read low,
// the false-positive the operator flagged). The probe runs ONLY when real traffic
// is below the floor, i.e. on an idle/under-floor link where it is uncontended and
// accurate. healthy = max(passive, probe) >= floor. Returns whether the egress is
// (now) throughput-degraded plus the self-check to report (CheckEgressThroughput).
func (w *ThroughputWatchdog) Observe(ctx context.Context, passiveBytesPerSec float64, probe ThroughputProbe) (bool, domain.HealthCheck) {
	degradeAfter := w.DegradeAfter
	if degradeAfter <= 0 {
		degradeAfter = DefaultThroughputDegradeAfter
	}
	recoverAfter := w.RecoverAfter
	if recoverAfter <= 0 {
		recoverAfter = DefaultThroughputRecoverAfter
	}

	rate := passiveBytesPerSec
	detail := fmt.Sprintf("live %s", kbPerSec(passiveBytesPerSec))
	if rate < w.MinBytesPerSec && probe != nil {
		// Under the floor on real traffic — actively probe the (idle) link, where the
		// probe is uncontended and accurate. Showing BOTH numbers makes it clear the
		// verdict isn't "idle link punished": an idle link is only degraded when the
		// probe ALSO comes up short.
		if pr, err := probe(ctx); err != nil {
			detail += ", probe failed: " + err.Error()
		} else {
			detail += fmt.Sprintf(", probe %s", kbPerSec(pr.BytesPerSec))
			if pr.Detail != "" {
				detail += " (" + pr.Detail + ")"
			}
			rate = max(rate, pr.BytesPerSec)
		}
	}
	if rate < 0 {
		rate = 0
	}
	w.lastRate = rate
	healthy := rate >= w.MinBytesPerSec

	measured := detail + fmt.Sprintf(" (min %s)", kbPerSec(w.MinBytesPerSec))

	if healthy {
		w.good++
		w.bad = 0
		if w.good >= recoverAfter {
			w.degraded = false
		}
	} else {
		w.bad++
		w.good = 0
		if w.bad >= degradeAfter {
			w.degraded = true
		}
	}

	detail = measured
	if w.degraded {
		detail = "throughput-degraded: " + measured
	} else if !healthy {
		detail = fmt.Sprintf("below floor (%d/%d): %s", w.bad, degradeAfter, measured)
	}
	return w.degraded, domain.HealthCheck{
		Name:   domain.CheckEgressThroughput,
		OK:     !w.degraded,
		Detail: detail,
	}
}

// kbPerSec formats a bytes/sec rate as a human KiB/s string (the floor is
// kbytes×1024, so the display unit is binary KiB to match exactly).
func kbPerSec(bps float64) string {
	return fmt.Sprintf("%.0f KiB/s", bps/1024)
}
