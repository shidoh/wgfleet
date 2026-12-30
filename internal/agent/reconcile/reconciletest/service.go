// Package reconciletest drives planners through the real engine against a fake host
// that keeps what a service RUNS apart from the config on disk. It is imported by
// tests only.
package reconciletest

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shidoh/wgfleet/internal/agent/reconcile"
	"github.com/shidoh/wgfleet/internal/domain"
)

// Host stands in for the commands that make a service load its config. A restart or
// an interface bring-up copies the config over; `up -d` does so only for a stopped
// service, because docker leaves a running container of an unchanged definition
// alone.
type Host struct {
	dir    string
	config string
}

const fakeCommand = `#!/bin/sh
echo "$(/usr/bin/basename "$0") $*" >> "$FAKE_DIR/calls"
[ -e "$FAKE_DIR/broken" ] && { echo "daemon busy" >&2; exit 1; }
load() { /bin/cp "$FAKE_CONFIG" "$FAKE_DIR/running"; /bin/rm -f "$FAKE_DIR/stopped"; }
case "$*" in
  *restart*) load ;;
  "up "*)    load ;;
  *" up "*)  [ -e "$FAKE_DIR/stopped" ] && load ;;
esac
exit 0
`

// NewHost puts the fake commands on PATH, alone, for a service that reads config and
// is not running yet.
func NewHost(t *testing.T, config string) *Host {
	t.Helper()
	h := &Host{dir: t.TempDir(), config: config}
	for _, name := range []string{"docker", "awg-quick", "wg-quick"} {
		if err := os.WriteFile(filepath.Join(h.dir, name), []byte(fakeCommand), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", h.dir)
	t.Setenv("FAKE_DIR", h.dir)
	t.Setenv("FAKE_CONFIG", config)
	h.flag(t, "stopped", true)
	return h
}

func (h *Host) flag(t *testing.T, name string, on bool) {
	t.Helper()
	path := filepath.Join(h.dir, name)
	if !on {
		_ = os.Remove(path)
		return
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (h *Host) read(name string) string {
	b, _ := os.ReadFile(filepath.Join(h.dir, name))
	return string(b)
}

// Break makes every command fail until it is called with false.
func (h *Host) Break(t *testing.T, on bool) { t.Helper(); h.flag(t, "broken", on) }

// Broken reports whether commands fail right now.
func (h *Host) Broken() bool {
	_, err := os.Stat(filepath.Join(h.dir, "broken"))
	return err == nil
}

// Up reports whether the service runs. The argument is what planners' probes take.
func (h *Host) Up(string) bool {
	_, err := os.Stat(filepath.Join(h.dir, "stopped"))
	return err != nil
}

// Load makes the service run cfg, for a way of loading that is not a command.
func (h *Host) Load(t *testing.T, cfg []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(h.dir, "running"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Calls lists the commands run so far, one per line.
func (h *Host) Calls() string { return h.read("calls") }

// RunsWhatIsOnDisk reports whether the service has loaded the config on disk.
func (h *Host) RunsWhatIsOnDisk(t *testing.T) bool {
	t.Helper()
	disk, err := os.ReadFile(h.config)
	if err != nil {
		t.Fatal(err)
	}
	return h.read("running") == string(disk)
}

// cancelAfterWrite is a planner whose pass is cancelled the moment target has been
// written: an agent told to stop between a config and its restart.
type cancelAfterWrite struct {
	reconcile.Planner
	target string
	cancel context.CancelFunc
}

func (c cancelAfterWrite) Plan(ctx context.Context, spec domain.NodeSpec) ([]reconcile.Action, error) {
	acts, err := c.Planner.Plan(ctx, spec)
	out := append([]reconcile.Action(nil), acts...)
	for i, a := range out {
		if a.Target == c.target {
			out[i] = a.OnApplied(c.cancel)
		}
	}
	return out, err
}

// ServiceCase is one planner that writes a config and has a service load it, with a
// change that needs loading.
type ServiceCase struct {
	Host          *Host
	Planner       reconcile.Planner
	Before, After domain.NodeSpec
	// Verdict, when set, is the file the node's health check reads: a component whose
	// commands are best-effort reports a failed apply there, not as a pass error.
	Verdict string
}

func (c ServiceCase) apply(ctx context.Context, p reconcile.Planner, spec domain.NodeSpec) (reconcile.Report, error) {
	return reconcile.NewEngine(nil, p).Reconcile(ctx, spec, reconcile.ModeApply)
}

// Converge runs one pass, requires the service to have loaded the config, and
// requires the pass after it to plan nothing.
func (c ServiceCase) Converge(t *testing.T, spec domain.NodeSpec) {
	t.Helper()
	_, err := c.apply(context.Background(), c.Planner, spec)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Host.RunsWhatIsOnDisk(t) {
		t.Fatalf("the service does not run the config on disk; commands:\n%s", c.Host.Calls())
	}
	if !c.reportsClean(err) {
		t.Fatal("the config is loaded and the node still reports it is not")
	}
	report, err := c.apply(context.Background(), c.Planner, spec)
	if err != nil || report.ChangeCount() != 0 {
		t.Fatalf("a converged node still plans work (err %v):\n%s", err, report)
	}
}

func (c ServiceCase) reportsClean(err error) bool {
	if err != nil {
		return false
	}
	if c.Verdict == "" {
		return true
	}
	_, statErr := os.Stat(c.Verdict)
	return statErr != nil
}

// RunServiceCases checks, for every case, that a config the service never loaded is
// retried and reported until it is, and that neither a missing receipt nor one from
// before a rollback restarts anything.
func RunServiceCases(t *testing.T, cases map[string]func(t *testing.T) ServiceCase) {
	for name, build := range cases {
		// The config on disk is current and the service is up; only the receipt says
		// the two have nothing to do with each other.
		t.Run(name+"/failed restart is retried", func(t *testing.T) {
			c := build(t)
			c.Converge(t, c.Before)

			c.Host.Break(t, true)
			for pass := 1; pass <= 2; pass++ {
				_, err := c.apply(context.Background(), c.Planner, c.After)
				if c.reportsClean(err) {
					t.Fatalf("pass %d: the new config is not loaded and the node reports clean", pass)
				}
			}
			c.Host.Break(t, false)
			c.Converge(t, c.After)
		})

		t.Run(name+"/pass cancelled before the restart", func(t *testing.T) {
			c := build(t)
			c.Converge(t, c.Before)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if _, err := c.apply(ctx, cancelAfterWrite{c.Planner, c.Host.config, cancel}, c.After); err == nil {
				t.Fatal("a cancelled pass reported success")
			}
			if c.Host.RunsWhatIsOnDisk(t) {
				t.Fatal("the pass was meant to stop before the restart")
			}
			c.Converge(t, c.After)
		})

		// An agent upgraded over a healthy node finds configs and no receipts. That is
		// not a reason to restart every service on the fleet at once.
		t.Run(name+"/no receipts after an upgrade", func(t *testing.T) {
			c := build(t)
			c.Converge(t, c.Before)
			if err := os.Remove(c.Host.config + ".applied"); err != nil {
				t.Fatalf("no receipt was written: %v", err)
			}
			calls := c.Host.Calls()
			c.Converge(t, c.Before)
			if got := c.Host.Calls(); got != calls {
				t.Errorf("a healthy service was touched: %s", strings.TrimPrefix(got, calls))
			}
		})

		// The agent was rolled back to a build without receipts, which loaded another
		// config, and is installed again: the receipt is about a config nobody runs.
		t.Run(name+"/a receipt from before a rollback", func(t *testing.T) {
			c := build(t)
			c.Converge(t, c.Before)
			receipt := c.Host.config + ".applied"
			old, err := os.ReadFile(receipt)
			if err != nil {
				t.Fatal(err)
			}
			c.Converge(t, c.After)
			if err := os.WriteFile(receipt, old, 0o600); err != nil {
				t.Fatal(err)
			}
			calls := c.Host.Calls()
			c.Converge(t, c.After)
			if got := c.Host.Calls(); got != calls {
				t.Errorf("a healthy service was touched: %s", strings.TrimPrefix(got, calls))
			}
		})
	}
}
