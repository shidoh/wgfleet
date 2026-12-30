package reconcile

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shidoh/wgfleet/internal/domain"
)

func TestConfigReceiptHoldsAHashAndNeverTheConfig(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config.yaml")
	cfg := []byte("secret: hunter2\n")
	write, err := FileAction(file, cfg, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := NewConfigReceipt(file, cfg)
	check := func(when string, applied bool) {
		t.Helper()
		raw, err := os.ReadFile(file + ".applied")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "hunter2") {
			t.Errorf("%s: the receipt holds the config: %q", when, raw)
		}
		if fi, _ := os.Stat(file + ".applied"); fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: receipt mode %o, want 600", when, fi.Mode().Perm())
		}
		if got := NewConfigReceipt(file, cfg).Applied(); got != applied {
			t.Errorf("%s: Applied() = %v, want %v", when, got, applied)
		}
	}

	if err := r.Before(write, "restart").apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	check("written, not loaded", false)
	if got := NewConfigReceipt(file, cfg).PendingStep(); got != "restart" {
		t.Errorf("PendingStep() = %q, want restart", got)
	}
	ok := CustomAction(ActionExec, "svc", "restart", "restart", func(context.Context) error { return nil })
	if err := r.LoadedBy(ok).apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	check("loaded", true)
	if !NewConfigReceipt(file, []byte("secret: other\n")).Applied() {
		t.Error("a receipt for another config, with nothing pending, passed for a config that is not loaded")
	}
}

// A config is written only once something records that it is not loaded yet.
func TestConfigReceiptThatCannotBeMarkedLeavesTheConfigAlone(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.MkdirAll(filepath.Join(file+".applied", "in-the-way"), 0o755); err != nil {
		t.Fatal(err)
	}
	write, err := FileAction(file, []byte("a: 1\n"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := NewConfigReceipt(file, []byte("a: 1\n")).Before(write, "restart").apply(context.Background()); err == nil {
		t.Fatal("the config was written although nothing records that it is not loaded")
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("the config was written although nothing records that it is not loaded")
	}
}

// Once the context is done, commands fail but file writes would still go through:
// nothing after that point may run, best-effort or not.
func TestACancelledPassRunsNothingMore(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var ran []string
	step := func(name string, do func()) Action {
		return CustomAction(ActionUpdate, name, name, name, func(context.Context) error {
			ran = append(ran, name)
			do()
			return nil
		}).BestEffort()
	}
	stopping := fakePlanner{component: "stopping", plan: func() ([]Action, error) {
		return []Action{step("write", cancel), step("restart", func() {})}, nil
	}}
	after := fakePlanner{component: "after", plan: func() ([]Action, error) {
		ran = append(ran, "plan after")
		return nil, nil
	}}

	report, err := NewEngine(quietLogger(), stopping, after).Reconcile(ctx, domain.NodeSpec{}, ModeApply)

	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want it to say the pass was cancelled", err)
	}
	if got := strings.Join(ran, ","); got != "write" {
		t.Errorf("ran %s, want only the write that was under way", got)
	}
	if len(report.Plans) != 1 || report.Plans[0].Err == nil {
		t.Errorf("the interrupted component is not reported as failed: %+v", report.Plans)
	}
}
