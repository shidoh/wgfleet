package reconcile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"strings"
)

// The compose receipt covers the compose file. A service's own config has the same
// gap: the planner writes the file, then runs the command that makes the service
// load it, and "did the file change" is asked of the disk. If the command fails or
// the agent is stopped in between, the next pass finds the new file and a running
// service and calls that converged, with the old config still in memory.
//
// ConfigReceipt closes it with the same kind of file next to the config. Unlike
// `up -d`, repeating a restart is never free — it drops connections — so the two
// differ in what NO receipt means. An agent upgraded over a healthy node finds
// configs and no receipts, and must not restart every service on it. A missing
// receipt is therefore no evidence of anything, and an unloaded config is recorded
// instead: the receipt is marked pending BEFORE the config is written, and holds
// the config's hash only once the command succeeded. Killed at any point in
// between, the mark is what the next pass finds.
//
// For the same reason only the mark counts. A receipt for other content is no
// evidence either: every write here marks it first, so somebody else changed the
// config since — an agent without receipts, after a rollback — and loaded it.
//
// What that cannot see is a config left unloaded by an agent that wrote no
// receipts: it is taken for loaded until it next changes.

// configReceiptMode keeps receipts to root. They hold a hash and never content, but
// a config may carry a short operator-chosen secret, and a readable hash of it could
// be guessed against offline.
const configReceiptMode = 0o600

// receiptPending opens the receipt of a config that is not known to be loaded.
const receiptPending = "pending "

// ConfigReceipt records whether a service has loaded the config rendered for it.
// It is read once, when built, so a plan answers from one snapshot.
type ConfigReceipt struct {
	path   string
	digest string // recorded for whoever reads the file on the node; never compared
	found  string // the receipt on disk at plan time
	exists bool
}

// NewConfigReceipt reads the receipt kept next to file for the given content: the
// file itself, and any other part of the config the same command loads.
func NewConfigReceipt(file string, content ...[]byte) ConfigReceipt {
	h := sha256.New()
	for _, part := range content {
		// Length-prefixed, so moving bytes between two parts changes the hash.
		fmt.Fprintf(h, "%d\n", len(part))
		h.Write(part)
	}
	r := ConfigReceipt{path: composeReceiptPath(file), digest: hex.EncodeToString(h.Sum(nil))}
	got, err := os.ReadFile(r.path)
	switch {
	case err == nil:
		r.found, r.exists = strings.TrimSpace(string(got)), true
	case !errors.Is(err, fs.ErrNotExist):
		slog.Warn("could not read a config receipt; taking the config for loaded", "path", r.path, "err", err)
	}
	return r
}

// Applied reports whether there is no reason to think the service runs anything
// else than the config on disk: no write is marked as waiting for its step.
func (r ConfigReceipt) Applied() bool { return !strings.HasPrefix(r.found, receiptPending) }

// PendingStep returns the step a previous pass recorded and did not finish, "" when
// there is none.
func (r ConfigReceipt) PendingStep() string {
	step, ok := strings.CutPrefix(r.found, receiptPending)
	if !ok {
		return ""
	}
	return step
}

// Before returns a copy of write that first marks the config as waiting for step,
// so that whatever stops the pass after the write leaves a trace. A mark that cannot
// be written fails the action with the config untouched. A no-change action is
// returned as it is.
func (r ConfigReceipt) Before(write Action, step string) Action {
	if write.apply == nil {
		return write
	}
	inner := write.apply
	write.apply = func(ctx context.Context) error {
		if err := AtomicWrite(r.path, []byte(receiptPending+step+"\n"), configReceiptMode); err != nil {
			return fmt.Errorf("mark the config as not loaded: %w", err)
		}
		return inner(ctx)
	}
	return write
}

// LoadedBy returns a copy of load — the command that makes the service read the
// config — that records the receipt once it has succeeded. It goes on before any
// BestEffort wrapper, like every OnApplied hook.
func (r ConfigReceipt) LoadedBy(load Action) Action {
	return load.OnApplied(r.record)
}

func (r ConfigReceipt) record() {
	err := AtomicWrite(r.path, []byte(r.digest+"\n"), configReceiptMode)
	if err == nil {
		return
	}
	// The config IS loaded. Leaving the pending mark would restart a healthy service
	// on every pass, so drop it: no receipt claims nothing.
	rmErr := os.Remove(r.path)
	slog.Warn("could not record the loaded config", "path", r.path, "err", err, "remove_err", rmErr)
}

// Restore puts the receipt back as it was at plan time, for a caller that has put
// the previous config back.
func (r ConfigReceipt) Restore() error {
	if r.exists {
		return AtomicWrite(r.path, []byte(r.found+"\n"), configReceiptMode)
	}
	if err := os.Remove(r.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove %q: %w", r.path, err)
	}
	return nil
}
