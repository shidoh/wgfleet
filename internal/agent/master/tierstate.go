package master

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/shidoh/wgfleet/internal/atomicfile"
)

// maxTierRepeats bounds what a state file can claim; the hold reaches its cap long
// before it.
const maxTierRepeats = 16

// tierState is the file that carries the tier decision across a restart of the
// agent. An empty path keeps the decision in memory only.
type tierState struct {
	path     string
	readOnly bool
	// written is the file's content as last read or written, so that a pass which
	// changes nothing writes nothing.
	written []byte
}

// tierRecord is what survives a restart.
//
// It is a file of its own rather than read back from wg-best in the on-disk mihomo
// config because the config knows only WHICH tier was active. The hold and its
// back-off need to know since when and how many times over; without them every
// restart would be a free pass back to a primary that has just failed twice.
type tierRecord struct {
	ReserveActive bool `json:"reserve_active"`
	// Members are the exits of the active tier when this was written. A record none
	// of whose members is in that tier any more is about another fleet.
	Members []string `json:"members,omitempty"`
	// LastSwitch is when clients last changed tiers, zero if they never did.
	LastSwitch time.Time `json:"last_switch,omitzero"`
	Repeats    int       `json:"repeats,omitempty"`
}

// NewTierSelectorAt is NewTierSelector with the decision kept in the file at path.
func NewTierSelectorAt(log *slog.Logger, path string) *TierSelector {
	s := NewTierSelector(log)
	s.state.path = path
	return s
}

// NewReadOnlyTierSelectorAt reads the decision at path and never writes it: a dry
// run must show what the agent would do without moving what it does next.
func NewReadOnlyTierSelectorAt(log *slog.Logger, path string) *TierSelector {
	s := NewTierSelectorAt(log, path)
	s.state.readOnly = true
	return s
}

// restoreState takes up the decision of the previous process. Anything it cannot
// use — no file, a damaged one, exits that have left the tier — leaves the selector
// as built: on the primary, with no hold.
func (s *TierSelector) restoreState(primary, reserve []string) {
	if s.state.path == "" {
		return
	}
	b, err := os.ReadFile(s.state.path)
	if errors.Is(err, fs.ErrNotExist) {
		return // the normal case on a master that has never failed over
	}
	var rec tierRecord
	if err == nil {
		s.state.written = b
		err = json.Unmarshal(b, &rec)
	}
	if err != nil {
		if s.log != nil {
			s.log.Warn("exit tier state unusable; starting on the primary tier", "path", s.state.path, "err", err)
		}
		return
	}

	tier := primary
	if rec.ReserveActive {
		tier = reserve
	}
	if !slices.ContainsFunc(rec.Members, func(m string) bool { return slices.Contains(tier, m) }) {
		return
	}
	s.reserveActive, s.reserveFirst = rec.ReserveActive, rec.ReserveActive
	s.repeats = min(max(rec.Repeats, 0), maxTierRepeats)
	if !rec.LastSwitch.IsZero() {
		// Re-based on this process's clock, so that a later clock step does not move
		// it. A record from the future, written before the clock was corrected, counts
		// as a switch made just now.
		now := s.now()
		s.lastFlip = now.Add(-max(now.Sub(rec.LastSwitch), 0))
	}
	if s.log != nil {
		s.log.Info("exit tier restored from the previous run", "reserve_active", s.reserveActive,
			"last_switch", rec.LastSwitch, "hold", s.returnHold())
	}
}

// saveState writes the decision when it has changed. A failure does not fail the
// pass: the tier is right, only a restart would forget it, and the next pass tries
// again.
func (s *TierSelector) saveState() {
	if s.state.path == "" || s.state.readOnly {
		return
	}
	var rec tierRecord
	if s.reserveActive || !s.lastFlip.IsZero() {
		rec = tierRecord{ReserveActive: s.reserveActive, Members: s.inRotation,
			LastSwitch: s.lastFlip.UTC(), Repeats: s.repeats}
	} else if s.state.written == nil {
		return // never failed over: nothing to remember, so no file
	}
	b, err := json.Marshal(rec)
	if err == nil {
		if bytes.Equal(b, s.state.written) {
			return
		}
		if err = os.MkdirAll(filepath.Dir(s.state.path), 0o700); err == nil {
			err = atomicfile.Write(s.state.path, b, 0o600)
		}
	}
	if err != nil {
		if s.log != nil {
			s.log.Warn("could not save the exit tier state; an agent restart would forget it",
				"path", s.state.path, "err", err)
		}
		return
	}
	s.state.written = b
}
