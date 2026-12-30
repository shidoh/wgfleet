package master

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/shidoh/wgfleet/internal/agent/reconcile"
	"github.com/shidoh/wgfleet/internal/domain"
	"github.com/shidoh/wgfleet/internal/mihomo"
)

const exitSelectionTarget = "mihomo exit selection"

// exitSelectionPlanner points the slots of wg-best where the exit gate wants them
// (see exitGate). It runs right after the config is in mihomo and compares every pass,
// so a selection that a reload, a restart or somebody at the dashboard has changed is
// set again.
//
// It sets selectors through the API and never touches the config, so an exit leaves
// and returns without a reload.
type exitSelectionPlanner struct {
	tier          *TierSelector
	netnsAttached func() bool
}

func (exitSelectionPlanner) Component() string { return exitSelectionTarget }

// Scheduled keeps a change of exit health out of the drift count: the node has not
// diverged from its spec.
func (exitSelectionPlanner) Scheduled() bool { return true }

func (p exitSelectionPlanner) Plan(ctx context.Context, spec domain.NodeSpec) ([]reconcile.Action, error) {
	if spec.Master == nil {
		return nil, fmt.Errorf("mihomo exit selection: node has no master spec")
	}
	noChange := func(why string) ([]reconcile.Action, error) {
		return []reconcile.Action{reconcile.NoChangeAction(exitSelectionTarget, why)}, nil
	}
	if p.tier == nil || len(p.tier.gate.members) < 2 {
		return noChange("fewer than two exits in the tier, nothing to choose between")
	}
	addr, secret := ClashAPIAddr(spec, p.netnsAttached != nil && p.netnsAttached()), clashSecret(spec.Master)
	review := func(ctx context.Context) ([]slotChange, error) {
		js, err := mihomo.FetchProxies(ctx, addr, secret)
		if err != nil {
			p.tier.gate.unread()
			return nil, err
		}
		sel, err := mihomo.ParseSelection(js)
		if err != nil {
			p.tier.gate.unread()
			return nil, err
		}
		return p.tier.gate.review(sel, mihomo.SpreadsLoad(spec.Master.Balance)), nil
	}

	changes, err := review(ctx)
	switch {
	case err != nil:
		return noChange("mihomo's API does not answer, leaving the selection as it is: " + err.Error())
	case len(changes) == 0 && p.tier.gate.unapplied:
		// Not something a retry fixes: the running config has no slots.
		if p.tier.log != nil {
			p.tier.log.Warn("an exit fails the probe but keeps its traffic: wg-best has no slots in the running config (is proxy-groups overridden?)")
		}
		return noChange("the running config has no slots, so no exit can be taken out of rotation")
	case len(changes) == 0:
		return noChange("selection already as wanted")
	}

	var summary, display []string
	for _, c := range changes {
		summary = append(summary, c.slot+" → "+c.target)
		display = append(display, fmt.Sprintf("PUT http://%s/proxies/%s {\"name\":%q}", orPlaceholder(addr, "<external-controller>"), c.slot, c.target))
	}
	apply := func(ctx context.Context) error {
		var failed []error
		for _, c := range changes {
			if err := mihomo.Select(ctx, addr, secret, c.slot, c.target); err != nil {
				failed = append(failed, err)
				if errors.Is(err, mihomo.ErrUnreachable) {
					break
				}
			}
		}
		// Read back rather than assume: what is reported as out of rotation is what
		// mihomo says it is.
		if _, err := review(ctx); err != nil {
			failed = append(failed, err)
		}
		return errors.Join(failed...)
	}
	return []reconcile.Action{reconcile.CustomAction(reconcile.ActionUpdate, exitSelectionTarget,
		"choose exits without a reload: "+strings.Join(summary, ", "), strings.Join(display, "\n"), apply).BestEffort()}, nil
}
