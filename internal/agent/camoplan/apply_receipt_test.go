package camoplan

import (
	"context"
	"testing"

	"github.com/shidoh/wgfleet/internal/agent/reconcile/reconciletest"
	"github.com/shidoh/wgfleet/internal/camouflage"
)

// Caddy reads the Caddyfile when it starts, and restarting it is a separate command.
func TestTheSiteIsRetriedUntilItHasLoadedItsCaddyfile(t *testing.T) {
	reconciletest.RunServiceCases(t, map[string]func(t *testing.T) reconciletest.ServiceCase{
		"caddy": func(t *testing.T) reconciletest.ServiceCase {
			p := (&fakes{}).planner(t, camouflage.NewGate(""))
			h := reconciletest.NewHost(t, p.Paths.caddyfile())
			p.Up = func(_ context.Context, file string) bool { return h.Up(file) }
			before, after := camoSpec(), camoSpec()
			after.Reality.ListenPort = 8443 // port 80 has no site to redirect to any more
			return reconciletest.ServiceCase{Host: h, Planner: p, Before: before, After: after}
		},
	})
}
