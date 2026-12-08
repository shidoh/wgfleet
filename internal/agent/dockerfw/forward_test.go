package dockerfw

import (
	"context"
	"strings"
	"testing"

	"github.com/shidoh/wgfleet/internal/agent/reconcile"
	"github.com/shidoh/wgfleet/internal/domain"
)

func changing(acts []reconcile.Action, sub string) bool {
	for _, a := range acts {
		if a.Changes() && strings.Contains(a.Summary, sub) {
			return true
		}
	}
	return false
}

func anyChange(acts []reconcile.Action) bool {
	for _, a := range acts {
		if a.Changes() {
			return true
		}
	}
	return false
}

// exit-flavoured planner: iface awg0, "client→egress" label.
func TestForwardPlanner_Exit(t *testing.T) {
	spec := domain.NodeSpec{Role: domain.RoleExit}

	// ip_forward off + DOCKER-USER present + rules absent ⇒ enable + insert both.
	pl := ForwardPlanner{
		component:    "exit forwarding",
		iface:        "awg0",
		forwardLabel: "accept client→egress forwarding (DOCKER-USER)",
		forwardOn:    func() bool { return false },
		chainExists:  func() bool { return true },
		rulePresent:  func([]string) bool { return false },
	}
	acts, err := pl.Plan(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if !changing(acts, "enable IPv4 forwarding") ||
		!changing(acts, "client→egress") || !changing(acts, "return traffic") {
		t.Errorf("expected ip_forward + both DOCKER-USER inserts, got %+v", acts)
	}

	// DOCKER-USER absent (docker not up) ⇒ defer, never insert.
	deferred := ForwardPlanner{
		component: "exit forwarding", iface: "awg0",
		forwardLabel: "accept client→egress forwarding (DOCKER-USER)",
		forwardOn:    func() bool { return true },
		chainExists:  func() bool { return false },
		rulePresent:  func([]string) bool { return false },
	}
	acts2, _ := deferred.Plan(context.Background(), spec)
	if anyChange(acts2) {
		t.Errorf("expected no insert while DOCKER-USER absent, got %+v", acts2)
	}
}

// master-flavoured planner: iface wg0, "client→uplink" label.
func TestForwardPlanner_Master(t *testing.T) {
	spec := domain.NodeSpec{Master: &domain.MasterSpec{}}

	t.Run("applies when missing", func(t *testing.T) {
		pl := ForwardPlanner{
			component:    "master forwarding",
			iface:        "wg0",
			forwardLabel: "accept client→uplink forwarding (DOCKER-USER)",
			forwardOn:    func() bool { return false },
			chainExists:  func() bool { return true },
			rulePresent:  func([]string) bool { return false },
		}
		acts, err := pl.Plan(context.Background(), spec)
		if err != nil {
			t.Fatal(err)
		}
		if !changing(acts, "enable IPv4 forwarding") {
			t.Errorf("expected ip_forward enable, got %+v", acts)
		}
		if !changing(acts, "client→uplink") || !changing(acts, "return traffic") {
			t.Errorf("expected both DOCKER-USER inserts, got %+v", acts)
		}
	})

	t.Run("no change when present", func(t *testing.T) {
		pl := ForwardPlanner{
			component: "master forwarding", iface: "wg0",
			forwardLabel: "accept client→uplink forwarding (DOCKER-USER)",
			forwardOn:    func() bool { return true },
			chainExists:  func() bool { return true },
			rulePresent:  func([]string) bool { return true },
		}
		acts, err := pl.Plan(context.Background(), spec)
		if err != nil {
			t.Fatal(err)
		}
		if anyChange(acts) {
			t.Errorf("expected no-change when forwarding already set, got %+v", acts)
		}
	})

	t.Run("defers when docker not up", func(t *testing.T) {
		pl := ForwardPlanner{
			component: "master forwarding", iface: "wg0",
			forwardLabel: "accept client→uplink forwarding (DOCKER-USER)",
			forwardOn:    func() bool { return true },
			chainExists:  func() bool { return false },
			rulePresent:  func([]string) bool { return false },
		}
		acts, err := pl.Plan(context.Background(), spec)
		if err != nil {
			t.Fatal(err)
		}
		if anyChange(acts) {
			t.Errorf("expected no insert while DOCKER-USER is absent, got %+v", acts)
		}
	})
}

// NewForwardPlanner applies the fallback interface when iface is empty.
func TestNewForwardPlannerFallback(t *testing.T) {
	p := NewForwardPlanner("c", "", "awg0", "label")
	if p.iface != "awg0" {
		t.Errorf("fallback iface: got %q want awg0", p.iface)
	}
	p2 := NewForwardPlanner("c", "wg0", "awg0", "label")
	if p2.iface != "wg0" {
		t.Errorf("explicit iface: got %q want wg0", p2.iface)
	}
}

// A DNAT that forwards a port from one interface into another (the control API,
// from the management overlay into mihomo's namespace) is a FORWARD hop, so it
// needs its own DOCKER-USER accept: Docker's DROP policy kills the SYN otherwise.
func TestForwardPlanner_InboundTCP(t *testing.T) {
	spec := domain.NodeSpec{Master: &domain.MasterSpec{ExternalController: "192.0.2.10:9090"}}
	want := []string{"-i", "zt+", "-o", "mih-host", "-p", "tcp", "--dport", "9090", "-j", "ACCEPT"}
	base := ForwardPlanner{
		component: "master forwarding", iface: "wg0",
		forwardLabel: "accept client→uplink forwarding (DOCKER-USER)",
		forwardOn:    func() bool { return true },
		chainExists:  func() bool { return true },
	}
	inbound := func(domain.NodeSpec) []InboundTCP {
		return []InboundTCP{{In: "zt+", Out: "mih-host", Port: 9090}}
	}

	t.Run("inserts the scoped accept when missing", func(t *testing.T) {
		pl := base.WithInboundTCP(inbound)
		pl.rulePresent = func(m []string) bool { return strings.Join(m, " ") != strings.Join(want, " ") }
		acts, err := pl.Plan(context.Background(), spec)
		if err != nil {
			t.Fatal(err)
		}
		wantCmd := "iptables -I DOCKER-USER " + strings.Join(want, " ")
		found := false
		for _, a := range acts {
			if a.Changes() && a.Display == wantCmd {
				found = true
			}
		}
		if !found {
			t.Errorf("expected %q, got %+v", wantCmd, acts)
		}
	})

	t.Run("no change when present", func(t *testing.T) {
		pl := base.WithInboundTCP(inbound)
		pl.rulePresent = func([]string) bool { return true }
		acts, _ := pl.Plan(context.Background(), spec)
		if anyChange(acts) {
			t.Errorf("expected no change, got %+v", acts)
		}
	})

	t.Run("skips incomplete entries", func(t *testing.T) {
		pl := base.WithInboundTCP(func(domain.NodeSpec) []InboundTCP {
			return []InboundTCP{{In: "zt+", Out: "mih-host"}, {Out: "mih-host", Port: 9090}, {In: "zt+", Port: 9090}}
		})
		pl.rulePresent = func(m []string) bool { return !strings.Contains(strings.Join(m, " "), "--dport") }
		acts, _ := pl.Plan(context.Background(), spec)
		if anyChange(acts) {
			t.Errorf("expected no insert for incomplete entries, got %+v", acts)
		}
	})

	t.Run("does not mutate the receiver", func(t *testing.T) {
		_ = base.WithInboundTCP(inbound)
		if base.inboundTCP != nil {
			t.Error("WithInboundTCP must return a copy")
		}
	})
}
