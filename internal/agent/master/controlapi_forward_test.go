package master

import (
	"testing"

	"github.com/shidoh/wgfleet/internal/agent/dockerfw"
	"github.com/shidoh/wgfleet/internal/domain"
)

// The host NAT redirects the control API from the management overlay into the
// namespace; the same port has to be let through Docker's FORWARD drop, or the
// redirect is a door that opens onto a wall.
func TestControlAPIForwards(t *testing.T) {
	cases := []struct {
		name string
		spec domain.NodeSpec
		want []dockerfw.InboundTCP
	}{
		{"api on the mgmt address", domain.NodeSpec{Master: &domain.MasterSpec{ExternalController: "192.0.2.10:9090"}},
			[]dockerfw.InboundTCP{{In: "zt+", Out: domain.NetnsHostIface, Port: 9090}}},
		{"custom port", domain.NodeSpec{Master: &domain.MasterSpec{ExternalController: "192.0.2.10:19090"}},
			[]dockerfw.InboundTCP{{In: "zt+", Out: domain.NetnsHostIface, Port: 19090}}},
		{"no api", domain.NodeSpec{Master: &domain.MasterSpec{}}, nil},
		{"unparseable api", domain.NodeSpec{Master: &domain.MasterSpec{ExternalController: "not-an-address"}}, nil},
		{"not a master", domain.NodeSpec{}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := controlAPIForwards(tc.spec)
			if len(got) != len(tc.want) {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("got %+v, want %+v", got[i], tc.want[i])
				}
			}
		})
	}
}

// The function above is only half the fix: the master's forward planner has to
// carry it, or the rule is never inserted.
func TestMasterForwardPlannerAcceptsTheControlAPIHop(t *testing.T) {
	spec := domain.NodeSpec{Master: &domain.MasterSpec{ExternalController: "192.0.2.10:9090"}}
	want := dockerfw.InboundTCP{In: "zt+", Out: domain.NetnsHostIface, Port: 9090}
	for _, p := range Planners(Input{Paths: PathsUnder(t.TempDir())}) {
		fp, ok := p.(dockerfw.ForwardPlanner)
		if !ok {
			continue
		}
		for _, h := range fp.InboundTCPFor(spec) {
			if h == want {
				return
			}
		}
		t.Fatalf("master forward planner accepts %+v, want %+v among them", fp.InboundTCPFor(spec), want)
	}
	t.Fatal("no dockerfw.ForwardPlanner among the master planners")
}
