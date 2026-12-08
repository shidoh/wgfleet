package master

import (
	"github.com/shidoh/wgfleet/internal/agent/dockerfw"
	"github.com/shidoh/wgfleet/internal/domain"
	"github.com/shidoh/wgfleet/internal/netfw"
)

// controlAPIForwards is the FORWARD hop behind the control-API redirect: the host
// NAT sends the overlay's <mgmt>:<port> into mihomo's namespace, and Docker's
// FORWARD policy drops it unless DOCKER-USER lets it through. The port comes from
// the same parse the NAT renders from. Listed whether or not the namespace is up,
// like the veth accept itself: without the redirect the rule matches nothing.
//
// The client tunnel needs no entry here: its DOCKER-USER accept already takes
// everything arriving on it.
func controlAPIForwards(spec domain.NodeSpec) []dockerfw.InboundTCP {
	if spec.Master == nil {
		return nil
	}
	port, ok := netfw.ControlAPIPort(spec.Master.ExternalController)
	if !ok {
		return nil
	}
	return []dockerfw.InboundTCP{{In: netfw.MgmtOverlayIptablesIface, Out: domain.NetnsHostIface, Port: port}}
}
