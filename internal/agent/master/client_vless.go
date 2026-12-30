package master

import (
	"context"
	"fmt"

	"github.com/shidoh/wgfleet/internal/agent/camoplan"
	"github.com/shidoh/wgfleet/internal/agent/reconcile"
	"github.com/shidoh/wgfleet/internal/camouflage"
	"github.com/shidoh/wgfleet/internal/compose"
	"github.com/shidoh/wgfleet/internal/domain"
	"github.com/shidoh/wgfleet/internal/mihomo"
	"github.com/shidoh/wgfleet/internal/xray"
)

// --- client-facing VLESS+REALITY+XHTTP inbound (xray) ---
//
// The master mirror of the exit's reality inbound: a VLESS+REALITY+XHTTP inbound
// serving END USERS (an alternative to the client AWG on DPI-throttled paths).
// Unlike the exit's, its outbound forwards decrypted traffic to mihomo's loopback
// SOCKS listener (not freedom→WARP), so VLESS clients share the AWG clients'
// routing. The container runs on the host network, so 127.0.0.1 reaches mihomo.

type clientVlessPlanner struct {
	configPath  string
	composePath string
	privateKey  string                 // master's client-facing REALITY x25519 private key
	up          func(file string) bool // nil ⇒ real `docker compose ps` probe
	// netnsAttached reports whether mihomo is serving from its own network
	// namespace. xray stays on the host either way, so this decides only ONE
	// thing — the address of the SOCKS bridge it dials — and that one thing is
	// every REALITY client's traffic.
	netnsAttached func() bool
	// gate says whether the node's own site is the REALITY target (ADR-0039).
	gate *camouflage.Gate
}

func (clientVlessPlanner) Component() string { return "client vless inbound (xray)" }

func (p clientVlessPlanner) isUp(ctx context.Context) bool {
	if p.up == nil {
		return compose.StackUp(ctx, p.composePath)
	}
	return p.up(p.composePath)
}

func (p clientVlessPlanner) Plan(ctx context.Context, spec domain.NodeSpec) ([]reconcile.Action, error) {
	cv := clientVLESSSpec(spec)
	if cv == nil {
		// The master does not run the client VLESS inbound. If xray is still up (the
		// operator disabled client_vless), stop the now-unused container; idempotent —
		// a no-op once it is down. Full file wipe happens on decommission.
		if p.isUp(ctx) {
			return []reconcile.Action{reconcile.ExecAction("stop client vless inbound (disabled)",
				"docker", "compose", "-f", p.composePath, "down")}, nil
		}
		return []reconcile.Action{reconcile.NoChangeAction("client vless inbound", "disabled")}, nil
	}
	// Validated HERE, not in NodeSpec.Validate: a spec-level failure makes the agent
	// refuse the whole spec, so one bad camouflage target would stop this master
	// converging everything else it runs. Deferring keeps the last-good inbound
	// serving and leaves the rest of the node reconciling.
	if err := cv.Validate(); err != nil {
		return []reconcile.Action{reconcile.NoChangeAction("client vless inbound",
			"spec rejected, keeping the last-good inbound: "+err.Error())}, nil
	}
	if p.privateKey == "" {
		return []reconcile.Action{reconcile.NoChangeAction("client vless inbound",
			"pending: REALITY private key not yet available")}, nil
	}
	attached := p.netnsAttached != nil && p.netnsAttached()
	cfg, err := xray.RenderClientConfig(xray.ClientRenderInput{
		Spec:       *cv,
		PrivateKey: p.privateKey,
		SocksHost:  mihomo.ClientVLESSBridgeAddr(NetnsPeerIP(spec, attached)),
		Camouflage: camoplan.XrayCamouflage(p.gate, spec.Camouflage),
	})
	if err != nil {
		return nil, fmt.Errorf("render client vless inbound: %w", err)
	}
	composeYAML, err := compose.RenderXrayCompose(compose.XrayInput{
		Image:      cv.Image,
		ConfigPath: p.configPath,
		ListenPort: cv.ListenPort, // adds NET_BIND_SERVICE only if the operator chose a privileged port
	})
	if err != nil {
		return nil, fmt.Errorf("render client vless compose: %w", err)
	}

	// config.json carries the REALITY private key; redact it in plan/dry-run output.
	cfgFile, err := reconcile.FileAction(p.configPath, []byte(cfg), 0o600, xray.RedactConfig)
	if err != nil {
		return nil, err
	}
	composeFile, err := reconcile.FileAction(p.composePath, []byte(composeYAML), 0o644, nil)
	if err != nil {
		return nil, err
	}
	loaded := reconcile.NewConfigReceipt(p.configPath, []byte(cfg))
	// Also a config an earlier pass wrote and never got xray to load.
	stale := cfgFile.Changes() || !loaded.Applied()
	actions := []reconcile.Action{composeFile, loaded.Before(cfgFile, "restart")}

	composeApplied := reconcile.ComposeApplied(p.composePath, []byte(composeYAML))
	switch {
	case composeFile.Changes() || !composeApplied:
		// Also a file no `up -d` ever applied (killed mid-pass, image not pulled):
		// the running containers may still be the previous definition.
		up := reconcile.ComposeUpAction("bring client vless stack up", p.composePath, []byte(composeYAML))
		if stale && (!composeFile.Changes() || composeApplied) && p.isUp(ctx) {
			// An unchanged definition makes `up -d` a no-op for a running container,
			// so it would not reread the config. A stopped one starts with it.
			actions = append(actions, up, loaded.LoadedBy(reconcile.ExecAction("restart client vless inbound",
				"docker", "compose", "-f", p.composePath, "restart", "xray")))
		} else {
			actions = append(actions, loaded.LoadedBy(up))
		}
	case stale && p.isUp(ctx):
		// The clients list / camouflage changed (issue/revoke). A config restart is
		// cheap and only drops this inbound's connections, not the whole master stack.
		// Only a running container: compose restart leaves a stopped one stopped,
		// and the case below brings it up instead.
		actions = append(actions, loaded.LoadedBy(reconcile.ExecAction("restart client vless inbound",
			"docker", "compose", "-f", p.composePath, "restart", "xray")))
	case !p.isUp(ctx):
		actions = append(actions, loaded.LoadedBy(
			reconcile.ComposeUpAction("bring client vless stack up (was down)", p.composePath, []byte(composeYAML))))
	default:
		actions = append(actions, reconcile.NoChangeAction("client vless inbound", "xray already up"))
	}
	return actions, nil
}

// clientVLESSSpec extracts the master's client-facing VLESS server spec from a
// NodeSpec, or nil when the node is not a master or the transport is disabled.
func clientVLESSSpec(spec domain.NodeSpec) *domain.ClientVLESSServerSpec {
	if spec.Master == nil {
		return nil
	}
	return spec.Master.ClientVLESS
}
