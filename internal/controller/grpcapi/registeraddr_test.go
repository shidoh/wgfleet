package grpcapi_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shidoh/wgfleet/internal/controller/grpcapi"
	"github.com/shidoh/wgfleet/internal/controller/keybroker"
	"github.com/shidoh/wgfleet/internal/domain"
)

const injectedAddr = "192.0.2.5\nPostUp = touch /tmp/x"

// lockedBuffer collects the log lines the server's goroutines write.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// registerAddr registers exit-de-1 with the given addresses over the real
// transport and returns the row the controller holds afterwards.
func registerAddr(t *testing.T, h *harness, publicIP, mgmtAddr string) domain.Node {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := h.agentFor(t, "exit-de-1").Register(ctx, domain.RoleExit, publicIP, "", mgmtAddr, domain.AWGModuleBuild{}); err != nil {
		t.Fatalf("register(%q, %q) refused the node: %v", publicIP, mgmtAddr, err)
	}
	node, err := h.store.GetNode(ctx, "exit-de-1")
	if err != nil {
		t.Fatalf("get node: %v", err)
	}
	return node
}

func TestRegisterAcceptsOnlyAddresses(t *testing.T) {
	const keptPublic, keptMgmt = "198.51.100.7", "192.0.2.10"
	for _, tc := range []struct {
		name, public, mgmt   string
		wantPublic, wantMgmt string
	}{
		{"ipv4", "203.0.113.9", "192.0.2.5", "203.0.113.9", "192.0.2.5"},
		{"ipv6", "2001:db8::9", "2001:db8::5", "2001:db8::9", "2001:db8::5"},
		{"public dns name", "master-1.example.net", "", "master-1.example.net", keptMgmt},
		{"nothing reported", "", "", keptPublic, keptMgmt},
		{"injected directive", injectedAddr, injectedAddr, keptPublic, keptMgmt},
		{"zone", "2001:db8::9%eth0", "fe80::5%eth0", keptPublic, keptMgmt},
		{"directive in a zone", "2001:db8::9%x\nPostUp = y", "fe80::5%x\nPostUp = y", keptPublic, keptMgmt},
		{"mgmt dns name", "", "exit-de-1.example.net", keptPublic, keptMgmt},
		{"host and port", "203.0.113.9:443", "192.0.2.5:53", keptPublic, keptMgmt},
		{"mistyped ipv4", "203.0.113.999", "192.0.2.999", keptPublic, keptMgmt},
		{"one bad, one good", "203.0.113.9", injectedAddr, "203.0.113.9", keptMgmt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, integrationFleet())
			registerAddr(t, h, keptPublic, keptMgmt)

			node := registerAddr(t, h, tc.public, tc.mgmt)

			if node.PublicIP != tc.wantPublic {
				t.Errorf("public_ip = %q, want %q", node.PublicIP, tc.wantPublic)
			}
			if node.MgmtAddr != tc.wantMgmt {
				t.Errorf("mgmt_addr = %q, want %q", node.MgmtAddr, tc.wantMgmt)
			}
		})
	}
}

// Agents register every ~30s, so a standing bad address is one line until it
// changes or goes away, and that line cannot break the journal.
func TestRegisterWarnsOnceAboutABadAddress(t *testing.T) {
	h := newHarness(t, integrationFleet())
	var logs lockedBuffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	svc := grpcapi.NewService(h.store, keybroker.New(h.store, integrationFleet(), h.discardL), log)
	h.serve(t, svc)
	warnings := func() int { return strings.Count(logs.String(), "level=WARN msg=\"node reported an unusable address") }

	registerAddr(t, h, "", injectedAddr)
	registerAddr(t, h, "", injectedAddr)
	if got := warnings(); got != 1 {
		t.Fatalf("%d warnings for one standing bad address, want 1:\n%s", got, logs.String())
	}
	if strings.Contains(logs.String(), "\nPostUp") {
		t.Errorf("the log carries the raw line break:\n%s", logs.String())
	}

	registerAddr(t, h, "", "192.0.2.5")
	registerAddr(t, h, "", injectedAddr)
	if got := warnings(); got != 2 {
		t.Errorf("%d warnings after the bad address came back, want 2:\n%s", got, logs.String())
	}
}
