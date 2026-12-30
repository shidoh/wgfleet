package master

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	yaml "go.yaml.in/yaml/v3"

	"github.com/shidoh/wgfleet/internal/agent/reconcile"
	"github.com/shidoh/wgfleet/internal/domain"
	"github.com/shidoh/wgfleet/internal/mihomo"
)

// A pass asks the API up to twenty things at once. The default client keeps two idle
// connections per server, and hundreds of passes would use up the machine's local ports.
func init() { http.DefaultTransport.(*http.Transport).MaxIdleConnsPerHost = 64 }

// fakeMihomo answers the control API the way v1.19.35 does (checked against the
// release binary): a PUT on a selector moves new connections at once, a reload and a
// restart keep the selection, and a selection whose member has gone falls back to the
// first one.
type fakeMihomo struct {
	t   *testing.T
	srv *httptest.Server
	mu  sync.Mutex

	reach  map[string]int // destinations each exit reaches, out of 4
	lossy  bool           // the first probe of every exit in a pass reaches one at most
	asked  map[string]int // destinations asked of each exit this pass
	groups map[string]fakeGroup
	cache  map[string]string // cache.db: what each selector was last set to
	down   atomic.Bool       // the API does not answer
	refuse int               // status for every PUT on a selector, 0 = accept
	unread int               // status for every read of /proxies, 0 = accept

	reloads, selects int
}

type fakeGroup struct {
	Name    string   `yaml:"name"`
	Type    string   `yaml:"type"`
	Proxies []string `yaml:"proxies"`
}

func newFakeMihomo(t *testing.T) *fakeMihomo {
	m := &fakeMihomo{t: t, reach: map[string]int{}, asked: map[string]int{}, groups: map[string]fakeGroup{}, cache: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /proxies", m.list)
	mux.HandleFunc("GET /proxies/{name}/delay", m.delay)
	mux.HandleFunc("PUT /proxies/{name}", m.choose)
	mux.HandleFunc("PUT /configs", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Payload string }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		m.reloads++
		m.load([]byte(body.Payload))
		w.WriteHeader(http.StatusNoContent)
	})
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.down.Load() {
			panic(http.ErrAbortHandler)
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *fakeMihomo) load(cfg []byte) {
	var doc struct {
		Groups []fakeGroup `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal(cfg, &doc); err != nil {
		m.t.Error(err)
	}
	m.groups = map[string]fakeGroup{}
	for _, g := range doc.Groups {
		m.groups[g.Name] = g
	}
}

// now is what a selector points at.
func (m *fakeMihomo) now(name string) string {
	g := m.groups[name]
	if slices.Contains(g.Proxies, m.cache[name]) {
		return m.cache[name]
	}
	return g.Proxies[0]
}

func (m *fakeMihomo) list(w http.ResponseWriter, _ *http.Request) {
	if m.unread != 0 {
		w.WriteHeader(m.unread)
		return
	}
	out := map[string]any{}
	for exit, reach := range m.reach {
		out[exit] = map[string]any{"alive": reach == 4}
	}
	for name, g := range m.groups {
		p := map[string]any{"alive": true, "all": g.Proxies}
		if g.Type != "load-balance" { // the other three report the one member they use
			p["now"] = m.now(name)
		}
		out[name] = p
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"proxies": out})
}

func (m *fakeMihomo) delay(w http.ResponseWriter, r *http.Request) {
	exit := r.PathValue("name")
	reach := m.reach[exit]
	if m.lossy && m.asked[exit] < len(mihomo.DefaultProbeURLs) {
		reach = min(reach, 1)
	}
	m.asked[exit]++
	i := slices.Index(mihomo.DefaultProbeURLs, r.URL.Query().Get("url"))
	if i < 0 || i >= reach {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write([]byte(`{"delay":40}`))
}

func (m *fakeMihomo) choose(w http.ResponseWriter, r *http.Request) {
	var body struct{ Name string }
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		m.t.Error(err)
	}
	m.selects++
	g, ok := m.groups[r.PathValue("name")]
	switch {
	case m.refuse != 0:
		w.WriteHeader(m.refuse)
	case !ok:
		w.WriteHeader(http.StatusNotFound)
	case g.Type != "select" || !slices.Contains(g.Proxies, body.Name):
		w.WriteHeader(http.StatusBadRequest)
	default:
		m.cache[g.Name] = body.Name
		w.WriteHeader(http.StatusNoContent)
	}
}

// shares is how many of wg-best's equal shares of the traffic each exit gets.
func (m *fakeMihomo) shares() map[string]int {
	out := map[string]int{}
	for _, member := range m.groups["wg-best"].Proxies {
		if _, nested := m.groups[member]; nested {
			member = m.now(member)
		}
		out[member]++
	}
	return out
}

// gateRig drives the planners a master runs against that mihomo, one pass every 30 s
// of its own clock.
type gateRig struct {
	t     *testing.T
	m     *fakeMihomo
	in    Input
	spec  domain.NodeSpec
	clock time.Time
}

func newGateRig(t *testing.T, primary, reserve int) *gateRig {
	t.Helper()
	m := newFakeMihomo(t)
	r := &gateRig{t: t, m: m, clock: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	r.in = Input{Paths: PathsUnder(t.TempDir()), PrivateKey: testKey(t)}
	ms := &domain.MasterSpec{BindAddress: "10.80.0.1", Balance: "consistent-hashing",
		ExternalController: m.srv.Listener.Addr().String()}
	for i := range primary + reserve {
		name := fmt.Sprintf("exit-de-%d", i+1)
		if i >= primary {
			name = fmt.Sprintf("exit-nl-%d", i-primary+1)
		}
		m.reach[name] = 4
		ms.ExitTunnels = append(ms.ExitTunnels, domain.ExitTunnel{Name: name, Reserve: i >= primary,
			Endpoint: fmt.Sprintf("203.0.113.%d:51820", i+1), ServerPublicKey: fmt.Sprintf("k%d", i+1),
			TunnelIP: fmt.Sprintf("10.81.%d.2", i), MTU: 1360})
	}
	r.spec = domain.NodeSpec{Role: domain.RoleMaster, Master: ms}
	r.restartAgent()
	r.pass() // the first pass writes the config and starts mihomo on it
	m.reloads, m.selects = 0, 0
	return r
}

func (r *gateRig) restartAgent() {
	r.in.Tier = NewTierSelectorAt(slog.New(slog.DiscardHandler), r.in.Paths.TierState)
	r.in.Tier.now = func() time.Time { return r.clock }
}

// pass runs one reconcile pass. An exit selection that cannot be set must not fail it.
func (r *gateRig) pass() reconcile.Report {
	r.t.Helper()
	clear(r.m.asked)
	var planners []reconcile.Planner
	for _, p := range Planners(r.in) {
		switch p := p.(type) {
		case mihomoPlanner:
			p.restart = func(context.Context) error {
				cfg, err := os.ReadFile(r.in.Paths.MihomoConfig)
				r.m.load(cfg)
				return err
			}
			planners = append(planners, p)
		default:
			if p.Component() == "mihomo exit selection" {
				planners = append(planners, p)
			}
		}
	}
	report, err := reconcile.NewEngine(slog.New(slog.DiscardHandler), planners...).
		Reconcile(context.Background(), r.spec, reconcile.ModeApply)
	if err != nil {
		r.t.Fatalf("Reconcile() = %v", err)
	}
	r.clock = r.clock.Add(30 * time.Second)
	return report
}

func (r *gateRig) passes(n int) {
	r.t.Helper()
	for range n {
		r.pass()
	}
}

func (r *gateRig) reach(n int, exits ...string) {
	for _, e := range exits {
		r.m.reach[e] = n
	}
}

// config is the rendered config on disk.
func (r *gateRig) config() string {
	r.t.Helper()
	b, err := os.ReadFile(r.in.Paths.MihomoConfig)
	if err != nil {
		r.t.Fatal(err)
	}
	return string(b)
}

// tunnel is the exit's entry in the spec.
func (r *gateRig) tunnel(exit string) *domain.ExitTunnel {
	r.t.Helper()
	i := slices.IndexFunc(r.spec.Master.ExitTunnels, func(t domain.ExitTunnel) bool { return t.Name == exit })
	if i < 0 {
		r.t.Fatalf("no exit %s", exit)
	}
	return &r.spec.Master.ExitTunnels[i]
}

// carries reports whether new connections can leave through the exit.
func (r *gateRig) carries(exit string) bool { return r.m.shares()[exit] > 0 }

func (r *gateRig) wantOut(when string, exits ...string) {
	r.t.Helper()
	for _, t := range r.spec.Master.ExitTunnels {
		inTier := t.Reserve == r.in.Tier.ReserveIsActive() && !t.Drained
		if want := inTier && !slices.Contains(exits, t.Name); r.carries(t.Name) != want {
			r.t.Fatalf("%s: %s carries new connections = %v, want %v (shares %v)", when, t.Name, !want, want, r.m.shares())
		}
	}
}

// passesUntilBack counts passes until the exit carries traffic again.
func (r *gateRig) passesUntilBack(exit string, limit int) int {
	r.t.Helper()
	for i := 1; i <= limit; i++ {
		if r.pass(); r.carries(exit) {
			return i
		}
	}
	r.t.Fatalf("%s carries nothing after %d passes", exit, limit)
	return 0
}
