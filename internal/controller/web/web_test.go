package web

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shidoh/wgfleet/internal/controller/store"
	"github.com/shidoh/wgfleet/internal/controller/web/auth"
	"github.com/shidoh/wgfleet/internal/domain"
)

// testSessionTTL is used by the test harness when constructing handlers.
const testSessionTTL = time.Hour

// errInjected is a sentinel returned by stubs to exercise action error paths.
var errInjected = errors.New("injected failure")

type stubRenderer struct {
	spec         domain.NodeSpec
	err          error
	routeThrough []string
	// wgClients is a pointer so handlers that mutate through the stub are visible
	// to the test that owns the slice.
	wgClients *[]domain.WGClient
	// specs overrides spec per node id. The reserve path renders the EXIT's spec
	// as well as the master's, so a single spec for every id cannot express the
	// case it exists to cover.
	specs map[string]domain.NodeSpec
	// lifelines and exitHosts are the fleet's reserve doors as the controller
	// reports them: which exits carry one, and the address a client dials for it.
	lifelines []string
	exitHosts map[string]string
	// lifelineErr fails the reserve listing, and lifelineCalls counts it. The
	// count is what proves the 10-second poll does not pay for a listing whose
	// output it throws away.
	lifelineErr   error
	lifelineCalls *int
	// lifelineMaster is the master the reserve interfaces carry; empty means
	// master-xa-1, the fixture's usual master.
	lifelineMaster string
}

func (s stubRenderer) LifelineMaster(context.Context) (string, error) {
	if s.lifelineMaster != "" {
		return s.lifelineMaster, nil
	}
	return "master-xa-1", nil
}

func (s stubRenderer) RenderNodeSpec(_ context.Context, id string) (domain.NodeSpec, error) {
	if spec, ok := s.specs[id]; ok {
		return spec, nil
	}
	return s.spec, s.err
}

func (s stubRenderer) ExitTransportInfo(node domain.Node) (domain.MasterTransport, []domain.MasterTransport, bool) {
	if node.Role != domain.RoleExit {
		return "", nil, false
	}
	return s.spec.ActiveTransport.OrDefault(), s.spec.Transports(), true
}

func (s stubRenderer) IssueVLESSClient(context.Context, string, string) (domain.VLESSClient, error) {
	return domain.VLESSClient{}, nil
}

func (s stubRenderer) ListVLESSClients(context.Context, string) ([]domain.VLESSClient, error) {
	return nil, nil
}

func (s stubRenderer) RevokeVLESSClient(context.Context, string, string) error { return nil }

// Client-facing WireGuard credentials. The stub keeps them in a shared map so a
// test can issue through the handler and then see what the page renders.
func (s stubRenderer) IssueWGClient(_ context.Context, masterID, name string) (domain.WGClient, error) {
	if s.wgClients == nil {
		return domain.WGClient{}, errors.New("stub: no client store wired")
	}
	c := domain.WGClient{
		ID: "id-" + name, Name: name, Address: "10.80.0.2/32",
		PublicKey: "pub-" + name, PrivateKey: "priv-" + name, Enabled: true,
	}
	*s.wgClients = append(*s.wgClients, c)
	return c, nil
}

func (s stubRenderer) ListWGClients(context.Context, string) ([]domain.WGClient, error) {
	if s.wgClients == nil {
		return nil, nil
	}
	return *s.wgClients, nil
}

// The fleet's reserve doors. A stub that declares none renders the console's
// "no lifeline exits" case; the readiness matrix itself is tested in clientcfg.
func (s stubRenderer) LifelineExits(context.Context) ([]string, error) {
	if s.lifelineCalls != nil {
		*s.lifelineCalls++
	}
	return s.lifelines, s.lifelineErr
}

func (s stubRenderer) ExitEndpointHost(_ context.Context, exitID string) (string, error) {
	return s.exitHosts[exitID], nil
}

func (s stubRenderer) SetWGClientEnabled(_ context.Context, _, clientID string, enabled bool) error {
	if s.wgClients == nil {
		return store.ErrNotFound
	}
	for i := range *s.wgClients {
		if (*s.wgClients)[i].ID == clientID {
			(*s.wgClients)[i].Enabled = enabled
			return nil
		}
	}
	return store.ErrNotFound
}

func (s stubRenderer) RenameWGClient(_ context.Context, _, clientID, name string) error {
	if s.wgClients == nil {
		return store.ErrNotFound
	}
	for i := range *s.wgClients {
		if (*s.wgClients)[i].ID == clientID {
			(*s.wgClients)[i].Name = name
			return nil
		}
	}
	return store.ErrNotFound
}

func (s stubRenderer) RevokeWGClient(_ context.Context, _, clientID string) error {
	if s.wgClients == nil {
		return store.ErrNotFound
	}
	for i := range *s.wgClients {
		if (*s.wgClients)[i].ID == clientID {
			*s.wgClients = append((*s.wgClients)[:i], (*s.wgClients)[i+1:]...)
			return nil
		}
	}
	return store.ErrNotFound
}

func (s stubRenderer) ClientVLESSRouteThrough(string) []string { return s.routeThrough }

func newTestHandler(t *testing.T, renderer SpecRenderer) (*Handler, store.Store) {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	// Seed an admin so the handler is past first-run setup; tests authenticate
	// via the session cookie minted by sessionCookieFor.
	hash, _ := auth.HashPassword("test-password-123")
	secret := []byte("test-secret-test-secret-test-sec")
	if err := st.SetAuthCredential(context.Background(), "admin", hash, secret); err != nil {
		t.Fatal(err)
	}
	h, err := New(st, renderer, nil, nil, nil, nil, testSessionTTL)
	if err != nil {
		t.Fatal(err)
	}
	return h, st
}

// sessionCookieFor mints a valid session cookie for the seeded admin.
func sessionCookieFor(t *testing.T, h *Handler) *http.Cookie {
	t.Helper()
	rec, err := h.store.GetAuth(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: sessionCookie, Value: auth.Sign(rec.SessionSecret, rec.Username, time.Now().Add(testSessionTTL))}
}

func seed(t *testing.T, st store.Store, n domain.Node) {
	t.Helper()
	if err := st.UpsertNode(context.Background(), n); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, h http.Handler, path string) (*http.Response, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if hh, ok := h.(*Handler); ok {
		req.AddCookie(sessionCookieFor(t, hh))
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	res := rec.Result()
	body, _ := io.ReadAll(res.Body)
	return res, string(body)
}

func TestIndexListsNodesWithStates(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, Region: "de", State: domain.StateReady})
	seed(t, st, domain.Node{ID: "master-xa-1", Name: "master-xa-1", Role: domain.RoleMaster, State: domain.StateReconciling})

	res, body := get(t, h, "/")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", res.StatusCode)
	}
	for _, want := range []string{"exit-de-1", "master-xa-1", "wg", "fleet", `state-pill ready`, `state-pill reconciling`, "Ready", "Reconciling"} {
		if !strings.Contains(body, want) {
			t.Errorf("index body missing %q", want)
		}
	}
	// htmx live-refresh hook present.
	if !strings.Contains(body, `hx-get="/partials/nodes"`) {
		t.Error("index missing htmx live-refresh hook")
	}
}

func TestIndexEmpty(t *testing.T) {
	h, _ := newTestHandler(t, nil)
	res, body := get(t, h, "/")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", res.StatusCode)
	}
	if !strings.Contains(body, "No nodes registered") {
		t.Errorf("expected empty state, got:\n%s", body)
	}
}

func TestNodesPartial(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady})

	res, body := get(t, h, "/partials/nodes")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", res.StatusCode)
	}
	// Partial is the table only — no <html> shell.
	if strings.Contains(body, "<html") {
		t.Error("partial should not include the full layout")
	}
	if !strings.Contains(body, "exit-de-1") {
		t.Error("partial missing node")
	}
}

func TestNodeDetailWithStatusAndSpec(t *testing.T) {
	spec := domain.NodeSpec{
		Role:     domain.RoleExit,
		Egress:   domain.EgressWARP,
		WGServer: domain.WGServerSpec{ListenPort: 51820, AddressPool: "10.81.0.0/24", Address: "10.81.0.1", MTU: 1360},
	}
	h, st := newTestHandler(t, stubRenderer{spec: spec})
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, Region: "de", State: domain.StateReady, PublicIP: "198.51.100.7"})
	_ = st.RecordStatus(context.Background(), domain.NodeStatus{
		NodeID: "exit-de-1", State: domain.StateReady, EgressIP: "104.16.0.1",
		LastHandshake: time.Now().Add(-30 * time.Second),
		Checks:        []domain.HealthCheck{{Name: "warp-egress", OK: true, Detail: "cloudflare"}, {Name: "dns", OK: false}},
	})

	res, body := get(t, h, "/nodes/exit-de-1")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", res.StatusCode)
	}
	for _, want := range []string{
		"exit-de-1", "198.51.100.7", // inventory
		"104.16.0.1", "warp-egress", "cloudflare", // status + checks
		"check-mark ok", "check-mark bad", // check verdict glyphs (shape, not colour-only)
		`aria-label="warp-egress: pass"`, `aria-label="dns: fail"`, // accessible verdict
		// Desired-state card: the summary must be on the page WITHOUT unfolding
		// anything, and the detail sections must be present as folds.
		"WHAT THIS NODE CARRIES", "spec-summary", "spec-tablist", "RAW SPEC",
		"Egress", "warp", // summary answers "where does this exit go"
		"10.81.0.0/24", // detail rows still carry the specifics
	} {
		if !strings.Contains(body, want) {
			t.Errorf("detail body missing %q", want)
		}
	}
	// The old rendering was one <pre> dump; the page must not regress to it.
	if strings.Contains(body, "spec-pre") {
		t.Error("the spec is back to a pre-formatted dump")
	}
}

// The module version cannot tell AmneziaWG builds apart, so the node page shows
// the package build and srcversion the agent reported — and says so plainly when
// nothing was reported or a newer build waits for a module reload.
func TestNodeDetailShowsAWGModuleBuild(t *testing.T) {
	tests := []struct {
		name    string
		build   domain.AWGModuleBuild
		want    []string
		notWant []string
	}{
		{
			name:    "reported",
			build:   domain.AWGModuleBuild{PackageVersion: "1.0.0-0~202609061402+4569c4c", SrcVersion: "A1B2C3D4E5F60718293A4B5"},
			want:    []string{"AWG module", "1.0.0-0~202609061402&#43;4569c4c", "srcversion A1B2C3D4E5F60718293A4B5"},
			notWant: []string{"reload pending", "not reported"},
		},
		{
			name: "reload pending",
			build: domain.AWGModuleBuild{
				PackageVersion: "1.0.0-0~202609061402+4569c4c", SrcVersion: "0123456789ABCDEF0123456", ReloadPending: true,
			},
			want: []string{"1.0.0-0~202609061402&#43;4569c4c", "srcversion 0123456789ABCDEF0123456", "reload pending"},
		},
		{
			name:    "module without the package",
			build:   domain.AWGModuleBuild{SrcVersion: "A1B2C3D4E5F60718293A4B5"},
			want:    []string{"build unknown", "srcversion A1B2C3D4E5F60718293A4B5"},
			notWant: []string{"reload pending"},
		},
		{
			name: "not reported",
			want: []string{"AWG module", "— (not reported)"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, st := newTestHandler(t, nil)
			seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady,
				AgentVersion: "v0.3.5", WireVersion: 14, AWGModule: tc.build})
			_, body := get(t, h, "/nodes/exit-de-1")
			for _, w := range tc.want {
				if !strings.Contains(body, w) {
					t.Errorf("node page missing %q", w)
				}
			}
			for _, w := range tc.notWant {
				if strings.Contains(body, w) {
					t.Errorf("node page shows %q, should not", w)
				}
			}
		})
	}
}

// wg-easy is not run anymore: no node page may link to its admin UI.
func TestMasterDetailHasNoWGEasyLink(t *testing.T) {
	h, st := newTestHandler(t, stubRenderer{spec: domain.NodeSpec{Role: domain.RoleMaster, Master: &domain.MasterSpec{}}})
	seed(t, st, domain.Node{ID: "master-xa-1", Name: "master-xa-1", Role: domain.RoleMaster, MgmtAddr: "10.20.25.254", State: domain.StateReady})

	_, body := get(t, h, "/nodes/master-xa-1")
	if strings.Contains(body, ":44423") || strings.Contains(body, "wg-easy") {
		t.Errorf("master detail still links to wg-easy:\n%s", body)
	}
}

func TestNodeDetailNotFound(t *testing.T) {
	h, _ := newTestHandler(t, nil)
	res, _ := get(t, h, "/nodes/ghost")
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", res.StatusCode)
	}
}

func TestStaticAssetsServed(t *testing.T) {
	h, _ := newTestHandler(t, nil)
	for _, path := range []string{"/static/app.css", "/static/htmx.min.js"} {
		res, _ := get(t, h, path)
		if res.StatusCode != http.StatusOK {
			t.Errorf("%s status = %d", path, res.StatusCode)
		}
	}
}

func TestFormatSinceBuckets(t *testing.T) {
	cases := map[time.Duration]string{
		5 * time.Second:  "5s ago",
		3 * time.Minute:  "3m ago",
		2 * time.Hour:    "2h ago",
		50 * time.Hour:   "2d ago",
		-1 * time.Second: "just now",
	}
	for d, want := range cases {
		if got := formatSince(d); got != want {
			t.Errorf("formatSince(%v) = %q, want %q", d, got, want)
		}
	}
}

func post(t *testing.T, h http.Handler, path string) *http.Response {
	return postWith(t, h, path, nil)
}

// postWith posts with a body, which destructive actions now need: they refuse a
// request carrying no `confirm` and render a confirmation page instead, because
// their only other prompt is JavaScript that may not have loaded.
func postWith(t *testing.T, h http.Handler, path string, form url.Values) *http.Response {
	t.Helper()
	var req *http.Request
	if form == nil {
		req = httptest.NewRequest(http.MethodPost, path, nil)
	} else {
		req = httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if hh, ok := h.(*Handler); ok {
		req.Header.Set("X-CSRF-Token", hh.csrf)
		req.AddCookie(sessionCookieFor(t, hh))
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Result()
}

func TestDrainUndrainActions(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady})

	res := post(t, h, "/nodes/exit-de-1/drain")
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("drain status = %d, want 303", res.StatusCode)
	}
	if n, _ := st.GetNode(context.Background(), "exit-de-1"); !n.Drain {
		t.Error("drain action did not set the flag")
	}

	res = post(t, h, "/nodes/exit-de-1/undrain")
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("undrain status = %d", res.StatusCode)
	}
	if n, _ := st.GetNode(context.Background(), "exit-de-1"); n.Drain {
		t.Error("undrain action did not clear the flag")
	}
}

func TestDeleteAction(t *testing.T) {
	h, st := newTestHandler(t, nil)
	// Decommissioned: the handler enforces the drain->decommission->delete order
	// server-side, not just in the template.
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady, Decommission: true})

	// Unconfirmed: the server asks, and deletes nothing. The page's own prompt is
	// JavaScript — deferred, and absent entirely with scripting off — so without this
	// the most destructive action in the console happened on one click, silently.
	res := post(t, h, "/nodes/exit-de-1/delete")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("unconfirmed delete status = %d, want the confirmation page", res.StatusCode)
	}
	body, _ := io.ReadAll(res.Body)
	if !strings.Contains(string(body), "Delete exit-de-1?") {
		t.Errorf("the confirmation page does not name what it is about to do:\n%s", body)
	}
	if _, err := st.GetNode(context.Background(), "exit-de-1"); err != nil {
		t.Fatal("an unconfirmed delete removed the node anyway")
	}

	// Confirmed: it goes through.
	res = postWith(t, h, "/nodes/exit-de-1/delete", url.Values{"confirm": {"1"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("confirmed delete status = %d", res.StatusCode)
	}
	if _, err := st.GetNode(context.Background(), "exit-de-1"); err == nil {
		t.Error("delete action did not remove the node")
	}
}

func TestDeleteGatedOnDecommission(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady})

	// Not decommissioned ⇒ disabled Delete (no form).
	if _, body := get(t, h, "/nodes/exit-de-1"); strings.Contains(body, `action="/nodes/exit-de-1/delete"`) {
		t.Error("delete form should be hidden until the node is decommissioned")
	}

	// Once decommissioned ⇒ the delete form appears.
	_ = st.SetNodeDecommission(context.Background(), "exit-de-1", true)
	if _, body := get(t, h, "/nodes/exit-de-1"); !strings.Contains(body, `action="/nodes/exit-de-1/delete"`) {
		t.Error("decommissioned node should show the delete form")
	}
}

func TestNodeStatusPartial(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady})
	_ = st.RecordStatus(context.Background(), domain.NodeStatus{
		NodeID: "exit-de-1", State: domain.StateReady,
		Checks: []domain.HealthCheck{{Name: "warp-egress", OK: true, Detail: "cloudflare"}},
	})

	res, body := get(t, h, "/nodes/exit-de-1/status")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status partial = %d", res.StatusCode)
	}
	// The fragment is just the status body — no full-page chrome (no topbar).
	if strings.Contains(body, "<header") || strings.Contains(body, "<!doctype") {
		t.Error("status partial must be a fragment, not the full page")
	}
	for _, want := range []string{"warp-egress", "cloudflare", "HEALTH CHECKS", "LIVE"} {
		if !strings.Contains(body, want) {
			t.Errorf("status partial missing %q", want)
		}
	}
}

func TestDecommissionGatedOnDrain(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady})

	// Not drained ⇒ decommission is refused (would tear down a live LB target).
	post(t, h, "/nodes/exit-de-1/decommission")
	if n, _ := st.GetNode(context.Background(), "exit-de-1"); n.Decommission {
		t.Fatal("decommission must be refused while the node is still in routing")
	}
	// The disabled button is shown, not the active form.
	if _, body := get(t, h, "/nodes/exit-de-1"); strings.Contains(body, `action="/nodes/exit-de-1/decommission"`) {
		t.Error("decommission form should be hidden (disabled button) until drained")
	}

	// Drain first ⇒ decommission now succeeds — once confirmed. Decommissioning
	// tears a live node's data plane down, so it carries the same server-side floor
	// as delete and revoke: an unconfirmed POST renders the page and changes nothing.
	_ = st.SetNodeDrain(context.Background(), "exit-de-1", true)
	res := post(t, h, "/nodes/exit-de-1/decommission")
	if res.StatusCode != http.StatusOK {
		t.Errorf("unconfirmed decommission status = %d, want the confirmation page", res.StatusCode)
	}
	if n, _ := st.GetNode(context.Background(), "exit-de-1"); n.Decommission {
		t.Fatal("an unconfirmed decommission tore the node down anyway")
	}
	postWith(t, h, "/nodes/exit-de-1/decommission", url.Values{"confirm": {"1"}})
	if n, _ := st.GetNode(context.Background(), "exit-de-1"); !n.Decommission {
		t.Fatal("decommission should succeed once the node is drained and confirmed")
	}
}

func TestRecommissionClearsDecommission(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady, Drain: true, Decommission: true})

	// The cancel-decommission form is offered for a decommissioned node.
	if _, body := get(t, h, "/nodes/exit-de-1"); !strings.Contains(body, `action="/nodes/exit-de-1/recommission"`) {
		t.Error("decommissioned node should offer Cancel decommission")
	}
	post(t, h, "/nodes/exit-de-1/recommission")
	if n, _ := st.GetNode(context.Background(), "exit-de-1"); n.Decommission {
		t.Fatal("recommission must clear the decommission flag")
	}
}

// TestActionErrorRedirectsWithFlash covers the error path: a store mutation that
// fails (here, a drain on a node that does not exist) must redirect back to the
// originating page with a one-shot flash cookie — NOT dump a bare http.Error text
// page. The CSRF guard still gates the request.
func TestActionErrorRedirectsWithFlash(t *testing.T) {
	h, _ := newTestHandler(t, nil) // no node seeded ⇒ the mutation fails

	res := post(t, h, "/nodes/ghost/drain")
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("failed action status = %d, want 303 (redirect, not a bare error page)", res.StatusCode)
	}
	if loc := res.Header.Get("Location"); loc != "/nodes/ghost" {
		t.Errorf("redirect Location = %q, want /nodes/ghost", loc)
	}
	var flashed bool
	for _, c := range res.Cookies() {
		if c.Name == flashCookie && c.Value != "" {
			flashed = true
		}
	}
	if !flashed {
		t.Error("failed action should set a flash cookie carrying the error")
	}

	// The error path is still CSRF-gated: authenticated but no token ⇒ 403, no flash.
	req := httptest.NewRequest(http.MethodPost, "/nodes/ghost/drain", nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(sessionCookieFor(t, h))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Result().StatusCode != http.StatusForbidden {
		t.Errorf("missing-CSRF failed action = %d, want 403", rec.Result().StatusCode)
	}
}

func TestActionsRejectCrossSite(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady})

	req := httptest.NewRequest(http.MethodPost, "/nodes/exit-de-1/drain", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.AddCookie(sessionCookieFor(t, h))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Result().StatusCode != http.StatusForbidden {
		t.Errorf("cross-site POST = %d, want 403", rec.Result().StatusCode)
	}
	if n, _ := st.GetNode(context.Background(), "exit-de-1"); n.Drain {
		t.Error("cross-site POST must not mutate")
	}
}

func TestActionsRejectMissingCSRF(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady})

	// Authenticated but no CSRF token must still 403.
	req := httptest.NewRequest(http.MethodPost, "/nodes/exit-de-1/drain", nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(sessionCookieFor(t, h))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Result().StatusCode != http.StatusForbidden {
		t.Errorf("missing-CSRF POST = %d, want 403", rec.Result().StatusCode)
	}
	if n, _ := st.GetNode(context.Background(), "exit-de-1"); n.Drain {
		t.Error("missing-CSRF POST must not mutate")
	}

	// A wrong token is rejected too.
	req = httptest.NewRequest(http.MethodPost, "/nodes/exit-de-1/drain", nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-CSRF-Token", "not-the-real-token")
	req.AddCookie(sessionCookieFor(t, h))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Result().StatusCode != http.StatusForbidden {
		t.Errorf("bad-CSRF POST = %d, want 403", rec.Result().StatusCode)
	}
}

func TestActionFormsCarryCSRFToken(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady})

	res, body := get(t, h, "/nodes/exit-de-1")
	if !strings.Contains(body, `name="csrf_token" value="`+h.csrf+`"`) {
		t.Error("detail page forms missing CSRF token field")
	}
	var found bool
	for _, c := range res.Cookies() {
		if c.Name == csrfCookie && c.Value == h.csrf {
			found = true
		}
	}
	if !found {
		t.Error("detail page did not set the CSRF double-submit cookie")
	}
}

func TestDetailShowsDrainButton(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady})

	_, body := get(t, h, "/nodes/exit-de-1")
	if !strings.Contains(body, `action="/nodes/exit-de-1/drain"`) {
		t.Error("detail page missing drain action")
	}
	// Delete is gated on Decommission: a non-decommissioned node shows a disabled
	// Delete button, not the delete form.
	if strings.Contains(body, `action="/nodes/exit-de-1/delete"`) {
		t.Error("non-decommissioned node should not show an active delete form")
	}
	if !strings.Contains(body, "Decommission and tear down first") {
		t.Error("non-decommissioned node should show the disabled-delete tooltip")
	}
	// Once drained, show undrain + draining badge.
	_ = st.SetNodeDrain(context.Background(), "exit-de-1", true)
	_, body = get(t, h, "/nodes/exit-de-1")
	if !strings.Contains(body, `action="/nodes/exit-de-1/undrain"`) {
		t.Error("drained node should show undrain action")
	}
	if !strings.Contains(body, "subbadge drain") {
		t.Error("drained node should show draining badge")
	}
}

func TestDetailShowsEgressBlockedBadge(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateDegraded})

	// No status yet ⇒ no badge.
	if _, body := get(t, h, "/nodes/exit-de-1"); strings.Contains(body, "egress blocked") {
		t.Error("node without status should not show the egress-blocked badge")
	}

	// A failing egress-reachability self-check ⇒ blocked badge.
	_ = st.RecordStatus(context.Background(), domain.NodeStatus{
		NodeID: "exit-de-1",
		State:  domain.StateDegraded,
		Checks: []domain.HealthCheck{
			{Name: domain.CheckEgressReachability, OK: false, Detail: "blocked: WARP path unreachable"},
		},
	})
	if _, body := get(t, h, "/nodes/exit-de-1"); !strings.Contains(body, "egress blocked") {
		t.Error("node with a failing egress-reachability check should show the egress-blocked badge")
	}
}

func TestDetailShowsEgressFailoverBadge(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady})

	// Active egress = direct (failed over) ⇒ failover badge.
	_ = st.RecordStatus(context.Background(), domain.NodeStatus{
		NodeID: "exit-de-1", State: domain.StateReady,
		Checks: []domain.HealthCheck{{Name: domain.CheckEgressActive, OK: true, Detail: "direct"}},
	})
	if _, body := get(t, h, "/nodes/exit-de-1"); !strings.Contains(body, "egress: direct") {
		t.Error("failed-over node should show the egress failover badge")
	}

	// Active egress = warp (preferred) ⇒ no failover badge.
	_ = st.RecordStatus(context.Background(), domain.NodeStatus{
		NodeID: "exit-de-1", State: domain.StateReady,
		Checks: []domain.HealthCheck{{Name: domain.CheckEgressActive, OK: true, Detail: "warp"}},
	})
	if _, body := get(t, h, "/nodes/exit-de-1"); strings.Contains(body, "egress: warp") {
		t.Error("a node on the preferred egress should not show the failover badge")
	}
}

func TestDecommissionAction(t *testing.T) {
	h, st := newTestHandler(t, nil)
	// Drained first — decommission is gated on Drain (see TestDecommissionGatedOnDrain).
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady, Drain: true})

	res := postWith(t, h, "/nodes/exit-de-1/decommission", url.Values{"confirm": {"1"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("decommission status = %d", res.StatusCode)
	}
	if n, _ := st.GetNode(context.Background(), "exit-de-1"); !n.Decommission {
		t.Error("decommission action did not set the flag")
	}
	_, body := get(t, h, "/nodes/exit-de-1")
	if !strings.Contains(body, "subbadge decommission") {
		t.Error("decommissioning node should show the badge")
	}
}

type stubProv struct {
	provisionable bool
	triggered     string
	upgraded      string
	err           error
	manifest      []domain.Node
}

func (s *stubProv) Provisionable(string) bool { return s.provisionable }
func (s *stubProv) TriggerAsync(id string) error {
	s.triggered = id
	return s.err
}
func (s *stubProv) TriggerUpgrade(id string) error {
	s.upgraded = id
	return s.err
}
func (s *stubProv) ManifestNodes() []domain.Node { return s.manifest }

func newProvHandler(t *testing.T, prov Provisioner) (*Handler, store.Store) {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	// Seed admin so session cookies work for prov-handler tests too.
	hash, _ := auth.HashPassword("test-password-123")
	secret := []byte("test-secret-test-secret-test-sec")
	if err := st.SetAuthCredential(context.Background(), "admin", hash, secret); err != nil {
		t.Fatal(err)
	}
	h, err := New(st, nil, prov, nil, nil, nil, testSessionTTL)
	if err != nil {
		t.Fatal(err)
	}
	return h, st
}

func TestProvisionAction(t *testing.T) {
	prov := &stubProv{provisionable: true}
	h, st := newProvHandler(t, prov)
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StatePending})

	// Unconfirmed: the server asks and starts nothing. Provisioning reaches the box
	// over SSH and CLEARS Drain/Decommission, so it is not a read-only button.
	res := post(t, h, "/nodes/exit-de-1/provision")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("unconfirmed provision status = %d, want the confirmation page", res.StatusCode)
	}
	if prov.triggered != "" {
		t.Fatalf("an unconfirmed provision triggered the node anyway (%q)", prov.triggered)
	}

	res = postWith(t, h, "/nodes/exit-de-1/provision", url.Values{"confirm": {"1"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("provision status = %d", res.StatusCode)
	}
	if prov.triggered != "exit-de-1" {
		t.Errorf("TriggerAsync not called with the node id, got %q", prov.triggered)
	}
}

func TestUpgradeAction(t *testing.T) {
	// A provisioned (Ready) node can have its agent rolled forward. The success
	// path 303-redirects; the failure path flashes-and-redirects (not a bare error).
	prov := &stubProv{provisionable: true}
	h, st := newProvHandler(t, prov)
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady})

	res := post(t, h, "/nodes/exit-de-1/upgrade")
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("upgrade status = %d, want 303", res.StatusCode)
	}
	if prov.upgraded != "exit-de-1" {
		t.Errorf("TriggerUpgrade not called with the node id, got %q", prov.upgraded)
	}

	// TriggerUpgrade error ⇒ redirect back to the node page with a flash, not 4xx text.
	prov.err = errInjected
	res = post(t, h, "/nodes/exit-de-1/upgrade")
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("failed upgrade status = %d, want 303", res.StatusCode)
	}
	if loc := res.Header.Get("Location"); loc != "/nodes/exit-de-1" {
		t.Errorf("failed upgrade Location = %q, want /nodes/exit-de-1", loc)
	}
	var flashed bool
	for _, c := range res.Cookies() {
		if c.Name == flashCookie && c.Value != "" {
			flashed = true
		}
	}
	if !flashed {
		t.Error("failed upgrade should set a flash cookie")
	}

	// Still CSRF-gated: authenticated but no token ⇒ 403.
	req := httptest.NewRequest(http.MethodPost, "/nodes/exit-de-1/upgrade", nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(sessionCookieFor(t, h))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Result().StatusCode != http.StatusForbidden {
		t.Errorf("missing-CSRF upgrade = %d, want 403", rec.Result().StatusCode)
	}
}

func TestUpgradeUnavailableWhenNoManager(t *testing.T) {
	h, st := newTestHandler(t, nil) // prov is nil
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady})
	res := post(t, h, "/nodes/exit-de-1/upgrade")
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("upgrade without manager = %d, want 503", res.StatusCode)
	}
}

func TestProvisionButtonShownForPending(t *testing.T) {
	prov := &stubProv{provisionable: true}
	h, st := newProvHandler(t, prov)
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StatePending})

	_, body := get(t, h, "/nodes/exit-de-1")
	if !strings.Contains(body, `action="/nodes/exit-de-1/provision"`) {
		t.Error("Pending provisionable node should show the Provision button")
	}

	// A Ready node should NOT offer provisioning.
	_ = st.SetNodeState(context.Background(), "exit-de-1", domain.StateReady, "")
	_, body = get(t, h, "/nodes/exit-de-1")
	if strings.Contains(body, `action="/nodes/exit-de-1/provision"`) {
		t.Error("Ready node should not show the Provision button")
	}
}

func TestProvisionUnavailableWhenNoManager(t *testing.T) {
	h, st := newTestHandler(t, nil) // prov is nil
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StatePending})
	res := post(t, h, "/nodes/exit-de-1/provision")
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("provision without manager = %d, want 503", res.StatusCode)
	}
}

func TestManifestNodeShownAsPending(t *testing.T) {
	// A node declared in the manifest but absent from the store must appear
	// (Pending) in the list and be viewable so it can be provisioned.
	prov := &stubProv{
		provisionable: true,
		manifest:      []domain.Node{{ID: "exit-new", Name: "exit-new", Role: domain.RoleExit, State: domain.StatePending}},
	}
	h, _ := newProvHandler(t, prov)

	_, list := get(t, h, "/")
	if !strings.Contains(list, "exit-new") {
		t.Error("manifest-only node should appear in the fleet list")
	}
	res, detail := get(t, h, "/nodes/exit-new")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("manifest node detail = %d, want 200", res.StatusCode)
	}
	if !strings.Contains(detail, `action="/nodes/exit-new/provision"`) {
		t.Error("manifest-only node detail should offer provisioning")
	}
}

func TestTransportSwitchAction(t *testing.T) {
	// A dual-transport exit renders the switch; the POST records the override.
	spec := domain.NodeSpec{
		Role:              domain.RoleExit,
		WGServer:          domain.WGServerSpec{ListenPort: 443, AddressPool: "10.81.0.0/24"},
		EnabledTransports: []domain.MasterTransport{domain.TransportAWG, domain.TransportRealityXHTTP},
		ActiveTransport:   domain.TransportAWG,
		Reality: &domain.RealityServerSpec{
			ListenPort: 8443, ServerName: "www.microsoft.com", Dest: "www.microsoft.com:443",
			UUID: "u", ShortID: "ab",
		},
	}
	h, st := newTestHandler(t, stubRenderer{spec: spec})
	// The handler must durably persist the switch to the manifest before the store.
	var persisted []domain.MasterTransport
	h.persistTransport = func(exitName string, tr domain.MasterTransport) error {
		if exitName != "exit-de-1" {
			t.Errorf("persistTransport exit = %q, want exit-de-1", exitName)
		}
		persisted = append(persisted, tr)
		return nil
	}
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady})

	_, body := get(t, h, "/nodes/exit-de-1")
	for _, want := range []string{
		// "AWG", not "AmneziaWG": the label was shortened so the primary transport
		// is not twice the width of its fallback in a 10.5px badge.
		"TRANSPORT", "AWG", "REALITY", "www.microsoft.com",
		"/nodes/exit-de-1/transport/reality-xhttp",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("detail page missing transport switch element %q", want)
		}
	}

	res := post(t, h, "/nodes/exit-de-1/transport/reality-xhttp")
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("transport switch status = %d, want 303", res.StatusCode)
	}
	if n, _ := st.GetNode(context.Background(), "exit-de-1"); n.ActiveTransport != domain.TransportRealityXHTTP {
		t.Errorf("override = %q, want reality-xhttp", n.ActiveTransport)
	}
	if len(persisted) != 1 || persisted[0] != domain.TransportRealityXHTTP {
		t.Errorf("manifest persist = %v, want [reality-xhttp]", persisted)
	}

	if res := post(t, h, "/nodes/exit-de-1/transport/carrier-pigeon"); res.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown transport status = %d, want 400", res.StatusCode)
	}
	// An invalid transport must never reach the manifest writer.
	if len(persisted) != 1 {
		t.Errorf("persist called for invalid transport: %v", persisted)
	}
}

func TestListShowsEgressIP(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady, PublicIP: "198.51.100.7"})
	_ = st.RecordStatus(context.Background(), domain.NodeStatus{NodeID: "exit-de-1", State: domain.StateReady, EgressIP: "104.16.0.9"})
	_, body := get(t, h, "/")
	if !strings.Contains(body, "104.16.0.9") {
		t.Errorf("fleet list should show the exit's egress IP:\n%s", body)
	}
}

func TestListShowsTransportAndMgmt(t *testing.T) {
	spec := domain.NodeSpec{
		Role:              domain.RoleExit,
		EnabledTransports: []domain.MasterTransport{domain.TransportAWG, domain.TransportRealityXHTTP},
		ActiveTransport:   domain.TransportRealityXHTTP,
	}
	h, st := newTestHandler(t, stubRenderer{spec: spec})
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady, MgmtAddr: "10.20.3.22"})
	_, body := get(t, h, "/")
	for _, want := range []string{"10.20.3.22" /* mgmt addr on the card */, "REALITY" /* active transport */, "MGMT" /* address-grid label */} {
		if !strings.Contains(body, want) {
			t.Errorf("fleet list missing %q:\n%s", want, body)
		}
	}
}

// TestNodeSpecDetailGroupsStartCollapsed pins the page's opening height. The
// detail groups are the "I need to dig" case — the summary card above already
// answers the common question — so an operator opening a node should meet a short
// index of what the node has, not a screenful they scroll past every time.
//
// Native <details> also means this survives with no JS and stays keyboard- and
// screen-reader-navigable.
func TestNodeSpecDetailGroupsStartCollapsed(t *testing.T) {
	h, st := newTestHandler(t, stubRenderer{spec: domain.NodeSpec{
		Role:     domain.RoleExit,
		WGServer: domain.WGServerSpec{ListenPort: 51820, AddressPool: "10.81.0.0/24", MTU: 1380},
		Routing:  domain.RoutingSpec{EgressInterface: "wgcf", ClientCIDR: "10.81.0.0/24"},
	}})
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady})

	_, body := get(t, h, "/nodes/exit-de-1")
	if !strings.Contains(body, `<details class="spec-group">`) {
		t.Fatal("detail groups must be collapsible")
	}
	if strings.Contains(body, `<details class="spec-group" open`) || strings.Contains(body, `class="spec-group" open`) {
		t.Error("detail groups must start collapsed so the page opens short")
	}
	// The summary is the answer and stays visible — collapsing it would defeat the
	// point of having it.
	if !strings.Contains(body, "spec-summary") {
		t.Error("the summary card must not be behind a fold")
	}
}

// TestMasterDetailDoesNotDuplicateExitLiveness is the guard against the page
// growing a second copy of the fleet list. Per-exit liveness, latency and which
// exit is carrying traffic are the fleet page's job and are covered by
// TestFleetTopology; the node page used to repeat them as one row per exit that
// was frequently just a name and a tick, and read as noise.
//
// The node page's contribution is what the fleet page does NOT have: the endpoint
// with its port, the tunnel address and the per-tunnel MTU.
func TestMasterDetailDoesNotDuplicateExitLiveness(t *testing.T) {
	spec := domain.NodeSpec{Role: domain.RoleMaster, Master: &domain.MasterSpec{
		ExitTunnels: []domain.ExitTunnel{{
			Name: "exit-de-1", Endpoint: "198.51.100.7:51820", TunnelIP: "10.81.0.2",
			MTU: 1380, Transport: domain.TransportAWG,
		}},
	}}
	h, st := newTestHandler(t, stubRenderer{spec: spec})
	seed(t, st, domain.Node{ID: "master-xa-1", Name: "master-xa-1", Role: domain.RoleMaster, State: domain.StateReady})
	_ = st.RecordStatus(context.Background(), domain.NodeStatus{
		NodeID: "master-xa-1", State: domain.StateReady,
		ExitHealth: []domain.ExitTunnelHealth{
			{Name: "exit-de-1", Alive: true, Delay: 42 * time.Millisecond, LastTest: time.Now().Add(-5 * time.Second), Selected: true},
			{Name: "exit-nl-1", Alive: false},
		},
	})

	_, body := get(t, h, "/nodes/master-xa-1")
	// Match the markup the duplicate list was made of, not prose: "carrying" is a
	// legitimate word for the table note to use when pointing at the fleet page.
	for _, gone := range []string{`panel-sublabel">EXIT TUNNELS`, "check-carry"} {
		if strings.Contains(body, gone) {
			t.Errorf("the node page is duplicating the fleet page's exit liveness list again (%q)", gone)
		}
	}
	// exit-nl-1 exists only in the live report, not in the spec — it must not appear.
	if strings.Contains(body, "exit-nl-1") {
		t.Error("a live-only exit leaked onto the node page")
	}
	// What this page uniquely owns must be there.
	for _, want := range []string{"Exit proxies", "198.51.100.7:51820", "10.81.0.2", "1380"} {
		if !strings.Contains(body, want) {
			t.Errorf("master detail missing %q — the facts the fleet page does not carry", want)
		}
	}
}

// TestFleetTopology covers the fleet-list topology panel: it derives the carrying
// exit and per-exit latency from the master's ExitHealth report, formats latency
// the way the design shows it, and flags a slow path amber. It also pins the
// master trunk's own field set (Region, MgmtAddr, PublicIP, handshake/seen) —
// commit 336b3d0 silently dropped the trunk's Region and c0bfc21 had to restore
// it, with this suite green throughout, because nothing here asserted on the
// trunk beyond its name and balancing count.
func TestFleetTopology(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "master-xa-1", Name: "master-xa-1", Role: domain.RoleMaster, Region: "fi", MgmtAddr: "10.20.3.10", PublicIP: "203.0.113.10", State: domain.StateReady})
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, Region: "de", State: domain.StateReady})
	seed(t, st, domain.Node{ID: "exit-nl-1", Name: "exit-nl-1", Role: domain.RoleExit, Region: "nl", State: domain.StateReady})
	// The master's view of the two tunnels: de carries traffic at 107ms; nl is slow.
	_ = st.RecordStatus(context.Background(), domain.NodeStatus{
		NodeID: "master-xa-1", State: domain.StateReady,
		ExitHealth: []domain.ExitTunnelHealth{
			{Name: "exit-de-1-reality", Alive: true, Delay: 107 * time.Millisecond, Selected: true},
			{Name: "exit-nl-1-reality", Alive: true, Delay: 1088 * time.Millisecond},
		},
	})

	_, body := get(t, h, "/")
	for _, want := range []string{
		"topo-panel", "master-xa-1", "balancing 2 exits", // master trunk
		`<span class="topo-tag">fi</span>`, // master trunk Region (fi is unique — "ru" collides with the node ID)
		"10.20.3.10",                       // master trunk MgmtAddr
		">MGMT<",                           // master trunk MGMT label
		"203.0.113.10",                     // master trunk PublicIP
		"seen ",                            // master trunk handshake/seen footer
		"topo-rail is-live",                // traffic reaches the carrying group
		// The CARRYING group header is what says a row is carrying. The per-row
		// "ACTIVE" badge that used to repeat it is gone: every row inside the group
		// is carrying by definition, and it said so at 8.5px — the smallest text in
		// the console for one of its most important facts.
		"CARRYING", "107ms", // carrying exit (de)
		`topo-exit-lat slow`, "1.088s", // slow exit (nl), formatted as seconds
	} {
		if !strings.Contains(body, want) {
			t.Errorf("fleet topology missing %q", want)
		}
	}
}

// TestExitDelayMarksEveryCarryingExit is a regression guard for tiered exit
// selection: under the load-balance tier, several exits carry traffic at once, so
// exitDelay must OR the carrying flag across every matching health entry rather
// than picking a single winner. Pins the multi-carrier behaviour so a later
// refactor cannot quietly reintroduce a single-winner assumption.
func TestExitDelayMarksEveryCarryingExit(t *testing.T) {
	health := []domain.ExitTunnelHealth{
		{Name: "vn1", Delay: 100 * time.Millisecond, Selected: true},
		{Name: "vn2", Delay: 98 * time.Millisecond, Selected: true},
		{Name: "anz3", Delay: 201 * time.Millisecond, Selected: false},
	}
	for name, want := range map[string]bool{"vn1": true, "vn2": true, "anz3": false} {
		_, carrying, ok := exitDelay(health, name)
		if !ok {
			t.Fatalf("%s: expected a delay reading", name)
		}
		if carrying != want {
			t.Errorf("%s: carrying = %v, want %v", name, carrying, want)
		}
	}
}

// TestFleetWithoutMasterStillRendersExits: with no master there is no hub card, but
// the exits must still render (the flat table is gone, so hiding them would lose a
// node).
func TestFleetWithoutMasterStillRendersExits(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady})
	_, body := get(t, h, "/")
	if !strings.Contains(body, "exit-de-1") {
		t.Error("exit must still render in the topology when there is no master")
	}
	if strings.Contains(body, "badge-master") {
		t.Error("master hub card should be absent when there is no master node")
	}
}

func TestSetupCreatesAdminAndLogsIn(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	h, _ := New(st, nil, nil, nil, nil, nil, testSessionTTL) // no admin seeded

	// With no admin, "/" redirects to /setup.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("Location") != "/setup" {
		t.Fatalf("no-admin / -> %q; want /setup", rec.Header().Get("Location"))
	}

	// POST /setup creates the admin and sets a session cookie.
	form := url.Values{"csrf_token": {h.csrf}, "username": {"admin"}, "password": {"hunter2hunter2"}, "confirm": {"hunter2hunter2"}}
	req = httptest.NewRequest(http.MethodPost, "/setup", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /setup = %d; want 303", rec.Code)
	}
	var hasSession bool
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie && c.Value != "" {
			hasSession = true
		}
	}
	if !hasSession {
		t.Error("setup did not set a session cookie")
	}
	if ok, _ := st.AuthConfigured(context.Background()); !ok {
		t.Error("setup did not persist the admin")
	}
}

func TestLoginAndLogout(t *testing.T) {
	h, st := newTestHandler(t, nil) // seeds admin "admin"/"test-password-123"
	_ = st

	bad := url.Values{"csrf_token": {h.csrf}, "username": {"admin"}, "password": {"wrong"}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(bad.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusSeeOther {
		t.Error("wrong password should not redirect to /")
	}

	good := url.Values{"csrf_token": {h.csrf}, "username": {"admin"}, "password": {"test-password-123"}}
	req = httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(good.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("login = %d loc %q; want 303 /", rec.Code, rec.Header().Get("Location"))
	}

	var loggedIn bool
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie && c.Value != "" {
			loggedIn = true
		}
	}
	if !loggedIn {
		t.Error("login did not set a session cookie")
	}

	// Logout clears the cookie.
	req = httptest.NewRequest(http.MethodPost, "/logout", nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-CSRF-Token", h.csrf)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var cleared bool
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("logout did not clear the session cookie")
	}
}

func TestExitNodeHasNoExitTunnelCard(t *testing.T) {
	h, st := newTestHandler(t, stubRenderer{spec: domain.NodeSpec{Role: domain.RoleExit}})
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady})
	_ = st.RecordStatus(context.Background(), domain.NodeStatus{NodeID: "exit-de-1", State: domain.StateReady})
	if _, body := get(t, h, "/nodes/exit-de-1"); strings.Contains(body, "EXIT TUNNELS") {
		t.Error("an exit node must not show the Exit tunnels section")
	}
}

// TestMasterRoutingButtonsExitOnly: the take-out-of-routing / decommission /
// delete lifecycle is exit-only — the master is the client gateway/balancer, so
// those actions must not appear on its detail page. Exits still show them.
func TestMasterRoutingButtonsExitOnly(t *testing.T) {
	h, st := newTestHandler(t, stubRenderer{spec: domain.NodeSpec{Role: domain.RoleMaster}})
	seed(t, st, domain.Node{ID: "master-xa-1", Name: "master-xa-1", Role: domain.RoleMaster, State: domain.StateReady})
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady})

	_, master := get(t, h, "/nodes/master-xa-1")
	// Match the form ACTIONS, not label words: the raw spec panel legitimately
	// contains domain field names, and NodeSpec has a Decommission field.
	for _, s := range []string{"Take out of routing", "/drain", "/decommission", "/delete"} {
		if strings.Contains(master, s) {
			t.Errorf("master detail must not contain routing-lifecycle element %q", s)
		}
	}
	_, exit := get(t, h, "/nodes/exit-de-1")
	for _, s := range []string{">Drain<", "Decommission", "Delete"} {
		if !strings.Contains(exit, s) {
			t.Errorf("exit detail must contain routing-lifecycle element %q", s)
		}
	}
}

func TestChangePassword(t *testing.T) {
	h, st := newTestHandler(t, nil) // admin "admin"/"test-password-123"

	// Profile page renders for an authenticated user.
	// The panel is titled CHANGE PASSWORD; its only button now says "Save" rather
	// than repeating the title back at the operator.
	if _, body := get(t, h, "/profile"); !strings.Contains(body, "admin") || !strings.Contains(body, "CHANGE PASSWORD") {
		t.Error("profile page missing username or change-password form")
	}

	// Wrong current password is rejected and does not change the hash.
	before, _ := st.GetAuth(context.Background())
	form := url.Values{"csrf_token": {h.csrf}, "current": {"nope"}, "password": {"new-password-12345"}, "confirm": {"new-password-12345"}}
	req := httptest.NewRequest(http.MethodPost, "/profile/password", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(sessionCookieFor(t, h))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	after, _ := st.GetAuth(context.Background())
	if before.PasswordHash != after.PasswordHash {
		t.Error("wrong current password must not change the hash")
	}

	// Correct change rotates hash + secret and re-issues a session cookie.
	form = url.Values{"csrf_token": {h.csrf}, "current": {"test-password-123"}, "password": {"new-password-12345"}, "confirm": {"new-password-12345"}}
	req = httptest.NewRequest(http.MethodPost, "/profile/password", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(sessionCookieFor(t, h))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("change password = %d; want 303", rec.Code)
	}
	final, _ := st.GetAuth(context.Background())
	if !auth.CheckPassword(final.PasswordHash, "new-password-12345") {
		t.Error("new password not in effect")
	}
	if string(final.SessionSecret) == string(before.SessionSecret) {
		t.Error("session secret must rotate on password change")
	}
	var reissued bool
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie && c.Value != "" {
			reissued = true
		}
	}
	if !reissued {
		t.Error("password change must re-issue the current session cookie")
	}
}

func TestUnauthenticatedRedirectsToLogin(t *testing.T) {
	h, _ := newTestHandler(t, nil)
	// No cookie ⇒ browser GET redirected to /login.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("unauth GET / = %d loc %q; want 303 /login", rec.Code, rec.Header().Get("Location"))
	}
	// htmx poll ⇒ 401 + HX-Redirect (so it doesn't swap login into a card).
	req = httptest.NewRequest(http.MethodGet, "/partials/nodes", nil)
	req.Header.Set("HX-Request", "true")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("HX-Redirect") != "/login" {
		t.Fatalf("unauth htmx = %d hx %q; want 401 /login", rec.Code, rec.Header().Get("HX-Redirect"))
	}
	// Static assets are exempt.
	req = httptest.NewRequest(http.MethodGet, "/static/app.css", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unauth static = %d; want 200", rec.Code)
	}
}

// TestTopologyOrdersCarryingFirstThenAlphabetical pins the fleet-list order as
// BEHAVIOUR, not styling: an operator reading this panel during an incident must
// see what is under load at the top. Store order here deliberately contradicts the
// target order (a carrying exit seeded last, a reserve exit first, names out of
// alphabetical order) so a regression to store order fails loudly.
func TestTopologyOrdersCarryingFirstThenAlphabetical(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "master-xa-1", Name: "master-xa-1", Role: domain.RoleMaster, State: domain.StateReady})
	for _, n := range []string{"zeta", "anz3", "vn1", "vn0"} {
		seed(t, st, domain.Node{ID: n, Name: n, Role: domain.RoleExit, State: domain.StateReady})
	}
	// vn0 and vn1 carry; anz3 and zeta are healthy reserve.
	_ = st.RecordStatus(context.Background(), domain.NodeStatus{
		NodeID: "master-xa-1", State: domain.StateReady,
		ExitHealth: []domain.ExitTunnelHealth{
			{Name: "vn1", Alive: true, Delay: 95 * time.Millisecond, Selected: true},
			{Name: "vn0", Alive: true, Delay: 96 * time.Millisecond, Selected: true},
			{Name: "anz3", Alive: true, Delay: 201 * time.Millisecond},
			{Name: "zeta", Alive: true, Delay: 150 * time.Millisecond},
		},
	})

	rows, err := h.nodeRows(context.Background())
	if err != nil {
		t.Fatalf("nodeRows: %v", err)
	}
	topo := h.buildTopology(context.Background(), rows)
	if len(topo.Masters) != 1 {
		t.Fatalf("want one master block, got %d", len(topo.Masters))
	}
	got := make([]string, 0, 4)
	for _, e := range topo.Masters[0].Carrying {
		got = append(got, e.Name)
	}
	for _, e := range topo.Masters[0].Reserve {
		got = append(got, e.Name)
	}
	want := []string{"vn0", "vn1", "anz3", "zeta"}
	if !slices.Equal(got, want) {
		t.Errorf("topology order = %v, want %v", got, want)
	}
	if len(topo.Masters[0].Carrying) != 2 {
		t.Errorf("Carrying = %d exits, want 2", len(topo.Masters[0].Carrying))
	}

	// The struct assertions above pin the data; this pins the render. Reading
	// topo.Carrying/topo.Reserve directly doesn't notice a template edit that
	// swaps the {{with .Carrying}} and {{with .Reserve}} blocks — the struct
	// would still be right and the page would still be wrong. Assert on the
	// actual HTML body: the CARRYING label must come before RESERVE, and the
	// node names must appear in the same carrying-then-alphabetical order.
	_, body := get(t, h, "/")
	carryIdx := strings.Index(body, "CARRYING")
	reserveIdx := strings.Index(body, "NOT CARRYING")
	if carryIdx == -1 || reserveIdx == -1 {
		t.Fatalf("rendered body missing CARRYING/NOT CARRYING group labels")
	}
	if carryIdx >= reserveIdx {
		t.Errorf("rendered body: CARRYING label at %d, NOT CARRYING at %d — want CARRYING first", carryIdx, reserveIdx)
	}

	lastIdx := -1
	for _, name := range want {
		idx := strings.Index(body, name)
		if idx == -1 {
			t.Fatalf("rendered body missing exit %q", name)
		}
		if idx <= lastIdx {
			t.Errorf("rendered body: %q at %d, want it after previous entry at %d (order should be %v)", name, idx, lastIdx, want)
		}
		lastIdx = idx
	}
}

// TestTopologyRailIsLiveOnlyWhenTrafficFlows: the animated rail is the panel's
// at-a-glance "traffic reaches this far" signal, so it must be absent — not merely
// restyled — when no exit is carrying. Guards against a rail that always animates
// and therefore says nothing.
func TestTopologyRailIsLiveOnlyWhenTrafficFlows(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "master-xa-1", Name: "master-xa-1", Role: domain.RoleMaster, State: domain.StateReady})
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady})
	// A status report with no Selected entry: the exit is alive but carries nothing.
	_ = st.RecordStatus(context.Background(), domain.NodeStatus{
		NodeID: "master-xa-1", State: domain.StateReady,
		ExitHealth: []domain.ExitTunnelHealth{{Name: "exit-de-1", Alive: true, Delay: 120 * time.Millisecond}},
	})

	_, body := get(t, h, "/")
	if strings.Contains(body, "topo-rail is-live") {
		t.Error("live rail rendered with no carrying exit")
	}
	if !strings.Contains(body, "topo-rail") {
		t.Error("static rail missing")
	}
	if !strings.Contains(body, "topo-trunk") {
		t.Error("master trunk missing")
	}
}

// Anything that carries a credential, or lists them, must say not to keep a copy.
//
// The rule was decided and then applied to one family: the WG config and QR
// endpoints had `no-store` from the start, while the backup archive (the fleet CA
// and every client key), the VLESS clash profile (a client private key), the
// subscription endpoint (whose BODY is the secret, and whose route is auth-exempt)
// and every rendered admin page had nothing at all.
func TestCredentialSurfacesForbidCaching(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "master-xa-1", Name: "master-xa-1", Role: domain.RoleMaster, State: domain.StateReady})

	for _, path := range []string{"/", "/nodes/master-xa-1"} {
		res, _ := get(t, h, path)
		if got := res.Header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control = %q, want no-store — the page lists client ids and addresses", path, got)
		}
	}

	// The sign-in page too, where it actually renders: it carries the CSRF token and
	// is the page a shared machine is most likely to keep in history. (With a session
	// present it only redirects, and a 303 to "/" is nothing worth protecting.)
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if got := rec.Result().Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("/login: Cache-Control = %q, want no-store", got)
	}
}

// A drain declared in the manifest shows as such and cannot be undone from the
// console: the file would drain the node again on the next render.
func TestManifestDrainIsShownAndCannotBeUndrained(t *testing.T) {
	prov := &stubProv{manifest: []domain.Node{{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, Drain: true, DrainByConfig: true}}}
	h, st := newProvHandler(t, prov)
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady})

	_, body := get(t, h, "/nodes/exit-de-1")
	if !strings.Contains(body, "drained by config") {
		t.Fatalf("node page does not say the drain comes from the manifest:\n%s", body)
	}
	if strings.Contains(body, "action=\"/nodes/exit-de-1/undrain\"") {
		t.Fatal("node page offers Undrain for a manifest-drained exit")
	}

	res := post(t, h, "/nodes/exit-de-1/undrain")
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("undrain status = %d, want a redirect with the refusal", res.StatusCode)
	}
	if n, _ := st.GetNode(context.Background(), "exit-de-1"); n.Drain {
		// The store flag was never set (the manifest carries the drain), so a refused
		// undrain leaves it as it was.
		t.Fatal("store flag changed on a refused undrain")
	}
}

// A decommissioned node that is not reporting cannot be torn down by anyone; the
// page must say so and keep Delete open.
func TestStuckDecommissionIsNamedAndDeletable(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateDegraded, Drain: true, Decommission: true})
	_, body := get(t, h, "/nodes/exit-de-1")
	if !strings.Contains(body, "decommission stuck") {
		t.Fatalf("a silent decommissioning node is still called decommissioning:\n%s", body)
	}
	if !strings.Contains(body, "action=\"/nodes/exit-de-1/delete\"") {
		t.Fatal("Delete is not offered for a stuck decommission")
	}
}

// The console's whole job in an incident is to answer "why is this exit not
// carrying". Before this, the NOT CARRYING group was the entire answer: an exit
// held out by our own probes looked exactly like a reserve-tier exit doing its job
// and like a drained one, and the reason existed only in the master's journal.
func TestTopologyCarriesTheHeldOutVerdictAndItsAge(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "master-xa-1", Name: "master-xa-1", Role: domain.RoleMaster, State: domain.StateReady})
	for _, n := range []string{"vn1", "vn2", "anz3"} {
		seed(t, st, domain.Node{ID: n, Name: n, Role: domain.RoleExit, State: domain.StateReady})
	}
	since := time.Now().Add(-12 * time.Minute)
	_ = st.RecordStatus(context.Background(), domain.NodeStatus{
		NodeID: "master-xa-1", State: domain.StateReady,
		ExitHealth: []domain.ExitTunnelHealth{
			{Name: "vn1", Alive: false, HeldOut: true, Reachable: 0, Probed: 4, HeldSince: since},
			{Name: "vn2", Alive: true, Delay: 95 * time.Millisecond, Selected: true, Reachable: 4, Probed: 4},
			{Name: "anz3", Alive: true, Delay: 201 * time.Millisecond},
		},
	})

	rows, err := h.nodeRows(context.Background())
	if err != nil {
		t.Fatalf("nodeRows: %v", err)
	}
	topo := h.buildTopology(context.Background(), rows)
	if len(topo.Masters) != 1 {
		t.Fatalf("want one master block, got %d", len(topo.Masters))
	}
	byName := map[string]topoExit{}
	for _, e := range append(append([]topoExit{}, topo.Masters[0].Carrying...), topo.Masters[0].Reserve...) {
		byName[e.Name] = e
	}

	vn1 := byName["vn1"]
	if !vn1.HeldOut {
		t.Fatalf("vn1 is held out by the master's probe and must say so: %+v", vn1)
	}
	if vn1.Probes != "0/4" {
		t.Errorf("the row must carry the evidence, got %q", vn1.Probes)
	}
	if vn1.HeldFor == "" {
		t.Errorf("the row must carry how long the hold has run, got %q", vn1.HeldFor)
	}
	// A reserve exit nobody judged must NOT read as held out — that is the
	// conflation this whole change exists to remove.
	if anz3 := byName["anz3"]; anz3.HeldOut || anz3.Probes != "" {
		t.Errorf("an unjudged reserve exit must carry no verdict: %+v", anz3)
	}
	if vn2 := byName["vn2"]; vn2.HeldOut {
		t.Errorf("a carrying exit must not read as held out: %+v", vn2)
	}
}

// The rendered panel, not just the view model: the badge is the whole point of
// the change, and a field that never reaches the HTML fixes nothing.
func TestFleetPanelRendersTheHeldOutReason(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "master-xa-1", Name: "master-xa-1", Role: domain.RoleMaster, State: domain.StateReady})
	seed(t, st, domain.Node{ID: "vn1", Name: "vn1", Role: domain.RoleExit, State: domain.StateReady})
	_ = st.RecordStatus(context.Background(), domain.NodeStatus{
		NodeID: "master-xa-1", State: domain.StateReady,
		ExitHealth: []domain.ExitTunnelHealth{
			{Name: "vn1", Alive: false, HeldOut: true, Probed: 4, HeldSince: time.Now().Add(-12 * time.Minute)},
		},
	})

	_, body := get(t, h, "/")
	if !strings.Contains(body, "out of rotation") {
		t.Error("a held-out exit must say so on the fleet panel")
	}
	if !strings.Contains(body, "probes 0/4") {
		t.Error("the panel must show the probe result behind the verdict")
	}
	if !strings.Contains(body, "12m") {
		t.Error("the panel must show how long the hold has run")
	}
}

// The node page is where an operator lands after clicking a node in an incident,
// and its state pill is node-local by construction: every self-check of a healthy
// exit passes while the master's tunnel to it carries nothing. The pill cannot be
// fixed — it is answering a different question — so the page has to carry the
// other answer next to it.
func TestExitNodePageSaysWhenTheMasterHoldsItOutOfRotation(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "master-xa-1", Name: "master-xa-1", Role: domain.RoleMaster, State: domain.StateReady})
	seed(t, st, domain.Node{ID: "vn1", Name: "vn1", Role: domain.RoleExit, State: domain.StateReady})
	_ = st.RecordStatus(context.Background(), domain.NodeStatus{
		NodeID: "master-xa-1", State: domain.StateReady,
		ExitHealth: []domain.ExitTunnelHealth{
			{Name: "vn1", Alive: false, HeldOut: true, Probed: 4, HeldSince: time.Now().Add(-12 * time.Minute)},
		},
	})
	_ = st.RecordStatus(context.Background(), domain.NodeStatus{NodeID: "vn1", State: domain.StateReady})

	_, body := get(t, h, "/nodes/vn1")
	if !strings.Contains(body, "out of rotation") {
		t.Error("a held-out exit's own page must say the master is not routing to it")
	}
	if !strings.Contains(body, "0/4") {
		t.Error("the page must show the probe result behind the verdict")
	}

	// A healthy exit must show nothing: a badge that is always there is furniture,
	// and the reserve tier would wear it permanently by design.
	seed(t, st, domain.Node{ID: "vn2", Name: "vn2", Role: domain.RoleExit, State: domain.StateReady})
	if _, b := get(t, h, "/nodes/vn2"); strings.Contains(b, "out of rotation") {
		t.Error("an exit nobody judged must not read as held out")
	}
}

// A reserve exit is out of the rotation by design, so "held out" is the wrong
// word for it — but an operator still has to know that the tier they are keeping
// for an emergency contains a member that cannot reach anything. Otherwise a
// reserve exit's active path can fail for minutes behind an aggregate "3 of 3
// usable" while the console shows a healthy reserve row.
func TestTopologyFlagsAReserveExitTheWarmProbeCouldNotReachThrough(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "master-xa-1", Name: "master-xa-1", Role: domain.RoleMaster, State: domain.StateReady})
	for _, n := range []string{"1cnode004", "anz3"} {
		seed(t, st, domain.Node{ID: n, Name: n, Role: domain.RoleExit, State: domain.StateReady})
	}
	_ = st.RecordStatus(context.Background(), domain.NodeStatus{
		NodeID: "master-xa-1", State: domain.StateReady,
		ExitHealth: []domain.ExitTunnelHealth{
			// The reserve member's proxy carries its transport suffix; the row is the node.
			{Name: "1cnode004-reality", Alive: true, Reachable: 0, Probed: 4},
			{Name: "anz3", Alive: true, Reachable: 4, Probed: 4},
		},
	})

	rows, err := h.nodeRows(context.Background())
	if err != nil {
		t.Fatalf("nodeRows: %v", err)
	}
	topo := h.buildTopology(context.Background(), rows)
	if len(topo.Masters) != 1 {
		t.Fatalf("want one master block, got %d", len(topo.Masters))
	}
	byName := map[string]topoExit{}
	for _, e := range topo.Masters[0].Reserve {
		byName[e.Name] = e
	}
	bad := byName["1cnode004"]
	if !bad.Unusable {
		t.Errorf("a reserve exit the probe could not reach through must be flagged: %+v", bad)
	}
	if bad.HeldOut {
		t.Errorf("it is in no rotation, so it must not claim to be held out of one: %+v", bad)
	}
	if good := byName["anz3"]; good.Unusable {
		t.Errorf("a clean reserve member must not be flagged: %+v", good)
	}

	_, body := get(t, h, "/")
	if !strings.Contains(body, "no usable path") {
		t.Error("the fleet panel must name the unusable reserve member")
	}
}

// An exit of the carrying tier that fails the probe but is still in use must not be
// filed under either neighbour: it is not out of rotation, and it is not a reserve exit
// that carries nothing. Clients go through it right now.
func TestTopologyShowsAFailingExitThatStillCarries(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "master-1", Name: "master-1", Role: domain.RoleMaster, State: domain.StateReady})
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady})
	for reachable, probes := range map[int]string{0: "probes 0/4", 1: "probes 1/4"} {
		_ = st.RecordStatus(context.Background(), domain.NodeStatus{
			NodeID: "master-1", State: domain.StateReady,
			ExitHealth: []domain.ExitTunnelHealth{
				{Name: "exit-de-1", Alive: true, Selected: true, InRotation: true, Delay: 40 * time.Millisecond,
					Reachable: reachable, Probed: 4, ProbeFailed: true},
			},
		})
		_, body := get(t, h, "/")
		if !strings.Contains(body, "still in use") || !strings.Contains(body, probes) {
			t.Errorf("reached %d: the panel must say that a failing exit is still in use", reachable)
		}
		for _, wrong := range []string{"</span>no usable path", "</span>out of rotation", ">NOT CARRYING<"} {
			if strings.Contains(body, wrong) {
				t.Errorf("reached %d: the panel claims %q about an exit clients go through", reachable, wrong)
			}
		}
	}
}

// TestSubscriptionRouteIsGone guards the removal of the v2rayTun /sub endpoint
// (Task 9): it is no longer auth-exempt, and an authenticated GET does not serve —
// the mihomo device subscription (Devices) replaces it.
func TestSubscriptionRouteIsGone(t *testing.T) {
	if authExempt("/sub/master-xa-1/11111111-1111-4111-8111-111111111111") {
		t.Error("/sub/ is still reachable without a session")
	}
	h, _ := newTestHandler(t, stubRenderer{})
	if res, _ := get(t, h, "/sub/master-xa-1/11111111-1111-4111-8111-111111111111"); res.StatusCode != http.StatusNotFound {
		t.Errorf("authenticated GET /sub/…: status %d, want 404", res.StatusCode)
	}
}

// TestVLESSPageOffersNoSubscriptionOrRoutingImport guards that the VLESS clients
// page no longer offers the retired v2rayTun subscription link/QR or routing
// import — the vless:// link and its QR stay (Task 9).
func TestVLESSPageOffersNoSubscriptionOrRoutingImport(t *testing.T) {
	h, st := newTestHandler(t, stubRenderer{routeThrough: []string{"10.20.0.0/16"}, spec: domain.NodeSpec{
		Role: domain.RoleMaster, Master: &domain.MasterSpec{ClientVLESS: &domain.ClientVLESSServerSpec{ListenPort: 49443, ServerName: "s"}}}})
	seed(t, st, domain.Node{ID: "m1", Name: "m1", Role: domain.RoleMaster, PublicIP: "203.0.113.1", ClientVLESSPublicKey: "p"})
	_, body := get(t, h, "/nodes/m1/clients")
	for _, gone := range []string{"v2rayTun://import_route/", "/sub/", "subscription link"} {
		if strings.Contains(body, gone) {
			t.Errorf("page still offers %q", gone)
		}
	}
}

func masterNode(name string) domain.Node {
	return domain.Node{ID: name, Name: name, Role: domain.RoleMaster, State: domain.StateReady}
}

func fleetBody(t *testing.T, h *Handler) string {
	t.Helper()
	_, body := get(t, h, "/")
	return body
}

// Two masters, and the same exit carrying for one while held out by the other:
// each master's block must tell its own story.
func TestFleetShowsEveryMasterWithItsOwnViewOfTheExits(t *testing.T) {
	h, st := newTestHandler(t, nil)
	h.SetDevices(&fakeDevices{masters: []string{"master-xa-1", "master-xa-2"}})
	ctx := context.Background()
	seed(t, st, masterNode("master-xa-1"))
	seed(t, st, masterNode("master-xa-2"))
	seed(t, st, domain.Node{ID: "exit-de-1", Name: "exit-de-1", Role: domain.RoleExit, State: domain.StateReady})
	for id, health := range map[string]domain.ExitTunnelHealth{
		"master-xa-1": {Name: "exit-de-1", Alive: true, Selected: true, Delay: 90 * time.Millisecond},
		"master-xa-2": {Name: "exit-de-1", HeldOut: true, Probed: 4},
	} {
		if err := st.RecordStatus(ctx, domain.NodeStatus{NodeID: id, State: domain.StateReady, ExitHealth: []domain.ExitTunnelHealth{health}}); err != nil {
			t.Fatal(err)
		}
	}

	body := fleetBody(t, h)
	trunks := strings.Split(body, `class="topo-trunk"`)
	if len(trunks) != 3 {
		t.Fatalf("want two master trunks, got %d", len(trunks)-1)
	}
	blockA, blockB := trunks[1], trunks[2]
	if !strings.Contains(blockA, "master-xa-1") || !strings.Contains(blockB, "master-xa-2") {
		t.Fatal("masters are missing or out of manifest order")
	}
	const carrying, notCarrying = `>CARRYING<`, `>NOT CARRYING<`
	if !strings.Contains(blockA, carrying) || strings.Contains(blockA, notCarrying) {
		t.Error("master-xa-1's block must show exit-de-1 as carrying, and only that")
	}
	if strings.Contains(blockB, carrying) || !strings.Contains(blockB, notCarrying) {
		t.Error("master-xa-2's block must show exit-de-1 as not carrying — it holds it out")
	}
	if !strings.Contains(blockA, "exit-de-1") || !strings.Contains(blockB, "exit-de-1") {
		t.Error("the exit must appear under both masters")
	}
}

// The order follows the manifest, not the alphabet and not the store.
func TestFleetMasterOrderFollowsTheManifest(t *testing.T) {
	h, st := newTestHandler(t, nil)
	h.SetDevices(&fakeDevices{masters: []string{"master-z", "master-a"}})
	seed(t, st, masterNode("master-a"))
	seed(t, st, masterNode("master-z"))
	body := fleetBody(t, h)
	z, a := strings.Index(body, "master-z"), strings.Index(body, "master-a")
	if z < 0 || a < 0 {
		t.Fatalf("a master is missing from the page (master-z at %d, master-a at %d)", z, a)
	}
	if z > a {
		t.Error("masters must follow the manifest order even when it is not alphabetical")
	}
}

// A node that registered as a master but is not in the manifest is not a master
// of this fleet: it must not take a trunk.
func TestFleetIgnoresAMasterTheManifestDoesNotDeclare(t *testing.T) {
	h, st := newTestHandler(t, nil)
	h.SetDevices(&fakeDevices{masters: []string{"master-xa-1"}})
	seed(t, st, masterNode("master-xa-1"))
	seed(t, st, masterNode("aaa-rogue"))
	body := fleetBody(t, h)
	if n := strings.Count(body, `class="topo-trunk"`); n != 1 {
		t.Errorf("want exactly one trunk, got %d", n)
	}
	// The one trunk is master-xa-1's, not the undeclared node's.
	i := strings.Index(body, `class="topo-trunk"`)
	if i < 0 {
		t.Fatal("no trunk rendered")
	}
	trunk := body[i:]
	if j := strings.Index(trunk, "</a>"); j >= 0 {
		trunk = trunk[:j]
	}
	if !strings.Contains(trunk, "master-xa-1") || strings.Contains(trunk, "aaa-rogue") {
		t.Errorf("the rendered trunk is not master-xa-1's:\n%s", trunk)
	}
}

// A member of the carrying tier whose last url-test failed carries nothing for a
// moment, but it has not left the tier. Filing it under NOT CARRYING next to the
// idle reserve read as a failover nobody made; it must stay in its place, lose the
// traffic animation and say why.
func TestTopologyKeepsAStalledTierMemberInPlace(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "master-xa-1", Name: "master-xa-1", Role: domain.RoleMaster, State: domain.StateReady})
	for _, n := range []string{"vn1", "vn2", "anz3"} {
		seed(t, st, domain.Node{ID: n, Name: n, Role: domain.RoleExit, State: domain.StateReady})
	}
	_ = st.RecordStatus(context.Background(), domain.NodeStatus{
		NodeID: "master-xa-1", State: domain.StateReady,
		ExitHealth: []domain.ExitTunnelHealth{
			{Name: "vn1", Alive: false, InRotation: true},
			{Name: "vn2", Alive: true, Delay: 95 * time.Millisecond, Selected: true, InRotation: true},
			{Name: "anz3", Alive: true, Delay: 201 * time.Millisecond},
		},
	})

	rows, err := h.nodeRows(context.Background())
	if err != nil {
		t.Fatalf("nodeRows: %v", err)
	}
	m := h.buildTopology(context.Background(), rows).Masters[0]
	names := func(es []topoExit) (out []string) {
		for _, e := range es {
			out = append(out, e.Name)
		}
		return out
	}
	if got := names(m.Carrying); !slices.Equal(got, []string{"vn2", "vn1"}) {
		t.Fatalf("carrying group = %v, want the live member first, then the stalled one", got)
	}
	if got := names(m.Reserve); !slices.Equal(got, []string{"anz3"}) {
		t.Fatalf("not-carrying group = %v, want only the idle reserve", got)
	}
	vn1 := m.Carrying[1]
	if !vn1.Stalled || vn1.Carrying {
		t.Errorf("vn1 must read as stalled and not carrying: %+v", vn1)
	}

	_, body := get(t, h, "/")
	if !strings.Contains(body, "is-stalled") || !strings.Contains(body, "check failed") {
		t.Error("the panel must render the stalled row and its badge")
	}
}

// A held-out member is OUT of the rotation by our own verdict, so it still moves
// to NOT CARRYING even if the mihomo group still lists it.
func TestTopologyHeldOutMemberIsNotStalled(t *testing.T) {
	h, st := newTestHandler(t, nil)
	seed(t, st, domain.Node{ID: "master-xa-1", Name: "master-xa-1", Role: domain.RoleMaster, State: domain.StateReady})
	seed(t, st, domain.Node{ID: "vn1", Name: "vn1", Role: domain.RoleExit, State: domain.StateReady})
	_ = st.RecordStatus(context.Background(), domain.NodeStatus{
		NodeID: "master-xa-1", State: domain.StateReady,
		ExitHealth: []domain.ExitTunnelHealth{
			{Name: "vn1", InRotation: true, HeldOut: true, Probed: 4},
		},
	})
	rows, err := h.nodeRows(context.Background())
	if err != nil {
		t.Fatalf("nodeRows: %v", err)
	}
	m := h.buildTopology(context.Background(), rows).Masters[0]
	if len(m.Carrying) != 0 || len(m.Reserve) != 1 || m.Reserve[0].Stalled {
		t.Errorf("a held-out exit belongs to NOT CARRYING, unstalled: carrying=%+v reserve=%+v", m.Carrying, m.Reserve)
	}
}
