package mihomo

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// slottedProxiesJSON is what mihomo answers with exit-de-1 in rotation, exit-de-2 out of
// it (one slot each to the other two) and exit-de-3 failing the group's own check.
// Top-level `alive` and `history` mix every URL a proxy was tested with; `extra` keeps
// them apart.
const slottedProxiesJSON = `{"proxies":{
  "wg-best": {"alive":true,"type":"LoadBalance","testUrl":"http://cp.cloudflare.com/generate_204",
    "all":["wg-slot:exit-de-1:1","wg-slot:exit-de-2:1","wg-slot:exit-de-3:1","wg-slot:exit-de-1:2","wg-slot:exit-de-2:2","wg-slot:exit-de-3:2"]},
  "wg-slot:exit-de-1:1": {"alive":true,"type":"Selector","now":"exit-de-1","all":["exit-de-1","exit-de-2","exit-de-3"],
    "extra":{"http://cp.cloudflare.com/generate_204":{"alive":true,"history":[{"time":"2026-01-01T10:01:00Z","delay":51}]}}},
  "wg-slot:exit-de-1:2": {"alive":true,"type":"Selector","now":"exit-de-1","all":["exit-de-1","exit-de-2","exit-de-3"]},
  "wg-slot:exit-de-2:1": {"alive":true,"type":"Selector","now":"exit-de-1","all":["exit-de-2","exit-de-1","exit-de-3"],
    "extra":{"http://cp.cloudflare.com/generate_204":{"alive":true,"history":[{"time":"2026-01-01T10:01:00Z","delay":52}]}}},
  "wg-slot:exit-de-2:2": {"alive":false,"type":"Selector","now":"exit-de-3","all":["exit-de-2","exit-de-1","exit-de-3"]},
  "wg-slot:exit-de-3:1": {"alive":false,"type":"Selector","now":"exit-de-3","all":["exit-de-3","exit-de-1","exit-de-2"],
    "extra":{"http://cp.cloudflare.com/generate_204":{"alive":false,"history":[{"time":"2026-01-01T10:01:00Z","delay":0}]}}},
  "wg-slot:exit-de-3:2": {"alive":false,"type":"Selector","now":"exit-de-3","all":["exit-de-3","exit-de-1","exit-de-2"],
    "extra":{"http://cp.cloudflare.com/generate_204":{"alive":false,"history":[]}}},
  "exit-de-1": {"alive":true,"history":[],"extra":{
    "http://cp.cloudflare.com/generate_204":{"alive":true,"history":[{"time":"2026-01-01T10:00:30Z","delay":41}]}}},
  "exit-de-2": {"alive":false,"history":[{"time":"2026-01-01T10:00:36Z","delay":0}],"extra":{
    "http://cp.cloudflare.com/generate_204":{"alive":true,"history":[{"time":"2026-01-01T10:00:30Z","delay":42}]},
    "http://www.google.com/generate_204":{"alive":false,"history":[{"time":"2026-01-01T10:00:36Z","delay":0}]}}},
  "exit-de-3": {"alive":true,"history":[],"extra":{
    "http://cp.cloudflare.com/generate_204":{"alive":true,"history":[{"time":"2026-01-01T10:00:30Z","delay":43}]}}}
}}`

func TestParseProxyHealthLooksThroughSlots(t *testing.T) {
	got, err := ParseProxyHealth([]byte(slottedProxiesJSON), "wg-best", []string{"exit-de-1", "exit-de-2", "exit-de-3"})
	if err != nil {
		t.Fatal(err)
	}
	type health struct {
		alive, selected, inRotation bool
		delay                       time.Duration
		tested                      string
	}
	want := map[string]health{
		// The slot was tested after the exit itself, so its result is the news.
		"exit-de-1": {alive: true, selected: true, inRotation: true, delay: 51 * time.Millisecond, tested: "10:01:00"},
		// Out: it carries nothing. Alive is still mihomo's own check of this exit, not
		// that of the exits its slots point at, nor the last URL the agent tried.
		"exit-de-2": {alive: true, delay: 42 * time.Millisecond, tested: "10:00:30"},
		// The fresher check has failed, so the group sends it nothing.
		"exit-de-3": {inRotation: true, tested: "10:01:00"},
	}
	for _, h := range got {
		g := health{alive: h.Alive, selected: h.Selected, inRotation: h.InRotation, delay: h.Delay, tested: h.LastTest.Format(time.TimeOnly)}
		if g != want[h.Name] {
			t.Errorf("%s = %+v, want %+v", h.Name, g, want[h.Name])
		}
	}
}

func TestSelectionReadsTheSlots(t *testing.T) {
	sel, err := ParseSelection([]byte(slottedProxiesJSON))
	if err != nil {
		t.Fatal(err)
	}
	for exit, want := range map[string]struct {
		targets []string
		routes  bool
	}{
		"exit-de-1": {[]string{"exit-de-1", "exit-de-1"}, true},
		"exit-de-2": {[]string{"exit-de-1", "exit-de-3"}, false},
		// Failing the group's check is a pause, not a choice: the exit is still routed.
		"exit-de-3": {[]string{"exit-de-3", "exit-de-3"}, true},
	} {
		targets, ok := sel.Slots(exit)
		if !ok || !slices.Equal(targets, want.targets) || sel.Routes(exit) != want.routes {
			t.Errorf("%s: slots %v (ok %v), routed %v; want %+v", exit, targets, ok, sel.Routes(exit), want)
		}
	}
	// url-test and fallback name the member they use now. The others stay routed.
	sel, err = ParseSelection([]byte(strings.Replace(slottedProxiesJSON, `"wg-best": {`, `"wg-best": {"now":"wg-slot:exit-de-1:1",`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if !sel.Routes("exit-de-1") || sel.Routes("exit-de-2") || !sel.Routes("exit-de-3") {
		t.Error("a group that uses one member at a time reads as if it had no others")
	}
	if _, ok := sel.Slots("exit-nl-1"); ok || sel.Routes("exit-nl-1") {
		t.Error("an exit without slots is reported as having them")
	}
	if _, err := ParseSelection([]byte("not json")); err == nil {
		t.Error("garbage was accepted")
	}
}

func TestSelectPointsTheSlot(t *testing.T) {
	var path, auth string
	var body map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, auth = r.Method+" "+r.URL.Path, r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	if err := Select(context.Background(), srv.Listener.Addr().String(), "s3cr3t", "wg-slot:exit-de-2:1", "exit-de-1"); err != nil {
		t.Fatal(err)
	}
	if path != "PUT /proxies/wg-slot:exit-de-2:1" || auth != "Bearer s3cr3t" || body["name"] != "exit-de-1" {
		t.Errorf("request = %s, auth %q, body %v", path, auth, body)
	}
}

func TestSelectTellsARefusalFromSilence(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	err := Select(context.Background(), srv.Listener.Addr().String(), "", "wg-slot:exit-de-2:1", "exit-de-1")
	if err == nil || errors.Is(err, ErrUnreachable) || !strings.Contains(err.Error(), "404") {
		t.Errorf("a refusal reads as %v", err)
	}
	if err := Select(context.Background(), "127.0.0.1:1", "", "a", "b"); !errors.Is(err, ErrUnreachable) {
		t.Errorf("silence reads as %v", err)
	}
}
