package mihomo

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/shidoh/wgfleet/internal/domain"
)

// clashProxies is the subset of the Clash API GET /proxies response we read.
type clashProxies struct {
	Proxies map[string]clashProxy `json:"proxies"`
}

type clashProxy struct {
	Alive   bool         `json:"alive"`
	Now     string       `json:"now"` // for group proxies: the currently selected member
	All     []string     `json:"all"` // for group proxies: the member list
	History []clashDelay `json:"history"`
	// Extra is the same state per test URL. Alive and History above mix every URL the
	// proxy was ever tested with, and the last test to finish wins: after the agent's
	// probe, whose failed destinations finish last, that says little.
	Extra map[string]clashTest `json:"extra"`
	// TestURL is what a group checks its members with; groups only.
	TestURL string `json:"testUrl"`
}

type clashTest struct {
	Alive   bool         `json:"alive"`
	History []clashDelay `json:"history"`
}

// test is the state of the proxy for one test URL, or for all of them together when
// it was never tested with that one.
func (p clashProxy) test(url string) clashTest {
	if t, ok := p.Extra[url]; ok {
		return t
	}
	return clashTest{Alive: p.Alive, History: p.History}
}

// last is the most recent test, zero if there was none.
func (t clashTest) last() clashDelay {
	if len(t.History) == 0 {
		return clashDelay{}
	}
	return t.History[len(t.History)-1]
}

type clashDelay struct {
	Time  time.Time `json:"time"`
	Delay int       `json:"delay"` // milliseconds; 0 on a failed test
}

// maxGroupDepth bounds the walk so a malformed or cyclic group graph can never
// hang a status pass.
const maxGroupDepth = 8

// collectCarrying walks the selection graph from `name` and records every LEAF
// proxy that currently carries traffic.
//
// Two kinds of node are treated differently (ADR-0029):
//   - a group with a `now` (url-test, fallback) hands all traffic to one member,
//     so the walk follows that single edge;
//   - a group without a `now` but with members (load-balance) spreads traffic
//     across every member at once, so ALL of them carry and the walk fans out.
//
// A node that is neither is a leaf proxy — an exit — and is recorded.
//
// domain.ExitTunnelHealth.Selected promises "every live member of the active
// tier", so the fan-out branch skips a member whose own payload entry reports
// alive:false: consistent-hashing rehashes a dead member's destinations onto
// its live siblings, so the dead member carries nothing even though it is
// still listed in `all`. The single-`now` branch does NOT apply the same
// check: mihomo only ever sets `now` to a member it considers selectable, and
// url-test/fallback are single-carrier by construction — the one active leaf
// is definitionally the one carrying traffic, dead-vs-alive is not a fan-out
// ambiguity there the way it is when multiple members could be live.
//
// testURL is the URL whose result says whether a member is alive. An empty one walks
// the same graph without that check and so yields the active tier's full membership —
// the rotation an exit belongs to even while its last url-test failed.
func collectCarrying(proxies map[string]clashProxy, name string, depth int, testURL string, seen, out map[string]struct{}) {
	if depth > maxGroupDepth {
		return
	}
	if _, dup := seen[name]; dup {
		return
	}
	seen[name] = struct{}{}

	p, ok := proxies[name]
	switch {
	case !ok:
		// Not in the payload: treat as a leaf so an unknown name is still reported.
		out[name] = struct{}{}
	case p.Now != "":
		collectCarrying(proxies, p.Now, depth+1, testURL, seen, out)
	case len(p.All) > 0:
		for _, member := range p.All {
			if mp, mok := proxies[member]; testURL != "" && mok && !mp.test(testURL).Alive {
				// Dead member: consistent-hashing has already rehashed its
				// destinations onto live siblings, so it carries nothing even
				// though it is still listed in `all`.
				continue
			}
			collectCarrying(proxies, member, depth+1, testURL, seen, out)
		}
	default:
		out[name] = struct{}{}
	}
}

// exitTest is the exit's state for the group's test URL: from the exit's own entry,
// which the agent's probe keeps fresh, or from a slot that points at the exit, which
// the group's check keeps fresh — whichever was tested last. A slot that points
// elsewhere says nothing about this exit.
func exitTest(proxies map[string]clashProxy, exit, url string) clashTest {
	best := proxies[exit].test(url)
	for _, name := range SlotNames(exit) {
		if slot, ok := proxies[name]; ok && slot.Now == exit {
			if t := slot.test(url); t.last().Time.After(best.last().Time) {
				best = t
			}
		}
	}
	return best
}

// ParseProxyHealth extracts per-exit health from a Clash /proxies payload. For
// each name in exitNames it reads whether the group's check passes through it and the
// most recent delay test, and marks it selected when it currently carries traffic
// under groupName — walking through slots and any nested groups to the leaf exits. An
// exit whose slots point elsewhere is neither selected nor in rotation. An exit absent
// from the payload yields a down entry. Order follows exitNames.
func ParseProxyHealth(proxiesJSON []byte, groupName string, exitNames []string) ([]domain.ExitTunnelHealth, error) {
	var cp clashProxies
	if err := json.Unmarshal(proxiesJSON, &cp); err != nil {
		return nil, fmt.Errorf("parse clash /proxies: %w", err)
	}
	carrying := make(map[string]struct{})
	inRotation := make(map[string]struct{})
	testURL := groupTestURL
	if group, ok := cp.Proxies[groupName]; ok {
		if group.TestURL != "" {
			testURL = group.TestURL
		}
		collectCarrying(cp.Proxies, groupName, 0, testURL, make(map[string]struct{}), carrying)
		collectCarrying(cp.Proxies, groupName, 0, "", make(map[string]struct{}), inRotation)
	}
	out := make([]domain.ExitTunnelHealth, 0, len(exitNames))
	for _, name := range exitNames {
		_, isCarrying := carrying[name]
		_, isMember := inRotation[name]
		h := domain.ExitTunnelHealth{Name: name, Selected: isCarrying, InRotation: isMember}
		if _, ok := cp.Proxies[name]; ok {
			test := exitTest(cp.Proxies, name, testURL)
			last := test.last()
			h.Alive = test.Alive
			h.Delay = time.Duration(last.Delay) * time.Millisecond
			h.LastTest = last.Time.UTC()
		}
		out = append(out, h)
	}
	return out, nil
}

// fetchTimeout bounds a single Clash /proxies read so a wedged mihomo never
// stalls a status pass.
const fetchTimeout = 5 * time.Second

// FetchProxies GETs the Clash API /proxies snapshot. apiAddr is host:port (the
// mihomo external-controller); secret is the Clash API secret (may be empty).
func FetchProxies(ctx context.Context, apiAddr, secret string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()

	url := "http://" + apiAddr + "/proxies"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("build /proxies request: %w", err)
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("clash /proxies: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read /proxies body: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("clash /proxies: status %d", resp.StatusCode)
	}
	return body, nil
}
