package mihomo

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// BestGroup is the group every client rule routes to.
const BestGroup = "wg-best"

// slotsPerExit is how many equal shares of wg-best each exit of the active tier has.
// Two, so that the share of an exit taken out of rotation can be split between two
// others instead of doubling the load of one.
const slotsPerExit = 2

// SlotNames lists the exit's slots: hidden `select` groups that wg-best balances over
// in place of the exit itself. A slot points at its own exit; to take the exit out of
// rotation the agent points it at another one through the API.
//
// The layer is there because the other way to take an exit out, dropping it from
// wg-best, is a config reload. A reload refuses new connections while it applies, can
// leave a second AmneziaWG device behind (which costs a restart), and re-hashes the
// sites of every other exit. Moving a slot does none of that: wg-best keeps its member
// list, so only the slot's own sites move, and open connections stay where they are.
//
// The colon keeps a slot from ever sharing a name with an exit.
func SlotNames(exit string) []string {
	names := make([]string, slotsPerExit)
	for i := range names {
		names[i] = fmt.Sprintf("wg-slot:%s:%d", exit, i+1)
	}
	return names
}

// slotGroups renders the slots of a tier and the member list they give wg-best. The
// first slot of every exit comes before any second one, so that a `fallback` group
// still walks the exits in their own order.
func slotGroups(members []string) (names []string, groups []any) {
	for i := range slotsPerExit {
		for _, exit := range members {
			name := SlotNames(exit)[i]
			choices := []string{exit}
			for _, other := range members {
				if other != exit {
					choices = append(choices, other)
				}
			}
			names = append(names, name)
			groups = append(groups, map[string]any{
				"name": name, "type": "select", "hidden": true, "proxies": toAnySlice(choices),
			})
		}
	}
	return names, groups
}

// SpreadsLoad reports whether a balance kind uses all exits at once. The other two,
// url-test and fallback, send everything through one.
func SpreadsLoad(balance string) bool { return balance != "url-test" && balance != "fallback" }

// Selection is where mihomo sends new connections, as it reports it itself.
type Selection struct{ proxies map[string]clashProxy }

// ParseSelection reads a Clash /proxies payload.
func ParseSelection(proxiesJSON []byte) (Selection, error) {
	var cp clashProxies
	if err := json.Unmarshal(proxiesJSON, &cp); err != nil {
		return Selection{}, fmt.Errorf("parse clash /proxies: %w", err)
	}
	return Selection{proxies: cp.Proxies}, nil
}

// Slots is what each of the exit's slots points at. ok is false when mihomo does not
// have them all: a config from before slots, or an override of `proxy-groups`.
func (s Selection) Slots(exit string) (targets []string, ok bool) {
	for _, name := range SlotNames(exit) {
		p, found := s.proxies[name]
		if !found || p.Now == "" {
			return nil, false
		}
		targets = append(targets, p.Now)
	}
	return targets, true
}

// Routes reports whether wg-best can send a new connection through the exit: whether
// any of its members leads there. A url-test or fallback group uses one member at a
// time; the others are its choice too, just not at this moment.
func (s Selection) Routes(exit string) bool {
	leaves, seen := make(map[string]struct{}), make(map[string]struct{})
	for _, member := range s.proxies[BestGroup].All {
		collectCarrying(s.proxies, member, 0, "", seen, leaves)
	}
	_, routed := leaves[exit]
	return routed
}

// selectTimeout bounds one PUT on a selector.
const selectTimeout = 5 * time.Second

// Select points a `select` group at one of its members. New connections follow at
// once; open ones stay where they are. mihomo keeps the choice in its cache, across a
// reload and a restart.
func Select(ctx context.Context, controllerAddr, secret, group, member string) error {
	body, err := json.Marshal(map[string]string{"name": member})
	if err != nil {
		return fmt.Errorf("mihomo select: marshal: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, selectTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut,
		"http://"+controllerAddr+"/proxies/"+url.PathEscape(group), bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("mihomo select: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("mihomo refused to point %s at %s (HTTP %d): %s", group, member, resp.StatusCode, bytes.TrimSpace(msg))
	}
	return nil
}
