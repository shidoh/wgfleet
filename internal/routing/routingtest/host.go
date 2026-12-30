// Package routingtest is a fake exit host for tests: the commands the exit planners
// run (ip, sysctl, wg-quick, wgcf, ...) act on a rule list, routing tables and
// interfaces kept in a file, so a test can ask what matters — where a client packet
// goes — after every single command. It is imported by tests only.
//
// The commands are the test binary itself under other names, so a package using it
// needs a TestMain that calls RunCommand first.
package routingtest

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Where a packet goes, as ClientPath and MarkedPath report it. A packet that leaves
// by an egress interface is reported as that interface's name.
const (
	Uplink  = "uplink"  // the main table: out with the node's own address
	Dropped = "dropped" // a blackhole route
)

const dirEnv = "WGF_FAKE_HOST"

var commands = []string{"ip", "sysctl", "conntrack", "wg-quick", "awg-quick", "wgcf", "wg", "curl", "timeout"}

type rule struct {
	Pref int
	Text string // as `ip rule list` prints it, without the priority
}

// call is one command that ran, and what the node looked like right after it.
type call struct {
	Cmd    string
	Failed bool
	Client string // where a packet from Pool goes
	Marked string // where a packet with Mark goes
	Server bool   // awg0 is up: clients can send
}

type state struct {
	Pool   string
	Mark   int
	Links  map[string]bool
	Rules  []rule
	Routes map[string][]string
	Broken []string // command prefixes that fail
	Calls  []call
}

// Host is the fake node.
type Host struct {
	t   *testing.T
	dir string
}

// NewHost puts the fake commands on PATH, alone, on a node with no interfaces and no
// policy routing. pool and mark are the traffic the call log follows.
func NewHost(t *testing.T, pool string, mark int) *Host {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	h := &Host{t: t, dir: t.TempDir()}
	for _, name := range commands {
		if err := os.Symlink(self, filepath.Join(h.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"sh", "mkdir"} {
		if err := os.Symlink("/bin/"+name, filepath.Join(h.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", h.dir)
	t.Setenv(dirEnv, h.dir)
	// Under -race every process sleeps a second before it exits, and here each command is
	// a process. This reaches the commands only: the test itself has started already.
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	h.save(state{Pool: pool, Mark: mark, Links: map[string]bool{}, Routes: map[string][]string{}})
	return h
}

func (h *Host) load() state {
	h.t.Helper()
	s, err := loadState(h.dir)
	if err != nil {
		h.t.Fatal(err)
	}
	return s
}

func (h *Host) save(s state) {
	h.t.Helper()
	if err := saveState(h.dir, s); err != nil {
		h.t.Fatal(err)
	}
}

// Break makes every command starting with prefix fail; Repair undoes it.
func (h *Host) Break(prefix string) {
	s := h.load()
	s.Broken = append(s.Broken, prefix)
	h.save(s)
}

// Repair makes the commands Break named work again.
func (h *Host) Repair(prefix string) {
	s := h.load()
	s.Broken = slices.DeleteFunc(s.Broken, func(b string) bool { return b == prefix })
	h.save(s)
}

// Reboot loses everything the kernel held.
func (h *Host) Reboot() {
	s := h.load()
	s.Links, s.Rules, s.Routes, s.Calls = map[string]bool{}, nil, map[string][]string{}, nil
	h.save(s)
}

// Run runs one of the fake commands, as somebody else on the node would.
func (h *Host) Run(argv ...string) {
	h.t.Helper()
	if _, err := run(h.dir, argv); err != nil {
		h.t.Fatalf("%v: %v", argv, err)
	}
}

// Up reports whether an interface exists.
func (h *Host) Up(iface string) bool { return h.load().Links[iface] }

// ForgetCalls starts the call log over.
func (h *Host) ForgetCalls() {
	s := h.load()
	s.Calls = nil
	h.save(s)
}

// Calls lists the commands run since the log was last started, one per line.
func (h *Host) Calls() string {
	var b strings.Builder
	for _, c := range h.load().Calls {
		b.WriteString(c.Cmd)
		if c.Failed {
			b.WriteString("   (failed)")
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// ClientPath is where a packet from address from to address to goes.
func (h *Host) ClientPath(from, to string) string { return h.load().path(from, to, 0) }

// MarkedPath is where a packet the host sends with a firewall mark goes.
func (h *Host) MarkedPath(mark int, to string) string { return h.load().path("192.0.2.1", to, mark) }

// HostPath is where the node's own unmarked packet goes.
func (h *Host) HostPath(to string) string { return h.load().path("192.0.2.1", to, 0) }

// Leaks lists the commands after which clients could send and their traffic would
// have left by the uplink.
func (h *Host) Leaks() []string {
	var out []string
	for _, c := range h.load().Calls {
		if c.Server && (c.Client == Uplink || c.Marked == Uplink) {
			out = append(out, c.Cmd)
		}
	}
	return out
}

// Internet is an address no direct rule covers.
const Internet = "198.51.100.7"

func (s state) path(from, to string, mark int) string {
	rules := slices.Clone(s.Rules)
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].Pref < rules[j].Pref })
	for _, r := range rules {
		f := strings.Fields(r.Text)
		table, match := "", true
		for i := 0; i+1 < len(f); i += 2 {
			switch v := f[i+1]; f[i] {
			case "from":
				match = match && covers(v, from)
			case "to":
				match = match && covers(v, to)
			case "fwmark":
				n, _ := strconv.ParseInt(v, 0, 64)
				match = match && int(n) == mark
			case "lookup":
				table = v
			}
		}
		if !match {
			continue
		}
		if table == "main" {
			return Uplink
		}
		if hop := s.defaultRoute(table); hop != "" {
			return hop
		}
	}
	return Uplink
}

// defaultRoute is the table's best default route; "" when it has none, and the
// lookup goes on to the next rule.
func (s state) defaultRoute(table string) string {
	best, bestMetric := "", -1
	for _, r := range s.Routes[table] {
		f := strings.Fields(r)
		hop := Dropped
		if f[0] != "blackhole" {
			hop = valueAfter(f, "dev")
		}
		metric, _ := strconv.Atoi(valueAfter(f, "metric"))
		if bestMetric < 0 || metric < bestMetric {
			best, bestMetric = hop, metric
		}
	}
	return best
}

func covers(cidr, addr string) bool {
	if cidr == "all" {
		return true
	}
	if !strings.Contains(cidr, "/") {
		cidr += "/32"
	}
	p, err := netip.ParsePrefix(cidr)
	return err == nil && p.Contains(netip.MustParseAddr(addr))
}

func valueAfter(fields []string, key string) string {
	if i := slices.Index(fields, key); i >= 0 && i+1 < len(fields) {
		return fields[i+1]
	}
	return ""
}

func statePath(dir string) string { return filepath.Join(dir, "state.json") }

func loadState(dir string) (state, error) {
	var s state
	b, err := os.ReadFile(statePath(dir))
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

func saveState(dir string, s state) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return os.WriteFile(statePath(dir), b, 0o600)
}

// RunCommand acts as the fake command the binary was started as and exits; it
// returns at once in an ordinary test run. Call it first in TestMain.
func RunCommand() {
	name := filepath.Base(os.Args[0])
	dir := os.Getenv(dirEnv)
	if dir == "" || !slices.Contains(commands, name) {
		return
	}
	argv := append([]string{name}, os.Args[1:]...)
	if name == "timeout" && len(argv) > 2 {
		argv = argv[2:]
	}
	out, err := run(dir, argv)
	fmt.Print(out)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	os.Exit(0)
}

func run(dir string, argv []string) (string, error) {
	s, err := loadState(dir)
	if err != nil {
		return "", err
	}
	cmd := strings.Join(argv, " ")
	var out string
	if slices.ContainsFunc(s.Broken, func(b string) bool { return strings.HasPrefix(cmd, b) }) {
		err = fmt.Errorf("%s: broken by the test", cmd)
	} else {
		out, err = s.exec(argv)
	}
	if !readsOnly(argv) {
		c := call{Cmd: cmd, Failed: err != nil, Server: s.Links["awg0"]}
		c.Client, c.Marked = Dropped, Dropped
		if s.Pool != "" {
			c.Client = s.path(netip.MustParsePrefix(s.Pool).Addr().Next().Next().String(), Internet, 0)
		}
		if s.Mark != 0 {
			c.Marked = s.path("192.0.2.1", Internet, s.Mark)
		}
		s.Calls = append(s.Calls, c)
	}
	if serr := saveState(dir, s); serr != nil {
		return "", serr
	}
	return out, err
}

func readsOnly(argv []string) bool {
	return argv[0] == "curl" || argv[0] == "wg" ||
		argv[0] == "ip" && (slices.Contains(argv, "show") || slices.Contains(argv, "list"))
}

func (s *state) exec(argv []string) (string, error) {
	args := argv[1:]
	switch argv[0] {
	case "ip":
		if len(args) < 2 {
			return "", fmt.Errorf("ip: %q", args)
		}
		return s.ip(args[0], args[1], args[2:])
	case "sysctl":
		key, _, _ := strings.Cut(args[len(args)-1], "=")
		if iface, ok := strings.CutPrefix(key, "net.ipv4.conf."); ok {
			iface, _, _ = strings.Cut(iface, ".")
			if iface != "all" && iface != "default" && !s.Links[iface] {
				return "", fmt.Errorf("sysctl: cannot stat /proc/sys/net/ipv4/conf/%s: No such file or directory", iface)
			}
		}
		return "", nil
	case "wg-quick", "awg-quick":
		return "", s.quick(args[0], strings.TrimSuffix(filepath.Base(args[1]), ".conf"))
	case "wgcf":
		return "", wgcf(args[0])
	case "wg": // wg show <iface> latest-handshakes
		if !s.Links[args[1]] {
			return "", fmt.Errorf("Unable to access interface %s: No such device", args[1])
		}
		return fmt.Sprintf("peer\t%d\n", time.Now().Unix()), nil
	case "curl":
		if iface := valueAfter(args, "--interface"); iface != "" && !s.Links[iface] {
			return "", fmt.Errorf("curl: (45) couldn't bind to %s", iface)
		}
		return "warp=on\n", nil
	}
	return "", nil // conntrack
}

func (s *state) quick(verb, iface string) error {
	if verb == "up" {
		if s.Links[iface] {
			return fmt.Errorf("wg-quick: `%s' already exists", iface)
		}
		s.Links[iface] = true
		return nil
	}
	if !s.Links[iface] {
		return fmt.Errorf("wg-quick: `%s' is not a WireGuard interface", iface)
	}
	delete(s.Links, iface)
	// The kernel withdraws the routes of a device that is gone.
	for table, routes := range s.Routes {
		s.Routes[table] = slices.DeleteFunc(slices.Clone(routes), func(r string) bool {
			return valueAfter(strings.Fields(r), "dev") == iface
		})
	}
	return nil
}

func (s *state) ip(object, verb string, args []string) (string, error) {
	switch object + " " + verb {
	case "link show":
		if !s.Links[args[len(args)-1]] {
			return "", fmt.Errorf("Device %q does not exist.", args[len(args)-1])
		}
		return "", nil
	case "rule list":
		lines := []string{"0:\tfrom all lookup local"}
		for _, r := range s.Rules {
			lines = append(lines, fmt.Sprintf("%d:\t%s", r.Pref, r.Text))
		}
		return strings.Join(append(lines, "32766:\tfrom all lookup main", "32767:\tfrom all lookup default"), "\n") + "\n", nil
	case "rule add":
		r, err := parseRule(args)
		if err != nil {
			return "", err
		}
		if slices.Contains(s.Rules, r) {
			return "", fmt.Errorf("RTNETLINK answers: File exists")
		}
		s.Rules = append(s.Rules, r)
		sort.SliceStable(s.Rules, func(i, j int) bool { return s.Rules[i].Pref < s.Rules[j].Pref })
		return "", nil
	case "rule del":
		pref, _ := strconv.Atoi(valueAfter(args, "pref"))
		i := slices.IndexFunc(s.Rules, func(r rule) bool { return r.Pref == pref })
		if i < 0 {
			return "", fmt.Errorf("RTNETLINK answers: No such file or directory")
		}
		s.Rules = slices.Delete(s.Rules, i, i+1)
		return "", nil
	}
	return s.route(verb, args)
}

func (s *state) route(verb string, args []string) (string, error) {
	i := slices.Index(args, "table")
	if i < 0 || i+1 >= len(args) {
		return "", fmt.Errorf("ip route %s %q: no table", verb, args)
	}
	table := args[i+1]
	line := strings.Join(slices.Concat(args[:i], args[i+2:]), " ")
	switch verb {
	case "show":
		if len(s.Routes[table]) == 0 {
			return "", fmt.Errorf("Error: ipv4: FIB table does not exist.\nDump terminated")
		}
		return strings.Join(s.Routes[table], "\n") + "\n", nil
	case "flush":
		delete(s.Routes, table)
		return "", nil
	case "replace":
		f := strings.Fields(line)
		if dev := valueAfter(f, "dev"); dev != "" && !s.Links[dev] {
			return "", fmt.Errorf("Cannot find device %q", dev)
		}
		metric := valueAfter(f, "metric")
		kept := slices.DeleteFunc(slices.Clone(s.Routes[table]), func(r string) bool {
			return valueAfter(strings.Fields(r), "metric") == metric
		})
		if valueAfter(f, "dev") != "" {
			line += " scope link"
		}
		s.Routes[table] = append(kept, line)
		return "", nil
	}
	return "", fmt.Errorf("ip route %s: not faked", verb)
}

// parseRule turns the arguments of `ip rule add` into what `ip rule list` prints.
func parseRule(args []string) (rule, error) {
	pref, err := strconv.Atoi(valueAfter(args, "pref"))
	if err != nil {
		return rule{}, fmt.Errorf("ip rule add %q: %w", args, err)
	}
	from := valueAfter(args, "from")
	if from == "" {
		from = "all"
	}
	text := "from " + strings.TrimSuffix(from, "/32")
	for _, key := range []string{"to", "fwmark", "lookup"} {
		if v := valueAfter(args, key); v != "" {
			text += " " + key + " " + strings.TrimSuffix(v, "/32")
		}
	}
	return rule{Pref: pref, Text: text}, nil
}

// wgcf writes, in the working directory, what the real one leaves there.
func wgcf(verb string) error {
	switch verb {
	case "register":
		return os.WriteFile("wgcf-account.toml", []byte("device_id = 'test'\n"), 0o600)
	case "generate":
		return os.WriteFile("wgcf-profile.conf", []byte("[Interface]\nPrivateKey = test\nAddress = 172.16.0.2/32\n"+
			"[Peer]\nPublicKey = test\nEndpoint = 192.0.2.99:2408\n"), 0o600)
	}
	return nil
}
