// Package preparenode runs the AmneziaWG functions of deploy/prepare-node.sh
// against stub system commands.
//
// The functions are taken from the script itself, so the test exercises what
// ships. The script as a whole is never started. The stubs are shell functions and
// PATH holds nothing but awk: a command the test does not know about fails instead
// of reaching the machine it runs on.
package preparenode

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const (
	scriptPath = "../../deploy/prepare-node.sh"

	oldVersion = "1.0.0-0~202601010000+aaaaaaa"
	newVersion = "1.0.0-0~202602020000+bbbbbbb"
	oldSrc     = "OLDSRC"
	newSrc     = "NEWSRC"
)

// stubs model the parts of a node the functions touch. Each file in $STATE is one
// fact about it, and an absent file means "no such thing":
//
//	loaded     srcversion of the module in the kernel
//	disk       srcversion of the module built for the running kernel
//	disk_nosrc the module is on disk but carries no srcversion
//	installed  version apt reports for the packages
//	candidate  newest version in the archive
//	dkms       dpkg status of amneziawg-dkms
//	tools      dpkg status of amneziawg-tools
//	built      srcversion the next DKMS build produces; absent = the build fails
//	unloadable the module on disk is refused by the kernel
var stubs = map[string]string{
	"uname":              `echo 6.8.0-test`,
	"awg":                `echo "amneziawg-tools test"`,
	"add-apt-repository": `exit 0`,
	"grep":               `exit 0`, // the PPA is already configured
	"cat": `case "$1" in
/sys/module/amneziawg/*) [ -f "$STATE/loaded" ] && echo "$(<"$STATE/loaded")" ;;
*) echo "unexpected cat $*" >&2; exit 99 ;;
esac`,
	"modinfo": `[ "$*" = "-F srcversion amneziawg" ] || { echo "unexpected modinfo $*" >&2; exit 99; }
[ -f "$STATE/disk_nosrc" ] && exit 0
[ -f "$STATE/disk" ] || { echo "modinfo: ERROR: Module amneziawg not found." >&2; exit 1; }
echo "$(<"$STATE/disk")"`,
	"modprobe": `if [ "$1" = -r ]; then "$RM" -f "$STATE/loaded"; exit 0; fi
[ -f "$STATE/disk" ] || { echo "modprobe: FATAL: Module amneziawg not found" >&2; exit 1; }
[ -f "$STATE/unloadable" ] && { echo "modprobe: ERROR: Exec format error" >&2; exit 1; }
echo "$(<"$STATE/disk")" > "$STATE/loaded"`,
	"apt-cache": `i="(none)"; [ -f "$STATE/installed" ] && i=$(<"$STATE/installed")
printf 'amneziawg-dkms:\n  Installed: %s\n  Candidate: %s\n' "$i" "$(<"$STATE/candidate")"`,
	// The agent holds the packages, and dpkg reports that in the "want" word.
	"dpkg-query": `pkg="${!#}"; f="$STATE/${pkg#amneziawg-}"
[ -f "$f" ] || { echo "dpkg-query: no packages found matching $pkg" >&2; exit 1; }
case "$*" in
*'${db:Status-Status}'*) printf %s "$(<"$f")" ;;
*'${Status}'*) printf 'hold ok %s' "$(<"$f")" ;;
*) echo "unexpected dpkg-query $*" >&2; exit 99 ;;
esac`,
	// Like the dkms postinst: the old build is gone before the new one starts.
	"apt-get": `[ "$1" = install ] || exit 0
echo "$(<"$STATE/candidate")" > "$STATE/installed"
echo installed > "$STATE/tools"
"$RM" -f "$STATE/disk"
if [ ! -f "$STATE/built" ]; then
  echo half-configured > "$STATE/dkms"
  echo "E: Sub-process /usr/bin/dpkg returned an error code (1)" >&2
  exit 100
fi
echo installed > "$STATE/dkms"
echo "$(<"$STATE/built")" > "$STATE/disk"`,
}

type node struct {
	t     *testing.T
	bash  string
	rm    string
	bin   string
	state string
	prog  string
}

func newNode(t *testing.T, facts map[string]string) *node {
	t.Helper()
	tool := func(name string) string {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("%s is not available here: %v", name, err)
		}
		return p
	}
	n := &node{t: t, bash: tool("bash"), rm: tool("rm"), bin: t.TempDir(), state: t.TempDir()}
	if err := os.Symlink(tool("awk"), filepath.Join(n.bin, "awk")); err != nil {
		t.Fatal(err)
	}
	var defs strings.Builder
	for name, body := range stubs {
		// A subshell body, so that a stub's exit ends the stub and not the script.
		defs.WriteString(name + "() (\necho \"" + name + " $*\" >> \"$STATE/calls\"\n" + body + "\n)\n")
	}
	for name, v := range facts {
		n.set(name, v)
	}
	n.prog = "set -euo pipefail\n" + defs.String() + scriptFunctions(t) + "\nawg_upgrade\n"
	return n
}

var (
	funcStart = regexp.MustCompile(`^[a-z_]+\(\) +\{`)
	pkgsVar   = regexp.MustCompile(`^AWG_PKGS=`)
)

// scriptFunctions returns the script's top-level function definitions and the
// package list they use, and none of the code that runs on its own.
func scriptFunctions(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	inside := false
	for _, line := range strings.Split(string(raw), "\n") {
		switch {
		case inside:
			out = append(out, line)
			inside = line != "}"
		case funcStart.MatchString(line):
			out = append(out, line)
			inside = !strings.HasSuffix(line, "}")
		case pkgsVar.MatchString(line):
			out = append(out, line)
		}
	}
	text := strings.Join(out, "\n")
	if inside || !strings.Contains(text, "awg_upgrade() {") || !strings.Contains(text, "AWG_PKGS=") {
		t.Fatalf("could not extract the AmneziaWG functions from %s", scriptPath)
	}
	return text
}

func (n *node) set(name, value string) {
	n.t.Helper()
	if err := os.WriteFile(filepath.Join(n.state, name), []byte(value+"\n"), 0o644); err != nil {
		n.t.Fatal(err)
	}
}

func (n *node) get(name string) string {
	n.t.Helper()
	b, err := os.ReadFile(filepath.Join(n.state, name))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		n.t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// upgrade runs --upgrade-awg once and returns its output, the commands it issued
// and whether it succeeded.
func (n *node) upgrade() (out, calls string, ok bool) {
	n.t.Helper()
	if err := os.RemoveAll(filepath.Join(n.state, "calls")); err != nil {
		n.t.Fatal(err)
	}
	cmd := exec.Command(n.bash, "-c", n.prog)
	cmd.Env = []string{"PATH=" + n.bin, "STATE=" + n.state, "RM=" + n.rm}
	b, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		n.t.Fatalf("run bash: %v", err)
	}
	if strings.Contains(string(b), "unexpected ") || strings.Contains(string(b), "command not found") {
		n.t.Fatalf("the script used a command the stubs do not model:\n%s", b)
	}
	return string(b), n.get("calls"), err == nil
}

func currentNode() map[string]string {
	return map[string]string{
		"loaded": oldSrc, "disk": oldSrc,
		"installed": oldVersion, "candidate": oldVersion,
		"dkms": "installed", "tools": "installed",
	}
}

// with returns facts with some values replaced; an empty value removes the fact.
func with(facts, change map[string]string) map[string]string {
	out := make(map[string]string, len(facts)+len(change))
	for k, v := range facts {
		out[k] = v
	}
	for k, v := range change {
		if v == "" {
			delete(out, k)
			continue
		}
		out[k] = v
	}
	return out
}

func wantContains(t *testing.T, what, got string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(got, w) {
			t.Errorf("%s does not mention %q:\n%s", what, w, got)
		}
	}
}

// A failed DKMS build leaves the package half-configured, no module on disk, and
// the old module still carrying the tunnels. Running the command again must retry
// the build and must not unload that module while the build keeps failing.
func TestRerunAfterFailedBuildKeepsTheLoadedModule(t *testing.T) {
	n := newNode(t, with(currentNode(), map[string]string{"candidate": newVersion}))

	for run := 1; run <= 2; run++ {
		out, calls, ok := n.upgrade()
		if ok {
			t.Errorf("run %d reported success although the build failed:\n%s", run, out)
		}
		if got := n.get("loaded"); got != oldSrc {
			t.Errorf("run %d: loaded module is %q, want %q still loaded:\n%s", run, got, oldSrc, out)
		}
		wantContains(t, "the command log", calls, "apt-get install")
	}

	n.set("built", newSrc)
	if out, _, ok := n.upgrade(); !ok || n.get("loaded") != newSrc {
		t.Errorf("once the build works the new module must be loaded, got %q:\n%s", n.get("loaded"), out)
	}
}

// dpkg can be satisfied while there is still nothing to load: the build is skipped
// without an error when the kernel headers are missing. Unloading the module then
// would take the tunnels down with nothing to replace it.
func TestReloadRefusesWithoutAReadableModuleOnDisk(t *testing.T) {
	for name, change := range map[string]map[string]string{
		"no module for the running kernel": {"disk": ""},
		"srcversion cannot be read":        {"disk_nosrc": "1"},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t, with(currentNode(), change))

			out, calls, ok := n.upgrade()

			if ok {
				t.Errorf("reported success with no usable module on disk:\n%s", out)
			}
			if strings.Contains(calls, "modprobe") {
				t.Errorf("touched the loaded module:\n%s", calls)
			}
			if got := n.get("loaded"); got != oldSrc {
				t.Errorf("loaded module is %q, want %q", got, oldSrc)
			}
			wantContains(t, "the error", out, "ERROR", "6.8.0-test", "nothing was unloaded")
		})
	}
}

// Once the old module is out there is no way back, so the error has to say that the
// tunnels are down and which commands bring a module back.
func TestFailedLoadSaysTunnelsAreDownAndWhatToRun(t *testing.T) {
	n := newNode(t, with(currentNode(), map[string]string{
		"candidate": newVersion, "built": newSrc, "unloadable": "1",
	}))

	out, _, ok := n.upgrade()

	if ok {
		t.Errorf("reported success although the new module did not load:\n%s", out)
	}
	wantContains(t, "the error", out,
		"Exec format error", "tunnels on this node are down",
		"apt-get install -y --reinstall --allow-change-held-packages amneziawg-dkms",
		"modprobe amneziawg")
}

// The paths that worked before: a new build and a first install go through one
// apt transaction that may change the agent's hold, and a current node is left
// alone.
func TestNormalPaths(t *testing.T) {
	const install = "apt-get install -y --allow-change-held-packages"
	for name, tc := range map[string]struct {
		change     map[string]string
		wantLoaded string
		wantCalls  []string
		banned     []string
	}{
		"new build": {
			change:     map[string]string{"candidate": newVersion, "built": newSrc},
			wantLoaded: newSrc,
			wantCalls:  []string{install, "amneziawg-dkms amneziawg-tools", "modprobe -r amneziawg"},
		},
		"already current": {
			wantLoaded: oldSrc,
			banned:     []string{"apt-get install", "modprobe"},
		},
		"current package, older module still loaded": {
			change:     map[string]string{"disk": newSrc},
			wantLoaded: newSrc,
			wantCalls:  []string{"modprobe -r amneziawg"},
			banned:     []string{"apt-get install"},
		},
		"first install": {
			change: map[string]string{
				"loaded": "", "disk": "", "installed": "", "dkms": "", "tools": "", "built": newSrc,
			},
			wantLoaded: newSrc,
			wantCalls:  []string{install, "amneziawg-dkms amneziawg-tools"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t, with(currentNode(), tc.change))

			out, calls, ok := n.upgrade()

			if !ok {
				t.Fatalf("failed:\n%s", out)
			}
			if got := n.get("loaded"); got != tc.wantLoaded {
				t.Errorf("loaded module is %q, want %q", got, tc.wantLoaded)
			}
			wantContains(t, "the command log", calls, tc.wantCalls...)
			for _, b := range append([]string{"apt-mark"}, tc.banned...) {
				if strings.Contains(calls, b) {
					t.Errorf("must not run %q here:\n%s", b, calls)
				}
			}
		})
	}
}
