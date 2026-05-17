// Package state persists per-project sandbox runtime state.
//
// State lives under $XDG_RUNTIME_DIR/sandix/<hash>/ (mode 0700). It is
// written only by trusted sandix processes running outside the sandbox and
// is never bind-mounted inside, so its contents — including the pinned tool
// paths the shim needs — are trusted input.
package state

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Namespaces the sandbox unshares and the shim joins. Order matters for
// nsenter: the user namespace must be joined first to gain capabilities
// over the rest.
var NamespaceKinds = []string{"user", "mnt", "net", "pid", "ipc", "uts"}

type State struct {
	Version int    `json:"version"`
	Root    string `json:"root"`
	// HolderPid is the host-view pid of the holder process inside the
	// sandbox, as reported by bwrap --json-status-fd.
	HolderPid int `json:"holderPid"`
	// PastaPid is the pasta process supervising the sandbox network, or 0
	// when the network mode does not use pasta.
	PastaPid int `json:"pastaPid"`
	Network  string `json:"network"`
	// NamespaceIDs maps namespace kind to the inode number of
	// /proc/<HolderPid>/ns/<kind> at creation time. The shim re-checks these
	// before joining so a recycled pid cannot silently redirect execution
	// into someone else's namespaces.
	NamespaceIDs map[string]uint64 `json:"namespaceIds"`
	// Pinned tool paths for the shim, which is invoked via shebang and
	// therefore cannot receive the wrapper's --flags.
	NsenterPath string `json:"nsenterPath"`
	SandixPath  string `json:"sandixPath"`
	BashPath    string `json:"bashPath"`
	// HomeDir is the host directory bind-mounted as $HOME inside.
	HomeDir string `json:"homeDir"`
}

func runtimeBase() (string, error) {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		return "", fmt.Errorf("XDG_RUNTIME_DIR is not set")
	}
	return filepath.Join(dir, "sandix"), nil
}

// Dir returns the runtime state directory for a project hash, creating it
// with owner-only permissions.
func Dir(hash string) (string, error) {
	base, err := runtimeBase()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, hash)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

// ShimDir returns the directory whose entries the hook puts on PATH.
func ShimDir(stateDir string) string {
	return filepath.Join(stateDir, "bin")
}

func statePath(stateDir string) string {
	return filepath.Join(stateDir, "state.json")
}

func Load(stateDir string) (*State, error) {
	content, err := os.ReadFile(statePath(stateDir))
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(content, &s); err != nil {
		return nil, err
	}
	if s.Version != 1 {
		return nil, fmt.Errorf("unsupported state version %d", s.Version)
	}
	return &s, nil
}

func (s *State) Save(stateDir string) error {
	s.Version = 1
	content, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := statePath(stateDir) + ".tmp"
	if err := os.WriteFile(tmp, content, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, statePath(stateDir))
}

// NamespaceIDsOf reads the namespace inode numbers of a live process.
func NamespaceIDsOf(pid int) (map[string]uint64, error) {
	ids := make(map[string]uint64, len(NamespaceKinds))
	for _, kind := range NamespaceKinds {
		var stat syscall.Stat_t
		if err := syscall.Stat(fmt.Sprintf("/proc/%d/ns/%s", pid, kind), &stat); err != nil {
			return nil, fmt.Errorf("failed to stat ns %s of pid %d: %w", kind, pid, err)
		}
		ids[kind] = stat.Ino
	}
	return ids, nil
}

// Alive reports whether the recorded holder is still the process we created:
// the pid exists and every namespace inode matches. A dead holder or a
// recycled pid both return false, and callers must treat that as "no
// sandbox" rather than joining whatever now owns the pid.
func (s *State) Alive() bool {
	if s.HolderPid <= 0 {
		return false
	}
	current, err := NamespaceIDsOf(s.HolderPid)
	if err != nil {
		return false
	}
	for kind, id := range s.NamespaceIDs {
		if current[kind] != id {
			return false
		}
	}
	return len(s.NamespaceIDs) == len(NamespaceKinds)
}

// Decisions records the current exemption outcome for `sandix status`. It
// is a display record, not a cache: export re-evaluates exemptions from
// the (purely local) verification cache on every prompt, so a background
// verification that completes is picked up on the next prompt and nothing
// can get stuck on a stale failure.
type Decisions struct {
	Version int      `json:"version"`
	Exempt  []string `json:"exempt"`
	// Unsigned entries match the allowlist but definitively lack a valid
	// signature — custom derivations the devshell built. They stay
	// sandboxed and are not re-checked.
	Unsigned []string `json:"unsigned"`
	// Unverified entries match the allowlist but have no verdict yet
	// (verification failed transiently). They stay sandboxed and are
	// retried.
	Unverified []string `json:"unverified"`
}

func decisionsPath(stateDir string) string {
	return filepath.Join(stateDir, "decisions.json")
}

func LoadDecisions(stateDir string) (*Decisions, error) {
	content, err := os.ReadFile(decisionsPath(stateDir))
	if err != nil {
		return nil, err
	}
	var d Decisions
	if err := json.Unmarshal(content, &d); err != nil {
		return nil, err
	}
	if d.Version != 1 {
		return nil, fmt.Errorf("unsupported decisions version %d", d.Version)
	}
	return &d, nil
}

func (d *Decisions) Save(stateDir string) error {
	d.Version = 1
	content, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	tmp := decisionsPath(stateDir) + ".tmp"
	if err := os.WriteFile(tmp, content, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, decisionsPath(stateDir))
}

// All lists every state directory currently present.
func All() ([]string, error) {
	base, err := runtimeBase()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(base)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	dirs := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			dirs = append(dirs, filepath.Join(base, entry.Name()))
		}
	}
	return dirs, nil
}
