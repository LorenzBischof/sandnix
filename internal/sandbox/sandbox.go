// Package sandbox creates and tears down the persistent per-project sandbox.
//
// The sandbox is a bubblewrap instance holding fresh user, mount, pid, net,
// ipc, and uts namespaces. Its only long-lived occupant is `sandix holder`,
// an inert pause process whose host pid is the join target for every shim.
// Project tools never get their own bwrap: they are nsenter'd into this one
// sandbox, so they share /tmp, localhost, and process visibility with each
// other — and nothing with the host beyond the explicit binds below.
package sandbox

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/lorenzbischof/sandix/internal/state"
)

// Tools carries the pinned executables the sandbox is built from. All of
// them come from the Nix-built wrapper via flags; none are looked up on
// PATH.
type Tools struct {
	Bwrap   string
	Nsenter string
	Pasta   string
	Sandix  string
	Bash    string
}

const (
	NetworkPasta = "pasta"
	NetworkNone  = "none"
	NetworkHost  = "host"
)

// Create starts the holder and, for NetworkPasta, attaches pasta to its
// namespaces. It returns the recorded state. The caller must hold the
// project lock.
func Create(tools Tools, root, homeDir, network string) (*state.State, error) {
	if err := prepareHome(homeDir, root); err != nil {
		return nil, err
	}

	args, err := bwrapArgs(root, homeDir, network)
	if err != nil {
		return nil, err
	}

	statusRead, statusWrite, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer statusRead.Close()
	readyRead, readyWrite, err := os.Pipe()
	if err != nil {
		statusWrite.Close()
		return nil, err
	}
	defer readyRead.Close()

	// --json-status-fd reports the host pid of the holder; fd 3 is the first
	// ExtraFiles entry.
	args = append(args, "--json-status-fd", "3", "--")
	args = append(args, tools.Sandix, "holder", root)

	cmd := exec.Command(tools.Bwrap, args...)
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{statusWrite}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdout = readyWrite
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		statusWrite.Close()
		readyWrite.Close()
		return nil, fmt.Errorf("failed to start bwrap: %w", err)
	}
	statusWrite.Close()
	readyWrite.Close()
	// The monitor bwrap process stays alive as the sandbox's host-side
	// parent; it exits by itself when the holder dies. Release it so it is
	// not tied to this short-lived sandix invocation.
	go cmd.Wait()

	holderPid, err := readChildPid(statusRead)
	if err != nil {
		return nil, fmt.Errorf("bwrap did not report a sandbox pid: %w", err)
	}
	// From here on a startup failure must not leak the holder: nothing has
	// recorded it yet, so nobody else could ever clean it up.
	failStartup := func(err error) (*state.State, error) {
		syscall.Kill(holderPid, syscall.SIGKILL)
		return nil, err
	}

	// Readiness handshake: the holder prints a line once it is running,
	// which is only after bwrap finished the mount tree. Joining earlier
	// races against a half-built filesystem.
	if err := waitReady(readyRead); err != nil {
		return failStartup(fmt.Errorf("sandbox did not become ready: %w", err))
	}

	ids, err := state.NamespaceIDsOf(holderPid)
	if err != nil {
		return failStartup(fmt.Errorf("sandbox died during startup: %w", err))
	}

	s := &state.State{
		Root:         root,
		HolderPid:    holderPid,
		Network:      network,
		NamespaceIDs: ids,
		NsenterPath:  tools.Nsenter,
		SandixPath:   tools.Sandix,
		BashPath:     tools.Bash,
		HomeDir:      homeDir,
	}

	if network == NetworkPasta {
		pastaPid, err := startPasta(tools, holderPid)
		if err != nil {
			Kill(s)
			return nil, err
		}
		s.PastaPid = pastaPid
	}
	return s, nil
}

// Kill destroys the sandbox. SIGKILL to the holder collapses the pid
// namespace (the bwrap init is its parent and exits with it); pasta notices
// the netns going away, but kill it explicitly so nothing lingers. Both
// kills verify the pid still is what the state recorded — a recycled pid
// must never get us to SIGKILL an unrelated process.
func Kill(s *state.State) {
	if s.Alive() {
		syscall.Kill(s.HolderPid, syscall.SIGKILL)
	}
	if s.PastaPid > 0 && processComm(s.PastaPid) == "pasta" {
		syscall.Kill(s.PastaPid, syscall.SIGKILL)
	}
}

func processComm(pid int) string {
	comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(comm))
}

// EnterArgs builds the nsenter argv prefix that joins the sandbox and hands
// off to `sandix run-inside`. run-inside, not nsenter, is responsible for
// chdir (nsenter --wd resolves in the caller's mount namespace, which
// breaks getcwd inside) and for applying the devshell environment from
// envFile. The environment must never be applied to nsenter itself: nsenter
// runs on the host and is dynamically linked, so hostile variables like
// LD_PRELOAD would execute project code outside the sandbox. Callers pass
// an empty environment to the resulting command.
func EnterArgs(s *state.State, chdir, envFile string) []string {
	return []string{
		s.NsenterPath,
		"--preserve-credentials",
		"-U", "-m", "-n", "-p", "-i", "-u",
		"-t", fmt.Sprint(s.HolderPid),
		"--",
		s.SandixPath, "run-inside",
		"--chdir", chdir,
		"--fallback-chdir", s.Root,
		"--env-file", envFile,
		"--",
	}
}

// EnvFilePath is where the devshell environment lives. The path is inside
// the sandbox home, which is bind-mounted at $HOME, so the same path is
// valid from both sides.
func EnvFilePath(s *state.State) string {
	home := os.Getenv("HOME")
	return filepath.Join(home, ".sandix", "env.json")
}

// EnvFileHostPath is the host-side location of the same file.
func EnvFileHostPath(s *state.State) string {
	return filepath.Join(s.HomeDir, ".sandix", "env.json")
}

// VerifyAlive re-checks namespace identity immediately before exec.
func VerifyAlive(s *state.State) error {
	if !s.Alive() {
		return fmt.Errorf("sandbox for %s is not running (stale state)", s.Root)
	}
	return nil
}

func waitReady(readyRead *os.File) error {
	if err := readyRead.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	buf := make([]byte, 8)
	_, err := readyRead.Read(buf)
	return err
}

func readChildPid(statusRead *os.File) (int, error) {
	type statusLine struct {
		ChildPid int `json:"child-pid"`
	}
	scanner := bufio.NewScanner(statusRead)
	deadline := time.Now().Add(10 * time.Second)
	for scanner.Scan() {
		var line statusLine
		if err := json.Unmarshal(scanner.Bytes(), &line); err == nil && line.ChildPid > 0 {
			return line.ChildPid, nil
		}
		if time.Now().After(deadline) {
			break
		}
	}
	return 0, fmt.Errorf("no child-pid in bwrap status output")
}

// startPasta attaches pasta to the sandbox netns. It must run through
// nsenter into the sandbox's (root-mapped) user namespace: joining a net
// namespace requires CAP_SYS_ADMIN in both the owning and the current user
// namespace, and pasta's internal helpers only satisfy that when the whole
// process already lives in the owning namespace as its root. This mirrors
// how rootless podman drives pasta.
func startPasta(tools Tools, holderPid int) (int, error) {
	netns := fmt.Sprintf("/proc/%d/ns/net", holderPid)
	cmd := exec.Command(tools.Nsenter,
		"--preserve-credentials",
		"-U",
		"-t", fmt.Sprint(holderPid),
		"--",
		tools.Pasta,
		"--config-net",
		// Do not map the host's addresses onto the gateway: the sandbox
		// must not reach host loopback services.
		"--no-map-gw",
		// In pasta mode -T/-U default to "auto", splicing loopback
		// connections from the namespace onto the HOST loopback — exactly
		// the isolation hole --no-map-gw closes elsewhere. Disable both.
		"-T", "none",
		"-U", "none",
		// Without --foreground pasta forks to background and the started
		// pid dies immediately, breaking both the liveness check below and
		// the recorded PastaPid.
		"--foreground",
		"--quiet",
		"--netns", netns,
	)
	cmd.Env = []string{}
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("failed to start pasta: %w", err)
	}
	pid := cmd.Process.Pid
	go cmd.Wait()
	// pasta daemonizes decisions aside, give it a moment to fail fast so a
	// misconfiguration surfaces here instead of as silent no-network later.
	time.Sleep(100 * time.Millisecond)
	if err := syscall.Kill(pid, 0); err != nil {
		return 0, fmt.Errorf("pasta exited during startup")
	}
	return pid, nil
}

func prepareHome(homeDir, root string) error {
	direnvDir := filepath.Join(homeDir, ".config", "direnv")
	if err := os.MkdirAll(direnvDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(homeDir, ".sandix"), 0o700); err != nil {
		return err
	}
	// Inside the sandbox direnv needs no approval step of its own: sandix
	// already gated on its allow database, and everything direnv evaluates
	// is confined.
	toml := fmt.Sprintf("[whitelist]\nprefix = [%q]\n", root)
	return os.WriteFile(filepath.Join(direnvDir, "direnv.toml"), []byte(toml), 0o600)
}

func bwrapArgs(root, homeDir, network string) ([]string, error) {
	home := os.Getenv("HOME")
	if home == "" {
		return nil, fmt.Errorf("HOME is not set")
	}
	if clean := filepath.Clean(root); clean == filepath.Clean(home) || clean == "/" {
		return nil, fmt.Errorf("refusing to sandbox %s as a project root", root)
	}

	args := []string{
		"--unshare-user",
		// Map the user to root inside the sandbox's user namespace, the
		// rootless-container convention. This is what makes pasta able to
		// attach: joining a network namespace requires capabilities that
		// survive exec only for a uid that maps to 0 in the owning user
		// namespace. Host files stay owned by the real uid; processes
		// inside simply see themselves as root of their tiny world.
		"--uid", "0",
		"--gid", "0",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--unshare-cgroup-try",
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/tmp",
		// Read-only Nix store. The nix-daemon socket under /nix/var stays
		// usable: connecting to an AF_UNIX socket is not a filesystem write.
		"--ro-bind", "/nix", "/nix",
	}
	if network != NetworkHost {
		args = append(args, "--unshare-net")
	}

	// System configuration for name resolution, TLS, and Nix.
	for _, path := range []string{
		"/etc/nix",
		"/etc/resolv.conf",
		"/etc/hosts",
		"/etc/nsswitch.conf",
		"/etc/static",
		"/etc/ssl",
		"/etc/passwd",
		"/etc/group",
	} {
		args = append(args, "--ro-bind-try", path, path)
	}

	// The sandbox gets its own persistent home at the host home's path, so
	// $HOME-relative configuration inside the project keeps working while
	// the real home stays invisible. The project root is the only other
	// writable host location.
	args = append(args,
		"--bind", homeDir, home,
		"--bind", root, root,
		"--setenv", "HOME", home,
	)
	return args, nil
}

// HomeDirFor returns the persistent sandbox home for a project hash.
func HomeDirFor(hash string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".local", "share", "sandix", "homes", hash)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

// ValidNetwork reports whether the given network mode is known.
func ValidNetwork(mode string) bool {
	switch mode {
	case NetworkPasta, NetworkNone, NetworkHost:
		return true
	}
	return false
}

// Describe summarizes a state for `sandix status`.
func Describe(s *state.State) string {
	alive := "dead"
	if s.Alive() {
		alive = "running"
	}
	return fmt.Sprintf("%s\t%s\tpid=%d\tnet=%s", s.Root, alive, s.HolderPid, s.Network)
}
