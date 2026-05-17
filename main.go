// sandix — direnv-compatible Nix devshells, contained in a per-project
// sandbox.
//
// The interactive shell runs a small hook (`sandix hook zsh`) that calls
// `sandix export` before every prompt. export keeps one persistent sandbox
// per project running, executes unmodified direnv inside it, and mirrors
// the devshell's commands as shim scripts on the host PATH. Each shim
// nsenter's into the sandbox and runs the real tool there.
//
// Trust boundary: .envrc, flake code, and the resulting environment are
// hostile. They exist only inside the sandbox. The only things sandix
// derives from them on the host side are validated command names for the
// shim directory; the only thing the interactive shell ever evals is
// sandix-constructed PATH/SANDIX_ROOT assignments.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/lorenzbischof/sandix/internal/devenv"
	"github.com/lorenzbischof/sandix/internal/hook"
	"github.com/lorenzbischof/sandix/internal/project"
	"github.com/lorenzbischof/sandix/internal/sandbox"
	"github.com/lorenzbischof/sandix/internal/shim"
	"github.com/lorenzbischof/sandix/internal/state"
	"github.com/lorenzbischof/sandix/internal/trust"
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("sandix: ")
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	switch os.Args[1] {
	case "hook":
		cmdHook(os.Args[2:])
	case "export":
		cmdExport(os.Args[2:])
	case "allow":
		cmdAllow(os.Args[2:])
	case "deny":
		cmdDeny(os.Args[2:])
	case "status":
		cmdStatus(os.Args[2:])
	case "down":
		cmdDown(os.Args[2:])
	case "shell":
		cmdShell(os.Args[2:])
	case "shim":
		cmdShim(os.Args[2:])
	case "run-inside":
		cmdRunInside(os.Args[2:])
	case "holder":
		cmdHolder()
	default:
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `Usage: sandix <command>
  hook <zsh|bash>   print shell integration
  export <shell>    (hook-internal) sync sandbox and print shell changes
  allow             approve the current project's .envrc
  deny              revoke approval and stop the project sandbox
  status            list sandboxes
  down [--all]      stop the current (or all) project sandboxes
  shell             open an interactive shell inside the project sandbox`)
}

// trustedFlags are the pinned executables and settings the Nix wrapper
// passes. Nothing here is ever taken from PATH or from project data.
type trustedFlags struct {
	fs                  *flag.FlagSet
	bwrap               *string
	nsenter             *string
	pasta               *string
	direnv              *string
	bash                *string
	nix                 *string
	coreutils           *string
	sandix              *string
	network             *string
	trustedPackageNames *string
	trustedPublicKey    *string
}

func newTrustedFlags(name string) trustedFlags {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	return trustedFlags{
		fs:        fs,
		bwrap:     fs.String("bwrap", "", "trusted bubblewrap executable"),
		nsenter:   fs.String("nsenter", "", "trusted nsenter executable"),
		pasta:     fs.String("pasta", "", "trusted pasta executable"),
		direnv:    fs.String("direnv", "", "trusted direnv package run inside the sandbox"),
		bash:      fs.String("bash", "", "trusted bash package available inside the sandbox"),
		nix:       fs.String("nix", "", "trusted nix package available inside the sandbox"),
		coreutils: fs.String("coreutils", "", "trusted coreutils package available inside the sandbox"),
		sandix:    fs.String("sandix", "", "trusted sandix wrapper, embedded in hook output"),
		network:   fs.String("network", sandbox.NetworkPasta, "sandbox network mode: pasta, none, host"),
		trustedPackageNames: fs.String("trusted-package-names", "",
			"comma-separated package names left unsandboxed when their signature verifies"),
		trustedPublicKey: fs.String("trusted-public-key", trust.DefaultPublicKey,
			"public key trusted package signatures must verify against"),
	}
}

func (f trustedFlags) trustConfig() trust.Config {
	var names []string
	for _, name := range strings.Split(*f.trustedPackageNames, ",") {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, name)
		}
	}
	return trust.Config{
		Names:     names,
		PublicKey: *f.trustedPublicKey,
		// --nix pins the package directory (BasePATH needs it that way);
		// verification execs the binary inside it.
		NixPath: filepath.Join(*f.nix, "bin", "nix"),
	}
}

func (f trustedFlags) require(pairs ...string) {
	byName := map[string]*string{
		"bwrap": f.bwrap, "nsenter": f.nsenter, "pasta": f.pasta,
		"direnv": f.direnv, "bash": f.bash, "nix": f.nix,
		"coreutils": f.coreutils, "sandix": f.sandix,
	}
	for _, name := range pairs {
		if *byName[name] == "" {
			log.Fatalf("--%s is required", name)
		}
	}
}

func (f trustedFlags) tools() sandbox.Tools {
	self, err := os.Executable()
	if err != nil {
		log.Fatalf("cannot resolve own executable: %v", err)
	}
	return sandbox.Tools{
		Bwrap:   *f.bwrap,
		Nsenter: *f.nsenter,
		Pasta:   *f.pasta,
		Sandix:  self,
		Bash:    filepath.Join(*f.bash, "bin", "bash"),
	}
}

func (f trustedFlags) pinned() devenv.Pinned {
	return devenv.Pinned{
		Direnv:    *f.direnv,
		Bash:      *f.bash,
		Nix:       *f.nix,
		Coreutils: *f.coreutils,
	}
}

func cmdHook(args []string) {
	flags := newTrustedFlags("hook")
	flags.fs.Parse(args)
	flags.require("sandix")
	if flags.fs.NArg() != 1 {
		log.Fatalf("usage: sandix hook <zsh|bash>")
	}
	if !sandbox.ValidNetwork(*flags.network) {
		log.Fatalf("unknown --network %q", *flags.network)
	}
	exportFlags := []string{
		"--network", *flags.network,
		"--trusted-package-names", *flags.trustedPackageNames,
		"--trusted-public-key", *flags.trustedPublicKey,
	}
	script, err := hook.Script(flags.fs.Arg(0), *flags.sandix, exportFlags)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Print(script)
}

func runtimeBase() string {
	return filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "sandix")
}

// cmdExport is the per-prompt sync. It must never break the user's prompt:
// failures go to stderr and the emitted shell code falls back to unloading
// the project (fail closed — a broken sandbox means no devshell commands,
// never unsandboxed ones).
func cmdExport(args []string) {
	flags := newTrustedFlags("export")
	flags.fs.Parse(args)
	flags.require("bwrap", "nsenter", "direnv", "bash", "nix", "coreutils")
	if !sandbox.ValidNetwork(*flags.network) {
		log.Fatalf("unknown --network %q", *flags.network)
	}
	if *flags.network == sandbox.NetworkPasta {
		flags.require("pasta")
	}

	shellState := hook.Params{
		CurrentPath:   os.Getenv("PATH"),
		CurrentRoot:   os.Getenv("SANDIX_ROOT"),
		CurrentExempt: os.Getenv("SANDIX_EXEMPT"),
		RuntimeBase:   runtimeBase(),
	}
	unload := func() {
		fmt.Print(hook.ExportOutput(shellState))
	}

	cwd, err := os.Getwd()
	if err != nil {
		unload()
		return
	}
	home, _ := os.UserHomeDir()
	root, err := project.FindRoot(cwd, home)
	if err != nil || root == "" {
		unload()
		return
	}
	if !project.Allowed(root) {
		fmt.Fprintf(os.Stderr, "sandix: %s/.envrc is blocked. Run `sandix allow` to approve it.\n", root)
		unload()
		return
	}

	stateDir, unlock, err := lockedStateDir(root)
	if err != nil {
		log.Print(err)
		unload()
		return
	}
	defer unlock()

	st, err := ensureSandbox(stateDir, root, flags)
	if err != nil {
		log.Print(err)
		unload()
		return
	}

	env, err := devenv.Refresh(st, flags.pinned())
	if err != nil {
		log.Print(err)
		unload()
		return
	}

	exempt := exemptEntries(stateDir, env, flags)

	self, err := os.Executable()
	if err != nil {
		log.Print(err)
		unload()
		return
	}
	exemptSet := make(map[string]bool, len(exempt))
	for _, entry := range exempt {
		exemptSet[entry] = true
	}
	names := devenv.ExtractShimNames(env, flags.pinned(), exemptSet)
	if err := shim.Materialize(stateDir, self, names); err != nil {
		log.Print(err)
		unload()
		return
	}

	shellState.ShimDir = state.ShimDir(stateDir)
	shellState.Exempt = exempt
	shellState.Root = root
	fmt.Print(hook.ExportOutput(shellState))
}

// exemptEntries decides which devshell PATH entries stay unsandboxed.
// Evaluation is a pure cache lookup over definitive verdicts: signed
// (exempt) and unsigned (a custom devshell derivation, sandboxed for
// good). Only entries with no verdict yet get verified here,
// synchronously, bounded by trust's time budget so a busy nix daemon
// cannot hang the prompt for long. Transient failures are never cached —
// they are retried, throttled to once per minute unless a new entry
// appeared — so they can only delay a verdict, never wedge one.
func exemptEntries(stateDir string, env map[string]string, flags trustedFlags) []string {
	cfg := flags.trustConfig()
	entries := devenv.StoreBinEntries(env, flags.pinned())
	exempt, unsigned, unverified := trust.Evaluate(entries, cfg)
	if len(unverified) > 0 && shouldVerify(stateDir, unverified) {
		trust.Verify(unverified, cfg)
		exempt, unsigned, unverified = trust.Evaluate(entries, cfg)
	}
	dec := &state.Decisions{Exempt: exempt, Unsigned: unsigned, Unverified: unverified}
	if err := dec.Save(stateDir); err != nil {
		log.Print(err)
	}
	return exempt
}

// shouldVerify rate-limits verification attempts. Only transient failures
// reach this point (definitive verdicts are cached), and they are retried
// at most once per minute per project, so a persistently broken daemon
// costs one bounded nix call per interval instead of one per prompt.
// Entries not seen in the previous decision are always tried immediately —
// a fresh devshell entry should not wait out someone else's throttle
// window.
func shouldVerify(stateDir string, unverified []string) bool {
	fresh := false
	if dec, err := state.LoadDecisions(stateDir); err == nil {
		previous := make(map[string]bool, len(dec.Unverified))
		for _, entry := range dec.Unverified {
			previous[entry] = true
		}
		for _, entry := range unverified {
			if !previous[entry] {
				fresh = true
				break
			}
		}
	} else {
		fresh = true
	}

	stamp := filepath.Join(stateDir, "verify.stamp")
	if !fresh {
		if info, err := os.Stat(stamp); err == nil && time.Since(info.ModTime()) < time.Minute {
			return false
		}
	}
	if err := os.WriteFile(stamp, nil, 0o600); err != nil {
		return false
	}
	return true
}

// ensureSandbox returns a verified-live sandbox for root, creating or
// recreating it as needed. Caller holds the project lock.
func ensureSandbox(stateDir, root string, flags trustedFlags) (*state.State, error) {
	st, err := state.Load(stateDir)
	if err == nil && st.Root == root && st.Alive() && st.Network == *flags.network && pastaHealthy(st) {
		return st, nil
	}
	if err == nil {
		sandbox.Kill(st)
	}
	homeDir, err := sandbox.HomeDirFor(project.Hash(root))
	if err != nil {
		return nil, err
	}
	st, err = sandbox.Create(flags.tools(), root, homeDir, *flags.network)
	if err != nil {
		return nil, err
	}
	if err := st.Save(stateDir); err != nil {
		sandbox.Kill(st)
		return nil, err
	}
	return st, nil
}

func pastaHealthy(st *state.State) bool {
	if st.Network != sandbox.NetworkPasta {
		return true
	}
	return st.PastaPid > 0 && syscall.Kill(st.PastaPid, 0) == nil
}

func lockedStateDir(root string) (string, func(), error) {
	stateDir, err := state.Dir(project.Hash(root))
	if err != nil {
		return "", nil, err
	}
	lock, err := os.OpenFile(filepath.Join(stateDir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return "", nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		lock.Close()
		return "", nil, err
	}
	return stateDir, func() { lock.Close() }, nil
}

func currentRootOrDie() string {
	cwd, err := os.Getwd()
	if err != nil {
		log.Fatal(err)
	}
	home, _ := os.UserHomeDir()
	root, err := project.FindRoot(cwd, home)
	if err != nil {
		log.Fatal(err)
	}
	if root == "" {
		log.Fatalf("no .envrc found from %s upward", cwd)
	}
	return root
}

func cmdAllow(args []string) {
	root := currentRootOrDie()
	if err := project.Allow(root); err != nil {
		log.Fatal(err)
	}
	fmt.Fprintf(os.Stderr, "sandix: allowed %s\n", root)
}

func cmdDeny(args []string) {
	root := currentRootOrDie()
	if err := project.Deny(root); err != nil {
		log.Fatal(err)
	}
	downProject(root)
	fmt.Fprintf(os.Stderr, "sandix: denied %s\n", root)
}

func cmdStatus(args []string) {
	dirs, err := state.All()
	if err != nil {
		log.Fatal(err)
	}
	blocks := make([]string, 0, len(dirs))
	for _, dir := range dirs {
		st, err := state.Load(dir)
		if err != nil {
			continue
		}
		block := sandbox.Describe(st) + "\n"
		if dec, err := state.LoadDecisions(dir); err == nil {
			for _, entry := range dec.Exempt {
				block += fmt.Sprintf("  unsandboxed: %s\n", entry)
			}
			for _, entry := range dec.Unsigned {
				block += fmt.Sprintf("  sandboxed (unsigned): %s\n", entry)
			}
			for _, entry := range dec.Unverified {
				block += fmt.Sprintf("  sandboxed (unverified): %s\n", entry)
			}
		}
		blocks = append(blocks, block)
	}
	sort.Strings(blocks)
	for _, block := range blocks {
		fmt.Print(block)
	}
}

func cmdDown(args []string) {
	fs := flag.NewFlagSet("down", flag.ExitOnError)
	all := fs.Bool("all", false, "stop every sandix sandbox")
	fs.Parse(args)
	if *all {
		dirs, err := state.All()
		if err != nil {
			log.Fatal(err)
		}
		for _, dir := range dirs {
			if st, err := state.Load(dir); err == nil {
				sandbox.Kill(st)
			}
			os.RemoveAll(dir)
		}
		return
	}
	downProject(currentRootOrDie())
}

func downProject(root string) {
	stateDir, unlock, err := lockedStateDir(root)
	if err != nil {
		log.Fatal(err)
	}
	defer unlock()
	if st, err := state.Load(stateDir); err == nil {
		sandbox.Kill(st)
	}
	os.RemoveAll(stateDir)
}

// cmdShell opens an interactive bash inside the project sandbox with the
// devshell environment — the debugging escape hatch.
func cmdShell(args []string) {
	flags := newTrustedFlags("shell")
	flags.fs.Parse(args)
	flags.require("bwrap", "nsenter", "direnv", "bash", "nix", "coreutils")
	if *flags.network == sandbox.NetworkPasta {
		flags.require("pasta")
	}

	root := currentRootOrDie()
	if !project.Allowed(root) {
		log.Fatalf("%s/.envrc is blocked. Run `sandix allow` first.", root)
	}
	stateDir, unlock, err := lockedStateDir(root)
	if err != nil {
		log.Fatal(err)
	}
	st, err := ensureSandbox(stateDir, root, flags)
	if err != nil {
		unlock()
		log.Fatal(err)
	}
	if _, err := devenv.Refresh(st, flags.pinned()); err != nil {
		unlock()
		log.Fatal(err)
	}
	unlock()

	cwd, err := os.Getwd()
	if err != nil {
		log.Fatal(err)
	}
	argv := sandbox.EnterArgs(st, cwd, sandbox.EnvFilePath(st))
	argv = append(argv, st.BashPath, "--norc", "-i")
	if err := syscall.Exec(argv[0], argv, []string{}); err != nil {
		log.Fatalf("exec failed: %v", err)
	}
}

// cmdShim runs when a shim script is invoked: the kernel passes the script
// path as our first argument. Verify the live sandbox matches the recorded
// namespaces, then join it. Never fall back to running the tool on the
// host.
func cmdShim(args []string) {
	if len(args) < 1 {
		log.Fatalf("shim invoked without a script path")
	}
	stateDir, tool, err := shim.Resolve(args[0])
	if err != nil {
		log.Fatal(err)
	}
	st, err := state.Load(stateDir)
	if err != nil {
		log.Fatalf("%s: no sandbox state — cd into the project to restart it", tool)
	}
	if err := sandbox.VerifyAlive(st); err != nil {
		log.Fatalf("%s: %v — cd into the project to restart it", tool, err)
	}

	cwd, err := os.Getwd()
	if err != nil {
		cwd = st.Root
	}
	argv := sandbox.EnterArgs(st, cwd, sandbox.EnvFilePath(st))
	argv = append(argv, tool)
	argv = append(argv, args[1:]...)
	// Empty environment for nsenter: the devshell env is applied inside by
	// run-inside, and host env must not leak in.
	if err := syscall.Exec(argv[0], argv, []string{}); err != nil {
		log.Fatalf("exec failed: %v", err)
	}
}

// cmdRunInside executes inside the sandbox. It applies the devshell
// environment from the env file, restores the working directory (nsenter
// cannot chdir correctly across mount namespaces), resolves the tool via
// the devshell PATH, and execs it.
func cmdRunInside(args []string) {
	fs := flag.NewFlagSet("run-inside", flag.ExitOnError)
	chdir := fs.String("chdir", "", "working directory")
	fallback := fs.String("fallback-chdir", "/", "directory to use when --chdir does not exist here")
	envFile := fs.String("env-file", "", "JSON file with the environment to apply")
	fs.Parse(args)
	if fs.NArg() < 1 || *envFile == "" {
		log.Fatalf("usage: sandix run-inside --env-file FILE --chdir DIR -- TOOL [ARGS…]")
	}

	env, err := devenv.ReadEnvFile(*envFile)
	if err != nil {
		log.Fatalf("cannot read devshell environment: %v", err)
	}
	if err := os.Chdir(*chdir); err != nil {
		if err := os.Chdir(*fallback); err != nil {
			log.Fatalf("cannot chdir to %s or %s", *chdir, *fallback)
		}
	}

	tool := fs.Arg(0)
	toolPath, err := lookPath(tool, env["PATH"])
	if err != nil {
		log.Fatal(err)
	}
	argv := append([]string{tool}, fs.Args()[1:]...)
	if err := syscall.Exec(toolPath, argv, devenv.EnvList(env)); err != nil {
		log.Fatalf("exec %s failed: %v", toolPath, err)
	}
}

// lookPath resolves a command name against an explicit PATH value. Bare
// names only — a shim name can never contain a slash, and absolute paths
// must not bypass the devshell PATH.
func lookPath(tool, pathValue string) (string, error) {
	if strings.Contains(tool, "/") {
		if isExecutable(tool) {
			return tool, nil
		}
		return "", fmt.Errorf("%s: not executable", tool)
	}
	for _, dir := range strings.Split(pathValue, ":") {
		if dir == "" {
			continue
		}
		candidate := filepath.Join(dir, tool)
		if isExecutable(candidate) {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("%s: command not found in devshell PATH", tool)
}

func isExecutable(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && info.Mode()&0o111 != 0
}

// cmdHolder is the inert occupant of the sandbox: it exists so the sandbox
// namespaces have a stable join target. The "ready" line is the readiness
// handshake sandbox.Create waits for: it can only appear after exec, and
// exec only happens after bwrap finished building the mount tree — without
// it, the first nsenter can race into a half-built filesystem. It then
// blocks forever (a sleep loop, not `select {}`: an empty select trips
// Go's deadlock detector) and dies only by SIGKILL from `sandix down` or
// the pid namespace collapsing.
func cmdHolder() {
	fmt.Println("ready")
	for {
		time.Sleep(24 * time.Hour)
	}
}
