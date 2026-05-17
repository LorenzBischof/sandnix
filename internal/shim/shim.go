// Package shim materializes the shim directory the hook puts on PATH.
//
// Each shim is a two-line shebang script:
//
//	#!/nix/store/…-sandix/bin/sandix shim
//
// The kernel invokes sandix with argv = [sandix, "shim", <script path>,
// <user args…>], so the shim subcommand can derive both the project (from
// the script's parent directory) and the tool name (the script's basename)
// without trusting any environment variable. The scripts live in the
// runtime state directory, which only trusted sandix processes write.
package shim

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/lorenzbischof/sandix/internal/state"
)

// Materialize syncs the shim directory to exactly the given names.
func Materialize(stateDir, sandixPath string, names []string) error {
	dir := state.ShimDir(stateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	want := make(map[string]bool, len(names))
	for _, name := range names {
		want[name] = true
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !want[entry.Name()] {
			if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil {
				return err
			}
		}
	}

	content := fmt.Sprintf("#!%s shim\n", sandixPath)
	if len(content) > 127 {
		// Linux truncates shebang lines beyond 127 bytes, which would
		// corrupt the interpreter path. Refuse loudly instead.
		return fmt.Errorf("sandix path too long for a shebang line: %s", sandixPath)
	}
	for _, name := range names {
		path := filepath.Join(dir, name)
		existing, err := os.ReadFile(path)
		if err == nil && string(existing) == content {
			continue
		}
		if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
			return err
		}
	}
	return nil
}

// Resolve validates a script path passed by the kernel and returns the
// state directory and tool name it denotes. The script must really live in
// a sandix runtime state directory: shims are only ever created there, and
// anything else means someone crafted a file pointing its shebang at us.
func Resolve(scriptPath string) (stateDir, tool string, err error) {
	abs, err := filepath.Abs(scriptPath)
	if err != nil {
		return "", "", err
	}
	dir := filepath.Dir(abs)          // …/sandix/<hash>/bin
	stateDir = filepath.Dir(dir)      // …/sandix/<hash>
	base := filepath.Dir(stateDir)    // …/sandix
	runtime := os.Getenv("XDG_RUNTIME_DIR")
	if runtime == "" || filepath.Base(dir) != "bin" || base != filepath.Join(runtime, "sandix") {
		return "", "", fmt.Errorf("%s is not a sandix shim", scriptPath)
	}
	return stateDir, filepath.Base(abs), nil
}
