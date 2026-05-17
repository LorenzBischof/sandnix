// Package devenv maintains the devshell environment of a project sandbox.
//
// The environment is produced by running unmodified `direnv export json`
// INSIDE the sandbox, applying its output onto the previous environment
// (playing the role direnv normally expects the interactive shell to play),
// and persisting the result. Everything in that environment is hostile
// project data: it is fed back only into sandboxed processes, never into
// the interactive shell. The one thing the trusted side extracts from it is
// the list of command names to shim, validated by ExtractShimNames.
package devenv

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/lorenzbischof/sandix/internal/sandbox"
	"github.com/lorenzbischof/sandix/internal/state"
)

// nixStorePrefix is a var only so tests can point it at a temp directory.
var nixStorePrefix = "/nix/store/"

// Pinned carries the store paths available to direnv inside the sandbox.
type Pinned struct {
	Direnv    string
	Bash      string
	Nix       string
	Coreutils string
}

// BasePATH is the PATH direnv and .envrc evaluation start from inside the
// sandbox. It contains only pinned store paths, so any entry the final
// environment has beyond these was added by the project.
func (p Pinned) BasePATH() string {
	return strings.Join([]string{
		filepath.Join(p.Direnv, "bin"),
		filepath.Join(p.Bash, "bin"),
		filepath.Join(p.Nix, "bin"),
		filepath.Join(p.Coreutils, "bin"),
	}, ":")
}

func envFilePath(s *state.State) string {
	return sandbox.EnvFileHostPath(s)
}

// baseEnv is the environment the first direnv run sees. Terminal and locale
// values are inherited from the host — direnv never sets them — everything
// else is pinned.
func baseEnv(s *state.State, pinned Pinned) map[string]string {
	env := map[string]string{
		"HOME": os.Getenv("HOME"),
		"PATH": pinned.BasePATH(),
	}
	for _, key := range []string{"TERM", "LANG", "LC_ALL", "USER", "NIX_REMOTE", "NIX_SSL_CERT_FILE", "SSL_CERT_FILE"} {
		if value := os.Getenv(key); value != "" {
			env[key] = value
		}
	}
	return env
}

// Load reads the persisted environment, falling back to the base
// environment. The file lives in the sandbox home and is project-writable,
// which is fine: its only consumers run inside the sandbox, and the shim
// name extraction validates what it uses.
func Load(s *state.State, pinned Pinned) map[string]string {
	content, err := os.ReadFile(envFilePath(s))
	if err != nil {
		return baseEnv(s, pinned)
	}
	var env map[string]string
	if err := json.Unmarshal(content, &env); err != nil {
		return baseEnv(s, pinned)
	}
	// Never let a corrupted file drop the pinned baseline entirely.
	if env["PATH"] == "" || env["HOME"] == "" {
		return baseEnv(s, pinned)
	}
	return env
}

func save(s *state.State, env map[string]string) error {
	content, err := json.Marshal(env)
	if err != nil {
		return err
	}
	path := envFilePath(s)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, content, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Refresh runs `direnv export json` inside the sandbox with the current
// environment and applies the reported changes. direnv's own watch logic
// makes this cheap when nothing changed. Returns the updated environment.
//
// The environment is applied by run-inside from the env file, so the
// persisted state must exist before the run; nsenter itself gets a clean
// environment (see sandbox.EnterArgs for why that is load-bearing).
func Refresh(s *state.State, pinned Pinned) (map[string]string, error) {
	env := Load(s, pinned)
	if err := save(s, env); err != nil {
		return nil, err
	}

	args := sandbox.EnterArgs(s, s.Root, sandbox.EnvFilePath(s))
	args = append(args, filepath.Join(pinned.Direnv, "bin", "direnv"), "export", "json")
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = []string{}
	cmd.Stderr = os.Stderr
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("direnv export failed inside sandbox: %w", err)
	}

	if err := applyExportOutput(env, output); err != nil {
		return nil, err
	}
	if err := save(s, env); err != nil {
		return nil, err
	}
	return env, nil
}

// applyExportOutput applies `direnv export json` output onto env in place.
// direnv reports only changes: a null value means unset. Empty output means
// nothing changed.
func applyExportOutput(env map[string]string, output []byte) error {
	output = []byte(strings.TrimSpace(string(output)))
	if len(output) == 0 {
		return nil
	}
	var changes map[string]*string
	if err := json.Unmarshal(output, &changes); err != nil {
		return fmt.Errorf("direnv export returned invalid JSON: %w", err)
	}
	for key, value := range changes {
		if value == nil {
			delete(env, key)
		} else {
			env[key] = *value
		}
	}
	return nil
}

// shimName matches names safe to create as PATH entries. Conservative on
// purpose: these become files in a trusted directory.
var shimName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)

// Names that must never be shimmed: shadowing them invites credential
// phishing from inside the sandbox, and no devshell legitimately provides
// them.
var deniedShims = map[string]bool{
	"sudo": true, "doas": true, "su": true, "sandix": true,
}

// StoreBinEntries returns the Nix store PATH entries the project's
// environment adds, in PATH order. Non-store entries are ignored: a store
// path is at least immutable and content-addressed, while a
// project-writable directory could change between listing and execution.
func StoreBinEntries(env map[string]string, pinned Pinned) []string {
	base := map[string]bool{}
	for _, entry := range strings.Split(pinned.BasePATH(), ":") {
		base[entry] = true
	}
	var entries []string
	for _, entry := range strings.Split(env["PATH"], ":") {
		if entry == "" || base[entry] {
			continue
		}
		if !strings.HasPrefix(entry, nixStorePrefix) {
			continue
		}
		if filepath.Clean(entry) != entry {
			continue
		}
		entries = append(entries, entry)
	}
	return entries
}

// ExtractShimNames returns the command names to shim, in PATH order. The
// names themselves are hostile and are validated strictly. Entries in
// exempt get no shims — they go on the interactive PATH directly — but
// they still claim their names, so a later entry cannot shadow an
// exempted tool through the shim directory (which sits first on PATH).
func ExtractShimNames(env map[string]string, pinned Pinned, exempt map[string]bool) []string {
	seen := map[string]bool{}
	var names []string
	for _, entry := range StoreBinEntries(env, pinned) {
		files, err := os.ReadDir(entry)
		if err != nil {
			continue
		}
		for _, file := range files {
			name := file.Name()
			if seen[name] {
				continue
			}
			if exempt[entry] {
				seen[name] = true
				continue
			}
			if deniedShims[name] || !shimName.MatchString(name) {
				continue
			}
			if file.IsDir() {
				continue
			}
			seen[name] = true
			names = append(names, name)
		}
	}
	return names
}

func envList(env map[string]string) []string {
	keys := make([]string, 0, len(env))
	for key := range env {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	items := make([]string, 0, len(env))
	for _, key := range keys {
		items = append(items, key+"="+env[key])
	}
	return items
}

// EnvList exposes the sorted KEY=VALUE form for handing to exec.
func EnvList(env map[string]string) []string {
	return envList(env)
}

// ReadEnvFile parses an environment file. Used by run-inside, where the
// file's hostile content only ever shapes sandboxed processes.
func ReadEnvFile(path string) (map[string]string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var env map[string]string
	if err := json.Unmarshal(content, &env); err != nil {
		return nil, err
	}
	return env, nil
}
