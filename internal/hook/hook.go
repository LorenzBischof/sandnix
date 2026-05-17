// Package hook emits the shell integration and the per-prompt export
// output.
//
// Everything this package prints for `eval` in the interactive shell is
// constructed from trusted values only: the sandix wrapper path, the
// runtime state directory, signature-verified exempt store paths, and the
// shell's own current PATH. Project data (the devshell environment) never
// appears in the output — that is the core trust boundary of the design.
package hook

import (
	"fmt"
	"path/filepath"
	"strings"
)

// Script returns the hook for a shell. It re-runs `sandix export` before
// every prompt, exactly like direnv's own hook. exportFlags (network mode,
// trusted package configuration) are embedded so module-level settings
// reach every export call.
func Script(shell, sandixPath string, exportFlags []string) (string, error) {
	parts := []string{Quote(sandixPath), "export"}
	for _, flag := range exportFlags {
		parts = append(parts, Quote(flag))
	}
	parts = append(parts, shell)
	export := strings.Join(parts, " ")
	switch shell {
	case "zsh":
		return fmt.Sprintf(`_sandix_hook() {
  eval "$(%s)"
}
typeset -ag precmd_functions
if (( ! ${precmd_functions[(I)_sandix_hook]} )); then
  precmd_functions=(_sandix_hook $precmd_functions)
fi
`, export), nil
	case "bash":
		return fmt.Sprintf(`_sandix_hook() {
  eval "$(%s)"
}
if [[ ";${PROMPT_COMMAND[*]:-};" != *";_sandix_hook;"* ]]; then
  if [[ "$(declare -p PROMPT_COMMAND 2>/dev/null)" == "declare -a"* ]]; then
    PROMPT_COMMAND=(_sandix_hook "${PROMPT_COMMAND[@]}")
  else
    PROMPT_COMMAND="_sandix_hook${PROMPT_COMMAND:+;$PROMPT_COMMAND}"
  fi
fi
`, export), nil
	}
	return "", fmt.Errorf("unsupported shell %q (zsh and bash are supported)", shell)
}

// Params carries the current shell state (read from the environment) and
// the desired state for ExportOutput.
type Params struct {
	CurrentPath   string // $PATH
	CurrentRoot   string // $SANDIX_ROOT
	CurrentExempt string // $SANDIX_EXEMPT, colon-separated
	ShimDir       string // empty when no project is active
	Exempt        []string
	Root          string
	RuntimeBase   string
}

// ExportOutput computes the shell code that moves the interactive shell
// from its current state to the desired one. Output is empty when nothing
// changes, so the common case (same project, same PATH) evals nothing.
// SANDIX_EXEMPT records exactly which raw store entries sandix added, so
// unloading can remove them without touching identical-looking entries the
// user put on PATH themselves.
func ExportOutput(p Params) string {
	newPath := RewritePath(p)
	newExempt := strings.Join(p.Exempt, ":")

	var out strings.Builder
	if newPath != p.CurrentPath {
		fmt.Fprintf(&out, "export PATH=%s\n", Quote(newPath))
	}
	switch {
	case newExempt == "" && p.CurrentExempt != "":
		out.WriteString("unset SANDIX_EXEMPT\n")
	case newExempt != "" && newExempt != p.CurrentExempt:
		fmt.Fprintf(&out, "export SANDIX_EXEMPT=%s\n", Quote(newExempt))
	}
	switch {
	case p.Root == "" && p.CurrentRoot != "":
		out.WriteString("unset SANDIX_ROOT\n")
	case p.Root != "" && p.CurrentRoot != p.Root:
		fmt.Fprintf(&out, "export SANDIX_ROOT=%s\n", Quote(p.Root))
	}
	return out.String()
}

// RewritePath removes every sandix-added entry from a PATH — shim
// directories under RuntimeBase and the raw exempt entries recorded in
// CurrentExempt — then prepends the shim dir and the new exempt entries.
// Everything else is the user's own PATH and is preserved byte for byte.
func RewritePath(p Params) string {
	drop := map[string]bool{}
	for _, entry := range strings.Split(p.CurrentExempt, ":") {
		if entry != "" {
			drop[entry] = true
		}
	}
	for _, entry := range p.Exempt {
		drop[entry] = true
	}

	prefix := p.RuntimeBase + string(filepath.Separator)
	entries := strings.Split(p.CurrentPath, ":")
	kept := make([]string, 0, len(entries)+1+len(p.Exempt))
	if p.ShimDir != "" {
		kept = append(kept, p.ShimDir)
	}
	kept = append(kept, p.Exempt...)
	for _, entry := range entries {
		if strings.HasPrefix(entry, prefix) || entry == p.ShimDir || drop[entry] {
			continue
		}
		kept = append(kept, entry)
	}
	return strings.Join(kept, ":")
}

// Quote single-quotes a value for POSIX shells.
func Quote(value string) string {
	if value == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(value, "'", `'"'"'`) + "'"
}
