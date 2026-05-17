package shim

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/lorenzbischof/sandix/internal/state"
)

func TestMaterializeSyncs(t *testing.T) {
	stateDir := t.TempDir()
	sandix := "/nix/store/x-sandix/bin/sandix"

	if err := Materialize(stateDir, sandix, []string{"tool", "other"}); err != nil {
		t.Fatal(err)
	}
	dir := state.ShimDir(stateDir)
	content, err := os.ReadFile(filepath.Join(dir, "tool"))
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "#!"+sandix+" shim\n" {
		t.Fatalf("wrong shim content: %q", content)
	}
	info, err := os.Stat(filepath.Join(dir, "tool"))
	if err != nil || info.Mode()&0o111 == 0 {
		t.Fatalf("shim must be executable: %v %v", info, err)
	}

	// Second sync removes stale entries.
	if err := Materialize(stateDir, sandix, []string{"tool"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "other")); !os.IsNotExist(err) {
		t.Fatalf("stale shim survived: %v", err)
	}
}

func TestMaterializeRejectsOverlongShebang(t *testing.T) {
	long := "/nix/store/" + string(make([]byte, 200)) + "/bin/sandix"
	if err := Materialize(t.TempDir(), long, []string{"tool"}); err == nil {
		t.Fatal("overlong shebang must be rejected")
	}
}

func TestResolve(t *testing.T) {
	runtime := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", runtime)

	good := filepath.Join(runtime, "sandix", "abc123", "bin", "tool")
	stateDir, tool, err := Resolve(good)
	if err != nil {
		t.Fatal(err)
	}
	if tool != "tool" || stateDir != filepath.Join(runtime, "sandix", "abc123") {
		t.Fatalf("got %q %q", stateDir, tool)
	}

	for _, bad := range []string{
		"/etc/passwd",
		filepath.Join(runtime, "elsewhere", "abc", "bin", "tool"),
		filepath.Join(runtime, "sandix", "abc123", "notbin", "tool"),
		filepath.Join(runtime, "sandix", "abc123", "bin", "sub", "tool"),
	} {
		if _, _, err := Resolve(bad); err == nil {
			t.Fatalf("Resolve(%q) must fail", bad)
		}
	}
}
