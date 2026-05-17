package devenv

import (
	"os"
	"path/filepath"
	"testing"
)

func testPinned(t *testing.T, base string) Pinned {
	t.Helper()
	for _, name := range []string{"direnv", "bash", "nix", "coreutils"} {
		if err := os.MkdirAll(filepath.Join(base, name, "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return Pinned{
		Direnv:    filepath.Join(base, "direnv"),
		Bash:      filepath.Join(base, "bash"),
		Nix:       filepath.Join(base, "nix"),
		Coreutils: filepath.Join(base, "coreutils"),
	}
}

func writeExecutable(t *testing.T, dir, name string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestExtractShimNames(t *testing.T) {
	base := t.TempDir()
	pinned := testPinned(t, base)

	store := filepath.Join(base, "store") + "/"
	oldPrefix := nixStorePrefix
	nixStorePrefix = store
	t.Cleanup(func() { nixStorePrefix = oldPrefix })

	toolDir := filepath.Join(base, "store", "aaa-tool", "bin")
	writeExecutable(t, toolDir, "tool")
	writeExecutable(t, toolDir, "helper.sh")
	writeExecutable(t, toolDir, "bad name") // space: rejected
	writeExecutable(t, toolDir, "sudo")     // denied
	if err := os.MkdirAll(filepath.Join(toolDir, "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}

	dupDir := filepath.Join(base, "store", "bbb-dup", "bin")
	writeExecutable(t, dupDir, "tool") // duplicate: first in PATH wins
	writeExecutable(t, dupDir, "other")

	projectBin := filepath.Join(base, "project", "bin")
	writeExecutable(t, projectBin, "evil") // non-store: ignored

	env := map[string]string{
		"PATH": toolDir + ":" + dupDir + ":" + projectBin + ":" + pinned.BasePATH(),
	}

	got := ExtractShimNames(env, pinned, nil)
	// Directory entries come back sorted; PATH order decides duplicates.
	want := []string{"helper.sh", "tool", "other"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}

	entries := StoreBinEntries(env, pinned)
	if len(entries) != 2 || entries[0] != toolDir || entries[1] != dupDir {
		t.Fatalf("StoreBinEntries wrong: %v", entries)
	}
}

func TestExtractShimNamesExempt(t *testing.T) {
	base := t.TempDir()
	pinned := testPinned(t, base)

	store := filepath.Join(base, "store") + "/"
	oldPrefix := nixStorePrefix
	nixStorePrefix = store
	t.Cleanup(func() { nixStorePrefix = oldPrefix })

	exemptDir := filepath.Join(base, "store", "aaa-coreutils", "bin")
	writeExecutable(t, exemptDir, "ls")
	laterDir := filepath.Join(base, "store", "bbb-tool", "bin")
	writeExecutable(t, laterDir, "ls") // must not shadow the exempted ls
	writeExecutable(t, laterDir, "tool")

	env := map[string]string{"PATH": exemptDir + ":" + laterDir + ":" + pinned.BasePATH()}
	got := ExtractShimNames(env, pinned, map[string]bool{exemptDir: true})
	if len(got) != 1 || got[0] != "tool" {
		t.Fatalf("exempt dir must claim its names without shims, got %v", got)
	}
}

func TestExtractShimNamesIgnoresBaseEntries(t *testing.T) {
	base := t.TempDir()
	pinned := testPinned(t, base)
	writeExecutable(t, filepath.Join(base, "direnv", "bin"), "direnv")

	env := map[string]string{"PATH": pinned.BasePATH()}
	if got := ExtractShimNames(env, pinned, nil); len(got) != 0 {
		t.Fatalf("pinned baseline entries must not produce shims, got %v", got)
	}
}

func TestApplyExportOutput(t *testing.T) {
	env := map[string]string{"KEEP": "1", "DROP": "1", "CHANGE": "old"}
	output := []byte(`{"DROP": null, "CHANGE": "new", "ADDED": "added"}`)
	if err := applyExportOutput(env, output); err != nil {
		t.Fatal(err)
	}
	if env["KEEP"] != "1" || env["CHANGE"] != "new" || env["ADDED"] != "added" {
		t.Fatalf("unexpected env: %v", env)
	}
	if _, ok := env["DROP"]; ok {
		t.Fatalf("DROP should be unset")
	}

	if err := applyExportOutput(env, []byte("  \n")); err != nil {
		t.Fatalf("empty output must be a no-op, got %v", err)
	}
	if err := applyExportOutput(env, []byte("not json")); err == nil {
		t.Fatal("invalid JSON must error")
	}
}
