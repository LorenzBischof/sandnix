package project

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFindRoot(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "code", "proj")
	sub := filepath.Join(proj, "a", "b")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, ".envrc"), []byte("export X=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, dir := range []string{proj, sub} {
		root, err := FindRoot(dir, home)
		if err != nil || root != proj {
			t.Fatalf("FindRoot(%q) = %q, %v; want %q", dir, root, err, proj)
		}
	}

	// No .envrc anywhere below home: no project.
	root, err := FindRoot(filepath.Join(home, "code"), home)
	if err != nil || root != "" {
		t.Fatalf("expected no root, got %q, %v", root, err)
	}

	// A .envrc in $HOME itself must not make home a project root.
	if err := os.WriteFile(filepath.Join(home, ".envrc"), []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err = FindRoot(filepath.Join(home, "code"), home)
	if err != nil || root != "" {
		t.Fatalf("home must never be a project root, got %q, %v", root, err)
	}
}

func TestAllowDeny(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	envrc := filepath.Join(proj, ".envrc")
	if err := os.WriteFile(envrc, []byte("export X=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if Allowed(proj) {
		t.Fatal("fresh project must not be allowed")
	}
	if err := Allow(proj); err != nil {
		t.Fatal(err)
	}
	if !Allowed(proj) {
		t.Fatal("allowed project must be allowed")
	}

	// Changing .envrc revokes the approval.
	if err := os.WriteFile(envrc, []byte("export X=2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if Allowed(proj) {
		t.Fatal("changed .envrc must revoke approval")
	}

	if err := Allow(proj); err != nil {
		t.Fatal(err)
	}
	if err := Deny(proj); err != nil {
		t.Fatal(err)
	}
	if Allowed(proj) {
		t.Fatal("denied project must not be allowed")
	}
	// Deny of an unknown project is not an error.
	if err := Deny(filepath.Join(home, "nonexistent")); err != nil {
		t.Fatal(err)
	}
}
