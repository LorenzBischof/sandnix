package state

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSaveLoadRoundtrip(t *testing.T) {
	dir := t.TempDir()
	s := &State{
		Root:         "/proj",
		HolderPid:    12345,
		Network:      "pasta",
		NamespaceIDs: map[string]uint64{"user": 1, "mnt": 2},
		NsenterPath:  "/x/nsenter",
		SandixPath:   "/x/sandix",
		BashPath:     "/x/bash",
		HomeDir:      "/data/home",
	}
	if err := s.Save(dir); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Root != s.Root || loaded.HolderPid != s.HolderPid || loaded.NsenterPath != s.NsenterPath {
		t.Fatalf("roundtrip mismatch: %+v", loaded)
	}
}

func TestAliveRejectsMismatchedNamespaces(t *testing.T) {
	// Our own pid exists, but recorded namespace ids that do not match the
	// live ones must read as dead: that is the pid-reuse defense.
	ids, err := NamespaceIDsOf(os.Getpid())
	if err != nil {
		t.Skipf("cannot stat own namespaces: %v", err)
	}
	s := &State{HolderPid: os.Getpid(), NamespaceIDs: ids}
	if !s.Alive() {
		t.Fatal("matching namespaces must be alive")
	}

	forged := make(map[string]uint64, len(ids))
	for kind, id := range ids {
		forged[kind] = id + 1
	}
	s.NamespaceIDs = forged
	if s.Alive() {
		t.Fatal("mismatched namespace ids must read as dead")
	}

	s.NamespaceIDs = map[string]uint64{"user": ids["user"]}
	if s.Alive() {
		t.Fatal("missing namespace kinds must read as dead")
	}

	s = &State{HolderPid: 0, NamespaceIDs: ids}
	if s.Alive() {
		t.Fatal("pid 0 must read as dead")
	}
}

func TestDirCreatesPrivateDir(t *testing.T) {
	runtime := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", runtime)
	dir, err := Dir("abc")
	if err != nil {
		t.Fatal(err)
	}
	if dir != filepath.Join(runtime, "sandix", "abc") {
		t.Fatalf("unexpected dir %q", dir)
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("state dir must be 0700: %v %v", info.Mode(), err)
	}
}
