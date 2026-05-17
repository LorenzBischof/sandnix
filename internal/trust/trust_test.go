package trust

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestPackageNameFromStorePath(t *testing.T) {
	hash := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cases := map[string]string{
		"/nix/store/" + hash + "-coreutils-9.11":  "coreutils",
		"/nix/store/" + hash + "-coreutils-9.99":  "coreutils",
		"/nix/store/" + hash + "-gnugrep-3.12":    "gnugrep",
		"/nix/store/" + hash + "-python3-3.13.2":  "python3",
		"/nix/store/" + hash + "-no-version-pkg":  "no-version-pkg",
		"/nix/store/short-name-1.0":               "short-name", // no hash prefix
	}
	for in, want := range cases {
		if got := packageNameFromStorePath(in); got != want {
			t.Fatalf("packageNameFromStorePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStorePathForBinDir(t *testing.T) {
	good := "/nix/store/aaa-coreutils-9.11/bin"
	storePath, ok := storePathForBinDir(good)
	if !ok || storePath != "/nix/store/aaa-coreutils-9.11" {
		t.Fatalf("got %q %v", storePath, ok)
	}
	for _, bad := range []string{
		"/nix/store/aaa-x-1.0",             // not a bin dir
		"/nix/store/aaa-x-1.0/libexec",     // wrong subdir
		"/nix/store/aaa-x-1.0/sub/bin",     // nested
		"/usr/local/bin",                   // not in the store
		"/nix/store/aaa-x/bin/../else/bin", // sneaky but cleans to nested
	} {
		if _, ok := storePathForBinDir(bad); ok {
			t.Fatalf("storePathForBinDir(%q) must fail", bad)
		}
	}
}

func TestEvaluateAndVerify(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", filepath.Join(base, "cache"))

	store := filepath.Join(base, "store") + "/"
	oldPrefix := nixStorePrefix
	nixStorePrefix = store
	t.Cleanup(func() { nixStorePrefix = oldPrefix })

	mkbin := func(pkg string) string {
		dir := filepath.Join(base, "store", pkg, "bin")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	coreutils := mkbin("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-coreutils-9.11")
	custom := mkbin("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-coreutils-9.99")
	flaky := mkbin("dddddddddddddddddddddddddddddddd-coreutils-9.12")
	tool := mkbin("cccccccccccccccccccccccccccccccc-tool-1.0")

	verdicts := map[string]verdict{
		filepath.Dir(coreutils): verdictSigned,
		filepath.Dir(custom):    verdictUnsigned,
		filepath.Dir(flaky):     verdictTransient,
	}
	calls := 0
	oldVerify := verifySignature
	verifySignature = func(ctx context.Context, cfg Config, storePath string) (verdict, error) {
		calls++
		return verdicts[storePath], fmt.Errorf("stub")
	}
	t.Cleanup(func() { verifySignature = oldVerify })

	cfg := Config{Names: []string{"coreutils"}, PublicKey: "k", NixPath: "/nix-bin"}
	entries := []string{coreutils, custom, flaky, tool}

	// Evaluate is purely local: before any verification, allowlist matches
	// are unverified, non-matches are ignored, and nothing is executed.
	exempt, unsigned, unverified := Evaluate(entries, cfg)
	if len(exempt) != 0 || len(unsigned) != 0 {
		t.Fatalf("no verdicts may exist before verification, got %v %v", exempt, unsigned)
	}
	if len(unverified) != 3 {
		t.Fatalf("unverified wrong: %v", unverified)
	}
	if calls != 0 {
		t.Fatalf("Evaluate must not verify, got %d calls", calls)
	}

	// Verify caches both definitive verdicts; the transient failure is
	// not recorded.
	Verify(unverified, cfg)
	if calls != 3 {
		t.Fatalf("expected 3 verification calls, got %d", calls)
	}

	exempt, unsigned, unverified = Evaluate(entries, cfg)
	if len(exempt) != 1 || exempt[0] != coreutils {
		t.Fatalf("signed entry must be exempt, got %v", exempt)
	}
	if len(unsigned) != 1 || unsigned[0] != custom {
		t.Fatalf("unsigned verdict must be cached, got %v", unsigned)
	}
	if len(unverified) != 1 || unverified[0] != flaky {
		t.Fatalf("transient failure must stay unverified, got %v", unverified)
	}

	// A second Verify skips both cached verdicts and retries only the
	// transient failure.
	calls = 0
	Verify([]string{coreutils, custom, flaky}, cfg)
	if calls != 1 {
		t.Fatalf("definitive verdicts must be cached, transients retried: %d calls", calls)
	}

	// Once the transient condition clears, the entry converges.
	verdicts[filepath.Dir(flaky)] = verdictSigned
	Verify([]string{flaky}, cfg)
	exempt, _, unverified = Evaluate(entries, cfg)
	if len(exempt) != 2 || len(unverified) != 0 {
		t.Fatalf("cleared transient must converge, got %v %v", exempt, unverified)
	}

	// A different key must not reuse any cached verdict.
	other := cfg
	other.PublicKey = "other-key"
	if exempt, _, _ := Evaluate([]string{coreutils}, other); len(exempt) != 0 {
		t.Fatalf("changed config must not reuse cached trust, got %v", exempt)
	}

	// No allowlist: inert.
	exempt, unsigned, unverified = Evaluate(entries, Config{})
	if exempt != nil || unsigned != nil || unverified != nil {
		t.Fatalf("empty allowlist must be inert, got %v %v %v", exempt, unsigned, unverified)
	}
}
