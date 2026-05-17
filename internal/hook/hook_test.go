package hook

import (
	"strings"
	"testing"
)

const runtimeBase = "/run/user/1000/sandix"

func rewrite(current, shimDir string, exempt []string, currentExempt string) string {
	return RewritePath(Params{
		CurrentPath:   current,
		CurrentExempt: currentExempt,
		ShimDir:       shimDir,
		Exempt:        exempt,
		RuntimeBase:   runtimeBase,
	})
}

func TestRewritePath(t *testing.T) {
	shimA := runtimeBase + "/aaa/bin"
	shimB := runtimeBase + "/bbb/bin"

	cases := []struct {
		name, current, shimDir, want string
	}{
		{"load", "/usr/bin:/bin", shimA, shimA + ":/usr/bin:/bin"},
		{"already loaded", shimA + ":/usr/bin", shimA, shimA + ":/usr/bin"},
		{"switch project", shimA + ":/usr/bin", shimB, shimB + ":/usr/bin"},
		{"unload", shimA + ":/usr/bin:/bin", "", "/usr/bin:/bin"},
		{"nothing active", "/usr/bin:/bin", "", "/usr/bin:/bin"},
		{"preserves user entries verbatim", "/opt/weird dir/bin:/bin", shimA, shimA + ":/opt/weird dir/bin:/bin"},
		{"drops stale shims from other projects", shimB + ":" + shimA + ":/bin", shimA, shimA + ":/bin"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := rewrite(c.current, c.shimDir, nil, "")
			if got != c.want {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestRewritePathExempt(t *testing.T) {
	shim := runtimeBase + "/aaa/bin"
	coreutils := "/nix/store/abc-coreutils-9.11/bin"

	// Load with an exemption: shim dir first, then the raw entry.
	got := rewrite("/bin", shim, []string{coreutils}, "")
	if got != shim+":"+coreutils+":/bin" {
		t.Fatalf("load with exemption wrong: %q", got)
	}

	// Steady state: previously added exempt entry is dropped and
	// re-prepended, not duplicated.
	current := shim + ":" + coreutils + ":/bin"
	got = rewrite(current, shim, []string{coreutils}, coreutils)
	if got != current {
		t.Fatalf("steady state with exemption changed PATH: %q", got)
	}

	// Unload removes exactly the recorded exempt entry.
	got = rewrite(current, "", nil, coreutils)
	if got != "/bin" {
		t.Fatalf("unload with exemption wrong: %q", got)
	}

	// A user's own identical-looking entry not recorded in SANDIX_EXEMPT
	// survives unload.
	got = rewrite(coreutils+":/bin", "", nil, "")
	if got != coreutils+":/bin" {
		t.Fatalf("user-owned store entry was dropped: %q", got)
	}
}

func TestRewritePathDoesNotTouchSimilarPrefixes(t *testing.T) {
	// An entry that merely starts with the runtimeBase string but is not
	// under it must survive.
	entry := runtimeBase + "-lookalike/bin"
	got := rewrite(entry, "", nil, "")
	if got != entry {
		t.Fatalf("lookalike entry was dropped: %q", got)
	}
}

func TestExportOutput(t *testing.T) {
	shim := runtimeBase + "/aaa/bin"
	base := Params{RuntimeBase: runtimeBase}

	empty := base
	empty.CurrentPath = "/bin"
	if out := ExportOutput(empty); out != "" {
		t.Fatalf("no project and clean PATH must emit nothing, got %q", out)
	}

	load := base
	load.CurrentPath = "/bin"
	load.ShimDir = shim
	load.Root = "/proj"
	load.Exempt = []string{"/nix/store/abc-coreutils-9.11/bin"}
	out := ExportOutput(load)
	if !strings.Contains(out, "export PATH='"+shim+":/nix/store/abc-coreutils-9.11/bin:/bin'") {
		t.Fatalf("missing PATH export: %q", out)
	}
	if !strings.Contains(out, "export SANDIX_ROOT='/proj'") {
		t.Fatalf("missing SANDIX_ROOT export: %q", out)
	}
	if !strings.Contains(out, "export SANDIX_EXEMPT='/nix/store/abc-coreutils-9.11/bin'") {
		t.Fatalf("missing SANDIX_EXEMPT export: %q", out)
	}

	steady := load
	steady.CurrentPath = shim + ":/nix/store/abc-coreutils-9.11/bin:/bin"
	steady.CurrentRoot = "/proj"
	steady.CurrentExempt = "/nix/store/abc-coreutils-9.11/bin"
	if out := ExportOutput(steady); out != "" {
		t.Fatalf("steady state must emit nothing, got %q", out)
	}

	unload := base
	unload.CurrentPath = shim + ":/nix/store/abc-coreutils-9.11/bin:/bin"
	unload.CurrentRoot = "/proj"
	unload.CurrentExempt = "/nix/store/abc-coreutils-9.11/bin"
	out = ExportOutput(unload)
	if !strings.Contains(out, "export PATH='/bin'") || !strings.Contains(out, "unset SANDIX_ROOT") ||
		!strings.Contains(out, "unset SANDIX_EXEMPT") {
		t.Fatalf("unload output wrong: %q", out)
	}
}

func TestQuote(t *testing.T) {
	cases := map[string]string{
		"":            "''",
		"plain":       "'plain'",
		"with space":  "'with space'",
		"it's":        `'it'"'"'s'`,
		"$(rm -rf ~)": "'$(rm -rf ~)'",
	}
	for in, want := range cases {
		if got := Quote(in); got != want {
			t.Fatalf("Quote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestScript(t *testing.T) {
	flags := []string{"--network", "pasta", "--trusted-package-names", "coreutils,gnugrep"}
	for _, shell := range []string{"zsh", "bash"} {
		script, err := Script(shell, "/nix/store/x-sandix/bin/sandix", flags)
		if err != nil {
			t.Fatal(err)
		}
		want := "'/nix/store/x-sandix/bin/sandix' export '--network' 'pasta' '--trusted-package-names' 'coreutils,gnugrep' " + shell
		if !strings.Contains(script, want) {
			t.Fatalf("%s hook must embed the export flags: %s", shell, script)
		}
	}
	if _, err := Script("fish", "/x", nil); err == nil {
		t.Fatal("unsupported shell must error")
	}
}
