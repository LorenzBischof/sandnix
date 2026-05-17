// Package trust decides which devshell PATH entries may stay on the
// interactive PATH unsandboxed.
//
// The rule is deliberately narrow: an entry is exempt only when BOTH hold —
// its package name is on the user's allowlist AND the concrete store path
// verifies against the configured binary cache's signing key. Either check
// alone is exploitable: a project can name a hostile derivation
// "coreutils-9.99", and an allowlist without provenance would wave it
// through; a signature without the allowlist would exempt interpreters and
// build tools whose *inputs* are project-controlled. Provenance
// authenticates the binary; only the curated list bounds what a genuine
// binary can be asked to do.
package trust

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const DefaultPublicKey = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY="

// nixStorePrefix is a var only so tests can point it at a temp directory.
var nixStorePrefix = "/nix/store/"

type Config struct {
	// Names of packages allowed to stay unsandboxed. Must contain only
	// tools that never execute their inputs (coreutils-class); the module
	// documents this contract.
	Names     []string
	PublicKey string
	NixPath   string
}

// Hash identifies a configuration, so cached verifications are invalidated
// when the allowlist or key change.
func (c Config) Hash() string {
	h := sha256.New()
	for _, part := range append([]string{c.PublicKey}, c.Names...) {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:24]
}

func (c Config) nameSet() map[string]bool {
	names := make(map[string]bool, len(c.Names))
	for _, name := range c.Names {
		name = strings.TrimSpace(name)
		if name != "" {
			names[name] = true
		}
	}
	return names
}

// Evaluate splits candidate bin-dir entries (in devshell PATH order) by
// their cached verdict: exempt (signed), unsigned (definitively lacking a
// valid signature — custom derivations the devshell built), and unverified
// (no verdict yet). It only reads the cache; running (time-bounded)
// verifications for the unverified entries is the caller's decision via
// Verify.
func Evaluate(entries []string, cfg Config) (exempt, unsigned, unverified []string) {
	names := cfg.nameSet()
	if len(names) == 0 {
		return nil, nil, nil
	}
	cache := loadVerifiedCache()

	for _, entry := range entries {
		storePath, ok := storePathForBinDir(entry)
		if !ok {
			continue
		}
		if !names[packageNameFromStorePath(storePath)] {
			continue
		}
		verdict, known := cache.lookup(cfg, storePath)
		switch {
		case known && verdict:
			exempt = append(exempt, entry)
		case known:
			unsigned = append(unsigned, entry)
		default:
			unverified = append(unverified, entry)
		}
	}
	return exempt, unsigned, unverified
}

// verifyBudget bounds how long one prompt may spend on signature
// verification in total. The check is local (nix database + ed25519), so
// it normally finishes in milliseconds — but it goes through the nix
// daemon, and a daemon busy with a build or holding the GC lock must not
// hang the prompt. Entries not verified within the budget stay sandboxed
// and are retried later.
const verifyBudget = 5 * time.Second

// Verify runs signature verification for bin-dir entries and records both
// definitive verdicts: signed (exempt from now on) and unsigned (a custom
// derivation — sandboxed from now on, no re-checking). Transient failures
// — the time budget expiring, a busy or broken daemon — record nothing, so
// they can only delay a verdict, never wedge one. Runs synchronously in
// the prompt hook, bounded by verifyBudget.
func Verify(entries []string, cfg Config) {
	cache := loadVerifiedCache()
	defer cache.save()

	ctx, cancel := context.WithTimeout(context.Background(), verifyBudget)
	defer cancel()

	for _, entry := range entries {
		if ctx.Err() != nil {
			fmt.Fprintf(os.Stderr, "sandix: signature verification ran out of time; %s stays sandboxed for now\n", entry)
			continue
		}
		storePath, ok := storePathForBinDir(entry)
		if !ok {
			continue
		}
		if _, known := cache.lookup(cfg, storePath); known {
			continue
		}
		switch result, err := verifySignature(ctx, cfg, storePath); result {
		case verdictSigned:
			cache.mark(cfg, storePath, true)
		case verdictUnsigned:
			fmt.Fprintf(os.Stderr, "sandix: %s has no trusted signature and stays sandboxed\n", entry)
			cache.mark(cfg, storePath, false)
		default:
			fmt.Fprintf(os.Stderr, "sandix: could not verify %s, stays sandboxed for now: %v\n", entry, err)
		}
	}
}

// verdict is the outcome of one signature verification.
type verdict int

const (
	// verdictTransient covers everything that might succeed on a retry:
	// the time budget expiring, a busy daemon, an exec failure.
	verdictTransient verdict = iota
	verdictSigned
	verdictUnsigned
)

// verifySignature checks the store path's signature against the pinned
// public key — entirely locally. When the daemon substitutes a path from a
// binary cache it records the cache's signature in the local Nix database;
// nix store verify (without --store) re-checks that ed25519 signature
// against the keys we pass, so no network is involved and a hostile
// devshell cannot help itself: a signature covers path, NAR hash, and
// references, so one cannot be forged for — or transplanted onto — a
// project-built path.
//
// The exit status is a bitmask: bit 4 means untrusted (no valid
// signature), bit 2 means corrupted. Both are definitive properties of the
// path, distinguishable from transient errors (exit 1, timeouts).
var verifySignature = func(ctx context.Context, cfg Config, storePath string) (verdict, error) {
	cmd := exec.CommandContext(ctx, cfg.NixPath,
		"store", "verify",
		"--extra-experimental-features", "nix-command",
		"--no-contents",
		"--sigs-needed", "1",
		"--option", "trusted-public-keys", cfg.PublicKey,
		storePath,
	)
	cmd.Stderr = os.Stderr
	err := cmd.Run()
	if err == nil {
		return verdictSigned, nil
	}
	if ctx.Err() != nil {
		return verdictTransient, ctx.Err()
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode()&(2|4) != 0 {
		return verdictUnsigned, err
	}
	return verdictTransient, err
}

func storePathForBinDir(binDir string) (string, bool) {
	cleaned := filepath.Clean(binDir)
	if filepath.Base(cleaned) != "bin" {
		return "", false
	}
	storePath := filepath.Dir(cleaned)
	if !strings.HasPrefix(storePath, nixStorePrefix) {
		return "", false
	}
	if filepath.Dir(storePath) != filepath.Clean(strings.TrimSuffix(nixStorePrefix, "/")) {
		return "", false
	}
	return storePath, true
}

var versionSuffixPattern = regexp.MustCompile(`^(.+)-[0-9].*$`)

func packageNameFromStorePath(storePath string) string {
	name := filepath.Base(storePath)
	if len(name) > 33 && name[32] == '-' {
		name = name[33:]
	}
	if match := versionSuffixPattern.FindStringSubmatch(name); match != nil {
		return match[1]
	}
	return name
}

// verifiedCache persists definitive verdicts across prompts and reboots:
// true = signed, false = unsigned. Store paths are immutable, so verdicts
// never expire. Transient failures are deliberately absent — only
// definitive outcomes may be recorded. Entries are keyed by config hash
// and store path, so a key or allowlist change never reuses stale trust.
type verifiedCache struct {
	Version int             `json:"version"`
	Entries map[string]bool `json:"entries"`
	path    string
	dirty   bool
}

func cachePath() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "sandix", "trusted.json")
}

func loadVerifiedCache() *verifiedCache {
	cache := &verifiedCache{Version: 1, Entries: map[string]bool{}, path: cachePath()}
	if cache.path == "" {
		return cache
	}
	content, err := os.ReadFile(cache.path)
	if err != nil {
		return cache
	}
	var loaded verifiedCache
	if err := json.Unmarshal(content, &loaded); err != nil {
		return cache
	}
	if loaded.Version != cache.Version || loaded.Entries == nil {
		return cache
	}
	loaded.path = cache.path
	return &loaded
}

func (c *verifiedCache) key(cfg Config, storePath string) string {
	return cfg.Hash() + "|" + storePath
}

func (c *verifiedCache) lookup(cfg Config, storePath string) (verdict, known bool) {
	verdict, known = c.Entries[c.key(cfg, storePath)]
	return verdict, known
}

func (c *verifiedCache) mark(cfg Config, storePath string, signed bool) {
	c.Entries[c.key(cfg, storePath)] = signed
	c.dirty = true
}

func (c *verifiedCache) save() {
	if !c.dirty || c.path == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return
	}
	content, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return
	}
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, content, 0o600); err != nil {
		return
	}
	if err := os.Rename(tmp, c.path); err != nil {
		os.Remove(tmp)
	}
}
