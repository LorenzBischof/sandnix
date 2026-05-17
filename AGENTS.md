# Repository Instructions

## Threat model

sandix contains direnv-managed Nix devshells in one persistent bubblewrap
sandbox per project. `.envrc`, flake code, the devshell environment, and
everything running inside the sandbox are hostile inputs; the interactive
shell and host filesystem are the protected surface.

## Architecture invariant

Nothing derived from project data may be evaluated by, or applied to, a
trusted host process:

- `sandix export` output (eval'd by the shell) is built only from
  sandix-controlled values.
- The devshell environment is applied inside the sandbox by `run-inside`;
  nsenter always gets an empty environment.
- The only projection of project data onto the host is shim *names*,
  validated in `devenv.ExtractShimNames`.

## Security rules

- Fail closed. A broken sandbox means missing devshell commands, never
  host execution of them.
- Only `/nix/store` PATH entries produce shims; non-store entries are
  dropped.
- Trusted-package exemption requires BOTH a name-allowlist match AND a
  local signature verify against the pinned public key (internal/trust;
  the signature Nix recorded in its database at substitution time). Either
  alone is exploitable: names are project-chosen, and a signature
  authenticates the binary but not its inputs — never allowlist
  interpreters or build tools.
- When behavior is uncertain, pick the option that reduces host exposure.

## Testing

- `nix develop -c go test ./...` — fast unit loop.
- `nix build .#checks.x86_64-linux.sandix -L` — VM e2e, the canonical
  security check (isolation, pasta networking, allow gate, lifecycle). Add
  an assertion here for any behavior change with a user-visible PATH or
  sandbox-boundary effect.

## Tripwires — look removable but aren't

- The `fmt.Println("ready")` in `cmdHolder` (main.go) is a readiness
  handshake `sandbox.Create` blocks on. Removing it makes the first
  `nsenter` race into a half-built mount tree (transient ENOENT on
  everything inside).
- `cmdHolder` blocks with a sleep loop because `select {}` trips Go's
  runtime deadlock detector and kills the holder instantly.
- `cmd.Env = []string{}` on nsenter invocations (sandbox.go, main.go) is
  load-bearing: nsenter is a dynamically linked host binary, and a hostile
  `LD_PRELOAD` in the devshell env would execute project code on the host.
- `State.Alive()` compares namespace inodes, not just pid liveness: a
  recycled pid must never redirect shims into someone else's namespaces.
- run-inside, not nsenter `--wd`, does the chdir: nsenter opens the
  directory in the caller's mount namespace, which breaks `getcwd` inside.
- `--no-map-gw` AND `-T none -U none` on pasta are BOTH host-loopback
  isolation. In pasta mode `-T`/`-U` default to `auto`, which splices
  loopback connections from the namespace onto the host loopback — the VM
  test's "sandbox reached host loopback" assertion catches this.
- `--uid 0 --gid 0` on bwrap (root-mapped user namespace) is what makes
  pasta attachable at all: joining a netns needs CAP_SYS_ADMIN in both the
  owning and current user namespaces, and those capabilities survive exec
  only for a uid mapping to 0. Reverting to a 1000→1000 map breaks
  network=pasta with a startup EPERM.
- pasta is spawned through `nsenter -U` into the holder's user namespace
  (startPasta) for the same reason; launching it directly fails.
- `--preserve-credentials` on every nsenter: bwrap sets setgroups=deny, so
  nsenter's default setgroups() call fails without it.
- Shims are shebang scripts (`#!<sandix> shim`), not symlinks: the kernel
  passes the script path as argv, which is how the shim finds its project
  without trusting environment variables. `shim.Resolve` rejects paths
  outside `$XDG_RUNTIME_DIR/sandix`.
- CGO_ENABLED=0 (flake.nix) keeps the binary static so the devshell env
  applied around exec cannot influence a dynamic loader.
- trust's verifiedCache stores definitive verdicts only: signed and
  unsigned, both permanent properties of an immutable store path. The
  verdict split in verifySignature is load-bearing: `nix store verify`
  exit bits 2|4 are definitive (cacheable), everything else — timeouts,
  exit 1, exec failures — is transient and MUST NOT be cached, or a
  daemon hiccup would wedge an entry in the sandbox.
- trust.Verify runs synchronously in the prompt hook but is bounded by
  verifyBudget (the nix daemon can block on builds/GC) and throttled by
  verify.stamp for transient-failure retries (shouldVerify, main.go).
  decisions.json is a status display record only — never an input to the
  exemption decision.
- SANDIX_EXEMPT records which raw store entries sandix added to the
  interactive PATH; unload removes exactly those, never identical-looking
  entries the user put there themselves.
- Base-PATH entries (the pinned direnv/bash/nix/coreutils) are excluded
  from shims AND exemptions in devenv.StoreBinEntries; a devshell whose
  coreutils equals the pinned one falls through to the host PATH, which is
  equivalent trust. The VM test uses a distinct symlink-farm
  "coreutils-9.11" for exactly this reason.

## Code changes

Don't add abstractions speculatively. If a change adds lines, describe it
as the brittleness or security fix it is, not as "simplification". Verify
line-count claims with `wc -l` before making them.
