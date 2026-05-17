# sandix

> **EXPERIMENTAL: This project is an unfinished experiment. It was designed and implemented through an AI-assisted conversation with minimal manual review. It has not been audited, thoroughly tested, or validated for correctness or security. Do not use it in production. Do not rely on this for actual security guarantees.**

sandix gives you direnv-style Nix devshells whose tools cannot touch your
home directory, your keys, or your host network services.

When you `cd` into a project, direnv normally evaluates the project's
`.envrc` on your host and puts project-controlled binaries on your PATH with
your full filesystem access. sandix keeps the workflow but moves all of it —
`.envrc` evaluation, the devshell environment, and every tool the project
exports — into one persistent per-project sandbox with its own mount, pid,
and network namespaces. Your interactive shell keeps its prompt, aliases,
and editor integration; the only thing it receives from the project is a
directory of trusted shims on PATH.

## How it works

sandix does not patch or wrap direnv. It runs *unmodified* direnv inside
the sandbox, where the hostile things direnv does are harmless:

1. A shell hook (`sandix hook zsh|bash`) runs `sandix export` before every
   prompt, exactly like direnv's own hook.
2. `sandix export` finds the project root (`.envrc` walk-up), checks the
   user's approval (`sandix allow`), and keeps one persistent
   [bubblewrap](https://github.com/containers/bubblewrap) sandbox running
   per project: read-only `/nix`, a private persistent home, the project
   root as the only writable host path, and its own network namespace with
   outbound connectivity via [pasta](https://passt.top/) user-mode
   networking.
3. Inside the sandbox, `direnv export json` evaluates `.envrc` (nix-direnv,
   `use flake`, shell hooks — everything works, and caches persist in the
   sandbox home). sandix applies direnv's output onto a persisted
   environment state, playing the role of the shell direnv thinks it is
   talking to.
4. The command names the devshell adds via Nix store PATH entries are
   materialized as shim scripts in a runtime directory. That directory is
   the single PATH entry your shell gains.
5. Running a shim `nsenter`s into the project sandbox (an unprivileged
   operation for namespaces you own — and one that *fails closed*: joining
   host namespaces requires root) and executes the real tool there with the
   devshell environment. Overhead is a few milliseconds per invocation.

Because every tool joins the *same* sandbox, they share `/tmp`, localhost,
and process visibility with each other: a dev server started in one
terminal is reachable from a REPL in another, but neither can reach
services bound to your host's loopback.

## Trust boundary

```
trusted                               hostile
──────────────────────────────────────────────────────
~/.zshrc, your shell                  .envrc
sandix, bwrap, nsenter, pasta         flake.nix
signature-verified trusted packages   the devshell environment
                                      everything inside the sandbox
```

The invariant: **nothing derived from project data is ever evaluated by the
interactive shell.** `sandix export` emits only PATH/SANDIX_ROOT
assignments built from sandix-controlled values. The devshell environment
(including things like `LD_PRELOAD` a malicious `.envrc` might set) is
applied only inside the sandbox, by a static binary. The one projection of
project data onto the host is the set of shim *names*, which are strictly
validated and created only in a sandix-owned runtime directory.

### Trusted package exemption

`nix develop` puts the whole stdenv on PATH, so without help every
devshell would shadow `ls`, `grep`, and `sed` with shims that see the
sandbox's home instead of yours. To keep everyday file utilities feeling
native, a small allowlist of package *names*
(`programs.sandix.trustedPackageNames`, default `coreutils findutils
gnugrep gnused`) may stay on the interactive PATH unsandboxed — but only
when the concrete store path carries a valid cache.nixos.org signature.
Both halves are load-bearing: a project can name a hostile derivation
`coreutils-9.99` (the signature check rejects it), and a genuine signed
`python` would still run project code (the allowlist excludes anything
that executes its inputs). Exempted tools run with your clean host
environment — the devshell env is never applied outside the sandbox — and
`sandix status` lists every exemption in effect plus any allowlisted
entries still awaiting verification.

Verification is entirely local: when Nix substitutes a path it records the
cache's ed25519 signature in the local Nix database, and sandix re-checks
that signature against the pinned public key (`nix store verify`). No
network is involved; a signature covers the store path, NAR hash, and
references, so a project cannot forge or transplant one. Locally *built*
paths have no recorded signature and stay sandboxed. The check runs
synchronously when a project loads, under a hard time budget (a nix daemon
busy with a build or GC cannot hang the prompt for long). Both definitive
verdicts are cached forever — store paths are immutable, so "signed" and
"unsigned" (a custom derivation the devshell built) never change — while
transient failures (timeout, broken daemon) are never cached and are
retried, throttled to once per minute. A hiccup can only delay a verdict,
never wedge one.

## Sandbox profile

- user, mount, pid, ipc, uts (and cgroup) namespaces; fresh `tmpfs /tmp`;
  private `/proc` and minimal `/dev`
- the user maps to **uid 0 inside** the sandbox's user namespace, the
  rootless-container convention (podman/docker rootless do the same).
  This is what lets pasta attach to the network namespace: namespace-join
  capabilities only survive `exec` for a uid that maps to root. Files
  created in the project stay owned by your real uid on the host.
- `--ro-bind /nix` — read-only store; the nix-daemon socket stays usable,
  so `nix build`/`use flake` work (builds happen in the daemon's own
  sandbox)
- a persistent private home (`~/.local/share/sandix/homes/<hash>`) mounted
  at `$HOME`'s path — nix-direnv and tool caches persist per project, while
  the real home is invisible
- the project root, bind-mounted read-write — the only writable host path
- network namespace with pasta: outbound works, the host's LAN identity is
  NATed, and host loopback services are unreachable (`--no-map-gw`, and
  loopback splicing disabled with `-T none -U none`); inbound is allowed —
  pasta auto-forwards ports bound inside the sandbox, so the host browser
  reaches a sandboxed dev server. `none` (loopback only) and `host` modes
  are available

## Usage

```console
$ cd ~/code/someproject     # hook notices .envrc
sandix: ~/code/someproject/.envrc is blocked. Run `sandix allow` to approve it.
$ sandix allow
$ cd .                      # next prompt: devshell tools appear
$ which go
/run/user/1000/sandix/2f7c…/bin/go
$ sandix shell              # interactive shell inside the sandbox
$ sandix status
$ sandix down [--all]
```

Approval is per-`.envrc`-content: editing `.envrc` requires re-allowing,
like direnv.

## Installation

```nix
# flake.nix
inputs.sandix.url = "github:lorenzbischof/sandix";
```

```nix
# NixOS: configuration.nix
{
  imports = [ inputs.sandix.nixosModules.sandix ];
  programs.sandix.enable = true;
}
```

```nix
# home-manager: home.nix
{
  imports = [ inputs.sandix.homeManagerModules.sandix ];
  programs.sandix.enable = true;
}
```

`programs.direnv.enable` must be off: sandix embeds its own direnv inside
the sandbox, and a host direnv hook would evaluate `.envrc` unsandboxed
alongside it. `programs.sandix.network` selects the network mode
(`pasta` default, `none`, `host`).

## Limitations

- **Environment variables are not exported to the interactive shell.**
  Devshell tools see the full project environment inside the sandbox, but
  your prompt only gets `SANDIX_ROOT`. This is deliberate: exporting
  project-controlled variables into the trusted shell (as direnv does) is
  itself an attack surface. `$PS1` integration can key off `SANDIX_ROOT`.
- **Scripts run from the shell are not sandboxed.** `./do-thing.sh` runs on
  the host as always. Only commands reached through the shim PATH entries
  are contained. See [peninsula](https://github.com/LorenzBischof/peninsula).
- **Name shadowing is inherent.** A devshell can export a command named
  `git` and your shell will prefer it (that is what devshells are for). It
  runs sandboxed, but it can still lie to you. `sudo`, `doas`, and `su` are
  never shimmed.
- **The project root must contain everything the flake needs.** A flake
  referencing `../..` will not see it inside the sandbox.
- **The sandbox cannot reach host services** under `pasta` (that is the
  point); the reverse direction works — sandboxed servers are forwarded to
  the host automatically.
- **Tools inside see uid 0.** `whoami` says root, and tools that
  special-case running as root (npm warnings, some installers) will notice.
  This is the standard rootless-container trade-off; a design that
  preserves uid 1000 inside exists (nested user namespaces plus a custom
  setns helper) but was judged not worth the complexity yet.
- **`ttyname()` fails inside the sandbox** (the pty's device node is not
  bound); interactive programs that only use their fds work fine.
- **The terminal fd is shared with sandboxed processes.** On kernels with
  legacy `TIOCSTI` enabled (pre-6.2 defaults), a malicious tool could
  inject terminal input. Modern kernels disable this by default.

## Commands

| Command | Description |
|---|---|
| `sandix hook <shell>` | print shell integration (zsh, bash) |
| `sandix export <shell>` | hook-internal: sync sandbox, print shell changes |
| `sandix allow` / `deny` | approve / revoke the project's `.envrc` |
| `sandix shell` | interactive shell inside the project sandbox |
| `sandix status` | list sandboxes |
| `sandix down [--all]` | stop sandboxes |
