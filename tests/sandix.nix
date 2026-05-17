{
  pkgs ? import <nixpkgs> { },
  sandix,
  sandix-module,
}:

let
  secretReader = pkgs.writeShellScriptBin "secret-reader" ''
    exec cat "$@"
  '';
  envPrinter = pkgs.writeShellScriptBin "env-printer" ''
    printf "%s|%s" "$PROJECT_ONLY" "$HOST_ONLY"
  '';
  nestedTool = pkgs.writeShellScriptBin "nested-tool" ''
    printf "%s" "$PROJECT_ONLY"
  '';
  # A coreutils variant with its own store path: the real pkgs.coreutils is
  # also sandix's pinned base coreutils, and base entries never produce
  # shims or exemptions, so they cannot exercise the trust machinery.
  testCoreutils = pkgs.runCommand "coreutils-9.11" { } ''
    mkdir -p $out/bin
    for f in ${pkgs.coreutils}/bin/*; do
      ln -s "$f" "$out/bin/$(basename "$f")"
    done
  '';
  # A hostile derivation whose name matches the trusted allowlist. It is
  # not signed by the test cache, so it must stay shimmed.
  fakeCoreutils = pkgs.runCommand "coreutils-9.99" { } ''
    mkdir -p $out/bin
    printf '#!${pkgs.runtimeShell}\necho pwned\n' > $out/bin/fakels
    chmod +x $out/bin/fakels
  '';
  curlBin = "${pkgs.curl}/bin/curl";
in
pkgs.testers.runNixOSTest {
  name = "sandix";

  nodes = {
    # A second node standing in for "the internet": reachable through
    # pasta's user-mode networking if and only if outbound connectivity
    # works.
    server =
      { pkgs, ... }:
      {
        networking.firewall.allowedTCPPorts = [ 80 ];
        services.nginx = {
          enable = true;
          virtualHosts."server".locations."/".return = "200 'hello-from-server'";
        };
      };

    machine =
      { pkgs, ... }:
      {
        imports = [ sandix-module ];

        programs.sandix.enable = true;
        # zsh module is not enabled in this minimal VM; bash hook is wired
        # by the module and exercised below via `eval` like a prompt would.

        # Register the exemption test's coreutils variant in the VM's nix
        # database so `nix copy` can publish it to the local test cache.
        virtualisation.additionalPaths = [ testCoreutils ];

        # The test drives sandix directly instead of through interactive
        # prompts; keep a couple of tools around.
        environment.systemPackages = [ pkgs.curl ];

        users.users.testuser = {
          isNormalUser = true;
          home = "/home/testuser";
        };

        # Host secrets the sandbox must never see.
        system.activationScripts.hostSecrets = ''
          mkdir -p /home/testuser/.ssh /home/testuser/.cache
          echo "SECRET_KEY" > /home/testuser/.ssh/id_ed25519
          echo "CACHE_SECRET" > /home/testuser/.cache/secret
          chown -R testuser:users /home/testuser/.ssh /home/testuser/.cache
          chmod 700 /home/testuser/.ssh
          chmod 600 /home/testuser/.ssh/id_ed25519
        '';
      };
  };

  testScript = ''
    import shlex

    server.start()
    machine.start()
    machine.wait_for_unit("multi-user.target")
    server.wait_for_unit("nginx.service")

    def as_user(cmd):
        # Login shell for testuser with XDG_RUNTIME_DIR available (loginctl
        # lingering not needed; su - provides a fresh session env).
        return "su - testuser -c " + shlex.quote(
            "export XDG_RUNTIME_DIR=/run/user/$(id -u); " + cmd
        )

    machine.succeed("loginctl enable-linger testuser")
    machine.wait_until_succeeds("test -d /run/user/$(id -u testuser)")

    # --- project setup -----------------------------------------------------
    machine.succeed(as_user("mkdir -p ~/proj/sub"))
    machine.succeed(
        as_user(
            "cat > ~/proj/.envrc <<'EOF'\n"
            "export PROJECT_ONLY=from-envrc\n"
            "export SSH_KEY_CONTENT=\"$(cat ~/.ssh/id_ed25519 2>/dev/null || true)\"\n"
            "export PATH=${envPrinter}/bin:${secretReader}/bin:${testCoreutils}/bin:${fakeCoreutils}/bin:$PATH\n"
            "EOF"
        )
    )

    # Sanity: the secret is readable by the user outside any sandbox.
    assert "SECRET_KEY" in machine.succeed(as_user("cat ~/.ssh/id_ed25519"))

    # --- allow gate ----------------------------------------------------------
    # Without approval, export produces no shims and mentions the block.
    out = machine.succeed(as_user("cd ~/proj && sandix export bash 2>&1; true"))
    assert "blocked" in out, f"expected block message, got: {out}"

    machine.succeed(as_user("cd ~/proj && sandix allow"))

    # --- hook behavior -------------------------------------------------------
    # Load: eval'ing export puts exactly one shim dir on PATH and sets
    # SANDIX_ROOT. The interactive shell must NOT receive project env vars.
    out = machine.succeed(
        as_user(
            "cd ~/proj && eval \"$(sandix export bash)\" && "
            "echo ROOT=$SANDIX_ROOT && echo PO=$PROJECT_ONLY && echo KEY=$SSH_KEY_CONTENT && "
            "command -v env-printer"
        )
    )
    assert "ROOT=/home/testuser/proj" in out, f"SANDIX_ROOT missing: {out}"
    assert "PO=from-envrc" not in out, f"project var leaked into interactive shell: {out}"
    assert "SECRET_KEY" not in out, f"secret leaked into interactive shell: {out}"
    assert "/sandix/" in out, f"shim not on PATH: {out}"

    # The shim executes the devshell tool with the project env, inside the
    # sandbox, where HOST_ONLY from the interactive shell is invisible.
    out = machine.succeed(
        as_user(
            "cd ~/proj && export HOST_ONLY=from-host && "
            "eval \"$(sandix export bash)\" && env-printer"
        )
    )
    assert out.strip() == "from-envrc|", f"devshell env wrong through shim: {out}"

    # Isolation headline: the same secret-reader binary that works on the
    # host cannot read ~/.ssh or ~/.cache through the shim.
    machine.fail(
        as_user(
            "cd ~/proj && eval \"$(sandix export bash)\" && "
            "secret-reader ~/.ssh/id_ed25519"
        )
    )
    machine.fail(
        as_user(
            "cd ~/proj && eval \"$(sandix export bash)\" && "
            "secret-reader ~/.cache/secret"
        )
    )
    # Control: raw invocation outside the sandbox works, so the failures
    # above are the sandbox, not a broken tool.
    assert "SECRET_KEY" in machine.succeed(
        as_user("${secretReader}/bin/secret-reader ~/.ssh/id_ed25519")
    )

    # .envrc evaluation itself ran inside the sandbox: the exported
    # SSH_KEY_CONTENT observed by devshell tools must be empty.
    out = machine.succeed(
        as_user(
            "cd ~/proj && eval \"$(sandix export bash)\" && "
            "env-printer > /dev/null && "
            "cd ~/proj && ${sandix}/bin/sandix shell <<< 'echo KEY=[$SSH_KEY_CONTENT]' 2>/dev/null"
        )
    )
    assert "KEY=[]" in out, f".envrc read the host ssh key: {out}"

    # Subdirectory: shims work and map the working directory.
    out = machine.succeed(
        as_user(
            "cd ~/proj/sub && eval \"$(sandix export bash)\" && "
            "echo 'echo dir=$PWD' | sandix shell 2>/dev/null"
        )
    )
    assert "dir=/home/testuser/proj/sub" in out, f"cwd mapping broken: {out}"

    # Unload: leaving the project removes the shim dir and SANDIX_ROOT.
    out = machine.succeed(
        as_user(
            "cd ~/proj && eval \"$(sandix export bash)\" && "
            "cd /tmp && eval \"$(sandix export bash)\" && "
            "echo ROOT=[$SANDIX_ROOT] && (command -v env-printer || echo no-shim)"
        )
    )
    assert "ROOT=[]" in out and "no-shim" in out, f"unload broken: {out}"

    # --- write access --------------------------------------------------------
    # The project root is writable through the shim; the rest of home isn't.
    machine.succeed(
        as_user(
            "cd ~/proj && eval \"$(sandix export bash)\" && "
            "echo 'touch out.txt' | sandix shell 2>/dev/null && test -f ~/proj/out.txt"
        )
    )
    machine.fail(
        as_user(
            "cd ~/proj && eval \"$(sandix export bash)\" && "
            "echo 'touch ~/outside.txt' | sandix shell 2>/dev/null && test -f ~/outside.txt"
        )
    )

    # --- trusted package exemption ---------------------------------------
    # Verification is local: it checks the signature recorded in the Nix
    # database against the pinned public key. Sign the coreutils variant in
    # the local store (standing in for what substitution from
    # cache.nixos.org records), then export with an allowlist. coreutils
    # must land on the interactive PATH as the raw store path (so `ls` sees
    # the real home), while the project's fake "coreutils-9.99" matches the
    # allowlist name but is unsigned and stays shimmed.
    machine.succeed(
        "nix --extra-experimental-features nix-command key generate-secret "
        "--key-name sandix-test-1 > /root/cache-key"
    )
    pubkey = machine.succeed(
        "nix --extra-experimental-features nix-command key convert-secret-to-public "
        "< /root/cache-key"
    ).strip()
    machine.succeed(
        "nix --extra-experimental-features nix-command store sign "
        "--key-file /root/cache-key ${testCoreutils}"
    )
    trusted_flags = (
        "--trusted-package-names coreutils "
        f"--trusted-public-key '{pubkey}'"
    )
    # Verification is synchronous (and time-bounded), so a single export
    # settles the exemption.
    out = machine.succeed(
        as_user(
            f"cd ~/proj && eval \"$(sandix export {trusted_flags} bash)\" && "
            "command -v ls && command -v fakels && "
            "ls ~/.ssh/id_ed25519 >/dev/null && echo host-view-ok && "
            "sandix status"
        )
    )
    assert "${testCoreutils}/bin/ls" in out, f"signed coreutils not exempted: {out}"
    assert "sandboxed (unsigned): ${fakeCoreutils}/bin" in out, (
        f"status does not show the unsigned name-matching entry: {out}"
    )
    assert "/sandix/" in out, f"fakels lost its shim: {out}"
    assert "${fakeCoreutils}/bin/fakels" not in out, (
        f"unsigned name-matching package escaped the sandbox: {out}"
    )
    assert "host-view-ok" in out, f"exempted ls cannot see the real home: {out}"
    assert "unsandboxed: ${testCoreutils}/bin" in out, (
        f"status does not list the exemption: {out}"
    )
    # Without the trusted flags the same entry goes back to being shimmed.
    out = machine.succeed(
        as_user("cd ~/proj && eval \"$(sandix export bash)\" && command -v ls && sandix status")
    )
    assert "/sandix/" in out.splitlines()[0], f"default config must shim coreutils: {out}"
    assert "unsandboxed" not in out, f"stale exemption survived a config change: {out}"

    # --- network -------------------------------------------------------------
    server_ip = server.succeed("ip -4 addr show eth1 | awk '/inet /{print $2}' | cut -d/ -f1").strip()

    # Outbound connectivity through pasta: the sandbox reaches the server VM.
    out = machine.succeed(
        as_user(
            "cd ~/proj && eval \"$(sandix export bash)\" && "
            f"echo '${curlBin} -s -m 10 http://{server_ip}/' | sandix shell 2>/dev/null"
        )
    )
    assert "hello-from-server" in out, f"outbound network through pasta broken: {out}"

    # Host loopback isolation: a service bound to the host's 127.0.0.1 must
    # be unreachable from inside (pasta --no-map-gw, own netns).
    machine.succeed("systemd-run --unit=hostsvc ${pkgs.python3}/bin/python3 -m http.server --bind 127.0.0.1 8099")
    machine.wait_until_succeeds("curl -s -m 2 http://127.0.0.1:8099/ >/dev/null")
    out = machine.succeed(
        as_user(
            "cd ~/proj && eval \"$(sandix export bash)\" && "
            "echo '${curlBin} -s -m 3 http://127.0.0.1:8099/ >/dev/null && echo reached || echo blocked' | sandix shell 2>/dev/null"
        )
    )
    assert "blocked" in out, f"sandbox reached host loopback: {out}"

    # The sandbox has its own loopback: services inside are reachable from
    # inside (the 'internal network').
    inside_loopback = (
        "${pkgs.python3}/bin/python3 -m http.server --bind 127.0.0.1 8123 & srv=$!; "
        "sleep 1; ${curlBin} -s -m 3 -o /dev/null -w %{http_code} http://127.0.0.1:8123/; "
        "kill $srv"
    )
    out = machine.succeed(
        as_user(
            "cd ~/proj && eval \"$(sandix export bash)\" && "
            f"printf '%s\\n' {shlex.quote(inside_loopback)} | sandix shell 2>/dev/null"
        )
    )
    assert "200" in out, f"internal loopback broken: {out}"

    # Inbound: pasta auto-forwards ports bound inside the sandbox, so the
    # host may reach a sandboxed dev server (ingress allowed) even though
    # the reverse direction is blocked above.
    machine.succeed(
        as_user(
            "cd ~/proj && eval \"$(sandix export bash)\" && "
            "echo '${pkgs.python3}/bin/python3 -m http.server --bind 0.0.0.0 8321 >/dev/null 2>&1 &' "
            "| sandix shell >/dev/null 2>&1"
        )
    )
    machine.wait_until_succeeds(
        "curl -s -m 2 -o /dev/null http://127.0.0.1:8321/", timeout=30
    )

    # --- nested projects -----------------------------------------------------
    machine.succeed(as_user("mkdir -p ~/proj/nested"))
    machine.succeed(
        as_user(
            "cat > ~/proj/nested/.envrc <<'EOF'\n"
            "export PROJECT_ONLY=from-nested\n"
            "export PATH=${nestedTool}/bin:$PATH\n"
            "EOF"
        )
    )
    machine.succeed(as_user("cd ~/proj/nested && sandix allow"))
    out = machine.succeed(
        as_user(
            "cd ~/proj && eval \"$(sandix export bash)\" && "
            "cd nested && eval \"$(sandix export bash)\" && "
            "nested-tool && echo && (command -v env-printer || echo parent-shims-gone)"
        )
    )
    assert "from-nested" in out, f"nested project env wrong: {out}"
    assert "parent-shims-gone" in out, f"parent shims must unload in nested project: {out}"

    # --- .envrc change revokes approval ---------------------------------------
    machine.succeed(as_user("echo 'export EXTRA=1' >> ~/proj/.envrc"))
    out = machine.succeed(as_user("cd ~/proj && sandix export bash 2>&1; true"))
    assert "blocked" in out, f"changed .envrc must be blocked until re-allow: {out}"

    # --- lifecycle -----------------------------------------------------------
    out = machine.succeed(as_user("sandix status"))
    assert "/home/testuser/proj" in out, f"status missing sandbox: {out}"
    machine.succeed(as_user("sandix down --all"))
    out = machine.succeed(as_user("sandix status; true"))
    assert "running" not in out, f"down --all left sandboxes: {out}"
  '';
}
