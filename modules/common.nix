{ self }:
{
  lib,
  config,
  pkgs,
  ...
}:
{
  options.programs.sandix = {
    enable = lib.mkEnableOption "sandix, sandboxed direnv-style Nix devshells";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.system}.default;
      defaultText = lib.literalExpression "inputs.sandix.packages.\${pkgs.system}.default";
      description = "The sandix wrapper package.";
    };

    network = lib.mkOption {
      type = lib.types.enum [
        "pasta"
        "none"
        "host"
      ];
      default = "pasta";
      description = ''
        Sandbox network mode. `pasta` gives each project sandbox its own
        network namespace with outbound connectivity through user-mode
        networking (host loopback unreachable). `none` is a fully isolated
        namespace with loopback only. `host` shares the host network
        namespace.
      '';
    };

    trustedPackageNames = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [
        "coreutils"
        "findutils"
        "gnugrep"
        "gnused"
      ];
      defaultText = lib.literalExpression ''[ "coreutils" "findutils" "gnugrep" "gnused" ]'';
      description = ''
        Package names whose devshell binaries stay on the interactive PATH
        unsandboxed when their concrete store paths verify against
        cache.nixos.org's signing key. This keeps everyday file utilities
        (`ls`, `grep`, …) operating on the real filesystem instead of the
        sandbox view.

        Only add tools that never execute their inputs. A signature
        authenticates the binary, not what it is asked to do: a genuine
        `python` or `make` running project files is still project code
        execution, so interpreters and build tools must never be listed
        here.
      '';
    };
  };
}
