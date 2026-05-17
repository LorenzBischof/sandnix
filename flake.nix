{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { nixpkgs, self, ... }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      nixosModules = {
        sandix = import ./modules/nixos/sandix.nix { inherit self; };
        default = self.nixosModules.sandix;
      };

      homeManagerModules = {
        sandix = import ./modules/home-manager/sandix.nix { inherit self; };
        default = self.homeManagerModules.sandix;
      };

      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        rec {
          sandix-unwrapped = pkgs.buildGoModule {
            pname = "sandix";
            version = "0.2.0";
            src = ./.;
            vendorHash = null;
            # Static: the shim shebang points at this binary, and run-inside
            # executes inside the sandbox where no host loader tricks may
            # apply.
            env.CGO_ENABLED = 0;
            meta.mainProgram = "sandix";
          };

          # The wrapper pins every executable sandix touches. Nothing is
          # resolved via PATH at runtime. Only the commands that build or
          # enter sandboxes need the pins; the rest pass through untouched.
          default = pkgs.writeShellScriptBin "sandix" ''
            set -eu

            self="$(${pkgs.coreutils}/bin/readlink -f "$0")"
            command="''${1-}"
            case "$command" in
              hook|export|shell)
                shift
                exec ${pkgs.lib.getExe sandix-unwrapped} "$command" \
                  --bwrap ${pkgs.bubblewrap}/bin/bwrap \
                  --nsenter ${pkgs.util-linux}/bin/nsenter \
                  --pasta ${pkgs.passt}/bin/pasta \
                  --direnv ${pkgs.direnv} \
                  --bash ${pkgs.bashInteractive} \
                  --nix ${pkgs.nix} \
                  --coreutils ${pkgs.coreutils} \
                  --sandix "$self" \
                  "$@" ;;
              *)
                exec ${pkgs.lib.getExe sandix-unwrapped} "$@" ;;
            esac
          '';
        }
      );

      checks = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          sandix = import ./tests/sandix.nix {
            inherit pkgs;
            sandix = self.packages.${system}.default;
            sandix-module = self.nixosModules.sandix;
          };
        }
      );

      devShells = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell {
            packages = [
              pkgs.go
              pkgs.bubblewrap
              pkgs.util-linux
              pkgs.passt
              pkgs.direnv
            ];
          };
        }
      );
    };
}
