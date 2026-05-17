{ self }:
{
  lib,
  config,
  pkgs,
  ...
}:
let
  cfg = config.programs.sandix;
  trustedNames = lib.concatStringsSep "," cfg.trustedPackageNames;
  hook = shell: ''
    eval "$(${lib.getExe cfg.package} hook --network ${cfg.network} --trusted-package-names ${lib.escapeShellArg trustedNames} ${shell})"
  '';
in
{
  imports = [ (import ../common.nix { inherit self; }) ];

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = !config.programs.direnv.enable;
        message = ''
          programs.direnv.enable must be false when sandix is enabled:
          sandix runs direnv inside the project sandbox, and a host direnv
          hook would load .envrc unsandboxed alongside it.
        '';
      }
    ];

    home.packages = [ cfg.package ];
    programs.zsh.initContent = lib.mkIf config.programs.zsh.enable (hook "zsh");
    programs.bash.initExtra = lib.mkIf config.programs.bash.enable (hook "bash");
  };
}
