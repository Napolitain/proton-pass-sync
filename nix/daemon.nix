# Home Manager module for the daemon: a systemd user service on Linux, a launchd agent on macOS.
{ self }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.proton-pass-sync;
  inherit (lib) mkOption types;
  inherit (pkgs.stdenv.hostPlatform) system isLinux isDarwin;
  home = config.home.homeDirectory;

  settings = {
    vaults = map (vault: {
      share_id = vault.shareId;
      inherit (vault) folder;
    }) cfg.vaults;
    pass_cli = lib.getExe' cfg.passCliPackage "pass-cli";
    gpg = lib.getExe' cfg.gpgPackage "gpg";
    inherit (cfg) store folder;
    state_dir = "${config.xdg.stateHome}/proton-pass-sync";
    interval_seconds = cfg.interval;
  };
  arguments = [
    (lib.getExe cfg.package)
    "run"
  ];
  environment = {
    GNUPGHOME = config.programs.gpg.homedir;
    XDG_CONFIG_HOME = config.xdg.configHome;
  };
in
{
  options.services.proton-pass-sync = {
    enable = lib.mkEnableOption "the daemon that mirrors Proton Pass into a folder of the GNU pass store";
    package = mkOption {
      type = types.package;
      default = self.packages.${system}.daemon;
      defaultText = lib.literalExpression "proton-pass-sync.packages.\${system}.daemon";
      description = "The daemon.";
    };
    passCliPackage = mkOption {
      type = types.package;
      default = self.packages.${system}.pass-cli;
      defaultText = lib.literalExpression "proton-pass-sync.packages.\${system}.pass-cli";
      description = "Package with bin/pass-cli. Its session is separate from your own.";
    };
    gpgPackage = mkOption {
      type = types.package;
      default = config.programs.gpg.package;
      defaultText = lib.literalExpression "config.programs.gpg.package";
      description = "Package with bin/gpg.";
    };
    vaults = mkOption {
      type = types.nonEmptyListOf (
        types.submodule {
          options = {
            shareId = mkOption {
              type = types.str;
              description = "Share ID of the vault. This is not a secret, but it ends up in the Nix store.";
            };
            folder = mkOption {
              type = types.str;
              default = "";
              description = "Optional subfolder for this vault.";
            };
          };
        }
      );
      description = "The vaults to mirror.";
    };
    store = mkOption {
      type = types.str;
      default = config.programs.password-store.settings.PASSWORD_STORE_DIR or "${home}/.password-store";
      defaultText = lib.literalExpression "PASSWORD_STORE_DIR, or ~/.password-store";
      description = "The GNU pass store. It must exist already.";
    };
    folder = mkOption {
      type = types.str;
      default = "proton";
      description = "Folder of the store that belongs to the daemon. Changes made there by hand are overwritten.";
    };
    interval = mkOption {
      type = types.ints.between 60 (7 * 86400);
      default = 900;
      description = "Seconds between two syncs.";
    };
  };

  config = lib.mkIf cfg.enable {
    home.packages = [ cfg.package ];
    xdg.configFile."proton-pass-sync/config.json".source =
      (pkgs.formats.json { }).generate "proton-pass-sync.json"
        settings;

    systemd.user.services.proton-pass-sync = lib.mkIf isLinux {
      Unit = {
        Description = "Mirror Proton Pass into the GNU pass store";
        X-Restart-Triggers = [ "${config.xdg.configFile."proton-pass-sync/config.json".source}" ];
      };
      Service = {
        ExecStart = lib.escapeShellArgs arguments;
        Environment = lib.mapAttrsToList (name: value: "${name}=${value}") environment;
        # Written by `proton-pass-sync set-token`. Only this user on this machine can decrypt it.
        LoadCredentialEncrypted = "proton-token:${config.xdg.configHome}/proton-pass-sync/token.cred";
        Restart = "on-failure";
        RestartSec = 60;
        # Retrying cannot help when the token was never stored.
        RestartPreventExitStatus = 243;
        # The daemon confines itself and its helpers. These also cover the time before that.
        UMask = "0077";
        LimitCORE = 0;
        NoNewPrivileges = true;
        LockPersonality = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
        RestrictAddressFamilies = "AF_UNIX AF_INET AF_INET6 AF_NETLINK";
      };
      Install.WantedBy = [ "default.target" ];
    };

    launchd.agents.proton-pass-sync = lib.mkIf isDarwin {
      enable = true;
      config = {
        ProgramArguments = arguments;
        EnvironmentVariables = environment;
        RunAtLoad = true;
        KeepAlive = true;
        ProcessType = "Background";
        ThrottleInterval = 60;
        Umask = 63; # 0077
        StandardErrorPath = "${home}/Library/Logs/proton-pass-sync.log";
      };
    };
  };
}
