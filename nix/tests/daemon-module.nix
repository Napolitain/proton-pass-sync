# Evaluates the module for this platform and checks the configuration with the daemon itself.
{
  home-manager,
  module,
  pkgs,
}:
let
  inherit (pkgs) lib;
  inherit (pkgs.stdenv.hostPlatform) isDarwin;
  homeDirectory = if isDarwin then "/Users/tester" else "/home/tester";
  evaluate =
    extra:
    (home-manager.lib.homeManagerConfiguration {
      inherit pkgs;
      modules = [
        module
        {
          home = {
            username = "tester";
            inherit homeDirectory;
            stateVersion = "26.05";
          };
        }
        extra
      ];
    }).config;
  off = evaluate { };
  on = evaluate {
    services.proton-pass-sync = {
      enable = true;
      vaults = [ { shareId = "share"; } ];
    };
  };
  command =
    if isDarwin then
      lib.concatStringsSep " " on.launchd.agents.proton-pass-sync.config.ProgramArguments
    else
      toString on.systemd.user.services.proton-pass-sync.Service.ExecStart;
in
assert !(off.xdg.configFile ? "proton-pass-sync/config.json");
assert !(off.systemd.user.services ? proton-pass-sync) && !(off.launchd.agents ? proton-pass-sync);
assert lib.hasSuffix "/bin/proton-pass-sync run" command;
pkgs.runCommand "proton-pass-sync-daemon-module" { } ''
  export HOME=$TMPDIR
  # Fails on any key the daemon does not know. The missing state folder means "never synced".
  ${lib.getExe on.services.proton-pass-sync.package} \
    --config ${on.xdg.configFile."proton-pass-sync/config.json".source} status 2>&1 | tee log || true
  grep -q "never synced" log
  touch $out
''
