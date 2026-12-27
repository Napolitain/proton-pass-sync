# Runs the real service on NixOS: real systemd credentials, gpg and pass, but a fake pass-cli.
{
  home-manager,
  module,
  pkgs,
}:
let
  passCli = pkgs.writeShellScriptBin "pass-cli" ''
    session=$PROTON_PASS_SESSION_DIR/session
    case "$1 $2" in
      "login ")
        [ "$PROTON_PASS_PERSONAL_ACCESS_TOKEN" = fake-token ] || exit 1
        : > "$session" ;;
      "vault list")
        [ -e "$session" ] || exit 1
        echo '{"vaults":[{"name":"tokens","vault_id":"id","share_id":"share"}]}' ;;
      "item list")
        # Must be impossible from in here.
        if (: < /home/alice/.password-store/.gpg-id) 2>/dev/null; then exit 1; fi
        echo '{"items":[{"id":"1","share_id":"share","state":"Active","modify_time":"t","title":"svc","item_type":"custom"}]}' ;;
      "item view")
        echo '{"item":{"id":"1","share_id":"share","state":"Active","modify_time":"t","content":{"title":"svc","note":"","content":{"Custom":{"sections":[{"section_name":"prod","section_fields":[{"name":"token","content":{"Hidden":"fake-value"}}]}]}},"extra_fields":[{"name":"user","content":{"Text":"fake-user"}}]}}}' ;;
      *) exit 1 ;;
    esac
  '';
in
pkgs.testers.runNixOSTest {
  name = "proton-pass-sync-daemon-service";
  nodes.machine = {
    imports = [ home-manager.nixosModules.home-manager ];
    users.users.alice = {
      isNormalUser = true;
      linger = true;
    };
    home-manager.users.alice = {
      imports = [ module ];
      home.stateVersion = "26.05";
      programs.gpg.enable = true;
      programs.password-store.enable = true;
      services.proton-pass-sync = {
        enable = true;
        passCliPackage = passCli;
        store = "/home/alice/.password-store";
        vaults = [ "tokens" ];
      };
    };
  };
  testScript = ''
    def alice(command):
        return machine.succeed(f"su -l alice -c 'export XDG_RUNTIME_DIR=/run/user/$(id -u); export PASSWORD_STORE_DIR=$HOME/.password-store; {command}'")

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("home-manager-alice.service")
    alice("gpg --batch --pinentry-mode loopback --passphrase \"\" --quick-generate-key alice@example.invalid default default never")
    alice("pass init alice@example.invalid")

    with subtest("without a token the service fails once and does not loop"):
        machine.wait_until_succeeds("su -l alice -c 'XDG_RUNTIME_DIR=/run/user/$(id -u) systemctl --user is-failed proton-pass-sync'")

    with subtest("the token is stored encrypted and the service mirrors the vault"):
        alice("echo fake-token | proton-pass-sync set-token")
        machine.fail("grep -r fake-token /home/alice/.config")
        machine.succeed("test $(stat -c %a /home/alice/.config/proton-pass-sync/token.cred) = 600")
        alice("systemctl --user restart proton-pass-sync")
        machine.wait_for_file("/home/alice/.password-store/proton/tokens/svc/prod/token.gpg", 60)
        assert alice("pass show proton/tokens/svc/prod/token").strip() == "fake-value"
        assert alice("pass show proton/tokens/svc/user").strip() == "fake-user"
        alice("systemctl --user is-active proton-pass-sync")
        print(alice("proton-pass-sync status 2>&1"))
        journal = machine.succeed("journalctl _UID=1000 --no-pager")
        assert "seccomp on" in journal and "written: 2" in journal, journal
        assert "fake-token" not in journal and "fake-value" not in journal
  '';
}
