# proton-pass-sync

A small daemon that mirrors Proton Pass vaults into a folder of your GNU pass store, so that they
stay readable without Proton or a network. It only copies in that direction. It is written in Zig
without third-party packages, and is a static binary on Linux. An earlier Rust version is in the tag
`v0.1.0`.

- The daemon owns one folder of the pass store (`proton/` by default) and makes it match
  Proton. Local changes there are overwritten. Nothing else in the store is touched.
- Entries deleted in Proton are deleted locally. If a vault suddenly lists nothing, or more
  than half of the entries vanish, they are kept until `sync --allow-deletions`.
- An item that cannot be mirrored is skipped and reported by its ID; the others continue.
- Text and hidden fields of custom items become `proton/<vault>/<item>/<field>`, or
  `proton/<vault>/<item>/<section>/<field>` when they are in a section. Everything else is left out:
  other kinds of items, notes, one-time codes, dates and empty fields.

```sh
zig build test                 # real gpg and pass are tested too when they are on PATH
zig build --release            # zig-out/bin/proton-pass-sync
proton-pass-sync sync          # once
proton-pass-sync run           # every 15 minutes
proton-pass-sync status
proton-pass-sync set-token     # store the Proton token encrypted
```

The configuration is `~/.config/proton-pass-sync/config.json`. It never contains the token:

```json
{
    "vaults": ["tokens"],
    "pass_cli": "/absolute/path/to/pass-cli",
    "gpg": "/absolute/path/to/gpg"
}
```

`vaults` holds the names of the vaults, exactly as in Proton Pass. After renaming a vault there, change it
here too. Until then nothing is synced or deleted. The token must have access to these vaults.

Optional keys: `token_file`, `store`, `folder`, `state_dir`, and `interval_seconds`.
When `token_file` is not set, the token comes from the systemd credential `proton-token` on
Linux and from the Keychain on macOS.

## Sandbox

Each part gets only what it needs, enforced by the kernel: Landlock and seccomp on Linux,
Seatbelt on macOS.

| Part | Files | Network | Other |
| --- | --- | --- | --- |
| Parser of Proton's answers | none | none | can only use memory and its open pipes |
| `pass-cli` | its private session folder | HTTPS and DNS | cannot read the store, token or GPG keys |
| `gpg` | reads its home, writes nothing | none | may use GnuPG's own sockets |
| The sync itself (Linux only) | reads the store, writes `proton/` and its state | HTTPS and DNS | |

On Linux, all Landlock versions work. On an older kernel the missing protections are left out and the
sync still runs: network ports need ABI 4, signals 6, other programs' socket files 9, UDP 10.
`status` and the log show what is active. One `gpg --list-keys` runs before the sandbox starts,
so that GnuPG can do its own housekeeping.

On macOS a confined program cannot confine its helpers further, so the sync itself runs
unconfined there. It never interprets Proton's raw answers. `gpg` may also write its own
`trustdb.gpg`, because it refuses to run otherwise, and `pass-cli` may ask the system to check
certificates. The Keychain is out of reach for all helpers. Started inside another sandbox,
nothing can be added, and `status` says so.

## Installing with Home Manager

The module installs a systemd user service on Linux and a launchd agent on macOS. `pass-cli`
comes from nixpkgs and gets its own session, separate from yours.

```nix
{
  imports = [ inputs.proton-pass-sync.homeManagerModules.daemon ];
  services.proton-pass-sync = {
    enable = true;
    vaults = [ "tokens" ];
  };
}
```

Then store the token once. It is asked for without being shown:

```sh
proton-pass-sync set-token
systemctl --user restart proton-pass-sync # Linux only
```

On Linux it is encrypted with `systemd-creds` (systemd 256 or newer) into
`~/.config/proton-pass-sync/token.cred`, for this user on this machine. On macOS it goes into
the Keychain, readable only by this program; macOS asks again after an update. This protects
the token at rest. On Linux, other unconfined programs of the same user can still ask systemd to
decrypt it.

Logs: `journalctl --user -u proton-pass-sync`, or `~/Library/Logs/proton-pass-sync.log`.

It has mirrored a real vault on NixOS. Not tried with a real account yet: renewing an expired session,
and macOS.

## Development

```sh
zig build test       # unit, scenario and sandbox tests
zig build coverage   # Linux only, needs kcov
nix flake check
```

Tests use only fake values. They must never use a real Proton session, token, pass store or
GPG home.

## License

MIT. See [LICENSE](LICENSE).
