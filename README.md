# proton-pass-sync

## Zig rewrite (in progress)

A rewrite as a small daemon lives beside the Rust code until it can replace it. It has no
third-party packages and is a static binary on Linux. The rest of this README describes the
Rust version.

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

### Sandbox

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

### Installing with Home Manager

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

Not done yet: a trial with a real Proton account.

## Isolated NixOS system mode

The development branch additionally exports `nixosModules.default`. This mode
keeps the Proton master token out of the desktop user's trust domain:

```text
root-owned encrypted credential -> DynamicUser producer -> ciphertext snapshot
                                                        -> desktop UID importer -> pass
```

Import that module and configure an explicit recipient:

```nix
{
  imports = [ inputs.proton-pass-sync.nixosModules.default ];
  services.proton-pass-sync-system = {
    enable = true;
    recipient = "alice";
  };
}
```

The recipient must be an ordinary, non-Nix-trusted user. Password-protected sudo
can remain available; Nix trusted-user access is a separate root-equivalent
privilege. The system-mode default CLI is pinned to Proton's x86_64 Linux 2.3.3
binary with a verified hash. Other Linux architectures require an explicit
`protonCliPackage`. No program from the recipient's writable home is executed
by the producer.

Initialize the recipient's existing GNU pass store normally. From a trusted
administrative context, export **only the public** GPG key and independently
verify its full fingerprint. Build the provisioning helper:

```console
nix build .#proton-pass-system-provision
sudo ./result/bin/proton-pass-system-provision /path/to/public.asc FINGERPRINT VAULT_SHARE_ID
```

The helper prompts for a dedicated expiring Proton PAT with viewer access to
only the desired custom-item vault. It stores a system-scoped encrypted
credential at `/etc/credstore.encrypted/proton-token`, and root-controlled public
recipient metadata under `/etc/proton-pass-sync`. It refuses existing state;
rotation is an explicit administrator action. Never supply the token as an
argument, environment variable in your desktop shell, or Nix option.
`--with-key=auto` uses systemd's available host/TPM protection; it does not
promise TPM availability or a measured-boot policy. This needs no bootloader
changes. Provisioning does not start or activate any service.

Once the NixOS configuration is activated, stop the timer for the first manual
trial and use a disposable custom item with fake values:

```console
sudo systemctl stop proton-pass-schedule.timer
sudo systemctl start proton-pass-producer.service
sudo systemctl start proton-pass-delivery.service
pass show item/section/field
sudo systemctl start proton-pass-schedule.timer
```

The scheduler polls logind once per minute, runs after a new human login and
then hourly, and excludes manager, greeter, background, and closing sessions.
A new login allows a new attempt; otherwise failures retry hourly. A run
already in progress may finish after logout. The timer is system-owned and
does not require permission for the desktop account to control system units.
Missing provisioning fails closed and leaves existing entries untouched.

The producer encrypts in `/var/lib/private/proton-pass-sync`, using a fresh
runtime Proton session and public-only GPG home. Session files are removed on
exit. Only one complete ciphertext snapshot and non-secret vault metadata are
bound read-only into `proton-pass-delivery.service`, which runs as the recipient
without a Proton credential or network. Delivery writes the existing pass
store and keeps its own transaction state in `/var/lib/proton-pass-delivery`.
It never calls Proton, GNU pass, or GPG; ordinary `pass show` decrypts afterward.

`export-ciphertext --output PATH` and `import-ciphertext --input PATH` use the
normal metadata-only `--config` file and optional `--state-dir PATH`. Snapshots
are complete, versioned, bounded to 64 MiB, and contain only ciphertext and
source metadata. Export's parent must be private: the snapshot itself is mode
0644 so PID 1 can expose just that file to the recipient. Never bind the whole
producer state directory. Import supports `--dry-run` and exact per-path
`--accept-remote`; no scheduled job accepts conflicts automatically. Consumer
pruning is deliberately unsupported. Source disappearance retains old entries,
and a missed delivery is repaired by the next complete snapshot.

Recipient-key changes fail rather than silently mixing recipients. An
administrator must plan re-encryption and retain old private keys for historical
ciphertext. To roll back, stop the scheduler and revert the NixOS configuration;
the encrypted stores are retained for explicit cleanup.

System-mode VM checks use fake credentials and public-key-only producer
encryption. Live Proton access, actual TPM binding, and a user's private
credential provisioning require separate runtime verification.

## Existing session / Home Manager mode

`proton-pass-sync` creates an encrypted, offline GNU pass mirror of selected
Proton Pass data. Proton Pass remains authoritative; the mirror makes already
synchronized values available through `pass` when Proton or the network is
unavailable.

The `0.1` data path is deliberately narrow and one-way:

```text
existing pass-cli session -> active custom items -> GNU pass ciphertext
```

The synchronizer never logs in, accepts a token, writes to Proton Pass, or
silently deletes local entries.

> [!WARNING]
> This project handles secrets. Start with a disposable vault and fake values,
> run `sync --dry-run`, and read [SECURITY.md](SECURITY.md) before using it with
> important data.

## What is mirrored

Version `0.1` reads active **custom items** from one vault. Each nonempty text
or hidden field maps to a natural GNU pass path:

```text
<item title>/<section name>/<field name>
```

For example, the `token` field in the `production` section of an item named
`compiler-service` becomes:

```text
compiler-service/production/token
```

An optional target prefix is prepended to that path. Values are preserved as
UTF-8 and sent directly to GNU pass for GPG encryption. TOTP and timestamp
fields, notes, attachments, and every non-custom item type are ignored.

Path components are validated before anything is written. Empty components,
`.` and `..`, separators, control characters, symlinks, duplicates, and
case-folding collisions are rejected as a complete-sync error.

## Requirements

- Linux or macOS. NixOS and Home Manager are supported through the flake.
- Proton Pass CLI `>= 2.2.2` and `< 3.0.0`.
- GNU pass backed by a working GPG identity.
- A password store without a `.git` directory. Git-backed stores are refused
  in `0.1` because GNU pass can make automatic commits outside the sync
  transaction.

## Provision access separately

Authentication is intentionally outside this tool. Create a dedicated,
expiring Proton Pass personal access token, grant it **viewer** access to only
the source vault, and establish a persistent `pass-cli` session yourself. Do
not put the PAT in this repository, the sync configuration, a Home Manager
option, a timer environment, or a command shown in logs.

Follow Proton's official [personal access token
instructions](https://protonpass.github.io/pass-cli/commands/personal-access-token/)
and [login instructions](https://protonpass.github.io/pass-cli/commands/login/).
Use the [configuration
reference](https://protonpass.github.io/pass-cli/get-started/configuration/) for
session storage and key-provider persistence. Provide the PAT to
`pass-cli login` only for the provisioning command, clear it from the
environment immediately afterward, and verify the stored session:

```console
$ pass-cli info
$ pass-cli vault list --output json
```

The scheduled synchronizer subsequently reuses that session. PAT expiry or
revocation makes synchronization fail closed while the last encrypted local
copy remains available.

## Initialize GNU pass

Create or import the intended GPG key, then initialize a dedicated password
store. The examples below do not create or expose private key material:

```console
$ export PASSWORD_STORE_DIR="$HOME/.password-store"
$ pass init YOUR_GPG_KEY_ID
$ test -f "$PASSWORD_STORE_DIR/.gpg-id"
$ test ! -e "$PASSWORD_STORE_DIR/.git"
```

If the store already exists, back it up and confirm that `pass insert` and
`pass show` work manually before synchronizing.

## Install

Run directly from the flake:

```console
$ nix run github:Napolitain/proton-pass-sync -- doctor
```

Or install the package from the flake output appropriate to your system. A
release build can also be produced with `cargo build --release`; the binary is
`target/release/proton-pass-sync`.

## Configure

Create an owner-readable-only TOML file containing non-secret metadata. The
stable vault share ID can be obtained from `pass-cli vault list --output json`.
Never put a PAT or a field value here.

```toml
schema_version = 1
vault_share_id = "example-share-id"

# Optional values; omitted values use the documented defaults.
# password_store_dir must be absolute when set.
# password_store_dir = "/home/example/.password-store"
target_prefix = ""
stale_after_secs = 86400

# Optional absolute command overrides for scheduled environments.
# proton_cli = "/absolute/path/to/pass-cli"
# pass_command = "/absolute/path/to/pass"
# gpg_command = "/absolute/path/to/gpg"
```

Unknown configuration keys are rejected. The default path is
`$XDG_CONFIG_HOME/proton-pass-sync/config.toml` (normally
`~/.config/proton-pass-sync/config.toml`). Pass a different file to any command
with the global `--config PATH` option.

When omitted, `password_store_dir` is `$HOME/.password-store`. The owner-only
manifest, lock, and recovery journal live below
`$XDG_STATE_HOME/proton-pass-sync`, falling back to
`~/.local/state/proton-pass-sync`.

## Commands

```console
$ proton-pass-sync doctor
$ proton-pass-sync sync --dry-run
$ proton-pass-sync sync
$ proton-pass-sync sync --full
$ proton-pass-sync status
$ proton-pass-sync status --json
$ proton-pass-sync sync --accept-remote compiler-service/production/token
$ proton-pass-sync prune compiler-service/production/token
```

- `doctor` checks compatible executables, the existing Proton session and
  vault access, GNU pass initialization, recipients, and configuration. It does
  not fetch secret fields.
- `sync --dry-run` performs a secret-free inventory comparison without changing
  password entries or the manifest. It reports custom-item deltas plus
  conflicts detectable from the existing manifest and local ciphertext. Field
  and path details for new or changed items remain unresolved until a real sync
  fetches those item details.
- `sync` uses Proton item modification times to fetch only changed custom
  items. `sync --full` refetches all active custom items as a repair path.
- `--accept-remote PATH` is an explicit, one-path decision to overwrite a
  locally changed or unmanaged destination and adopt the Proton value.
- `status` reports cache age, conflicts, and entries retained after they became
  unavailable remotely. JSON output is intended for monitoring.
- `prune PATH` is the only removal operation. It confirms interactively and is
  never run by the Home Manager scheduler.

Only one sync may run at a time. A complete remote inventory and the complete
destination path graph are validated before commit. Secret values are fetched
per changed item, encrypted in a same-filesystem staging store, and moved into
place atomically with a recovery journal.

## Fail-safe behavior

The password store remains unchanged when Proton authentication, networking,
JSON decoding, inventory validation, encryption, or staging fails. The tool
also stops before mutation when:

- a destination exists but is not owned by the sync manifest;
- an owned ciphertext file was changed or deleted locally;
- any destination is a symlink or resolves to an unsafe/colliding path; or
- the password store contains `.git`.

If a remote item or field is trashed, removed, renamed, emptied, or no longer
visible, its last local ciphertext is retained and marked remote-missing.
Network or permission failures are never interpreted as deletion. Inspect the
condition with `status`; remove a retained entry only with an explicit `prune`.

## Home Manager

Add the flake input and import its module. This example intentionally leaves
the service disabled, which is also the default:

```nix
{ inputs, ... }: {
  imports = [ inputs.proton-pass-sync.homeManagerModules.default ];

  services.proton-pass-sync = {
    enable = false;
  };
}
```

Here `inputs.proton-pass-sync.url = "github:Napolitain/proton-pass-sync";` is
declared in the consuming flake and that flake passes `inputs` to its Home
Manager modules.

When enabled explicitly, the module can install/configure the package and GNU
pass/GPG integration. It accepts either structured non-secret `settings` or an
exact `configFile` path, never both. Scheduling defaults to enabled for an
enabled service and creates a Linux user systemd service/timer or a macOS
LaunchAgent that runs at login and hourly; set
`services.proton-pass-sync.schedule.enable = false` to opt out. The module never
provisions a PAT, GPG private key, or authenticated Proton session.

With `configFile` and scheduling enabled, its `password_store_dir` must match
`programs.password-store.settings.PASSWORD_STORE_DIR` (or that option's
default), because the Linux systemd sandbox grants write access to that path.

## Offline acceptance check

Use a disposable custom item with fake text and hidden fields:

1. Run `doctor`, then `sync --dry-run` and `sync` while online.
2. Confirm the expected paths using `pass show`.
3. Disable the network or make Proton unavailable without logging out or
   deleting local state.
4. Confirm `proton-pass-sync sync` fails without changing the store.
5. Confirm the previously mirrored value is still available with `pass show`.

This proves the offline fallback: synchronization needs Proton, but reading the
last successfully encrypted mirror does not.

## Development

```console
$ cargo fmt --check
$ cargo clippy --all-targets --all-features -- -D warnings
$ cargo test --all-targets --all-features
$ nix flake check
```

All fixtures use obviously fake values. Tests must never depend on a real
Proton session, PAT, password store, or GPG home.

## License

MIT. See [LICENSE](LICENSE).
