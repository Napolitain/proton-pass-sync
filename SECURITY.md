# Security policy

`proton-pass-sync` is a daemon that handles plaintext secrets briefly while it
copies them from Proton Pass into GPG-encrypted GNU pass entries. A bug can
therefore have a larger impact than it would in an ordinary program.

## Supported versions

Only the latest commit on `main` is supported. Older commits and tags,
including `v0.1.0`, receive no security fixes.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability and do not include
real tokens, vault identifiers, item names, password-store paths, logs that may
contain secrets, private keys, or encrypted password-store contents in a
report.

Use GitHub's private vulnerability reporting for this repository:

1. Open the repository's **Security** tab.
2. Choose **Advisories** and **Report a vulnerability**.
3. Describe the affected commit, operating system, and minimal reproduction
   using disposable fake data.

You should receive an acknowledgement within seven days. We will validate the
report, agree on disclosure timing, and publish a security advisory and a
fix when appropriate. If private vulnerability reporting is unavailable,
open a public issue containing only a request for a private contact channel.

## Security boundaries

### Token

- `proton-pass-sync set-token` reads the token from standard input and does not
  show it on a terminal. On Linux it is encrypted with `systemd-creds --user`
  into `token.cred`, for this user on this machine. On macOS it goes into the
  Keychain.
- The configuration file never contains the token. If you set `token_file`
  yourself, you are responsible for protecting that file.
- The token is read only when a login is needed, and only `pass-cli login`
  receives it, in its environment and never as an argument. `pass-cli` then
  keeps its own session in the state directory, separate from yours.
- This protects the token at rest, not from your own account: on Linux, other
  unconfined programs of the same user can ask systemd to decrypt it.

### Sandbox

Helpers run confined, by Landlock and seccomp on Linux and by Seatbelt on macOS:

- The parser of Proton's answers can open no files and has no network.
- `pass-cli` can write only to its session folder and connect only to HTTPS and
  DNS ports. It cannot read the pass store, the stored token or the GPG home.
- `gpg` can read its home and has no network, apart from GnuPG's own local
  sockets. On macOS it may also write its `trustdb.gpg`.
- On Linux the sync process is confined too: it can write only to the mirror
  folder and its state directory. On macOS it runs unconfined.

The sandbox is best effort. Protections that the kernel lacks are left out and
the sync still runs, for example without port restrictions before Landlock ABI
4. `status` and the log show what is active. One `gpg --list-keys` runs before
the confinement starts, so that GnuPG can do its own housekeeping.

### Secrets in memory and on disk

- Each sync is a separate process. It wipes the memory that held secrets before
  releasing it, and disables core dumps. On Linux it also stops unprivileged
  programs of the same user from reading its memory. The helpers' own memory,
  swap and hibernation are not covered.
- Values go to `gpg` through a pipe, never as an argument or a plaintext file.
  Encryption uses the public keys named in `.gpg-id`.
- Logs show vault names and item IDs, never item titles or values. Error output of
  the helpers is discarded.
- Item titles, section names and field names are not secret here: they are file
  names in the pass store and are also listed in the local state directory.

### Mirror

- Proton Pass is authoritative. The daemon owns one folder of the pass store:
  local changes there are overwritten and entries deleted in Proton are deleted.
  It does not write to the rest of the store, and it refuses a non-empty folder
  that it did not create.
- If a vault suddenly lists nothing, or more than half of the entries vanish,
  they are kept until `sync --allow-deletions`. Nothing is deleted while a vault
  cannot be listed.

None of this protects against root, a compromised `pass-cli` misusing the vault
access it was given, or programs that can already use your GPG key.

## Safer operation

Use a dedicated, expiring Proton Pass personal access token with viewer access
to only the vaults being mirrored. Protect the local account, GPG private key
and state directory with the same care as the source vault. Try it first with a
disposable vault and fake values.
