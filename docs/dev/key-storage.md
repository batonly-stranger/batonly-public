# Where secrets are kept (#285)

Design note for moving device and encryption secrets, and A's OpenRouter
management key, out of plaintext `0600` files into the OS key store
(macOS Keychain, Windows Credential Manager, Linux Secret Service), with a
file fallback. Spec: [pairing.md § Device identity](../protocol/pairing.md#device-identity),
threat model A8, R12, R17, EN-6, M2-8.

## What is stored where today

| Secret | Owner | Where (before this change) | Code |
| --- | --- | --- | --- |
| Device key (Ed25519 seed) and every current and retired X25519 secret | the device (A or B) | one entry, `<data dir>/keys/identity.key`, JSON (`StoredIdentity`, `v: 1`) | `batonly-core` `crypto.rs` `DeviceIdentity`, through the `KeyStore` trait; `FileKeyStore` in `crypto/keystore.rs`; opened by `batonly-relay-client` `DataDir::key_store` |
| A device key rotation's pending key (new Ed25519 seed and its X25519 secret; #220, added after this change) | the device, only while it rotates its device key | entry `identity-pending` in the same `keys/` store as the identity (`StoredPending`, `v: 1`), so the same file (`0600` on macOS and Linux, `keystore.rs:508-522`; on Windows no mode is set) or OS key store item; marked sent before the rotation is first queued, after which it is never discarded; removed from the key store on promotion or discard, overwrite best effort; after a promotion it is removed only once the temporary files of interrupted writes are (a temporary file that can't be overwritten and removed keeps it, and every load tries again; meanwhile a new rotation is refused with "try again", on every platform, `pending.rs:35-38, 483-503`); removing the old device key here does not reach a peer that never applied the rotation (one the user stopped waiting for, or one that refused or missed it): that peer still trusts the old key, so whoever holds it can still reach that peer as this device until its user removes the pin, and the user should unpair this device on that peer (`KeyStore::shred`: the file as it is now is zeroed before it is unlinked; copies earlier writes left by rename, SSD and copy-on-write blocks, snapshots and backups are not reached) | `batonly-core` `crypto/pending.rs` |
| A's OpenRouter management key | A | `<data dir>/openrouter-mgmt` (one line) | `batonly-client` `credentials/management_key.rs`: `ManagementKeyStore` trait, `FileKeyStore` (#416); read by `OpenRouterProvider::from_key_file` (CLI, app backend) |
| Mode 3 `stream_secret`s | B (and A later) | entries in the same `keys/` store | `batonly-connector` `mode3/record.rs` (`Arc<dyn KeyStore>`) |
| Peer and profile tokens, runtime config with B's keys | B | files the runtimes read (`openclaw.json`, Hermes `.env`) and connector files | `batonly-connector`, `batonly-proxy` |
| Retired-key hold rows (#22) | A | sqlite | `batonly-client` requester store; not secret, stays in sqlite |
| A's own device key rotation state (#220; added after the move to the OS key store, and kept in sqlite, not in the key store) | A, while it rotates its device key and until its peers applied it | sqlite, `meta` row `requester/own_rotation`: the core's `OwnRotation` (device IDs, `at`, each peer's progress), the relay URL, the rotation's encryption key statement (public, signed by the new key), the outbox rows and probes it names, and the peers that get a notice; no secret: the keys stay in the key store's `identity-pending` entry until promotion. The outbox note beside each rotation row keeps the rotation body in the clear (public: device IDs, `at`, the new key's public statement, signatures); notices that a peer may still trust the old key are `meta` rows `requester/old_key_notice/<device ID>` (public) | `batonly-client` `requester/own_rotation.rs` |

Public keys, statements, peer pins and everything else stay where they are.
The identity entry's format (`StoredIdentity` JSON) does not change: only
where its bytes live.

## Scope of this change

- `batonly-core`: a backend seam for the OS key store (`SecretBackend`), the
  native backend (feature `os-key-store`), an in-memory fake, and
  `DeviceKeyStore`, a `KeyStore` that keeps its entries either in the OS
  store or in the key files (`0600` on macOS and Linux, `keystore.rs:508-522`;
  Windows sets no file mode) and moves them from the files to the OS
  store.
- `batonly-relay-client`: `DataDir::key_store` returns a `DeviceKeyStore`.
  Every program that opens a data directory follows wherever its secrets
  are. Only processes that opt in move them
  (`set_key_store_preference`).
- `batonly-client` and A's entry points: the desktop app and `batonly task`
  opt in, so A's identity and encryption keys move. A's management key goes
  through the existing `ManagementKeyStore` trait (`DataDirKeyStore`).
- **B's connector opts in (#470).** Every process that runs the daemon
  calls `batonly_connector::daemon::init_key_store()` (which sets
  `set_key_store_preference(Auto)`) before it opens a key: the standalone
  `batonly-connector` and `batonly connector run`, which is also what a
  service runs. One helper, so a new entry point has one call to add. B's device
  and encryption keys, its Mode 3 `stream_secret`s and a key change's
  pending key (#279) live in the OS key store like A's, with the same
  fallback ([Fallback](#fallback)). Its other subcommands (`agent`,
  `instance`, `tunnel attach`) don't opt in: they follow a directory that
  was moved already. Tests and gate scripts keep `BATONLY_KEY_STORE=file`
  (CI sets it for the whole workflow; the live-test scripts set it for
  every data directory).
- **Runtime files are not moved (owner decision 1 Dec 2026, #470 part 2
  cut).** The peer and profile tokens, `openclaw.json` and the Hermes
  `.env` (`A2A_PEER_TOKENS`, the per-start listener name) are read from
  disk by the runtime, and passing them in by environment or stdin would
  mean following each runtime's design. **Runtime requirement:** a file the
  runtime reads for a token is owner-only (`0600` in a `0700` folder on macOS
  and Linux; an owner-only access list on Windows), and the OS account is
  the boundary, as the [threat model](../security/threat-model.md) says. The
  key store checks the owner and mode of its own files on macOS and Linux
  (`keystore.rs:290-304, 474-499`). The connector also reads a runtime's file
  for its content: it re-reads Hermes's `config.yaml` and checks it
  (`runtime/hermes/profile.rs:3507` `verify_with`, read `:3516`, check
  `:3537`). A Hermes home is made `0700` on macOS and Linux
  (`runtime/hermes/profile.rs:2282-2284`) and the connector writes its files
  there `0600` (`:1530-1545`). Per-requester Hermes copies are refused on
  Windows (`PER_REQUESTER_ON_WINDOWS` is `false`,
  `runtime/hermes/instances/mod.rs:183`; `docs/protocol/instances.md:614`).
  Mode 1's model key is held only in the connector's proxy memory.

## Crate

`keyring-core` 1 with the per-platform stores of the same project
(open-source-cooperative/keyring-rs), all `MIT OR Apache-2.0`:

| OS | Crate | Backend |
| --- | --- | --- |
| macOS | `apple-native-keyring-store` (feature `keychain`) | login keychain, generic password items |
| Windows | `windows-native-keyring-store` | Credential Manager, generic credentials (DPAPI under the user's logon) |
| Linux and other Unix | `zbus-secret-service-keyring-store` (`rt-async-io-crypto-rust`) | Secret Service over D-Bus (GNOME Keyring, KWallet), pure Rust, encrypted session |

This is what the `keyring` crate (v4) bundles; its own docs tell
applications to link `keyring-core` and the stores directly. Our code has
no `unsafe` (the workspace forbids it); the platform crates hold it.

Alternatives looked at: `keyring` v4 itself (the same code plus a CLI
feature set we don't need), `secret-service` / `security-framework` /
`windows-sys` directly (three bodies of platform code to own and test, for
no gain), `dbus-secret-service` (needs libdbus at build time; zbus doesn't),
and an encrypted file whose key alone is in the OS store (not chosen:
the secret bytes would stay in a file that backups copy; see risks).

## Behaviour per OS

- **macOS.** Items in the login keychain, service `batonly-keys`, account
  `<store id>.<entry>`. The item's access list trusts the program that
  created it; another program (the CLI after the app made the item, or any
  rebuilt unsigned binary) gets a Keychain prompt once and "Always Allow"
  remembers it. A locked keychain (SSH session without a GUI login) cannot
  be read: see fallback.
- **Windows.** Generic credentials, target `<store id>.<entry>.batonly-keys`,
  protected by DPAPI for the logged-on user. Any process of that user can
  read them, as with every Credential Manager secret: this fixes the
  folder-ACL problem, not same-user malware. Blob limit 2560 bytes: an
  identity is about 480 bytes plus about 400 per retired encryption key, and
  at most three keys are kept (30-day lifetime, 45-day keep), so about
  1.3 KB (a test pins it under three quarters of the limit). A larger
  secret is refused before it is sent, with a clear error (Windows only,
  `os_store.rs:208-210, 268-274`).
- **Linux.** Secret Service items with attributes `service=batonly-keys`,
  `username=<store id>.<entry>`, in the default collection. Unlocked with
  the desktop session. Headless machines usually have none: fallback.
  Without `DISPLAY` or `WAYLAND_DISPLAY` (SSH), `Auto` doesn't ask the
  Secret Service at all, so no unlock prompt can hang a command
  (`device_store.rs:392-401`).

## Fallback

`DeviceKeyStore` decides per data directory, recorded in
`keys/key-location.key` (not secret: a version, a state, the service name,
a random store ID and whether the OS store holds the identity). Fields a
later build adds are ignored; `v` changes only when the meaning does.

- **No record** (files): entries are files, exactly as before: created `0600`,
  not followed through a link, and checked for owner and mode on every read on
  macOS and Linux (`FileKeyStore::get`, `keystore.rs:551-568`, calling the
  checks at `keystore.rs:290-304, 474-499`; the mode at `:508-522`). Windows
  sets and checks no file mode; the files rely on the data folder's owner-only
  access list (`device_dir.rs:1037-1066`). On Windows, a data folder outside the
  user profile gets a warning, once per process, that files already in it may
  keep the access they had (`device_dir.rs:629-631`, `:1515-1519`); macOS and
  Linux give none (`:692-696`).
- A process that **prefers the OS store** (`Auto`) checks it works (write,
  read back, delete a probe item, within 15 s; a store that timed out is
  not asked again by the same process, `device_store.rs:18, 274-320`. Only
  the probe is timed: the copies that follow it are not). If it doesn't (no Secret
  Service, locked keychain, CI), or anything in the move below fails before
  its commit point, the secrets stay in files and the program prints a
  warning naming why (`device_store.rs:372-384`); items already copied are
  deleted again and the record is removed, as if the move was never tried
  (`device_store.rs:425-455`). `BATONLY_KEY_STORE=file` turns moving off;
  `BATONLY_KEY_STORE=os` makes an unusable OS store an error
  (`device_store.rs:377`). All of this holds on macOS, Linux and Windows.
- **Record says OS** (all platforms; reads `device_store.rs:550-560`, writes `:565-579`, deletes `:582-594`): every read, write and delete goes to the OS store. If it
  can't be reached, that is an error, never a quiet return to files: a
  key already in the OS store is never downgraded, and no new identity is
  made in its place. Once the identity is there (moved, or first saved
  there, or found there by a later start when the record lacks the note),
  the record says so, and an identity missing from the OS store
  (the keychain reset, the item deleted) is an error (restore the key store
  from a backup; do not delete `keys/key-location.key` or the data folder,
  because that makes a new identity and every pairing is lost), never "no
  identity yet". Errors say what to do: unlock the
  keychain (`security unlock-keychain`, "Always Allow" once from a GUI
  session) or, before a move, `BATONLY_KEY_STORE=file`.

### B's connector: launchd, systemd, SSH and other headless starts

`batonly connector doctor` has a `Key storage` row (it reads
`keys/key-location.key`, never the keys, and moves nothing; on macOS and
Linux, opening `keys/` creates and removes one short-lived
`.probe-*.tmp` file in it to learn the user's ID, `keystore.rs:295,
530-538`).

- **A new B** whose connector starts in a login session makes its identity
  in the OS key store at once. **An existing B** moves its files at the
  next start, byte for byte ([Moving](#moving-existing-files-migration)).
- **macOS.** A launchd agent in the user's login session reaches the login
  keychain. A start where it is locked or absent (SSH without a GUI login,
  before login, a system daemon) makes the probe fail: before a move the
  keys stay in files and the log says why (the connector waits at most 15 s
  once per process); after a move the connector does not start and its error names
  `security unlock-keychain` ([Failure modes](#failure-modes-what-the-connector-says-and-does)). The doctor row does not catch that (it reads no
  keys, so a locked keychain looks like a pass); it fails only when the OS
  store can't be opened at all. `security unlock-keychain` first, then start
  it again.
- **Linux.** No `DISPLAY` or `WAYLAND_DISPLAY` (a systemd service, SSH): the
  Secret Service is not asked, no prompt can hang the start, and the keys
  stay in files. That is the normal state of a server, not a fault, and the
  doctor says "owner-only files". A B that was moved from a desktop session
  and later started headless can't read its keys: the same failure as macOS.
- **Windows.** Credential Manager works for a connector started by the same
  user (a logon task or service run as that user); a service run as another
  account has its own store and never sees the moved keys.
- **The one way out is to restore the key store from a backup**, never
  deleting the record or the data folder: without `key-location.key` a new
  identity may be made and every pairing is lost
  ([Missing store](#2-a-missing-store)).

## Moving existing files (migration)

Under the store's file lock (`keys/.lock`, which all processes already
take for read-modify-write):

1. Write the record with state `moving` and a new store ID (kept on retry,
   so a crash leaves no orphan items under several IDs).
2. For each entry file: put it in the OS store, read it back, compare.
   An item already there with other bytes is never overwritten, on every
   platform (so a planted record or file can't replace a stored identity;
   `device_store.rs:321-335`). Any difference
   or error stops here: the copies made are deleted and the files stay the
   truth. The record is removed too, unless the OS store already held
   something different (a conflict) or a copy couldn't be deleted: then it
   stays, state `moving` with the same id, so a later attempt reuses the id
   instead of moving files in beside it or leaving copies orphaned.
3. Write the record with state `os` (the commit point, an atomic rename).
4. Write the marker for older builds (below).
5. Remove each file: overwrite with zeros, sync, unlink, sync the folder
   (`keystore.rs:437`; best effort, see Risks left).

Each step is idempotent. A crash before 3 leaves the files in charge and
the next start redoes 2 under the same ID. After 3, every start finishes 5:
a file whose bytes equal the OS copy is removed; one the OS store lacks is
moved; one that differs is left in place with a warning (only an older
build could have written it); an all-zero file (a shred a crash cut short)
and temporary files of an interrupted write (`.<entry>.<hex>.tmp`) are
overwritten and removed. A failure in this tidying is a warning, retried
at the next start: the OS copy is already the truth. A temporary file
that can't be overwritten and removed does not stop the rest of the
tidying; it is named in that warning and tried again. Processes already running follow the record
on their next operation, since it is read every time.

A's management key moves the same way when its `ManagementKeyStore`
(`DataDirKeyStore`) is used and the data directory's record says OS: the
`openrouter-mgmt` file is read with the usual checks, put in the OS store,
read back, then overwritten with zeros and removed. Dropping a new `openrouter-mgmt` file into the
data directory still works: it is moved in on next use. A file
named by `--openrouter-mgmt-key-file` / `BATONLY_OPENROUTER_MGMT_KEY_FILE`
is the user's own and is read in place, never moved, unless it is the data
directory's own `openrouter-mgmt` (the path decides, not how it was named).

## Downgrade (one-way door)

An older build reads only `keys/identity.key`. After the move it would find
nothing and make a new identity, silently replacing the device. To stop
that, step 4 writes `keys/device-key.key` with a short non-secret note.
Older builds treat that name as a store from an earlier format and refuse
to start (`LegacyStore`, `crypto.rs:96-99, 1199-1210`; on every platform, as the
marker is an ordinary file) instead of making a new identity. Newer builds
ignore the note. So a downgrade fails loudly; it doesn't fork the identity.

Moving back to files is not built. **This is a one-way door for the phase
PR**: once a device's secrets are in the OS store, only a build with this
change can use them. Undo by hand is possible (the entries are ordinary
keychain items) but not supported.

## Forgetting a device's items

There is no `batonly` command for it yet. The items are named
`<store id>.<entry>` under the service `batonly-keys`, with the store ID in
`keys/key-location.key`. To remove them (uninstall, or a device being
thrown away), quit Batonly first, then:

- macOS: `security delete-generic-password -s batonly-keys -a <store id>.identity`
  (repeat for `<store id>.openrouter-mgmt` and any other entry), or delete
  the `batonly-keys` items in Keychain Access.
- Windows: Credential Manager, Windows Credentials, the entries named
  `<store id>.<entry>.batonly-keys`; or `cmdkey /delete:<that name>`.
- Linux: `secret-tool clear service batonly-keys username <store id>.<entry>`.

Then the data directory can go. Deleting the items alone makes the device
refuse to start (its identity is missing), by design (on every platform,
`keystore.rs:44-49`, `device_store.rs:551-557`).

## Memory

Secrets are `Zeroizing` in our code (as before). The `keyring-core` API
returns a plain `Vec<u8>`; we move it into `Zeroizing` at once. The macOS
and Secret Service crates' own internal copies are not wiped (residual,
same as mvp-decisions "Wiping secrets from memory is best effort").

## Tests

- `MemorySecretBackend`, an in-memory fake that can be made unavailable or
  to fail a read-back, drives every `DeviceKeyStore` test: fresh store,
  migration, crash at each step (by building the intermediate states),
  re-runs, an unavailable OS store before and after the move, a copy that
  fails part way (the move undone, files kept), an identity gone from the
  OS store (an error, not a new identity), a planted record and file (the
  stored identity is not overwritten), crash leftovers, a record from a
  later build, the largest identity against the Windows limit, the
  older-build marker, and the management key's move (its file overwritten
  before removal).
- Live tests against the real OS store run only with
  `BATONLY_LIVE_KEYSTORE=1`, never in CI. They use a service named
  `batonly-test-<random>`, never `batonly-keys`, and delete every item they
  made. They never read or write the user's own items.
- No test and no library default moves anything: only the desktop app and
  `batonly task` set the preference, so test data directories stay files.
  Tests that run the `batonly` binary set `BATONLY_KEY_STORE=file`, as must
  any script that runs `batonly task` on a throwaway data directory (exit
  gates, CI): otherwise it leaves items in that user's key store.

## Failure modes: what the connector says and does

Read from the code at the tip of the phase branch; each claim names where.
Nothing here was run against a real locked keychain: where the code has two
outcomes (the keychain answers "locked", or it waits on a prompt), both are
given.

**Common ground.** "Start" is `batonly-connector` or `batonly connector run`;
both set the key store preference to `Auto` first (`daemon/mod.rs:8504`,
`main.rs:428`, `batonly-cli/src/connector.rs:608`). A start that fails prints
`error: <text>` and exits with 2 (`main.rs:451`; the CLI's `fail`,
`connector.rs:521`, `USAGE` is 2 at `batonly-cli/src/main.rs:125`). Under a
service, a failed exit is started again: launchd after a 30 s throttle
(`service.rs:51, 375, 378`), systemd with `Restart=on-failure` and
`RestartSec=30` (`service.rs:414-415`). A start that finds its keys only
warns when they stay in files: `warning: <notice>` once per folder and
process (`device_dir.rs:1478-1484`).

**What the doctor row can say** (`doctor.rs:395-436`; `recorded_location`,
`device_store.rs:231-238`). Each claim below names the state it holds in:

| State of `keys/` | Row |
|---|---|
| folder absent | nothing (`doctor.rs:398`) |
| folder there, record absent or `moving` | pass, "owner-only files" (`doctor.rs:399-400, 421`) |
| record says OS, backend made | pass, "in <store>"; no key is read (`doctor.rs:402-407, 428`) |
| record says OS, backend cannot be made | fail (`doctor.rs:431-436`) |
| record unreadable or newer; on macOS and Linux also an unsafe folder or record owner or mode | fail (`doctor.rs:408-412`) |

### 1. A locked keychain

*Keys still in files* (no record, or a move that did not finish):

- The probe writes, reads back and deletes a test item within 15 s
  (`device_store.rs:18, 274-320`). A keychain that answers "locked" fails it
  with `no access (is it locked?): ...` and the hint "run `security
  unlock-keychain`, and from a GUI session click "Always Allow" once"
  (`os_store.rs:183, 200`). One that waits on a prompt is cut off:
  `<store> did not answer within 15 s (waiting to be unlocked?)`
  (`device_store.rs:285-291`), and the same process does not ask it again
  (`device_store.rs:293`).
- With `Auto` the secrets stay in files, the start goes on, and the log says
  `warning: the OS key store can't be used (<why>); secret keys stay in
  owner-only files in <folder>` (`device_store.rs:372-384`). Items a failed
  attempt already copied are deleted again (`device_store.rs:425-455`).
- With `BATONLY_KEY_STORE=os` the same failure is an error and the start
  fails (`device_store.rs:377`).

*Keys moved* (the record says OS):

- Opening the folder does not touch the OS store when the identity flag is
  set and only the old-build marker file is left (`device_store.rs:352,
  485, 497`). The first read of the identity does, and fails. The start
  stops with `error: device identity: OS key store: no access (is it
  locked?): ... (if the keychain is locked, run `security unlock-keychain`,
  ...)` (`daemon/mod.rs:2584-2585`). There is no fallback to files and no
  new identity (`device_store.rs:551-560`). The hint's last clause (set
  `BATONLY_KEY_STORE=file`) is for secrets "not moved yet" and does not
  help after a move (`os_store.rs:200`). A service is started again, no sooner
  than every 30 s, until the keychain is unlocked.
- If a key change was under way, the first read is earlier and the text is
  `not starting: the key store cannot be read: ...`
  (`own_rotation.rs:415-419`, `daemon/mod.rs:2581-2582`). Without one it
  returns before reading the store (`own_rotation.rs:415-417`).
- `batonly connector doctor`, with the record saying OS and the keychain
  locked, passes `Key storage` ("in the macOS login keychain. The doctor does
  not read the keys") because it reads only the record and whether the OS
  store backend can be made (`doctor.rs:402-407, 425-429`).

### 2. A missing store

- **No OS store here, nothing moved.** Linux without `DISPLAY` or
  `WAYLAND_DISPLAY` under `Auto`: the Secret Service is not asked, the keys
  stay in files, and the log says `no graphical session (neither DISPLAY nor
  WAYLAND_DISPLAY is set), so the Secret Service is not asked; secret keys
  stay in owner-only files in <folder> (BATONLY_KEY_STORE=os moves them
  anyway)` (`device_store.rs:392-401`). A Secret Service that is not on the
  session bus, or a build without the `os-key-store` feature (`this build
  has no OS key store support`, `os_store.rs:308`), fails the probe and
  gives the same `can't be used` warning as above. With the folder there and
  the record absent or `moving`, the doctor row passes with "owner-only
  files" (`doctor.rs:399-400, 421`; `device_store.rs:231-238`).
- **Moved, and the store cannot be reached now** (a headless start after a
  desktop move): an error, as in 1 (`device_store.rs:551-560`). With the record
  saying OS, the doctor fails the row only when the OS store backend cannot
  be made at all (`doctor.rs:402-407, 431-436`); a locked store that can be
  made passes.
- **The store works but the identity item is gone** (keychain reset, item
  deleted): while the record says the identity is there, the read fails with
  `the OS key store no longer holds this device's identity; restore the key
  store from a backup. Do not delete keys/key-location.key or the data
  folder: that makes a new identity, and every pairing is lost
  (docs/dev/key-storage.md)` (`keystore.rs:44-49`,
  `device_store.rs:551-557`). No new identity is made. The desktop app says
  it in Dee's words for the platform (`key_store_identity_gone`: "Batonly's
  keys are gone from your Mac's keychain, so sharing can't start" on a Mac,
  "from Windows Credential Manager" on Windows; the same restore-from-a-backup
  step, then "Check again" or "Send feedback" in Settings; in the app's own
  window, whose box has only "Copy details", the step is: put the backup back,
  quit Batonly and open it again, and if the box comes back, press "Copy
  details" and tell us with "Send feedback" in Settings). With the record saying OS and the backend made,
  the doctor passes (`doctor.rs:402-407, 428`).
- **`keys/key-location.key` gone, items still in the OS store.** The move
  leaves the old-build marker `device-key.key` in `keys/`
  (`device_store.rs:497, 530`), so `keys/` is still there with no record. The
  start then depends on the preference:
  - `Auto` (the connector, `daemon/mod.rs:8504`) with a usable OS store: no
    record, so it makes a new store id with nothing to move
    (`device_store.rs:357-366`). The identity read finds nothing and the
    connector makes a new identity (`crypto.rs:1064-1066`); the old items are
    orphaned and every pairing is lost.
  - The `Files` preference (the other CLI commands) or an OS store that
    cannot be used: the marker is read as an old build's store and the start
    fails with `LegacyStore("device-key")` (`crypto.rs:96-99, 1199-1210`; test
    `device_store.rs:1004-1018`). No new identity is made.
  - The doctor, in this state (record absent, `keys/` present): it passes
    `Key storage` with "owner-only files in <folder>"
    (`doctor.rs:399-400, 418-424`), because `recorded_location` returns
    `Files` for a folder with no record (`device_store.rs:231-238`). That is
    wrong for these keys, which are in the OS store. The doctor is silent only
    when the whole `keys/` folder is gone (`doctor.rs:398`).
- **The record is damaged or from a newer build:** `<folder>/key-location.key:
  not a key location record this build understands`
  (`keystore.rs:52-54`, `device_store.rs:133-143`). The doctor fails the row
  ("the connector does not start while it can't tell where its keys are",
  `doctor.rs:408-412`) whenever `recorded_location` returns an error, on every
  platform (a record this build cannot read, `device_store.rs:231-238`).

### 3. A moved data folder (same computer)

- **Keys in files.** Nothing in `keys/` names its path. *On macOS and Linux*
  the folder and every file must be yours and closed to others; otherwise
  the start stops with `key store: <path> is a symlink, not owned by this
  user, or accessible to other users; expected a real file with mode 0600
  (directory 0700)` (`keystore.rs:26-31, 474-499`, `device_dir.rs:1476`). The
  doctor, on macOS and Linux, reads only the folder and `key-location.key`:
  it fails the row with the same text when one of those is unsafe
  (`doctor.rs:408-412`), and says nothing about the other key files. *On
  Windows* the key files are not checked for owner or mode
  (`keystore.rs:290-304`; the checks at `:474-499` are Unix only). What
  protects them is the data root: it is made owner-only through its access
  list, and the start refuses a folder that belongs to another account
  (`device_dir.rs:1037-1066`, `batonly_winpipe::acl::ensure_owner_only_dir`).
  A copy that moves the files out of that folder gets no check at all.
- **Keys in the OS store.** The items are named by the record's service and
  random store id (`<id>.<entry>`), not by the path (`device_store.rs:76-92`),
  so a moved folder finds them. A *copy* that is used while the original
  stays shares them: the id is made when a folder first tries to move its keys
  (`device_store.rs:357-362`), and a copied record repeats it, so one folder's key change or new encryption
  key is what the other reads (`device_store.rs:81-83`, where the "never share"
  comment holds only for folders made separately).
- **The start is not pointed at the moved folder.** Without `--data-dir` or
  `BATONLY_DATA_DIR` the root is `~/.config/batonly` if it holds a
  connector, else `~/.config/batonly-provider` (`device_dir.rs:1284-1289,
  1372-1400`). The start
  then finds an empty `keys/` and makes a new identity. If both default folders hold a connector, it refuses:
  "Batonly won't pick one" (`device_dir.rs:1386-1392`).
- **On Windows, a folder outside the user profile** gets a warning once per
  process (`device_dir.rs:1517`).

### 4. Copied keys on a second computer

One device per user is the MVP rule (`docs/protocol/README.md:63, 102`;
`docs/security/threat-model.md:22`): a second computer holding the same keys
is not a supported set-up. What the code does:

- **Files.** The copy works as a key: the second computer reads the same
  identity and has the same device ID. The relay keeps one live connection
  per device and closes the older one with 4009 (`docs/protocol/relay.md:12,
  243`). The connector has no special case for 4009 (the code only defines
  the number, `frames.rs:54`); an ended session is logged (`relay closed` or `relay
  disconnected`, `relay.rs:342-347`) and the connector reconnects with a wait
  of 250 ms to 60 s (`relay.rs:33-36, 184, 227`). Two
  connectors on one identity therefore keep taking the connection from each
  other. On macOS and Linux, a copy that loses the owner or the
  mode (a zip, a file share) fails as in 3; on Windows no such check is made.
  The doctor does not look for any of this.
- **OS store.** A copied folder holds the record and the old-build marker,
  not the keys (`device_store.rs:497, 530`). On the second computer
  opening succeeds, the identity read finds nothing under the copied id and,
  as the record says the identity was there, fails with `the OS key store no
  longer holds this device's identity ...` (`device_store.rs:551-557`). The
  start stops (`daemon/mod.rs:2584-2585`), the doctor passes
  (record copied with state OS and the backend made, `doctor.rs:402-407,
  428`), and the way out is the text's: restore the key store from
  a backup (not a fresh data folder: that is a new identity). The code gives no way to carry the keys from one OS store to
  another.

**Not walked:** a keychain that locks while the connector runs (the identity
is read at start; later reads of the store in `own_rotation*.rs` and
`enc_key.rs:55` were not traced), and what a copied folder's pairings do on
the second computer.

## Risks left

- Same-user malware can still ask the OS store on Windows and Linux (and on
  macOS after a user clicks "Always Allow"). The OS store raises the bar
  from "read a file" to "use the platform API", and keeps the secrets out
  of file backups and sync.
- The login keychain and Credential Manager are themselves backed up
  (encrypted with the user's password). A retired key deleted from the
  item can survive in an old keychain backup.
- Overwriting a file before unlinking does not reliably erase it on SSDs,
  APFS or snapshotting file systems: old copies of `identity.key` in Time
  Machine or snapshots taken before the move remain.
- A Mac reached over SSH with a locked keychain can't start A's side once
  the move happened (`security unlock-keychain` first).
- Unsigned or ad-hoc-signed builds of the CLI get a Keychain prompt after
  each rebuild.
- **B on macOS: other programs than the connector** (`batonly` commands run
  on B's data directory, the app) get a Keychain prompt for the items the
  connector made, once ("Always Allow"), and fail over SSH with a locked
  keychain. A B that pairs and checks from the command line should run them
  in a login session.
- **The log export does not scrub moved keys (#470, open).** `batonly logs`
  removes the values of the files in `keys/` from the bundle it writes
  (`batonly-cli/src/logs.rs:389, 448`; the same on every platform). A directory whose keys moved has none there, so
  that scrub no longer covers them. Keys are never logged, so this is
  defence in depth lost, not a leak; it affects A's moved directory too.

