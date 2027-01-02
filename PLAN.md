# SailVault - Project Plan

Status: 2026-11-26 - Phases 1 to 6 are complete. Released: 0.2.0
(editing and Bitwarden import), 0.3.0 (new databases, private storage,
pre-Harbour review fixes), 0.4.0 (KDBX 3.1 conversion), 0.5.0 (merging
copies and Nextcloud sync), 0.5.1 (a shorter pulley menu with a settings
page), 0.5.2 (fixes from the security review before the submission),
0.5.3 (fixes found while preparing the store listing), 0.6.0 (files
from a memory card, after the first store feedback) 0.7.2 (strength
estimate for a new master password and for entry passwords; 0.7.0 and
0.7.1 were tagged but not released) and 0.8.0 (password report), all
tested on the Jolla Phone, 0.8.1 (one reworded sentence on the
report page; submitted 2026-11-28, waits for QA) and 0.8.2 (entries can
be left out of the report on the phone; submitted 2026-11-29, replacing
0.8.1 in QA) and 0.8.3 (AES-KDF files open in KeePass 2 again; submitted
2026-12-04, replacing 0.8.2 in QA). 0.5.3 was submitted to Harbour on 2026-10-04 (Phase 6),
passed QA and is in the Jolla Store (as of 2026-11-25).

## 1. Goal

A native, open-source password manager for Sailfish OS, published in the
Jolla Harbour store. The phone holds the primary database as a standard
KeePass KDBX4 file, which KeePassXC on a PC opens through Nextcloud sync.
Users of Bitwarden or Vaultwarden switch by importing an export.

- Package name: `harbour-sailvault`
- Primary target: Jolla Phone (2026), aarch64, Sailfish OS 5.2
- Secondary targets: armv7hl and i486 (emulator), once the primary target works

## 2. Success criteria

| # | Criterion | Measured by |
|---|-----------|-------------|
| 1 | In Harbour | RPM passes the Harbour validator in CI and Jolla QA accepts it |
| 2 | Secure unlock | Database unlocks with master password and optional key file; KDF runs in the Rust core off the UI thread; key material only in RAM and zeroized on lock; auto-lock on timeout and device lock |
| 3 | Lossless KeePassXC round trip | A file written by KeePassXC, opened, edited and saved by SailVault, and reopened by KeePassXC loses nothing: entries, history, attachments, custom data, unknown XML, KDBX minor version |
| 4 | No data loss on sync | Concurrent edits on phone and PC merge like KeePassXC; the phone never overwrites a changed remote file without merging |
| 5 | Fast cold start | Unlock page visible < 1 s after tap; entry list visible < 0.5 s after key derivation with 1000 entries; KDF time measured separately |
| 6 | Native UI | Silica components only; passes the Sailfish UI "Definition of Done" checklist |

Baseline (Phase 1): the empty app reaches its first frame about 400 ms after
a direct launch on the Jolla Phone, leaving about 600 ms for the unlock page.
Measure with `tools/measure-startup.sh`.

## 3. Positioning (as of 2026-10)

Guiding principle: security is never traded for features. A convenience
feature that weakens the security model is not built, or only as an explicit,
documented opt-in.

KeePass on Sailfish (research 2026-10-03, not tested first-hand):

| App | State | Gap |
|-----|-------|-----|
| ownKeepass 1.2.6 (Harbour) | Released 2019, upstream archived, armv7hl/i486 only | No aarch64 build, unmaintained |
| ownKeepass 2.x (Chum) | Active fork, KDBX4, TOTP since 2026-09 | `Sandboxing=Disabled`, shared libsodium/libargon2: not Harbour-compliant; no built-in sync |
| KeePassRX (OpenRepos) | First release 2026-08, KDBX 1-4, key files, TOTP | Read-only; AGPL; Harbour status unknown |

No sandboxed app in Harbour can write KDBX4 today. Bitwarden clients
(BitSailor, SailWarden) need a server and, in their Harbour builds, have no
fingerprint unlock either.

SailVault competes on:

- **Harbour-native KeePass**: sandboxed, aarch64, writes KDBX4 losslessly
- **Easy switch**: import from Bitwarden/Vaultwarden exports
- **Sync without a server product**: KDBX file on the user's Nextcloud, merged like KeePassXC
- **Trust**: open source, documented threat model, no network except the user's own Nextcloud
- **Sailfish-native UX**: Silica conventions, not ported from another platform

Lessons from the Bitwarden clients (desk research 2026-10-03), still valid:

| Gap seen elsewhere | SailVault answer |
|--------------------|------------------|
| Whole decrypted vault passed to QML/JS (BitSailor) | Plaintext stays in the Rust core; QML gets list titles and only the field being shown |
| PIN as UI check only, no idle lock (BitSailor) | Real KDF on every unlock; idle and device-lock auto-lock; keys zeroized |
| Clipboard cleared for some fields, timer dies with the app (BitSailor) | Every copied field clears; timer in C++; cleared on lock and exit |
| Slow with large vaults (SailWarden) | Search in Rust, C++ list model, measured with 1000+ entries |
| Android-style tab bars, custom toasts (both) | Pulley menus, page stack, system notices |
| Log files on disk (BitSailor) | No log files |

## 4. Non-goals

- Autofill into other apps or the browser (no Sailfish API, no daemons allowed in Harbour)
- Background or scheduled sync (Harbour allows no background services)
- Bitwarden/Vaultwarden server sync (import only)
- KDBX 3.x writing; KeePass 1.x (KDB) files
- A hardware key over USB (no Sailjail permission for it), setting a
  hardware key up or removing it (done in KeePassXC), and KDBX 3.1 files
  with a hardware key. Over NFC see section 14.
- Passkey provider; Android AppSupport integration
- TOTP code generation: password and second factor in one app turn 2FA into
  a single factor for anyone who gets the database and the master password.
  `otp` attributes from KeePassXC are kept losslessly and shown as hidden
  fields, but no codes are generated. A separate authenticator app may be a
  later, independent project.

KDBX 3.0 and 3.1 are read and converted to KDBX 4 when added (section 14).

## 5. Architecture

```
+--------------------------------------------------+
| QML / Silica UI                                  |
+--------------------------------------------------+
| C++ bridge (Qt 5.6)                              |
|  - QObject models exposed to QML                 |
|  - file I/O: atomic save, backups                |
|  - WebDAV to Nextcloud via QNetworkAccessManager |
|  - sync settings from an entry of the database  |
+--------------------------------------------------+
| Rust core (static lib, C FFI, no I/O)            |
|  - KDBX4 codec: KDFs, ciphers, HMAC blocks, XML  |
|  - lossless entry model, history, merge          |
|  - Bitwarden export import, search               |
+--------------------------------------------------+
```

| Decision | Rationale |
|----------|-----------|
| Rust core as static library | Memory safety for parsing and crypto, `zeroize`, links into the binary so the validator only sees allowed system libs |
| Core does no I/O | Unit-testable on the host; the C++ layer owns files and network |
| Own KDBX4 codec on established crypto crates | `keepass` crate: only 0.7.17 builds with Rust 1.75 and it drops attachments on save; newer releases need Rust 1.85+ and still drop unknown XML, force KDBX 4.1 and have an unstable merge |
| Building blocks for the codec | `chacha20`, `twofish`, `flate2` (pure Rust) and `quick-xml` have permissive licenses (checked 2026-10-03) |
| Core built outside the SDK | Rust 1.95 on the development computer, linked by `sfdk build`; the SDK has 1.75 (decided 2026-12-30, section 14) |
| Lossless XML model | Unknown elements and attributes are kept and written back; required for criterion 3 |
| KDBX file as the only storage | Standard format, readable by KeePassXC, the file is the backup |

State of the core (2026-10-03, Phase 4 Part A): 47 crates including dev
dependencies. The only Bitwarden code left decrypts password-protected
exports. `getrandom` (0.2 line) is the only system call the core makes; it
serves the seeds, IVs and inner stream key of every save, UUIDs and the
password generator.

## 6. Unlock design

1. The master password (and optional key file) form the KDBX composite key.
2. The KDF from the file header (AES-KDF, Argon2d, Argon2id) runs in the Rust
   core on a worker thread, with progress in the UI.
3. On lock, all key material and decrypted data are zeroized.

Fingerprint: not reachable from a Harbour app. The Phase 1 spike showed that
Sailfish Secrets only offers a Confirm dialog for DeviceLock collections on
the Jolla Phone; direct access to the fingerprint daemon or polkit is not
allowed in Harbour. Details: `docs/spike-results.md`. A convenience unlock
is only possible as an opt-in quick unlock with a PIN (section 14).

## 7. Data safety design

The phone holds the primary copy, so a writer bug can destroy real data.

- Save atomically: write a temporary file, verify it, then rename
- Verify every save by decrypting the written file and comparing the model
- Keep the last 3 versions as backups in the app's private data directory
  (`~/.local/share/de.tordenskjold/sailvault/backups/`), never next to the
  database; delete them when the master password or key file changes
- Since 0.9.0: next to the three, keep the version the last
  unlock really opened (`<name>-opened.kdbx`), written at the first save
  after that unlock in addition to the usual backup, and replaced only
  after a later unlock proved a newer file. It can be restored from the
  database list; the file a restore replaces is kept once, so a restore
  can be undone
- Every edit pushes the previous state into entry history and updates
  `LastModificationTime`; deletes go to the recycle bin by default
- Hard deletes write `DeletedObjects`; moves set `LocationChanged`
- Write back the KDBX minor version that was read (4.0 or 4.1)

## 8. Sync design

- The app syncs the KDBX file in its private storage with Nextcloud over
  WebDAV itself, only while it runs: on open, after save, and on pull-down.
  Harbour allows no background service, and no Harbour app can sync a
  folder for SailVault in the background either.
- Harbour check (2026-10-04, against
  https://docs.sailfishos.org/Develop/Apps/Harbour/Allowed_APIs/):
  `libQt5Network.so.5` and OpenSSL 3 (`libssl.so.3`, `libcrypto.so.3`) are
  allowed; Sailfish Secrets is allowed (Phase 1); Sailjail has the
  `Internet` and `Secrets` permissions. GhostCloud (`harbour-owncloud`,
  in the Jolla Store) is a WebDAV and Nextcloud client.
- Conditional requests: download with ETag, upload with `If-Match`
- If the remote file changed, download it, merge (UUID, then
  `LastModificationTime`, history union, `LocationChanged`, apply
  `DeletedObjects`), save locally, then upload
- Only the saved file is uploaded, so a change that is only in memory, also
  after a failed save, is saved first; if that fails, the sync fails
- The ETag and digest of the last sync belong to one stored database and are
  dropped when it is deleted or a new one takes its name
- The Nextcloud app password (revocable, but valid for all files of the
  account) is stored in an entry of the database (section 14)
- Known limit: if KeePassXC saves on the PC while the Nextcloud desktop
  client holds a newer version, Nextcloud creates conflict files outside
  the app's control; SailVault merges only the file at the synced path
- Known limit: KeePassXC's default merge ignores deletions, so a phone-side
  hard delete can return if the PC merges an older in-memory copy; the
  recycle bin default avoids this

## 9. Import design

- Bitwarden/Vaultwarden JSON, unencrypted and password-protected (PBKDF2 or
  Argon2id, HKDF, EncString type 2)
- The key of a password-protected export is derived from the export password
  and the salt stored in the export, not from the account email
- Account-restricted encrypted exports cannot be decrypted offline and are
  rejected with a clear message
- Field mapping follows KeePassXC's Bitwarden importer, so imported files
  look the same as files imported in KeePassXC
- Unencrypted import files: warn, and offer to delete the file after import
- Export format and field mapping are documented in `docs/bitwarden-export.md`
- Test vectors are real password-protected exports (PBKDF2 and Argon2id),
  generated independently of the core with OpenSSL

## 10. Harbour constraints

- Name prefix `harbour-`, everything except binary, desktop file and icons under `/usr/share/harbour-sailvault`
- Only libraries and QML imports from the Harbour allowlist; anything else is statically linked
- Sailjail permissions, minimal, each added with a reason: Internet
  (Nextcloud sync), Downloads and Documents (adding files, copies,
  imports), RemovableMedia (adding files and imports from a memory card)
- No daemons, no systemd units, no D-Bus services outside the app's own namespace
- Validator runs on every build
- No "KeePass" or "Bitwarden" in the app name or icon; marked as an independent app

## 11. Phases

### Phase 1 - Device spike (complete)

Results in `docs/spike-results.md`: SDK and target set up, Rust 1.75 static
library linked and running on the Jolla Phone (5.2.0.18), Harbour validator
passes, fingerprint not available to Harbour apps, cold start baseline about
400 ms.

### Cleanup after the direction change (complete, 2026-10-03)

- Removed everything that only existed for the Bitwarden server client
- Bitwarden code in the core reduced to the decryption of password-protected
  exports, now with the export's salt instead of the email
- Random-number interface and `getrandom` crate removed
- Server protocol notes turned into `docs/bitwarden-export.md`
- Test vectors replaced by real password-protected exports
- Verified after the cleanup: all tests pass, the target build with Rust 1.75
  works, the Harbour validator passes

### Phase 2 - KDBX4 read core (complete)

Scope:

- Outer header, VariantDictionary, KDFs (AES-KDF, Argon2d, Argon2id),
  ciphers (AES-256-CBC, ChaCha20, Twofish), HMAC block stream, gzip
- Composite key: password and key files (XML v1/v2, 32-byte, hex, hashed)
- Inner header, protected values, attachments
- Lossless XML model; entries, groups, history, meta, deleted objects
- Tests against the fixtures below and against independently generated vectors

Preparation (done):

- Crates checked, see section 5
- `tools/kdbx-fixtures/content.xml`: fake data with history, attachment,
  TOTP, custom fields, tags, nested groups, recycle bin and deleted objects;
  KeePassXC imports all of it
- `tools/gen-kdbx-fixtures.sh`: creates four test databases with
  `keepassxc-cli` and checks their format version: KDBX 3.1 and KDBX 4.0
  (AES-KDF, AES-256), each with and without a key file

Finding: `keepassxc-cli import` writes AES-KDF with AES-256 and picks the
format from the content: entry CustomData forces KDBX 4.0 (Meta CustomData
alone does not), without it the file stays 3.1. Other KDFs and ciphers need the KeePassXC GUI. KeePassXC may save
after every settings change, so GUI fixtures are edited in place on a copy.

Manual step (done 2026-10-03, verified from the file headers) - three KDBX4
fixtures, each a copy of `kdbx4-aes-aeskdf.kdbx` edited in the KeePassXC
GUI. Exact steps are in `core/tests/fixtures/README.md`:

1. Open the file in KeePassXC, password `sailvault-fixture`.
2. Database > Database Settings > Security > Encryption Settings > Advanced
   Settings.
3. Set the values from the table, confirm, then save (Ctrl+S).

| File | Format | KDF | Cipher |
|------|--------|-----|--------|
| `kdbx4-aes-argon2d.kdbx` | KDBX 4.0 | Argon2d | AES 256-bit |
| `kdbx4-chacha20-argon2id.kdbx` | KDBX 4.0 | Argon2id | ChaCha20 256-bit |
| `kdbx4-twofish-aeskdf.kdbx` | KDBX 4.0 | AES-KDF | Twofish 256-bit |

- Argon2 settings: 2 iterations, 8 MiB, 2 threads
- AES-KDF: 10000 rounds

Exit: the core opens every test database created with KeePassXC and exposes
all entries; nothing unknown is dropped from the model.

Result (2026-10-03, host only):

- `kdbx::Database::open` reads all five KDBX4 fixtures (AES-256, ChaCha20,
  Twofish; AES-KDF, Argon2d, Argon2id; with and without key file) and the
  tests assert their full content: fields, protected values, history,
  attachment bytes, tags, groups, recycle bin, deleted objects, custom data
- Wrong password, missing key file and tampered header or payload are
  rejected; KDBX 3.1 is reported as `Kdbx3Unsupported`
- The XML is a lossless element tree; not kept are XML comments, processing
  instructions and indentation between elements, none of which carry data
- KeePassXC adds its own `_LAST_MODIFIED` custom data item on import; the
  reader keeps it like any other item
- Builds with the target's Rust 1.75
- On the Jolla Phone: Argon2id with 64 MiB takes about 140 ms for 2
  iterations and 600 ms for 10; AES-KDF reaches 62 million rounds/s with
  the ARMv8 AES instructions (`aes_armv8` in `.cargo/config.toml`), 1
  million without; opening without the KDF takes 2 ms. Details in
  `docs/spike-results.md`

### Phase 3 - Read-only MVP (complete)

- Open a local KDBX file (picked from Documents or Downloads), unlock,
  auto-lock
- List, search, entry detail, copy with clipboard timeout
- Groups and tags as navigation and filters
- Cover with lock state and a lock action
- No TOTP codes (section 4)

Work order:

1. Search in the core
2. C FFI with opaque handles: open, entry list, single field on demand,
   search, lock
3. C++ bridge: unlock on a worker thread, list model, clipboard with timeout
   (cleared on lock and exit), auto-lock
4. Silica pages: unlock, entry list with search, entry detail, cover
5. Device test and measurements (criteria 2, 5, 6)
6. `docs/threat-model.md`

Status (2026-10-03): steps 1 to 4 are done. First device test on the Jolla
Phone (Sailfish OS 5.2.0.18) with the fixture `kdbx4-aes-argon2d.kdbx` copied
to Documents worked: picking the file, unlocking, group navigation, search,
entry page, copy and lock. Two bugs found on the
device and fixed before that: the unlock result was dropped (quintptr is no
Qt 5.6 metatype) and the entry list bound its model to itself in QML.
Verified on the device later the same day: clipboard
cleared after 30 seconds; a wrong password is shown at the password field;
the 1000-entry fixture unlocks, lists and searches without noticeable delay.
Measured: cold start to the unlock page 557 ms (median, target < 1 s); with
1000 entries the core opens the database in 33 ms after the KDF and searches
in about 2 ms (target: list < 0.5 s after key derivation). Details in
`docs/spike-results.md`. Threat model written (`docs/threat-model.md`).
Also verified on the device: auto-lock after 1 minute in the background with
"Locked automatically" on the unlock page, lock from the pulley menu and
the cover action, landscape. The 5-minute idle lock in the foreground uses
the same mechanism and was not tested separately.

Phase 3 is complete (2026-10-03).

Auto-lock defaults: 5 minutes idle in the foreground, 1 minute in the
background (another app or display off), manual lock from the pulley menu
and the cover. Locking on device lock would need a system D-Bus service,
which the sandbox does not allow; the background rule covers it.

Exit: usable as a daily read-only KeePass app on the Jolla Phone; criteria 2,
5 and 6 measured and met.

### Phase 4 - Write and import

Order (decided 2026-10-03): creating entries first, then editing and
deleting, then the Bitwarden import. A security review of the Phase 3 state
comes before any Phase 4 code.

Part A - create entries:

1. Random source in the core: the `getrandom` crate (Linux `getrandom`
   syscall), the only exception to the no-I/O rule; used for master seed,
   IVs, inner stream key, UUIDs and the password generator
2. KDBX4 writer: serializes the lossless XML tree, re-encrypts protected
   values with a new inner stream, inner header with attachments, gzip,
   HMAC block stream, outer header; writes back the KDBX minor version that
   was read. Which header values KeePassXC regenerates on every save (master
   seed, IV, inner stream key, KDF seed) is checked in `Kdbx4Writer.cpp`
   before implementing
3. Round-trip tests: read, write, read again yields an identical tree for
   every fixture; `keepassxc-cli` opens every written file and its export
   matches the original
4. New entry in the core: new UUID, KDBX4 timestamps, `Protected` flags
   from the database's MemoryProtection settings
5. Safe save in C++ (section 7): backup, temporary file, verify by
   decrypting it again, atomic rename; save right after the user accepts
6. UI: "New entry" in the pulley menu, an entry dialog (title, user name,
   password, URL, notes) and a password generator
7. Device test: create entries on the phone, open the file in KeePassXC

Status (2026-10-03): all steps are done. `Kdbx4Writer.cpp` confirmed that KeePassXC draws a new master seed,
encryption IV, inner stream key and KDF seed on every save
(`Database::setKey` with `updateTransformSalt`); SailVault does the same, so
the KDF runs once per save and the core keeps the composite key while
unlocked. Every fixture, including the 1000-entry one, reopens with an
identical tree and binary pool after a save, and the `keepassxc-cli` export
of the saved file equals the export of the original (apart from KeePassXC's
export-time `_LAST_MODIFIED` stamps). `keepassxc-cli show` reads an entry
that SailVault added to a subgroup. The core verifies each save by
decrypting the serialized file before handing it out. Saving in C++ follows
section 7; the backups live in `~/.local/share/de.tordenskjold/sailvault/
backups/`. The RPM builds without warnings and passes the validator.

Device test on the Jolla Phone (Sailfish OS 5.2.0.18), 2026-10-03: an entry
with a generated password was created in the fixture `kdbx4-aes-argon2d.kdbx`
on the phone. The saved file and the backup were fetched from the phone and
checked on the host: the backup is byte-identical to the previous file,
`keepassxc-cli` 2.7.12 opens the saved file and lists the new entry, and the
exports of backup and saved file differ only by that entry, whose timestamps
match the save time. Criterion 3 holds for a file changed on the phone.

Part B - edit and delete: history, recycle bin with remorse, hard delete
writes `DeletedObjects`.

Status (2026-10-03): done and device-tested. Editing follows
KeePassXC's `Entry::endUpdate`: the previous state becomes a history item,
modification and access times are set, and the history is trimmed to
`Meta/HistoryMaxItems` and `HistoryMaxSize` (KeePassXC sizes an item by its
attributes, auto-type, attachments, custom data and tags; SailVault counts
every text node and the attachments, about a hundred bytes more). Deleting
moves an entry to the recycle bin, which is created like KeePassXC's
`Database::createRecycleBin` when missing; an entry already in the bin, or
any entry while the bin is disabled, is removed and recorded under
`DeletedObjects`. Deleting a group moves it with everything in it to the
bin; a group inside the bin, the bin itself, a group holding the bin, or any
group while the bin is disabled is removed for good, recording its entries,
subgroups and itself like KeePassXC's `Group::~Group`; the root group is
refused. The entry dialog edits existing entries; the entry page and the
list offer "Edit" and "Delete" (groups: "Delete") with a remorse timer whose
text says whether the item is recycled or removed for good. `keepassxc-cli`
reads saved files with all these edits. Not in Part B: creating or renaming
groups, restoring from or emptying the recycle bin, a history viewer, and
deleting backups on a credential change (there is no credential change yet).

Device test on the Jolla Phone (Sailfish OS 5.2.0.18), 2026-10-03: entries
were edited and deleted, and a group was deleted from the list with the
remorse popup.

Part C - Bitwarden/Vaultwarden import:

1. Creating groups and moving entries between them (KeePassXC's
   `KdbxXmlWriter::writeGroup` layout and `Entry::setGroup`), so imported
   entries can be sorted on the phone; moving out of the recycle bin
   restores an entry. As in KeePassXC, nothing new is added inside the
   recycle bin
2. JSON parsing in the core with bounds on size, item count and depth
3. Mapping to KDBX as in KeePassXC's `BitwardenReader.cpp` (section 9);
   item types KeePassXC does not map (SSH key, bank account, driver's
   license, passport) keep every field as a custom attribute, secret values
   protected
4. Import into the open database, in the group "Bitwarden import";
   folders become subgroups; a later import merges
5. UI: file picker, export password, warning for unencrypted exports with
   an offer to delete the file afterwards
6. Device test

Status (2026-10-03): step 1 is done. Device test on the Jolla Phone: an
entry was moved to another group with one tap. Steps 2 to 5 are
done: the core reads unencrypted and
password-protected exports (`serde_json`, 32 MiB cap) and maps them as
listed in `docs/bitwarden-export.md`; the import is added in one step, so
a failure leaves the database unchanged. `keepassxc-cli` reads an imported
and saved database, finds every entry in its folder and computes TOTP
codes from the stored `otp` values. The KDF of a protected export runs on
a pool thread; a lock discards the import.
Device test on the Jolla Phone, 2026-10-03: an unencrypted and a
password-protected export were imported; a wrong export password shows
its error text. Merging: an export with one item, then an export with that
item and a second one, left exactly two entries in the import group.
Part C is complete.

Not in Part C: creating a new database for the import, the zip export with
attachments.

Follow-ups (2026-10-03), done: renaming and
moving groups (`Group::setName`, `Group::setParent`; never into the group
itself), restoring entries and groups from the recycle bin to their previous
group or the root group (KeePassXC restores only entries with a known
previous group), emptying the recycle bin (`Database::emptyRecycleBin`),
and a read-only history view. `keepassxc-cli` reads a saved file with all of
these changes.
Device test on the Jolla Phone: groups were renamed and moved, items were
restored from and deleted by emptying the recycle bin, and history items
were opened.

Security review fixes (2026-10-03): the temporary file of a save is created
exclusively and never through a symlink; database content is shown as plain
text; an import merges only into entries an import created. Device test on
the Jolla Phone: saving after an edit still works, and importing the
two-item export and then the one-item export ends with "Nothing new to
import".

Exit: criterion 3 (lossless KeePassXC round trip) met for every fixture and
for files changed on the phone.

### Phase 5 - Merge and Nextcloud sync (before the Harbour submission)

Part A - merge two databases (no new permission):

- KeePassXC-equivalent merge of two KDBX files in the core: entries and
  groups by UUID, the newer change wins and the older version goes to the
  history, histories combined, moves by `LocationChanged`, deletions from
  `DeletedObjects`, attachments, custom icons and CustomData
- "Merge with file" in the app: a newer copy from the computer, picked
  from Documents or Downloads, is merged into the stored database
- Tests against `keepassxc-cli merge` with changes on both sides
- Implemented 2026-10-04 (`core/src/kdbx/merge_database.rs`, MergePage).
  Device test on the Jolla Phone (2026-10-04): a copy of a stored database,
  changed on the computer with `keepassxc-cli` (new group and entry, edited
  user name), merged from Downloads without a password prompt, with the
  result reported and the file deleted afterwards; a copy that needs a
  password and another key file merged into a database opened with its
  password alone once that key file was chosen.

Part B - sync with Nextcloud over WebDAV (section 8):

- Account setup through Nextcloud Login Flow v2 (browser login, the server
  issues an app password), with manual entry of server, user name and app
  password as a fallback; remote path of the database
- The sync settings and the app password live in an entry of the database
  itself (section 14, "Sync credentials")
- TLS: certificates the system trusts; a self-signed certificate only after
  the user confirmed its SHA-256 fingerprint, then pinned
- Download with ETag, merge when the remote file changed, upload with
  `If-Match`; on open, after each save and from the pulley menu
- Sailjail permission `Internet`; the About page, README and threat model
  drop "no network access" and describe the network attacker
- Implemented 2026-10-04 (`src/nextcloud.cpp`, `src/sync.cpp`,
  `core/src/kdbx/sync_settings.rs`, SyncSetupPage). Status codes, ETags,
  conditional requests and the OCS user id were checked against a local
  Nextcloud container; Nextcloud answers an upload into a missing folder
  with 404, not 409, and missing folders are created with MKCOL.
  Device test on the Jolla Phone against the maintainer's Nextcloud
  (2026-10-04): setup through Login Flow v2 in the browser and with a
  manual app password; the settings page shows the stored values; a new
  path in two missing folders was created; a new entry on the phone was
  uploaded; an entry added in KeePassXC on the computer and uploaded
  through Nextcloud arrived on the phone at the next unlock; in flight
  mode the header reported saving, syncing and then no connection, and
  switching flight mode off synced on its own.

- Data loss fixes (2026-12-30), found by an outside review and by tests
  against a simulated Nextcloud (`tests/bridge/tst_sync.cpp`): saves,
  merges, password reports and syncs no longer get in each other's way, and
  the sync state goes with its database.
  Verified on the Jolla Phone with a real Nextcloud (2026-12-30): changes
  on both sides merged; a password changed from the open password report
  was saved; a new path synced without a question; an older copy added
  under the name of a deleted database asked for a confirmation, and the
  newer entry came back from the server. Failed saves and a download that
  meets a merge or a report are tested on the host only.

### Phase 6 - Harbour submission

- Submit; fix QA findings before growing the feature set (criterion 1)
- Submitted 2026-10-04: 0.5.3 for aarch64 and armv7hl (both clean in
  `sfdk check`; armv7hl not tested on a device), category Utilities,
  phone only, three screenshots and a cover image from a demo database
  with made-up data. Texts in `docs/store/`, settings in
  `docs/store-listing.md`, privacy policy in `PRIVACY.md`.
- Accepted: 0.5.3 is in the Jolla Store (as of 2026-11-25); on
  2026-11-26 it had 89 downloads, 82 active installs, 11 likes and 8
  reviews.
- Update submitted 2026-11-26: 0.6.0 for aarch64 and armv7hl (both clean
  in `sfdk check`; armv7hl not tested on a device), with the rewritten
  description, the new permission explained in the message to QA, and
  5.1.0 kept as the lowest OS version.
- Update submitted 2026-11-27: 0.8.0 for aarch64 and armv7hl (both clean
  in `sfdk check`, checked again on the uploaded files; armv7hl not
  tested on a device). It replaces 0.6.0, which was still in QA, so the
  changes shown in the store cover the memory card, the strength rating
  and the password report; the message to QA explains the jump from
  0.5.3 and that a master password rated Poor is refused.
- Update submitted 2026-11-28: 0.8.1 for aarch64 and armv7hl (both clean
  in `sfdk check`; not tested on a device, the only change is one
  sentence on the report page). It replaces 0.8.0, which was still in
  QA, so the report page and the store text say the same about the
  language limit. The description was rewritten in the first person.
- Update submitted 2026-11-29: 0.8.2 for aarch64 and armv7hl (both clean
  in `sfdk check`; aarch64 tested on the Jolla Phone, armv7hl not tested
  on a device). It replaces 0.8.1, which was still in QA, and adds the
  exclusion of entries from the password report.
- Update submitted 2026-12-04: 0.8.3 for aarch64 and armv7hl (both clean
  in `sfdk check`; aarch64 tested on the Jolla Phone, armv7hl not tested
  on a device). It replaces 0.8.2, which was still in QA. It fixes a bug
  reported in the forum: a KDBX 4 database that keeps AES-KDF was saved
  with the KDBX 4 AES-KDF UUID, which KeePass 2 refuses with "Unknown
  key derivation function". The writer now uses the KDBX 3 UUID, as
  KeePassXC does; both are still read. Verified on the host: KeePass
  2.61.1 (under mono) refused a re-saved `kdbx4-aes-aeskdf.kdbx` before
  the fix and opens it after it. Verified on the device: the same
  fixture, edited and saved by 0.8.3 on the Jolla Phone, opens in
  KeePass 2.61.1 and `keepassxc-cli`. The packages are also attached to
  the first GitHub release (tag 0.8.3). The tests only ran against
  KeePassXC until then, which reads more than KeePass 2 accepts.
- Checks after 0.8.3 (2026-12-04): `tools/check-keepass2.sh` saves every
  fixture with the core, edits one into a KDBX 4.1 file and creates a
  database, opens them with KeePass 2 (KeePassLib under mono) and
  compares what it reads with the original; with the old UUID it fails
  on the four AES-KDF files of KDBX 4. The Twofish fixture is left out,
  KeePass 2 has no Twofish without a plugin. `tools/run-checks.sh` runs
  all host checks in one go, and a GitHub workflow
  (`.github/workflows/checks.yml`) runs it with `--full` on every push
  and pull request, with KeePass 2.47 and KeePassXC 2.8.0 on Ubuntu
  24.04; the host has KeePass 2.61.1. The RPM build, the Harbour
  validator and the device checks stay local.

### Phase 7 - Differentiation

- Attachments UI, key file management
- Password strength estimate (section 14): the master password of a new
  database first (0.7.0), then entry passwords in the entry dialog (0.7.1),
  then a report of weak and reused passwords (0.8.0, section 14)
- Warning with a time estimate for slow KDF parameters (section 14)
- Optional quick unlock with a PIN, in RAM only (section 14)
- Published threat model, reproducible CI builds, signed releases
- Translations

## 12. Security principles

- Key material and decrypted data live only in RAM, in the Rust core, and are zeroized on lock
- No plaintext secret is ever written to disk or to logs
- Crypto only through established crates (RustCrypto and similar), never
  hand-rolled primitives. Not every crate has a formal audit, and SailVault
  itself has had no external review.
- Untrusted input (KDBX files, imports, server responses) has strict bounds:
  KDF parameters, sizes, nesting depth
- Auto-lock on timeout and on device lock; clipboard is cleared after a timeout
- Threat model is written down (`docs/threat-model.md`) before Phase 3 ships

## 13. Risks

| Risk | Mitigation |
|------|------------|
| Writer bug destroys the user's database | Data safety design (section 7); round-trip tests against KeePassXC before write ships |
| Merge loses edits | Mirror KeePassXC's Merger; tests with conflicting edits; recycle bin default |
| KDBX format details misread | Verify against KeePassXC source; fixtures created with KeePassXC (`keepassxc-cli` and the GUI) |
| KDBX4 fixtures are made by hand and can drift from the documented settings | Steps and parameters fixed in `core/tests/fixtures/README.md`; tests assert format, KDF and cipher of each fixture |
| Argon2 with high memory too slow on the device | Measured in Phase 2: about 60 ms per iteration per 64 MiB; worker thread with progress |
| Rust 1.75 in the target too old for a needed crate | Happened with Argon2 on several cores; the static library is built on the host with Rust 1.95 since 2026-12-30 |
| Project goes stale after release | Keep scope small enough to maintain alone |

## 14. Open decisions

- TOTP codes (raised 2026-12-29): stay a non-goal (section 4), or show the
  codes of entries with TOTP settings and let new ones be set up. The
  forum is asked first, without a preference.
  For: the second factor is weakened by storing the secret next to the
  password, not by computing the code, and SailVault already keeps, shows
  and imports these secrets; app users could choose between one app and a
  separate SailToken.
  Against: setting up codes here invites putting both factors into one
  file, and whoever gets the database and the master password has both.
  If yes: codes computed in the core (SailToken's `core/src/otp/`), no
  HOTP (its counter clashes with the sync), and a separate decision on
  scanning QR codes, which needs the `Camera` permission.
- Changing credentials and setting up a hardware key in the app (raised
  2027-01-02): stay a non-goal (section 4), or let the app change the
  master password and key file, and add a hardware key to a database or
  remove it. Undecided until the implementation has been looked at more
  closely; the 0.9.0 release notes name it as a possible later feature,
  without a version or a promise.
  For: without KeePassXC nobody can use a hardware key with SailVault, and
  the app cannot change the master password either.
  Against: a mistake can lock users out of their database.
  To settle first:
  - A wrong answer cannot be noticed at a save, so the new file would have
    to be opened with a second contact before it replaces the old one.
  - The warning about a lost key, and a second key with the same secret.
  - The sync while the copy on Nextcloud still has the old credentials.
  - Older backups, which still open with the old credentials.
  - PIN settings, which are sealed with the old composite key.
  If yes, the decision of 2026-12-29 applies: a key only together with a
  password. Writing the secret to the key itself is not planned.
- Hardware key over NFC (raised 2026-12-29): whether SailVault supports
  KeePassXC's challenge-response (HMAC-SHA1) with a YubiKey. Implemented
  on 2026-12-31, reviewed twice and tested on the phone; planned for
  0.9.0.
  Verified on the Jolla Phone (2026-12-31, Sailfish OS 5.2, nfcd 1.2.6,
  daemon interface version 5, YubiKey 5C NFC with firmware 5.8.0):
  - A sandboxed test app with the Sailjail permission `NFC` alone got 5 of
    5 right answers in one contact, about 25 ms each, through the D-Bus API
    of the NFC daemon (`IsoDep.Transmit`). A slot that asks for a touch
    over USB answers over NFC without one. The Harbour validator accepts
    the permission.
  - With the app in its first state (answers for 20 later saves prepared
    at the unlock): adding a database, unlocking, saving without the key
    while answers were prepared, PIN plus key, cancel at the key prompt
    (the PIN is still offered), a wrong PIN (asks for master password and
    key). A database without a hardware key opens as before.
  - `tools/check-hardware-key.sh` passed in both directions with the real
    key in the computer and KeePassXC 2.8.0.
  - With the key at every save (same day): saving a new entry, restoring
    the last opened version and bringing the replaced one back, and the
    sync with a database that has a key. An entry added in KeePassXC
    arrived on the phone after the key was held to it; after "Cancel" at
    that prompt, "Sync now" with the key brought the next one. KeePassXC
    opened the file the phone had uploaded.
  - A lock by hand with unsaved changes asks whether to save them first
    or to discard them.
  - The automatic lock in the background discards unsaved changes, and
    the unlock page says so, also after the app was closed and started.
  - `tools/run-quick-unlock-residue.sh --device`: all 24 cases passed.
  What KeePassXC does (source read 2026-12-31, `CompositeKey.cpp`,
  `Kdbx4Writer.cpp`, `YubiKeyInterfacePCSC.cpp`): in KDBX 4 the challenge
  is the KDF seed, padded to 64 bytes, and the SHA-256 of the 20-byte
  answer ends the composite key, after password and key file. It draws a
  new seed on every save and asks the key each time. KeePassDX does the
  same and advises to turn automatic saving off.
  The implementation:
  - The key at every save (2026-12-31), as in KeePassXC. The first state
    had one contact answer 20 seeds for later saves, kept in memory; that
    was removed again, because KeePassXC has no such supply and it put
    answers for files not yet written into memory. One contact covers one
    action: a merge or sync that opens a changed copy and saves, or adding
    a file that is rewritten, asks once. No answer outlives its action.
  - SailVault saves after each change, so each change asks for the key.
    "Not now" keeps the change in memory; further changes do not ask
    again, the list shows "Not saved", and "Save" asks for the key, so
    several changes can be saved with one contact. A lock by hand with
    unsaved changes offers to save first. The automatic lock and quitting
    cannot wait and discard them; the unlock page says so.
  - Changes the app makes by itself (removing PIN settings that do not
    count, sync settings taken over) wait for the next save of the user
    instead of asking for the key.
  - A wrong answer cannot be noticed at a save: the core has no way to
    check it without the key's secret, and the file it encrypts opens only
    with that answer. Guards: the challenge for the device is asked first
    and last and the challenge of the save twice, and a request whose
    pairs differ is refused; the version an unlock really opened is kept
    outside the backup rotation until a later unlock proves a newer one,
    for every database, and can be restored from the database list. It is
    written in addition to the usual backup, so the rotation of three
    fills as before.
  - The slot (2 by default, 1 selectable) is remembered per database in the
    settings of the app; KDBX does not name it. Nothing else is stored.
  - A database with the key alone opens (decision of 2026-12-29 below).
    Setting a key up, changing or removing it is left to KeePassXC, as the
    app cannot change credentials at all. New databases have none.
  - Other keys (2026-12-31): the bridge selects the three applications
    KeePassXC tries (`YubiKeyInterfacePCSC.h`), YubiKey, Nitrokey 3 and
    Fidesmo. `A0000005272101` is also the OATH application of a YubiKey,
    where instruction 0x01 is PUT, so it counts only when its answer to the
    selection has the serial number (tag 0x8F), as in every version of
    Nitrokey's secrets app with challenge-response. Checked against the
    sources and the simulated key, not with a real Nitrokey or Fidesmo key.
    Going by its firmware source the Nitrokey 3 cannot answer over NFC:
    the secrets are in the external flash, which is replaced by empty RAM
    when NFC powers the key (read in 1.7.0, 1.8.3 and 2.0.0), and from
    1.9.0 on the application is not started then either.
  - KDBX 3.1 with a hardware key is refused with a message: KeePassXC uses
    another scheme there, which could not be checked against a real file.
  - Quick unlock: PIN and key together (decided, see below). The ticket holds
    what password and key file add; the seal of the stored settings comes
    from a key the hardware key takes part in (its answer to a challenge
    derived from the phone's `device-secret`), so the settings test a
    guessed password no better than the file. A database with the key
    alone takes no PIN.
  - New Sailjail permission `NFC`, used only while the app waits for a key.
  Open: whether the automatic lock may save unsaved changes with the seed
  and answer of the current file instead of discarding them. Not built:
  no key would be needed and nothing would be lost, but that one save
  keeps the seed, and KeePassXC never saves without the key; at a lock it
  asks "Save changes?" (Save, Discard, Cancel). Until decided, a lock by
  hand asks in the same way and the automatic lock discards and says so.
  Also open: the port of `core/src/kdbx/` to SailFactor.

Decided:

- Quick unlock and hardware key (2026-12-31): a database with a hardware
  key reopens with PIN and key together, a database without one with the
  PIN alone, and a database protected by the key alone takes no PIN. This
  is the rule of KeePassXC 2.8.0 (source checked 2026-12-31): its quick
  unlock stores the key parts and the slot (`CompositeKey::serialize`,
  `ChallengeResponseKey::serialize`) and challenges the hardware key again
  when it rebuilds the key (`rawKey` with the seed).
- Quick unlock with a PIN (2026-12-30), on top of the convenience unlock
  decision of 2026-10-04 below. Off by default, turned on per database in
  the settings. A PIN has at least 6 digits and no simple pattern such as
  123456 or 121212. It reopens the database after every lock, also a
  manual one, with one attempt; a wrong PIN, the time limit, quitting the
  app or another database asks for the master password. The time limit is
  1, 3, 6 or 12 hours, 6 by default, counted from the last time the master
  password was entered; a PIN unlock does not extend it. 24 hours is left
  out: a phone lost in the evening would still open the next day.
  Setting a PIN, changing it and a longer limit need the master password.
  Otherwise someone at the open app for a minute could set a PIN to come
  back with. Turning it off and a shorter limit do not.
  The PIN is set once and stays until it is changed or turned off, since
  setting it after every start would keep people from using it. For that
  the database's own CustomData holds a key derived from the PIN with
  Argon2id, and the limit. The key is sealed with a key from the composite
  key, the database's own KDF and a random secret of this phone
  (`device-secret` in the private data directory): parsing and
  saving leave copies of the text in memory, which must neither reveal the
  key nor test a guessed master password faster than the file does. After an unlock the KDF runs once more for that, in
  the background; a lock waits for it. Changing the KDF or the password in
  another program turns the quick unlock off, and the app then removes the
  old settings, which could be a faster test than the file.
  Settings from other credentials or another phone do not count.
  The secret of the phone (added 2026-12-31) keeps a copy of the database,
  for example on Nextcloud, from giving away the PIN to someone who knows
  the master password. It opens nothing by itself, survives updates with
  the databases, and when it is lost the PIN is off until it is set again.
  Someone with that file, the database and the master password, for example
  from a backup of the whole phone, can still guess the PIN, so the app
  advises against using the phone's code. A merge
  never takes the setting from another copy, and adding a database removes
  it before the copy is stored: a PIN someone else knows must not open it here.
  On a lock only the composite key stays in RAM, encrypted with the PIN's
  key; reopening runs the real KDF, and no check value for the PIN is
  kept. Two separate reviews before the first release (2026-12-30) led to
  the master password for changes, the seal and the wiping of used
  tickets; `tools/run-quick-unlock-residue.sh` searches the memory of a
  locked process for the keys. A second round found that opening a database
  left the composite key on the stack, with or without a PIN and also in the
  releases up to 0.8.4; those calls now wipe their stack. A third round
  found that the seal, then without a KDF, was such a faster test, and that
  an unlock during which the phone slept could outlast the time limit.
  A fourth round, after the seal, the loading in the background and Argon2
  on several cores, found nothing above low: settings left behind by a KDF
  change, their use while a save read the database, and the limit counting
  from the end of the unlock. All three are fixed.
  Verified on the Jolla Phone (2026-12-30): the memory search, reopening
  with the PIN, a wrong PIN, and a longer limit asking for the master
  password. Remaining risk: `docs/threat-model.md`.
- Argon2 on several cores, core built with Rust 1.95 (2026-12-30). Every
  unlock ran the lanes of Argon2 one after the other on one core, and an
  unlock with the PIN adds a second run. `argon2` 0.6 computes them in
  parallel with the same result, but needs Rust 1.85; every SDK target up
  to 5.2.0.23 has 1.75. Waiting for Jolla's newer Rust would leave the date open, so
  `tools/build-core.sh` builds the core on the development computer with the
  version named in `core/Cargo.toml`, and `sfdk build` links the static
  library. The app was always fully compiled, so nothing changes on the
  phone or for Harbour: the validator accepts both RPMs, and the binary
  links the same system libraries.
  Measured on the Jolla Phone: Standard 735 ms before, 325 ms after; High
  1954 ms and 834 ms (`docs/spike-results.md`). The settings of a database
  stay as they are, so a guessed password costs an attacker the same.
  Cost: the RPM is no longer built from the sources alone inside the SDK
  (Jolla's own build service could not build it), and 13 more crates, among
  them `rayon` and `crossbeam` with much `unsafe` code. All new ones come from
  RustCrypto, rayon-rs or crossbeam-rs, are MIT or Apache-2.0, are needed by
  `argon2` and had no known advisory in the OSV database on 2026-12-30. When
  an SDK with Rust 1.95 is out, the core can move back into the SDK build.
  The newer Rust also allowed `quick-xml` 0.41, which fixes
  RUSTSEC-2026-0194 and -0195 (the first was worked around, the second did
  not apply). `serde_json` went to 1.0.157; the core does not use what
  RUSTSEC-2026-0649, -0650 and -0659 are about.
- Deletions from foreign copies (2026-12-30): a merge applies the deletion
  records of the other copy only if it was unlocked with the same
  credentials. Reason: the records carry no proof of who deleted what and
  when, so a crafted shared file could remove entries. Cost: a copy whose
  master password was changed no longer deletes here; its entries stay.
- Hardware key without a password (2026-12-29, applies if hardware keys
  are supported): SailVault opens a database that KeePassXC protected with
  a hardware key only, for compatibility. When setting up a database it
  offers only the password, or the password and the key: with the key
  alone, whoever takes the phone and the key can open the database.
  KeePassXC allows it too, but strongly discourages it.
- Excluding entries from the password report in the app (decided
  2026-11-29, in 0.8.2): a long press on an entry in the report leaves
  it out, and the report's menu lists the excluded entries so the choice
  can be undone. Before, the mark could only be set in KeePassXC (entry,
  Advanced, "Exclude from database reports"; its own example is a
  four-digit PIN that cannot be changed), so the report kept listing
  such an entry for users with no KeePassXC at hand. SailVault writes
  what KeePassXC writes: the KDBX 4.1 element `QualityCheck` with the
  value False, right after `Times`. It counts as a change of the entry
  (history item, modification time), so a merge and the sync carry it
  along. Taking an entry in again removes the element and the older
  CustomData key `KnownBad`. The first exclusion saves a KDBX 4.0 file
  as 4.1, as KeePassXC does: its `KeePass2Writer::kdbxVersionRequired`
  (2.7.12) asks for 4.1 as soon as one entry is excluded, and
  `keepassxc-cli` 2.8.0 imports the same content as 4.0 without the mark
  and as 4.1 with it. It also raises an existing file: after
  `keepassxc-cli merge` took an excluded entry from another copy into a
  KDBX 4.0 file, it saved that file as 4.1 with the mark (checked
  2026-11-29; setting the mark in the KeePassXC window itself was not
  tried). A program that reads KDBX 4.0 only cannot open the file after
  that; KeePassXC reads 4.1 since 2.7.0. Tested with `keepassxc-cli`
  2.8.0 (`core/tests/kdbx_fixtures.rs`): it exports a mark SailVault
  wrote and keeps it when it saves the file after a change to another
  entry. Verified on the device (Jolla Phone, 2026-11-29): an entry
  excluded in the report leaves it, is listed under "Excluded entries"
  and returns after "Include in report". The version is 0.8.2 by the
  maintainer's choice, although the rule below gives a new feature a
  minor version, because it completes the report of 0.8.0 that is still
  in QA.
- Wording of the language limit (2026-11-28, in 0.8.1): the report page
  of 0.8.0 said "The rating knows English words only". That was too
  strong. The estimator's lists are English Wikipedia words, names, film
  titles and common passwords, and the last holds words of other
  languages too ("passwort", "hallo", "schatz", "fussball"). Ordinary
  German words are missing, so "der hund läuft über die strasse" gets 164
  bits where "the dog runs across the street" gets 79. The page now says
  what the store text of 0.8.0 already said: "The rating is built on
  English word lists, so a password made of words in another language is
  often rated too high."
- Password report (2026-11-27, for 0.8.0): a page that lists the entries
  with a password rated Poor or Weak, worst first, and the passwords used
  in more than one entry, like KeePassXC's Health Check. Entries that
  KeePassXC excludes are skipped: the KDBX 4.1 element `QualityCheck`
  set to false, and the older entry CustomData key `KnownBad`. No check
  against breach databases, which would send data to a third party.
  How the passwords reach the estimator was decided after the security
  review (`docs/security-review-2026-11-password-report.md`): the core
  walks the entries and lends each password to the estimator through a
  function pointer that points at a C function next to zxcvbn-c, with no
  C++ or Qt code on the path; reuse is compared inside the core. All
  five conditions of the review hold, or the report is not released:
  C1 the report runs on a thread whose stack the bridge allocated and
  overwrites afterwards; C2 the estimator's heap blocks are wiped (in
  since 0.7.2); C3 no estimate on the UI thread (the dialogs since
  0.7.2), the report is cancelled between two entries and by a lock;
  C4 the core bounds what the estimator gets (256 characters, zero
  terminated, zeroized memory); C5 a fuzz target and a walk of the
  dictionary tables are tools that run when the estimator or its
  dictionary changes. Rejected: copying every password into the bridge
  (copies outside the core, and Qt can keep them), and moving the
  estimator into the core (the same residue in memory, but C inside the
  core and a cargo build that compiles C, untried in the SDK).
  Measured on 2026-11-27: `tools/run-strength-benchmark.sh` on the Jolla
  Phone rates 1000 made-up passwords in 50 ms; the estimator's slow case,
  number-pad neighbours that change direction at every step, takes up to
  2.1 s for one password of 100 characters. With the dictionary compiled
  in, zxcvbn-c has no mutable global or static data; eight threads ran
  on the host under ThreadSanitizer without a report.
  Built for 0.8.0 as decided: `core/src/strength.rs` (outside `kdbx/`,
  which SailFactor copies) with the walk, the bound, the exclusions and
  the reuse; `sv_estimate` in `src/estimator.c` as the estimator;
  `src/wipedstack.c` for C1; `ReportTask` and the vault's busy and lock
  handling for C3; `tools/check-estimator.sh` for C5.
  `tools/run-residue-check.sh` on the Jolla Phone: rating eight made-up
  passwords the way the report does left no fragment of five bytes or
  more on the dead stack or in any writable page, and the copies the
  tool leaves on purpose were found.
  Device test on the Jolla Phone (2026-11-27, development build): the
  report lists the weak passwords, weakest first, with the number of
  passwords checked; two entries with the same password are listed as
  sharing it; a tap opens the entry, and the list is checked again after
  its password was changed; a database without weak or shared passwords
  shows the empty notice; portrait and landscape. A lock while a report
  is still running is tested on the host instead
  (`tools/run-bridge-tests.sh`, the real Vault with the real estimator):
  over eight entries with the estimator's slow password the lock took
  effect after the one running estimate, 0.65 s, where the whole report
  takes 9.7 s. On the phone one such estimate takes up to 2.1 s.
- Password strength (2026-11-27): SailVault rates a password with
  zxcvbn-c 2.7 (MIT), the estimator KeePassXC uses, and with KeePassXC's
  levels: Poor under 40 bits, Weak under 75, Good under 100, Excellent
  from 100. Reason: store and forum feedback asked for a real estimate,
  and the length rule alone accepts "passwordpassword" as a master
  password. The C sources and the generated dictionary are vendored in
  `third_party/zxcvbn` (`tools/gen-zxcvbn-dict.sh` rewrites and checks
  them) and compiled into the C++ bridge. The Rust crate `zxcvbn` was
  rejected: it brings 56 packages into the lock file and its current
  dependencies do not parse with the SDK's cargo 1.75. This is an
  exception to "logic lives in the core"; the estimate is neither crypto
  nor key handling, and the password is a UI string at that point. For a
  new database the 15 characters stay required and a master password
  rated Poor is refused; everything from Weak on is shown, not blocked.
  Entry passwords are rated but never blocked (next release). Known
  limits: the word lists are English (plus names, film titles and common
  passwords, some of them from other languages), so words of other
  languages are often rated too high, as in KeePassXC; the estimator's working memory is not
  wiped. `tools/check-password-strength.sh` compares the estimates with
  `keepassxc-cli estimate` (twelve samples identical with KeePassXC
  2.8.0). The dictionary adds about 1.1 MB to the RPM. Since 0.7.2 the
  estimate runs on a pool thread and the estimator's heap blocks are
  wiped (security review 2026-11, F1 to F3); 0.7.0 and 0.7.1 were
  tagged but never released. Device test on the Jolla Phone
  (2026-11-27, development build): both dialogs rate as before; with
  "12" typed about fifty times typing stays smooth, the indicator says
  that it is rating and shows the result two to three seconds later;
  the new database dialog does not accept a password while its rating is
  pending.
  Device test on the Jolla Phone (2026-11-27, development build): the
  new database dialog rates the master password while typing, and typing
  stays smooth. Not checked one by one: landscape, and the two new
  entries in the license list of the About page.
  Entry passwords (0.7.1, device test 2026-11-27): the entry dialog
  rates a typed, a generated and an existing password, shows nothing for
  an empty field and saves a password rated Poor. With the keyboard open
  the rating can be covered by it; accepted. The generator's default
  length went from 20 to 24 characters: zxcvbn rates the finished string
  and finds chance patterns, so of 3000 generated passwords without
  symbols 26.5 % were rated below Excellent at 20 characters and 0.3 %
  at 24.
- Memory cards (2026-11-26): the Sailjail permission `RemovableMedia` is
  added, so databases, key files, copies to merge and Bitwarden exports
  can be picked from a memory card or USB stick. Reason: the first store
  feedback was a database on an encrypted memory card that could not be
  added, and without the permission the file picker shows only Documents
  and Downloads. The cost is a wider read and write access for the app
  itself; it still opens only files picked in the file picker, and stored
  databases stay in private storage. A user who does not want the
  permission can remove it with an override file in
  `/etc/sailjail/applications`, while a user who needs it could not add
  it without root. Copies are still saved to Documents or Downloads only.
  Device test on the Jolla Phone (2026-11-26, development build over the
  store version): the system asked for the new permission at the first
  start; the file picker listed the memory card; a database picked from
  the card was added and unlocked; the original on the card was deleted
  from the app's offer; the hint on the start page without a database was
  shown. Adding a database and deleting its original worked with an
  unencrypted exFAT card and, after formatting the card with encryption
  in the system settings, with the encrypted (LUKS) card. The release
  package 0.6.0-1 (aarch64) was installed afterwards: the About page
  shows 0.6.0 and the file picker lists the card.
- Sync credentials (2026-10-04): the Nextcloud server, user name, app
  password, remote path and pinned certificate are stored in an entry of
  the database, marked by entry CustomData, not in Sailfish Secrets and not
  taken from the system's Nextcloud account. Reasons (research of
  2026-10-04, corrected 2027-01-02): the Sailfish Accounts and SSO docs say
  "Only privileged applications are able to access account information",
  but Harbour's lists allow the `Accounts` permission and
  `Sailfish.Accounts`; whether a sandboxed app can read the credentials of
  the system's Nextcloud account is untested. It is not used either way:
  Sailjail describes the permission as "Create, modify and delete
  accounts", too much to save one login; Sailfish
  Secrets reads without a dialog with `DeviceLockKeepUnlocked`, but its
  daemon derives the device-lock key from an empty lock code, so at rest
  only file permissions protect it. In the database the password has the
  master password and Argon2id in front of it, and no `Secrets` permission
  is needed. Trade-off: the entry travels with the database (encrypted) to
  the computer and the server, and anyone who opens a shared database sees
  it; the setup says so. Login: Nextcloud Login Flow v2 by default, manual
  app password as a fallback. TLS: system-trusted certificates, or a
  self-signed one pinned by its SHA-256 fingerprint after the user
  confirmed it; never "ignore errors".
- Sync (2026-10-04): SailVault merges and syncs with Nextcloud itself, and
  both come before the Harbour submission (Phase 5 Part A, then Part B).
  Changing a password on the phone and finding it on the computer, and the
  other way round, is the main use case; without a merge one side's
  changes are lost, and without sync in the app every change needs a
  manual file transfer. KeePassXC's FAQ recommends exactly this setup: the
  database in a synced folder, a mobile KeePass app on the phone. The cost
  is accepted and documented: the `Internet` permission and a network
  attacker in the threat model (the app password is stored as decided under
  "Sync credentials").
- KDBX 3.1 (2026-10-04, revised the same day): 0.3.0 detects 3.1 files
  and explains the conversion in KeePassXC (Database > Database
  security..., Encryption Settings, KDBX 4.0, as in the KeePassXC FAQ).
  0.4.0 reads 3.1 when a file is added and stores it as KDBX 4; the
  original stays untouched. Reason: KeePassXC 2.7.12 still saves a
  database with AES-KDF and no KDBX 4 features as 3.1, so long-time users
  may well have 3.1 files, and a detour through the PC is poor usability.
  Cost: a second parser for untrusted files (block format, Salsa20 for
  protected fields, attachments in the metadata, ISO times), with the same
  bounds as the KDBX 4 reader and the `HeaderHash` check. The conversion
  replaces AES-KDF with Argon2id at the Standard level by default; an
  advanced choice offers the levels High and Maximum, as for a new
  database. Keeping AES-KDF is not offered: a KDBX 4 file needs a client
  that reads Argon2 anyway, so AES-KDF would only lower the protection.
  The 3.1 fixtures serve the tests.
  Implemented 2026-10-04 (`core/src/kdbx/kdbx3.rs`): format details from
  KeePassXC's `Kdbx3Reader.cpp`, `HashedBlockStream.cpp` and
  `KdbxXmlReader.cpp` and keepass.info. Only the Salsa20 inner stream is
  accepted (KeePassXC reads every 3.x file with Salsa20 and writes only
  that); the header hash is required for 3.1. Both 3.1 fixtures, converted
  and saved with Argon2id, export from `keepassxc-cli` with the same
  content as the originals, apart from the time format and the attachment
  location.
  Device test on the Jolla Phone (2026-10-04): both 3.1 fixtures were added
  from Downloads, one with its key file; the page named the format and
  offered the protection level, a wrong password stored nothing, and both
  reopen after a lock. The stored files, fetched from the phone, are KDBX
  4.0 with Argon2id (3 rounds, 256 MiB); `keepassxc-cli` opens them, the
  key file copy is identical to the original, and the attachment exports
  unchanged. The app has no attachment view yet (Phase 7).
- Convenience unlock (2026-10-04): the full master password (and key file)
  is always the default. Never stored: no key wrapped with a PIN on disk
  (an offline guess takes seconds) and no key in Sailfish Secrets behind
  the device code (it would unlock without the master password, and
  Secrets passes data over D-Bus where it cannot be wiped). A quick unlock
  may come later (Phase 7) only as an explicit opt-in, off by default and
  in RAM only: on lock the decrypted content is wiped and only the derived
  key stays in the core; a short PIN reopens; one wrong attempt, a time
  limit or quitting the app wipes the key and asks for the master password
  again. Remaining risk: code running in the app's process or reading its
  memory gets the key.
- KDF parameter bounds (2026-10-04): the hard limits stay. Argon2 memory
  above 1 GiB risks running out of memory on the phone; the other limits
  (1000 iterations, 64 GiB of memory times iterations, 1e9 AES-KDF rounds)
  keep a crafted file from blocking the app. A warning with a time
  estimate for slow but feasible parameters can come later (Phase 7); it
  does not lift the limits.
- Key file size (2027-01-02, after a forum report that could not add a
  database; the cause there is not confirmed yet): up to 32 MiB instead of
  1 MiB. KeePassXC takes any file as a key file, its documentation names a
  holiday picture, and has no limit. SailVault keeps one, since the whole
  file is in memory while it is hashed. XML key files stay at 1 MiB, so
  the parser gets no more crafted input than before; a larger one is
  refused, not hashed. A key file above the limit has a message of its own.
  Verified on the Jolla Phone (2027-01-02): a database with a key file of
  1.4 MiB was added and unlocked again, and one over 32 MiB was named.
  Released in 0.9.1.
- Wording (2026-10-04): "established crates" instead of "audited", since
  not every crate in use has a formal audit (sections 5 and 12).
- Nextcloud conflict files (2026-10-04): recorded as a known limit in
  section 8.
- Database storage (2026-10-04, before the first Harbour release):
  databases and key files live in the app's private data directory
  (`databases/<name>.kdbx`, `keyfiles/<name>.key`), which Sailjail keeps
  from other sandboxed apps. Files in Documents or Downloads can be read,
  replaced and deleted by every app with that permission, and key files
  are not encrypted. A file from outside is added by unlocking it once;
  only then are the database and the key file that opened it copied in,
  and the app offers to delete the originals. Copies for a computer are
  saved to Documents or Downloads on request. Several databases are kept,
  chosen from a list; deleting one removes its key file and backups.
  Decided now because moving existing users later would need a migration.
  Supersedes "File location for Phase 3"; the permissions stay.
  Device test on the Jolla Phone (2026-10-04): the database picked by the
  previous version was offered for adding; a wrong password copied
  nothing, the right one stored it and the originals were deleted from
  the follow-up page. A database with a key file was added and unlocks
  with the stored key file. Several databases can be switched in the
  list. A saved copy with its key file opens with `keepassxc-cli`, and saving it
  again under the same name is refused. Deleting a database removes it
  with its key file and backups; saves still write backups.
- Versioning (2026-10-03): Semantic Versioning. A new feature raises the
  minor version, a release with fixes only the patch version; 1.0.0 comes
  after the first Harbour round and outside feedback, not before. 1.0.0
  says that the app has proven itself, not that it gets no more features;
  0.9.0 (quick unlock, hardware key) comes first (2026-12-31). Releases
  are tagged `<major>.<minor>.<patch>` without a prefix (sfdk derives the
  package version from the tag; Harbour accepts digits and dots only).
  Before tagging, the spec version and `rpm/harbour-sailvault.changes` are
  updated in one commit. The About page shows the release number; a
  development build adds its build metadata (branch, time, commit) on a
  second line.
- New databases (2026-10-03): created in the app before the first Harbour
  submission, like KeePassXC's wizard (KDBX 4.0, AES-256, its metadata and
  root group) but with Argon2id instead of a benchmarked Argon2d, as RFC
  9106 recommends. Three fixed levels with 4 lanes, measured on the Jolla
  Phone: Standard (default) 256 MiB and 3 iterations, 0.96 s; High 512 MiB
  and 4, 2.45 s; Maximum 1 GiB and 4, 4.92 s. Standard has four times the
  memory of RFC 9106's 64 MiB option and of Bitwarden's default. Password
  only, at least 15 characters (NIST SP 800-63B rev. 4 for a single
  factor); key files stay in Phase 7. Device test (2026-10-03): a database
  created at "High" unlocks in about the measured time, and a password
  under 15 characters is refused.
  Device test on the Jolla Phone (2026-10-03): a database was created on
  the phone and a test export imported into it. The saved file was fetched;
  `keepassxc-cli` 2.7.12 opened it with its password and reported AES
  256-bit, Argon2id (3 rounds, 262144 KB), the name and both imported
  entries in their folder. The file has mode 0600.
- License (2026-10-03): MIT. No code from GPL projects such as KeePassXC is
  reused, only documented behavior; every vendored crate has a permissive
  license (MIT, Apache-2.0, BSD-3-Clause, Zlib, Unicode-3.0, Unlicense).
- Harbour submission (2026-10-03): not right after Phase 3; the maintainer
  submits later.
- Phase 4 order (2026-10-03): create entries, then edit and delete, then
  the Bitwarden import.
- Import target (2026-10-03): the open database, in the group "Bitwarden
  import"; a later import merges into it like KeePassXC's merge (item ID as
  entry UUID, newer side wins, the other goes to history, deleted entries
  stay deleted, nothing is removed).
  Creating a database is a separate feature (KDF settings, credentials,
  file location). Groups can be created and entries moved between them to
  sort the import.
- Import scope (2026-10-03): JSON exports, unencrypted and
  password-protected; the zip export with attachments comes later. Item
  types without a KeePassXC mapping keep all fields as custom attributes.
- Random source (2026-10-03): `getrandom` in the core, documented exception
  to the no-I/O rule. The 0.2 line, because the 0.3 line's wasm
  dependencies have manifests that the SDK's cargo 1.75 could not parse,
  although they are never built for the target. The reason is gone since
  2026-12-30; there is no need to change.
- Changed file on save (2026-10-03): until Phase 5 brings merging, a file
  that another program changed while the database was unlocked is replaced;
  the backup keeps that version and the UI says so. Refusing would leave
  the new entry only in RAM.
- Saving (2026-10-03): immediately after the user accepts a change, like
  KeePassXC's autosave; no separate save button.
- Backups (2026-10-03): last 3 versions in the private data directory;
  deleted on credential changes. Fewer copies limit exposure to old
  passwords, three are enough to roll back a faulty save.
- TOTP (2026-10-03): SailVault generates no TOTP codes; see section 4.
- File location for Phase 3 (2026-10-03, superseded by "Database storage"):
  the user picks the KDBX file with the Sailfish file picker from Documents
  or Downloads; Sailjail permissions `Documents` and `Downloads`, not the
  broader `UserDirs`.
- Auto-lock (2026-10-03): 5 minutes idle, 1 minute in the background,
  manual lock from pulley menu and cover.
- Direction (2026-10-03): KDBX4 password manager with Bitwarden import
  instead of a Bitwarden client. Reasons: no sandboxed KDBX4 writer exists in
  Harbour, no server product needed, standard format with KeePassXC on the
  PC. The Bitwarden server protocol work is shelved (notes in git history;
  import details in `docs/bitwarden-export.md`).
- Cleanup (2026-10-03): code and notes that only served the Bitwarden server
  client are removed; the core keeps only the decryption of
  password-protected exports.
- KDBX codec (2026-10-03): own implementation in the core on established
  crypto crates instead of the `keepass` crate; see section 5.
- FFI (2026-10-03): hand-written C API with opaque handles; key material
  never crosses the boundary.
- Cold start targets (2026-10-03): unlock page < 1 s, list < 0.5 s after key
  derivation with 1000 entries, KDF time measured separately.
- Build system: qmake (2026-10-02); the Rust core is built by cargo from a
  qmake extra target and linked statically.
- Unlock (2026-10-03): no fingerprint; not reachable from a Harbour app.

## 15. References

- Harbour allowed APIs: https://docs.sailfishos.org/Develop/Apps/Harbour/Allowed_APIs/
- UI Definition of Done: https://docs.sailfishos.org/Develop/Apps/UI/Definition_of_Done/
- KDBX 4: https://keepass.info/help/kb/kdbx_4.html, https://keepass.info/help/kb/kdbx_4.1.html
- KeePassXC source (format, merge, Bitwarden import): https://github.com/keepassxreboot/keepassxc
- Bitwarden export formats: https://github.com/bitwarden/clients (`libs/tools/export`)
- ownKeepass (Chum): https://github.com/sailfishos-chum/ownkeepass
