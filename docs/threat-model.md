# SailVault threat model

Status: 2026-10-04, Phase 5 (the app creates, edits, moves and deletes
entries, imports Bitwarden exports, merges copies of the database and
syncs with Nextcloud), after the security review fixes
(`docs/security-review-2026-10.md`), with databases and key files kept in
the app's private storage. Covers the code in this repository at that
state.
Points marked **unverified** have not been checked on Sailfish OS or the
device yet.

## Assets

| Asset | Where it lives |
|-------|----------------|
| Database content (entries, passwords, notes, attachments) | Encrypted in the KDBX file; decrypted only in RAM while unlocked |
| Master password | Typed into the unlock page; never stored |
| Database file | `~/.local/share/de.tordenskjold/sailvault/databases/<name>.kdbx`, owner-only permissions |
| Key file | `~/.local/share/de.tordenskjold/sailvault/keyfiles/<name>.key`, unencrypted, owner-only permissions; read into RAM during unlock |
| PIN of the quick unlock, if turned on | Typed into the unlock page; a key derived from it is stored in the database, sealed with a secret of this phone |
| Secret of this phone for the PIN | `~/.local/share/de.tordenskjold/sailvault/device-secret`, random, unencrypted, owner-only permissions; opens nothing by itself |
| Clipboard content | The system clipboard, for up to 30 seconds after a copy |
| Backups | `~/.local/share/de.tordenskjold/sailvault/backups/`: the three newest versions the app replaced, encrypted like the database |
| Kept versions (branch `feature/nfc`) | Same directory: the version the last unlock opened (`<name>-opened.kdbx`) and the file the last restore replaced (`<name>-replaced.kdbx`), one each per database, encrypted like the database, without a time limit, removed with the database |
| Slot of the hardware key per database, and a mark that a database had unsaved changes (branch `feature/nfc`) | `settings.ini`; a number and a flag, no content, no secret |
| Name of the last database, ETag and file digest of the last sync | `~/.config/de.tordenskjold/sailvault/settings.ini` (no secrets) |
| Nextcloud app password, server, login name, path, pinned certificate | The entry "Nextcloud sync (SailVault)" of the database, encrypted like every entry; in RAM while a sync runs, also in Qt buffers that cannot be wiped |
| Copy of the database on Nextcloud | The user's Nextcloud, encrypted like the database |
| Copies the user saves, originals not yet deleted | Documents or Downloads, encrypted like the database; key files unencrypted |

## Architecture and trust boundaries

```
QML / JavaScript engine   titles, user names, the one field being shown
        |
C++ bridge (Qt 5.6)       file reading and writing, backups, clipboard, lock state, timers
        |  C API (core/include/sailvault_core.h)
Rust core                 KDBX4 parsing and writing, KDF, encryption, search
```

- The Rust core holds the decrypted database. It parses untrusted input with
  bounds on header size, KDF parameters (AES-KDF up to 1e9 rounds; Argon2 up
  to 1 GiB, 1000 iterations and 64 GiB of memory times iterations), payload
  (256 MiB), decompressed XML (512 MiB), XML depth (128), attributes per
  element (64) and attachment count. The header hash is checked before the
  KDF runs. Decrypted buffers, text nodes, cipher states (AES, ChaCha20,
  Twofish) and the Argon2 working memory are zeroized when dropped; the
  keystream for protected values is dropped right after parsing; errors
  carry no content.
- The core writes the same tree it parsed. Each save draws a fresh master
  seed, encryption IV, KDF seed and inner stream key from `getrandom(2)`,
  the core's only system call, so the KDF runs again and the composite key
  stays in the core while the database is unlocked. The serialized file is
  decrypted and compared with the model before it leaves the core.
- The C API returns lists with ids, titles, user names and group names. A
  field value crosses the boundary only when the user shows or copies it.
  New entries cross it once, on the way in. Every string from the core is
  zeroized by `sv_string_free`.
- QML never holds the database. It receives what is on screen.
- The app runs in the Sailjail sandbox with the permissions `Documents`,
  `Downloads`, `RemovableMedia`, `Internet` and `NFC`. Only the sync uses
  the network. The app reads only the files picked in the file picker. NFC
  is used only while the app waits for a hardware key.

## Attackers and protections

### 1. Lost or stolen phone, app locked or not running

Protected:

- The KDBX file is encrypted with the master password (and key file, if
  used) through the KDF stored in the file. Nothing that unlocks it is
  stored on the device.
- No decrypted data is written to disk. Settings contain only the name of
  the last database.
  A save writes the encrypted file to a new temporary file next to the
  database (created exclusively, never through a symlink, and read back
  through the same descriptor) and renames it over the original; the
  previous file goes to the backups, encrypted as it was. A version another
  program had written is kept as a separate backup outside the rotation.
  The version an unlock really opened is kept too, outside the rotation,
  until a later unlock proved a newer one (branch `feature/nfc`).
- `/home` is LUKS-encrypted on the Jolla Phone (checked on 5.2.0.18), which
  protects the files while the phone is off.

Limits:

- The protection is only as strong as the master password and the KDF
  parameters. Databases created in the app use Argon2id with at least 256 MiB
  and 3 iterations and a master password of at least 15 characters; for files
  from KeePassXC the user chose the settings there, and the app opens weak
  settings without warning.
- A key file kept on the phone next to the database adds no protection
  against someone who has the phone's files. It protects a copy of the
  database that leaves the phone without it.
- The kept version of the last unlock has no time limit: like a backup
  it can hold entries that were removed for good since, and earlier
  passwords, until the first save after a later unlock replaces it. The
  same holds for the file a restore replaced, until the next restore.
- Backups are protected by the credentials in effect when they were
  written. A later credential change does not re-protect them; deleting
  them on a credential change is planned (`PLAN.md`, section 7).

### 2. Unlocked phone in someone else's hands

Protected:

- Auto-lock after 5 minutes without input and after 1 minute in the
  background (another app or display off); manual lock from the pulley menu
  and the cover. Locking drops and zeroizes the decrypted database.
- The deadlines count time the phone spends asleep (`CLOCK_BOOTTIME`). They
  are checked before every database access, when the app becomes active,
  and every 5 seconds while a deadline is pending, so after the phone wakes
  up the lock happens within 5 seconds. Qt timers alone stop during
  suspend; the Jolla Phone was asleep 48 of 75 hours since boot when this
  was measured.
- Protected fields stay masked until the user chooses "Show". One-time
  password secrets (`otp`, `TOTP Seed`, `TimeOtp-Secret*`,
  `HmacOtp-Secret*`) are masked even when a file stores them unprotected.
- Swiping back to the unlock page locks the database, and open dialogs and
  lists empty on lock.

Limits:

- Within the lock window, everything in the database is accessible.
- Locking on device lock is not implemented: it would need a system D-Bus
  service that the sandbox does not allow. The background rule locks 1
  minute after the display turns off, or within 5 seconds of waking up if
  the phone slept longer.
- Fingerprint unlock is not available to Harbour apps (Phase 1 result).
  The auto-lock timeouts are a trade-off between exposure and typing the
  master password; the quick unlock below is the opt-in alternative.

#### Quick unlock with a PIN (off by default)

Protected:

- A PIN gets one attempt. After a wrong one, after a master password was
  tried, right or wrong, after the time limit (1, 3, 6 or 12 hours from the
  last time the master password was entered, counting sleep time), after the app was closed and for another database only the
  master password opens the database. PINs have at least 6 digits; simple
  patterns such as 123456 or 121212 are refused.
- Setting a PIN, changing it and a longer time limit need the master
  password, so someone at the open app for a moment cannot set a PIN to
  come back with, and someone who knows the PIN cannot stay in longer. A
  database protected by a key file alone has no password to ask for here.
- A lock still wipes the decrypted database. What stays, in RAM only, is
  the composite key encrypted with a key derived from the PIN (Argon2id,
  256 MiB, 3 iterations). No value to check a PIN against is kept with it:
  whether a PIN is right shows only when the key goes through the database's
  own KDF and opens the file. The encrypted key is overwritten after the
  attempt and at the time limit; if the phone sleeps then, within a minute
  after it wakes up.
- The key derived from the PIN is stored in the database, sealed with a key
  from the composite key, the database's own KDF and a random secret in a
  file outside the database that the app never uploads or copies. A copy of
  the database, for example on Nextcloud, does not give away the PIN, even
  with the master password. Copies of the sealed text can stay in buffers
  that are not wiped (see the known limits). They do not open the encrypted
  key, and testing a guessed master password or PIN against them needs that
  secret and one run of the KDF. The app opens
  the setting in the background after an unlock; a lock waits for that, as
  for a running save. `tools/run-quick-unlock-residue.sh` searches the
  memory of a process that locked a database this way and finds none of
  these keys.
- A setting sealed with an earlier password or KDF would be such a faster
  test when the earlier one was weaker. The app removes it and saves right
  after the unlock that finds it; for a database with a hardware key the
  removal waits in memory for the next save, which needs the key, and is
  repeated after each unlock until then. Copies from before still hold it:
  backups until newer ones replace them, the kept version of the last
  unlock until a later one replaces it, backups marked as changed elsewhere until
  the database is deleted, saved copies and older versions on Nextcloud
  until someone deletes them.
- SailVault's merge never takes this setting from another copy, and adding
  a database removes it, valid or not, before the copy is stored. A setting
  that another program merged in counts only if it was made on this phone
  and that database had the same credentials.

Limits:

- Someone who saw the PIN and holds the phone opens the database until the
  time limit. "Lock" does not end that; closing the app or turning the
  quick unlock off does. The limit applies to unlocking, up to the moment
  the database opens: a database that is open stays open while it is used.
- Code that can read the app's memory while it is locked, and the database
  file, can try all PINs. Argon2id only slows that down: a million
  six-digit PINs do not last against a computer. Without the file, each
  PIN gives one possible composite key, and a master password that is in a
  list of common ones can be found by comparing hashes, without the KDF.
- The PIN typed into the unlock page is a Qt string like the master
  password and is freed without being wiped (see the known limits). Code
  that reads the memory may find it.
- Whoever has the master password, the database and the secret of the
  phone, so access to the app's private files, can guess the PIN. A backup
  of the phone that includes the app's data holds both files. That
  matters where the PIN is used elsewhere, so the app advises against that
  and against the phone's own code.
- When a change to the PIN cannot be saved, or the app closes before it is,
  the previous PIN applies again after the next unlock with the master
  password, like any change that was discarded. The app says so when
  turning the PIN off could not be saved.

#### Hardware key (YubiKey over NFC, branch `feature/nfc`, not released)

A database that KeePassXC protected with a YubiKey (HMAC-SHA1
challenge-response) needs the key's answer to the KDF seed of the file,
next to password and key file. The key's secret never leaves the key.
Every save draws a new seed and asks the key, as KeePassXC does.

Protected:

- A copy of the file and the master password are not enough: the answer
  for its seed is missing, and nothing on the phone's storage holds one.
  The app stores only which slot of the key a database uses.
- While the database is unlocked the core holds the answer for the current
  file, as KeePassXC does, and no answer for a file not yet written. An
  answer asked for a save is used by the action it was asked for (a save,
  or a merge or sync with its save) and wiped at its end.
  `tools/run-quick-unlock-residue.sh` searches the memory of a locked
  process for the answers, the hashed password and the key file key.
- The app tries the applications KeePassXC knows (YubiKey, Nitrokey 3,
  Fidesmo) and sends challenges only to one that answers them. The
  one-time password application of a YubiKey shares its name with the
  Nitrokey's and would take a challenge for the command that stores an
  account; it is told apart by the missing serial number and gets none.
- Every request gets all its answers in one contact with one key. The core
  asks the challenge derived from the phone's `device-secret` first and
  last and the challenge of a save twice, and refuses a request whose
  answers differ; a save with a key other than the one that opened the
  database is refused.
- With the quick unlock the PIN replaces password and key file only; the
  key is asked again. An NFC failure does not use up the PIN's attempt.
- Everything from the NFC daemon is checked: reply types, object paths,
  list sizes, the answer's length (20 bytes) and status (90 00), with time
  limits on every call and on the whole wait.
- The app acquires the tag for the contact, so another app cannot talk to
  the key in between.

Not protected:

- **A wrong answer at a save is not noticed.** The core cannot check an
  answer without the key's secret. It verifies each new file by decrypting
  it, but with the same answer it encrypted with, so a file made with a
  wrong answer passes and does not open with the key. Asking the challenge
  twice catches a fault of one transmission; a key or reader that answers
  wrongly both times would not be caught, and each further save would push
  a good backup out of the rotation of three. For that the version an
  unlock really opened is kept outside the rotation until a later unlock
  proves a newer one, and can be restored from the database list; what
  was changed since that unlock is lost then. The sync can upload such a
  file before anyone notices: other devices then cannot open the copy on
  Nextcloud until this phone, after the restore, uploads again; Nextcloud's
  own file versions help if they are on.
- **Unsaved changes.** A change waits in memory until the key was held to
  the phone. The automatic lock and quitting discard what was not saved,
  and the unlock page says so at the next start. A lock by hand asks
  first (save with the key, keep open, or discard); until the choice the
  database stays open, and the automatic lock still applies.
- **Adding a database with a hardware key.** PIN settings from elsewhere
  are removed before the copy is stored, which is a save with an answer
  nobody has proven yet. The file as it was opened is therefore kept as
  the version of the last unlock, and it still holds those settings until
  a later unlock is followed by a save.
- **After a restore.** The restored file is older than the copy on
  Nextcloud. If that copy is one the key does not open, the sync stops
  with "other credentials" until the file on the server is renamed or
  removed; then the phone uploads its own.
- **The radio link is not encrypted.** Challenges and answers travel in the
  clear between phone and key, as with every NFC reader. Someone who
  records a contact gets the answer for that one file, without the
  password.
- **No touch over NFC.** A slot that asks for a touch over USB answers
  over NFC without one, so anyone who gets an NFC reader close to the key
  can ask it for answers to challenges of their choice, such as the seed
  of a copy of the file they hold.
- **Other apps with the NFC permission.** While the key lies at the phone
  outside our contact, before or after it, another sandboxed app with the
  `NFC` permission can ask the key in the same way, or hold the tag so
  that SailVault gets no answer. It still lacks the password.
- **Copies the app cannot wipe.** An answer passes through the NFC daemon
  (`nfcd`, a system service), the D-Bus daemon and the D-Bus library inside
  the app before the bridge hands it to the core. The bridge wipes the
  reply it holds; the other copies are freed without zeroing. The password
  or PIN stays in a bridge buffer while the app waits for the key, at most
  3 minutes, and is wiped then; a password typed to merge a file with its
  own credentials likewise.
- **The PIN with a hardware key.** The ticket holds the hashed password
  and the key file key, encrypted with the PIN's key. Someone who reads
  the memory of the locked app can decrypt it with each possible PIN, one
  Argon2 run each, and gets one candidate hash of the password per PIN: a
  password weak enough to be guessed confirms the PIN without the
  database's KDF and without the key. The ticket of a database without a
  hardware key has the same property. And someone who recorded the key's
  answer for the current file earlier can test PINs against the file. The
  database still needs the key's answer to open.
- **The key alone.** A database without password and key file opens for
  whoever has the key and the file. SailVault opens such databases but
  gives them no PIN.

### 3. Other apps on the same phone

Protected:

- Sailjail isolates the app's memory and private directories from other
  sandboxed apps. The database and key file live there, so apps with the
  `Documents` or `Downloads` permission can neither read nor replace nor
  delete them. A database from outside the app is added by unlocking it
  once; only then are the database and the key file that opened it copied
  in, and the app offers to delete the originals.
- The clipboard is cleared 30 seconds after a copy (counting sleep time),
  on lock and on exit, but only if it still holds the copied value, so the
  app never clears what another app put there. To compare, the app asks the
  core for the value again and keeps no copy or hash of it. Only before an
  edit, which could change that value, does it keep a copy while the
  clipboard holds the same value, until the clipboard is cleared.

Limits:

- During the 30 seconds, any app that can read the clipboard can read the
  copied value. Clearing works from the background and on exit (tested on
  the Jolla Phone, 5.2.0.18). Whether Sailfish OS keeps a clipboard history
  (for example in the keyboard) is **unverified**.
- Apps with the `Documents` or `Downloads` permission can read a file there:
  an original the user keeps after adding it, or a copy the user saves to
  move it to a computer. A database copy is encrypted; a key file copy is
  not. Deleting a file on flash storage does not erase its blocks.
- The same holds for a memory card and apps with the `RemovableMedia`
  permission, and a card can also be read in another device unless it is
  encrypted. A key file kept on a card is unencrypted there.
- Unsandboxed apps (OpenRepos, Chum, `Sandboxing=Disabled`) and the user with
  `devel-su` are not restricted by Sailjail.
- Uninstalling the app leaves its private directories in place (seen on
  the Jolla Phone, 2026-11-26): databases, backups, the settings file and
  key files, the latter unencrypted. They go when the user deletes the
  database in the app before uninstalling, or the directories by hand.

### 4. Crafted database or key file

Protected:

- The header SHA-256 and HMAC and the per-block HMAC are checked before any
  decrypted data is used, so a modified file is rejected unless the attacker
  knows the credentials.
- Merging a file that was unlocked with other credentials, such as a shared
  one, only adds and updates: its deletion records are ignored, so it cannot
  remove entries or groups, and attachments it refers to but does not hold
  are left out.
- Parsing is done in Rust with the bounds listed above; malformed input
  produces an error, not undefined behavior. `unsafe` code is limited to the
  C API.
- KDBX 3.0 and 3.1 files are read with the same bounds and converted to
  KDBX 4 when they are added; the stored copy has the KDBX 4 protection
  (header and block HMACs, Argon2id). Other versions and unknown formats
  are rejected.

Limits:

- A file the attacker created with their own credentials opens normally if
  the user knows those credentials; the app cannot tell whose database it is.
- KDBX 3 authenticates less while it is read: the header only through the
  SHA-256 in the XML (required for 3.1, checked after decryption), the
  payload only through unkeyed SHA-256 block hashes inside the encryption.
  A modified 3.x file is still rejected or fails to decrypt, but later than
  a KDBX 4 file would be, so more parsing code sees it first.
- Resource limits stop a hostile file from exhausting the phone, but a file
  inside the limits can still make an unlock slow (about a minute at the
  Argon2 work cap). Argon2 memory is reserved fallibly, so a failed
  allocation is an error, not a crash.

### 5. Bitwarden exports

Protected:

- A password-protected export is decrypted in the core with the KDF its
  file names, within bounded parameters; the password is wiped after use
  and a wrong password is reported without decrypting anything.
- The export is read with bounds (32 MiB, nesting limited by the fixed
  structure, at most 32 folder levels) and treated as untrusted input.
  Values are kept in zeroized memory and the import is added in one step.
- After importing an unencrypted export the app offers to delete it once
  the imported entries are saved; it can delete only that file. The import
  checks that the file is still the kind of export the user confirmed, so
  a plain export swapped in for a protected one is refused.
- A later import merges only into entries an import created (UUID and a
  CustomData record), so a crafted export cannot change other entries;
  dates in the future count as the import time.
- Database content and file names are shown as plain text, so markup in an
  imported title cannot change what the app displays.

Limits:

- An unencrypted export is a plaintext file with every password in it.
  Anything that can read Documents or Downloads can read it until it is
  deleted, and deleting it on flash storage does not erase the blocks; the
  LUKS encryption of `/home` protects them while the phone is off.
- Account-restricted exports cannot be imported; the app asks for a
  password-protected export instead.

### 6. Network attacker and the Nextcloud server

Protected:

- Requests go over https only, through Qt and OpenSSL with the certificates
  the system trusts. A self-signed certificate is accepted only after the
  user confirmed its SHA-256 fingerprint, and then only exactly that
  certificate, for the errors a self-signed certificate raises; a changed
  pinned certificate stops the sync with a warning. Certificate errors are
  never ignored otherwise.
- Redirects are not followed, since Qt 5.6 would send the credentials to
  any redirect target; cookies are not kept.
- The app password is sent as Basic auth on each request and never logged.
  The Login Flow v2 poll token, which yields the app password, goes only to
  the server the user entered, and the flow is refused if the server
  points its poll or login address elsewhere.
- A sync configuration runs only once it is confirmed on this device: the
  settings keep a SHA-256 digest of server, login name, path and pinned
  certificate (not the password). Setting sync up on the phone confirms it;
  a configuration that arrived any other way, such as with a copy from
  another device, sends nothing until the user accepted a dialog showing
  the server. Changing the file or accepting a new certificate keeps a
  confirmation but never creates one. Entries merged from a database unlocked with other
  credentials, such as a shared one, lose the sync marker, so such a file
  cannot redirect the sync (security review before the Harbour
  submission).
- Nextcloud only receives the encrypted KDBX file. A downloaded file is
  untrusted input with the reader's bounds, and it is merged only if it
  opens with the credentials of the open database. An older file served
  again merges without removing newer changes.

Limits:

- A Nextcloud app password opens all files of the account, not only the
  database. Anyone who can open the database sees it in the sync entry,
  also in copies on the computer and on the server; it can be revoked in
  Nextcloud.
- The server, its admin or anyone who breaks into it gets the encrypted
  file and can guess master passwords offline; the KDF parameters decide
  the cost. File size and sync times are visible to the server.
- A user who confirms a wrong fingerprint lets an attacker in the middle
  read the app password and the encrypted file.
- The app password exists in Qt buffers during a sync and cannot be wiped
  there, like other Qt strings.
- Deletions from a copy with the same credentials are applied when the item
  did not change afterwards; a server that serves a file with forged deletion records
  could only do so with the credentials of the database.

## Known limits of the implementation

- **QML and Qt strings cannot be wiped.** The master password typed into the
  password field, revealed field values and on-screen titles, user names,
  URLs and notes exist as `QString` in Qt and the JavaScript engine and are
  freed without zeroing. The input method (keyboard) also sees the typed
  password; Silica's `PasswordField` disables prediction and automatic
  capitalization (`Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase`).
- **C++ buffers are wiped on a best-effort basis.** Key files and exports
  are read with POSIX calls into one exact allocation, without Qt's read
  buffer, and the password bytes have a single owner, the task that uses
  them; both are overwritten with `explicit_bzero` after use. Qt's
  implicit sharing elsewhere can leave copies that are freed without
  zeroing.
- **The strength estimate is a rough guide.** It comes from zxcvbn-c, as
  in KeePassXC. Its word lists are English, with names, film titles and
  common passwords, so a password made of ordinary words of another
  language is often rated higher than it deserves ("der hund läuft über
  die strasse": 164 bits; "the dog runs across the street": 79). The estimator works
  on a copy of the typed password that is wiped afterwards, and its heap
  blocks are overwritten when they are freed; its stack frames are not,
  and they can keep a few characters of the password
  (`docs/security-review-2026-11-password-report.md`, F2). In the dialogs
  the password is a Qt string anyway. Some passwords take the estimator
  up to two seconds, so it runs on a worker thread.
- **The password report hands every password to C code.** The report
  rates all entries at one tap, also those that came with a shared
  database, a merge or an import. The estimator, zxcvbn-c, is 1800 lines
  of C; a memory error in it would be reachable by a crafted password, in
  a process that holds the decrypted database. An independent read of the
  code, a walk of its dictionary tables and fuzzing under sanitizers
  found none (`docs/security-review-2026-11-password-report.md`), and
  `tools/check-estimator.sh` repeats the last two whenever the estimator
  changes. KeePassXC runs the same code on the same data. The core lends
  each password to the estimator without a copy and bounds it to 256
  characters; the walk runs on a stack of its own that is overwritten
  afterwards, and the estimator's heap blocks are wiped, so the report
  leaves no trace of a password (measured on the Jolla Phone with
  `tools/run-residue-check.sh`). CPU registers and caches are not wiped.
  A lock cancels a running report at its next entry; one estimate can
  take up to two seconds for a crafted password, and the lock waits that
  long.
- **HMAC and SHA-2 states are not wiped.** The `hmac` and `sha2` crates
  offer no zeroize support; their internal states, derived from key
  material, are freed without zeroing.
- **Compression buffers are not wiped.** `flate2` keeps part of the
  plaintext in internal buffers (its window on unlock, staged output on
  save) that are freed without zeroing. The buffers the core owns are
  zeroized, also when they grow: a growing buffer moves into a larger
  allocation and the old one is wiped.
- **Copies by the compiler.** Keys are derived straight into zeroized
  buffers, but the compiler leaves further copies on the stack. The calls
  that open, create and save a database and those of the quick unlock run on
  128 KiB of stack that are overwritten afterwards. Up to 0.8.4 they were
  not, and the composite key could stay in memory after a lock. The threads
  that compute Argon2 wipe theirs the same way before they end.
  `tools/run-quick-unlock-residue.sh` checks this, also without a PIN.
  Registers are not wiped.
- **JSON parser buffers are not wiped.** When reading a Bitwarden export,
  `serde_json` copies strings with escape sequences through an internal
  buffer that is freed without zeroing; every value the core keeps is
  zeroized.
- **Memory paging.** The phone swaps to zram (compressed RAM, checked on
  5.2.0.18), not to flash, so swapped pages stay in RAM. The app does not
  lock its memory.
- **Crash dumps.** `kernel.core_pattern` is `|/bin/false` on the Jolla Phone
  (checked on 5.2.0.18), so core dumps are discarded.
- **Screen content.** Revealed values are visible on screen and in
  screenshots the user takes. Whether the app switcher keeps a snapshot of
  the page is **unverified**; the cover itself shows only the lock state.
- **Dependencies.** The core uses established, widely used crates (mostly
  RustCrypto), vendored and pinned; not every crate has a formal audit. The
  `aes` crate is built with `aes_armv8` for hardware AES on aarch64.
- **No TOTP codes.** By design: generating codes from the same database
  would turn two factors into one. `otp` attributes are kept and shown as
  hidden fields.
- **Old values stay in the file.** As in KeePassXC, an edit keeps the
  previous state as a history item (up to `Meta/HistoryMaxItems`, default
  10), and a deleted entry sits in the recycle bin until it is deleted
  there. A changed password therefore remains in the database, encrypted,
  until the history is trimmed or the entry is removed for good. An
  attachment leaves the file once no entry or history item refers to it.
  Backups keep earlier versions until they rotate out; the kept version of
  the last unlock stays until a later unlock is followed by a save.

## Out of scope

- An attacker with root on the phone, a compromised OS or keyboard, or
  hardware attacks on RAM.
- The security of KeePassXC and of other devices that open the same file.
- Phishing: the app does no autofill and does not check where a password is
  pasted.

## Changes in later phases

- None planned at the moment.

## Reporting

See [SECURITY.md](../SECURITY.md): a private report on GitHub, or email
to sailvault-security@mailbox.org.
