# SailVault

![SailVault: password manager for Sailfish OS](docs/images/cover.png)

A password manager for Sailfish OS that keeps your passwords in a standard
KeePass (KDBX 4) file. No account, no server, no lock-in: the same file
opens in KeePassXC on your computer.

There are other KeePass apps for Sailfish OS, such as ownKeepass on Chum
and KeePassRX on OpenRepos. But none of them could write KDBX 4 files while
running in the app sandbox, so none could be in the Jolla Store. I wanted
my passwords on my phone, in a format I control, in an app that runs
sandboxed. SailVault is written for Sailfish OS 5.2 and tested on the Jolla
Phone (aarch64).

**Status:** version 0.9.1; 0.9 is the last big step before 1.0.0. Reading,
editing, importing, merging, sync through Nextcloud, the quick unlock and
the YubiKey are done and tested on the device. 1.0.0 will mean that this
has proven itself in daily use, not that development ends. SailVault is
available in the Jolla Store (Harbour), where updates arrive later than
here.

<p align="center">
  <img src="docs/images/screenshot-1-entries.jpg" width="30%" alt="Entry list with groups and entries">
  <img src="docs/images/screenshot-2-entry.jpg" width="30%" alt="An entry with its password hidden">
  <img src="docs/images/screenshot-3-settings.jpg" width="30%" alt="Settings with sync, merge and import">
</p>

The screenshots show a demo database with made-up data.

## Features

- Open KDBX 4.0 and 4.1 databases with a master password, a key file or
  both. Supports AES-256, ChaCha20 and Twofish, and AES-KDF, Argon2d and
  Argon2id.
- Open databases that KeePassXC protected with a YubiKey
  (challenge-response), with the key held to the back of the phone over
  NFC. As in KeePassXC the key is needed for unlocking and for every
  save; several changes can wait and be saved with one contact. Setting a
  key up is done in KeePassXC; USB keys and KDBX 3.1 files with a key are
  not supported. Tested with a YubiKey 5C NFC only. SailVault also looks for
  the other keys KeePassXC knows, but going by its firmware source a
  Nitrokey 3 cannot do challenge-response over NFC.
- Add older KDBX 3.1 databases: SailVault stores them as KDBX 4 with the
  stronger Argon2id key derivation, and KeePassXC opens them as before.
  The original file stays unchanged.
- Create, edit, move and delete entries and groups. Edits keep the previous
  version in the entry history, and deleted items go to the recycle bin,
  both as in KeePassXC.
- View earlier versions of an entry; restore items from the recycle bin.
- Search across titles, user names, URLs, notes and tags.
- Copy a field to the clipboard; SailVault clears it after 30 seconds and
  when the database locks.
- Lock after five minutes without use and after one minute in the
  background.
- Optional quick unlock, off by default: a PIN reopens the database after
  it locked, until a time limit of 1 to 12 hours. One wrong PIN, or
  closing the app, asks for the master password again.
- Password generator.
- Rates passwords with the estimator KeePassXC uses (zxcvbn): the master
  password of a new database, where one that is too easy to guess is
  refused, and the password of an entry while you edit it.
- Password report: lists the entries with a weak password and the
  passwords used in more than one entry. An entry you cannot change,
  such as a PIN, can be left out; SailVault and KeePassXC use the same
  mark for it, so each leaves out what the other excluded.
- Create a new database with Argon2id at one of three strengths, all
  measured on the Jolla Phone (about 1, 2.5 and 5 seconds to unlock).
- Keep databases and key files in SailVault's private storage, out of
  reach of other apps. Save a copy to Documents or Downloads to open it
  on your computer.
- Import Bitwarden and Vaultwarden JSON exports, unencrypted or
  password-protected. Running the import again with a newer export merges
  the changes instead of creating duplicates.
- Sync with your own Nextcloud: log in through the browser, and SailVault
  keeps the file on the server and on the phone in step, merging changes
  made on both sides the way KeePassXC does. Without a network, it works
  on and syncs later.
- Merge a copy of the database from a file, for example one from your
  computer, without Nextcloud.

SailVault writes back everything it reads, including data it does not
use itself (attachments, custom data, plugin data), so KeePassXC sees the
same database after SailVault has saved it.

## What SailVault does not do

- **No TOTP codes.** Keeping one-time codes next to the passwords turns two
  factors into one. SailVault keeps `otp` fields from KeePassXC intact and
  shows them as hidden fields, but does not generate codes.
- **No fingerprint unlock.** Harbour apps cannot use the fingerprint
  reader, and I won't store anything that unlocks the database without
  your master password.
- **No autofill.** Sailfish OS has no API for it.
- **No Bitwarden sync.** The import reads an export file; SailVault never
  talks to a Bitwarden server.

## Security

SailVault connects to nothing but your own Nextcloud, and only once you set
up sync. It never writes decrypted data to disk. By default it asks for the
full master password every time; a quick unlock with a PIN is optional.

- Decryption, key handling and parsing run in a Rust core that does no
  file or network I/O. Keys and decrypted values are wiped from memory
  when the database locks. With the quick unlock on, the key stays there
  encrypted until the time limit.
- The UI only gets what it displays: list titles and the one field you
  open.
- Every save goes to a temporary file, is decrypted again to verify it and
  only then replaces the database. The last three versions are kept as
  backups in the app's private directory. Next to them SailVault keeps
  the version the last unlock opened, which can be restored from the
  database list.
- Databases and key files live in SailVault's private directory, which
  other sandboxed apps cannot read. The sandbox gives SailVault access to
  Documents, Downloads, memory cards, the internet and NFC, and nothing
  else; it uses them to add files, save copies, read imports, sync and
  ask a hardware key.
- Sync uses https only. A self-signed server certificate is accepted only
  after you confirmed its fingerprint, and then only that certificate. The
  Nextcloud app password is stored in the database itself, as the entry
  "Nextcloud sync (SailVault)", so the master password protects it; you
  can revoke it in Nextcloud at any time. Nextcloud only ever receives the
  encrypted file.

The [threat model](docs/threat-model.md) explains what SailVault protects
against, what it does not, and the known limits (for example, Qt strings
in the UI cannot be wiped).

Found a vulnerability? Please report it privately, as described in
[SECURITY.md](SECURITY.md), and not as a public issue.

## Install

SailVault is available in the Jolla Store (Harbour). You can also build
the RPM yourself (see below) and install it with `sfdk deploy` or `pkcon
install-local`.

Uninstalling SailVault keeps your databases, key files and backups on the
phone, so a reinstall finds them again. To remove them, delete each
database in the app first; [PRIVACY.md](PRIVACY.md#uninstalling) has the
details.

## Using a database from KeePassXC

1. Copy the `.kdbx` file, and your key file if you use one, to Documents
   or Downloads on the phone, or to a memory card.
2. In SailVault, choose **Add existing database** from the pulley menu,
   pick the file and unlock it. SailVault keeps its own copy and offers to
   delete the originals.
3. To take the database back to your computer, open the list of databases,
   long-press it and choose **Save copy**.

To keep both in step, set up sync with Nextcloud from the pulley menu of
the entry list and open the same file in KeePassXC through the Nextcloud
client on your computer. Without Nextcloud, **Merge with file** brings the
changes of a newer copy from your computer into the phone's database.

## Using a YubiKey

The key has to support challenge-response (HMAC-SHA1) and NFC, such as the
YubiKey 5 NFC and 5C NFC; I tested the 5C NFC. Yubico's "Security Key"
models only do FIDO, so they work neither here nor in KeePassXC.

To add a key to a database you already have in SailVault:

1. On your computer, set up slot 2 of the key for challenge-response with
   Yubico Authenticator. This overwrites what the slot held before. Write
   down the secret and keep it somewhere safe: without the key or its
   secret, nobody can open the database.
2. In SailVault, long press the database in the database list and choose
   "Save copy". Give the copy a new name and move it to your computer.
3. Open the copy in KeePassXC, go to Database > Database Security > Add
   additional protection > Add Challenge Response, choose your key and save.
4. Move the file back to the phone, choose "Add existing database" in
   SailVault and set "Hardware key" to "Slot 2". A PIN has to be set again.
   If you use the Nextcloud sync, set it up again with a new file name on
   the server.
5. Once everything works, delete the old database and its copies, also on
   Nextcloud: they still open without the key.

Every save needs the key, but any one key is enough. Backup keys set up with
the same secret open the latest version too, as nothing about the database
is stored on a key. To save several changes with one contact, choose "Not
now" and then "Save" in the pulley menu of the list.

## Moving from Bitwarden or Vaultwarden

1. In the Bitwarden web vault, export your vault as **.json** or as
   **.json (Encrypted)** with the **Password protected** option. Exports
   tied to your account cannot be read outside Bitwarden.
2. Copy the file to Documents or Downloads on the phone, or to a memory
   card.
3. Open your database in SailVault and choose **Import** from the pulley
   menu.

The entries land in the group "Bitwarden import", with fields mapped the
same way KeePassXC maps them. An unencrypted export holds all your passwords in
plain text, so SailVault offers to delete it after the import. Details:
[docs/bitwarden-export.md](docs/bitwarden-export.md).

## Building

You need the [Sailfish SDK](https://docs.sailfishos.org/Tools/Sailfish_SDK/)
(tested with 3.13) and its aarch64 build target. The Rust core needs a newer
Rust than the SDK has, so it is built on your computer first, with
[rustup](https://rustup.rs/), and `sfdk build` links it. The Rust
dependencies are vendored in `core/vendor`, so both steps work offline once
the toolchain is installed.

```sh
rustup toolchain install 1.95.0 --profile minimal \
    --component rustfmt,clippy \
    --target aarch64-unknown-linux-gnu --target armv7-unknown-linux-gnueabihf
tools/build-core.sh
sfdk config --global --push target SailfishOS-5.1.0.11-aarch64
sfdk build
```

Run `tools/build-core.sh` again after every change in `core/`.

The RPM lands in `RPMS/`. To run the Harbour validator on it:

```sh
sfdk -c no-fix-version build
sfdk check RPMS/harbour-sailvault-*.rpm
```

The core tests run on the host and need Rust 1.95 or newer. The writer
tests open the saved files with `keepassxc-cli`, so install KeePassXC first:

```sh
cargo test --manifest-path core/Cargo.toml
```

## How it is built

```
core/   Rust: KDBX 4 codec, crypto, merge, import, search. C API, no I/O.
src/    C++ (Qt 5.6): file access, list models, clipboard, auto-lock; C
        glue for the strength estimator and a stack that is wiped.
qml/    Silica user interface.
third_party/  zxcvbn-c, the password strength estimator of KeePassXC.
docs/   Threat model, security review, Bitwarden export format.
tools/  Fixture generators, measurement scripts, license notice generator.
```

`tools/run-bridge-tests.sh` runs the tests of the C++ bridge on the host
(`tests/bridge`), the sync against a simulated Nextcloud included; they need
Qt 5 and no device.

Test databases in `core/tests/fixtures` hold fake data only and are made
with `keepassxc-cli` or the KeePassXC GUI. Their password is
`sailvault-fixture`.

## Contributing

Bug reports and ideas are welcome as
[issues](https://github.com/tordenskjoldsw/harbour-sailvault/issues). If you
plan a pull request, open an issue first so we can agree on the approach.
Please never attach a real database or a real export, not even an encrypted
one.

## AI disclosure

- **AI-assisted development.** I write SailVault's code together with
  Claude Code, an AI coding agent. I write much of it myself; Claude
  Code contributes code, suggested fixes, refactoring, tests and
  documentation, always under my direction.
- **Reviewed and owned by me.** I review every change before it is
  committed. I decide what ships and I am responsible for it.
- **Verified, not trusted.** Generated code gets no special trust. Every
  crypto path is covered by test vectors. Databases made in KeePassXC
  with each supported cipher and key derivation are part of the tests,
  and files saved by SailVault must open in KeePassXC with nothing lost,
  unknown data included. The app uses established crypto crates and no
  hand-written cryptography. Device results are stated only when they
  were measured on a Jolla phone.

## License

[MIT](LICENSE). The licenses of the bundled Rust crates are listed on the
About page in the app.

SailVault is an independent project and not affiliated with KeePass,
KeePassXC, Bitwarden or Jolla.
