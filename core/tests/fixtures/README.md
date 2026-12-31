# KDBX test databases

Made-up content from `tools/kdbx-fixtures/content.xml`, written by KeePassXC
as the reference implementation, except for the files with a hardware key. No
real secrets.

- Password for all files: `sailvault-fixture`, except
  `kdbx4-hardware-key-only.kdbx`, which has none
- Key file for `*-keyfile.kdbx`: `fixture.keyx` (KeePassXC XML key file v2.0)

## Generated with keepassxc-cli

`tools/gen-kdbx-fixtures.sh` creates these and checks their format version.
`keepassxc-cli import` writes AES-KDF with AES-256; entry CustomData in the
content forces KDBX 4.0 (Meta CustomData alone does not), so the 3.1 files are
imported without CustomData.

| File | Format | KDF | Cipher | Key file | Content |
|------|--------|-----|--------|----------|---------|
| `kdbx31-aeskdf.kdbx` | KDBX 3.1 | AES-KDF | AES 256-bit | no | without CustomData |
| `kdbx31-aeskdf-keyfile.kdbx` | KDBX 3.1 | AES-KDF | AES 256-bit | yes | without CustomData |
| `kdbx4-aes-aeskdf.kdbx` | KDBX 4.0 | AES-KDF | AES 256-bit | no | full |
| `kdbx4-aes-aeskdf-keyfile.kdbx` | KDBX 4.0 | AES-KDF | AES 256-bit | yes | full |
| `kdbx4-1000-entries.kdbx` | KDBX 4.0 | AES-KDF | AES 256-bit | no | 1000 entries from `tools/kdbx-fixtures/gen-large-content.py` |

## Made in the KeePassXC GUI

KeePassXC 2.7.12 saves after every settings change when "Automatically save
after every change" is on, so each file is edited in place, never with
"Save As":

1. Copy `kdbx4-aes-aeskdf.kdbx` to the target name.
2. Open the copy, then **Database > Database Settings > Security >
   Encryption Settings > Advanced Settings**.
3. Set the values from the table, click **OK**, then **Database > Save
   Database** (Ctrl+S).

Argon2: 2 iterations, 8 MiB memory, 2 threads. AES-KDF: 10000 rounds.

| File | Format | KDF | Cipher |
|------|--------|-----|--------|
| `kdbx4-aes-argon2d.kdbx` | KDBX 4.0 | Argon2d | AES 256-bit |
| `kdbx4-chacha20-argon2id.kdbx` | KDBX 4.0 | Argon2id | ChaCha20 256-bit |
| `kdbx4-twofish-aeskdf.kdbx` | KDBX 4.0 | AES-KDF | Twofish 256-bit |

## Protected with a hardware key

`keepassxc-cli` cannot create these, so the core does:
`cargo run --example hardware_key_fixtures` takes the content and settings of
`kdbx4-chacha20-argon2id.kdbx` and adds the hardware key. The files therefore
prove nothing about KeePassXC; `tools/check-hardware-key.sh` does, run by hand
with a real key. Each run writes new seeds.

| File | Format | KDF | Cipher | Protected with |
|------|--------|-----|--------|----------------|
| `kdbx4-hardware-key.kdbx` | KDBX 4.0 | Argon2id | ChaCha20 256-bit | password, hardware key |
| `kdbx4-hardware-key-keyfile.kdbx` | KDBX 4.0 | Argon2id | ChaCha20 256-bit | password, key file, hardware key |
| `kdbx4-hardware-key-only.kdbx` | KDBX 4.0 | Argon2id | ChaCha20 256-bit | hardware key |

The hardware key is one in software (`core/tests/support/software_key.rs`):
HMAC-SHA1 with the secret of 20 bytes `0x0b` (RFC 2202, test case 1). Like a
YubiKey slot in variable-length mode it takes the last byte of the 64-byte
challenge and all equal bytes before it as padding. The challenge is the KDF
seed, padded with (64 - n) bytes of the value (64 - n), as KeePassXC does.
