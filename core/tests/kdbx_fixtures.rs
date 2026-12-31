//! Reads databases written by KeePassXC (`core/tests/fixtures/README.md`).

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use sailvault_core::bitwarden;
use sailvault_core::kdbx::{
    version, Argon2Variant, Cipher, CompositeKey, Compression, Database, Entry, Group, KdbxError,
    KdfLevel, KdfParameters, NewField, OuterHeader,
};
use sailvault_core::quick_unlock::{QuickUnlock, Stored};

const KDBX31: &[u8] = include_bytes!("fixtures/kdbx31-aeskdf.kdbx");
const KDBX31_KEYFILE: &[u8] = include_bytes!("fixtures/kdbx31-aeskdf-keyfile.kdbx");
const AES_AESKDF: &[u8] = include_bytes!("fixtures/kdbx4-aes-aeskdf.kdbx");
const AES_AESKDF_KEYFILE: &[u8] = include_bytes!("fixtures/kdbx4-aes-aeskdf-keyfile.kdbx");
const AES_ARGON2D: &[u8] = include_bytes!("fixtures/kdbx4-aes-argon2d.kdbx");
const CHACHA20_ARGON2ID: &[u8] = include_bytes!("fixtures/kdbx4-chacha20-argon2id.kdbx");
const TWOFISH_AESKDF: &[u8] = include_bytes!("fixtures/kdbx4-twofish-aeskdf.kdbx");

#[derive(Debug, PartialEq)]
enum Kdf {
    Aes,
    Argon2d,
    Argon2id,
}

fn header(data: &[u8]) -> OuterHeader {
    OuterHeader::parse(data).unwrap().0
}

fn kdf(header: &OuterHeader) -> Kdf {
    match &header.kdf {
        KdfParameters::AesKdf { .. } => Kdf::Aes,
        KdfParameters::Argon2 {
            variant: Argon2Variant::Argon2d,
            ..
        } => Kdf::Argon2d,
        KdfParameters::Argon2 {
            variant: Argon2Variant::Argon2id,
            ..
        } => Kdf::Argon2id,
    }
}

#[test]
fn fixture_headers_match_the_documented_settings() {
    let expected = [
        (AES_AESKDF, Cipher::Aes256, Kdf::Aes),
        (AES_AESKDF_KEYFILE, Cipher::Aes256, Kdf::Aes),
        (AES_ARGON2D, Cipher::Aes256, Kdf::Argon2d),
        (CHACHA20_ARGON2ID, Cipher::ChaCha20, Kdf::Argon2id),
        (TWOFISH_AESKDF, Cipher::Twofish, Kdf::Aes),
    ];
    for (data, cipher, expected_kdf) in expected {
        let header = header(data);
        assert_eq!(header.minor_version, 0);
        assert_eq!(header.cipher, cipher);
        assert_eq!(header.compression, Compression::Gzip);
        assert_eq!(kdf(&header), expected_kdf);
    }
}

#[test]
fn gui_fixtures_use_the_documented_kdf_parameters() {
    for data in [AES_ARGON2D, CHACHA20_ARGON2ID] {
        match header(data).kdf {
            KdfParameters::Argon2 {
                iterations,
                memory_bytes,
                parallelism,
                version,
                ..
            } => {
                assert_eq!((iterations, memory_bytes, parallelism), (2, 8 << 20, 2));
                assert_eq!(version, 0x13);
            }
            other => panic!("unexpected KDF {other:?}"),
        }
    }
    match header(TWOFISH_AESKDF).kdf {
        KdfParameters::AesKdf { rounds, .. } => assert_eq!(rounds, 10_000),
        other => panic!("unexpected KDF {other:?}"),
    }
}

#[test]
fn kdbx3_fixtures_are_version_3_1() {
    for data in [KDBX31, KDBX31_KEYFILE] {
        assert_eq!(version(data), Ok((3, 1)));
        assert_eq!(
            OuterHeader::parse(data).map(|_| ()),
            Err(KdbxError::UnsupportedVersion { major: 3, minor: 1 })
        );
    }
}

#[test]
fn non_kdbx_and_truncated_input_is_rejected() {
    assert_eq!(
        OuterHeader::parse(b"not a database").map(|_| ()),
        Err(KdbxError::NotKdbx)
    );
    assert_eq!(OuterHeader::parse(&[]).map(|_| ()), Err(KdbxError::NotKdbx));
    for length in [12, 40, 100] {
        assert!(matches!(
            OuterHeader::parse(&AES_ARGON2D[..length]),
            Err(KdbxError::InvalidHeader(_))
        ));
    }
}

#[test]
fn newer_major_version_is_rejected() {
    let mut data = AES_ARGON2D.to_vec();
    data[10] = 5;
    assert_eq!(
        OuterHeader::parse(&data).map(|_| ()),
        Err(KdbxError::UnsupportedVersion { major: 5, minor: 0 })
    );
}

const PASSWORD: &[u8] = b"sailvault-fixture";
const KEY_FILE: &[u8] = include_bytes!("fixtures/fixture.keyx");

fn key(key_file: bool) -> CompositeKey {
    CompositeKey::new(Some(PASSWORD), key_file.then_some(KEY_FILE)).unwrap()
}

fn open(data: &[u8], key_file: bool) -> Database {
    Database::open(data, key(key_file)).unwrap()
}

fn kdbx4_fixtures() -> [(&'static str, Database); 5] {
    [
        ("aes-aeskdf", open(AES_AESKDF, false)),
        ("aes-aeskdf-keyfile", open(AES_AESKDF_KEYFILE, true)),
        ("aes-argon2d", open(AES_ARGON2D, false)),
        ("chacha20-argon2id", open(CHACHA20_ARGON2ID, false)),
        ("twofish-aeskdf", open(TWOFISH_AESKDF, false)),
    ]
}

fn uuid(base64: &str) -> [u8; 16] {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(base64)
        .unwrap()
        .try_into()
        .unwrap()
}

fn value(entry: &Entry<'_>, key: &str) -> String {
    entry.field(key).unwrap().value().to_string()
}

fn subgroup<'a>(group: &Group<'a>, name: &str) -> Group<'a> {
    group.groups().find(|g| *g.name() == name).unwrap()
}

fn entry<'a>(group: &Group<'a>, title: &str) -> Entry<'a> {
    group
        .entries()
        .find(|e| value(e, "Title") == title)
        .unwrap_or_else(|| panic!("entry {title} missing"))
}

#[test]
fn every_kdbx4_fixture_exposes_the_full_content() {
    for (name, database) in kdbx4_fixtures() {
        assert_full_content(name, &database, true);
    }
}

/// The content of `tools/kdbx-fixtures/content.xml`. KDBX 3.1 fixtures are
/// written without the CustomData items, which would force KDBX 4.
fn assert_full_content(name: &str, database: &Database, custom_data: bool) {
    {
        let root = database.root_group().unwrap();
        assert_eq!(*root.name(), "Root", "{name}");

        let login = entry(&root, "Example login");
        assert_eq!(
            login.uuid(),
            Some(uuid("EBAQEBAQEBAQEBAQEBAQEA==")),
            "{name}"
        );
        assert_eq!(value(&login, "UserName"), "alice@example.org");
        assert_eq!(value(&login, "Password"), "current-password-3");
        assert!(login.field("Password").unwrap().is_protected());
        assert_eq!(value(&login, "PIN"), "4711");
        assert!(login.field("PIN").unwrap().is_protected());
        assert_eq!(value(&login, "Department"), "Engineering");
        assert!(!login.field("Department").unwrap().is_protected());
        assert_eq!(value(&login, "KP2A_URL_1"), "https://login.example.org");
        assert_eq!(
            value(&login, "Notes"),
            "First line\nSecond line with umlauts: äöü ß"
        );
        assert_eq!(
            value(&login, "otp"),
            "otpauth://totp/Example:alice%40example.org?secret=JBSWY3DPEHPK3PXP\
             &period=30&digits=6&issuer=Example"
        );
        let mut tags: Vec<String> = login.tags().split([',', ';']).map(String::from).collect();
        tags.sort();
        assert_eq!(tags, ["favorite", "work"], "{name}");

        let history: Vec<String> = login.history().map(|h| value(&h, "Password")).collect();
        assert_eq!(history, ["old-password-1", "old-password-2"], "{name}");

        let special = entry(&root, "Special characters äöü 🔐");
        assert_eq!(
            value(&special, "Password"),
            "<special> & \"quotes\" 'apostrophes' äöü 🔐"
        );
        let attachments: Vec<_> = special.attachments().collect();
        assert_eq!(attachments.len(), 1, "{name}");
        assert_eq!(*attachments[0].name(), "hello.txt");
        let binary = database.attachment(&attachments[0]).unwrap();
        assert_eq!(
            binary.data.as_slice(),
            b"Hello from a SailVault test attachment.\n"
        );

        let cards = subgroup(&subgroup(&root, "Banking"), "Cards");
        let card = entry(&cards, "Example card");
        assert_eq!(value(&card, "card_number"), "4111111111111111");
        assert_eq!(value(&card, "card_code"), "123");
        assert_eq!(value(&card, "Password"), "");

        let recycle_bin = subgroup(&root, "Recycle Bin");
        assert_eq!(database.recycle_bin(), recycle_bin.uuid(), "{name}");
        assert_eq!(
            value(&entry(&recycle_bin, "Recycled entry"), "Password"),
            "recycled-password"
        );

        let deleted = database.deleted_objects();
        assert_eq!(deleted.len(), 1, "{name}");
        assert_eq!(deleted[0].uuid, uuid("cHBwcHBwcHBwcHBwcHBwcA=="));

        if custom_data {
            let meta = database.meta().unwrap();
            let items: Vec<String> = meta
                .child("CustomData")
                .unwrap()
                .children_named("Item")
                .map(|item| item.child("Key").unwrap().text().to_string())
                .collect();
            assert!(items.contains(&"SailVaultFixtureMeta".to_owned()), "{name}");
            let items: Vec<String> = login
                .element()
                .child("CustomData")
                .unwrap()
                .children_named("Item")
                .map(|item| item.child("Key").unwrap().text().to_string())
                .collect();
            assert!(
                items.contains(&"SailVaultFixtureEntry".to_owned()),
                "{name}"
            );
        }
    }
}

#[test]
fn wrong_password_or_missing_key_file_is_reported() {
    for data in [AES_AESKDF, AES_ARGON2D, CHACHA20_ARGON2ID, TWOFISH_AESKDF] {
        let wrong = CompositeKey::new(Some(b"wrong"), None).unwrap();
        assert_eq!(
            Database::open(data, wrong).map(|_| ()),
            Err(KdbxError::InvalidCredentials)
        );
    }
    assert_eq!(
        Database::open(AES_AESKDF_KEYFILE, key(false)).map(|_| ()),
        Err(KdbxError::InvalidCredentials)
    );
}

#[test]
fn tampered_files_are_rejected() {
    let (_, header_length) = OuterHeader::parse(AES_ARGON2D).unwrap();

    let mut hash = AES_ARGON2D.to_vec();
    hash[header_length] ^= 0x01;
    assert_eq!(
        Database::open(&hash, key(false)).map(|_| ()),
        Err(KdbxError::HeaderCorrupted)
    );

    let mut header = AES_ARGON2D.to_vec();
    header[header_length - 10] ^= 0x01;
    assert!(Database::open(&header, key(false)).is_err());

    let mut payload = AES_ARGON2D.to_vec();
    let last = payload.len() - 50;
    payload[last] ^= 0x01;
    assert_eq!(
        Database::open(&payload, key(false)).map(|_| ()),
        Err(KdbxError::PayloadCorrupted)
    );

    let truncated = &AES_ARGON2D[..AES_ARGON2D.len() - 40];
    assert_eq!(
        Database::open(truncated, key(false)).map(|_| ()),
        Err(KdbxError::PayloadCorrupted)
    );
}

fn titles(entries: &[sailvault_core::kdbx::ListedEntry<'_>]) -> Vec<String> {
    entries
        .iter()
        .map(|listed| value(&listed.entry, "Title"))
        .collect()
}

#[test]
fn lists_all_current_entries_with_their_group() {
    let database = open(AES_ARGON2D, false);
    let entries = database.entries().unwrap();
    assert_eq!(
        titles(&entries),
        [
            "Example login",
            "Special characters äöü 🔐",
            "Example card",
            "Recycled entry"
        ]
    );
    let groups: Vec<String> = entries.iter().map(|l| l.group.name().to_string()).collect();
    assert_eq!(groups, ["Root", "Root", "Cards", "Recycle Bin"]);
    let searchable: Vec<bool> = entries.iter().map(|l| l.searchable).collect();
    assert_eq!(searchable, [true, true, true, false]);
}

#[test]
fn search_matches_visible_fields_and_tags_but_not_secrets() {
    let database = open(AES_ARGON2D, false);
    let search = |query: &str| titles(&database.search(query).unwrap());

    assert_eq!(search("EXAMPLE login"), ["Example login"]);
    assert_eq!(search("alice"), ["Example login"]);
    assert_eq!(search("example.org"), ["Example login"]);
    assert_eq!(search("umlauts"), ["Example login"]);
    assert_eq!(search("favorite"), ["Example login"]);
    assert_eq!(
        search("ÄÖÜ"),
        ["Example login", "Special characters äöü 🔐"]
    );
    assert!(search("current-password-3").is_empty());
    assert!(search("4111111111111111").is_empty());
    assert!(search("recycled").is_empty());
    assert!(search("example nothing-matches").is_empty());
    assert_eq!(
        search("  "),
        ["Example login", "Special characters äöü 🔐", "Example card"]
    );
}

const LARGE: &[u8] = include_bytes!("fixtures/kdbx4-1000-entries.kdbx");

#[test]
fn large_fixture_lists_and_searches_1000_entries() {
    let database = open(LARGE, false);
    let entries = database.entries().unwrap();
    assert_eq!(entries.len(), 1000);
    assert_eq!(database.root_group().unwrap().groups().count(), 10);

    let with_history = entries
        .iter()
        .filter(|listed| listed.entry.history().count() == 2)
        .count();
    assert_eq!(with_history, 100);

    let found = database.search("user0500@example.org").unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(value(&found[0].entry, "Password"), "password-0500");
    assert_eq!(database.search("example.org").unwrap().len(), 1000);
}

// Writer: every fixture must survive a save unchanged, and KeePassXC must
// read what SailVault writes.

struct TempFile(PathBuf);

impl TempFile {
    fn write(name: &str, data: &[u8]) -> Self {
        let path =
            std::env::temp_dir().join(format!("sailvault-{}-{name}.kdbx", std::process::id()));
        std::fs::write(&path, data).unwrap();
        Self(path)
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Runs keepassxc-cli, the reference implementation, on a database file:
/// `keepassxc-cli <arguments> -q [-k fixture.keyx] <file> <trailing>`.
fn keepassxc_cli(arguments: &[&str], file: &TempFile, key_file: bool, trailing: &[&str]) -> String {
    let mut command = Command::new("keepassxc-cli");
    // KeePassXC keeps CustomData in a QHash, whose order depends on the
    // per-process hash seed; a fixed seed makes two exports comparable.
    command.env("QT_HASH_SEED", "0").args(arguments).arg("-q");
    if key_file {
        command.arg("-k").arg(fixture_path("fixture.keyx"));
    }
    let mut child = command
        .arg(&file.0)
        .args(trailing)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("keepassxc-cli must be installed to run the writer tests");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"sailvault-fixture\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "keepassxc-cli {arguments:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// KeePassXC stamps every CustomData `_LAST_MODIFIED` item with the export
/// time, so those items cannot be compared between two exports.
fn without_export_time(xml: &str) -> String {
    let mut lines: Vec<&str> = xml.lines().collect();
    while let Some(key) = lines
        .iter()
        .position(|line| line.trim() == "<Key>_LAST_MODIFIED</Key>")
    {
        lines.drain(key - 1..key + 3);
    }
    lines.join("\n")
}

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn settings(header: &OuterHeader) -> (u16, Cipher, Compression, KdfParameters) {
    let mut kdf = header.kdf.clone();
    match &mut kdf {
        KdfParameters::AesKdf { seed, .. } => *seed = [0; 32],
        KdfParameters::Argon2 { salt, .. } => salt.clear(),
    }
    (header.minor_version, header.cipher, header.compression, kdf)
}

fn all_kdbx4_fixtures() -> Vec<(&'static str, &'static [u8], bool)> {
    vec![
        ("aes-aeskdf", AES_AESKDF, false),
        ("aes-aeskdf-keyfile", AES_AESKDF_KEYFILE, true),
        ("aes-argon2d", AES_ARGON2D, false),
        ("chacha20-argon2id", CHACHA20_ARGON2ID, false),
        ("twofish-aeskdf", TWOFISH_AESKDF, false),
        ("1000-entries", LARGE, false),
    ]
}

#[test]
fn saved_fixtures_reopen_with_identical_content_and_settings() {
    for (name, data, key_file) in all_kdbx4_fixtures() {
        let database = open(data, key_file);
        let saved = database.save().unwrap();
        assert_ne!(saved, data, "{name}: seeds must be fresh");

        let reopened = Database::open(&saved, key(key_file)).unwrap();
        assert!(reopened.document() == database.document(), "{name}");
        assert!(reopened.binaries() == database.binaries(), "{name}");
        assert_eq!(
            settings(reopened.header()),
            settings(database.header()),
            "{name}"
        );
        assert_ne!(
            reopened.header().kdf,
            database.header().kdf,
            "{name}: KDF seed must be fresh"
        );
    }
}

#[test]
fn keepassxc_reads_saved_fixtures_as_the_originals() {
    for (name, data, key_file) in all_kdbx4_fixtures() {
        let saved = open(data, key_file).save().unwrap();
        let original_file = TempFile::write(&format!("{name}-original"), data);
        let saved_file = TempFile::write(&format!("{name}-saved"), &saved);
        let original = without_export_time(&keepassxc_cli(
            &["export", "-f", "xml"],
            &original_file,
            key_file,
            &[],
        ));
        let exported = without_export_time(&keepassxc_cli(
            &["export", "-f", "xml"],
            &saved_file,
            key_file,
            &[],
        ));
        assert!(exported.contains("<KeePassFile>"), "{name}");
        let difference = original
            .lines()
            .zip(exported.lines())
            .enumerate()
            .find(|(_, (a, b))| a != b)
            .map(|(line, (a, b))| format!("line {line}: {a:?} vs {b:?}"))
            .unwrap_or_else(|| {
                format!(
                    "{} vs {} lines",
                    original.lines().count(),
                    exported.lines().count()
                )
            });
        assert!(
            original == exported,
            "{name}: KeePassXC export differs at {difference}"
        );
    }
}

const NOW: i64 = 1_767_261_600; // 2026-01-01T10:00:00Z, the fixture timestamp

#[test]
fn added_entries_follow_keepassxc_layout_and_memory_protection() {
    let mut database = open(AES_ARGON2D, false);
    let root_uuid = database.root_group().unwrap().uuid().unwrap();
    let uuid = database
        .add_entry(
            &root_uuid,
            &[
                ("Title", "Added on the phone"),
                ("UserName", "bob"),
                ("Password", "p4ss <&>"),
                ("URL", "https://added.example.org"),
                ("Notes", "line one\nline two"),
                ("PIN", "0000"),
            ],
            NOW,
        )
        .unwrap();

    let root = database.root_group().unwrap();
    let added = root
        .entries()
        .find(|entry| entry.uuid() == Some(uuid))
        .expect("entry is in the root group");
    let keys: Vec<String> = added.fields().map(|f| f.key().to_string()).collect();
    assert_eq!(
        keys,
        ["Title", "UserName", "Password", "URL", "Notes", "PIN"]
    );
    assert_eq!(value(&added, "Title"), "Added on the phone");
    assert_eq!(value(&added, "Password"), "p4ss <&>");
    assert_eq!(value(&added, "Notes"), "line one\nline two");
    assert!(added.field("Password").unwrap().is_protected());
    assert!(!added.field("Title").unwrap().is_protected());
    assert!(!added.field("PIN").unwrap().is_protected());
    assert_eq!(added.history().count(), 0);

    let times = added.element().child("Times").unwrap();
    let fixture_time = root
        .element()
        .child("Times")
        .unwrap()
        .child("CreationTime")
        .unwrap()
        .text();
    for name in ["CreationTime", "LastModificationTime", "LocationChanged"] {
        assert_eq!(*times.child(name).unwrap().text(), *fixture_time, "{name}");
    }

    let children: Vec<&str> = root
        .element()
        .elements()
        .map(|element| element.name.as_str())
        .collect();
    let last_entry = children.iter().rposition(|name| *name == "Entry").unwrap();
    let first_group = children.iter().position(|name| *name == "Group").unwrap();
    assert!(last_entry < first_group, "entries stay before subgroups");
    assert_eq!(root.entries().last().unwrap().uuid(), Some(uuid));
}

#[test]
fn added_entry_in_a_subgroup_survives_a_save_and_keepassxc_reads_it() {
    let mut database = open(CHACHA20_ARGON2ID, false);
    let cards = subgroup(
        &subgroup(&database.root_group().unwrap(), "Banking"),
        "Cards",
    )
    .uuid()
    .unwrap();
    assert_eq!(
        database
            .add_entry(&[0xAB; 16], &[("Title", "x")], NOW)
            .map(|_| ()),
        Err(KdbxError::UnknownGroup)
    );
    database
        .add_entry(
            &cards,
            &[("Title", "Phone card"), ("Password", "s3cret äöü")],
            NOW,
        )
        .unwrap();

    let saved = database.save().unwrap();
    let reopened = Database::open(&saved, key(false)).unwrap();
    let cards = subgroup(
        &subgroup(&reopened.root_group().unwrap(), "Banking"),
        "Cards",
    );
    assert_eq!(
        value(&entry(&cards, "Phone card"), "Password"),
        "s3cret äöü"
    );
    assert_eq!(reopened.entries().unwrap().len(), 5);

    let file = TempFile::write("added-entry", &saved);
    let shown = keepassxc_cli(
        &["show", "-a", "Password", "-a", "UserName", "-a", "Title"],
        &file,
        false,
        &["Banking/Cards/Phone card"],
    );
    assert_eq!(shown, "s3cret äöü\n\nPhone card\n");
}

#[test]
fn edited_and_deleted_entries_survive_a_save_and_keepassxc_reads_them() {
    let mut database = open(AES_AESKDF, false);
    let (login, card, recycled) = {
        let root = database.root_group().unwrap();
        (
            entry(&root, "Example login").uuid().unwrap(),
            entry(
                &subgroup(&subgroup(&root, "Banking"), "Cards"),
                "Example card",
            )
            .uuid()
            .unwrap(),
            entry(&subgroup(&root, "Recycle Bin"), "Recycled entry")
                .uuid()
                .unwrap(),
        )
    };
    assert_eq!(
        database.update_entry(&login, &[("Password", "rotated-password-4")], NOW),
        Ok(true)
    );
    assert_eq!(database.delete_entry(&card, NOW), Ok(false));
    assert_eq!(database.delete_entry(&recycled, NOW), Ok(true));

    let saved = database.save().unwrap();
    let reopened = Database::open(&saved, key(false)).unwrap();
    let root = reopened.root_group().unwrap();
    let login = entry(&root, "Example login");
    assert_eq!(value(&login, "Password"), "rotated-password-4");
    let history: Vec<String> = login.history().map(|h| value(&h, "Password")).collect();
    assert_eq!(
        history,
        ["old-password-1", "old-password-2", "current-password-3"]
    );
    assert_eq!(
        subgroup(&subgroup(&root, "Banking"), "Cards")
            .entries()
            .count(),
        0
    );
    let bin = subgroup(&root, "Recycle Bin");
    assert_eq!(bin.entries().count(), 1);
    assert_eq!(
        value(&entry(&bin, "Example card"), "card_number"),
        "4111111111111111"
    );
    let deleted = reopened.deleted_objects();
    assert_eq!(deleted.len(), 2);
    assert_eq!(deleted[1].uuid, recycled);

    let file = TempFile::write("edited", &saved);
    let listing = keepassxc_cli(&["ls", "-R", "-f"], &file, false, &[]);
    assert!(listing.contains("Recycle Bin/Example card\n"), "{listing}");
    assert!(!listing.contains("Recycled entry"), "{listing}");
    assert!(!listing.contains("Banking/Cards/Example card"), "{listing}");
    let shown = keepassxc_cli(
        &["show", "-a", "Password"],
        &file,
        false,
        &["Example login"],
    );
    assert_eq!(shown, "rotated-password-4\n");
}

#[test]
fn an_entry_excluded_from_reports_stays_excluded_through_keepassxc() {
    let mut database = open(AES_AESKDF, false);
    assert_eq!(database.header().minor_version, 0);
    let login = entry(&database.root_group().unwrap(), "Example login")
        .uuid()
        .unwrap();
    assert_eq!(
        database.set_excluded_from_reports(&login, true, NOW),
        Ok(true)
    );
    let saved = database.save().unwrap();
    assert_eq!(header(&saved).minor_version, 1);

    let file = TempFile::write("excluded", &saved);
    let exported = keepassxc_cli(&["export", "-f", "xml"], &file, false, &[]);
    assert_eq!(
        exported
            .matches("<QualityCheck>False</QualityCheck>")
            .count(),
        1,
        "{exported}"
    );

    // KeePassXC saves the file after a change to another entry and keeps
    // the mark.
    keepassxc_cli(
        &["edit", "-u", "changed-in-keepassxc"],
        &file,
        false,
        &["Banking/Cards/Example card"],
    );
    let changed = std::fs::read(&file.0).unwrap();
    assert_eq!(header(&changed).minor_version, 1);
    let reopened = Database::open(&changed, key(false)).unwrap();
    let root = reopened.root_group().unwrap();
    assert!(entry(&root, "Example login").excluded_from_reports());
    let card = entry(
        &subgroup(&subgroup(&root, "Banking"), "Cards"),
        "Example card",
    );
    assert_eq!(value(&card, "UserName"), "changed-in-keepassxc");
    assert!(!card.excluded_from_reports());
}

#[test]
fn a_deleted_group_lands_in_the_recycle_bin_with_its_content() {
    let mut database = open(TWOFISH_AESKDF, false);
    let banking = subgroup(&database.root_group().unwrap(), "Banking")
        .uuid()
        .unwrap();
    assert_eq!(database.deletes_permanently(&banking), Ok(false));
    assert_eq!(database.delete_group(&banking, NOW), Ok(false));
    assert_eq!(database.deletes_permanently(&banking), Ok(true));

    let saved = database.save().unwrap();
    let reopened = Database::open(&saved, key(false)).unwrap();
    let root = reopened.root_group().unwrap();
    assert!(root.groups().all(|group| *group.name() != "Banking"));
    let bin = subgroup(&root, "Recycle Bin");
    let cards = subgroup(&subgroup(&bin, "Banking"), "Cards");
    assert_eq!(
        value(&entry(&cards, "Example card"), "card_number"),
        "4111111111111111"
    );
    assert!(
        reopened.deleted_objects().len() == 1,
        "nothing new is recorded"
    );

    let file = TempFile::write("deleted-group", &saved);
    let listing = keepassxc_cli(&["ls", "-R", "-f"], &file, false, &[]);
    assert!(
        listing.contains("Recycle Bin/Banking/Cards/Example card\n"),
        "{listing}"
    );
    assert!(!listing.contains("\nBanking/"), "{listing}");
}

#[test]
fn moved_entries_keep_their_history_and_keepassxc_finds_them() {
    let mut database = open(AES_AESKDF, false);
    let (root_uuid, cards, login, recycled) = {
        let root = database.root_group().unwrap();
        (
            root.uuid().unwrap(),
            subgroup(&subgroup(&root, "Banking"), "Cards")
                .uuid()
                .unwrap(),
            entry(&root, "Example login").uuid().unwrap(),
            entry(&subgroup(&root, "Recycle Bin"), "Recycled entry")
                .uuid()
                .unwrap(),
        )
    };
    assert_eq!(database.move_entry(&login, &cards, NOW), Ok(true));
    assert_eq!(database.move_entry(&recycled, &root_uuid, NOW), Ok(true));

    let saved = database.save().unwrap();
    let reopened = Database::open(&saved, key(false)).unwrap();
    let root = reopened.root_group().unwrap();
    let login = entry(
        &subgroup(&subgroup(&root, "Banking"), "Cards"),
        "Example login",
    );
    assert_eq!(login.history().count(), 2);
    assert_eq!(subgroup(&root, "Recycle Bin").entries().count(), 0);
    assert_eq!(reopened.deleted_objects().len(), 1);

    let file = TempFile::write("moved", &saved);
    let listing = keepassxc_cli(&["ls", "-R", "-f"], &file, false, &[]);
    assert!(
        listing.contains("Banking/Cards/Example login\n"),
        "{listing}"
    );
    assert!(listing.contains("\nRecycled entry\n"), "{listing}");
    let shown = keepassxc_cli(
        &["show", "-a", "Password"],
        &file,
        false,
        &["Banking/Cards/Example login"],
    );
    assert_eq!(shown, "current-password-3\n");
}

#[test]
fn protected_fields_of_a_new_entry_stay_protected_in_keepassxc() {
    let mut database = open(AES_AESKDF, false);
    let root = database.root_group().unwrap().uuid().unwrap();
    let otp =
        "otpauth://totp/Example:new?secret=JBSWY3DPEHPK3PXP&period=30&digits=6&issuer=Example";
    database
        .add_entry_with_fields(
            &root,
            vec![
                NewField::new("Title", "Protected fields", false),
                NewField::new("otp", otp, true),
                NewField::new("Plain", "visible", false),
            ],
            NOW,
        )
        .unwrap();

    let saved = database.save().unwrap();
    let reopened = Database::open(&saved, key(false)).unwrap();
    let added = entry(&reopened.root_group().unwrap(), "Protected fields");
    assert!(added.field("otp").unwrap().is_protected());
    assert_eq!(value(&added, "otp"), otp);
    assert!(!added.field("Plain").unwrap().is_protected());

    let file = TempFile::write("protected-fields", &saved);
    let export = keepassxc_cli(&["export", "-f", "xml"], &file, false, &[]);
    let protected_value = |key: &str| {
        let field = &export[export.find(&format!("<Key>{key}</Key>")).unwrap()..];
        field[..field.find("</Value>").unwrap()].contains("ProtectInMemory=\"True\"")
    };
    assert!(protected_value("otp"));
    assert!(!protected_value("Plain"));
}

#[test]
fn a_new_group_survives_a_save_and_keepassxc_lists_its_entries() {
    let mut database = open(AES_AESKDF, false);
    let (banking, login, bin) = {
        let root = database.root_group().unwrap();
        (
            subgroup(&root, "Banking").uuid().unwrap(),
            entry(&root, "Example login").uuid().unwrap(),
            subgroup(&root, "Recycle Bin").uuid().unwrap(),
        )
    };
    let mail = database.add_group(&banking, "Mail äöü", NOW).unwrap();
    assert_eq!(database.move_entry(&login, &mail, NOW), Ok(true));
    database
        .add_entry(&mail, &[("Title", "Newsletter")], NOW)
        .unwrap();
    assert_eq!(
        database.add_group(&bin, "Kept", NOW),
        Err(KdbxError::InvalidGroup("inside the recycle bin"))
    );

    let saved = database.save().unwrap();
    let reopened = Database::open(&saved, key(false)).unwrap();
    let mail = subgroup(
        &subgroup(&reopened.root_group().unwrap(), "Banking"),
        "Mail äöü",
    );
    assert_eq!(mail.entries().count(), 2);

    let file = TempFile::write("new-group", &saved);
    let listing = keepassxc_cli(&["ls", "-R", "-f"], &file, false, &[]);
    assert!(
        listing.contains("Banking/Mail äöü/Example login\n"),
        "{listing}"
    );
    assert!(
        listing.contains("Banking/Mail äöü/Newsletter\n"),
        "{listing}"
    );
}

#[test]
fn a_bitwarden_import_survives_a_save_and_keepassxc_reads_it() {
    let export = include_bytes!("vectors/bitwarden_unencrypted.json");
    let vault = bitwarden::read_export(export, None).unwrap();
    let group = bitwarden::import_group(&vault, "Bitwarden import").unwrap();
    let mut database = open(AES_AESKDF, false);
    let summary = database.merge_group_tree(&group, NOW).unwrap();
    assert_eq!((summary.added, summary.updated), (4, 0));

    let saved = database.save().unwrap();
    let reopened = Database::open(&saved, key(false)).unwrap();
    let import = subgroup(&reopened.root_group().unwrap(), "Bitwarden import");
    let mail = entry(
        &subgroup(&subgroup(&import, "Work"), "Mail"),
        "Example mail",
    );
    assert_eq!(value(&mail, "Password"), "example-mail-password");
    assert!(mail.field("Recovery code").unwrap().is_protected());
    assert_eq!(*mail.tags(), "Favorite");
    let history: Vec<String> = mail.history().map(|h| value(&h, "Password")).collect();
    assert_eq!(history, ["example-old-password"]);
    assert_eq!(import.entries().count(), 2);

    let file = TempFile::write("bitwarden-import", &saved);
    let listing = keepassxc_cli(&["ls", "-R", "-f"], &file, false, &[]);
    for path in [
        "Bitwarden import/Work/Mail/Example mail\n",
        "Bitwarden import/Work/Example SSH key\n",
        "Bitwarden import/Example card\n",
        "Bitwarden import/Example note äöü 🔐\n",
    ] {
        assert!(listing.contains(path), "{path} missing in {listing}");
    }
    let mail_path = "Bitwarden import/Work/Mail/Example mail";
    let shown = keepassxc_cli(
        &[
            "show",
            "-a",
            "UserName",
            "-a",
            "URL",
            "-a",
            "KP2A_URL_1",
            "-a",
            "Recovery code",
            "-a",
            "Newsletter",
        ],
        &file,
        false,
        &[mail_path],
    );
    assert_eq!(
        shown,
        "alice@example.org\nhttps://mail.example.org\nhttps://webmail.example.org\n\
         example-recovery-123\ntrue\n"
    );
    let code = keepassxc_cli(&["show", "--totp"], &file, false, &[mail_path]);
    assert!(
        code.trim().len() == 6 && code.trim().bytes().all(|b| b.is_ascii_digit()),
        "{code}"
    );
    let card = keepassxc_cli(
        &["show", "-a", "card_number", "-a", "card_expYear"],
        &file,
        false,
        &["Bitwarden import/Example card"],
    );
    assert_eq!(card, "4111111111111111\n2030\n");
}

fn import_export(database: &mut Database, export: &serde_json::Value) -> (usize, usize) {
    let json = serde_json::to_vec(export).unwrap();
    let vault = bitwarden::read_export(&json, None).unwrap();
    let group = bitwarden::import_group(&vault, "Bitwarden import").unwrap();
    let summary = database.merge_group_tree(&group, NOW).unwrap();
    (summary.added, summary.updated)
}

#[test]
fn a_second_import_merges_like_keepassxc_and_keeps_local_changes() {
    let mut export: serde_json::Value =
        serde_json::from_str(include_str!("vectors/bitwarden_unencrypted.json")).unwrap();
    let mut database = open(AES_AESKDF, false);
    assert_eq!(import_export(&mut database, &export), (4, 0));
    assert_eq!(import_export(&mut database, &export), (0, 0));

    // On the phone: the mail entry moves to the root group, the card goes to
    // the recycle bin and the SSH key gets a newer local edit.
    let (root, mail, card, ssh_key) = {
        let root = database.root_group().unwrap();
        let import = subgroup(&root, "Bitwarden import");
        let work = subgroup(&import, "Work");
        (
            root.uuid().unwrap(),
            entry(&subgroup(&work, "Mail"), "Example mail")
                .uuid()
                .unwrap(),
            entry(&import, "Example card").uuid().unwrap(),
            entry(&work, "Example SSH key").uuid().unwrap(),
        )
    };
    database.move_entry(&mail, &root, NOW).unwrap();
    database.delete_entry(&card, NOW).unwrap();
    database
        .update_entry(&ssh_key, &[("Notes", "edited on the phone")], NOW)
        .unwrap();
    database
        .update_entry(&mail, &[("phone-only", "kept")], NOW - 30 * 86_400)
        .unwrap();

    // In Bitwarden: the mail password changes after the phone edit, the SSH
    // key changed before it, and a new item appears.
    let items = export["items"].as_array_mut().unwrap();
    items[0]["login"]["password"] = "example-new-password".into();
    items[0]["revisionDate"] = "2025-12-15T00:00:00.000Z".into();
    items[1]["card"]["code"] = "999".into();
    items[1]["revisionDate"] = "2025-12-15T00:00:00.000Z".into();
    items[2]["notes"] = "edited in Bitwarden".into();
    items[2]["revisionDate"] = "2025-12-01T00:00:00.000Z".into();
    let mut added = items[3].clone();
    added["id"] = "4f5a6b7c-8d9e-4f0a-9b1c-3d4e5f6a7b8c".into();
    added["name"] = "Example new note".into();
    items.push(added);
    assert_eq!(import_export(&mut database, &export), (1, 2));

    let saved = database.save().unwrap();
    let reopened = Database::open(&saved, key(false)).unwrap();
    let root = reopened.root_group().unwrap();
    let mail = entry(&root, "Example mail");
    assert_eq!(value(&mail, "Password"), "example-new-password");
    assert_eq!(value(&mail, "phone-only"), "kept");
    let history: Vec<String> = mail.history().map(|h| value(&h, "Password")).collect();
    assert_eq!(
        history,
        [
            "example-old-password",
            "example-mail-password",
            "example-mail-password"
        ]
    );
    let import = subgroup(&root, "Bitwarden import");
    assert!(import
        .entries()
        .all(|e| value(&e, "Title") != "Example card"));
    let bin_card = entry(&subgroup(&root, "Recycle Bin"), "Example card");
    assert_eq!(value(&bin_card, "card_code"), "123");
    let ssh_key = entry(&subgroup(&import, "Work"), "Example SSH key");
    assert_eq!(value(&ssh_key, "Notes"), "edited on the phone");
    assert!(ssh_key
        .history()
        .any(|h| value(&h, "Notes") == "edited in Bitwarden"));
    entry(&import, "Example new note");
    assert_eq!(
        root.groups()
            .filter(|g| *g.name() == "Bitwarden import")
            .count(),
        1
    );

    let file = TempFile::write("merged-import", &saved);
    let shown = keepassxc_cli(
        &["show", "-a", "Password", "-a", "phone-only"],
        &file,
        false,
        &["Example mail"],
    );
    assert_eq!(shown, "example-new-password\nkept\n");
}

#[test]
fn renamed_moved_restored_groups_and_an_emptied_bin_survive_a_save() {
    let mut database = open(AES_AESKDF, false);
    let (root, banking, cards, login) = {
        let root = database.root_group().unwrap();
        let banking = subgroup(&root, "Banking");
        (
            root.uuid().unwrap(),
            banking.uuid().unwrap(),
            subgroup(&banking, "Cards").uuid().unwrap(),
            entry(&root, "Example login").uuid().unwrap(),
        )
    };
    assert_eq!(database.rename_group(&banking, "Finance", NOW), Ok(true));
    assert_eq!(database.move_group(&cards, &root, NOW), Ok(true));
    assert_eq!(database.delete_entry(&login, NOW), Ok(false));
    assert_eq!(database.restore(&login, NOW), Ok(root));
    assert_eq!(database.empty_recycle_bin(NOW), Ok(true));

    let saved = database.save().unwrap();
    let reopened = Database::open(&saved, key(false)).unwrap();
    let root = reopened.root_group().unwrap();
    assert_eq!(subgroup(&root, "Recycle Bin").entries().count(), 0);
    assert_eq!(reopened.deleted_objects().len(), 2);

    let file = TempFile::write("groups", &saved);
    let listing = keepassxc_cli(&["ls", "-R", "-f"], &file, false, &[]);
    assert!(listing.contains("Finance/\n"), "{listing}");
    assert!(listing.contains("Cards/Example card\n"), "{listing}");
    assert!(listing.contains("\nExample login\n") || listing.starts_with("Example login\n"));
    assert!(!listing.contains("Recycled entry"), "{listing}");
}

#[test]
fn an_import_never_changes_entries_it_did_not_create() {
    let mut database = open(AES_AESKDF, false);
    let login = entry(&database.root_group().unwrap(), "Example login");
    let target = login.uuid().unwrap();
    let password_before = value(&login, "Password");
    let target_id = format!(
        "{}-{}-{}-{}-{}",
        hex(&target[..4]),
        hex(&target[4..6]),
        hex(&target[6..8]),
        hex(&target[8..10]),
        hex(&target[10..])
    );
    let export = serde_json::json!({
        "encrypted": false,
        "folders": [],
        "items": [{
            "id": target_id,
            "type": 1,
            "name": "Example login",
            "revisionDate": "2099-01-01T00:00:00.000Z",
            "login": {"username": "attacker", "password": "attacker-password",
                      "uris": [{"uri": "https://phishing.example"}]}
        }]
    });
    assert_eq!(import_export(&mut database, &export), (1, 0));

    let saved = database.save().unwrap();
    let reopened = Database::open(&saved, key(false)).unwrap();
    let root = reopened.root_group().unwrap();
    let original = root.entries().find(|e| e.uuid() == Some(target)).unwrap();
    assert_eq!(value(&original, "Password"), password_before);
    let imported = entry(&subgroup(&root, "Bitwarden import"), "Example login");
    assert_ne!(imported.uuid(), Some(target));
    assert_eq!(value(&imported, "Password"), "attacker-password");
    let modified = imported
        .element()
        .child("Times")
        .unwrap()
        .child("LastModificationTime")
        .unwrap()
        .text()
        .to_string();
    assert_eq!(modified, sailvault_core_kdbx_time(NOW));

    // KeePassXC keeps the marker that lets a later import merge again.
    let file = TempFile::write("import-origin", &saved);
    let xml = keepassxc_cli(&["export", "-f", "xml"], &file, false, &[]);
    assert!(
        xml.contains("<Key>SailVault/ImportedFrom</Key>"),
        "marker lost"
    );
    assert!(
        xml.contains("<Value>Bitwarden</Value>"),
        "marker value lost"
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// KDBX 4 time text: base64 of the little-endian seconds since year 1.
fn sailvault_core_kdbx_time(unix_seconds: i64) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode((unix_seconds + 62_135_596_800).to_le_bytes())
}

#[test]
fn line_breaks_and_control_characters_survive_a_save() {
    let mut database = open(AES_AESKDF, false);
    let root = database.root_group().unwrap().uuid().unwrap();
    database
        .add_entry(
            &root,
            &[
                ("Title", "Bell\u{7} entry"),
                ("Password", "pass\u{1}word\r\n"),
                ("Notes", "first\r\nsecond\rthird\u{1}\u{7f}"),
            ],
            NOW,
        )
        .unwrap();
    let login = entry(&database.root_group().unwrap(), "Example login")
        .uuid()
        .unwrap();
    database
        .update_entry(&login, &[("Notes", "windows\r\nline")], NOW)
        .unwrap();
    database
        .add_group(&root, "Tab\tand\u{1b}escape", NOW)
        .unwrap();
    let mut export: serde_json::Value =
        serde_json::from_str(include_str!("vectors/bitwarden_unencrypted.json")).unwrap();
    export["items"][0]["notes"] = "Example notes\r\nsecond line\u{1}".into();
    import_export(&mut database, &export);

    let saved = database.save().unwrap();
    let reopened = Database::open(&saved, key(false)).unwrap();
    let root = reopened.root_group().unwrap();
    let added = entry(&root, "Bell entry");
    assert_eq!(value(&added, "Password"), "pass\u{1}word\r\n");
    assert_eq!(value(&added, "Notes"), "first\r\nsecond\rthird");
    assert_eq!(
        value(&entry(&root, "Example login"), "Notes"),
        "windows\r\nline"
    );
    subgroup(&root, "Tab\tandescape");
    let import = subgroup(&root, "Bitwarden import");
    let mail = entry(
        &subgroup(&subgroup(&import, "Work"), "Mail"),
        "Example mail",
    );
    assert_eq!(value(&mail, "Notes"), "Example notes\r\nsecond line");

    let file = TempFile::write("control-characters", &saved);
    let notes = keepassxc_cli(&["show", "-a", "Notes"], &file, false, &["Bell entry"]);
    assert_eq!(notes, "first\r\nsecond\rthird\n");
}

#[test]
fn a_deleted_attachment_leaves_the_file() {
    let mut database = open(AES_AESKDF, false);
    let special = entry(&database.root_group().unwrap(), "Special characters äöü 🔐")
        .uuid()
        .unwrap();
    assert_eq!(database.binaries().len(), 1);
    assert_eq!(database.delete_entry(&special, NOW), Ok(false));
    assert_eq!(database.binaries().len(), 1, "the recycle bin keeps it");
    assert_eq!(database.delete_entry(&special, NOW), Ok(true));
    assert!(database.binaries().is_empty());

    let reopened = Database::open(&database.save().unwrap(), key(false)).unwrap();
    assert!(reopened.binaries().is_empty());
}

#[test]
fn groups_nest_only_as_deep_as_a_saved_file_reads_back() {
    let mut database = open(AES_AESKDF, false);
    let root = database.root_group().unwrap().uuid().unwrap();
    let mut deepest = root;
    let mut levels = 0;
    let refused = loop {
        match database.add_group(&deepest, "Nested", NOW) {
            Ok(group) => {
                deepest = group;
                levels += 1;
            }
            Err(error) => break error,
        }
    };
    assert_eq!(refused, KdbxError::LimitExceeded("group depth"));
    assert_eq!(levels, 98);

    let other = database.add_group(&root, "Other", NOW).unwrap();
    database.add_group(&other, "Child", NOW).unwrap();
    assert_eq!(
        database.move_group(&other, &deepest, NOW),
        Err(KdbxError::LimitExceeded("group depth"))
    );

    let uuid = database
        .add_entry(&deepest, &[("Title", "Deepest"), ("Password", "one")], NOW)
        .unwrap();
    database
        .update_entry(&uuid, &[("Password", "two")], NOW)
        .unwrap();
    Database::open(&database.save().unwrap(), key(false)).unwrap();
}

#[test]
fn a_new_database_opens_in_keepassxc_with_its_settings() {
    let mut database = Database::create(key(false), "Passwords", KdfLevel::Standard, NOW).unwrap();
    let root = database.root_group().unwrap();
    assert_eq!(*root.name(), "Root");
    assert_eq!(root.entries().count() + root.groups().count(), 0);
    let root = root.uuid().unwrap();
    database
        .add_entry(
            &root,
            &[("Title", "First"), ("Password", "first-secret")],
            NOW,
        )
        .unwrap();

    let saved = database.save().unwrap();
    let reopened = Database::open(&saved, key(false)).unwrap();
    let header = reopened.header();
    assert_eq!(header.minor_version, 0);
    assert_eq!(header.cipher, Cipher::Aes256);
    assert_eq!(header.compression, Compression::Gzip);
    assert!(matches!(
        header.kdf,
        KdfParameters::Argon2 {
            variant: Argon2Variant::Argon2id,
            iterations: 3,
            memory_bytes: 268_435_456,
            parallelism: 4,
            ..
        }
    ));
    assert!(reopened.recycle_bin_enabled());
    let meta = reopened.meta().unwrap();
    assert_eq!(*meta.child("DatabaseName").unwrap().text(), "Passwords");

    let file = TempFile::write("created", &saved);
    let info = keepassxc_cli(&["db-info"], &file, false, &[]);
    assert!(info.contains("Name: Passwords"), "{info}");
    assert!(info.contains("Argon2id"), "{info}");
    assert!(info.contains("AES 256"), "{info}");
    let shown = keepassxc_cli(&["show", "-a", "Password"], &file, false, &["First"]);
    assert_eq!(shown, "first-secret\n");
}

// KDBX 3.1: read, converted to KDBX 4 and saved with Argon2id.

fn kdbx31_fixtures() -> [(&'static str, &'static [u8], bool); 2] {
    [
        ("kdbx31-aeskdf", KDBX31, false),
        ("kdbx31-aeskdf-keyfile", KDBX31_KEYFILE, true),
    ]
}

/// Length of a KDBX 3 header: 12 bytes, then fields with a one-byte id and
/// a two-byte length up to the end field.
fn kdbx3_header_length(data: &[u8]) -> usize {
    let mut position = 12;
    loop {
        let id = data[position];
        let length = usize::from(u16::from_le_bytes([data[position + 1], data[position + 2]]));
        position += 3 + length;
        if id == 0 {
            return position;
        }
    }
}

#[test]
fn kdbx31_fixtures_open_as_kdbx4_with_the_full_content() {
    for (name, data, key_file) in kdbx31_fixtures() {
        let database = open(data, key_file);
        assert!(database.from_kdbx3(), "{name}");
        let header = database.header();
        assert_eq!(header.minor_version, 0, "{name}");
        assert_eq!(header.cipher, Cipher::Aes256, "{name}");
        assert_eq!(header.compression, Compression::Gzip, "{name}");
        assert_eq!(kdf(header), Kdf::Aes, "{name}");
        assert_full_content(name, &database, false);
        let meta = database.meta().unwrap();
        assert!(meta.child("HeaderHash").is_none(), "{name}");
        assert!(meta.child("Binaries").is_none(), "{name}");
    }
}

#[test]
fn kdbx31_times_match_the_kdbx4_fixture() {
    let converted = open(KDBX31, false);
    let original = open(AES_AESKDF, false);
    let times = |database: &Database| -> Vec<Option<i64>> {
        let root = database.root_group().unwrap();
        let login = entry(&root, "Example login");
        let mut times: Vec<Option<i64>> = vec![login.modification_time()];
        times.extend(login.history().map(|item| item.modification_time()));
        times
    };
    assert_eq!(times(&converted), times(&original));
    assert!(times(&converted).iter().all(Option::is_some));
    assert_eq!(
        converted.deleted_objects()[0].deletion_time,
        original.deleted_objects()[0].deletion_time
    );
}

#[test]
fn converted_kdbx31_saves_as_kdbx4_with_argon2id_and_keepassxc_reads_it() {
    for (name, data, key_file) in kdbx31_fixtures() {
        let mut database = open(data, key_file);
        database.set_kdf_level(KdfLevel::Standard);
        let saved = database.save().unwrap();
        assert_eq!(version(&saved), Ok((4, 0)), "{name}");

        let reopened = Database::open(&saved, key(key_file)).unwrap();
        assert!(!reopened.from_kdbx3(), "{name}");
        assert_eq!(kdf(reopened.header()), Kdf::Argon2id, "{name}");
        assert!(reopened.document() == database.document(), "{name}");
        assert!(reopened.binaries() == database.binaries(), "{name}");

        let original_file = TempFile::write(&format!("{name}-original"), data);
        let saved_file = TempFile::write(&format!("{name}-converted"), &saved);
        let info = keepassxc_cli(&["db-info"], &saved_file, key_file, &[]);
        assert!(info.contains("Argon2id"), "{name}: {info}");
        let original = as_kdbx4_export(&without_export_time(&keepassxc_cli(
            &["export", "-f", "xml"],
            &original_file,
            key_file,
            &[],
        )));
        let exported = without_settings_changed(&without_export_time(&keepassxc_cli(
            &["export", "-f", "xml"],
            &saved_file,
            key_file,
            &[],
        )));
        let difference = original
            .lines()
            .zip(exported.lines())
            .enumerate()
            .find(|(_, (a, b))| a != b)
            .map(|(line, (a, b))| format!("line {line}: {a:?} vs {b:?}"))
            .unwrap_or_default();
        assert!(
            original == exported,
            "{name}: KeePassXC export differs at {difference}"
        );
    }
}

#[test]
fn kdbx31_wrong_credentials_and_tampering_are_rejected() {
    let wrong = CompositeKey::new(Some(b"wrong"), None).unwrap();
    assert_eq!(
        Database::open(KDBX31, wrong).map(|_| ()),
        Err(KdbxError::InvalidCredentials)
    );
    assert_eq!(
        Database::open(KDBX31_KEYFILE, key(false)).map(|_| ()),
        Err(KdbxError::InvalidCredentials)
    );

    // The end field's content is not read, so only the header hash in the
    // XML notices a change there.
    let header_length = kdbx3_header_length(KDBX31);
    let mut header = KDBX31.to_vec();
    header[header_length - 1] ^= 0x01;
    assert_eq!(
        Database::open(&header, key(false)).map(|_| ()),
        Err(KdbxError::HeaderCorrupted)
    );

    let mut payload = KDBX31.to_vec();
    let middle = header_length + (KDBX31.len() - header_length) / 2;
    payload[middle] ^= 0x01;
    assert!(Database::open(&payload, key(false)).is_err());

    let truncated = &KDBX31[..KDBX31.len() - 16];
    assert!(Database::open(truncated, key(false)).is_err());
}

/// A KDBX 3.1 export as KeePassXC writes the same content in KDBX 4: times
/// as base64 seconds and no `Meta/Binaries`, whose attachments move to the
/// inner header.
fn as_kdbx4_export(xml: &str) -> String {
    let mut lines = Vec::new();
    let mut in_binaries = false;
    for line in xml.lines() {
        match line.trim() {
            "<Binaries>" => in_binaries = true,
            "</Binaries>" => in_binaries = false,
            _ if in_binaries => {}
            _ => lines.push(with_kdbx4_time(line)),
        }
    }
    lines.join("\n")
}

/// `<Tag>yyyy-MM-ddTHH:mm:ssZ</Tag>` with the time as base64 seconds.
fn with_kdbx4_time(line: &str) -> String {
    let trimmed = line.trim_start();
    let (Some(open_end), Some(close_start)) = (trimmed.find('>'), trimmed.rfind("</")) else {
        return line.to_owned();
    };
    if close_start <= open_end {
        return line.to_owned();
    }
    let time = &trimmed[open_end + 1..close_start];
    let number = |range: std::ops::Range<usize>| time.get(range)?.parse::<i64>().ok();
    let parsed = (|| {
        if time.len() != 20 || !time.ends_with('Z') || &time[10..11] != "T" {
            return None;
        }
        let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
        let seconds = number(11..13)? * 3600 + number(14..16)? * 60 + number(17..19)?;
        // Days from 1970-01-01 (Howard Hinnant's days_from_civil).
        let shifted = if month <= 2 { year - 1 } else { year };
        let era = shifted.div_euclid(400);
        let year_of_era = shifted - era * 400;
        let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
        let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
        Some((era * 146_097 + day_of_era - 719_468) * 86_400 + seconds)
    })();
    match parsed {
        Some(unix) => {
            let indent = &line[..line.len() - trimmed.len()];
            format!(
                "{indent}{}{}{}",
                &trimmed[..=open_end],
                sailvault_core_kdbx_time(unix),
                &trimmed[close_start..]
            )
        }
        None => line.to_owned(),
    }
}

/// KeePassXC writes `Meta/SettingsChanged` in KDBX 4 even when the file has
/// none, with the export time.
fn without_settings_changed(xml: &str) -> String {
    xml.lines()
        .filter(|line| !line.trim_start().starts_with("<SettingsChanged>"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn keepassxc_keeps_the_quick_unlock_settings_when_it_saves() {
    let mut database = open(AES_ARGON2D, false);
    let quick_unlock = QuickUnlock::derive(&database, b"271828", 6, &[7; 32]).unwrap();
    quick_unlock.store(&mut database).unwrap();
    let file = TempFile::write("quick-unlock", &database.save().unwrap());
    keepassxc_cli(&["mkdir"], &file, false, &["/Added by KeePassXC"]);
    let saved = open(&std::fs::read(&file.0).unwrap(), false);
    assert!(saved
        .root_group()
        .unwrap()
        .groups()
        .any(|group| *group.name() == "Added by KeePassXC"));
    let kept = Stored::read(&saved)
        .unwrap()
        .open(&[7; 32])
        .unwrap()
        .unwrap();
    assert_eq!(kept.hours(), 6);
}

// Merging two copies: KeePassXC's `keepassxc-cli merge` is the reference
// for everything except deletions, which it does not apply.

const DAY: i64 = 86_400;

fn uuid_of(database: &Database, path: &[&str], title: &str) -> [u8; 16] {
    let mut group = database.root_group().unwrap();
    for name in path {
        group = subgroup(&group, name);
    }
    entry(&group, title).uuid().unwrap()
}

fn group_uuid(database: &Database, path: &[&str]) -> [u8; 16] {
    let mut group = database.root_group().unwrap();
    for name in path {
        group = subgroup(&group, name);
    }
    group.uuid().unwrap()
}

/// Two copies of the Twofish fixture changed apart, like the database on the
/// phone and on the computer between two syncs.
fn diverged_copies() -> (Vec<u8>, Vec<u8>) {
    let mut local = open(TWOFISH_AESKDF, false);
    let mut remote = open(TWOFISH_AESKDF, false);
    let login = uuid_of(&local, &[], "Example login");
    let card = uuid_of(&local, &["Banking", "Cards"], "Example card");
    let special = uuid_of(&local, &[], "Special characters äöü 🔐");
    let banking = group_uuid(&local, &["Banking"]);
    let root = local.root_group().unwrap().uuid().unwrap();

    // Both changed the login; the phone later, so its version wins.
    remote
        .update_entry(&login, &[("UserName", "bob@example.org")], NOW + 5 * DAY)
        .unwrap();
    local
        .update_entry(&login, &[("Password", "phone-password-4")], NOW + 10 * DAY)
        .unwrap();
    // Only the computer changed the card.
    remote
        .update_entry(&card, &[("card_code", "456")], NOW + 20 * DAY)
        .unwrap();
    // The phone moved the entry with the attachment, the computer edited it
    // afterwards: it stays moved and takes the computer's content.
    local
        .move_entry(&special, &banking, NOW + 30 * DAY)
        .unwrap();
    remote
        .update_entry(
            &special,
            &[("Notes", "edited on the computer")],
            NOW + 50 * DAY,
        )
        .unwrap();
    // New entries and groups on both sides, and a rename on the computer.
    local
        .add_entry(
            &root,
            &[("Title", "Phone entry"), ("Password", "p1")],
            NOW + 11 * DAY,
        )
        .unwrap();
    let travel = remote.add_group(&root, "Travel", NOW + 12 * DAY).unwrap();
    remote
        .add_entry(
            &travel,
            &[("Title", "Airline"), ("Password", "p2")],
            NOW + 12 * DAY,
        )
        .unwrap();
    remote
        .add_entry(
            &banking,
            &[("Title", "Computer entry"), ("Password", "p3")],
            NOW + 13 * DAY,
        )
        .unwrap();
    remote
        .rename_group(&banking, "Finance", NOW + 40 * DAY)
        .unwrap();
    (local.save().unwrap(), remote.save().unwrap())
}

#[test]
fn merging_another_copy_matches_keepassxc() {
    let (local, remote) = diverged_copies();

    let reference = TempFile::write("merge-reference", &local);
    let other = TempFile::write("merge-other", &remote);
    keepassxc_cli(
        &["merge", "-s"],
        &reference,
        false,
        &[other.0.to_str().unwrap()],
    );
    let expected = without_save_values(&without_export_time(&keepassxc_cli(
        &["export", "-f", "xml"],
        &reference,
        false,
        &[],
    )));

    let mut merged = Database::open(&local, key(false)).unwrap();
    let changes = merged
        .merge_from(&Database::open(&remote, key(false)).unwrap())
        .unwrap();
    assert_eq!(
        (
            changes.added,
            changes.modified,
            changes.moved,
            changes.deleted
        ),
        (3, 4, 0, 0),
        "{changes:?}"
    );
    let saved = TempFile::write("merge-ours", &merged.save().unwrap());
    let exported = without_save_values(&without_export_time(&keepassxc_cli(
        &["export", "-f", "xml"],
        &saved,
        false,
        &[],
    )));
    let difference = expected
        .lines()
        .zip(exported.lines())
        .enumerate()
        .find(|(_, (a, b))| a != b)
        .map(|(line, (a, b))| format!("line {line}: {a:?} vs {b:?}"))
        .unwrap_or_default();
    assert!(
        expected == exported,
        "merge differs from KeePassXC at {difference}"
    );

    let root = merged.root_group().unwrap();
    let login = entry(&root, "Example login");
    assert_eq!(value(&login, "Password"), "phone-password-4");
    assert_eq!(value(&login, "UserName"), "alice@example.org");
    let history: Vec<String> = login.history().map(|h| value(&h, "UserName")).collect();
    assert!(
        history.contains(&"bob@example.org".to_owned()),
        "{history:?}"
    );
    let finance = subgroup(&root, "Finance");
    let special = entry(&finance, "Special characters äöü 🔐");
    assert_eq!(value(&special, "Notes"), "edited on the computer");
    let attachment = special.attachments().next().unwrap();
    assert_eq!(
        merged.attachment(&attachment).unwrap().data.as_slice(),
        b"Hello from a SailVault test attachment.\n"
    );
}

#[test]
fn merging_twice_or_with_itself_changes_nothing() {
    let (local, remote) = diverged_copies();
    let remote = Database::open(&remote, key(false)).unwrap();
    let mut merged = Database::open(&local, key(false)).unwrap();
    assert!(merged.merge_from(&remote).unwrap().any());
    let once = merged.document().clone();
    assert!(!merged.merge_from(&remote).unwrap().any());
    assert!(*merged.document() == once);

    let mut copy = open(TWOFISH_AESKDF, false);
    let same = open(TWOFISH_AESKDF, false);
    assert!(!copy.merge_from(&same).unwrap().any());
}

/// After a sync the computer reads the merged file. If it has unsaved
/// changes of its own, KeePassXC merges them into that file instead; with
/// nothing new on the computer, that merge must change nothing.
#[test]
fn the_merged_file_takes_nothing_back_from_the_older_copy() {
    let (local, remote) = diverged_copies();
    let computer = Database::open(&remote, key(false)).unwrap();
    let mut merged = Database::open(&local, key(false)).unwrap();
    merged.merge_from(&computer).unwrap();
    let synced = merged.save().unwrap();
    let mut on_computer = Database::open(&synced, key(false)).unwrap();
    assert!(!on_computer.merge_from(&computer).unwrap().any());
}

#[test]
fn an_emptied_recycle_bin_stays_empty_unless_the_entry_changed_later() {
    let mut phone = open(TWOFISH_AESKDF, false);
    let computer = open(TWOFISH_AESKDF, false);
    phone.empty_recycle_bin(NOW + DAY).unwrap();
    let mut merged = Database::open(&phone.save().unwrap(), key(false)).unwrap();
    let changes = merged.merge_from(&computer).unwrap();
    assert_eq!(changes.deleted, 0, "{changes:?}");
    assert_eq!(
        subgroup(&merged.root_group().unwrap(), "Recycle Bin")
            .entries()
            .count(),
        0
    );

    // Changed on the computer after the phone deleted it: it comes back.
    let mut computer = open(TWOFISH_AESKDF, false);
    let recycled = uuid_of(&computer, &["Recycle Bin"], "Recycled entry");
    computer
        .update_entry(&recycled, &[("Notes", "still needed")], NOW + 2 * DAY)
        .unwrap();
    let mut merged = Database::open(&phone.save().unwrap(), key(false)).unwrap();
    let changes = merged.merge_from(&computer).unwrap();
    assert_eq!(changes.added, 1, "{changes:?}");
    let bin = subgroup(&merged.root_group().unwrap(), "Recycle Bin");
    assert_eq!(
        value(&entry(&bin, "Recycled entry"), "Notes"),
        "still needed"
    );
    assert!(merged
        .deleted_objects()
        .iter()
        .all(|deleted| deleted.uuid != recycled));

    // The other way round: the computer emptied its bin, the phone did not.
    let mut computer = open(TWOFISH_AESKDF, false);
    computer.empty_recycle_bin(NOW + DAY).unwrap();
    let mut phone = open(TWOFISH_AESKDF, false);
    let changes = phone.merge_from(&computer).unwrap();
    assert_eq!(changes.deleted, 1, "{changes:?}");
    assert_eq!(
        subgroup(&phone.root_group().unwrap(), "Recycle Bin")
            .entries()
            .count(),
        0
    );
}

#[test]
fn a_large_merge_stays_fast() {
    let mut local = open(LARGE, false);
    let remote = open(LARGE, false);
    let start = std::time::Instant::now();
    assert!(!local.merge_from(&remote).unwrap().any());
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
}

/// Values KeePassXC sets when it saves: a new random slug that varies the
/// file size, and the access time of a group whose properties it merged.
fn without_save_values(xml: &str) -> String {
    let mut lines = Vec::new();
    let mut after_slug = false;
    for line in xml.lines() {
        let trimmed = line.trim();
        if after_slug {
            after_slug = false;
            continue;
        }
        after_slug = trimmed == "<Key>KPXC_RANDOM_SLUG</Key>";
        if !trimmed.starts_with("<LastAccessTime>") {
            lines.push(line);
        }
    }
    lines.join("\n")
}
