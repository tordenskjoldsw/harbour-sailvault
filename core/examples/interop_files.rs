//! Writes databases the way the app saves them, for a second KDBX
//! implementation to open (`tools/check-keepass2.sh`). Prints one line per
//! file: path, key file or `-`, and what the reader must find. Fixture
//! data only, no real secrets.
//!
//! Usage: interop_files <output directory>

use std::path::Path;

use sailvault_core::kdbx::{CompositeKey, Database, KdfLevel};
use sailvault_core::quick_unlock::QuickUnlock;

const PASSWORD: &[u8] = b"sailvault-fixture";
const KEY_FILE: &str = "fixture.keyx";
const NOW: i64 = 1_796_000_000;

// KeePass 2 has no Twofish without a plugin, so that fixture is left out.
const FIXTURES: [(&str, bool); 7] = [
    ("kdbx31-aeskdf.kdbx", false),
    ("kdbx31-aeskdf-keyfile.kdbx", true),
    ("kdbx4-aes-aeskdf.kdbx", false),
    ("kdbx4-aes-aeskdf-keyfile.kdbx", true),
    ("kdbx4-aes-argon2d.kdbx", false),
    ("kdbx4-chacha20-argon2id.kdbx", false),
    ("kdbx4-1000-entries.kdbx", false),
];
const EDITED_FIXTURE: &str = "kdbx4-aes-aeskdf.kdbx";

struct Output<'a> {
    directory: &'a Path,
    fixtures: &'a Path,
}

impl Output<'_> {
    fn key(&self, with_key_file: bool) -> CompositeKey {
        let key_file = with_key_file
            .then(|| std::fs::read(self.fixtures.join(KEY_FILE)).expect("key file fixture"));
        CompositeKey::new(Some(PASSWORD), key_file.as_deref()).expect("fixture key")
    }

    fn open(&self, fixture: &str, with_key_file: bool) -> Database {
        let data = std::fs::read(self.fixtures.join(fixture)).expect("fixture");
        Database::open(&data, self.key(with_key_file)).expect("fixture opens")
    }

    fn write(&self, name: &str, database: &Database, with_key_file: bool, expectation: &str) {
        let path = self.directory.join(name);
        std::fs::write(&path, database.save().expect("database saves")).expect("output file");
        let key_file = if with_key_file {
            self.fixtures.join(KEY_FILE).display().to_string()
        } else {
            "-".to_owned()
        };
        println!("{}\t{key_file}\t{expectation}", path.display());
    }
}

fn main() {
    let directory = std::env::args().nth(1).expect("output directory");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let output = Output {
        directory: Path::new(&directory),
        fixtures: &fixtures,
    };

    for (fixture, with_key_file) in FIXTURES {
        let mut database = output.open(fixture, with_key_file);
        if database.from_kdbx3() {
            // The app never keeps AES-KDF for a converted file.
            database.set_kdf_level(KdfLevel::Standard);
        }
        let same = format!("same\t{}", fixtures.join(fixture).display());
        output.write(&format!("saved-{fixture}"), &database, with_key_file, &same);
    }

    let mut edited = output.open(EDITED_FIXTURE, false);
    let root = edited.root_group().expect("root group");
    let root_uuid = root.uuid().expect("root uuid");
    let first_entry = root
        .entries()
        .next()
        .and_then(|entry| entry.uuid())
        .expect("an entry in the root group");
    edited
        .add_entry(&root_uuid, &[("Title", "Added"), ("Password", "fake")], NOW)
        .expect("entry is added");
    // The first exclusion turns the file into KDBX 4.1.
    edited
        .set_excluded_from_reports(&first_entry, true, NOW)
        .expect("entry is excluded");
    QuickUnlock::derive(&edited, b"271828", 6, &[7; 32])
        .and_then(|quick_unlock| quick_unlock.store(&mut edited))
        .expect("quick unlock is on");
    let one_more = format!("more\t{}", fixtures.join(EDITED_FIXTURE).display());
    output.write("edited-kdbx41.kdbx", &edited, false, &one_more);

    let mut created =
        Database::create(output.key(true), "Check", KdfLevel::Standard, NOW).expect("new database");
    let created_root = created
        .root_group()
        .expect("root group")
        .uuid()
        .expect("root uuid");
    created
        .add_entry(
            &created_root,
            &[("Title", "First"), ("Password", "fake")],
            NOW,
        )
        .expect("entry is added");
    output.write("created.kdbx", &created, true, "entries\t1");
}
