//! Writes the fixtures protected with a hardware key
//! (`core/tests/fixtures/README.md`): the content and settings of a fixture
//! made by KeePassXC, with the software key of the tests added. Written by
//! the core, so they say nothing about KeePassXC; that is what
//! `tools/check-hardware-key.sh` is for. Fake data only.
//!
//! Usage: hardware_key_fixtures   (replaces the files in core/tests/fixtures)

use std::path::Path;

use sailvault_core::kdbx::{CompositeKey, Database, KeyParts, KeyRequest};

#[path = "../tests/support/software_key.rs"]
mod software_key;

const PASSWORD: &[u8] = b"sailvault-fixture";

fn main() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let read = |name: &str| std::fs::read(fixtures.join(name)).expect("fixture");
    let source = read("kdbx4-chacha20-argon2id.kdbx");
    let key_file = read("fixture.keyx");

    for (name, password, key_file) in [
        ("kdbx4-hardware-key.kdbx", Some(PASSWORD), None),
        (
            "kdbx4-hardware-key-keyfile.kdbx",
            Some(PASSWORD),
            Some(key_file.as_slice()),
        ),
        ("kdbx4-hardware-key-only.kdbx", None, None),
    ] {
        let key = CompositeKey::new(Some(PASSWORD), None).expect("key");
        let mut database = Database::open(&source, key).expect("fixture opens");
        let mut request = KeyRequest::new(None, &[0; 32], true).expect("request");
        let challenges: Vec<_> = request.challenges().copied().collect();
        for (index, challenge) in challenges.iter().enumerate() {
            let response = software_key::respond(&software_key::SECRET, challenge);
            request.answer(index, &response).expect("answer");
        }
        let parts = KeyParts::new(password, key_file).expect("key file");
        database
            .set_hardware_key(parts, &request)
            .expect("hardware key");
        let file = database
            .save_with_hardware_key(&mut request)
            .expect("database saves");
        std::fs::write(fixtures.join(name), file).expect("fixture is written");
        println!("{name}");
    }
}
