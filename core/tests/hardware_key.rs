//! Databases protected with a hardware key, with a key in software
//! (`support/software_key.rs`). That KeePassXC reads the files is checked by
//! hand with a real key (`tools/check-hardware-key.sh`).

use sailvault_core::kdbx::{
    Argon2Variant, Cipher, CompositeKey, Compression, Database, KdbxError, KdfParameters, KeyParts,
    KeyRequest, OuterHeader, SyncSettings,
};
use sailvault_core::quick_unlock::{KeyTicket, QuickUnlock, Stored};

#[path = "support/software_key.rs"]
mod software_key;
use software_key::{respond, SECRET};

const AES_KDF: &[u8] = include_bytes!("fixtures/kdbx4-aes-aeskdf.kdbx");
const ARGON2: &[u8] = include_bytes!("fixtures/kdbx4-chacha20-argon2id.kdbx");
const KDBX31: &[u8] = include_bytes!("fixtures/kdbx31-aeskdf.kdbx");
const WITH_KEY: &[u8] = include_bytes!("fixtures/kdbx4-hardware-key.kdbx");
const WITH_KEY_AND_KEY_FILE: &[u8] = include_bytes!("fixtures/kdbx4-hardware-key-keyfile.kdbx");
const KEY_ONLY: &[u8] = include_bytes!("fixtures/kdbx4-hardware-key-only.kdbx");
const KEY_FILE: &[u8] = include_bytes!("fixtures/fixture.keyx");
const PASSWORD: &[u8] = b"sailvault-fixture";
const OTHER_SECRET: [u8; 20] = [0x0c; 20];
const DEVICE: [u8; 32] = [7; 32];
const PIN: &[u8] = b"271828";
const NOW: i64 = 1_796_000_000;

fn password() -> KeyParts {
    KeyParts::new(Some(PASSWORD), None).unwrap()
}

/// All credentials the files can have next to the hardware key.
fn all_parts() -> [KeyParts; 4] {
    [
        password(),
        KeyParts::new(Some(PASSWORD), Some(KEY_FILE)).unwrap(),
        KeyParts::new(None, Some(KEY_FILE)).unwrap(),
        KeyParts::new(None, None).unwrap(),
    ]
}

fn answered_by(secret: &[u8], file: Option<&[u8]>, for_save: bool) -> KeyRequest {
    let mut request = KeyRequest::new(file, &DEVICE, for_save).unwrap();
    let challenges: Vec<_> = request.challenges().copied().collect();
    for (index, challenge) in challenges.iter().enumerate() {
        request.answer(index, &respond(secret, challenge)).unwrap();
    }
    request
}

fn answered(file: Option<&[u8]>, for_save: bool) -> KeyRequest {
    answered_by(&SECRET, file, for_save)
}

fn protect(fixture: &[u8], parts: KeyParts) -> Database {
    let key = CompositeKey::new(Some(PASSWORD), None).unwrap();
    let mut database = Database::open(fixture, key).unwrap();
    let request = answered(None, false);
    database.set_hardware_key(parts, &request).unwrap();
    database
}

fn open(file: &[u8], parts: KeyParts) -> Database {
    Database::open_with_hardware_key(file, parts, &answered(Some(file), false)).unwrap()
}

fn save(database: &Database) -> Vec<u8> {
    database
        .save_with_hardware_key(&mut answered(None, true))
        .unwrap()
}

fn error<T>(result: Result<T, KdbxError>) -> KdbxError {
    result.map(|_| ()).unwrap_err()
}

fn seed(file: &[u8]) -> Vec<u8> {
    match OuterHeader::parse(file).unwrap().0.kdf {
        KdfParameters::AesKdf { seed, .. } => seed.to_vec(),
        KdfParameters::Argon2 { salt, .. } => salt,
    }
}

fn add_entry(database: &mut Database, title: &str) {
    let root = database.root_group().unwrap().uuid().unwrap();
    database
        .add_entry(&root, &[("Title", title), ("Password", "fake")], NOW)
        .unwrap();
}

fn titles(database: &Database) -> Vec<String> {
    let entries = database.entries().unwrap();
    entries
        .iter()
        .map(|listed| listed.entry.field("Title").unwrap().value().to_string())
        .collect()
}

#[test]
fn fixtures_have_the_documented_settings_and_content() {
    let parts = [
        password(),
        KeyParts::new(Some(PASSWORD), Some(KEY_FILE)).unwrap(),
        KeyParts::new(None, None).unwrap(),
    ];
    for (file, parts) in [WITH_KEY, WITH_KEY_AND_KEY_FILE, KEY_ONLY]
        .into_iter()
        .zip(parts)
    {
        let (header, _) = OuterHeader::parse(file).unwrap();
        assert_eq!(header.minor_version, 0);
        assert_eq!(header.cipher, Cipher::ChaCha20);
        assert_eq!(header.compression, Compression::Gzip);
        let KdfParameters::Argon2 {
            variant,
            iterations,
            memory_bytes,
            parallelism,
            version,
            salt,
        } = header.kdf
        else {
            panic!("unexpected KDF");
        };
        assert_eq!(variant, Argon2Variant::Argon2id);
        assert_eq!((iterations, memory_bytes, parallelism), (2, 8 << 20, 2));
        assert_eq!((version, salt.len()), (0x13, 32));

        let database = open(file, parts);
        assert_eq!(
            titles(&database),
            [
                "Example login",
                "Special characters äöü 🔐",
                "Example card",
                "Recycled entry"
            ]
        );
    }
}

#[test]
fn every_kind_of_credentials_survives_saves_with_both_kdfs() {
    for fixture in [AES_KDF, ARGON2] {
        for parts in all_parts() {
            let mut database = protect(fixture, parts.clone());
            add_entry(&mut database, "Added");
            let first = save(&database);
            let reopened = open(&first, parts.clone());
            assert!(*reopened.document() == *database.document());
            let second = save(&reopened);
            assert_ne!(seed(&first), seed(&second));
            assert!(open(&second, parts).document() == database.document());
        }
    }
}

#[test]
fn without_the_right_answers_nothing_opens() {
    let request = answered(Some(WITH_KEY), false);
    for parts in [
        KeyParts::new(Some(b"wrong"), None).unwrap(),
        KeyParts::new(Some(PASSWORD), Some(KEY_FILE)).unwrap(),
        KeyParts::new(None, None).unwrap(),
    ] {
        assert_eq!(
            error(Database::open_with_hardware_key(WITH_KEY, parts, &request)),
            KdbxError::InvalidCredentials
        );
    }
    let other = answered_by(&OTHER_SECRET, Some(WITH_KEY), false);
    assert_eq!(
        error(Database::open_with_hardware_key(
            WITH_KEY,
            password(),
            &other
        )),
        KdbxError::InvalidCredentials
    );
    let password_alone = CompositeKey::new(Some(PASSWORD), None).unwrap();
    assert_eq!(
        error(Database::open(WITH_KEY, password_alone)),
        KdbxError::InvalidCredentials
    );
}

#[test]
fn a_request_fits_only_the_file_it_was_made_for() {
    let refused =
        |file, request: &KeyRequest| Database::open_with_hardware_key(file, password(), request);
    for request in [answered(Some(KEY_ONLY), false), answered(None, true)] {
        assert_eq!(
            error(refused(WITH_KEY, &request)),
            KdbxError::HardwareKey("request for another file")
        );
    }
    let mut request = KeyRequest::new(Some(WITH_KEY), &DEVICE, false).unwrap();
    for index in 0..3 {
        assert_eq!(
            error(refused(WITH_KEY, &request)),
            KdbxError::HardwareKey("unanswered challenge")
        );
        let challenge = *request.challenges().nth(index).unwrap();
        request
            .answer(index, &respond(&SECRET, &challenge))
            .unwrap();
    }
    assert!(refused(WITH_KEY, &request).is_ok());
}

#[test]
fn kdbx3_files_are_refused() {
    let version = KdbxError::UnsupportedVersion { major: 3, minor: 1 };
    assert_eq!(
        KeyRequest::new(Some(KDBX31), &DEVICE, false).map(|_| ()),
        Err(version)
    );
    let request = answered(Some(WITH_KEY), false);
    assert_eq!(
        error(Database::open_with_hardware_key(
            KDBX31,
            password(),
            &request
        )),
        version
    );
    let database = open(WITH_KEY, password());
    assert_eq!(error(database.open_like(KDBX31)), version);
    assert_eq!(
        error(database.open_like_with_hardware_key(KDBX31, &request)),
        version
    );
}

#[test]
fn damaged_files_are_reported_before_the_key_is_asked() {
    let mut damaged = WITH_KEY.to_vec();
    let (_, header_length) = OuterHeader::parse(WITH_KEY).unwrap();
    damaged[header_length] ^= 1;
    assert_eq!(
        KeyRequest::new(Some(&damaged), &DEVICE, false).map(|_| ()),
        Err(KdbxError::HeaderCorrupted)
    );
    assert_eq!(
        KeyRequest::new(Some(b"no database"), &DEVICE, false).map(|_| ()),
        Err(KdbxError::NotKdbx)
    );
}

#[test]
fn every_save_needs_an_answer_of_its_own() {
    let database = open(WITH_KEY, password());
    assert!(database.uses_hardware_key());
    assert_eq!(database.save(), Err(KdbxError::KeyRequired));
    for mut request in [answered(None, false), answered(Some(WITH_KEY), false)] {
        assert_eq!(
            database.save_with_hardware_key(&mut request),
            Err(KdbxError::KeyRequired)
        );
    }

    let mut request = answered(None, true);
    let challenge = *request.challenges().nth(1).unwrap();
    let file = database.save_with_hardware_key(&mut request).unwrap();
    assert_eq!(seed(&file), challenge[..32]);
    assert!(open(&file, password()).document() == database.document());
    assert_eq!(
        database.save_with_hardware_key(&mut request),
        Err(KdbxError::KeyRequired)
    );
}

#[test]
fn a_save_refuses_another_key_and_open_challenges() {
    let database = open(WITH_KEY, password());
    let mut other_key = answered_by(&OTHER_SECRET, None, true);
    assert_eq!(
        database.save_with_hardware_key(&mut other_key),
        Err(KdbxError::InvalidCredentials)
    );
    let mut unanswered = KeyRequest::new(None, &DEVICE, true).unwrap();
    assert_eq!(
        database.save_with_hardware_key(&mut unanswered),
        Err(KdbxError::HardwareKey("unanswered challenge"))
    );
    // The database's file is still the one it was opened from.
    assert!(database.open_like(WITH_KEY).is_ok());
}

/// Answers of a request with a file and a save, of which another key gave
/// those from `first` up to `end`.
fn answered_by_two(first: usize, end: usize) -> KeyRequest {
    let mut request = answered(Some(WITH_KEY), true);
    let challenges: Vec<_> = request.challenges().copied().collect();
    for (index, challenge) in challenges.iter().enumerate().take(end).skip(first) {
        let response = respond(&OTHER_SECRET, challenge);
        request.answer(index, &response).unwrap();
    }
    request
}

#[test]
fn a_request_answered_by_two_keys_is_refused_everywhere() {
    let mut mine = open(WITH_KEY, password());
    let quick_unlock = QuickUnlock::derive(&mine, PIN, 6, &DEVICE).unwrap();
    let ticket = KeyTicket::issue(&mine, &quick_unlock).unwrap().unwrap();
    // The challenges: device, file, save, save, device. A swap at any point,
    // and a single wrong answer for the device or the save.
    let swaps = (1..5).map(|first| (first, 5));
    for (first, end) in swaps.chain([(0, 1), (2, 3), (3, 4)]) {
        let mut request = answered_by_two(first, end);
        let refused = KdbxError::InvalidCredentials;
        assert_eq!(
            error(Database::open_with_hardware_key(
                WITH_KEY,
                password(),
                &request
            )),
            refused
        );
        assert_eq!(
            error(mine.open_like_with_hardware_key(WITH_KEY, &request)),
            refused
        );
        assert_eq!(error(ticket.open(WITH_KEY, PIN, &request)), refused);
        assert_eq!(error(mine.save_with_hardware_key(&mut request)), refused);
        assert_eq!(error(mine.set_hardware_key(password(), &request)), refused);
    }
}

#[test]
fn one_request_opens_its_file_and_then_saves_once() {
    let mut mine = open(WITH_KEY, password());
    let quick_unlock = with_pin(&mut mine);
    let ticket = KeyTicket::issue(&mine, &quick_unlock).unwrap().unwrap();
    type Open<'a> = &'a dyn Fn(&KeyRequest) -> Result<Database, KdbxError>;
    let ways: [Open<'_>; 3] = [
        &|request| Database::open_with_hardware_key(WITH_KEY, password(), request),
        &|request| mine.open_like_with_hardware_key(WITH_KEY, request),
        &|request| ticket.open(WITH_KEY, PIN, request),
    ];
    for open_it in ways {
        let mut request = answered(Some(WITH_KEY), true);
        let opened = open_it(&request).unwrap();
        let file = opened.save_with_hardware_key(&mut request).unwrap();
        assert!(open(&file, password()).document() == opened.document());
        assert_eq!(
            error(opened.save_with_hardware_key(&mut request)),
            KdbxError::KeyRequired
        );
        // Opening again stays possible.
        assert!(open_it(&request).is_ok());
    }
}

/// A key that answers wrongly but consistently gives a file that nothing
/// opens, although the save succeeds; the caller keeps a version that is
/// proven to open.
#[test]
fn a_consistently_wrong_answer_for_a_save_goes_unnoticed() {
    let database = open(WITH_KEY, password());
    let mut request = answered(None, true);
    request.answer(1, &[0; 20]).unwrap();
    request.answer(2, &[0; 20]).unwrap();
    let file = database.save_with_hardware_key(&mut request).unwrap();
    let true_answers = answered(Some(&file), false);
    assert_eq!(
        error(Database::open_with_hardware_key(
            &file,
            password(),
            &true_answers
        )),
        KdbxError::InvalidCredentials
    );
}

#[test]
fn a_copy_opens_without_the_key_while_it_has_the_seed_of_the_file() {
    let database = open(WITH_KEY, password());
    assert!(database.open_like(WITH_KEY).is_ok());
    let saved = save(&database);
    let copy = database.open_like(&saved).unwrap();
    assert!(copy.document() == database.document());
    assert_eq!(error(database.open_like(WITH_KEY)), KdbxError::KeyRequired);

    let request = answered(Some(WITH_KEY), false);
    assert!(database
        .open_like_with_hardware_key(WITH_KEY, &request)
        .is_ok());
    assert_eq!(
        error(database.open_like_with_hardware_key(&saved, &request)),
        KdbxError::HardwareKey("request for another file")
    );
    let other = answered_by(&OTHER_SECRET, Some(WITH_KEY), false);
    assert_eq!(
        error(database.open_like_with_hardware_key(WITH_KEY, &other)),
        KdbxError::InvalidCredentials
    );
}

#[test]
fn a_database_without_a_hardware_key_takes_no_request() {
    let key = CompositeKey::new(Some(PASSWORD), None).unwrap();
    let database = Database::open(ARGON2, key).unwrap();
    assert!(!database.uses_hardware_key());
    let none = KdbxError::HardwareKey("the database has none");
    let mut request = answered(Some(WITH_KEY), true);
    assert_eq!(error(database.save_with_hardware_key(&mut request)), none);
    assert_eq!(
        error(database.open_like_with_hardware_key(WITH_KEY, &request)),
        none
    );
}

/// The sync marker is taken over only from a copy with the same credentials.
#[test]
fn a_merge_knows_a_copy_with_the_same_credentials() {
    let mut other = open(WITH_KEY, password());
    let settings = SyncSettings {
        server: "https://cloud.example.org".to_owned().into(),
        user: "alice".to_owned().into(),
        app_password: "fake".to_owned().into(),
        path: "Passwords.kdbx".to_owned().into(),
        certificate: String::new().into(),
    };
    other.set_sync_settings(&settings, NOW).unwrap();
    add_entry(&mut other, "Theirs");
    let copy = save(&other);

    let mut mine = open(WITH_KEY, password());
    add_entry(&mut mine, "Mine");
    let mut request = answered(Some(&copy), true);
    let opened = mine.open_like_with_hardware_key(&copy, &request).unwrap();
    mine.merge_from(&opened).unwrap();
    assert!(mine.sync_settings().is_some());
    let merged = open(
        &mine.save_with_hardware_key(&mut request).unwrap(),
        password(),
    );
    for title in ["Mine", "Theirs"] {
        assert!(titles(&merged).contains(&title.to_owned()));
    }

    // The same content under another password is somebody else's.
    let other_password = KeyParts::new(Some(b"other"), None).unwrap();
    let mut foreign = protect(ARGON2, other_password);
    foreign.set_sync_settings(&settings, NOW).unwrap();
    let mut mine = open(WITH_KEY, password());
    mine.merge_from(&foreign).unwrap();
    assert!(mine.sync_settings().is_none());
}

fn with_pin(database: &mut Database) -> QuickUnlock {
    let quick_unlock = QuickUnlock::derive(database, PIN, 6, &DEVICE).unwrap();
    quick_unlock.store(database).unwrap();
    quick_unlock
}

#[test]
fn the_pin_opens_the_database_only_together_with_the_key() {
    let mut database = open(WITH_KEY, password());
    with_pin(&mut database);
    let earlier = save(&database);
    // The settings still count after another save, with its new seed.
    let file = save(&database);
    assert_ne!(seed(&earlier), seed(&file));
    let reopened = open(&file, password());
    let stored = Stored::read(&reopened).unwrap();
    let quick_unlock = stored.open(&DEVICE).unwrap().unwrap();
    assert!(stored.open(&[8; 32]).unwrap().is_none());

    let ticket = KeyTicket::issue(&reopened, &quick_unlock).unwrap().unwrap();
    let request = answered(Some(&file), false);
    let unlocked = ticket.open(&file, PIN, &request).unwrap();
    assert!(Stored::read(&unlocked)
        .unwrap()
        .open(&DEVICE)
        .unwrap()
        .is_some());
    assert!(unlocked.document() == database.document());

    for (pin, request, expected) in [
        (
            b"271829",
            answered(Some(&file), false),
            KdbxError::InvalidCredentials,
        ),
        (
            b"271828",
            answered_by(&OTHER_SECRET, Some(&file), false),
            KdbxError::InvalidCredentials,
        ),
        (
            b"271828",
            answered(Some(&earlier), false),
            KdbxError::HardwareKey("request for another file"),
        ),
    ] {
        assert_eq!(error(ticket.open(&file, pin, &request)), expected);
    }
}

#[test]
fn a_database_without_a_hardware_key_gets_no_ticket_for_one() {
    let key = CompositeKey::new(Some(PASSWORD), None).unwrap();
    let mut database = Database::open(ARGON2, key).unwrap();
    let quick_unlock = with_pin(&mut database);
    assert!(KeyTicket::issue(&database, &quick_unlock)
        .unwrap()
        .is_none());
}

/// Its ticket would hold nothing that a wrong PIN could spoil.
#[test]
fn a_database_with_the_key_alone_takes_no_pin() {
    let database = open(KEY_ONLY, KeyParts::new(None, None).unwrap());
    assert_eq!(
        QuickUnlock::derive(&database, PIN, 6, &DEVICE).map(|_| ()),
        Err(KdbxError::HardwareKey("the only credential"))
    );
}
