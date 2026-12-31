//! Looks for keys in the memory of a process that locked a database with
//! the quick unlock on (`tools/run-quick-unlock-residue.sh`). The process
//! calls the C API the way the app's bridge does, with the slow calls on a
//! worker thread; its parent knows the secrets and searches its memory. A
//! model of the app, not the app. Fake data only.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::null_mut;
use std::sync::mpsc::{channel, Sender};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use blake2::Blake2b512;
use hkdf::Hkdf;
use sailvault_core::kdbx::{
    Argon2Variant, CompositeKey, Database, KdfLevel, KdfParameters, OuterHeader,
};
use sailvault_core::quick_unlock::{DeviceSecret, QuickUnlock, DEVICE_SECRET_LENGTH};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

/// That of the fixtures.
const PASSWORD: &[u8] = b"sailvault-fixture";
const AES_KDF_DATABASE: &[u8] = include_bytes!("../tests/fixtures/kdbx4-aes-aeskdf.kdbx");
const PIN: &[u8] = b"271828";
/// The app keeps it in a file, so finding it in memory is no leak.
const DEVICE_SECRET: DeviceSecret = [7; DEVICE_SECRET_LENGTH];
const WRONG_PIN: &[u8] = b"271829";
const SETTINGS_KEY: &str = "SailVault/Local/QuickUnlock";
/// Salt, nonce and encrypted key.
const TICKET_BYTES: usize = 32 + 12 + 32;
/// What the process does before its memory is searched.
const SCENARIOS: [&str; 7] = [
    "unlock",
    "set-pin",
    "pin-unlock",
    "wrong-pin",
    "sync",
    "create",
    "no-pin",
];
/// Sent instead of a ticket.
const NO_TICKET: &str = "-";
const PAGE: usize = 4096;

/// The C API as in `sailvault_core.h`.
mod api {
    #[repr(C)]
    pub struct SvBytes {
        pub data: *mut u8,
        pub length: usize,
    }
    pub enum SvDatabase {}
    pub enum SvQuickUnlock {}
    pub enum SvStoredQuickUnlock {}
    pub enum SvTicket {}
    pub const SV_OK: i32 = 0;

    extern "C" {
        pub fn sv_database_open(
            data: *const u8,
            data_length: usize,
            password: *const u8,
            password_length: usize,
            has_password: bool,
            key_file: *const u8,
            key_file_length: usize,
            out: *mut *mut SvDatabase,
        ) -> i32;
        pub fn sv_database_open_like(
            like: *const SvDatabase,
            data: *const u8,
            data_length: usize,
            out: *mut *mut SvDatabase,
        ) -> i32;
        pub fn sv_database_create(
            password: *const u8,
            password_length: usize,
            name: *const u8,
            name_length: usize,
            kdf_level: u32,
            now: i64,
            out: *mut *mut SvDatabase,
            file_out: *mut SvBytes,
        ) -> i32;
        pub fn sv_database_disable_quick_unlock(
            database: *mut SvDatabase,
            changed: *mut bool,
        ) -> i32;
        pub fn sv_database_stored_quick_unlock(
            database: *const SvDatabase,
            out: *mut *mut SvStoredQuickUnlock,
        ) -> i32;
        pub fn sv_stored_quick_unlock_free(stored: *mut SvStoredQuickUnlock);
        pub fn sv_stored_quick_unlock_open(
            stored: *const SvStoredQuickUnlock,
            secret: *const u8,
            secret_length: usize,
            out: *mut *mut SvQuickUnlock,
        ) -> i32;
        pub fn sv_database_use_quick_unlock(
            database: *mut SvDatabase,
            quick_unlock: *mut SvQuickUnlock,
        ) -> i32;
        pub fn sv_database_free(database: *mut SvDatabase);
        pub fn sv_database_save(database: *const SvDatabase, out: *mut SvBytes) -> i32;
        pub fn sv_bytes_free(bytes: SvBytes);
        pub fn sv_database_quick_unlock_hours(database: *const SvDatabase) -> u32;
        pub fn sv_quick_unlock_derive(
            database: *const SvDatabase,
            pin: *const u8,
            pin_length: usize,
            hours: u32,
            secret: *const u8,
            secret_length: usize,
            out: *mut *mut SvQuickUnlock,
        ) -> i32;
        pub fn sv_database_enable_quick_unlock(
            database: *mut SvDatabase,
            quick_unlock: *mut SvQuickUnlock,
        ) -> i32;
        pub fn sv_ticket_issue(database: *const SvDatabase, out: *mut *mut SvTicket) -> i32;
        pub fn sv_ticket_open(
            ticket: *mut SvTicket,
            data: *const u8,
            data_length: usize,
            pin: *const u8,
            pin_length: usize,
            out: *mut *mut SvDatabase,
        ) -> i32;
        pub fn sv_ticket_free(ticket: *mut SvTicket);
    }
}
use api::{SvBytes, SvDatabase, SvTicket, SV_OK};

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    match arguments.get(1).map(String::as_str) {
        Some("--locked-process") => unsafe { locked_process(&arguments[2], &arguments[3]) },
        _ => std::process::exit(i32::from(search_all())),
    }
}

struct Handle<T>(*mut T);
unsafe impl<T> Send for Handle<T> {}
impl<T> Handle<T> {
    fn get(&self) -> *mut T {
        self.0
    }
}

type Job = Box<dyn FnOnce() + Send>;

/// Something on the worker's stack that the search must find, or it does
/// not reach the stacks. Computed, so that only the stack holds it.
fn marker() -> [u8; 32] {
    std::array::from_fn(|index| (index * 37 + 11) as u8 ^ 0x5a)
}

/// A thread that stays alive with its stack, like a pool thread of the app.
struct Worker(Sender<Job>);

impl Worker {
    fn start() -> Self {
        let (sender, jobs) = channel::<Job>();
        std::thread::spawn(move || {
            let marker = marker();
            for job in jobs {
                job();
                std::hint::black_box(&marker);
            }
        });
        Self(sender)
    }

    fn run<T: 'static>(&self, call: impl FnOnce() -> *mut T + Send + 'static) -> *mut T {
        let (sender, result) = channel();
        let job = move || sender.send(Handle(call())).expect("main thread");
        self.0.send(Box::new(job)).expect("worker");
        result.recv().expect("worker").get()
    }
}

unsafe fn open_with_password(
    worker: &Worker,
    file: Vec<u8>,
    password: Zeroizing<Vec<u8>>,
) -> *mut SvDatabase {
    worker.run(move || {
        let mut database = null_mut();
        let status = api::sv_database_open(
            file.as_ptr(),
            file.len(),
            password.as_ptr(),
            password.len(),
            true,
            std::ptr::null(),
            0,
            &mut database,
        );
        assert_eq!(status, SV_OK);
        database
    })
}

/// Opens the stored settings, as the app does after every unlock.
unsafe fn load_quick_unlock(worker: &Worker, database: *mut SvDatabase) {
    let mut stored = null_mut();
    assert_eq!(
        api::sv_database_stored_quick_unlock(database, &mut stored),
        SV_OK
    );
    let stored = Handle(stored);
    let quick_unlock = worker.run(move || {
        let mut quick_unlock = null_mut();
        let status = api::sv_stored_quick_unlock_open(
            stored.get(),
            DEVICE_SECRET.as_ptr(),
            DEVICE_SECRET.len(),
            &mut quick_unlock,
        );
        assert_eq!(status, SV_OK);
        api::sv_stored_quick_unlock_free(stored.get());
        quick_unlock
    });
    assert_eq!(
        api::sv_database_use_quick_unlock(database, quick_unlock),
        SV_OK
    );
}

/// Null after a wrong PIN.
unsafe fn open_with_pin(
    worker: &Worker,
    ticket: *mut SvTicket,
    file: Vec<u8>,
    pin: &'static [u8],
) -> *mut SvDatabase {
    let ticket = Handle(ticket);
    worker.run(move || {
        let mut database = null_mut();
        api::sv_ticket_open(
            ticket.get(),
            file.as_ptr(),
            file.len(),
            pin.as_ptr(),
            pin.len(),
            &mut database,
        );
        database
    })
}

unsafe fn set_pin_and_save(worker: &Worker, database: *mut SvDatabase, path: PathBuf) {
    let handle = Handle(database);
    let quick_unlock = worker.run(move || {
        let mut quick_unlock = null_mut();
        assert_eq!(
            api::sv_quick_unlock_derive(
                handle.get(),
                PIN.as_ptr(),
                PIN.len(),
                6,
                DEVICE_SECRET.as_ptr(),
                DEVICE_SECRET.len(),
                &mut quick_unlock
            ),
            SV_OK
        );
        quick_unlock
    });
    assert_eq!(
        api::sv_database_enable_quick_unlock(database, quick_unlock),
        SV_OK
    );
    let handle = Handle(database);
    worker.run(move || {
        let mut saved = SvBytes {
            data: null_mut(),
            length: 0,
        };
        assert_eq!(api::sv_database_save(handle.get(), &mut saved), SV_OK);
        std::fs::write(&path, std::slice::from_raw_parts(saved.data, saved.length)).expect("file");
        api::sv_bytes_free(saved);
        handle.get()
    });
}

/// Locks, and describes the ticket to the parent in a form its search does
/// not find.
unsafe fn lock(database: *mut SvDatabase) -> (*mut SvTicket, String) {
    let mut ticket = null_mut();
    assert_eq!(api::sv_ticket_issue(database, &mut ticket), SV_OK);
    api::sv_database_free(database);
    let text = std::slice::from_raw_parts(ticket.cast::<u8>(), TICKET_BYTES)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    (ticket, text)
}

/// Opens and drops another copy, as the sync does for a merge.
unsafe fn open_copy(worker: &Worker, database: *mut SvDatabase, file: Vec<u8>) {
    let like = Handle(database);
    let copy = worker.run(move || {
        let mut copy = null_mut();
        let status = api::sv_database_open_like(like.get(), file.as_ptr(), file.len(), &mut copy);
        assert_eq!(status, SV_OK);
        copy
    });
    api::sv_database_free(copy);
}

unsafe fn create(worker: &Worker, password: Zeroizing<Vec<u8>>) -> *mut SvDatabase {
    worker.run(move || {
        let (mut database, name) = (null_mut(), b"Created");
        let mut file = SvBytes {
            data: null_mut(),
            length: 0,
        };
        let status = api::sv_database_create(
            password.as_ptr(),
            password.len(),
            name.as_ptr(),
            name.len(),
            0,
            0,
            &mut database,
            &mut file,
        );
        assert_eq!(status, SV_OK);
        api::sv_bytes_free(file);
        database
    })
}

unsafe fn locked_process(path: &str, scenario: &str) {
    let mut password = Zeroizing::new(vec![0; PASSWORD.len()]);
    // Unbuffered, so no copy stays behind that the app would not have.
    File::open("/dev/stdin")
        .and_then(|mut input| input.read_exact(&mut password))
        .expect("password");
    let file = std::fs::read(path).expect("database");
    let worker = Worker::start();
    let (mut ticket, mut text) = (null_mut(), NO_TICKET.to_owned());
    if scenario == "create" {
        api::sv_database_free(create(&worker, password));
    } else {
        let database = open_with_password(&worker, file.clone(), password);
        load_quick_unlock(&worker, database);
        assert_eq!(api::sv_database_quick_unlock_hours(database), 6);
        match scenario {
            "set-pin" => set_pin_and_save(&worker, database, saved_path(Path::new(path))),
            "sync" => open_copy(&worker, database, file.clone()),
            _ => {}
        }
        if scenario == "no-pin" {
            let mut changed = false;
            assert_eq!(
                api::sv_database_disable_quick_unlock(database, &mut changed),
                SV_OK
            );
            api::sv_database_free(database);
        } else {
            (ticket, text) = lock(database);
        }
    }
    if scenario == "pin-unlock" {
        let database = open_with_pin(&worker, ticket, file, PIN);
        load_quick_unlock(&worker, database);
        (ticket, text) = lock(database);
    } else if scenario == "wrong-pin" {
        assert!(open_with_pin(&worker, ticket, file, WRONG_PIN).is_null());
        ticket = null_mut();
    }
    println!("{text}");
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).expect("parent");
    api::sv_ticket_free(ticket);
    println!("released");
    std::io::stdin().read_line(&mut line).expect("parent");
}

/// Where the locked process puts the file it saved, for its secrets.
fn saved_path(path: &Path) -> PathBuf {
    path.with_extension("saved")
}

type Secrets = Vec<(&'static str, Vec<u8>)>;

/// Both halves of the first hash of Argon2, a fast test for a password.
fn argon2_start(kdf: &KdfParameters, key: &[u8]) -> Secrets {
    let KdfParameters::Argon2 {
        variant,
        iterations,
        memory_bytes,
        parallelism,
        version,
        salt,
    } = kdf
    else {
        return Vec::new();
    };
    let number = |value: usize| u32::try_from(value).expect("parameter").to_le_bytes();
    let variant = match variant {
        Argon2Variant::Argon2d => 0,
        Argon2Variant::Argon2id => 2,
    };
    let input = [
        &parallelism.to_le_bytes()[..],
        &number(32),
        &number((memory_bytes / 1024) as usize),
        &number(*iterations as usize),
        &version.to_le_bytes(),
        &number(variant),
        &number(key.len()),
        key,
        &number(salt.len()),
        salt,
        &[0; 8],
    ]
    .concat();
    let start = <Blake2b512 as blake2::Digest>::digest(input);
    vec![
        ("start of Argon2", start[..32].to_vec()),
        ("start of Argon2", start[32..].to_vec()),
    ]
}

fn composite_key(secret: &[u8]) -> Vec<u8> {
    Sha256::digest(Sha256::digest(secret)).to_vec()
}

/// The master seed, field 4 of the outer header.
fn master_seed(file: &[u8]) -> &[u8] {
    let mut fields = &file[12..];
    loop {
        let length = u32::from_le_bytes(fields[1..5].try_into().expect("length")) as usize;
        if fields[0] == 4 {
            return &fields[5..5 + length];
        }
        fields = &fields[5 + length..];
    }
}

/// The keys of one file, which every save draws anew.
fn file_secrets(file: &[u8]) -> Secrets {
    let (header, _) = OuterHeader::parse(file).expect("header");
    let key = CompositeKey::new(Some(PASSWORD), None).expect("key");
    let transformed = header.kdf.transform(&key).expect("transformed key");
    let seeded = [master_seed(file), &transformed[..]].concat();
    let mut secrets = vec![
        ("transformed key", transformed.to_vec()),
        ("cipher key", Sha256::digest(&seeded).to_vec()),
        (
            "HMAC key",
            Sha512::digest([&seeded[..], &[1]].concat()).to_vec(),
        ),
    ];
    secrets.extend(argon2_start(&header.kdf, &composite_key(PASSWORD)));
    secrets
}

/// The secrets of a database written by this program, by name.
fn secrets(database: &Database, file: &[u8]) -> Secrets {
    let is_settings = |item: &&sailvault_core::kdbx::Element| {
        item.child("Key")
            .is_some_and(|key| *key.text() == *SETTINGS_KEY)
    };
    let settings = database
        .meta()
        .and_then(|meta| meta.child("CustomData"))
        .and_then(|data| data.children_named("Item").find(is_settings))
        .and_then(|item| item.child("Value"))
        .expect("quick unlock settings")
        .text();
    let salt = settings.split(';').nth(2).expect("salt");
    let salt = STANDARD.decode(salt).expect("salt");
    let pin_kdf = KdfParameters::Argon2 {
        variant: Argon2Variant::Argon2id,
        iterations: 3,
        memory_bytes: 256 << 20,
        parallelism: 4,
        version: 0x13,
        salt: salt.clone(),
    };
    let pin = CompositeKey::new(Some(PIN), None).expect("PIN");
    let pin_key = pin_kdf.transform(&pin).expect("PIN key");
    let password_hash = Sha256::digest(PASSWORD);
    let composite = composite_key(PASSWORD);
    let (header, _) = OuterHeader::parse(file).expect("header");
    let key = CompositeKey::new(Some(PASSWORD), None).expect("key");
    let mut seal_kdf = header.kdf.clone();
    match &mut seal_kdf {
        KdfParameters::Argon2 { salt: seed, .. } => seed.clone_from(&salt),
        KdfParameters::AesKdf { seed, .. } => seed.copy_from_slice(&salt),
    }
    let seal_input = seal_kdf.transform(&key).expect("transformed key");
    let (extracted, hkdf) = Hkdf::<Sha256>::extract(Some(&DEVICE_SECRET), seal_input.as_ref());
    let mut seal = [0u8; 64];
    hkdf.expand(b"SailVault quick unlock 2", &mut seal)
        .expect("seal");
    let mut secrets = vec![
        ("composite key", composite.clone()),
        ("password hash", password_hash.to_vec()),
        ("PIN key", pin_key.to_vec()),
        (
            "PIN key (base64)",
            STANDARD.encode(pin_key.as_ref()).as_bytes()[..40].to_vec(),
        ),
        ("transformed key of the seal", seal_input.to_vec()),
        ("seal key", seal[..32].to_vec()),
        ("seal MAC key", seal[32..].to_vec()),
        ("seal key before expansion", extracted.to_vec()),
        ("PIN hash", Sha256::digest(PIN).to_vec()),
        ("composite key of the PIN", composite_key(PIN)),
    ];
    secrets.extend(file_secrets(file));
    secrets.extend(argon2_start(&pin_kdf, &composite_key(PIN)));
    secrets.extend(argon2_start(&seal_kdf, &composite));
    secrets
}

/// Every writable mapping of the process, apart from pages that cannot be
/// read, such as the guard page of a stack, which may share its mapping.
fn memory(process: u32) -> Vec<Vec<u8>> {
    let maps = File::open(format!("/proc/{process}/maps")).expect("maps");
    let mut memory = File::open(format!("/proc/{process}/mem")).expect("mem");
    let address = |text: &str| u64::from_str_radix(text, 16).expect("address");
    let mut regions = Vec::new();
    for line in BufReader::new(maps).lines() {
        let line = line.expect("maps");
        let (range, rest) = line.split_once(' ').expect("range");
        let (start, end) = range.split_once('-').expect("range");
        if !rest.starts_with("rw") {
            continue;
        }
        let mut region = Vec::new();
        for page_start in (address(start)..address(end)).step_by(PAGE) {
            let mut page = [0; PAGE];
            memory.seek(SeekFrom::Start(page_start)).expect("seek");
            if memory.read_exact(&mut page).is_err() {
                page = [0; PAGE];
            }
            region.extend_from_slice(&page);
        }
        regions.push(region);
    }
    assert!(
        holds(&regions, &marker()),
        "the search misses the stack of the worker"
    );
    regions
}

fn holds(memory: &[Vec<u8>], bytes: &[u8]) -> bool {
    memory
        .iter()
        .any(|region| region.windows(bytes.len()).any(|window| window == bytes))
}

/// The ticket apart from its start, which the allocator may overwrite.
fn ticket_parts(text: &str) -> Vec<Vec<u8>> {
    if text == NO_TICKET {
        return Vec::new();
    }
    let bytes: Vec<u8> = (0..TICKET_BYTES)
        .map(|index| u8::from_str_radix(&text[2 * index..2 * index + 2], 16).expect("hex"))
        .collect();
    vec![bytes[16..40].to_vec(), bytes[48..72].to_vec()]
}

/// The names of what was found after the lock and after the ticket's end.
fn search(path: &Path, scenario: &str, secrets: &[(&str, Vec<u8>)]) -> Vec<String> {
    let mut process = Command::new(std::env::current_exe().expect("program"))
        .args(["--locked-process".as_ref(), path.as_os_str()])
        .arg(scenario)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("process");
    let mut input = process.stdin.take().expect("stdin");
    let mut output = BufReader::new(process.stdout.take().expect("stdout")).lines();
    input.write_all(PASSWORD).expect("process");
    let ticket = ticket_parts(&output.next().expect("locked").expect("locked"));
    let mut secrets = secrets.to_vec();
    if scenario == "set-pin" {
        secrets.extend(file_secrets(
            &std::fs::read(saved_path(path)).expect("file"),
        ));
    }
    let mut found = Vec::new();
    let mut look = |memory: &[Vec<u8>], ticket: &[Vec<u8>], ended: bool| {
        let state = if ended { "ticket ended" } else { "locked" };
        for (name, bytes) in &secrets {
            if holds(memory, bytes) {
                found.push(format!("{scenario}, {state}: {name}"));
            }
        }
        let ticket_found = ticket.iter().any(|part| holds(memory, part));
        assert!(ended || ticket_found, "the search missed the held ticket");
        if ended && ticket_found {
            found.push(format!("{scenario}, {state}: ticket"));
        }
    };

    look(
        &memory(process.id()),
        &ticket,
        scenario == "wrong-pin" || ticket.is_empty(),
    );
    input.write_all(b"\n").expect("process");
    output.next().expect("released").expect("released");
    look(&memory(process.id()), &ticket, true);
    drop(input);
    process.wait().expect("process");
    found
}

/// Runs every scenario on `database`; true when something was found.
fn search_with(kdf: &str, mut database: Database) -> bool {
    let directory =
        std::env::temp_dir().join(format!("sailvault-residue-{}-{kdf}", std::process::id()));
    std::fs::create_dir(&directory).expect("directory");
    let path = directory.join("residue.kdbx");
    QuickUnlock::derive(&database, PIN, 6, &DEVICE_SECRET)
        .and_then(|quick_unlock| quick_unlock.store(&mut database))
        .expect("PIN is set");
    let file = database.save().expect("file");
    std::fs::write(&path, &file).expect("file");
    let secrets = secrets(&database, &file);

    let mut any = false;
    for scenario in SCENARIOS {
        let found = search(&path, scenario, &secrets);
        let result = if found.is_empty() { "ok  " } else { "FAIL" };
        println!("{result}  {kdf}, {scenario}");
        for leftover in &found {
            println!("      {kdf}, {leftover}");
        }
        any |= !found.is_empty();
    }
    std::fs::remove_dir_all(&directory).expect("directory");
    any
}

/// With both kinds of KDF at the same time.
fn search_all() -> bool {
    let key = || CompositeKey::new(Some(PASSWORD), None).expect("key");
    let argon2 = Database::create(key(), "Residue", KdfLevel::Standard, 0).expect("database");
    let aes_kdf = Database::open(AES_KDF_DATABASE, key()).expect("fixture");
    let aes_kdf = std::thread::spawn(|| search_with("AES-KDF", aes_kdf));
    let found = search_with("Argon2", argon2);
    aes_kdf.join().expect("search") || found
}
