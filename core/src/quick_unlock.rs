//! Reopening a locked database with a PIN (`PLAN.md` section 14).
//!
//! The database stores a key derived from the PIN, not the PIN, and seals it
//! with a key from the composite key, the database's own KDF and a random
//! secret that only this device keeps: a copy of the file and the master
//! password are not enough to try PINs against it. Parsing and
//! saving leave copies of that text in memory: after a lock they reveal
//! nothing and test a guessed master password no faster than the file does.
//! Settings from other credentials or another device do not count. On a lock
//! the PIN's key encrypts the composite key into a `Ticket`, which stays in
//! RAM only. Opening derives the key from the entered PIN again and unlocks
//! the file as usual: a wrong PIN is a wrong composite key, and a guess
//! always has to go through the database's KDF too. The ticket is gone after
//! one attempt.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::kdbx::{
    Argon2Variant, CompositeKey, Database, KdbxError, KdfParameters, KeyParts, KeyRequest, Result,
    KEY_LENGTH, LOCAL_PREFIX,
};
use crate::random;

const SETTINGS_KEY: &str = "QuickUnlock";
/// Version 1, without the device's secret, was never released.
const SETTINGS_VERSION: &str = "2";
// The PIN's key derivation in version 2: Argon2id with the parameters of a
// new database at its Standard level.
const ARGON2_ITERATIONS: u64 = 3;
const ARGON2_MEMORY_BYTES: u64 = 256 << 20;
const ARGON2_PARALLELISM: u32 = 4;
const ARGON2_VERSION: u32 = 0x13;
const SEAL_CONTEXT: &[u8] = b"SailVault quick unlock 2";
const SEAL_LENGTH: usize = 2 * KEY_LENGTH;
pub const DEVICE_SECRET_LENGTH: usize = 32;
const SALT_LENGTH: usize = 32;
const NONCE_LENGTH: usize = 12;
const MIN_PIN_LENGTH: usize = 6;
const MAX_PIN_LENGTH: usize = 32;
/// How long after the master password the PIN may be used, in hours.
const HOURS: [u32; 4] = [1, 3, 6, 12];

/// Digits only, and neither a row such as 123456 or 987654 nor a repeated
/// block such as 111111, 121212 or 123123: with a single attempt, those are
/// what a thief would try.
pub fn is_acceptable_pin(pin: &[u8]) -> bool {
    let is_row = |step: i16| {
        pin.windows(2)
            .all(|pair| i16::from(pair[1]) - i16::from(pair[0]) == step)
    };
    let repeats = |length: usize| pin[length..].iter().zip(pin).all(|(a, b)| a == b);
    (MIN_PIN_LENGTH..=MAX_PIN_LENGTH).contains(&pin.len())
        && pin.iter().all(u8::is_ascii_digit)
        && !is_row(1)
        && !is_row(-1)
        && !(1..=pin.len() / 2).any(repeats)
}

/// Random, and the same for every database on this device. The caller keeps
/// it outside the databases.
pub type DeviceSecret = [u8; DEVICE_SECRET_LENGTH];

pub fn new_device_secret() -> Result<DeviceSecret> {
    Ok(random::array()?)
}

/// The quick unlock of an open database.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct QuickUnlock {
    hours: u32,
    salt: [u8; SALT_LENGTH],
    pin_key: [u8; KEY_LENGTH],
    seal: [u8; SEAL_LENGTH],
}

impl QuickUnlock {
    /// A new PIN for `database`. Runs the KDF for the PIN and for the seal,
    /// so it must not run on the UI thread.
    pub fn derive(
        database: &Database,
        pin: &[u8],
        hours: u32,
        device_secret: &DeviceSecret,
    ) -> Result<Self> {
        if !is_acceptable_pin(pin) {
            return Err(KdbxError::InvalidCredentials);
        }
        require_known_hours(hours)?;
        if database.key_parts().is_some_and(KeyParts::is_empty) {
            // Its ticket would hold nothing, and any PIN would open it.
            return Err(KdbxError::HardwareKey("the only credential"));
        }
        let salt = random::array()?;
        Ok(Self {
            hours,
            salt,
            pin_key: *derive_pin_key(pin, &salt)?,
            seal: *derive_seal(
                &database.header().kdf,
                database.composite_key(),
                &salt,
                device_secret,
            )?,
        })
    }

    /// The time limit.
    pub fn hours(&self) -> u32 {
        self.hours
    }

    pub fn set_hours(&mut self, hours: u32) -> Result<()> {
        require_known_hours(hours)?;
        self.hours = hours;
        Ok(())
    }

    /// Writes the settings into the document, for the next save.
    pub fn store(&self, database: &mut Database) -> Result<()> {
        let mut sealed_key = Zeroizing::new(self.pin_key);
        apply_seal(&self.seal, &mut sealed_key);
        let content = format!(
            "{SETTINGS_VERSION};{};{};{}",
            self.hours,
            STANDARD.encode(self.salt),
            STANDARD.encode(sealed_key.as_ref())
        );
        let tag = STANDARD.encode(self.mac(&content).finalize().into_bytes());
        database.set_custom_data(&settings_key(), &format!("{content};{tag}"))
    }

    fn mac(&self, content: &str) -> Hmac<Sha256> {
        Hmac::<Sha256>::new_from_slice(&self.seal[KEY_LENGTH..])
            .expect("HMAC accepts keys of any length")
            .chain_update(content)
    }
}

/// The settings of a database as stored, with what opens them, so that this
/// can run while the database is in use.
pub struct Stored {
    text: Zeroizing<String>,
    kdf: KdfParameters,
    key: CompositeKey,
}

impl Stored {
    /// `None` when the database has no settings.
    pub fn read(database: &Database) -> Option<Self> {
        Some(Self {
            text: database.custom_data(&settings_key())?,
            kdf: database.header().kdf.clone(),
            key: database.composite_key().clone(),
        })
    }

    /// `None` when the settings are damaged or were sealed for other
    /// credentials, another key derivation or another device. Runs the KDF,
    /// so it must not run on the UI thread.
    pub fn open(&self, device_secret: &DeviceSecret) -> Result<Option<QuickUnlock>> {
        let Some((content, tag)) = self.text.rsplit_once(';') else {
            return Ok(None);
        };
        let Some((hours, salt, sealed_key)) = parse(content) else {
            return Ok(None);
        };
        let mut quick_unlock = QuickUnlock {
            hours,
            salt,
            pin_key: sealed_key,
            seal: *derive_seal(&self.kdf, &self.key, &salt, device_secret)?,
        };
        let genuine = STANDARD
            .decode(tag)
            .is_ok_and(|tag| quick_unlock.mac(content).verify_slice(&tag).is_ok());
        if !genuine {
            return Ok(None);
        }
        // Opened in place: every move of a key leaves a copy on the stack.
        let QuickUnlock { pin_key, seal, .. } = &mut quick_unlock;
        apply_seal(seal, pin_key);
        Ok(Some(quick_unlock))
    }
}

/// Removes the settings, also those that do not count here; false when there
/// were none.
pub fn remove(database: &mut Database) -> bool {
    database.remove_custom_data(&settings_key())
}

fn settings_key() -> String {
    format!("{LOCAL_PREFIX}{SETTINGS_KEY}")
}

fn require_known_hours(hours: u32) -> Result<()> {
    if HOURS.contains(&hours) {
        Ok(())
    } else {
        Err(KdbxError::LimitExceeded("quick unlock hours"))
    }
}

/// Hours, salt and sealed key of the settings without their tag.
fn parse(content: &str) -> Option<(u32, [u8; SALT_LENGTH], [u8; KEY_LENGTH])> {
    let mut parts = content.split(';');
    let (version, hours) = (parts.next()?, parts.next()?.parse().ok()?);
    let (salt, sealed_key) = (parts.next()?, parts.next()?);
    if version != SETTINGS_VERSION || parts.next().is_some() {
        return None;
    }
    require_known_hours(hours).ok()?;
    let salt = STANDARD.decode(salt).ok()?.try_into().ok()?;
    let sealed_key = STANDARD.decode(sealed_key).ok()?.try_into().ok()?;
    Some((hours, salt, sealed_key))
}

fn derive_pin_key(pin: &[u8], salt: &[u8; SALT_LENGTH]) -> Result<Zeroizing<[u8; KEY_LENGTH]>> {
    KdfParameters::Argon2 {
        variant: Argon2Variant::Argon2id,
        iterations: ARGON2_ITERATIONS,
        memory_bytes: ARGON2_MEMORY_BYTES,
        parallelism: ARGON2_PARALLELISM,
        version: ARGON2_VERSION,
        salt: salt.to_vec(),
    }
    .transform(&CompositeKey::new(Some(pin), None)?)
}

/// The keys of the seal: ChaCha20 and HMAC-SHA-256. They come from the
/// composite key through the database's own KDF, or the settings would tell
/// faster than the file whether a guessed master password is right. The
/// device's secret salts the extraction.
fn derive_seal(
    kdf: &KdfParameters,
    key: &CompositeKey,
    salt: &[u8; SALT_LENGTH],
    device_secret: &DeviceSecret,
) -> Result<Zeroizing<[u8; SEAL_LENGTH]>> {
    let transformed = kdf.with_seed(*salt).transform(key)?;
    let mut seal = Zeroizing::new([0u8; SEAL_LENGTH]);
    Hkdf::<Sha256>::new(Some(device_secret), transformed.as_ref())
        .expand(SEAL_CONTEXT, seal.as_mut())
        .expect("two SHA-256 outputs are a valid length");
    Ok(seal)
}

/// Seals or opens a PIN's key. A salt belongs to one PIN key, so the cipher
/// never meets two plaintexts under one key.
fn apply_seal(seal: &[u8; SEAL_LENGTH], key: &mut [u8; KEY_LENGTH]) {
    ChaCha20::new(seal[..KEY_LENGTH].into(), (&[0u8; NONCE_LENGTH]).into()).apply_keystream(key);
}

/// The composite key of a locked database without a hardware key, encrypted
/// with the PIN's key.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Ticket {
    salt: [u8; SALT_LENGTH],
    nonce: [u8; NONCE_LENGTH],
    encrypted: [u8; KEY_LENGTH],
}

impl Ticket {
    pub fn issue(database: &Database, quick_unlock: &QuickUnlock) -> Result<Self> {
        let nonce = random::array()?;
        let mut key = Zeroizing::new(*database.composite_key().as_bytes());
        ChaCha20::new((&quick_unlock.pin_key).into(), (&nonce).into())
            .apply_keystream(key.as_mut());
        Ok(Self {
            salt: quick_unlock.salt,
            nonce,
            encrypted: *key,
        })
    }

    /// Unlocks `data` with the PIN. Runs the KDF for the PIN and for the
    /// database, so it must not run on the UI thread.
    pub fn open(&self, data: &[u8], pin: &[u8]) -> Result<Database> {
        let pin_key = derive_pin_key(pin, &self.salt)?;
        let mut key = Zeroizing::new(self.encrypted);
        ChaCha20::new((&*pin_key).into(), (&self.nonce).into()).apply_keystream(key.as_mut());
        Database::open(data, CompositeKey::from_bytes(&key))
    }
}

/// As `Ticket`, for a database with a hardware key: holds what password and
/// key file add to the composite key, so the hardware key is needed again.
/// Without it, only a password that can be guessed too, by its hash, tells
/// that a guessed PIN is right.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KeyTicket {
    salt: [u8; SALT_LENGTH],
    nonce: [u8; NONCE_LENGTH],
    encrypted: KeyParts,
}

impl KeyTicket {
    /// `None` for a database without a hardware key.
    pub fn issue(database: &Database, quick_unlock: &QuickUnlock) -> Result<Option<Self>> {
        let Some(parts) = database.key_parts() else {
            return Ok(None);
        };
        let nonce = random::array()?;
        let mut encrypted = parts.clone();
        ChaCha20::new((&quick_unlock.pin_key).into(), (&nonce).into())
            .apply_keystream(encrypted.as_mut_slice());
        Ok(Some(Self {
            salt: quick_unlock.salt,
            nonce,
            encrypted,
        }))
    }

    /// Unlocks `data` with the PIN and the answered request made for it.
    /// Runs the KDF for the PIN and for the database, so it must not run on
    /// the UI thread.
    pub fn open(&self, data: &[u8], pin: &[u8], request: &KeyRequest) -> Result<Database> {
        let pin_key = derive_pin_key(pin, &self.salt)?;
        let mut parts = self.encrypted.clone();
        ChaCha20::new((&*pin_key).into(), (&self.nonce).into())
            .apply_keystream(parts.as_mut_slice());
        Database::open_with_hardware_key(data, parts, request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdbx::KdfLevel;

    const NOW: i64 = 1_767_261_600;
    const PIN: &[u8] = b"271828";
    const DEVICE: DeviceSecret = [7; DEVICE_SECRET_LENGTH];

    fn database(password: &[u8]) -> Database {
        let key = CompositeKey::new(Some(password), Some(b"key file")).unwrap();
        Database::create(key, "Test", KdfLevel::Standard, NOW).unwrap()
    }

    fn with_pin(password: &[u8]) -> Database {
        let mut database = database(password);
        turn_on(&mut database);
        database
    }

    fn turn_on(database: &mut Database) -> QuickUnlock {
        let quick_unlock = QuickUnlock::derive(database, PIN, 6, &DEVICE).unwrap();
        quick_unlock.store(database).unwrap();
        quick_unlock
    }

    fn load(database: &Database) -> Option<QuickUnlock> {
        Stored::read(database)?.open(&DEVICE).unwrap()
    }

    fn hours(database: &Database) -> Option<u32> {
        load(database).map(|quick_unlock| quick_unlock.hours())
    }

    fn ticket(database: &Database) -> Ticket {
        Ticket::issue(database, &load(database).unwrap()).unwrap()
    }

    #[test]
    fn pins_are_digits_and_no_simple_pattern() {
        for pin in [
            "271828",
            "112233",
            "135790",
            "1231234",
            "31415926535897932384626433832795",
        ] {
            assert!(is_acceptable_pin(pin.as_bytes()), "{pin}");
        }
        for pin in [
            "",
            "1",
            "27182",
            "27182a",
            "000000",
            "123456",
            "98765432",
            "121212",
            "123123",
            "1212121",
            "27182718",
            "271828182845904523536028747135266",
        ] {
            assert!(!is_acceptable_pin(pin.as_bytes()), "{pin}");
        }
        assert!(QuickUnlock::derive(&database(b"mine"), b"123456", 6, &DEVICE).is_err());
    }

    #[test]
    fn the_right_pin_opens_the_saved_file_and_it_can_be_saved_again() {
        let database = with_pin(b"mine");
        let file = database.save().unwrap();
        let ticket = ticket(&database);
        drop(database);
        let reopened = ticket.open(&file, PIN).unwrap();
        assert_eq!(hours(&reopened), Some(6));
        let key = CompositeKey::new(Some(b"mine"), Some(b"key file")).unwrap();
        assert!(Database::open(&reopened.save().unwrap(), key).is_ok());
    }

    #[test]
    fn a_wrong_pin_is_a_wrong_password() {
        let database = with_pin(b"mine");
        let file = database.save().unwrap();
        let ticket = ticket(&database);
        assert_eq!(
            ticket.open(&file, b"271829").map(|_| ()),
            Err(KdbxError::InvalidCredentials)
        );
    }

    #[test]
    fn a_ticket_does_not_hold_the_composite_key() {
        let database = with_pin(b"mine");
        let first = ticket(&database);
        let second = ticket(&database);
        assert_ne!(&first.encrypted, database.composite_key().as_bytes());
        assert_ne!(first.encrypted, second.encrypted);
    }

    #[test]
    fn is_off_until_stored_and_after_removing() {
        let mut database = database(b"mine");
        let before = database.document().clone();
        assert_eq!(hours(&database), None);
        assert!(!remove(&mut database));

        let mut quick_unlock = turn_on(&mut database);
        quick_unlock.set_hours(12).unwrap();
        quick_unlock.store(&mut database).unwrap();
        assert_eq!(hours(&database), Some(12));
        assert!(quick_unlock.set_hours(24).is_err());
        assert_eq!(quick_unlock.hours(), 12);
        assert!(QuickUnlock::derive(&database, PIN, 24, &DEVICE).is_err());

        assert!(remove(&mut database));
        assert_eq!(hours(&database), None);
        assert!(*database.document() == before);
    }

    #[test]
    fn damaged_settings_count_as_off() {
        let mut database = with_pin(b"mine");
        let valid = database.custom_data(&settings_key()).unwrap();
        for damaged in [
            String::new(),
            valid.replacen("2;", "1;", 1),
            valid.replacen(";6;", ";12;", 1),
            format!("{};", *valid),
            valid[..valid.len() - 8].to_owned(),
        ] {
            database.set_custom_data(&settings_key(), &damaged).unwrap();
            assert_eq!(hours(&database), None, "{damaged}");
        }
        database.set_custom_data(&settings_key(), &valid).unwrap();
        assert_eq!(hours(&database), Some(6));
    }

    #[test]
    fn settings_of_other_credentials_count_as_off() {
        let settings = with_pin(b"someone else")
            .custom_data(&settings_key())
            .unwrap();
        let mut database = database(b"mine");
        database
            .set_custom_data(&settings_key(), &settings)
            .unwrap();
        assert_eq!(hours(&database), None);
        assert!(remove(&mut database));
    }

    /// A copy of the file and the master password do not give away the PIN.
    #[test]
    fn settings_of_another_device_count_as_off() {
        let database = with_pin(b"mine");
        let stored = Stored::read(&database).unwrap();
        assert!(stored.open(&DEVICE).unwrap().is_some());
        let other = new_device_secret().unwrap();
        assert_ne!(other, new_device_secret().unwrap());
        assert!(stored.open(&other).unwrap().is_none());
    }

    #[test]
    fn the_file_does_not_hold_the_key_of_the_pin() {
        let mut database = database(b"mine");
        let quick_unlock = turn_on(&mut database);
        let text = database.custom_data(&settings_key()).unwrap();
        let (_, _, mut key) = parse(text.rsplit_once(';').unwrap().0).unwrap();
        assert_ne!(key, quick_unlock.pin_key);
        apply_seal(&quick_unlock.seal, &mut key);
        assert_eq!(key, quick_unlock.pin_key);
        assert_eq!(load(&database).unwrap().pin_key, quick_unlock.pin_key);
    }

    /// Otherwise the settings, which parsing and saving leave in memory,
    /// would be a shortcut to test guesses of the master password.
    #[test]
    fn the_seal_costs_as_much_as_the_file() {
        let mut database = with_pin(b"mine");
        let salt = load(&database).unwrap().salt;
        let transformed = database
            .header()
            .kdf
            .with_seed(salt)
            .transform(database.composite_key())
            .unwrap();
        let mut seal = [0u8; SEAL_LENGTH];
        Hkdf::<Sha256>::new(Some(&DEVICE), transformed.as_ref())
            .expand(SEAL_CONTEXT, &mut seal)
            .unwrap();
        assert_eq!(load(&database).unwrap().seal, seal);

        database.set_kdf_level(KdfLevel::High);
        assert_eq!(hours(&database), None);
    }

    #[test]
    fn a_merge_never_brings_a_pin() {
        for password in [b"mine".as_slice(), b"someone else"] {
            let mut target = database(b"mine");
            target.merge_from(&with_pin(password)).unwrap();
            assert_eq!(hours(&target), None);
        }
        let mut target = with_pin(b"mine");
        target.merge_from(&database(b"mine")).unwrap();
        assert_eq!(hours(&target), Some(6));
    }
}
