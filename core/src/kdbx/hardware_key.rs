//! Databases protected with a YubiKey (HMAC-SHA1 challenge-response), as
//! KeePassXC writes them: the challenge is the KDF seed of the file, and the
//! SHA-256 of the answer ends the composite key (`CompositeKey::rawKey`).
//!
//! Every save draws a new seed, so every save needs the key, as in KeePassXC.
//! A `KeyRequest` collects the answers of one contact with the key: to open a
//! file, for one save that follows directly, or both.
//!
//! The answer to a challenge derived from the device secret is the same at
//! every contact. The composite key built with it, the identity key, stands
//! for the credentials wherever they are compared or seal something, and it
//! tells another key or slot apart. A request asks for it first and last:
//! different answers mean that the key was swapped in between. It asks twice
//! for the answer of the save, because a wrong one gives a file that nothing
//! opens, and the core cannot tell: it can only check that file with the same
//! answer.

use std::sync::{Mutex, MutexGuard};

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::database::read_header;
use super::error::{KdbxError, Result};
use super::kdf::{KdfParameters, SEED_LENGTH};
use super::key::{CompositeKey, KeyParts, RESPONSE_LENGTH};
use crate::random;

pub const CHALLENGE_LENGTH: usize = 64;
const DEVICE_SECRET_LENGTH: usize = 32;
const DEVICE_CONTEXT: &[u8] = b"SailVault hardware key 1";

/// A challenge as the key takes it, and the key's answer.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(super) struct Exchange {
    challenge: [u8; CHALLENGE_LENGTH],
    response: [u8; RESPONSE_LENGTH],
}

impl Exchange {
    fn unanswered(seed: &[u8]) -> Self {
        Self {
            challenge: padded(seed),
            response: [0; RESPONSE_LENGTH],
        }
    }

    pub(super) fn composite_key(&self, parts: &KeyParts) -> CompositeKey {
        parts.composite_key(&self.response)
    }

    /// The seed of a save.
    pub(super) fn seed(&self) -> [u8; SEED_LENGTH] {
        *self.challenge.first_chunk().expect("a seed is shorter")
    }
}

/// Pads as KeePassXC does for a key in variable-length mode: with as many
/// bytes as are missing, each of that value.
fn padded(seed: &[u8]) -> [u8; CHALLENGE_LENGTH] {
    let missing = CHALLENGE_LENGTH
        .checked_sub(seed.len())
        .expect("the KDF bounds its seed");
    let mut challenge = [missing as u8; CHALLENGE_LENGTH];
    challenge[..seed.len()].copy_from_slice(seed);
    challenge
}

fn device_seed(device_secret: &[u8; DEVICE_SECRET_LENGTH]) -> [u8; SEED_LENGTH] {
    let mut seed = [0u8; SEED_LENGTH];
    Hkdf::<Sha256>::new(None, device_secret)
        .expand(DEVICE_CONTEXT, &mut seed)
        .expect("one SHA-256 output is a valid length");
    seed
}

/// The challenges for one contact with the key: for this device, for the
/// file to open, if any, twice for a save, if any, and for this device again.
pub struct KeyRequest {
    // Never grows once there are answers, which would leave them behind.
    exchanges: Vec<Exchange>,
    answered: Vec<bool>,
    for_file: bool,
    for_save: bool,
    saved: bool,
}

impl KeyRequest {
    pub fn new(
        file: Option<&[u8]>,
        device_secret: &[u8; DEVICE_SECRET_LENGTH],
        for_save: bool,
    ) -> Result<Self> {
        let for_device = Exchange::unanswered(&device_seed(device_secret));
        let mut exchanges = vec![for_device.clone()];
        if let Some(file) = file {
            exchanges.push(Exchange::unanswered(read_header(file)?.0.kdf.seed()));
        }
        if for_save {
            let save = Exchange::unanswered(&random::array::<SEED_LENGTH>()?);
            exchanges.extend([save.clone(), save]);
        }
        exchanges.push(for_device);
        Ok(Self {
            answered: vec![false; exchanges.len()],
            exchanges,
            for_file: file.is_some(),
            for_save,
            saved: false,
        })
    }

    pub fn challenges(&self) -> impl ExactSizeIterator<Item = &[u8; CHALLENGE_LENGTH]> {
        self.exchanges.iter().map(|exchange| &exchange.challenge)
    }

    /// Takes the answer to challenge `index`.
    pub fn answer(&mut self, index: usize, response: &[u8; RESPONSE_LENGTH]) -> Result<()> {
        let exchange = self
            .exchanges
            .get_mut(index)
            .ok_or(KdbxError::HardwareKey("no such challenge"))?;
        exchange.response.copy_from_slice(response);
        self.answered[index] = true;
        Ok(())
    }

    /// Requires every answer, and the same one to the same challenge.
    fn require_answers(&self) -> Result<()> {
        if !self.answered.iter().all(|&answered| answered) {
            return Err(KdbxError::HardwareKey("unanswered challenge"));
        }
        let differ = |a: usize, b: usize| self.exchanges[a].response != self.exchanges[b].response;
        let last = self.exchanges.len() - 1;
        if differ(0, last) || (self.for_save && differ(last - 2, last - 1)) {
            return Err(KdbxError::InvalidCredentials);
        }
        Ok(())
    }

    /// The answer for a file with `kdf`, for which the request must have
    /// been made.
    pub(super) fn for_file(&self, kdf: &KdfParameters) -> Result<&Exchange> {
        self.require_answers()?;
        self.exchanges
            .get(1)
            .filter(|exchange| self.for_file && exchange.challenge == padded(kdf.seed()))
            .ok_or(KdbxError::HardwareKey("request for another file"))
    }

    pub(super) fn for_device(&self) -> Result<&Exchange> {
        self.require_answers()?;
        Ok(&self.exchanges[0])
    }

    /// The answer for a save, once.
    pub(super) fn take_for_save(&mut self) -> Result<Exchange> {
        self.require_answers()?;
        if !self.for_save || self.saved {
            return Err(KdbxError::KeyRequired);
        }
        self.saved = true;
        Ok(self.exchanges[1 + usize::from(self.for_file)].clone())
    }
}

/// What an open database keeps of its credentials.
pub(super) struct HardwareKey {
    pub(super) parts: KeyParts,
    // For the file the database was opened from or last saved as. A save
    // replaces it while other threads may read the database.
    current: Mutex<Exchange>,
}

impl HardwareKey {
    pub(super) fn new(parts: KeyParts, current: Exchange) -> Self {
        Self {
            parts,
            current: Mutex::new(current),
        }
    }

    /// The answer for a file with `kdf`, if it has the current seed.
    pub(super) fn for_file(&self, kdf: &KdfParameters) -> Result<Exchange> {
        let current = self.current();
        if current.challenge == padded(kdf.seed()) {
            Ok(current.clone())
        } else {
            Err(KdbxError::KeyRequired)
        }
    }

    pub(super) fn saved_as(&self, answer: Exchange) {
        *self.current() = answer;
    }

    fn current(&self) -> MutexGuard<'_, Exchange> {
        self.current.lock().expect("nothing panics under the lock")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::software_key::{hmac_sha1, respond};
    use serde::Deserialize;

    const FILE: &[u8] = include_bytes!("../../tests/fixtures/kdbx4-hardware-key.kdbx");

    /// From `tools/gen-hardware-key-vectors.py`.
    #[derive(Deserialize)]
    struct Vectors {
        device_secret: String,
        device_challenge: String,
        cases: Vec<Case>,
    }

    #[derive(Deserialize)]
    struct Case {
        name: String,
        secret: String,
        password: Option<String>,
        key_file: Option<String>,
        seed: String,
        challenge: String,
        response: String,
        composite_key: String,
        device_response: String,
        identity_key: String,
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
            .collect()
    }

    /// RFC 2202, test cases 1 to 3 and 6.
    #[test]
    fn the_software_key_computes_hmac_sha1() {
        for (key, data, expected) in [
            (
                vec![0x0b; 20],
                b"Hi There".to_vec(),
                "b617318655057264e28bc0b6fb378c8ef146be00",
            ),
            (
                b"Jefe".to_vec(),
                b"what do ya want for nothing?".to_vec(),
                "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
            ),
            (
                vec![0xaa; 20],
                vec![0xdd; 50],
                "125d7342b9ac11cd91a39af48aa17b4f63f175d3",
            ),
            (
                vec![0xaa; 80],
                b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
                "aa4ae5e15272d00e95705637ce8a3b55ed402112",
            ),
        ] {
            assert_eq!(hex(&hmac_sha1(&key, &data)), expected);
        }
    }

    #[test]
    fn keys_match_the_independent_vectors() {
        let vectors: Vectors =
            serde_json::from_str(include_str!("../../tests/vectors/hardware_key.json")).unwrap();
        let device_secret = unhex(&vectors.device_secret).try_into().unwrap();
        let device_challenge = padded(&device_seed(&device_secret));
        assert_eq!(hex(&device_challenge), vectors.device_challenge);
        assert!(!vectors.cases.is_empty());
        for case in vectors.cases {
            let challenge = padded(&unhex(&case.seed));
            assert_eq!(hex(&challenge), case.challenge, "{}", case.name);
            let secret = unhex(&case.secret);
            let parts = KeyParts::new(
                case.password.as_deref().map(str::as_bytes),
                case.key_file.as_deref().map(str::as_bytes),
            )
            .unwrap();
            for (challenge, response, key) in [
                (challenge, case.response, case.composite_key),
                (device_challenge, case.device_response, case.identity_key),
            ] {
                let answer = respond(&secret, &challenge);
                assert_eq!(hex(&answer), response, "{}", case.name);
                let composite_key = parts.composite_key(&answer);
                assert_eq!(hex(composite_key.as_bytes()), key, "{}", case.name);
            }
        }
    }

    #[test]
    fn a_request_asks_for_the_device_the_file_and_the_save() {
        let challenges = |file, device, for_save| -> Vec<_> {
            let request = KeyRequest::new(file, &[device; 32], for_save).unwrap();
            request.challenges().copied().collect()
        };
        let device = padded(&device_seed(&[7; 32]));
        let file = padded(read_header(FILE).unwrap().0.kdf.seed());
        assert_eq!(challenges(None, 7, false), [device; 2]);
        assert_eq!(challenges(Some(FILE), 7, false), [device, file, device]);
        let save = challenges(None, 7, true);
        assert_eq!(save, [device, save[1], save[1], device]);
        let both = challenges(Some(FILE), 7, true);
        assert_eq!(both, [device, file, both[2], both[2], device]);
        // Every seed is drawn anew, and every device has its own challenge.
        assert_ne!(save[1], both[2]);
        assert_ne!(challenges(None, 8, false)[0], device);
    }

    #[test]
    fn a_request_needs_every_answer_and_equal_ones_to_equal_challenges() {
        let mut request = KeyRequest::new(None, &[7; 32], true).unwrap();
        assert_eq!(
            request.answer(4, &[0; 20]),
            Err(KdbxError::HardwareKey("no such challenge"))
        );
        for index in 0..4 {
            assert_eq!(
                request.for_device().map(|_| ()),
                Err(KdbxError::HardwareKey("unanswered challenge"))
            );
            request.answer(index, &[0; 20]).unwrap();
        }
        assert!(request.for_device().is_ok());
        for index in 0..4 {
            request.answer(index, &[1; 20]).unwrap();
            assert_eq!(
                request.for_device().map(|_| ()),
                Err(KdbxError::InvalidCredentials)
            );
            assert_eq!(
                request.take_for_save().map(|_| ()),
                Err(KdbxError::InvalidCredentials)
            );
            request.answer(index, &[0; 20]).unwrap();
        }
        assert!(request.take_for_save().is_ok());
        assert_eq!(
            request.take_for_save().map(|_| ()),
            Err(KdbxError::KeyRequired)
        );
    }
}
