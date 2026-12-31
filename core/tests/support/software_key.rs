//! A YubiKey slot in software: HMAC-SHA1 challenge-response in
//! variable-length mode. Shared by the unit tests, integration tests and
//! examples through `#[path]`; the app only takes answers of a real key.

use hmac::{Hmac, Mac};
use sha1::Sha1;

/// The secret of the fixtures, RFC 2202 test case 1.
pub const SECRET: [u8; 20] = [0x0b; 20];

/// Answers as the key does: its last byte and all equal ones before it are
/// padding, whatever their value.
pub fn respond(secret: &[u8], challenge: &[u8; 64]) -> [u8; 20] {
    let padding = challenge[63];
    let length = challenge
        .iter()
        .rposition(|&byte| byte != padding)
        .map_or(0, |last| last + 1);
    hmac_sha1(secret, &challenge[..length])
}

pub fn hmac_sha1(secret: &[u8], message: &[u8]) -> [u8; 20] {
    Hmac::<Sha1>::new_from_slice(secret)
        .expect("HMAC accepts keys of any length")
        .chain_update(message)
        .finalize()
        .into_bytes()
        .into()
}
