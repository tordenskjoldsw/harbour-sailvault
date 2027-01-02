use std::fmt;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use quick_xml::events::Event;
use quick_xml::{Reader, XmlVersion};
use sha2::digest::generic_array::GenericArray;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::error::{KdbxError, Result};
use super::xml::predefined_entity;

pub const KEY_LENGTH: usize = 32;
/// An answer of a hardware key: HMAC-SHA1.
pub const RESPONSE_LENGTH: usize = 20;

/// SHA-256 over the hashed password followed by the key file key, as in
/// KeePassXC's `CompositeKey::rawKey`.
// Copies stay inside the core and are zeroized like the original.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CompositeKey([u8; KEY_LENGTH]);

impl CompositeKey {
    pub fn new(password: Option<&[u8]>, key_file: Option<&[u8]>) -> Result<Self> {
        if password.is_none() && key_file.is_none() {
            return Err(KdbxError::InvalidCredentials);
        }
        let mut hasher = Sha256::new();
        if let Some(password) = password {
            let mut hashed = Zeroizing::new([0u8; KEY_LENGTH]);
            Sha256::new()
                .chain_update(password)
                .finalize_into(GenericArray::from_mut_slice(hashed.as_mut()));
            hasher.update(hashed);
        }
        if let Some(key_file) = key_file {
            hasher.update(key_file_key(key_file)?);
        }
        let mut key = Self([0; KEY_LENGTH]);
        hasher.finalize_into(GenericArray::from_mut_slice(&mut key.0));
        Ok(key)
    }

    pub(crate) fn from_bytes(bytes: &[u8; KEY_LENGTH]) -> Self {
        Self(*bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; KEY_LENGTH] {
        &self.0
    }
}

impl fmt::Debug for CompositeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CompositeKey(..)")
    }
}

/// The part of a composite key that password and key file make up: the hashed
/// password followed by the key file key, each only if there is one. For a
/// database with a hardware key, whose answer still has to follow.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct KeyParts {
    // Zeros after `length`.
    bytes: [u8; 2 * KEY_LENGTH],
    length: usize,
}

impl KeyParts {
    /// Both may be missing: KeePassXC allows a hardware key alone.
    pub fn new(password: Option<&[u8]>, key_file: Option<&[u8]>) -> Result<Self> {
        let mut parts = Self {
            bytes: [0; 2 * KEY_LENGTH],
            length: 0,
        };
        if let Some(password) = password {
            Sha256::new()
                .chain_update(password)
                .finalize_into(GenericArray::from_mut_slice(parts.append()));
        }
        if let Some(key_file) = key_file {
            let key = key_file_key(key_file)?;
            parts.append().copy_from_slice(key.as_ref());
        }
        Ok(parts)
    }

    fn append(&mut self) -> &mut [u8] {
        let start = self.length;
        self.length += KEY_LENGTH;
        &mut self.bytes[start..self.length]
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Without the unused rest.
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes[..self.length]
    }

    /// The composite key with the answer of the hardware key, as in
    /// KeePassXC's `CompositeKey::rawKey`.
    pub fn composite_key(&self, response: &[u8; RESPONSE_LENGTH]) -> CompositeKey {
        let mut hashed = Zeroizing::new([0u8; KEY_LENGTH]);
        Sha256::new()
            .chain_update(response)
            .finalize_into(GenericArray::from_mut_slice(hashed.as_mut()));
        let mut key = CompositeKey([0; KEY_LENGTH]);
        Sha256::new()
            .chain_update(&self.bytes[..self.length])
            .chain_update(hashed)
            .finalize_into(GenericArray::from_mut_slice(&mut key.0));
        key
    }
}

/// KeePass writes XML key files of a few hundred bytes. Any other file can be a
/// key file too and may be much larger, but is only hashed: the parser gets no
/// more than this.
const MAX_XML_KEY_FILE_LENGTH: usize = 1 << 20;

/// Mirrors KeePassXC's `FileKey::load`: XML key file v1/v2, then a raw
/// 32-byte file, then 64 hex characters, otherwise the SHA-256 of the file.
fn key_file_key(content: &[u8]) -> Result<Zeroizing<[u8; KEY_LENGTH]>> {
    if content.is_empty() {
        return Err(KdbxError::InvalidKeyFile);
    }
    if let Some(key) = xml_key_file(content)? {
        return Ok(key);
    }
    let mut key = Zeroizing::new([0u8; KEY_LENGTH]);
    if content.len() == KEY_LENGTH {
        key.copy_from_slice(content);
    } else if content.len() == 2 * KEY_LENGTH && content.iter().all(u8::is_ascii_hexdigit) {
        let decoded = decode_hex(content).ok_or(KdbxError::InvalidKeyFile)?;
        key.copy_from_slice(&decoded);
    } else {
        Sha256::new()
            .chain_update(content)
            .finalize_into(GenericArray::from_mut_slice(key.as_mut()));
    }
    Ok(key)
}

/// Returns `None` when the content is not a KeePass XML key file, so the
/// caller falls back to the legacy formats, and an error when it is one but
/// is invalid.
fn xml_key_file(content: &[u8]) -> Result<Option<Zeroizing<[u8; KEY_LENGTH]>>> {
    let mut reader = Reader::from_reader(content);
    let mut path: Vec<Vec<u8>> = Vec::new();
    let mut version = None;
    let mut hash = None;
    let mut data = Zeroizing::new(String::new());
    let mut root_seen = false;

    loop {
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(_) => return Ok(None),
        };
        match event {
            Event::Start(element) => {
                let name = element.local_name().as_ref().to_vec();
                if !root_seen {
                    if name != b"KeyFile" {
                        return Ok(None);
                    }
                    if content.len() > MAX_XML_KEY_FILE_LENGTH {
                        return Err(KdbxError::InvalidKeyFile);
                    }
                    // At most as long as the file, so it never moves and
                    // leaves no unwiped copy.
                    data.reserve_exact(content.len());
                    root_seen = true;
                }
                if path.len() == 2 && path[1] == b"Key" && name == b"Data" {
                    // Crafted names can slow the duplicate check down.
                    let mut attributes = element.attributes();
                    attributes.with_checks(false);
                    hash = attributes
                        .flatten()
                        .find(|attribute| attribute.key.local_name().as_ref() == b"Hash")
                        .and_then(|attribute| {
                            attribute.normalized_value(XmlVersion::Implicit1_0).ok()
                        })
                        .map(std::borrow::Cow::into_owned);
                }
                path.push(name);
            }
            Event::Empty(_) if !root_seen => return Ok(None),
            Event::Text(text) => {
                let Ok(text) = text.xml10_content() else {
                    return Ok(None);
                };
                append_text(&path, &text, &mut version, &mut data);
            }
            // Entity and character references arrive as separate events.
            Event::GeneralRef(reference) => {
                let character = match reference.resolve_char_ref() {
                    Ok(Some(character)) => character,
                    Ok(None) => match predefined_entity(&reference) {
                        Ok(character) => character,
                        Err(_) => return Ok(None),
                    },
                    Err(_) => return Ok(None),
                };
                append_text(
                    &path,
                    character.encode_utf8(&mut [0u8; 4]),
                    &mut version,
                    &mut data,
                );
            }
            Event::End(_) => {
                path.pop();
            }
            Event::Eof => break,
            _ => {}
        }
    }

    if !root_seen || data.is_empty() {
        return Ok(None);
    }
    let version = version.map(|version| version.trim().to_owned());
    let decoded = match version.as_deref() {
        Some(version) if version.starts_with("1.0") => Zeroizing::new(
            STANDARD
                .decode(data.as_bytes())
                .map_err(|_| KdbxError::InvalidKeyFile)?,
        ),
        Some("2.0") => {
            let decoded = decode_hex(data.as_bytes()).ok_or(KdbxError::InvalidKeyFile)?;
            let expected = hash
                .as_deref()
                .and_then(|hash| decode_hex(hash.as_bytes()))
                .ok_or(KdbxError::InvalidKeyFile)?;
            if Sha256::digest(&*decoded)[..4] != expected[..] {
                return Err(KdbxError::InvalidKeyFile);
            }
            decoded
        }
        _ => return Err(KdbxError::InvalidKeyFile),
    };
    let mut key = Zeroizing::new([0u8; KEY_LENGTH]);
    let length = decoded.len().min(KEY_LENGTH);
    key[..length].copy_from_slice(&decoded[..length]);
    Ok(Some(key))
}

fn append_text(path: &[Vec<u8>], text: &str, version: &mut Option<String>, data: &mut String) {
    // Runs for every piece of text, so it must not walk a deep path.
    let [root, section, item] = path else {
        return;
    };
    match (root.as_slice(), section.as_slice(), item.as_slice()) {
        (b"KeyFile", b"Meta", b"Version") => {
            version.get_or_insert_with(String::new).push_str(text);
        }
        (b"KeyFile", b"Key", b"Data") => {
            data.extend(text.chars().filter(|c| !c.is_whitespace()));
        }
        _ => {}
    }
}

fn decode_hex(hex: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(hex.len() / 2));
    for pair in hex.chunks_exact(2) {
        let digits = std::str::from_utf8(pair).ok()?;
        bytes.push(u8::from_str_radix(digits, 16).ok()?);
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(content: &[u8]) -> [u8; KEY_LENGTH] {
        *key_file_key(content).unwrap()
    }

    #[test]
    fn raw_and_hex_key_files() {
        let raw: Vec<u8> = (0..32).collect();
        assert_eq!(key(&raw).to_vec(), raw);
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(key(hex.as_bytes()).to_vec(), raw);
    }

    #[test]
    fn other_files_are_hashed() {
        let content = b"any other file content";
        assert_eq!(key(content), <[u8; 32]>::from(Sha256::digest(content)));
        let foreign_xml = b"<?xml version=\"1.0\"?><Other><Key/></Other>";
        assert_eq!(
            key(foreign_xml),
            <[u8; 32]>::from(Sha256::digest(foreign_xml))
        );
    }

    #[test]
    fn large_files_are_hashed_but_not_parsed() {
        let length = MAX_XML_KEY_FILE_LENGTH + 1;
        let photo: Vec<u8> = (0..length).map(|index| (index % 251) as u8).collect();
        let text = vec![b'a'; length];
        let foreign_xml = format!("<Other>{}</Other>", "a".repeat(length)).into_bytes();
        for file in [photo, text, foreign_xml] {
            assert_eq!(key(&file), <[u8; 32]>::from(Sha256::digest(&file)));
        }

        let xml = |padding: usize| {
            format!(
                "<KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>{}</Data></Key>{}</KeyFile>",
                STANDARD.encode([7u8; 32]),
                " ".repeat(padding)
            )
        };
        let fitting = xml(MAX_XML_KEY_FILE_LENGTH - xml(0).len());
        assert_eq!(key(fitting.as_bytes()), [7u8; 32]);
        assert_eq!(
            key_file_key(xml(length).as_bytes()).map(|_| ()),
            Err(KdbxError::InvalidKeyFile)
        );
    }

    #[test]
    fn xml_v1_key_file() {
        let raw = [7u8; 32];
        let xml = format!(
            "<?xml version=\"1.0\"?><KeyFile><Meta><Version>1.00</Version></Meta>\
             <Key><Data>{}</Data></Key></KeyFile>",
            STANDARD.encode(raw)
        );
        assert_eq!(key(xml.as_bytes()), raw);
    }

    #[test]
    fn xml_v2_key_file_checks_its_hash() {
        let raw = [9u8; 32];
        let hex: String = raw.iter().map(|b| format!("{b:02X}")).collect();
        let hash: String = Sha256::digest(raw)[..4]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        let xml = |hash: &str| {
            format!(
                "<?xml version=\"1.0\"?><KeyFile><Meta><Version>2.0</Version></Meta>\
                 <Key><Data Hash=\"{hash}\">{} {}</Data></Key></KeyFile>",
                &hex[..32],
                &hex[32..]
            )
        };
        assert_eq!(key(xml(&hash).as_bytes()), raw);
        assert_eq!(
            key_file_key(xml("00000000").as_bytes()).map(|_| ()),
            Err(KdbxError::InvalidKeyFile)
        );
    }

    #[test]
    fn xml_key_file_resolves_character_references() {
        let raw = [7u8; 32];
        let xml = format!(
            "<?xml version=\"1.0\"?><KeyFile><Meta><Version>1&#46;0</Version></Meta>\
             <Key><Data>{}</Data></Key></KeyFile>",
            STANDARD.encode(raw).replace('=', "&#61;")
        );
        assert_eq!(key(xml.as_bytes()), raw);
    }

    #[test]
    fn crafted_xml_key_files_take_linear_time() {
        // Work that grows with the square of these sizes takes far longer.
        let deep = format!("<KeyFile>{}{}", "<a>".repeat(60_000), "&lt;".repeat(60_000));
        let attributes: String = (0..60_000).map(|index| format!(" a{index}=\"\"")).collect();
        let wide = format!("<KeyFile><Key><Data{attributes}>AAAA</Data></Key></KeyFile>");
        for file in [deep, wide] {
            let start = std::time::Instant::now();
            let _ = key_file_key(file.as_bytes());
            assert!(start.elapsed().as_secs() < 3);
        }
    }

    #[test]
    fn empty_password_differs_from_no_password() {
        let key_file = [3u8; 32];
        let none = CompositeKey::new(None, Some(&key_file)).unwrap();
        let empty = CompositeKey::new(Some(b""), Some(&key_file)).unwrap();
        assert_ne!(none.as_bytes(), empty.as_bytes());
    }

    #[test]
    fn rejects_empty_key_file_and_missing_credentials() {
        assert_eq!(
            key_file_key(b"").map(|_| ()),
            Err(KdbxError::InvalidKeyFile)
        );
        assert!(CompositeKey::new(None, None).is_err());
    }
}
