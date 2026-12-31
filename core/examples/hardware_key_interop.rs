//! Creates and opens databases protected with a hardware key, for
//! `tools/check-hardware-key.sh`, which compares the core with KeePassXC.
//! The key is asked through a command that gets the padded challenge in hex
//! as its last argument and prints the answer in hex, as `ykchalresp` does.
//! `respond` is such a command, with the software key of the tests. Fake
//! data only; answers are never printed otherwise.
//!
//! Usage: hardware_key_interop create FILE KEYFILE COMMAND...
//!        hardware_key_interop open FILE KEYFILE TITLE COMMAND...
//!        hardware_key_interop respond CHALLENGE
//!
//! KEYFILE adds the key file to the password `sailvault-fixture`; `-`
//! stands for the hardware key alone. `create` adds the entry "Added by
//! SailVault"; `open` fails unless that entry and an entry TITLE are there.

use std::process::{Command, ExitCode, Stdio};

use sailvault_core::kdbx::{
    CompositeKey, Database, KdfLevel, KeyParts, KeyRequest, CHALLENGE_LENGTH, RESPONSE_LENGTH,
};
use zeroize::Zeroizing;

#[path = "../tests/support/software_key.rs"]
mod software_key;

const PASSWORD: &[u8] = b"sailvault-fixture";
const DEVICE_SECRET: [u8; 32] = [7; 32];
const TITLE: &str = "Added by SailVault";
const NOW: i64 = 1_796_000_000;

type Failure = Box<dyn std::error::Error>;

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let result = match arguments.as_slice() {
        ["create", file, key_file, command @ ..] if !command.is_empty() => {
            create(file, key_file, command)
        }
        ["open", file, key_file, title, command @ ..] if !command.is_empty() => {
            open(file, key_file, title, command)
        }
        ["respond", challenge] => respond(challenge),
        _ => Err("see the usage in core/examples/hardware_key_interop.rs".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn create(file: &str, key_file: &str, command: &[&str]) -> Result<(), Failure> {
    // Replaced below, before the first save.
    let key = CompositeKey::new(Some(PASSWORD), None)?;
    let mut database = Database::create(key, "Hardware key", KdfLevel::Standard, NOW)?;
    let root = database.root_group()?.uuid().ok_or("no root group")?;
    database.add_entry(&root, &[("Title", TITLE), ("Password", "fake")], NOW)?;
    let mut request = KeyRequest::new(None, &DEVICE_SECRET, true)?;
    ask(&mut request, command)?;
    database.set_hardware_key(parts(key_file)?, &request)?;
    std::fs::write(file, database.save_with_hardware_key(&mut request)?)?;
    Ok(())
}

fn open(file: &str, key_file: &str, title: &str, command: &[&str]) -> Result<(), Failure> {
    let data = std::fs::read(file)?;
    let mut request = KeyRequest::new(Some(&data), &DEVICE_SECRET, false)?;
    ask(&mut request, command)?;
    let database = Database::open_with_hardware_key(&data, parts(key_file)?, &request)?;
    let entries = database.entries()?;
    for expected in [TITLE, title] {
        let found = entries.iter().any(|listed| {
            let field = listed.entry.field("Title");
            field.is_some_and(|field| *field.value() == expected)
        });
        if !found {
            return Err(format!("no entry \"{expected}\"").into());
        }
    }
    Ok(())
}

fn parts(key_file: &str) -> Result<KeyParts, Failure> {
    if key_file == "-" {
        return Ok(KeyParts::new(None, None)?);
    }
    Ok(KeyParts::new(
        Some(PASSWORD),
        Some(&std::fs::read(key_file)?),
    )?)
}

fn ask(request: &mut KeyRequest, command: &[&str]) -> Result<(), Failure> {
    let challenges: Vec<_> = request.challenges().copied().collect();
    for (index, challenge) in challenges.iter().enumerate() {
        let output = Command::new(command[0])
            .args(&command[1..])
            .arg(hex(challenge))
            .stderr(Stdio::inherit())
            .output()?;
        if !output.status.success() {
            return Err(format!("{} failed", command[0]).into());
        }
        let text = Zeroizing::new(String::from_utf8(output.stdout)?);
        let response = unhex::<RESPONSE_LENGTH>(text.trim()).ok_or("not an answer of a key")?;
        request.answer(index, &response)?;
    }
    Ok(())
}

fn respond(challenge: &str) -> Result<(), Failure> {
    let challenge = unhex::<CHALLENGE_LENGTH>(challenge).ok_or("not a challenge")?;
    let response = software_key::respond(&software_key::SECRET, &challenge);
    println!("{}", hex(&response));
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex<const N: usize>(text: &str) -> Option<Zeroizing<[u8; N]>> {
    if text.len() != 2 * N || !text.is_ascii() {
        return None;
    }
    let mut bytes = Zeroizing::new([0; N]);
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * index..2 * index + 2], 16).ok()?;
    }
    Some(bytes)
}
