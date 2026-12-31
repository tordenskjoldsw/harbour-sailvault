#!/usr/bin/env python3
"""Generates test vectors for databases protected with a YubiKey.

Python's hashlib and hmac are independent of the RustCrypto crates the core
uses. The steps follow KeePassXC's documented behavior: the KDF seed, padded
to 64 bytes, is the challenge, and SHA-256 of the key's HMAC-SHA1 answer
follows the hashed password and the key file key in the composite key. The
device's challenge is SailVault's own (HKDF-SHA-256, RFC 5869). Made-up data
only, and the same output on every run.

Usage: tools/gen-hardware-key-vectors.py           # rewrites the vectors
       tools/gen-hardware-key-vectors.py --check   # fails when they differ
"""

import hashlib
import hmac
import json
import sys
from pathlib import Path

VECTORS = Path(__file__).resolve().parent.parent / "core/tests/vectors/hardware_key.json"
DEVICE_CONTEXT = b"SailVault hardware key 1"
CHALLENGE_LENGTH = 64

SECRET = bytes([0x0B]) * 20
OTHER_SECRET = bytes(range(20))
DEVICE_SECRET = bytes(range(32, 64))
PASSWORD = "sailvault-fixture"
KEY_FILE = "any file can be a key file"
SEED = hashlib.sha256(b"seed").digest()

CASES = [
    ("password", SECRET, PASSWORD, None, SEED),
    ("password and key file", SECRET, PASSWORD, KEY_FILE, SEED),
    ("key file", OTHER_SECRET, None, KEY_FILE, SEED),
    ("hardware key alone", OTHER_SECRET, None, None, SEED),
    ("empty password", SECRET, "", None, SEED),
    ("shortest Argon2 salt", SECRET, PASSWORD, None, SEED[:8]),
    ("Argon2 salt of 63 bytes", SECRET, PASSWORD, None, (SEED * 2)[:63]),
    ("longest Argon2 salt, not padded", SECRET, PASSWORD, None, SEED * 2),
    # The key strips these seed bytes along with the padding.
    ("seed that ends like its padding", SECRET, PASSWORD, None, SEED[:29] + b"\x20" * 3),
    ("longest salt with equal bytes at the end", SECRET, PASSWORD, None,
     (SEED * 2)[:60] + b"\x07" * 4),
]


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def pad(seed: bytes) -> bytes:
    missing = CHALLENGE_LENGTH - len(seed)
    return seed + bytes([missing]) * missing


def answer(secret: bytes, challenge: bytes) -> bytes:
    """What a slot in variable-length mode answers: its last byte and all
    equal ones before it count as padding."""
    return hmac.new(secret, challenge.rstrip(challenge[-1:]), hashlib.sha1).digest()


def device_challenge(device_secret: bytes) -> bytes:
    extracted = hmac.new(bytes(32), device_secret, hashlib.sha256).digest()
    return pad(hmac.new(extracted, DEVICE_CONTEXT + b"\x01", hashlib.sha256).digest())


def case(name: str, secret: bytes, password: str | None, key_file: str | None,
         seed: bytes) -> dict:
    parts = b""
    if password is not None:
        parts += sha256(password.encode())
    if key_file is not None:
        parts += sha256(key_file.encode())
    challenge = pad(seed)
    response = answer(secret, challenge)
    device_response = answer(secret, device_challenge(DEVICE_SECRET))
    return {
        "name": name,
        "secret": secret.hex(),
        "password": password,
        "key_file": key_file,
        "seed": seed.hex(),
        "challenge": challenge.hex(),
        "response": response.hex(),
        "composite_key": sha256(parts + sha256(response)).hex(),
        "device_response": device_response.hex(),
        "identity_key": sha256(parts + sha256(device_response)).hex(),
    }


def main() -> None:
    vectors = {
        "generator": "tools/gen-hardware-key-vectors.py",
        "device_secret": DEVICE_SECRET.hex(),
        "device_challenge": device_challenge(DEVICE_SECRET).hex(),
        "cases": [case(*parameters) for parameters in CASES],
    }
    text = json.dumps(vectors, indent=2) + "\n"
    if sys.argv[1:] == ["--check"]:
        if VECTORS.read_text() != text:
            sys.exit(f"{VECTORS} is outdated; run {sys.argv[0]}")
    elif sys.argv[1:]:
        sys.exit(__doc__)
    else:
        VECTORS.write_text(text)


if __name__ == "__main__":
    main()
