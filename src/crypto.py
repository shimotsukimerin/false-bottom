from __future__ import annotations

import hmac
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

SALT_SIZE = 32
NONCE_SIZE = 12
KEY_SIZE = 32
GCM_TAG_SIZE = 16


@dataclass(frozen=True)
class KdfParams:
    """Argon2id cost parameters.

    Defaults align with OWASP recommendations for interactive login/unlock:
    64 MiB memory, 3 iterations, 4 lanes (~0.15-0.30s per derivation on modern CPUs).
    """

    iterations: int = 3
    memory_cost: int = 65536  # 64 MiB (in KiB)
    lanes: int = 4
    length: int = KEY_SIZE


DEFAULT_KDF_PARAMS = KdfParams()


def random_bytes(length: int) -> bytes:
    """Generate cryptographically secure random bytes."""
    if length < 0:
        raise ValueError("length must be non-negative")
    return os.urandom(length)


def derive_key(
    password: str | bytes,
    salt: bytes,
    params: KdfParams = DEFAULT_KDF_PARAMS,
) -> bytes:
    """Derive a 256-bit key from password and salt using Argon2id."""
    if len(salt) != SALT_SIZE:
        raise ValueError(f"salt must be {SALT_SIZE} bytes")
    pwd_bytes = password.encode("utf-8") if isinstance(password, str) else password
    kdf = Argon2id(
        salt=salt,
        length=params.length,
        iterations=params.iterations,
        lanes=params.lanes,
        memory_cost=params.memory_cost,
    )
    return kdf.derive(pwd_bytes)


def encrypt_aead(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt plaintext with AES-256-GCM; returns ciphertext || 16-byte tag."""
    if len(key) != KEY_SIZE:
        raise ValueError(f"key must be {KEY_SIZE} bytes")
    if len(nonce) != NONCE_SIZE:
        raise ValueError(f"nonce must be {NONCE_SIZE} bytes")
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt_aead(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes | None:
    """Decrypt AES-256-GCM ciphertext; returns None if authentication fails."""
    if len(key) != KEY_SIZE or len(nonce) != NONCE_SIZE or len(ciphertext) < GCM_TAG_SIZE:
        return None
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag:
        return None


def constant_time_equal(a: bytes, b: bytes) -> bool:
    """Constant-time byte comparison."""
    return hmac.compare_digest(a, b)


def write_random_stream(file_obj, total_bytes: int, chunk_size: int = 1024 * 1024) -> None:
    """Write total_bytes of CSPRNG noise to an open binary file object in chunks."""
    remaining = total_bytes
    while remaining > 0:
        n = min(chunk_size, remaining)
        file_obj.write(os.urandom(n))
        remaining -= n
