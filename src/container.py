from __future__ import annotations

import os
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from src.archive import pack_directory, unpack_archive
from src.crypto import (
    DEFAULT_KDF_PARAMS,
    GCM_TAG_SIZE,
    KEY_SIZE,
    NONCE_SIZE,
    SALT_SIZE,
    KdfParams,
    constant_time_equal,
    decrypt_aead,
    derive_key,
    encrypt_aead,
    random_bytes,
    write_random_stream,
)
from src.mp4_carrier import (
    build_free_box_header,
    copy_mp4_prefix,
    get_mp4_carrier_prefix_end,
    locate_vault_region,
)

HEADER_SIZE = 256
MAGIC = b"DVLT0001"
FORMAT_VERSION = 1

# Plaintext metadata inside encrypted header: 196 bytes (+ 16B GCM tag + 32B salt + 12B nonce = 256B)
_META_STRUCT = struct.Struct(">8sHHQQQ12s32s116s")
assert _META_STRUCT.size == HEADER_SIZE - SALT_SIZE - NONCE_SIZE - GCM_TAG_SIZE == 196

MIN_CONTAINER_SIZE = 64 * 1024  # 64 KiB minimum
DEFAULT_BUCKETS_MB = (16, 32, 64, 128, 256, 512, 1024, 2048, 4096)

SlotName = Literal["outer", "hidden"]


class VaultError(Exception):
    """Base error for vault operations."""


class AuthenticationError(VaultError):
    """Raised when the provided password matches neither volume (or file is invalid)."""


class InsufficientSpaceError(VaultError):
    """Raised when packed data exceeds available space in the fixed-size container."""

    def __init__(self, needed: int, available: int, message: str | None = None):
        self.needed = needed
        self.available = available
        if message is None:
            needed_mb = needed / (1024 * 1024)
            avail_mb = max(0, available) / (1024 * 1024)
            message = (
                f"Not enough space in vault container: need {needed_mb:.2f} MiB "
                f"({needed:,} bytes), available {avail_mb:.2f} MiB ({max(0, available):,} bytes). "
                f"Remove some files or run 'python vault.py resize' to enlarge the container."
            )
        super().__init__(message)


@dataclass(frozen=True)
class VolumeMetadata:
    version: int
    flags: int
    payload_offset: int
    payload_length: int
    safe_floor: int
    payload_nonce: bytes
    payload_key: bytes


@dataclass
class UnlockSession:
    """In-memory handle returned after unlocking a vault volume."""

    vault_path: Path
    region_start: int
    region_size: int
    is_mp4_polyglot: bool
    slot: SlotName
    password: str
    metadata: VolumeMetadata
    archive_bytes: bytes
    protect_hidden_floor: int | None = None  # Set only when outer unlock uses protect_password


def parse_size(size_str: str) -> int:
    """Parse human-readable size strings like '100M', '500MB', '2G', '64K', or raw bytes."""
    s = size_str.strip().upper()
    units = [
        ("GIB", 1024**3),
        ("GB", 1024**3),
        ("G", 1024**3),
        ("MIB", 1024**2),
        ("MB", 1024**2),
        ("M", 1024**2),
        ("KIB", 1024),
        ("KB", 1024),
        ("K", 1024),
        ("B", 1),
    ]
    for suffix, mult in units:
        if s.endswith(suffix):
            num = float(s[: -len(suffix)].strip())
            result = int(num * mult)
            if result <= 0:
                raise ValueError("Size must be positive")
            return result
    result = int(s)
    if result <= 0:
        raise ValueError("Size must be positive")
    return result


def choose_auto_size(outer_cipher_len: int, hidden_cipher_len: int = 0) -> int:
    """Pick a clean, plausible fixed bucket size with generous slack space."""
    min_needed = (2 * HEADER_SIZE) + outer_cipher_len + hidden_cipher_len
    # Add at least 2x headroom or +8 MiB so edits fit naturally without looking packed tight
    target = max(int(min_needed * 2), min_needed + (8 * 1024 * 1024))
    for mb in DEFAULT_BUCKETS_MB:
        candidate = mb * 1024 * 1024
        if candidate >= target:
            return candidate
    # Round up to next 1 GiB multiple for very large vaults
    gib = 1024**3
    return ((target + gib - 1) // gib) * gib


def _payload_aad(payload_offset: int, payload_length: int) -> bytes:
    return struct.pack(">8sQQ", MAGIC, payload_offset, payload_length)


def _encode_header(
    password: str,
    meta: VolumeMetadata,
    kdf_params: KdfParams = DEFAULT_KDF_PARAMS,
) -> bytes:
    salt = random_bytes(SALT_SIZE)
    hdr_nonce = random_bytes(NONCE_SIZE)
    kek = derive_key(password, salt, kdf_params)

    plaintext = _META_STRUCT.pack(
        MAGIC,
        meta.version,
        meta.flags,
        meta.payload_offset,
        meta.payload_length,
        meta.safe_floor,
        meta.payload_nonce,
        meta.payload_key,
        random_bytes(116),
    )
    aad = salt + hdr_nonce
    enc = encrypt_aead(kek, hdr_nonce, plaintext, aad=aad)
    header = salt + hdr_nonce + enc
    assert len(header) == HEADER_SIZE
    return header


def _try_decode_header(
    header_bytes: bytes,
    password: str,
    kdf_params: KdfParams = DEFAULT_KDF_PARAMS,
) -> VolumeMetadata | None:
    if len(header_bytes) != HEADER_SIZE:
        return None
    salt = header_bytes[:SALT_SIZE]
    hdr_nonce = header_bytes[SALT_SIZE : SALT_SIZE + NONCE_SIZE]
    enc = header_bytes[SALT_SIZE + NONCE_SIZE :]

    kek = derive_key(password, salt, kdf_params)
    plaintext = decrypt_aead(kek, hdr_nonce, enc, aad=salt + hdr_nonce)
    if plaintext is None or len(plaintext) != _META_STRUCT.size:
        return None

    (
        magic,
        version,
        flags,
        payload_offset,
        payload_length,
        safe_floor,
        payload_nonce,
        payload_key,
        _padding,
    ) = _META_STRUCT.unpack(plaintext)

    if not constant_time_equal(magic, MAGIC) or version != FORMAT_VERSION:
        return None

    return VolumeMetadata(
        version=version,
        flags=flags,
        payload_offset=payload_offset,
        payload_length=payload_length,
        safe_floor=safe_floor,
        payload_nonce=payload_nonce,
        payload_key=payload_key,
    )


def _encrypt_payload(
    archive_bytes: bytes, payload_offset: int
) -> tuple[bytes, bytes, bytes]:
    """Return (ciphertext, payload_nonce, payload_key) with AAD bound to offset & length."""
    payload_key = random_bytes(KEY_SIZE)
    payload_nonce = random_bytes(NONCE_SIZE)
    expected_len = len(archive_bytes) + GCM_TAG_SIZE
    aad = _payload_aad(payload_offset, expected_len)
    ciphertext = encrypt_aead(payload_key, payload_nonce, archive_bytes, aad=aad)
    assert len(ciphertext) == expected_len
    return ciphertext, payload_nonce, payload_key


def _write_vault_region(
    file_obj,
    region_start: int,
    vault_size: int,
    decoy_archive: bytes,
    decoy_password: str,
    real_archive: bytes | None,
    real_password: str | None,
    kdf_params: KdfParams = DEFAULT_KDF_PARAMS,
) -> None:
    """Write a complete fixed-size vault region at region_start."""
    if vault_size < MIN_CONTAINER_SIZE:
        raise ValueError(f"Vault size must be at least {MIN_CONTAINER_SIZE} bytes")

    outer_cipher_len = len(decoy_archive) + GCM_TAG_SIZE
    hidden_cipher_len = (len(real_archive) + GCM_TAG_SIZE) if real_archive is not None else 0
    total_needed = (2 * HEADER_SIZE) + outer_cipher_len + hidden_cipher_len

    if total_needed > vault_size:
        raise InsufficientSpaceError(
            needed=total_needed,
            available=vault_size,
            message=(
                f"Specified vault size ({vault_size:,} bytes) is too small to fit "
                f"encrypted data ({total_needed:,} bytes required)."
            ),
        )

    # 1. Fill entire vault region with CSPRNG noise
    file_obj.seek(region_start)
    write_random_stream(file_obj, vault_size)

    # 2. Encrypt & write Outer (Decoy) volume at the start of the region
    outer_offset = HEADER_SIZE
    outer_ct, outer_nonce, outer_key = _encrypt_payload(decoy_archive, outer_offset)
    outer_meta = VolumeMetadata(
        version=FORMAT_VERSION,
        flags=0,
        payload_offset=outer_offset,
        payload_length=len(outer_ct),
        safe_floor=0,  # Never store any hint about hidden volume in Outer Header
        payload_nonce=outer_nonce,
        payload_key=outer_key,
    )
    outer_header = _encode_header(decoy_password, outer_meta, kdf_params=kdf_params)

    file_obj.seek(region_start)
    file_obj.write(outer_header)
    file_obj.seek(region_start + outer_offset)
    file_obj.write(outer_ct)

    # 3. Optionally encrypt & write Hidden (Real) volume at the end of the region
    if real_archive is not None:
        if not real_password:
            raise VaultError("Real password is required when packing a hidden volume.")
        if real_password == decoy_password:
            raise VaultError("Decoy password and Real password must be different.")

        hidden_offset = vault_size - HEADER_SIZE - hidden_cipher_len
        hidden_ct, hidden_nonce, hidden_key = _encrypt_payload(real_archive, hidden_offset)
        # Store where Outer ends so future Hidden saves cannot clobber Outer
        safe_floor = HEADER_SIZE + len(outer_ct)
        hidden_meta = VolumeMetadata(
            version=FORMAT_VERSION,
            flags=0,
            payload_offset=hidden_offset,
            payload_length=len(hidden_ct),
            safe_floor=safe_floor,
            payload_nonce=hidden_nonce,
            payload_key=hidden_key,
        )
        hidden_header = _encode_header(real_password, hidden_meta, kdf_params=kdf_params)

        file_obj.seek(region_start + hidden_offset)
        file_obj.write(hidden_ct)
        file_obj.seek(region_start + vault_size - HEADER_SIZE)
        file_obj.write(hidden_header)

    file_obj.flush()
    os.fsync(file_obj.fileno())


def create_vault(
    decoy_dir: Path,
    decoy_password: str,
    output_path: Path,
    real_dir: Path | None = None,
    real_password: str | None = None,
    vault_size: int | None = None,
    carrier_mp4: Path | None = None,
    kdf_params: KdfParams = DEFAULT_KDF_PARAMS,
) -> dict:
    """Create a new fixed-size .vault or MP4 polyglot container."""
    if not decoy_password:
        raise VaultError("Decoy password cannot be empty.")
    if real_dir is not None:
        if not real_password:
            raise VaultError("Real password is required when --real is specified.")
        if real_password == decoy_password:
            raise VaultError("Decoy password and Real password must be different.")

    decoy_archive = pack_directory(decoy_dir)
    real_archive = pack_directory(real_dir) if real_dir is not None else None

    outer_cipher_len = len(decoy_archive) + GCM_TAG_SIZE
    hidden_cipher_len = (len(real_archive) + GCM_TAG_SIZE) if real_archive is not None else 0

    if vault_size is None:
        vault_size = choose_auto_size(outer_cipher_len, hidden_cipher_len)

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Atomic creation via temporary file in the same directory
    tmp_fd, tmp_name = tempfile.mkstemp(
        prefix=".fb_tmp_", dir=str(output_path.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(tmp_fd, "w+b") as f:
            if carrier_mp4 is not None:
                carrier_mp4 = Path(carrier_mp4)
                copy_mp4_prefix(carrier_mp4, f)
                f.write(build_free_box_header(vault_size))
                region_start = f.tell()
            else:
                region_start = 0

            _write_vault_region(
                file_obj=f,
                region_start=region_start,
                vault_size=vault_size,
                decoy_archive=decoy_archive,
                decoy_password=decoy_password,
                real_archive=real_archive,
                real_password=real_password,
                kdf_params=kdf_params,
            )

        os.replace(tmp_path, output_path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return {
        "output_path": output_path,
        "vault_size": vault_size,
        "total_file_size": output_path.stat().st_size,
        "is_mp4_polyglot": carrier_mp4 is not None,
        "decoy_compressed_bytes": len(decoy_archive),
        "real_compressed_bytes": len(real_archive) if real_archive is not None else 0,
    }


def unlock_vault(
    vault_path: Path,
    password: str,
    protect_password: str | None = None,
    kdf_params: KdfParams = DEFAULT_KDF_PARAMS,
) -> UnlockSession:
    """Unlock a .vault or MP4 polyglot file.

    Timing-attack mitigation:
    Unconditionally derives Argon2id keys for BOTH Outer and Hidden header slots
    so that Outer unlock, Hidden unlock, and wrong-password failures take the
    same wall-clock time.
    """
    vault_path = Path(vault_path)
    if not vault_path.is_file():
        raise FileNotFoundError(f"Vault file not found: {vault_path}")

    region_start, region_size, is_mp4 = locate_vault_region(vault_path, MIN_CONTAINER_SIZE)
    if region_size < MIN_CONTAINER_SIZE:
        raise AuthenticationError("Invalid vault file or wrong password.")

    with vault_path.open("rb") as f:
        f.seek(region_start)
        outer_hdr_bytes = f.read(HEADER_SIZE)
        f.seek(region_start + region_size - HEADER_SIZE)
        hidden_hdr_bytes = f.read(HEADER_SIZE)

        # Always run both KDF derivations unconditionally (constant-time slot probing)
        outer_meta = _try_decode_header(outer_hdr_bytes, password, kdf_params=kdf_params)
        hidden_meta = _try_decode_header(hidden_hdr_bytes, password, kdf_params=kdf_params)

        slot: SlotName | None = None
        meta: VolumeMetadata | None = None
        if outer_meta is not None:
            slot = "outer"
            meta = outer_meta
        elif hidden_meta is not None:
            slot = "hidden"
            meta = hidden_meta

        if slot is None or meta is None:
            raise AuthenticationError("Invalid vault file or wrong password.")

        # Validate payload bounds strictly inside the vault region
        if (
            meta.payload_offset < HEADER_SIZE
            or meta.payload_length < GCM_TAG_SIZE
            or meta.payload_offset + meta.payload_length > region_size - HEADER_SIZE
        ):
            raise AuthenticationError("Vault payload metadata is corrupted.")

        f.seek(region_start + meta.payload_offset)
        ciphertext = f.read(meta.payload_length)

        aad = _payload_aad(meta.payload_offset, meta.payload_length)
        archive_bytes = decrypt_aead(meta.payload_key, meta.payload_nonce, ciphertext, aad=aad)
        if archive_bytes is None:
            raise AuthenticationError("Vault payload failed integrity verification.")

        # Optional Hidden Volume Protection when unlocking Outer volume
        protect_floor: int | None = None
        if slot == "outer" and protect_password:
            prot_meta = _try_decode_header(hidden_hdr_bytes, protect_password, kdf_params=kdf_params)
            if prot_meta is None:
                raise AuthenticationError("Hidden volume protection password is incorrect.")
            protect_floor = prot_meta.payload_offset

    return UnlockSession(
        vault_path=vault_path,
        region_start=region_start,
        region_size=region_size,
        is_mp4_polyglot=is_mp4,
        slot=slot,
        password=password,
        metadata=meta,
        archive_bytes=archive_bytes,
        protect_hidden_floor=protect_floor,
    )


def save_volume_from_directory(
    session: UnlockSession,
    workspace_dir: Path,
    preserve_hidden_mtime: bool = True,
    kdf_params: KdfParams = DEFAULT_KDF_PARAMS,
) -> int:
    """Re-pack workspace_dir and save it back into the unlocked slot in-place.

    - Checks capacity BEFORE touching the vault file.
    - Generates fresh salt, nonces, and payload DEK on every save.
    - Overwrites shrunk slack space with fresh CSPRNG noise.
    - Optionally preserves file mtime when saving Hidden Volume (anti-forensics).
    Returns the new compressed archive size in bytes.
    """
    new_archive = pack_directory(workspace_dir)
    new_cipher_len = len(new_archive) + GCM_TAG_SIZE

    old_meta = session.metadata
    region_start = session.region_start
    region_size = session.region_size

    if session.slot == "outer":
        new_offset = HEADER_SIZE
        max_end = (
            session.protect_hidden_floor
            if session.protect_hidden_floor is not None
            else (region_size - HEADER_SIZE)
        )
        available = max_end - HEADER_SIZE - GCM_TAG_SIZE
        if new_offset + new_cipher_len > max_end:
            raise InsufficientSpaceError(needed=len(new_archive), available=available)

        new_ct, new_nonce, new_key = _encrypt_payload(new_archive, new_offset)
        new_meta = VolumeMetadata(
            version=FORMAT_VERSION,
            flags=0,
            payload_offset=new_offset,
            payload_length=len(new_ct),
            safe_floor=0,
            payload_nonce=new_nonce,
            payload_key=new_key,
        )
        new_header = _encode_header(session.password, new_meta, kdf_params=kdf_params)

        with session.vault_path.open("r+b") as f:
            f.seek(region_start + new_offset)
            f.write(new_ct)
            # Randomize freed slack bytes if payload shrank
            if len(new_ct) < old_meta.payload_length:
                freed = old_meta.payload_length - len(new_ct)
                f.seek(region_start + new_offset + len(new_ct))
                write_random_stream(f, freed)
            # Commit new header last
            f.seek(region_start)
            f.write(new_header)
            f.flush()
            os.fsync(f.fileno())

        session.metadata = new_meta
        session.archive_bytes = new_archive
        return len(new_archive)

    # Hidden slot: grows backward from region_size - HEADER_SIZE
    new_offset = region_size - HEADER_SIZE - new_cipher_len
    floor = max(HEADER_SIZE, old_meta.safe_floor)
    available = (region_size - HEADER_SIZE - floor) - GCM_TAG_SIZE
    if new_offset < floor:
        raise InsufficientSpaceError(needed=len(new_archive), available=available)

    orig_stat = session.vault_path.stat()
    new_ct, new_nonce, new_key = _encrypt_payload(new_archive, new_offset)
    new_meta = VolumeMetadata(
        version=FORMAT_VERSION,
        flags=0,
        payload_offset=new_offset,
        payload_length=len(new_ct),
        safe_floor=old_meta.safe_floor,
        payload_nonce=new_nonce,
        payload_key=new_key,
    )
    new_header = _encode_header(session.password, new_meta, kdf_params=kdf_params)

    with session.vault_path.open("r+b") as f:
        f.seek(region_start + new_offset)
        f.write(new_ct)
        # Randomize freed slack bytes if payload shrank
        if new_offset > old_meta.payload_offset:
            freed = new_offset - old_meta.payload_offset
            f.seek(region_start + old_meta.payload_offset)
            write_random_stream(f, freed)
        # Commit new header last
        f.seek(region_start + region_size - HEADER_SIZE)
        f.write(new_header)
        f.flush()
        os.fsync(f.fileno())

    if preserve_hidden_mtime:
        try:
            os.utime(session.vault_path, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))
        except OSError:
            pass

    session.metadata = new_meta
    session.archive_bytes = new_archive
    return len(new_archive)


def resize_vault(
    vault_path: Path,
    new_vault_size: int,
    decoy_password: str,
    real_password: str | None = None,
    kdf_params: KdfParams = DEFAULT_KDF_PARAMS,
) -> dict:
    """Safely resize a fixed-size .vault or MP4 polyglot container.

    Unlocks Decoy (and optionally Real), writes a fresh container at new_vault_size
    (preserving any MP4 carrier video prefix), and atomically replaces the file.
    """
    vault_path = Path(vault_path)
    decoy_session = unlock_vault(vault_path, decoy_password, kdf_params=kdf_params)
    if decoy_session.slot != "outer":
        raise VaultError("First password must be the Decoy (outer) password.")

    real_archive: bytes | None = None
    if real_password:
        real_session = unlock_vault(vault_path, real_password, kdf_params=kdf_params)
        if real_session.slot != "hidden":
            raise VaultError("Second password does not match a Hidden (real) volume.")
        real_archive = real_session.archive_bytes

    tmp_fd, tmp_name = tempfile.mkstemp(
        prefix=".fb_resize_", dir=str(vault_path.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(tmp_fd, "w+b") as f:
            if decoy_session.is_mp4_polyglot:
                prefix_end = get_mp4_carrier_prefix_end(vault_path, MIN_CONTAINER_SIZE)
                copy_mp4_prefix(vault_path, f, prefix_end=prefix_end)
                f.write(build_free_box_header(new_vault_size))
                region_start = f.tell()
            else:
                region_start = 0

            _write_vault_region(
                file_obj=f,
                region_start=region_start,
                vault_size=new_vault_size,
                decoy_archive=decoy_session.archive_bytes,
                decoy_password=decoy_password,
                real_archive=real_archive,
                real_password=real_password,
                kdf_params=kdf_params,
            )

        os.replace(tmp_path, vault_path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return {
        "vault_path": vault_path,
        "new_vault_size": new_vault_size,
        "total_file_size": vault_path.stat().st_size,
        "migrated_hidden": real_archive is not None,
        "is_mp4_polyglot": decoy_session.is_mp4_polyglot,
    }


def extract_session_to_dir(session: UnlockSession, target_dir: Path) -> None:
    """Extract an unlocked session's decrypted archive into target_dir."""
    unpack_archive(session.archive_bytes, target_dir)
