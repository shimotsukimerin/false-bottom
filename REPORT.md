# Security Architecture & Threat Model

This document specifies the binary container format, cryptographic design, security guarantees, and known operational limitations of **FalseBottom**.

---

## 1. Cryptographic Primitives

* **Key Derivation Function (KDF):** `Argon2id` via OpenSSL 3.2+ (`cryptography.hazmat.primitives.kdf.argon2.Argon2id`)
  * `memory_cost = 65536 KiB` (64 MiB), `iterations = 3`, `lanes = 4`, `length = 32 bytes`
  * Unique 32-byte CSPRNG salt per header, regenerated on every save.
* **Authenticated Encryption (AEAD):** `AES-256-GCM`
  * 256-bit key, 96-bit CSPRNG nonce, 128-bit authentication tag.
  * Every save generates a fresh `salt`, `header_nonce`, `payload_nonce`, and random 256-bit `payload_key` (DEK), eliminating AES-GCM nonce reuse across edits.
* **Associated Data (AAD) Binding:**
  * Header AAD: `salt (32B) || header_nonce (12B)`
  * Payload AAD: `MAGIC (8B) || payload_offset (8B BE) || payload_length (8B BE)`

---

## 2. Binary Container Format (Version 1)

A vault region of fixed size `S` bytes (either the full `.vault` file or the payload of a trailing ISO BMFF `free` box inside an `.mp4`) is initialized completely with CSPRNG bytes (`os.urandom`):

```text
Offset 0                                                                      Offset S
┌──────────────┬────────────────────┬─────────────────────────┬────────────────────┬──────────────┐
│ Outer Header │   Outer Payload    │   CSPRNG Random Slack   │   Hidden Payload   │ Hidden Header│
│  (256 bytes) │ (Decoy / Normal)   │  (Indistinguishable)    │  (Real, optional)  │  (256 bytes) │
└──────────────┴────────────────────┴─────────────────────────┴────────────────────┴──────────────┘
```

### Header Layout (`256 bytes`, identical for Outer and Hidden)

| Field | Size | Cleartext / Encrypted | Description |
| :--- | :---: | :--- | :--- |
| `salt` | 32 B | Random (public) | Argon2id salt (looks like uniform noise) |
| `hdr_nonce` | 12 B | Random (public) | AES-256-GCM nonce for header metadata |
| `ciphertext + tag` | 212 B | Encrypted (196 B PT + 16 B tag) | Authenticated header metadata |

### Decrypted Header Metadata (`196 bytes`, big-endian)

| Field | Size | Notes |
| :--- | :---: | :--- |
| `magic` | 8 B | `b"DVLT0001"` (verified in constant time *after* GCM decryption) |
| `version` | 2 B | Format version (`1`) |
| `flags` | 2 B | Reserved (`0`) |
| `payload_offset` | 8 B | Byte offset relative to vault region start |
| `payload_length` | 8 B | Length of encrypted payload (ciphertext + 16 B GCM tag) |
| `safe_floor` | 8 B | `0` in Outer Header (zero leak); Outer end boundary in Hidden Header |
| `payload_nonce` | 12 B | AES-256-GCM nonce for payload |
| `payload_key` | 32 B | Random 256-bit DEK for payload |
| `padding` | 116 B | Random padding bytes |

---

## 3. Plausible Deniability Properties

1. **Zero External Signatures:** Raw `.vault` files contain no cleartext header, version string, or magic bytes. Shannon entropy measures `~7.998–7.999 / 8.000 bits/byte` for both 1-volume and 2-volume containers.
2. **Outer Isolation:** The Outer (Decoy) Header stores `safe_floor = 0` and contains zero bytes referencing whether a Hidden Volume exists.
3. **Constant-Time Slot Probing:** `unlock_vault()` unconditionally executes Argon2id on **both** offset `0` (Outer) and offset `S - 256` (Hidden) before returning. An observer timing the unlock cannot distinguish Decoy vs. Real vs. invalid passwords.
4. **Neutral UI:** After unlocking, the CLI presents identical messages and controls without labeling the active volume as "Decoy" or "Real".
5. **Slack Randomization:** When an edited volume shrinks, the freed byte range is overwritten with fresh `os.urandom` noise so previous ciphertext lengths cannot be inferred.
6. **Hidden `mtime` Preservation:** Saving the Hidden Volume preserves the container file's original `atime`/`mtime` by default so modification timestamps do not contradict files inside the Decoy Volume.
7. **Archive Sanitization:** In-memory `tar.gz` creation strips host `uid`/`gid`/`uname`/`gname` and ignores symlinks; extraction strictly blocks Zip-Slip path traversal, absolute paths, and special files.

---

## 4. Threat Model & Known Limitations

### What FalseBottom Protects Against
* Offline brute-force attacks against captured `.vault` / `.mp4` files (mitigated by Argon2id).
* File tampering or bit-flipping attacks (detected by AES-256-GCM + AAD).
* Statistical / hex inspection attempting to prove a Hidden Volume exists inside a Decoy container.
* Coerced disclosure (*rubber-hose cryptanalysis*), where surrendering the Decoy password reveals a realistic, working folder.
* Casual discovery in MP4 Polyglot mode (double-clicking plays a valid decoy video).

### Known Limitations (Honest Trade-Offs of Userspace Temp-Folder Design)
Because FalseBottom intentionally avoids kernel drivers (such as WinFsp or FUSE) for portability and zero-install Python usage, it has the following inherent OS-level limitations:

1. **Plaintext on Disk While Unlocked:** While a session is open in Windows Explorer, decrypted files live in a temporary directory.
   * **SSD Wear-Leveling:** Best-effort overwriting (`secure_wipe_file`) defeats naive undelete tools on HDDs, but cannot guarantee physical flash cell erasure on modern SSDs.
   * **Sudden Power Loss / `SIGKILL`:** If the process is killed abruptly before clicking Lock, temporary files remain on disk until manually removed.
2. **OS Side-Channel Artifacts:** Opening files via native Windows apps (Word, Photos, PDF viewers) can leave entries in Windows *Recent Files*, *Jump Lists*, *Thumbnail Cache*, *Search Index*, or swap/pagefile (`pagefile.sys`).
3. **MP4 Size Anomaly:** In MP4 Polyglot mode, a 5 MB Rickroll carrying a 500 MB `free` box looks unusually large to a forensic analyst. Layer 2 (the Decoy Volume) provides the plausible explanation for the extra size, though pairing the vault with an appropriately sized carrier video further reduces suspicion.
4. **Decoy Overwrite Risk (Without Protection Key):** By mathematical necessity of Plausible Deniability, unlocking Decoy alone does not know where the Hidden Volume begins. Adding large files to Decoy without enabling **Write Protection** (`--protect`) can overwrite the Hidden Volume. Use `--protect` when editing Decoy privately, or use `vault.py resize` when more capacity is needed.

### Future Hardening Path
Because `src/workspace.py` is cleanly decoupled from `src/crypto.py` and `src/container.py`, a future v2 can swap the temporary-folder backend for an **in-memory WebDAV server** or **WinFsp/FUSE virtual filesystem** without changing the `.vault` / MP4 binary format.
