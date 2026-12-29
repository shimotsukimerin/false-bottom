from __future__ import annotations

import ctypes
import hashlib
import os
import re
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path


class VaultAlreadyOpenError(Exception):
    """Raised when another active FalseBottom process already holds a lock on the vault."""


def _is_pid_alive(pid: int) -> bool:
    """Check whether a process ID is currently running (Windows & POSIX)."""
    if pid <= 0:
        return False
    if os.name == "nt":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong()
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return exit_code.value == STILL_ACTIVE
            return False
        finally:
            kernel32.CloseHandle(handle)
    else:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False


class VaultLock:
    """Per-vault advisory PID lock preventing concurrent opens of the same vault file."""

    def __init__(self, vault_path: Path):
        self.vault_path = Path(vault_path).resolve()
        lock_dir = Path(tempfile.gettempdir()) / "false_bottom_locks"
        lock_dir.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256(str(self.vault_path).lower().encode("utf-8")).hexdigest()[:24]
        self.lock_file = lock_dir / f"{digest}.lock"
        self._acquired = False

    def acquire(self) -> None:
        if self.lock_file.exists():
            try:
                existing_pid = int(self.lock_file.read_text(encoding="utf-8").strip())
                if existing_pid != os.getpid() and _is_pid_alive(existing_pid):
                    raise VaultAlreadyOpenError(
                        f"Vault is already open in another session (PID {existing_pid}). "
                        f"Close or lock that session first."
                    )
            except ValueError:
                pass
            # Stale lock file from a crashed process; remove it
            try:
                self.lock_file.unlink(missing_ok=True)
            except OSError:
                pass

        self.lock_file.write_text(str(os.getpid()), encoding="utf-8")
        self._acquired = True

    def release(self) -> None:
        if self._acquired:
            try:
                self.lock_file.unlink(missing_ok=True)
            except OSError:
                pass
            self._acquired = False

    def __enter__(self) -> VaultLock:
        self.acquire()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.release()


def create_workspace_dir(vault_path: Path) -> Path:
    """Create a neutrally named temporary workspace directory."""
    stem = re.sub(r"[^A-Za-z0-9._-]", "_", Path(vault_path).stem)[:24] or "folder"
    suffix = secrets.token_hex(4)
    base = Path(tempfile.gettempdir())
    workspace = base / f"{stem}_{suffix}"
    workspace.mkdir(parents=True, exist_ok=False)
    return workspace


def open_in_explorer(folder_path: Path) -> None:
    """Open folder_path in the OS native file explorer."""
    folder_path = Path(folder_path).resolve()
    if os.name == "nt":
        os.startfile(str(folder_path))  # type: ignore[attr-defined]
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(folder_path)])
    else:
        subprocess.Popen(["xdg-open", str(folder_path)])


def compute_dir_fingerprint(root_dir: Path) -> str:
    """Compute a deterministic SHA-256 fingerprint of all files & dirs inside root_dir."""
    root_dir = Path(root_dir).resolve()
    h = hashlib.sha256()
    for current, dirs, files in os.walk(root_dir, followlinks=False):
        dirs.sort()
        files.sort()
        rel_cur = Path(current).relative_to(root_dir).as_posix()
        h.update(f"D:{rel_cur}\n".encode("utf-8"))
        for fname in files:
            fpath = Path(current) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel = fpath.relative_to(root_dir).as_posix()
            st = fpath.stat()
            h.update(f"F:{rel}:{st.st_size}\n".encode("utf-8"))
            with fpath.open("rb") as f:
                while True:
                    chunk = f.read(1024 * 1024)
                    if not chunk:
                        break
                    h.update(chunk)
    return h.hexdigest()


def secure_wipe_file(file_path: Path, chunk_size: int = 1024 * 1024) -> None:
    """Best-effort secure deletion: overwrite with CSPRNG noise, rename, then unlink.

    Note: On SSDs with wear-leveling, physical flash block erasure cannot be
    guaranteed from userspace; this protects against naive undelete tools.
    """
    file_path = Path(file_path)
    if file_path.is_symlink():
        file_path.unlink(missing_ok=True)
        return
    if not file_path.exists():
        return

    # Clear read-only attribute on Windows if set
    try:
        os.chmod(file_path, 0o666)
    except OSError:
        pass

    size = file_path.stat().st_size
    with file_path.open("r+b") as f:
        remaining = size
        while remaining > 0:
            n = min(chunk_size, remaining)
            f.write(os.urandom(n))
            remaining -= n
        f.flush()
        os.fsync(f.fileno())

    # Rename to random name to scrub directory entry filename before unlinking
    obfuscated = file_path.with_name(f".{secrets.token_hex(12)}.tmp")
    try:
        file_path.rename(obfuscated)
        obfuscated.unlink()
    except OSError:
        file_path.unlink(missing_ok=True)


def secure_wipe_directory(target_dir: Path) -> list[Path]:
    """Recursively overwrite and delete target_dir.

    Returns a list of locked paths that could not be removed (e.g. still open
    in another Windows application). An empty list means complete cleanup.
    """
    target_dir = Path(target_dir)
    if not target_dir.exists():
        return []

    locked: list[Path] = []

    # Walk bottom-up so files and child directories are removed before parents
    for current, dirs, files in os.walk(target_dir, topdown=False, followlinks=False):
        cur_path = Path(current)
        for fname in files:
            fpath = cur_path / fname
            try:
                secure_wipe_file(fpath)
            except (PermissionError, OSError):
                locked.append(fpath)

        for dname in dirs:
            dpath = cur_path / dname
            try:
                if dpath.is_symlink():
                    dpath.unlink()
                else:
                    dpath.rmdir()
            except (PermissionError, OSError):
                if dpath.exists():
                    locked.append(dpath)

    if not locked:
        try:
            target_dir.rmdir()
        except (PermissionError, OSError):
            if target_dir.exists():
                locked.append(target_dir)

    return locked
