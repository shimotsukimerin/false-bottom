from __future__ import annotations

import io
import os
import posixpath
import tarfile
from pathlib import Path


class ArchiveSecurityError(Exception):
    """Raised when an archive contains unsafe paths or unsupported special files."""


def pack_directory(source_dir: Path, compress_level: int = 6) -> bytes:
    """Pack a directory tree into an in-memory gzip-compressed tar archive.

    Security & privacy measures:
    - Never touches disk (pure io.BytesIO).
    - Strips host uid/gid/uname/gname to prevent leaking OS username.
    - Skips symlinks and special device files to avoid leaking external host files.
    - Preserves empty subdirectories and file modification timestamps.
    """
    source_dir = Path(source_dir).resolve()
    if not source_dir.is_dir():
        raise FileNotFoundError(f"Source directory does not exist: {source_dir}")

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=compress_level) as tf:
        for root, dirs, files in os.walk(source_dir, followlinks=False):
            dirs.sort()
            files.sort()
            root_path = Path(root)
            rel_root = root_path.relative_to(source_dir)

            # Record subdirectories (ensures empty folders are preserved)
            for dname in dirs:
                dpath = root_path / dname
                if dpath.is_symlink():
                    continue
                arcname = (rel_root / dname).as_posix()
                info = tarfile.TarInfo(name=arcname)
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                info.mtime = int(dpath.stat().st_mtime)
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                tf.addfile(info)

            # Record regular files
            for fname in files:
                fpath = root_path / fname
                if fpath.is_symlink() or not fpath.is_file():
                    continue
                arcname = (rel_root / fname).as_posix()
                st = fpath.stat()
                info = tarfile.TarInfo(name=arcname)
                info.type = tarfile.REGTYPE
                info.size = st.st_size
                info.mode = 0o644
                info.mtime = int(st.st_mtime)
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                with fpath.open("rb") as fsrc:
                    tf.addfile(info, fsrc)

    return buf.getvalue()


def _validate_member_path(member_name: str, target_root: Path) -> Path:
    """Validate an archive entry path against Zip-Slip / path traversal."""
    if not member_name or member_name in (".", "./"):
        raise ArchiveSecurityError("Invalid empty archive member path")

    normalized = member_name.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("~"):
        raise ArchiveSecurityError(f"Absolute path rejected: {member_name}")
    if ":" in normalized.split("/")[0]:
        raise ArchiveSecurityError(f"Drive-prefixed path rejected: {member_name}")

    clean = posixpath.normpath(normalized)
    if clean == ".." or clean.startswith("../") or "/../" in clean:
        raise ArchiveSecurityError(f"Path traversal rejected: {member_name}")

    dest = (target_root / clean).resolve()
    try:
        dest.relative_to(target_root)
    except ValueError as exc:
        raise ArchiveSecurityError(f"Target escapes extraction root: {member_name}") from exc

    return dest


def unpack_archive(archive_bytes: bytes, target_dir: Path) -> None:
    """Safely extract an in-memory tar.gz archive into target_dir.

    Strictly rejects symlinks, hardlinks, device nodes, and path traversal.
    """
    target_root = Path(target_dir).resolve()
    target_root.mkdir(parents=True, exist_ok=True)

    buf = io.BytesIO(archive_bytes)
    with tarfile.open(fileobj=buf, mode="r:gz") as tf:
        for member in tf.getmembers():
            if not (member.isfile() or member.isdir()):
                raise ArchiveSecurityError(
                    f"Unsupported non-file/non-dir entry rejected: {member.name}"
                )

            dest = _validate_member_path(member.name, target_root)

            if member.isdir():
                dest.mkdir(parents=True, exist_ok=True)
            else:
                dest.parent.mkdir(parents=True, exist_ok=True)
                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                with extracted, dest.open("wb") as fdst:
                    while True:
                        chunk = extracted.read(1024 * 1024)
                        if not chunk:
                            break
                        fdst.write(chunk)
                if member.mtime:
                    try:
                        os.utime(dest, (member.mtime, member.mtime))
                    except OSError:
                        pass
