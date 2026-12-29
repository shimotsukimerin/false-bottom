from __future__ import annotations

import argparse
import getpass
import math
import sys
from collections import Counter
from pathlib import Path

from src.container import (
    MIN_CONTAINER_SIZE,
    AuthenticationError,
    InsufficientSpaceError,
    VaultError,
    create_vault,
    extract_session_to_dir,
    parse_size,
    resize_vault,
    save_volume_from_directory,
    unlock_vault,
)
from src.mp4_carrier import locate_vault_region, parse_top_level_boxes
from src.workspace import (
    VaultAlreadyOpenError,
    VaultLock,
    compute_dir_fingerprint,
    create_workspace_dir,
    open_in_explorer,
    secure_wipe_directory,
)


def _prompt_new_password(label: str) -> str:
    while True:
        p1 = getpass.getpass(f"Enter {label} password: ")
        if not p1:
            print("Password cannot be empty. Try again.")
            continue
        p2 = getpass.getpass(f"Confirm {label} password: ")
        if p1 != p2:
            print("Passwords do not match. Try again.")
            continue
        return p1


def _fmt_size(num_bytes: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if abs(num_bytes) < 1024 or unit == "GiB":
            return f"{num_bytes:.2f} {unit}" if unit != "B" else f"{num_bytes} B"
        num_bytes /= 1024  # type: ignore[assignment]
    return f"{num_bytes} B"


def cmd_pack(args: argparse.Namespace) -> int:
    decoy_dir = Path(args.decoy)
    real_dir = Path(args.real) if args.real else None
    out_path = Path(args.out)
    carrier = Path(args.carrier) if args.carrier else None

    if not decoy_dir.is_dir():
        print(f"[ERROR] Decoy directory not found: {decoy_dir}", file=sys.stderr)
        return 1
    if real_dir is not None and not real_dir.is_dir():
        print(f"[ERROR] Real directory not found: {real_dir}", file=sys.stderr)
        return 1
    if carrier is not None and not carrier.is_file():
        print(f"[ERROR] Carrier MP4 file not found: {carrier}", file=sys.stderr)
        return 1

    vault_size = parse_size(args.size) if args.size else None

    decoy_pass = args.decoy_pass or _prompt_new_password("DECOY (outer)")
    real_pass: str | None = None
    if real_dir is not None:
        real_pass = args.real_pass or _prompt_new_password("REAL (hidden)")
        if real_pass == decoy_pass:
            print("[ERROR] Decoy and Real passwords MUST be different.", file=sys.stderr)
            return 1

    print("Packing and encrypting vault (Argon2id + AES-256-GCM)...")
    try:
        info = create_vault(
            decoy_dir=decoy_dir,
            decoy_password=decoy_pass,
            output_path=out_path,
            real_dir=real_dir,
            real_password=real_pass,
            vault_size=vault_size,
            carrier_mp4=carrier,
        )
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    mode_str = "MP4 Polyglot (playable video + hidden vault)" if info["is_mp4_polyglot"] else "Raw .vault container"
    print("\nVault created successfully!")
    print(f"  Output          : {info['output_path'].resolve()}")
    print(f"  Mode            : {mode_str}")
    print(f"  Vault capacity  : {_fmt_size(info['vault_size'])}")
    print(f"  Total file size : {_fmt_size(info['total_file_size'])}")
    print(f"  Decoy payload   : {_fmt_size(info['decoy_compressed_bytes'])} (compressed)")
    if real_dir is not None:
        print(f"  Real payload    : {_fmt_size(info['real_compressed_bytes'])} (compressed)")

    if args.shred_source:
        confirm = input(
            "\n[WARNING] --shred-source requested. Permanently overwrite & delete source folders? [y/N]: "
        ).strip().lower()
        if confirm == "y":
            for src in [d for d in (decoy_dir, real_dir) if d is not None]:
                locked = secure_wipe_directory(src)
                if locked:
                    print(f"[WARN] Could not wipe {len(locked)} locked item(s) in {src}")
                else:
                    print(f"  Shredded source : {src}")
        else:
            print("  Skipped shredding source folders.")

    return 0


def cmd_open(args: argparse.Namespace) -> int:
    vault_path = Path(args.file).resolve()
    if not vault_path.is_file():
        print(f"[ERROR] File not found: {vault_path}", file=sys.stderr)
        return 1

    password = getpass.getpass(f"Password for '{vault_path.name}': ")
    protect_pass: str | None = None
    if args.protect:
        protect_pass = getpass.getpass("Hidden volume protection password (optional): ") or None

    lock = VaultLock(vault_path)
    try:
        lock.acquire()
    except VaultAlreadyOpenError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    workspace_dir: Path | None = None
    try:
        print("Unlocking...")
        session = unlock_vault(
            vault_path=vault_path,
            password=password,
            protect_password=protect_pass,
        )
        workspace_dir = create_workspace_dir(vault_path)
        extract_session_to_dir(session, workspace_dir)
        initial_fp = compute_dir_fingerprint(workspace_dir)

        open_in_explorer(workspace_dir)
        # Strictly neutral output: never reveal whether Decoy or Real was unlocked
        print(f"\nVault unlocked at: {workspace_dir}")
        print("Close all open files inside the folder before locking.")

        while True:
            try:
                choice = input("\n[S] Save & Lock  |  [D] Discard & Lock  |  [O] Re-open Folder > ").strip().lower()
            except KeyboardInterrupt:
                print("\nInterrupted! Choose [S] to save or [D] to discard and clean up safely.")
                continue

            if choice in ("o", "open"):
                open_in_explorer(workspace_dir)
                continue

            if choice in ("s", "save", ""):
                current_fp = compute_dir_fingerprint(workspace_dir)
                if current_fp != initial_fp:
                    print("Encrypting and saving changes...")
                    try:
                        save_volume_from_directory(
                            session=session,
                            workspace_dir=workspace_dir,
                            preserve_hidden_mtime=not args.no_preserve_mtime,
                        )
                        print("Changes saved.")
                    except InsufficientSpaceError as exc:
                        print(f"\n[ERROR] {exc}")
                        print("Your temporary folder is still open so you will not lose any files.")
                        continue
                else:
                    print("No changes detected; skipping write.")

                if _wipe_with_retry(workspace_dir):
                    print("Vault locked and temporary workspace wiped.")
                    return 0

            elif choice in ("d", "discard"):
                if _wipe_with_retry(workspace_dir):
                    print("Changes discarded. Vault locked and temporary workspace wiped.")
                    return 0
            else:
                print("Please enter S (Save & Lock), D (Discard & Lock), or O (Open Folder).")

    except AuthenticationError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        if workspace_dir and workspace_dir.exists():
            secure_wipe_directory(workspace_dir)
        return 1
    finally:
        lock.release()


def _wipe_with_retry(workspace_dir: Path) -> bool:
    locked = secure_wipe_directory(workspace_dir)
    if not locked:
        return True
    print("\n[WARN] Some files are still open in another application (close them first):")
    for p in locked[:10]:
        print(f"  - {p}")
    return False


def cmd_resize(args: argparse.Namespace) -> int:
    vault_path = Path(args.file).resolve()
    if not vault_path.is_file():
        print(f"[ERROR] File not found: {vault_path}", file=sys.stderr)
        return 1

    new_size = parse_size(args.size)
    decoy_pass = getpass.getpass("Enter DECOY (outer) password: ")
    real_pass = getpass.getpass("Enter REAL (hidden) password (press Enter if none): ") or None

    lock = VaultLock(vault_path)
    try:
        lock.acquire()
        print(f"Resizing vault to {_fmt_size(new_size)}...")
        info = resize_vault(
            vault_path=vault_path,
            new_vault_size=new_size,
            decoy_password=decoy_pass,
            real_password=real_pass,
        )
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    finally:
        lock.release()

    print("\nResize complete!")
    print(f"  File            : {info['vault_path']}")
    print(f"  New capacity    : {_fmt_size(info['new_vault_size'])}")
    print(f"  Total file size : {_fmt_size(info['total_file_size'])}")
    print(f"  MP4 preserved   : {info['is_mp4_polyglot']}")
    print(f"  Hidden migrated : {info['migrated_hidden']}")
    return 0


def _shannon_entropy(file_path: Path, offset: int, length: int) -> float:
    counts: Counter[int] = Counter()
    remaining = length
    with file_path.open("rb") as f:
        f.seek(offset)
        while remaining > 0:
            chunk = f.read(min(1024 * 1024, remaining))
            if not chunk:
                break
            counts.update(chunk)
            remaining -= len(chunk)
    total = sum(counts.values())
    if total == 0:
        return 0.0
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def cmd_analyze(args: argparse.Namespace) -> int:
    path = Path(args.file).resolve()
    if not path.is_file():
        print(f"[ERROR] File not found: {path}", file=sys.stderr)
        return 1

    total_size = path.stat().st_size
    boxes = parse_top_level_boxes(path)
    region_start, region_size, is_mp4 = locate_vault_region(path, MIN_CONTAINER_SIZE)

    print(f"File       : {path}")
    print(f"Total size : {_fmt_size(total_size)} ({total_size:,} bytes)")
    if boxes:
        box_summary = ", ".join(f"{b.box_type.decode('ascii')}({_fmt_size(b.size)})" for b in boxes)
        print(f"MP4 boxes  : {box_summary}")

    if region_size >= MIN_CONTAINER_SIZE:
        entropy = _shannon_entropy(path, region_start, region_size)
        kind = "MP4 trailing 'free' box" if is_mp4 else "Raw container"
        print(f"Region     : {kind} @ offset {region_start:,}, size {_fmt_size(region_size)}")
        print(f"Entropy    : {entropy:.6f} / 8.000000 bits/byte (ideal uniform randomness ~8.0)")
    else:
        print("Region     : No vault region detected (plain MP4 or file too small).")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vault.py",
        description="FalseBottom — Plausible Deniability Vault & MP4 Polyglot Tool",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_pack = sub.add_parser("pack", help="Create a fixed-size .vault or MP4 polyglot container")
    p_pack.add_argument("--decoy", required=True, help="Path to Decoy (normal) folder")
    p_pack.add_argument("--real", default=None, help="Path to Real (hidden) folder (optional)")
    p_pack.add_argument("--out", required=True, help="Output file path (.vault or .mp4)")
    p_pack.add_argument("--size", default=None, help="Fixed vault size, e.g. 64M, 256M, 1G (auto if omitted)")
    p_pack.add_argument("--carrier", default=None, help="Playable MP4 carrier video (e.g. rickroll.mp4)")
    p_pack.add_argument("--shred-source", action="store_true", help="Overwrite & delete source folders after packing")
    p_pack.add_argument("--decoy-pass", default=None, help=argparse.SUPPRESS)
    p_pack.add_argument("--real-pass", default=None, help=argparse.SUPPRESS)
    p_pack.set_defaults(func=cmd_pack)

    p_open = sub.add_parser("open", help="Unlock a vault and open it in File Explorer")
    p_open.add_argument("file", help="Path to .vault or MP4 polyglot file")
    p_open.add_argument("--protect", action="store_true", help="Prompt for hidden-volume write protection password")
    p_open.add_argument(
        "--no-preserve-mtime",
        action="store_true",
        help="Do not restore original file mtime when saving hidden volume",
    )
    p_open.set_defaults(func=cmd_open)

    p_resize = sub.add_parser("resize", help="Resize a fixed-size vault container safely")
    p_resize.add_argument("file", help="Path to existing .vault or MP4 polyglot file")
    p_resize.add_argument("--size", required=True, help="New fixed vault size, e.g. 500M, 2G")
    p_resize.set_defaults(func=cmd_resize)

    p_an = sub.add_parser("analyze", help="Inspect container layout & measure Shannon entropy")
    p_an.add_argument("file", help="Path to .vault or .mp4 file")
    p_an.set_defaults(func=cmd_analyze)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
