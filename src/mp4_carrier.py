from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

BOX_HEADER_SMALL = 8
BOX_HEADER_LARGE = 16
MAX_UINT32 = 0xFFFFFFFF


class Mp4FormatError(Exception):
    """Raised when an MP4 carrier file is malformed."""


@dataclass(frozen=True)
class Mp4Box:
    """Represents a top-level ISO BMFF box."""

    box_type: bytes
    offset: int
    size: int
    header_size: int
    extended_to_eof: bool = False

    @property
    def payload_offset(self) -> int:
        return self.offset + self.header_size

    @property
    def payload_size(self) -> int:
        return self.size - self.header_size

    @property
    def end(self) -> int:
        return self.offset + self.size


def _is_printable_fourcc(fourcc: bytes) -> bool:
    return len(fourcc) == 4 and all(0x20 <= b <= 0x7E for b in fourcc)


def parse_top_level_boxes(file_path: Path) -> list[Mp4Box] | None:
    """Parse top-level MP4 boxes.

    Returns a list of Mp4Box objects if the file is a valid ISO BMFF MP4
    (starts with 'ftyp' and walks cleanly to EOF), or None if it is not an MP4.
    """
    file_size = file_path.stat().st_size
    if file_size < 16:
        return None

    boxes: list[Mp4Box] = []
    pos = 0

    with file_path.open("rb") as f:
        while pos < file_size:
            if file_size - pos < BOX_HEADER_SMALL:
                return None
            f.seek(pos)
            head = f.read(BOX_HEADER_SMALL)
            size32, box_type = struct.unpack(">I4s", head)

            if pos == 0 and box_type != b"ftyp":
                return None
            if not _is_printable_fourcc(box_type):
                return None

            extended_to_eof = False
            if size32 == 0:
                box_size = file_size - pos
                header_size = BOX_HEADER_SMALL
                extended_to_eof = True
            elif size32 == 1:
                if file_size - pos < BOX_HEADER_LARGE:
                    return None
                largesize = struct.unpack(">Q", f.read(8))[0]
                if largesize < BOX_HEADER_LARGE:
                    return None
                box_size = largesize
                header_size = BOX_HEADER_LARGE
            else:
                if size32 < BOX_HEADER_SMALL:
                    return None
                box_size = size32
                header_size = BOX_HEADER_SMALL

            if pos + box_size > file_size:
                return None

            boxes.append(
                Mp4Box(
                    box_type=box_type,
                    offset=pos,
                    size=box_size,
                    header_size=header_size,
                    extended_to_eof=extended_to_eof,
                )
            )
            pos += box_size

    return boxes if pos == file_size and boxes else None


def locate_vault_region(file_path: Path, min_vault_size: int) -> tuple[int, int, bool]:
    """Locate the (region_start, region_size, is_mp4_polyglot) inside file_path.

    - If file_path is a valid MP4 ending with a 'free' box large enough to hold
      a vault, returns the payload slice of that trailing 'free' box.
    - Otherwise treats the entire file as a raw FalseBottom container.
    """
    file_size = file_path.stat().st_size
    boxes = parse_top_level_boxes(file_path)
    if boxes:
        last = boxes[-1]
        if last.box_type == b"free" and last.payload_size >= min_vault_size:
            return (last.payload_offset, last.payload_size, True)
        # Valid MP4 without a trailing 'free' vault box
        return (0, 0, True)
    return (0, file_size, False)


def get_mp4_carrier_prefix_end(file_path: Path, min_vault_size: int) -> int:
    """Return byte offset where the original MP4 ends (excluding trailing vault 'free' box)."""
    boxes = parse_top_level_boxes(file_path)
    if not boxes:
        raise Mp4FormatError(f"Not a valid MP4 file: {file_path}")
    last = boxes[-1]
    if last.box_type == b"free" and last.payload_size >= min_vault_size:
        return last.offset
    return file_path.stat().st_size


def build_free_box_header(payload_size: int) -> bytes:
    """Build an ISO BMFF 'free' box header for a payload of payload_size bytes."""
    total_small = payload_size + BOX_HEADER_SMALL
    if total_small <= MAX_UINT32:
        return struct.pack(">I4s", total_small, b"free")
    total_large = payload_size + BOX_HEADER_LARGE
    return struct.pack(">I4sQ", 1, b"free", total_large)


def copy_mp4_prefix(
    carrier_path: Path,
    dest_file,
    prefix_end: int | None = None,
    chunk_size: int = 1024 * 1024,
) -> int:
    """Copy a valid MP4 carrier into dest_file, fixing any EOF-sized final box.

    Returns the exact number of bytes written (offset where the trailing 'free' box begins).
    """
    boxes = parse_top_level_boxes(carrier_path)
    if not boxes:
        raise Mp4FormatError(f"Carrier is not a valid MP4 file: {carrier_path}")

    limit = carrier_path.stat().st_size if prefix_end is None else prefix_end
    relevant_boxes = [b for b in boxes if b.end <= limit]
    if not relevant_boxes or relevant_boxes[-1].end != limit:
        raise Mp4FormatError("MP4 box boundaries do not align with prefix end")

    last_box = relevant_boxes[-1]
    written = 0

    with carrier_path.open("rb") as src:
        remaining = limit
        while remaining > 0:
            chunk = src.read(min(chunk_size, remaining))
            if not chunk:
                break
            dest_file.write(chunk)
            written += len(chunk)
            remaining -= len(chunk)

    # If the original MP4's final box had size==0 ("until EOF"), patch its size
    # so appending our trailing 'free' box keeps the MP4 strictly spec-compliant.
    if last_box.extended_to_eof:
        if last_box.size <= MAX_UINT32:
            dest_file.seek(last_box.offset)
            dest_file.write(struct.pack(">I", last_box.size))
            dest_file.seek(written)
        else:
            raise Mp4FormatError(
                "Carrier MP4 has an EOF-sized final box > 4 GiB; remux it with ffmpeg first."
            )

    return written
