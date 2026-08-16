#!/usr/bin/env python3
"""Inspect a newcx v3 initramfs without extracting it."""

from __future__ import annotations

import argparse
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Sequence

# newcx has three versions. As of writing this, we will only handle the
# latest version which is v3
MAGIC = b"070703"
HEADER_SIZE = 134


@dataclass(frozen=True)
class Entry:
    """Metadata and byte offsets for one newcx archive entry."""

    name: str
    ino: int
    mode: int
    uid: int
    gid: int
    nlink: int
    mtime_sec: int
    mtime_nsec: int
    filesize: int
    dev_major: int
    dev_minor: int
    rdev_major: int
    rdev_minor: int
    xattrs_size: int
    xattr_offset: int
    data_offset: int
    next_offset: int
    segment: int


class ArchiveError(ValueError):
    """Raised when the archive is malformed or not newcx v3."""


# Convert a ASCII hex field into an int
def parse_hex(field: bytes) -> int:
    try:
        return int(field, 16)
    except ValueError as exc:
        raise ArchiveError(f"invalid hexadecimal field {field!r}") from exc


# Round an offset up to the four-byte boundary used by newcx
def align4(offset: int) -> int:
    return (offset + 3) & ~3


# Parse a 134-byte newcx v3 header and calculate its data offsets
def parse_entry(data: bytes, offset: int, segment: int) -> Entry:
    header_end = offset + HEADER_SIZE
    if header_end > len(data):
        raise ArchiveError("truncated newcx header")

    header = data[offset:header_end]
    if header[: len(MAGIC)] != MAGIC:
        raise ArchiveError(f"expected 070703 at archive offset {offset}")

    position = len(MAGIC)

    # Read one field and advance through the header in format order
    def read_hex(width: int) -> int:
        nonlocal position
        field = header[position : position + width]
        position += width
        return parse_hex(field)

    ino = read_hex(8)
    mode = read_hex(8)
    uid = read_hex(8)
    gid = read_hex(8)
    nlink = read_hex(8)
    mtime_sec = read_hex(16)
    mtime_nsec = read_hex(8)
    filesize = read_hex(16)
    dev_major = read_hex(8)
    dev_minor = read_hex(8)
    rdev_major = read_hex(8)
    rdev_minor = read_hex(8)
    namesize = read_hex(8)
    xattrs_size = read_hex(8)

    if mtime_nsec >= 1_000_000_000:
        raise ArchiveError("invalid nanosecond timestamp")

    name_offset = header_end
    name_end = name_offset + namesize

    if namesize < 1 or name_end > len(data) or data[name_end - 1] != 0:
        raise ArchiveError(f"invalid pathname at archive offset {offset}")

    raw_name = data[name_offset : name_end - 1]
    if b"\0" in raw_name:
        raise ArchiveError(f"embedded NUL in pathname at archive offset {offset}")

    name = raw_name.decode("utf-8", errors="surrogateescape")
    xattr_offset = align4(name_end)
    data_offset = align4(xattr_offset + xattrs_size)
    next_offset = align4(data_offset + filesize)

    if next_offset > len(data):
        raise ArchiveError(f"entry {name!r} extends past end of archive")

    return Entry(
        name=name,
        ino=ino,
        mode=mode,
        uid=uid,
        gid=gid,
        nlink=nlink,
        mtime_sec=mtime_sec,
        mtime_nsec=mtime_nsec,
        filesize=filesize,
        dev_major=dev_major,
        dev_minor=dev_minor,
        rdev_major=rdev_major,
        rdev_minor=rdev_minor,
        xattrs_size=xattrs_size,
        xattr_offset=xattr_offset,
        data_offset=data_offset,
        next_offset=next_offset,
        segment=segment,
    )


# Walk each actual archive entry, skipping padding and TRAILER!!! records
def iter_entries(data: bytes) -> Iterator[Entry]:
    offset = 0
    segment = 0

    while offset < len(data):
        while offset < len(data) and data[offset] == 0:
            offset += 1

        if offset == len(data):
            return

        entry = parse_entry(data, offset, segment)

        if entry.name == "TRAILER!!!":
            segment += 1
        else:
            yield entry

        offset = entry.next_offset


# Decode each xattr record as a name + raw binary value
def iter_xattrs(data: bytes, entry: Entry) -> Iterator[tuple[str, bytes]]:
    offset = entry.xattr_offset
    end = offset + entry.xattrs_size

    while offset < end:
        size = parse_hex(data[offset : offset + 8])
        record_end = offset + size

        if size < 9 or record_end > end:
            raise ArchiveError(f"invalid xattr record on {entry.name}")

        name_start = offset + 8
        nul = data.find(b"\0", name_start, record_end)
        if nul == -1:
            raise ArchiveError(f"unterminated xattr name on {entry.name}")

        name = data[name_start:nul].decode("utf-8", errors="surrogateescape")
        yield name, data[nul + 1 : record_end]
        offset = record_end


# Normalize common spellings to the path stored in a cpio archive
def normalize_path(path: str) -> str:
    path = path.lstrip("/")
    while path.startswith("./"):
        path = path[2:]
    return path


# Find one pathname in the archive
def find_entry(data: bytes, path: str) -> Entry:
    wanted = normalize_path(path)

    for entry in iter_entries(data):
        if normalize_path(entry.name) == wanted:
            return entry

    raise ArchiveError(f"{path}: not found")


# Resolve a zero-length hard-link member to the member containing data
def data_entry(data: bytes, entry: Entry) -> Entry:
    if not stat.S_ISREG(entry.mode) or entry.nlink <= 1 or entry.filesize != 0:
        return entry

    for candidate in iter_entries(data):
        if (
            candidate.segment == entry.segment
            and candidate.ino == entry.ino
            and candidate.dev_major == entry.dev_major
            and candidate.dev_minor == entry.dev_minor
            and stat.S_ISREG(candidate.mode)
            and candidate.filesize > 0
        ):
            return candidate

    return entry


# Display printable xattr values as hex
def format_xattr(value: bytes) -> str:
    try:
        return repr(value.decode("utf-8"))
    except UnicodeDecodeError:
        return "0x" + value.hex()


# A small builtin hex dump for the hex cmd
def hexdump(data: bytes) -> None:
    for offset in range(0, len(data), 16):
        chunk = data[offset : offset + 16]
        hex_bytes = " ".join(f"{byte:02x}" for byte in chunk)
        text = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in chunk)
        print(f"{offset:08x}  {hex_bytes:<47}  |{text}|")


# Read the decompressed archive from a file or stdin
def load_archive(path: str) -> bytes:
    if path == "-":
        return sys.stdin.buffer.read()

    try:
        return Path(path).read_bytes()
    except OSError as exc:
        raise ArchiveError(f"{path}: {exc}") from exc


# List archive entries
def command_ls(data: bytes, prefix: str | None) -> int:
    wanted = normalize_path(prefix or "")

    for entry in iter_entries(data):
        name = normalize_path(entry.name)
        if wanted and name != wanted and not name.startswith(wanted.rstrip("/") + "/"):
            continue

        print(
            f"{stat.filemode(entry.mode)} "
            f"{entry.uid:5d}:{entry.gid:<5d} "
            f"{entry.filesize:10d}  {name}"
        )

    return 0


# Show the metadata stored for an entry
def command_stat(data: bytes, path: str) -> int:
    entry = find_entry(data, path)

    print(f"  File: {entry.name}")
    print(f"  Mode: {stat.filemode(entry.mode)} ({entry.mode:#07o})")
    print(f"   Uid: {entry.uid:<10d} Gid: {entry.gid}")
    print(f" Links: {entry.nlink}")
    print(f" Inode: {entry.ino}")
    print(f"  Size: {entry.filesize} bytes")
    print(f" MTime: {entry.mtime_sec}.{entry.mtime_nsec:09d}")
    print(f"   Dev: {entry.dev_major}:{entry.dev_minor}")
    print(f"  RDev: {entry.rdev_major}:{entry.rdev_minor}")
    print(f"Xattrs: {entry.xattrs_size} bytes")
    print(f"  Data: offset={entry.data_offset}")

    return 0


# Write a file's bytes to stdout
def command_cat(data: bytes, path: str) -> int:
    entry = data_entry(data, find_entry(data, path))
    sys.stdout.buffer.write(
        data[entry.data_offset : entry.data_offset + entry.filesize]
    )
    return 0


# Show the extended attributes stored in an entry
def command_xattrs(data: bytes, path: str) -> int:
    entry = find_entry(data, path)
    attrs = list(iter_xattrs(data, entry))

    if not attrs:
        print("(no extended attributes)")
        return 0

    for name, value in attrs:
        print(f"{name} = {format_xattr(value)}")

    return 0


# Hex dump a file directly from the archive
def command_hex(data: bytes, path: str, count: int | None) -> int:
    entry = data_entry(data, find_entry(data, path))
    contents = data[entry.data_offset : entry.data_offset + entry.filesize]
    hexdump(contents if count is None else contents[:count])
    return 0


# Parse the args
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Inspect a newcx v3 initramfs")
    parser.add_argument("command", choices=("ls", "stat", "cat", "xattrs", "hex"))
    parser.add_argument("archive", help="archive path or - for stdin")
    parser.add_argument("path", nargs="?", help="file path, or ls prefix")
    parser.add_argument("count", nargs="?", type=int, help="byte count for hex")
    return parser


# Load the archive and handle the cmds
def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        data = load_archive(args.archive)

        if args.command == "ls":
            if args.count is not None:
                parser.error("ls does not accept COUNT")
            return command_ls(data, args.path)

        if args.path is None:
            parser.error(f"{args.command} requires PATH")

        if args.command != "hex" and args.count is not None:
            parser.error(f"{args.command} does not accept COUNT")

        if args.command == "stat":
            return command_stat(data, args.path)
        if args.command == "cat":
            return command_cat(data, args.path)
        if args.command == "xattrs":
            return command_xattrs(data, args.path)
        if args.command == "hex":
            if args.count is not None and args.count < 0:
                parser.error("COUNT must be non-negative")
            return command_hex(data, args.path, args.count)

    except ArchiveError as exc:
        print(f"newcx-inspect: {exc}", file=sys.stderr)
        return 1

    return 1


# Exec main
if __name__ == "__main__":
    raise SystemExit(main())
