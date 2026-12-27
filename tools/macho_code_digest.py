#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Print, or compare, a SHA-256 of a signed thin 64-bit Mach-O executable that ignores its signature.

Re-signing an executable replaces the code signature at the end of the file and
changes three header fields that describe its size: the signature command's
`datasize` and the `__LINKEDIT` segment's `vmsize` and `filesize`. Everything
else stays as the linker wrote it. This digest covers the file up to the
signature with those three fields set to zero, so an ad hoc build and the same
build signed by its owner print the same value, and any other change prints a
different one.

The file must be an arm64 executable laid out as the linker and codesign lay it
out: load commands that end exactly where the header says, one `__LINKEDIT`
segment that ends at the end of the file and whose vmsize is its filesize in
whole pages, and one code signature that also ends there and starts with
one well-formed embedded-signature SuperBlob. A file
that is laid out any other way is refused rather than digested.

With `--reference UNSIGNED`, each file must also put its signature where the
reference does and have the same digest. (Its signature, and so its
`__LINKEDIT`, may be smaller: the linker's ad hoc signature hashes every page
twice and is often larger than codesign's.) the command then prints `match` lines and exits 0, or explains the first
difference and exits 1. GPL-3.0-or-later.
"""

import argparse
from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGICS = {0xCAFEBABE, 0xCAFEBABF, 0xBEBAFECA, 0xBFBAFECA}
CPU_TYPE_ARM64 = 0x0100000C
MH_EXECUTE = 2
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
HEADER_SIZE = 32
SEGMENT_COMMAND_SIZE = 72
SECTION_SIZE = 80
PAGE_SIZE = 0x4000
LINKEDIT_DATA_COMMAND_SIZE = 16
SUPERBLOB_HEADER_SIZE = 12
BLOB_INDEX_SIZE = 8
MAX_FILE_SIZE = 512 * 1024 * 1024


@dataclass(frozen=True)
class Layout:
    """Where a checked file keeps its signature, and its digest."""

    signature_offset: int
    digest: str


def inspect(data: bytes) -> Layout:
    """Checks the file's layout and returns its signature-independent digest."""
    if len(data) < HEADER_SIZE:
        raise ValueError("too short for a Mach-O header")
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic in FAT_MAGICS or struct.unpack_from(">I", data, 0)[0] in FAT_MAGICS:
        raise ValueError("a universal (fat) file is not accepted; check each architecture's thin file")
    if magic != MH_MAGIC_64:
        raise ValueError("not a thin little-endian 64-bit Mach-O file")
    cputype, _cpusubtype, filetype = struct.unpack_from("<iiI", data, 4)
    if cputype != CPU_TYPE_ARM64 or filetype != MH_EXECUTE:
        raise ValueError("not an arm64 executable")
    ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
    end = HEADER_SIZE + sizeofcmds
    if end > len(data):
        raise ValueError("load commands run past the end of the file")
    buffer = bytearray(data)
    offset = HEADER_SIZE
    signature = None
    linkedit = None
    for _ in range(ncmds):
        if offset + 8 > end:
            raise ValueError("truncated load command")
        cmd, cmdsize = struct.unpack_from("<II", data, offset)
        if cmdsize < 8 or cmdsize % 8 or offset + cmdsize > end:
            raise ValueError("load command has an invalid size")
        if cmd == LC_SEGMENT_64:
            if cmdsize < SEGMENT_COMMAND_SIZE:
                raise ValueError("segment command is too short")
            nsects = struct.unpack_from("<I", data, offset + 64)[0]
            if cmdsize != SEGMENT_COMMAND_SIZE + SECTION_SIZE * nsects:
                raise ValueError("segment command size does not match its sections")
            if data[offset + 8 : offset + 24].rstrip(b"\0") == b"__LINKEDIT":
                if linkedit is not None:
                    raise ValueError("more than one __LINKEDIT segment")
                linkedit = offset
        elif cmd == LC_CODE_SIGNATURE:
            if signature is not None:
                raise ValueError("more than one code signature")
            if cmdsize != LINKEDIT_DATA_COMMAND_SIZE:
                raise ValueError("code signature command has the wrong size")
            signature = offset
        offset += cmdsize
    if offset != end:
        raise ValueError("load commands do not end where the header says")
    if signature is None:
        raise ValueError("the file has no code signature")
    if linkedit is None:
        raise ValueError("the file has no __LINKEDIT segment")

    dataoff, datasize = struct.unpack_from("<II", data, signature + 8)
    if dataoff < end or dataoff % 16 or dataoff + datasize != len(data):
        raise ValueError("the code signature does not end at the end of the file")
    check_signature_blob(data[dataoff:])

    # segment_command_64: cmd, cmdsize, segname[16], vmaddr, vmsize, fileoff, filesize, ...
    vmsize, fileoff, filesize = struct.unpack_from("<QQQ", data, linkedit + 32)
    if fileoff > dataoff or fileoff + filesize != len(data):
        raise ValueError("__LINKEDIT does not end at the end of the file")
    if vmsize != (filesize + PAGE_SIZE - 1) // PAGE_SIZE * PAGE_SIZE:
        raise ValueError("__LINKEDIT's vmsize does not match its filesize")

    struct.pack_into("<I", buffer, signature + 12, 0)
    struct.pack_into("<Q", buffer, linkedit + 32, 0)
    struct.pack_into("<Q", buffer, linkedit + 48, 0)
    return Layout(
        signature_offset=dataoff,
        digest=hashlib.sha256(bytes(buffer[:dataoff])).hexdigest(),
    )


def check_signature_blob(blob: bytes) -> None:
    """The signature region starts with one well-formed embedded-signature SuperBlob.

    codesign may leave bytes of an earlier signature after the SuperBlob when it
    re-signs in place; the loader reads only the SuperBlob's length, so they are
    neither code nor signature and are not checked.
    """
    if len(blob) < SUPERBLOB_HEADER_SIZE:
        raise ValueError("the code signature is too short for a SuperBlob")
    magic, length, count = struct.unpack_from(">III", blob, 0)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE:
        raise ValueError("the code signature is not an embedded-signature SuperBlob")
    if length < SUPERBLOB_HEADER_SIZE + count * BLOB_INDEX_SIZE or length > len(blob):
        raise ValueError("the SuperBlob's length does not fit the code signature")
    for index in range(count):
        _kind, start = struct.unpack_from(">II", blob, SUPERBLOB_HEADER_SIZE + index * BLOB_INDEX_SIZE)
        if start < SUPERBLOB_HEADER_SIZE + count * BLOB_INDEX_SIZE or start + 8 > length:
            raise ValueError("a SuperBlob entry points outside it")
        _blob_magic, blob_length = struct.unpack_from(">II", blob, start)
        if blob_length < 8 or start + blob_length > length:
            raise ValueError("a SuperBlob entry runs past it")


def compare(reference: Layout, signed: Layout) -> str | None:
    """Explains why `signed` is not the `reference` build, or returns None."""
    if signed.signature_offset != reference.signature_offset:
        return "its signature starts at a different offset from the reference's"
    if signed.digest != reference.digest:
        return "its code digest differs from the reference's"
    return None


def read(path: Path) -> bytes:
    if path.stat().st_size > MAX_FILE_SIZE:
        raise ValueError("file is larger than 512 MiB")
    return path.read_bytes()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--reference", type=Path, help="the unsigned build that each file must match")
    parser.add_argument("files", nargs="+", type=Path)
    args = parser.parse_args()
    reference = None
    if args.reference is not None:
        try:
            reference = inspect(read(args.reference))
        except (OSError, ValueError, struct.error) as error:
            print(f"{args.reference}: {error}", file=sys.stderr)
            return 1
    status = 0
    for path in args.files:
        try:
            layout = inspect(read(path))
        except (OSError, ValueError, struct.error) as error:
            print(f"{path}: {error}", file=sys.stderr)
            status = 1
            continue
        if reference is None:
            print(f"{layout.digest}  {path}")
            continue
        problem = compare(reference, layout)
        if problem is None:
            print(f"match {layout.digest}  {path}")
        else:
            print(f"{path}: {problem}", file=sys.stderr)
            status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
