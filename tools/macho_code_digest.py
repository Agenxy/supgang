#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Print a SHA-256 of a signed thin 64-bit Mach-O executable that ignores its signature.

Re-signing an executable replaces the code signature at the end of the file and
changes three header fields that describe its size: the signature command's
`datasize` and the `__LINKEDIT` segment's `vmsize` and `filesize`. Everything
else, every instruction and every other header byte, stays as the linker wrote
it. This digest covers the file up to the signature with those three fields set
to zero, so an ad hoc build and the same build signed by its owner print the
same value, and any other change prints a different one.
"""

import argparse
import hashlib
from pathlib import Path
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
HEADER_SIZE = 32
MAX_FILE_SIZE = 512 * 1024 * 1024


def digest(data: bytes) -> str:
    if len(data) < HEADER_SIZE or struct.unpack_from("<I", data, 0)[0] != MH_MAGIC_64:
        raise ValueError("not a thin little-endian 64-bit Mach-O file")
    ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
    if HEADER_SIZE + sizeofcmds > len(data):
        raise ValueError("load commands run past the end of the file")
    buffer = bytearray(data)
    offset = HEADER_SIZE
    end = HEADER_SIZE + sizeofcmds
    signature_offset = None
    linkedit = None
    for _ in range(ncmds):
        if offset + 8 > end:
            raise ValueError("truncated load command")
        cmd, cmdsize = struct.unpack_from("<II", data, offset)
        if cmdsize < 8 or offset + cmdsize > end:
            raise ValueError("load command has an invalid size")
        if cmd == LC_SEGMENT_64 and data[offset + 8 : offset + 24].rstrip(b"\0") == b"__LINKEDIT":
            if linkedit is not None:
                raise ValueError("more than one __LINKEDIT segment")
            linkedit = offset
        elif cmd == LC_CODE_SIGNATURE:
            if signature_offset is not None:
                raise ValueError("more than one code signature")
            dataoff, _datasize = struct.unpack_from("<II", data, offset + 8)
            signature_offset = dataoff
            struct.pack_into("<I", buffer, offset + 12, 0)
        offset += cmdsize
    if signature_offset is None:
        raise ValueError("the file has no code signature")
    if linkedit is None:
        raise ValueError("the file has no __LINKEDIT segment")
    if not end <= signature_offset <= len(data):
        raise ValueError("the code signature lies outside the file")
    # segment_command_64: cmd, cmdsize, segname[16], vmaddr, vmsize, fileoff, filesize, ...
    struct.pack_into("<Q", buffer, linkedit + 32, 0)
    struct.pack_into("<Q", buffer, linkedit + 48, 0)
    return hashlib.sha256(bytes(buffer[:signature_offset])).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", type=Path)
    args = parser.parse_args()
    status = 0
    for path in args.files:
        try:
            if path.stat().st_size > MAX_FILE_SIZE:
                raise ValueError("file is larger than 512 MiB")
            print(f"{digest(path.read_bytes())}  {path}")
        except (OSError, ValueError) as error:
            print(f"{path}: {error}", file=sys.stderr)
            status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
