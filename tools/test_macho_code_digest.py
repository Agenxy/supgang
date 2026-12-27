#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Unit tests for tools/macho_code_digest.py on synthetic Mach-O files. GPL-3.0-or-later."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import struct
import unittest


def load_module():
    script = Path(__file__).resolve().parent / "macho_code_digest.py"
    spec = importlib.util.spec_from_file_location("macho_code_digest", script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MOD = load_module()
LINKEDIT_OFFSET = 0x4000
SIGNATURE_OFFSET = 0x4100


def segment(name: bytes, fileoff: int, filesize: int) -> bytes:
    vmsize = (filesize + MOD.PAGE_SIZE - 1) // MOD.PAGE_SIZE * MOD.PAGE_SIZE
    return struct.pack("<II16sQQQQiiII", MOD.LC_SEGMENT_64, 72, name, 0, vmsize, fileoff, filesize, 5, 5, 0, 0)


def superblob(filler: int, padding: int) -> bytes:
    # One CodeDirectory-shaped entry, then whatever codesign left behind.
    entry = struct.pack(">II", 0xFADE0C02, 16) + bytes([filler]) * 8
    blob = struct.pack(">III", MOD.CSMAGIC_EMBEDDED_SIGNATURE, 12 + 8 + len(entry), 1)
    blob += struct.pack(">II", 0, 20) + entry
    return blob + bytes([filler]) * padding


def build(code: bytes = b"\x1f\x20\x03\xd5" * 64, filler: int = 1, padding: int = 0) -> bytes:
    """An arm64 executable: __TEXT, __LINKEDIT and a signature that ends the file."""
    signature = superblob(filler, padding)
    total = SIGNATURE_OFFSET + len(signature)
    commands = (
        segment(b"__TEXT", 0, LINKEDIT_OFFSET)
        + segment(b"__LINKEDIT", LINKEDIT_OFFSET, total - LINKEDIT_OFFSET)
        + struct.pack("<IIII", MOD.LC_CODE_SIGNATURE, 16, SIGNATURE_OFFSET, len(signature))
    )
    header = struct.pack("<IiiIIIII", MOD.MH_MAGIC_64, MOD.CPU_TYPE_ARM64, 0, MOD.MH_EXECUTE, 3, len(commands), 0, 0)
    head = header + commands
    body = head + bytes(0x1000 - len(head)) + code
    return body + bytes(SIGNATURE_OFFSET - len(body)) + signature


class CodeDigestTest(unittest.TestCase):
    def test_a_new_signature_keeps_the_digest(self):
        unsigned = MOD.inspect(build(filler=1))
        resigned = MOD.inspect(build(filler=2, padding=40))
        self.assertEqual(unsigned.digest, resigned.digest)
        self.assertIsNone(MOD.compare(unsigned, resigned))

    def test_a_changed_code_byte_changes_the_digest(self):
        reference = MOD.inspect(build())
        data = bytearray(build())
        data[0x1000] ^= 1
        changed = MOD.inspect(bytes(data))
        self.assertNotEqual(reference.digest, changed.digest)
        self.assertIsNotNone(MOD.compare(reference, changed))

    def test_a_changed_linkedit_byte_before_the_signature_changes_the_digest(self):
        reference = MOD.inspect(build())
        data = bytearray(build())
        data[SIGNATURE_OFFSET - 1] ^= 1
        self.assertNotEqual(reference.digest, MOD.inspect(bytes(data)).digest)

    def test_a_byte_appended_after_the_signature_is_refused(self):
        with self.assertRaisesRegex(ValueError, "does not end at the end of the file"):
            MOD.inspect(build() + b"x")

    def test_a_signature_that_is_not_a_superblob_is_refused(self):
        data = bytearray(build())
        data[SIGNATURE_OFFSET] ^= 0xFF
        with self.assertRaisesRegex(ValueError, "SuperBlob"):
            MOD.inspect(bytes(data))

    def test_a_superblob_longer_than_its_region_is_refused(self):
        data = bytearray(build())
        struct.pack_into(">I", data, SIGNATURE_OFFSET + 4, 1 << 20)
        with self.assertRaisesRegex(ValueError, "length"):
            MOD.inspect(bytes(data))

    def test_a_universal_file_is_refused(self):
        with self.assertRaisesRegex(ValueError, "universal"):
            MOD.inspect(struct.pack(">II", 0xCAFEBABE, 2) + bytes(64))

    def test_an_oversized_linkedit_is_refused(self):
        data = bytearray(build())
        offset = 32 + 72
        struct.pack_into("<Q", data, offset + 48, 1 << 40)
        with self.assertRaisesRegex(ValueError, "__LINKEDIT"):
            MOD.inspect(bytes(data))

    def test_a_mismatched_linkedit_vmsize_is_refused(self):
        data = bytearray(build())
        offset = 32 + 72
        struct.pack_into("<Q", data, offset + 32, 1 << 40)
        with self.assertRaisesRegex(ValueError, "vmsize"):
            MOD.inspect(bytes(data))

    def test_a_short_code_signature_command_is_refused(self):
        data = bytearray(build())
        struct.pack_into("<I", data, 32 + 72 + 72 + 4, 8)
        with self.assertRaises(ValueError):
            MOD.inspect(bytes(data))

    def test_an_unaligned_load_command_is_refused(self):
        data = bytearray(build())
        struct.pack_into("<I", data, 32 + 4, 76)
        with self.assertRaises(ValueError):
            MOD.inspect(bytes(data))

    def test_a_moved_signature_does_not_match(self):
        reference = MOD.inspect(build())
        moved = MOD.Layout(signature_offset=reference.signature_offset + 16, digest=reference.digest)
        self.assertIsNotNone(MOD.compare(reference, moved))


if __name__ == "__main__":
    unittest.main()
