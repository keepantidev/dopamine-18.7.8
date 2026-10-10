import struct
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS = REPO_ROOT / "tools"
sys.path.insert(0, str(TOOLS))

import diff_kernels as dk  # noqa: E402


def tlv(tag: int, value: bytes) -> bytes:
    length = len(value)
    if length < 0x80:
        header = bytes([tag, length])
    else:
        n = (length.bit_length() + 7) // 8
        header = bytes([tag, 0x80 | n]) + length.to_bytes(n, "big")
    return header + value


def im4p(desc: str, payload: bytes) -> bytes:
    seq = tlv(0x16, b"krnl") + tlv(0x16, desc.encode()) + tlv(0x04, payload)
    return tlv(0x30, seq)


def synthetic_kernel(darwin: str, text_exec: bytes, data: bytes) -> bytes:
    """Build a minimal two-segment fileset kernelcache (NOT a real kernel)."""
    seg_text = struct.pack("<II", 0x19, 72) + b"__TEXT" + b"\x00" * 10 + struct.pack(
        "<QQQQIIII", 0xFFFFFFF007004000, 0x8000, 0, 0x8000, 0, 0, 0, 0
    )
    seg_ex = struct.pack("<II", 0x19, 72) + b"__TEXT_EXEC" + b"\x00" * 5 + struct.pack(
        "<QQQQIIII", 0xFFFFFFF007E40000, len(text_exec), 0x8000, len(text_exec), 0, 0, 0, 0
    )
    seg_data = struct.pack("<II", 0x19, 72) + b"__DATA" + b"\x00" * 10 + struct.pack(
        "<QQQQIIII", 0xFFFFFFF00A398000, len(data), 0x8000 + len(text_exec), len(data), 0, 0, 0, 0
    )
    cmds = seg_text + seg_ex + seg_data
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 2, 12, 3, len(cmds), 0, 0)
    return header + cmds + text_exec + data + darwin.encode() + b"\x00"


class TestDifferingRuns(unittest.TestCase):
    def test_identical(self):
        self.assertEqual(dk.differing_runs(b"abc", b"abc"), [])
        self.assertEqual(dk.differing_runs(b"", b""), [])

    def test_merges_adjacent(self):
        runs = dk.differing_runs(b"aaaXYYbb", b"aaaZZZbX")
        self.assertEqual(runs, [(3, 3), (7, 1)])

    def test_multiple(self):
        runs = dk.differing_runs(b"ABCDE", b"ABDDE")
        self.assertEqual(runs, [(2, 1)])

    def test_length_mismatch_ignores_tail(self):
        self.assertEqual(dk.differing_runs(b"AB", b"ABXY"), [])


class TestChunkContainment(unittest.TestCase):
    def test_identical(self):
        a, b = b"\x01\x02" * 8, b"\x01\x02" * 8
        self.assertEqual(dk.chunk_containment(a, b, 16), (1.0, 1.0))

    def test_disjoint(self):
        a, b = b"\x00" * 32, b"\xff" * 32
        self.assertEqual(dk.chunk_containment(a, b, 16), (0.0, 0.0))

    def test_short_inputs(self):
        self.assertEqual(dk.chunk_containment(b"", b"x" * 16, 16), (0.0, 0.0))


class TestDominantShift(unittest.TestCase):
    def test_identity_zero(self):
        blob = bytes(range(256)) * 4
        self.assertEqual(dk.dominant_shift(blob, blob, 16), 0)

    def test_insertion_at_start(self):
        import os
        a = os.urandom(64 * 16)
        b = b"\x90" * 0x40 + a
        self.assertEqual(dk.dominant_shift(a, b, 16, bucket=0x1000, sample_every=8), 0x40)

    def test_none_when_disjoint(self):
        a, b = b"\x00" * 64, bytes(range(256)) * 64
        self.assertIsNone(dk.dominant_shift(a, b, 16))


class TestAlignedChunkMatch(unittest.TestCase):
    def test_identity(self):
        blob = bytes(range(256)) * 4
        self.assertEqual(dk.aligned_chunk_match(blob, blob, 16, 0), (64, 64))

    def test_positive_shift(self):
        a = bytes(range(256)) * 4
        b = b"\x90" * 0x20 + a
        self.assertEqual(dk.aligned_chunk_match(a, b, 16, 0x20), (64, 64))

    def test_negative_shift(self):
        a = b"\x90" * 0x20 + bytes(range(256)) * 4
        b = bytes(range(256)) * 4
        self.assertEqual(dk.aligned_chunk_match(a, b, 16, -0x20), (64, 64))

    def test_partial_overlap(self):
        a = bytes(range(256)) * 4
        b = b"\x90" * 0x20 + a + b"\x90" * 0x20
        m, total = dk.aligned_chunk_match(a, b, 16, 0x20)
        self.assertEqual(m, 64)
        self.assertEqual(total, 64)


class TestBuildDiff(unittest.TestCase):
    def _write(self, kernel_bytes: bytes) -> Path:
        tmp = Path(tempfile.mkdtemp(prefix="dk_test_"))
        try:
            import lzfse
        except ImportError:  # pragma: no cover - CI may lack the module
            p = tmp / "k.bin"
            p.write_bytes(im4p("desc" + " " * 40, kernel_bytes))
            return p
        p = tmp / "k.im4p"
        p.write_bytes(im4p("xnu-review", lzfse.compress(kernel_bytes)))
        return p

    def test_reports_darwin_and_segments(self):
        base = synthetic_kernel(
            "Darwin Kernel Version 24.6.0: A; root:xnu-11417.140.69.700.6~5", b"X" * 64, b"Y" * 16
        )
        mod = synthetic_kernel(
            "Darwin Kernel Version 24.6.0: B; root:xnu-11417.140.69.706.9~1", b"X" * 32 + b"Z" * 32, b"Y" * 16
        )
        report = dk.build_diff(self._write(base), self._write(mod), 16)
        self.assertIn("__TEXT_EXEC", report)
        self.assertIn("__DATA", report)
        self.assertIn("xnu-11417.140.69.700.6", report)
        self.assertIn("xnu-11417.140.69.706.9", report)


if __name__ == "__main__":
    unittest.main()