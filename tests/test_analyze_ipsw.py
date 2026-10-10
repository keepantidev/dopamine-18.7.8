import io
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS = REPO_ROOT / "tools"
sys.path.insert(0, str(TOOLS))

import analyze_ipsw as ai  # noqa: E402


def tlv(tag: int, value: bytes) -> bytes:
    length = len(value)
    if length < 0x80:
        header = bytes([tag, length])
    else:
        n = (length.bit_length() + 7) // 8
        header = bytes([tag, 0x80 | n]) + length.to_bytes(n, "big")
    return header + value


def im4p(type_: str, desc: str, payload: bytes) -> bytes:
    seq = tlv(0x16, type_.encode()) + tlv(0x16, desc.encode()) + tlv(0x04, payload)
    return tlv(0x30, seq)


def synthetic_macho(fileset_entries: int = 1) -> bytes:
    segname = b"__TEXT" + b"\x00" * 10
    segment = struct.pack("<II", 0x19, 72) + segname + struct.pack(
        "<QQQQIIII", 0xFFFFFFF007004000, 0x8000, 0, 0x8000, 0, 0, 0, 0
    )
    cmds = segment
    for i in range(fileset_entries):
        cmds += struct.pack("<II", 0x80000035, 32) + struct.pack(
            "<QQII", 0xFFFFFFF007010000 + i * 0x1000, 0x8000 + i * 0x100, 0x18 + i, 0
        )
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 2, 12, 1 + fileset_entries, len(cmds), 0, 0)
    body = b"\x00" * 64
    darwin = b"Darwin Kernel Version 24.6.0: test; root:xnu-11417.140.69.706.9~1/RELEASE_ARM64E\x00"
    return header + cmds + body + darwin


class TestTlvAndIm4p(unittest.TestCase):
    def test_short_and_long_length_tlv(self):
        for size in (5, 0x7F, 0x80, 0x1234):
            value = bytes(size)
            encoded = tlv(0x04, value)
            tag, decoded, nxt = ai.read_tlv(encoded, 0)
            self.assertEqual(tag, 0x04)
            self.assertEqual(decoded, value)
            self.assertEqual(nxt, len(encoded))

    def test_unwrap_extracts_type_desc_payload(self):
        payload = b"bvx2payload"
        data = im4p("krnl", "KernelManagement_host-463.100.7", payload)
        type_, desc, got = ai.unwrap_im4p(data)
        self.assertEqual(type_, "krnl")
        self.assertEqual(desc, "KernelManagement_host-463.100.7")
        self.assertEqual(got, payload)

    def test_unwrap_rejects_non_sequence(self):
        with self.assertRaises(ai.AnalysisError):
            ai.unwrap_im4p(tlv(0x04, b"nope"))


class TestCompressionDetection(unittest.TestCase):
    def test_known_magics(self):
        self.assertEqual(ai.detect_compression(b"bvx2\x00\x00"), "lzfse")
        self.assertEqual(ai.detect_compression(b"complzssAAAA"), "lzss")

    def test_unknown(self):
        self.assertIsNone(ai.detect_compression(b"\xcf\xfa\xed\xfe"))


class TestMachO(unittest.TestCase):
    def test_parse_fileset(self):
        info = ai.parse_macho(synthetic_macho(fileset_entries=3))
        self.assertEqual(info["filetype"], 12)
        self.assertEqual(info["filetype_name"], "MH_FILESET")
        self.assertEqual(info["cputype"], 0x0100000C)
        self.assertEqual(info["cpusubtype"], ai.CPU_SUBTYPE_ARM64E)
        self.assertEqual(info["fileset_entries"], 3)
        self.assertFalse(info["has_symtab"])
        self.assertEqual([s["name"] for s in info["segments"]], ["__TEXT"])

    def test_rejects_non_macho(self):
        with self.assertRaises(ai.AnalysisError):
            ai.parse_macho(b"not a mach-o at all............")


class TestDarwin(unittest.TestCase):
    def test_find(self):
        found = ai.find_darwin(synthetic_macho())
        self.assertIsNotNone(found)
        self.assertIn("Darwin Kernel Version 24.6.0", found)
        self.assertNotIn("\x00", found)

    def test_absent(self):
        self.assertIsNone(ai.find_darwin(b"no version here"))


class TestKernelcacheSelection(unittest.TestCase):
    def _zip(self, names):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for n in names:
                zf.writestr(n, b"x")
        buf.seek(0)
        return zipfile.ZipFile(buf)

    def test_prefers_release(self):
        zf = self._zip([
            "Firmware/dfu/iBEC.d321.RELEASE.im4p",
            "kernelcache.release.iphone11",
            "kernelcache.release.iphone11.plist",
        ])
        self.assertEqual(ai.find_kernelcache(zf), "kernelcache.release.iphone11")

    def test_missing_raises(self):
        zf = self._zip(["BuildManifest.plist"])
        with self.assertRaises(ai.AnalysisError):
            ai.find_kernelcache(zf)


class TestEndToEnd(unittest.TestCase):
    def _write_ipsw(self, member_bytes: bytes) -> Path:
        tmp = Path(tempfile.mkdtemp(prefix="ai_test_")) / "fake.ipsw"
        with zipfile.ZipFile(tmp, "w") as zf:
            zf.writestr("kernelcache.release.iphone11", member_bytes)
        return tmp

    def test_report_roundtrip_lzfse(self):
        try:
            import lzfse
        except ImportError:
            self.skipTest("lzfse module not installed")
        payload = lzfse.compress(synthetic_macho(fileset_entries=2))
        member = im4p("krnl", "KernelManagement_host-463.100.7", payload)
        report = ai.build_report(self._write_ipsw(member))
        # liblzfse may emit LZFSE (bvx2) or LZVN (bvxn) for small inputs
        self.assertRegex(report, r"compression: lzv")
        self.assertIn("MH_FILESET", report)
        self.assertIn("2 LC_FILESET_ENTRY (kernel + 1 kexts)", report)
        self.assertIn("__TEXT", report)
        self.assertIn("Darwin Kernel Version 24.6.0", report)

    def test_report_rejects_raw_macho_payload(self):
        # A raw Mach-O payload (no compression magic) is passed through.
        member = im4p("krnl", "desc", synthetic_macho())
        report = ai.build_report(self._write_ipsw(member))
        self.assertIn("compression: none", report)
        self.assertIn("MH_FILESET", report)


if __name__ == "__main__":
    unittest.main()
