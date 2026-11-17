import os
import struct
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS = REPO_ROOT / "tools"
sys.path.insert(0, str(TOOLS))

import socket_info_probe as sip  # noqa: E402


# arm64e encodings used by the synthetic image below
def _add_sp(rd: int, imm: int) -> int:
    """add x<rd>, sp, #imm"""
    return 0x91000000 | (imm << 10) | (31 << 5) | rd


def _mov_x(rd: int, rm: int) -> int:
    """mov x<rd>, x<rm>  (orr x<rd>, xzr, x<rm>)"""
    return 0xAA000000 | (rm << 16) | (31 << 5) | rd


def _mov_w_imm(rd: int, imm: int) -> int:
    """mov w<rd>, #imm"""
    return 0x52800000 | (imm << 5) | rd


def _bl(target: int, pc: int = 0) -> int:
    """bl target, the instruction sits at `pc` (the encoding is PC-relative)"""
    return 0x94000000 | (((target - pc) >> 2) & 0x03FFFFFF)


class TestMemoryAccess(unittest.TestCase):
    """The gencnt lives in the inpcb, not in a stack slot."""

    def test_register_plus_immediate(self):
        self.assertEqual(sip.mem_access("x8, [x20, #0x78]"), ("x20", 0x78))
        self.assertEqual(sip.mem_access("x0, [x1]"), ("x1", 0))
        self.assertEqual(sip.mem_access("x19, [x5, #0xf8]"), ("x5", 0xF8))

    def test_stack_base_is_rejected(self):
        self.assertIsNone(sip.mem_access("x8, [sp, #0x78]"))

    def test_indexed_form_is_rejected(self):
        self.assertIsNone(sip.mem_access("x8, [x20, x5]"))
        self.assertIsNone(sip.mem_access("x8, [x20, x5, lsl #3]"))

    def test_non_memory_operand_is_rejected(self):
        self.assertIsNone(sip.mem_access("x8, x20"))


class TestCopyoutSiteRecognition(unittest.TestCase):
    """The copyout shape must be found, and only that shape."""

    BASE = 0xFFFFFFF007004000

    def _image(self, words):
        blob = b"".join(struct.pack("<I", w) for w in words)
        segs = [{"name": "__TEXT_EXEC", "vmaddr": self.BASE,
                 "fileoff": 0, "filesize": len(blob)}]
        return blob, segs

    @staticmethod
    def _shape(size, target, x1=5, src="sp", base=0xFFFFFFF007004000):
        """The five instructions the probe looks at:
        <pre>, add x0, sp, #K, mov x1, xN, mov w2, #SIZE, bl TARGET."""
        pre = _mov_x(9, 9)
        add = _add_sp(0, 0x10) if src == "sp" else _mov_x(0, 6)
        return [pre, add, _mov_x(1, x1), _mov_w_imm(2, size),
                _bl(target, base + 16)]

    def test_recognised_shape(self):
        target = self.BASE + 0x1000
        words = self._shape(0x318, target)
        blob, segs = self._image(words)
        sites = sip.copyout_sites(blob, segs)
        self.assertEqual(len(sites), 1)
        self.assertEqual(sites[0]["size"], 0x318)
        self.assertEqual(sites[0]["target"], target)

    def test_wrong_size_is_measured_not_assumed(self):
        target = self.BASE + 0x1000
        words = self._shape(0x300, target)
        blob, segs = self._image(words)
        sites = sip.copyout_sites(blob, segs)
        self.assertEqual(len(sites), 1)
        self.assertEqual(sites[0]["size"], 0x300)

    def test_shape_without_the_copy_register_is_ignored(self):
        target = self.BASE + 0x1000
        words = self._shape(0x318, target, x1=3)
        words[2] = _mov_x(3, 5)          # the copy register is x3, not x1
        blob, segs = self._image(words)
        self.assertEqual(sip.copyout_sites(blob, segs), [])

    def test_shape_without_a_stack_source_is_ignored(self):
        target = self.BASE + 0x1000
        words = self._shape(0x318, target, src="reg")
        blob, segs = self._image(words)
        self.assertEqual(sip.copyout_sites(blob, segs), [])

    def test_shape_without_a_call_is_ignored(self):
        words = self._shape(0x318, self.BASE + 0x1000)
        words[4] = _mov_x(4, 7)
        blob, segs = self._image(words)
        self.assertEqual(sip.copyout_sites(blob, segs), [])


class TestLayoutArithmetic(unittest.TestCase):
    """The offsets the exploit hardcodes must be the ones the headers state."""

    def test_offsets(self):
        self.assertEqual(sip.EXPECTED_GENCNT_IN_SOCKET_INFO, 0xF8)
        self.assertEqual(sip.EXPECTED_INPCB_GENCNT, 0x78)
        self.assertEqual(sip.EXPECTED_GENCNT_IN_SOCKET_FDINFO, 0x110)

    def test_the_three_offsets_add_up(self):
        psi = 0x18  # sizeof(struct proc_fileinfo)
        self.assertEqual(psi + sip.EXPECTED_GENCNT_IN_SOCKET_INFO,
                         sip.EXPECTED_GENCNT_IN_SOCKET_FDINFO)


@unittest.skipUnless(os.environ.get("DOPAMINE_KERNELCACHE"),
                     "set DOPAMINE_KERNELCACHE to a decompressed kernelcache")
class TestRealKernel(unittest.TestCase):
    """The layout must be measured out of the kernel image, not assumed."""

    def _probe(self):
        path = Path(os.environ["DOPAMINE_KERNELCACHE"])
        return sip.probe(path, path.name)

    def test_the_layout_is_found(self):
        rep = self._probe()
        self.assertTrue(rep["sites"], "no socket_fdinfo copyout site found")
        best = rep["best"]
        self.assertIsNotNone(best)

    def test_socket_fdinfo_size(self):
        best = self._probe()["best"]
        self.assertEqual(best["size"], 0x318)

    def test_the_gencnt_lands_where_the_exploit_reads_it(self):
        best = self._probe()["best"]
        self.assertEqual(best["psi_offset"], 0x18)
        self.assertEqual(best["gencnt_load_off"], sip.EXPECTED_INPCB_GENCNT)
        self.assertEqual(best["gencnt_store_off"],
                         sip.EXPECTED_GENCNT_IN_SOCKET_INFO)
        self.assertEqual(best["gencnt_in_buffer"],
                         sip.EXPECTED_GENCNT_IN_SOCKET_FDINFO)

    def test_the_gencnt_is_read_from_the_inpcb(self):
        best = self._probe()["best"]
        self.assertTrue(best["gencnt_load_addrs"])
        self.assertTrue(best["gencnt_store_addrs"])


if __name__ == "__main__":
    unittest.main()
