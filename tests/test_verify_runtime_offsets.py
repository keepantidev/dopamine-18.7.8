import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS = REPO_ROOT / "tools"
sys.path.insert(0, str(TOOLS))

import verify_runtime_offsets as vro  # noqa: E402

INFO_C = REPO_ROOT / "BaseBin" / "libjailbreak" / "src" / "info.c"


class TestInstructionDecoders(unittest.TestCase):
    """The decoders must read Apple's encodings, not guessed bit patterns.

    The words below are taken verbatim from the 18.7.8 (22H352) XS kernelcache:

      fffffff0081a3098: adrp x8, #0xfffffff007a5f000
      fffffff0081a309c: add  x8, x8, #0x800
      fffffff0081a30a0: str  x8, [x20, #0x68]
      fffffff008181524: ldp  x14, x15, [x16, #0x38]
      fffffff008181530: ldr  w11, [x19, #0x254]
      fffffff008180780: ldr  x8, [x19, #0x58]
      fffffff00818078c: str  x8, [x19, #0x78]
      fffffff007fdb9d0: add  x9, x17, #0x20
      fffffff007fdb9d4: str  x9, [x8, #0x28]
    """

    def test_adrp_page(self):
        self.assertEqual(vro._adrp_target(0x90FFC5E8, 0xFFFFFFF0081A3098),
                         0xFFFFFFF007A5F000)

    def test_adrp_ignores_other_words(self):
        self.assertIsNone(vro._adrp_target(0x91200108, 0xFFFFFFF0081A309C))

    def test_add_immediate(self):
        self.assertEqual(vro._add_imm(0x91200108), (8, 8, 0x800))

    def test_store_immediate(self):
        self.assertEqual(vro._str_imm(0xF9003688), (8, 20, 0x68))

    def test_load_pair(self):
        self.assertEqual(vro._ldp_imm(0xA943CC16), 0x38)

    def test_load_word_is_scaled_by_four(self):
        self.assertEqual(vro._ldrs_imm(0xB9425668), (8, 19, 0x254))

    def test_load_quadword_is_scaled_by_eight(self):
        self.assertEqual(vro._ldrs_imm(0xF9402E68), (8, 19, 0x58))

    def test_store_quadword(self):
        self.assertEqual(vro._strs_imm(0xF9003E88), (8, 20, 0x78))

    def test_add_immediate_in_bytes(self):
        self.assertEqual(vro._add_imm_bytes(0x91000508), (8, 8, 1))
        self.assertEqual(vro._add_imm_bytes(0x91008129), (9, 9, 0x20))

    def test_shifted_add_uses_the_shifted_immediate(self):
        # add x0, x0, #1, lsl #12 -> 0x1000
        word = 0x11000000 | (1 << 10) | (1 << 22)
        self.assertEqual(vro._add_imm_bytes(word), (0, 0, 0x1000))

    def test_store_immediate_ignores_32bit_form(self):
        # str w0, [x0, #0x68] is not the 64-bit store the tool looks for
        self.assertIsNone(vro._str_imm(0xB9003680))

    def test_compare_immediate(self):
        # fffffff00822c2b0: cmp w8, #0x3a   (IPPROTO_ICMPV6)
        # fffffff00822c2d4: cmp w9, #0x12   (ICMP6_FILTER)
        self.assertEqual(vro._cmp_imm(0x7100E91F), (8, 0x3A))
        self.assertEqual(vro._cmp_imm(0x7100493F), (9, 0x12))

    def test_compare_ignores_a_real_subtraction(self):
        # subs w0, w1, #0x3a is not a compare
        self.assertIsNone(vro._cmp_imm(0x7100E91E))

    def test_compare_ignores_other_instructions(self):
        self.assertIsNone(vro._cmp_imm(0xF9402E68))
        self.assertIsNone(vro._cmp_imm(0xD3400000))

    def test_store_word_is_scaled_by_four(self):
        # fffffff00822c6cc: str  w8, [x19, #0x150]
        self.assertEqual(vro._strw_imm(0xB9015268), (8, 19, 0x150))

    def test_store_halfword_is_scaled_by_two(self):
        # fffffff00822c6c4: strh w8, [x19, #0x154]
        self.assertEqual(vro._strh_imm(0x7902AA68), (8, 19, 0x154))

    def test_store_halfword_ignores_the_word_form(self):
        self.assertIsNone(vro._strh_imm(0xB9015268))

    def test_move_immediate_reads_the_32bit_form(self):
        # fffffff00822c6c0: movz w8, #0xffff     -> 0x0000ffff
        # fffffff00822c6c8: movn w8, #0           -> 0xffffffff
        # fffffff00822c6b8: movz w8, #0x3a
        self.assertEqual(vro._mov_imm32(0x529FFFE8), (8, 0xFFFF))
        self.assertEqual(vro._mov_imm32(0x12800008), (8, 0xFFFFFFFF))
        self.assertEqual(vro._mov_imm32(0x52800748), (8, 0x3A))

    def test_move_immediate_ignores_the_64bit_form(self):
        self.assertIsNone(vro._mov_imm32(0xD2800008))

    def test_move_immediate_ignores_other_instructions(self):
        self.assertIsNone(vro._mov_imm32(0xF9003E88))
        self.assertIsNone(vro._mov_imm32(0xB9015268))


class TestKernelCacheReader(unittest.TestCase):
    """The Mach-O reader must translate between file offsets and vmaddrs."""

    def _build(self):
        # one __TEXT segment at 0xfffffff007004000, one __DATA at 0xfffffff007100000
        seg_cmds = []
        for name, vmaddr, vmsize, fileoff, filesize in (
                ("__TEXT", 0xFFFFFFF007004000, 0x1000, 0, 0x1000),
                ("__DATA", 0xFFFFFFF007100000, 0x1000, 0x1000, 0x1000)):
            cmd = struct.pack("<II", vro.LC_SEGMENT_64, 72)
            cmd += name.encode().ljust(16, b"\0")
            cmd += struct.pack("<QQQQ", vmaddr, vmsize, fileoff, filesize)
            cmd += struct.pack("<iiII", 7, 5, 0, 0)
            seg_cmds.append(cmd)
        payload = b"".join(seg_cmds)
        header = struct.pack("<8I", vro.MH_MAGIC_64, 0x0100000C, 0, 12,
                             len(seg_cmds), len(payload), 0, 0)
        body = bytearray(0x2000)
        body[0:len(header)] = header
        body[32:32 + len(payload)] = payload
        body[0x40:0x48] = b"HELLO\0\0\0"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "synthetic.decompressed"
            path.write_bytes(bytes(body))
            yield vro.KernelCache(path)

    def test_segments_are_parsed(self):
        for kc in self._build():
            self.assertEqual([s.name for s in kc.segments], ["__TEXT", "__DATA"])
            self.assertEqual(kc.header_vmaddr, 0xFFFFFFF007004000)

    def test_address_translation_round_trips(self):
        for kc in self._build():
            off = kc.vm_to_off(0xFFFFFFF007100040)
            self.assertEqual(off, 0x1040)
            self.assertEqual(kc.off_to_vm(off), 0xFFFFFFF007100040)
            self.assertIsNone(kc.vm_to_off(0xFFFFFFF009000000))
            self.assertIsNone(kc.off_to_vm(0x9999))

    def test_cstring_and_banner(self):
        for kc in self._build():
            self.assertEqual(kc.cstring_at_off(0x40), "HELLO")
            self.assertEqual(kc.kernel_version(), "")

    def test_find_bytes(self):
        for kc in self._build():
            self.assertEqual(kc.find_bytes(b"HELLO"), [0x40])


class TestLibjailbreakTable(unittest.TestCase):
    """The table libjailbreak hands to the exploit must be read from its source."""

    SNIPPET = """
    void jbinfo_initialize_hardcoded_offsets(void) {
    \tif (strcmp(darwinVersion, "23.0.0") >= 0) {
    \t\tgSystemInfo.kernelStruct.inpcb.list_next = 0x20;
    \t\tif (strcmp(darwinVersion, "23.4.0") >= 0) {
    \t\t\tgSystemInfo.kernelStruct.socket.usecount = 0x254;
    \t\t}
    \t\telse {
    \t\t\tgSystemInfo.kernelStruct.socket.usecount = 0x24c;
    \t\t}
    \t}
    \tif (isArm64e) {
    \t\tgSystemInfo.kernelStruct.task.task_can_transfer_memory_ownership = 0x568;
    \t}
    }
    """

    def _parse(self, darwin):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "info.c"
            path.write_text(self.SNIPPET, encoding="utf-8")
            return vro.parse_libjailbreak_offsets(path, darwin)

    def test_newest_guard_wins(self):
        table = self._parse("24.6.0")
        self.assertEqual(table["inpcb.list_next"], 0x20)
        self.assertEqual(table["socket.usecount"], 0x254)

    def test_else_branch_is_used_for_older_darwin(self):
        table = self._parse("23.2.0")
        self.assertEqual(table["socket.usecount"], 0x24C)

    def test_guard_below_the_threshold_is_skipped(self):
        table = self._parse("22.6.0")
        self.assertNotIn("inpcb.list_next", table)
        self.assertNotIn("socket.usecount", table)

    def test_unknown_guards_are_skipped(self):
        # isArm64e is not a Darwin version guard, so its value stays unknown
        self.assertNotIn("task.task_can_transfer_memory_ownership", self._parse("24.6.0"))

    def test_real_table_matches_the_expected_offsets(self):
        table = vro.parse_libjailbreak_offsets(INFO_C, "24.6.0")
        for field, value in vro.EXPECTED.items():
            key = vro.LIBAILBREAK_KEY.get(field, field)
            self.assertIn(key, table, "%s missing from the parsed table" % key)
            self.assertEqual(table[key], value, "%s disagrees" % key)

    def test_usecount_key_is_aliased(self):
        self.assertEqual(vro.LIBAILBREAK_KEY["socket.so_usecount"], "socket.usecount")

    def test_version_transitions(self):
        """The three usecount values must follow the guards of info.c."""
        table = lambda d: vro.parse_libjailbreak_offsets(INFO_C, d)
        self.assertEqual(table("21.6.0")["socket.usecount"], 0x228)
        self.assertEqual(table("22.6.0")["socket.usecount"], 0x22C)
        self.assertEqual(table("23.0.0")["socket.usecount"], 0x22C)
        self.assertEqual(table("23.1.0")["socket.usecount"], 0x24C)
        self.assertEqual(table("23.4.0")["socket.usecount"], 0x254)
        self.assertEqual(table("24.6.0")["socket.usecount"], 0x254)

    def test_icmp6filt_moves_with_the_version(self):
        table = lambda d: vro.parse_libjailbreak_offsets(INFO_C, d)
        self.assertEqual(table("23.0.0")["inpcb.icmp6filt"], 0x150)
        self.assertEqual(table("23.1.0")["inpcb.icmp6filt"], 0x148)
        self.assertEqual(table("24.6.0")["inpcb.icmp6filt"], 0x148)


@unittest.skipUnless(os.environ.get("DOPAMINE_KERNELCACHE"),
                     "set DOPAMINE_KERNELCACHE to a decompressed kernelcache")
class TestRealKernel(unittest.TestCase):
    """Every runtime offset must be proven by the kernel image itself."""

    def test_all_checks_pass(self):
        path = Path(os.environ["DOPAMINE_KERNELCACHE"])
        kc = vro.KernelCache(path)
        table = vro.parse_libjailbreak_offsets(INFO_C, "24.6.0")
        checks = vro.check_kernel(kc, table)
        failed = [c for c in checks if not c["ok"]]
        self.assertEqual(failed, [], "\n".join(
            "%s: %s" % (c["check"], c["detail"]) for c in failed))

    def test_proven_offsets(self):
        path = Path(os.environ["DOPAMINE_KERNELCACHE"])
        kc = vro.KernelCache(path)
        table = vro.parse_libjailbreak_offsets(INFO_C, "24.6.0")
        proven = {}
        for c in vro.check_kernel(kc, table):
            if c["check"].startswith("instruction_proves_"):
                proven[c["check"][len("instruction_proves_"):]] = c["detail"]
        for field in ("inpcb_pcbinfo", "inpcb_socket", "socket_so_usecount",
                      "inpcb_list_next", "inpcb_list_prev",
                      "inpcb_inp_gencnt", "inpcbinfo_ipi_gencnt",
                      "inpcb_icmp6filt", "inpcb_inp6_cksum", "inpcb_inp6_hops"):
            self.assertIn(field, proven)

    def test_the_fresh_socket_marker_is_proven(self):
        path = Path(os.environ["DOPAMINE_KERNELCACHE"])
        kc = vro.KernelCache(path)
        table = vro.parse_libjailbreak_offsets(INFO_C, "24.6.0")
        checks = {c["check"]: c for c in vro.check_kernel(kc, table)}
        marker = checks["fresh_socket_marker_is_0000ffffffffffff"]
        self.assertTrue(marker["ok"], marker["detail"])


if __name__ == "__main__":
    unittest.main()
