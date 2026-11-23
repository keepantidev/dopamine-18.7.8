import io
import struct
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))

import anchor_diff as ad  # noqa: E402
import func_align as fa  # noqa: E402


NOP = 0xD503201F
RET = 0xD65F03C0
BASE = 0xFFFFFFF007004000


def _words(*words):
    return b"".join(struct.pack("<I", word) for word in words)


def _branch(target, pc, link=False):
    return (0x94000000 if link else 0x14000000) | (
        ((target - pc) >> 2) & 0x03FFFFFF)


def _segment(base, size, fileoff=0, vmsize=None):
    return {"name": "__TEXT_EXEC", "vmaddr": base, "fileoff": fileoff,
            "filesize": size, "vmsize": size if vmsize is None else vmsize}


class TestDisasm(unittest.TestCase):
    def test_sliced_bytes_decode_at_virtual_address(self):
        target = BASE + 0x1000
        blob = _words(NOP, _branch(target, BASE + 4, link=True), RET)
        insns = ad.disasm(blob, BASE, len(blob))
        self.assertEqual(insns, [(BASE, "nop", ""),
                                 (BASE + 4, "bl", f"#{target:#x}"),
                                 (BASE + 8, "ret", "")])

    def test_only_requested_bytes_are_decoded(self):
        self.assertEqual(ad.disasm(_words(NOP, RET) + b"\xff", BASE, 4),
                         [(BASE, "nop", "")])

    def test_invalid_instruction_windows_are_rejected(self):
        cases = [
            (b"", BASE, 0),
            (_words(NOP), BASE, -4),
            (_words(NOP, RET), BASE, 6),
            (_words(NOP), BASE + 2, 4),
            (_words(NOP, RET)[:-1], BASE, 8),
            (b"", BASE, 4),
        ]
        for data, address, size in cases:
            with self.subTest(address=address, size=size, backing=len(data)):
                with self.assertRaises(ValueError):
                    ad.disasm(data, address, size)

    def test_disasm_does_not_stop_at_ret(self):
        insns = ad.disasm(_words(RET, NOP, RET), BASE, 12)
        self.assertEqual([insn[1] for insn in insns], ["ret", "nop", "ret"])
        self.assertEqual(insns[-1][0], BASE + 8)


class TestNormalize(unittest.TestCase):
    def test_large_nonaddress_constants_are_preserved(self):
        a = ad.normalize([(BASE, "mov", "x0, #0x12345678")], BASE, BASE + 4)
        b = ad.normalize([(BASE, "mov", "x0, #0x87654321")], BASE, BASE + 4)
        self.assertEqual(a, ["mov      x0, #0x12345678"])
        self.assertEqual(b, ["mov      x0, #0x87654321"])
        self.assertNotEqual(a, b)

    def test_nonbranch_constants_and_data_addresses_inside_window_are_retained(self):
        insns = [(0x1000, "add", "x0, x1, #0x1004"),
                 (0x1004, "adr", "x2, #0x1008"),
                 (0x1008, "ldr", "x3, #0x100c")]
        self.assertEqual(ad.normalize(insns, 0x1000, 0x1010),
                         ["add      x0, x1, #0x1004",
                          "adr      x2, #0x1008",
                          "ldr      x3, #0x100c"])

    def test_adrp_destination_registers_are_not_erased(self):
        # ADRP x0/x1, current page; only the destination register differs.
        a = ad.normalize(ad.disasm(_words(0x90000000), 0x1000, 4),
                         0x1000, 0x1004)
        b = ad.normalize(ad.disasm(_words(0x90000001), 0x1000, 4),
                         0x1000, 0x1004)
        self.assertEqual(a, ["adrp     x0, #0x1000"])
        self.assertEqual(b, ["adrp     x1, #0x1000"])
        self.assertNotEqual(a, b)

    def test_adrp_data_addresses_are_not_erased(self):
        a = ad.normalize([(0x1000, "adrp", "x0, #0x1000")], 0x1000, 0x1004)
        b = ad.normalize([(0x2000, "adrp", "x0, #0x2000")], 0x2000, 0x2004)
        self.assertIn("#0x1000", a[0])
        self.assertIn("#0x2000", b[0])
        self.assertNotEqual(a, b)

    def test_internal_branches_normalize_at_low_addresses(self):
        insns = [(0, "b", "#0x8"), (0xC, "b", "#0x0"),
                 (0x10, "bl", "#0x1c")]
        self.assertEqual(ad.normalize(insns, 0, 0x20),
                         ["b        @+8", "b        @-c", "bl       @+c"])

    def test_relocated_internal_branches_compare_equal(self):
        blob = _words(NOP, _branch(12, 4), RET, NOP)
        a = ad.normalize(ad.disasm(blob, 0, 16), 0, 16)
        b = ad.normalize(ad.disasm(blob, 0x2000, 16), 0x2000, 0x2010)
        self.assertEqual(a, b)
        self.assertEqual(a[1], "b        @+8")

    def test_mismatching_internal_branch_targets_remain_different(self):
        a = _words(_branch(8, 0), NOP, NOP, RET)
        b = _words(_branch(12, 0), NOP, NOP, RET)
        la = ad.normalize(ad.disasm(a, 0, 16), 0, 16)
        lb = ad.normalize(ad.disasm(b, 0, 16), 0, 16)
        self.assertEqual(la[0], "b        @+8")
        self.assertEqual(lb[0], "b        @+c")
        self.assertNotEqual(la, lb)

    def test_window_end_is_external_but_start_is_internal(self):
        insns = [(4, "b", "#0x0"), (8, "b", "#0x10")]
        self.assertEqual(ad.normalize(insns, 0, 16),
                         ["b        @-4", "b        #0x10"])

    def test_external_direct_targets_are_preserved(self):
        for mnemonic in ("b", "bl", "b.eq"):
            with self.subTest(mnemonic=mnemonic):
                a = ad.normalize([(4, mnemonic, "#0x100")], 0, 16)
                b = ad.normalize([(4, mnemonic, "#0x200")], 0, 16)
                self.assertIn("#0x100", a[0])
                self.assertIn("#0x200", b[0])
                self.assertNotEqual(a, b)

    def test_conditional_register_branches_retain_operands(self):
        for mnemonic in ("cbz", "cbnz"):
            with self.subTest(mnemonic=mnemonic):
                result = ad.normalize([(4, mnemonic, "x3, #0xc")], 0, 16)
                self.assertEqual(result[0].split(), [mnemonic, "x3,", "@+8"])

    def test_test_bit_branches_normalize_only_target_not_bit_number(self):
        # At low VAs the bit immediate also looks like an internal address.
        for mnemonic in ("tbz", "tbnz"):
            with self.subTest(mnemonic=mnemonic):
                result = ad.normalize([(4, mnemonic, "x3, #0x10, #0x1c")],
                                      0, 0x20)
                self.assertEqual(result[0].split(),
                                 [mnemonic, "x3,", "#0x10,", "@+18"])

    def test_indirect_calls_retain_registers(self):
        self.assertEqual(ad.normalize([(0, "blr", "x9")], 0, 16),
                         ["blr      x9"])


class TestWindowLines(unittest.TestCase):
    def test_file_offset_translation_and_exact_filesize_end(self):
        code = _words(RET, NOP, _branch(BASE + 0x1000, BASE + 8, True), RET)
        data = b"\xff" * 12 + code
        lo, hi, lines = ad.window_lines(
            data, [_segment(BASE, 16, fileoff=12, vmsize=0x1000)],
            BASE + 8, 4, 8)
        self.assertEqual((lo, hi), (BASE + 4, BASE + 16))
        self.assertEqual(lines, ["nop      ", f"bl       #{BASE + 0x1000:#x}",
                                 "ret      "])

    def test_window_cannot_cross_filesize_even_with_trailing_bytes(self):
        data = _words(NOP, NOP, NOP, RET)
        segs = [_segment(BASE, 8, vmsize=0x1000)]
        with self.assertRaisesRegex(SystemExit, "not inside one segment"):
            ad.window_lines(data, segs, BASE + 4, 0, 8)

    def test_window_in_zero_fill_is_rejected(self):
        with self.assertRaisesRegex(SystemExit, "not inside one segment"):
            ad.window_lines(_words(NOP, RET),
                            [_segment(BASE, 8, vmsize=0x1000)], BASE + 8, 0, 4)

    def test_window_cannot_span_two_adjacent_segments(self):
        segs = [_segment(BASE, 8), _segment(BASE + 8, 8, fileoff=8)]
        with self.assertRaisesRegex(SystemExit, "not inside one segment"):
            ad.window_lines(_words(NOP, NOP, NOP, RET), segs, BASE + 4, 0, 8)

    def test_declared_filesize_does_not_hide_truncated_backing(self):
        data = b"\xff" * 12 + _words(NOP, NOP, RET)[:-1]
        with self.assertRaises(ValueError):
            ad.window_lines(data, [_segment(BASE, 12, fileoff=12)], BASE, 0, 12)

    def test_negative_empty_and_misaligned_windows_are_rejected(self):
        for address, pre, post in [(BASE, -4, 4), (BASE, 2, 4),
                                   (BASE, 0, 0), (BASE, 0, -4),
                                   (BASE, 0, 6), (BASE + 2, 0, 4)]:
            with self.subTest(address=address, pre=pre, post=post):
                with self.assertRaises(ValueError):
                    ad.window_lines(_words(NOP, RET), [_segment(BASE, 8)],
                                    address, pre, post)


class TestPrefixResolution(unittest.TestCase):
    def test_unique_longest_prefix_returns_candidate_and_full_body(self):
        source = SimpleNamespace(lines_of_start={0x1000: ["a", "b", "c"]})
        body = ["a", "b", "changed", "later"]
        target = SimpleNamespace(lines_of_start={0x2000: ["a", "x"],
                                                0x3000: body,
                                                0x4000: ["unrelated"]})
        self.assertEqual(ad.resolve_by_prefix(source, target, 0x1000),
                         (0x3000, 2, body))

    def test_equal_best_prefixes_have_no_unique_candidate(self):
        source = SimpleNamespace(lines_of_start={0x1000: ["a", "b", "c"]})
        entries = [(0x2000, ["a", "b", "x"]),
                   (0x3000, ["a", "b", "y"]), (0x4000, ["a", "z"])]
        for ordered in (entries, list(reversed(entries))):
            with self.subTest(order=[address for address, _ in ordered]):
                target = SimpleNamespace(lines_of_start=dict(ordered))
                self.assertEqual(ad.resolve_by_prefix(source, target, 0x1000),
                                 (None, 2, []))

    def test_zero_common_prefix_does_not_select_unrelated_body(self):
        source = SimpleNamespace(lines_of_start={0x1000: ["a", "b"]})
        for bodies in ({0x2000: ["x"]}, {0x2000: ["x"], 0x3000: ["y"]}, {}):
            with self.subTest(bodies=bodies):
                target = SimpleNamespace(lines_of_start=bodies)
                self.assertEqual(ad.resolve_by_prefix(source, target, 0x1000),
                                 (None, 0, []))

    def test_missing_or_empty_source_has_no_candidate(self):
        target = SimpleNamespace(lines_of_start={0x2000: ["a"]})
        for bodies in ({}, {0x1000: []}):
            with self.subTest(bodies=bodies):
                source = SimpleNamespace(lines_of_start=bodies)
                self.assertEqual(ad.resolve_by_prefix(source, target, 0x1000),
                                 (None, 0, []))


class TestAnchorCLI(unittest.TestCase):
    def setUp(self):
        self.a, self.b = 0x1000, 0x2000
        self.argv = ["anchor_diff.py", "--kernel-a", "offline-a",
                     "--label-a", "A", "--kernel-b", "offline-b",
                     "--label-b", "B", "--call-a", hex(self.a + 8),
                     "--call-b", hex(self.b + 8), "--pre", "8", "--post", "8"]
        self.segs = [[_segment(self.a, 16)], [_segment(self.b, 16)]]

    def test_specified_anchor_call_difference_is_retained_with_earlier_bl(self):
        a = _words(_branch(0x9000, self.a, True), NOP,
                   _branch(0xA000, self.a + 8, True), RET)
        b = _words(_branch(0x9000, self.b, True), NOP,
                   _branch(0xB000, self.b + 8, True), RET)
        out = io.StringIO()
        with patch.object(Path, "read_bytes", side_effect=[a, b]) as reads, \
                patch("verify_inpcb_offsets.parse_segments",
                      side_effect=self.segs) as segments, \
                patch.object(sys, "argv", self.argv), patch.object(sys, "stdout", out):
            ad.main()
        self.assertEqual(reads.call_count, 2)
        self.assertEqual(segments.call_args_list, [call(a), call(b)])
        self.assertIn("call 0x1008 <-> 0x2008", out.getvalue())
        self.assertIn("DIFFERS", out.getvalue())
        self.assertIn("#0xa000", out.getvalue())
        self.assertIn("#0xb000", out.getvalue())

    def test_earlier_calls_are_not_replaced_by_selected_anchor(self):
        a = _words(_branch(0x9000, self.a, True), NOP,
                   _branch(0xA000, self.a + 8, True), RET)
        b = _words(_branch(0x9100, self.b, True), NOP,
                   _branch(0xA000, self.b + 8, True), RET)
        out = io.StringIO()
        with patch.object(Path, "read_bytes", side_effect=[a, b]), \
                patch("verify_inpcb_offsets.parse_segments", side_effect=self.segs), \
                patch.object(sys, "argv", self.argv), patch.object(sys, "stdout", out):
            ad.main()
        self.assertIn("DIFFERS", out.getvalue())
        self.assertIn("#0x9000", out.getvalue())
        self.assertIn("#0x9100", out.getvalue())

    def test_earlier_bl_cannot_validate_a_noncall_at_specified_anchor(self):
        a = _words(_branch(0x9000, self.a, True), NOP,
                   _branch(0xA000, self.a + 8, True), RET)
        b = _words(_branch(0x9000, self.b, True), NOP, NOP, RET)
        for left, right in ((a, b), (a[:8] + _words(NOP, RET),
                                    b[:8] + _words(_branch(0xA000, self.b + 8, True), RET))):
            with self.subTest(left_anchor=left[8:12], right_anchor=right[8:12]):
                with patch.object(Path, "read_bytes", side_effect=[left, right]), \
                        patch("verify_inpcb_offsets.parse_segments", side_effect=self.segs), \
                        patch.object(sys, "argv", self.argv), \
                        patch.object(sys, "stdout", io.StringIO()):
                    with self.assertRaisesRegex(SystemExit, "specified anchor addresses"):
                        ad.main()

    def test_call_b_is_required_without_resolve_before_reading_files(self):
        argv = self.argv[:11]
        err = io.StringIO()
        with patch.object(sys, "argv", argv), patch.object(sys, "stderr", err), \
                patch.object(Path, "read_bytes") as reads:
            with self.assertRaises(SystemExit) as raised:
                ad.main()
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("--call-b is required unless --resolve is set", err.getvalue())
        reads.assert_not_called()

    def test_resolve_parses_without_dummy_call_b(self):
        argv = self.argv[:11] + ["--resolve", "--quiet"]
        source = SimpleNamespace(lines_of_start={self.a + 8: ["a", "b", "c"]},
                                 span_of=Mock(return_value=(self.a + 8, self.a + 20)))
        target = SimpleNamespace(lines_of_start={self.b: ["a", "b", "changed"]},
                                 span_of=Mock(return_value=(self.b, self.b + 12)))
        out = io.StringIO()
        with patch.object(Path, "read_bytes", side_effect=[b"A", b"B"]) as reads, \
                patch("verify_inpcb_offsets.parse_segments", side_effect=self.segs), \
                patch("vm_map_gate.load_scan", side_effect=[source, target]) as scans, \
                patch.object(sys, "argv", argv), patch.object(sys, "stdout", out):
            ad.main()
        self.assertEqual(reads.call_count, 2)
        self.assertEqual(scans.call_args_list, [call(Path("offline-a")),
                                               call(Path("offline-b"))])
        source.span_of.assert_called_once_with(self.a + 8)
        target.span_of.assert_called_once_with(self.b)
        self.assertIn("common prefix: 2 insn", out.getvalue())
        self.assertIn("heuristic candidate, not equivalence proof", out.getvalue())


class TestFuncAlignCLI(unittest.TestCase):
    def test_explicit_size_includes_late_difference_after_early_ret(self):
        # MOVZ w0, #imm, lsl #16: large constants, not data addresses.
        a = _words(NOP, RET, 0x52A00000 | (0x1234 << 5), RET)
        b = _words(NOP, RET, 0x52A00000 | (0x5678 << 5), RET)
        sa, sb = [_segment(0x1000, 16)], [_segment(0x2000, 16)]
        argv = ["func_align.py", "--kernel-a", "offline-a", "--label-a", "A",
                "--kernel-b", "offline-b", "--label-b", "B",
                "--func-a", "0x1000", "--func-b", "0x2000", "--size", "0x10"]
        out = io.StringIO()
        with patch.object(Path, "read_bytes", side_effect=[a, b]) as reads, \
                patch.object(fa, "parse_segments", side_effect=[sa, sb]) as segments, \
                patch.object(fa, "window_lines", wraps=ad.window_lines) as windows, \
                patch.object(sys, "argv", argv), patch.object(sys, "stdout", out):
            self.assertEqual(fa.main(), 0)
        self.assertEqual(reads.call_count, 2)
        self.assertEqual(segments.call_args_list, [call(a), call(b)])
        self.assertEqual(windows.call_args_list,
                         [call(a, sa, 0x1000, 0, 16), call(b, sb, 0x2000, 0, 16)])
        self.assertIn("A: 4 instructions (16 B)", out.getvalue())
        self.assertIn("B: 4 instructions (16 B)", out.getvalue())
        self.assertIn("window: DIFFERS", out.getvalue())
        self.assertIn("#0x12340000", out.getvalue())
        self.assertIn("#0x56780000", out.getvalue())


if __name__ == "__main__":
    unittest.main()
