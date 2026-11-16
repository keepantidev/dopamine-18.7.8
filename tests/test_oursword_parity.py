import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS = REPO_ROOT / "tools"
sys.path.insert(0, str(TOOLS))

import oursword_parity as op  # noqa: E402


class TestParityAgainstReference(unittest.TestCase):
    def test_all_checks_pass(self):
        checks = op.parity_checks()
        failed = [c.name for c in checks if not c.ok]
        self.assertEqual(failed, [], f"parity checks failed: {failed}")

    def test_report_is_in_parity(self):
        report = op.build_report(op.parity_checks())
        self.assertIn("RESULT: IN PARITY", report)

    def test_field_sets_match_the_reference(self):
        checks = {c.name: c for c in op.parity_checks()}
        self.assertTrue(checks["read field set identical to reference"].ok)
        self.assertTrue(checks["written field set identical to reference"].ok)
        self.assertTrue(checks["only socket.usecount and inpcb.icmp6filt are written"].ok)

    def test_scan_rule_is_stricter_than_the_reference(self):
        """Our module must keep scanning; the reference stops at the first hit."""
        checks = {c.name: c for c in op.parity_checks()}
        self.assertTrue(checks["marker scan keeps scanning after a name hit without a marker"].ok)
        ref = checks["reference scan rule recorded (DarkSword stops at the first name hit)"]
        self.assertTrue(ref.ok)
        self.assertIn("found", ref.detail)


class TestParityCatchesDivergence(unittest.TestCase):
    """The checker must not be vacuous: reintroduce bugs and see it fire."""

    def _parity_with_modified_source(self, old: str, new: str):
        src = op.OURSWORD_M.read_text(encoding="utf-8")
        self.assertIn(old, src)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td) / "OurSword.m"
            tmp.write_text(src.replace(old, new), encoding="utf-8")
            return op.parity_checks(oursword_m=tmp)

    def test_search_loop_bug_detected(self):
        """The E25 bug: aborting the scan as soon as the oracle name is found."""
        checks = self._parity_with_modified_source(
            "while (searchStartIdx < OOB_SIZE) {",
            "while (found != NULL && searchStartIdx < OOB_SIZE) {",
        )
        failed = [c.name for c in checks if not c.ok]
        self.assertIn("marker scan keeps scanning after a name hit without a marker", failed)

    def test_blind_spot_step_detected(self):
        """A fixed 0x400 step skips an occurrence that sits earlier in the window."""
        checks = self._parity_with_modified_source(
            "searchStartIdx = foundOffset + 1;",
            "searchStartIdx += 0x400;",
        )
        failed = [c.name for c in checks if not c.ok]
        self.assertIn("marker scan resumes at the next occurrence of the oracle", failed)

    def test_wrong_marker_constant_detected(self):
        checks = self._parity_with_modified_source(
            "uint64_t corruptedFilterMarker = 0x0000ffffffffffff;",
            "uint64_t corruptedFilterMarker = 0x0000fffffffffffe;",
        )
        self.assertFalse([c for c in checks if c.name.startswith("constant corrupted filter marker")][0].ok)

    def test_extra_kernel_write_detected(self):
        """Writing an extra kernel field must break parity with the reference."""
        checks = self._parity_with_modified_source(
            "    early_kwrite64(rwSocketPcb + koffsetof(inpcb, icmp6filt) + 8, 0);",
            "    early_kwrite64(rwSocketPcb + koffsetof(inpcb, icmp6filt) + 8, 0);\n"
            "    early_kwrite64(rwSocketPcb + koffsetof(inpcb, pcbinfo), 0);",
        )
        failed = [c.name for c in checks if not c.ok]
        self.assertIn("written field set identical to reference", failed)

    def test_broken_pcb_derivation_detected(self):
        checks = self._parity_with_modified_source(
            "candidateStart = filterOffset - (inpcbIcmp6filtOff + 0x8);",
            "candidateStart = filterOffset - inpcbIcmp6filtOff;",
        )
        failed = [c.name for c in checks if not c.ok]
        self.assertIn("inpcb base derived from the filter marker (filter_offset - (icmp6filt + 8))", failed)


if __name__ == "__main__":
    unittest.main()
