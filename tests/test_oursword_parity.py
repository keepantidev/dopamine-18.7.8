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
        self.assertTrue(checks["marker scan is not bounded by the oracle name"].ok)
        self.assertTrue(checks["the scan condition does not stop at the first hit"].ok)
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
        """The E25 bug: aborting the scan as soon as a hit is found."""
        checks = self._parity_with_modified_source(
            "while (searchStartIdx + FRESH_SOCKET_MARKER_LEN <= OOB_SIZE) {",
            "while (marker != NULL && searchStartIdx + FRESH_SOCKET_MARKER_LEN <= OOB_SIZE) {",
        )
        failed = [c.name for c in checks if not c.ok]
        self.assertIn("the scan condition does not stop at the first hit", failed)

    def test_blind_spot_step_detected(self):
        """A fixed 0x400 step skips an occurrence that sits earlier in the window."""
        checks = self._parity_with_modified_source(
            "searchStartIdx = markerOffset + 1;",
            "searchStartIdx += 0x400;",
        )
        failed = [c.name for c in checks if not c.ok]
        self.assertIn("marker scan resumes at the next occurrence of the marker", failed)

    def test_wrong_marker_constant_detected(self):
        checks = self._parity_with_modified_source(
            "static const uint64_t freshIcmp6SocketMarker = 0x0000ffffffffffff;",
            "static const uint64_t freshIcmp6SocketMarker = 0x0000fffffffffffe;",
        )
        self.assertFalse([c for c in checks if c.name.startswith("constant corrupted filter marker")][0].ok)

    def test_the_neighbour_probe_cannot_be_bypassed(self):
        """The read-only probe of the neighbour must stay in front of the write."""
        checks = self._parity_with_modified_source(
            "neighbourPcb + INPCB_GENCNT_OFF",
            "neighbourPcb + 0x100",
        )
        failed = [c.name for c in checks if not c.ok]
        self.assertIn("the neighbour is probed read-only before anything is corrupted", failed)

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
            "uint64_t candidateStart = markerOffset - (inpcbIcmp6filtOff + 0x8);",
            "uint64_t candidateStart = markerOffset - inpcbIcmp6filtOff;",
        )
        failed = [c.name for c in checks if not c.ok]
        self.assertIn("inpcb base derived from the filter marker (filter_offset - (icmp6filt + 8))", failed)

    def test_a_marker_that_is_not_the_reference_one_is_detected(self):
        """The scan marker must stay the reference's own corrupted_filter_marker."""
        checks = self._parity_with_modified_source(
            "static const uint64_t freshIcmp6SocketMarker = 0x0000ffffffffffff;",
            "static const uint64_t freshIcmp6SocketMarker = 0xffffffffffff0000;",
        )
        failed = [c.name for c in checks if not c.ok]
        self.assertIn("the scan marker is the reference's own corrupted_filter_marker value (E28)", failed)


if __name__ == "__main__":
    unittest.main()
