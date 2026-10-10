import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS = REPO_ROOT / "tools"
sys.path.insert(0, str(TOOLS))

import verify_oursword as vw  # noqa: E402


class TestOurSwordConformance(unittest.TestCase):
    def test_all_checks_pass(self):
        checks = vw.verify()
        failed = [c.name for c in checks if not c.ok]
        self.assertEqual(failed, [], f"conformance checks failed: {failed}")

    def test_report_is_conformant(self):
        report = vw.build_report(vw.verify())
        self.assertIn("RESULT: CONFORMANT", report)

    def test_no_guessed_offsets_constraint(self):
        """Every koffsetof field used must exist in info.h."""
        checks = {c.name: c for c in vw.verify()}
        self.assertTrue(checks["all koffsetof fields exist in info.h"].ok)
        self.assertTrue(
            checks["info.h has no inpcb.inp_gencnt (so 0x78 must be pinned)"].ok
        )


class TestVerifierCatchesDrift(unittest.TestCase):
    """The verifier must not be vacuous: a wrong constant must fail."""

    def _verify_with_modified_source(self, old: str, new: str):
        src = vw.OURSWORD_M.read_text(encoding="utf-8")
        self.assertIn(old, src)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td) / "OurSword.m"
            tmp.write_text(src.replace(old, new), encoding="utf-8")
            return vw.verify(oursword_m=tmp)

    def test_wrong_oob_offset_detected(self):
        checks = self._verify_with_modified_source(
            "#define OOB_OFFSET    0x100", "#define OOB_OFFSET    0x200"
        )
        self.assertFalse([c for c in checks if c.name == "constant OOB_OFFSET == 0x100"][0].ok)

    def test_bad_koffsetof_field_detected(self):
        checks = self._verify_with_modified_source(
            "koffsetof(inpcb, icmp6filt)", "koffsetof(inpcb, not_a_real_field)"
        )
        self.assertFalse([c for c in checks if c.name == "all koffsetof fields exist in info.h"][0].ok)


if __name__ == "__main__":
    unittest.main()
