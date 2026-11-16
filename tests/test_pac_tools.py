import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS = REPO_ROOT / "tools"
sys.path.insert(0, str(TOOLS))

import pac_field_census as pfc  # noqa: E402
import ptrauth_discriminator as ptd  # noqa: E402


class TestDiscriminator(unittest.TestCase):
    """The discriminator algorithm, checked against ground truths."""

    def test_known_xnu_discriminators(self):
        # XNU's own hardcoded value (osfmk/arm64/proc_reg.h)
        self.assertEqual(ptd.string_discriminator("recover"), 0x1E02)
        # the two fields the VM path of the technique touches
        self.assertEqual(ptd.string_discriminator("_vm_map.pmap"), 0x250C)
        self.assertEqual(ptd.string_discriminator("task.map"), 0x5EF8)

    def test_result_is_in_range(self):
        for text in ("a", "task.map", "_vm_map.pmap", "x" * 40):
            d = ptd.string_discriminator(text)
            self.assertGreaterEqual(d, 1)
            self.assertLessEqual(d, 0xFFFF)

    def test_long_string_uses_the_tail_block(self):
        """A string >= 8 bytes must not be hashed as its length only."""
        self.assertNotEqual(ptd.string_discriminator("task.mapX"),
                            ptd.string_discriminator("task.mapY"))

    def test_table_covers_the_xnu_types(self):
        table = ptd.build_table()
        self.assertIn(0x250C, table)
        self.assertIn("_vm_map.pmap", table[0x250C])
        self.assertIn(0x5EF8, table)
        self.assertIn("task.map", table[0x5EF8])


class TestSplitOps(unittest.TestCase):
    """The operand splitter must not break memory operands."""

    def test_memory_operand_with_offset(self):
        self.assertEqual(pfc.split_ops("x16, [x19, #0x40]"),
                         ["x16", "[x19, #0x40]"])

    def test_memory_operand_without_offset(self):
        self.assertEqual(pfc.split_ops("x8, [x27]"), ["x8", "[x27]"])

    def test_three_operands(self):
        self.assertEqual(pfc.split_ops("x0, x1, x2"),
                         ["x0", "x1", "x2"])

    def test_no_operands(self):
        self.assertEqual(pfc.split_ops(""), [])


class TestTrapSemantics(unittest.TestCase):
    """The two constants that define the trap must be the XNU ones."""

    def test_brk_constant(self):
        self.assertEqual(pfc.BRK_AUTDA_FAILURE, 0xC472)

    def test_enc_brk_constant(self):
        self.assertEqual(pfc.BRK_ENC, 0xD4200000 | (0xC472 << 5))


if __name__ == "__main__":
    unittest.main()
