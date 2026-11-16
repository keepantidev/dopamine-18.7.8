import struct
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS = REPO_ROOT / "tools"
sys.path.insert(0, str(TOOLS))

import capstone  # noqa: E402
import pac_auth_census as pac  # noqa: E402
import pac_field_census as pfc  # noqa: E402
import pmap_auth_sites as pmas  # noqa: E402
import ptrauth_discriminator as ptd  # noqa: E402


def disasm(words, base=0xFFFFFFF008000000):
    """Disassemble a list of instruction words (real bytes from 18.7.8)."""
    blob = b"".join(struct.pack("<I", w) for w in words)
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    return list(md.disasm(blob, base))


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

    def test_brk_immediate_mask(self):
        """The immediate lives in bits 23:5, so the mask must keep 23:21."""
        for imm in (0xC472, 0xC471, 0xC470, 0x5519):
            w = 0xD4000000 | (imm << 5)
            self.assertEqual((w & 0xFF00001F), 0xD4000000)
            self.assertEqual((w >> 5) & 0xFFFF, imm)


class TestAuthCensus(unittest.TestCase):
    """The census must recover the field and the type of a real site."""

    # The XNU AUTDA_DIVERSIFIED shape, byte for byte out of the 18.7.8
    # kernel at 0xfffffff007f061cc:
    #   ldr   x16, [x19, #0x40]
    #   add   x8, x19, #0x40
    #   mov   x17, x8
    #   movk  x17, #0x250c, lsl #48
    #   autda x16, x17
    XNU_SITE = [0xF9402270, 0x91010268, 0xAA0803F1, 0xF2E4A191, 0xDAC11A30]

    # The code-pointer shape at 0xfffffff007e229f0:
    #   ldr   x8, [x20, #0x88]
    #   mov   x16, x8
    #   mov   x17, #0xd507
    #   autia x16, x17
    CODE_SITE = [0xF9404688, 0xAA0803F0, 0xD29AA0F1, 0xDAC11230]

    def test_diversified_site_yields_field_and_discriminator(self):
        info = pac.analyse_site(disasm(self.XNU_SITE))
        self.assertEqual(info["kind"], "autda")
        self.assertEqual(info["field_off"], 0x40)
        self.assertEqual(info["disc"], 0x250C)
        self.assertEqual(info["mod_kind"], "diversified")

    def test_constant_salt_site_yields_field_and_salt(self):
        info = pac.analyse_site(disasm(self.CODE_SITE))
        self.assertEqual(info["kind"], "autia")
        self.assertEqual(info["field_off"], 0x88)
        self.assertEqual(info["salt"], 0xD507)
        self.assertEqual(info["mod_kind"], "constant")
        self.assertIsNone(info["disc"])

    def test_load_without_immediate_is_offset_zero(self):
        insns = disasm([0xF9400270])  # ldr x16, [x19]
        base, off = pac._mem_operand(insns[0])
        self.assertEqual(base, "x19")
        self.assertEqual(off, 0)

    def test_load_with_immediate_keeps_it(self):
        insns = disasm([0xF9402270])  # ldr x16, [x19, #0x40]
        base, off = pac._mem_operand(insns[0])
        self.assertEqual(base, "x19")
        self.assertEqual(off, 0x40)


class TestPmapAuthSites(unittest.TestCase):
    """The per-function read counter that pins a hardening to a release."""

    # The 18.7.8 site at 0xfffffff007f061cc, byte for byte:
    #   ldr   x16, [x19, #0x40]
    #   add   x8, x19, #0x40
    #   mov   x17, x8
    #   movk  x17, #0x250c, lsl #48
    #   autda x16, x17
    XNU_SITE = [0xF9402270, 0x91010268, 0xAA0803F1, 0xF2E4A191, 0xDAC11A30]

    def test_site_is_found_with_its_field(self):
        sites = pmas.sites_in_insns(disasm(self.XNU_SITE), 0x250C)
        self.assertEqual(len(sites), 1)
        self.assertEqual(sites[0]["offset"], 0x40)
        self.assertEqual(sites[0]["base"], "x19")
        self.assertEqual(sites[0]["auth"], "autda")

    def test_other_discriminator_is_ignored(self):
        self.assertEqual(pmas.sites_in_insns(disasm(self.XNU_SITE), 0x5EF8), [])

    def test_field_type_maps_to_its_discriminator(self):
        self.assertEqual(ptd.string_discriminator("_vm_map.pmap"), 0x250C)


if __name__ == "__main__":
    unittest.main()
