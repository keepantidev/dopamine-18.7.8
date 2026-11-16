import struct
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS = REPO_ROOT / "tools"
sys.path.insert(0, str(TOOLS))

import devicetree_diff as dtd  # noqa: E402

AGX_DIR = Path("C:/Users/keepa/Downloads/kernelcache_diff/agx")


def build_blob(props, aux=0):
    """Builds a blob in Apple's device tree container format."""
    out = struct.pack("<II", len(props), aux)
    for name, value, is_string in props:
        raw = name.encode()
        out += raw + b"\x00" * (32 - len(raw))
        length = len(value) | (0x80000000 if is_string else 0)
        out += struct.pack("<I", length) + value
        out += b"\x00" * ((-len(value)) % 4)
    return out


class TestAppleContainerFormat(unittest.TestCase):
    def test_round_trip(self):
        blob = build_blob([
            ("name", b"chosen\0", False),
            ("#address-cells", struct.pack("<I", 2), False),
            ("model", b"iPhone11,2\0", True),
        ])
        nodes = dtd.parse(blob)
        self.assertEqual(len(nodes), 1)
        node = nodes["chosen"]
        self.assertEqual(node.as_map()["model"], b"iPhone11,2\0")
        self.assertEqual(node.as_map()["#address-cells"], struct.pack("<I", 2))

    def test_string_flag_is_masked(self):
        blob = build_blob([("k", b"value\0", True)])
        node = list(dtd.parse(blob).values())[0]
        self.assertEqual(node.as_map()["k"], b"value\0")

    def test_alignment_is_four_bytes(self):
        blob = build_blob([("a", b"\x01\x02\x03", False)])
        self.assertEqual(len(blob), 8 + 32 + 4 + 4)
        node = list(dtd.parse(blob).values())[0]
        self.assertEqual(node.as_map()["a"], b"\x01\x02\x03")

    def test_diff_reports_changed_property(self):
        a = build_blob([("name", b"n\0", False), ("x", b"1\0", True)])
        b = build_blob([("name", b"n\0", False), ("x", b"2\0", True)])
        only_a, only_b, changed = dtd.diff(dtd.parse(a), dtd.parse(b))
        self.assertEqual(only_a, [])
        self.assertEqual(only_b, [])
        self.assertEqual(len(changed), 1)
        self.assertIn("x", changed[0])

    def test_diff_reports_added_and_removed(self):
        a = build_blob([("name", b"n\0", False), ("gone", b"1\0", True)])
        b = build_blob([("name", b"n\0", False), ("new", b"2\0", True)])
        only_a, only_b, changed = dtd.diff(dtd.parse(a), dtd.parse(b))
        self.assertEqual(len(changed), 2)
        self.assertTrue(any("REMOVED" in c for c in changed))
        self.assertTrue(any("ADDED" in c for c in changed))
        self.assertEqual(only_a, [])
        self.assertEqual(only_b, [])


class TestRealDeviceTrees(unittest.TestCase):
    """The XS device trees of 18.7.1 and 18.7.8, when they are on disk."""

    OLD = AGX_DIR / "18.7.1__dtb_d321ap.bin"
    NEW = AGX_DIR / "18.7.8__dtb_d321ap.bin"

    def setUp(self):
        if not (self.OLD.exists() and self.NEW.exists()):
            self.skipTest("device trees not present")

    def test_both_parse_to_the_same_node_count(self):
        old = dtd.parse(self.OLD.read_bytes())
        new = dtd.parse(self.NEW.read_bytes())
        self.assertEqual(len(old), 299)
        self.assertEqual(len(new), 299)

    def test_only_three_properties_differ(self):
        old = dtd.parse(self.OLD.read_bytes())
        new = dtd.parse(self.NEW.read_bytes())
        only_a, only_b, changed = dtd.diff(old, new)
        self.assertEqual(only_a, [])
        self.assertEqual(only_b, [])
        self.assertEqual(len(changed), 3)

    def test_no_gpu_or_memory_map_property_changed(self):
        old = dtd.parse(self.OLD.read_bytes())
        new = dtd.parse(self.NEW.read_bytes())
        _, _, changed = dtd.diff(old, new)
        for line in changed:
            low = line.lower()
            for banned in ("gpu", "agx", "iommu", "memorymapreserved", "reg ",
                           "ranges", "iomm"):
                self.assertNotIn(banned, low, f"changed: {line}")


if __name__ == "__main__":
    unittest.main()
