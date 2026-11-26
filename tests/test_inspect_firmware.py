import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS = REPO_ROOT / "tools"
EXPLOITS = REPO_ROOT / "Application" / "Dopamine" / "Exploits"
sys.path.insert(0, str(TOOLS))

import inspect_firmware as inf  # noqa: E402


def ctx(version, build, machine="iPhone11,2", cpu="A12", arm64e=True):
    return dict(version=version, build=build, machine=machine, cpu=cpu, is_arm64e=arm64e)


def load(**kw):
    return inf.load_exploits(EXPLOITS, **ctx(**kw))


class TestVersionCompare(unittest.TestCase):
    def test_ordering(self):
        self.assertEqual(inf.compare_versions("18.7.1", "18.7.8"), -1)
        self.assertEqual(inf.compare_versions("18.7.8", "18.7.1"), 1)
        self.assertEqual(inf.compare_versions("18.7.1", "18.7.1"), 0)
        self.assertEqual(inf.compare_versions("26.0", "18.7.8"), 1)
        self.assertEqual(inf.compare_versions("26.0", "26.0.1"), -1)
        self.assertEqual(inf.compare_versions("15.2", "15.2.0"), -1)
        self.assertEqual(inf.compare_versions("15.2.0", "15.2"), 1)


class TestTarget_covered_by_oursword(unittest.TestCase):
    """iOS 18.7.8 / A12.

    ClearSword and DarkSword keep their authored ranges (they end at 18.7.1);
    their `DPSupportInclude` builds are iOS 26 betas, not 22H352.  Claiming
    18.7.8 for them was reverted: both scan for the process name as the oracle
    (E27), which cannot be adjacent to an inpcb on XNU 11417, and their search
    loops never terminate - so they hung the app at "Exploiting Kernel".
    OurSword is the only kernel exploit that claims 18.7.8.
    """

    def test_upstream_kernel_exploits_do_not_claim_target(self):
        ex = load(version="18.7.8", build="22H352")
        names = {e.name for e in inf.available(ex, "Kernel")}
        self.assertNotIn("ClearSword", names)
        self.assertNotIn("DarkSword", names)

    def test_only_oursword_is_available(self):
        ex = load(version="18.7.8", build="22H352")
        kernel = {e.name for e in inf.available(ex, "Kernel")}
        self.assertEqual(kernel, {"OurSword"})

    def test_momentarius_ppl_supported(self):
        ex = load(version="18.7.8", build="22H352")
        ppl = inf.available(ex, "PPL")
        self.assertEqual([e.flavor for e in ppl], ["default"])
        self.assertEqual(ppl[0].name, "momentarius")

    def test_environment_now_supported(self):
        ex = load(version="18.7.8", build="22H352")
        self.assertTrue(inf.environment_is_supported(ex, True, "18.7.8"))

    def test_report_says_yes_and_prefers_oursword(self):
        report = inf.build_report(EXPLOITS, ctx("18.7.8", "22H352"))
        self.assertIn("isSupported = YES", report)
        self.assertIn("preferred=OurSword", report)


class TestOurSword_registration(unittest.TestCase):
    def _ours(self, **kw):
        ex = load(**kw)
        found = [e for e in ex if e.name == "OurSword"]
        self.assertEqual(len(found), 1)
        return found[0]

    def test_type_priority_and_requirements(self):
        e = self._ours(version="18.7.8", build="22H352")
        self.assertEqual(e.type, "Kernel")
        self.assertEqual(e.priority, 700)
        self.assertEqual(e.requirements, ["contiguousMapping"])

    def test_supported_on_a12_target_only(self):
        # The 18.7.x line shipped on A12 (iPhone XS/XR) only; iPhone 11 (A13)
        # went 18.0 ... 18.6.2 and then straight to 26.0, so no A13 device ever
        # ran 18.7.8 and the exploit must not claim it.
        self.assertTrue(self._ours(version="18.7.8", build="22H352", cpu="A12").supported)
        self.assertFalse(self._ours(
            version="18.7.8", build="22H352", machine="iPhone12,1", cpu="A13"
        ).supported)

    def test_device_gated_to_a12(self):
        # A14, A13 and A11 must not be silently claimed.
        self.assertFalse(self._ours(
            version="18.7.8", build="22H352", machine="iPhone13,2", cpu="A14"
        ).supported)
        self.assertFalse(self._ours(
            version="18.7.8", build="22H352", machine="iPhone12,1", cpu="A13"
        ).supported)
        self.assertFalse(self._ours(
            version="18.7.8", build="22H352", machine="iPhone10,6", cpu="A11"
        ).supported)

    def test_range_starts_after_1871(self):
        self.assertFalse(self._ours(version="18.7.1", build="22H31").supported)
        self.assertFalse(self._ours(version="18.7.2", build="22H100").supported)
        self.assertTrue(self._ours(version="18.7.8", build="22H352").supported)
        self.assertFalse(self._ours(version="18.7.10", build="22H374").supported)

    def test_disputed_window_1872_to_1877_not_claimed(self):
        # 18.7.2-18.7.7 is the window Apple broke A12 DarkSword in; nothing in
        # this repo may advertise support for it.
        for version, build in (("18.7.2", "22H100"), ("18.7.6", "22H320"),
                               ("18.7.7", "22H340")):
            self.assertFalse(self._ours(version=version, build=build).supported)
            ex = load(version=version, build=build)
            for name in ("ClearSword", "DarkSword"):
                found = [e for e in ex if e.name == name]
                self.assertEqual(len(found), 1)
                self.assertFalse(found[0].supported, f"{name} claims {version}")

    def test_not_preferred_over_clears_word_at_1871(self):
        ex = load(version="18.7.1", build="22H31")
        pref = inf.preferred(ex, "Kernel")
        self.assertEqual(pref.name, "ClearSword")


class TestSupported_baseline(unittest.TestCase):
    def test_1871_a12_supported(self):
        ex = load(version="18.7.1", build="22H31")
        self.assertTrue(inf.available(ex, "Kernel"))
        self.assertTrue(inf.environment_is_supported(ex, True, "18.7.1"))

    def test_clear_sword_and_dark_sword_present_at_1871(self):
        ex = load(version="18.7.1", build="22H31")
        names = {e.name for e in inf.available(ex, "Kernel")}
        self.assertIn("ClearSword", names)
        self.assertIn("DarkSword", names)

    def test_arm64_non_arm64e_1871_supported(self):
        ex = load(version="18.7.1", build="22H31", cpu="A12", arm64e=False)
        self.assertTrue(inf.environment_is_supported(ex, False, "18.7.1"))
        self.assertFalse(inf.is_ppl_bypass_required(False))
        self.assertFalse(inf.is_pac_bypass_required(False, "18.7.1"))


class TestBuildIncludeExclude(unittest.TestCase):
    def test_kfd_landa_supports_16_5(self):
        ex = load(version="16.5", build="20F66")
        flavors = {e.flavor for e in inf.available(ex, "Kernel")}
        self.assertIn("landa", flavors)

    def test_dmafail_supported_on_a12_16_5(self):
        ex = load(version="16.5", build="20F66", cpu="A12")
        flavors = {e.flavor for e in inf.available(ex, "PPL")}
        self.assertIn("default", flavors)

    def test_dmafail_excluded_on_a15_build_20F75(self):
        ex = load(version="16.5", build="20F75", machine="iPhone14,2", cpu="A15")
        dmafail = [e for e in ex if e.name == "dmaFail"]
        self.assertEqual(len(dmafail), 1)
        self.assertFalse(dmafail[0].supported)

    def test_weightbufs_supported_a11_15_5(self):
        # A11 is arm64e, so the "arm64" exclusion does not apply.
        ex = load(version="15.5", build="19F77", machine="iPhone10,6", cpu="A11")
        weightbufs = [e for e in ex if e.name == "weightBufs"]
        self.assertEqual(len(weightbufs), 1)
        self.assertTrue(weightbufs[0].supported)


class TestRequirements(unittest.TestCase):
    def test_pac_required_below_15_2(self):
        self.assertTrue(inf.is_pac_bypass_required(True, "15.0"))
        self.assertFalse(inf.is_pac_bypass_required(True, "15.2"))
        self.assertFalse(inf.is_pac_bypass_required(True, "18.7.8"))

    def test_ppl_required_for_arm64e(self):
        self.assertTrue(inf.is_ppl_bypass_required(True))
        self.assertFalse(inf.is_ppl_bypass_required(False))

    def test_version_support_string_a12(self):
        self.assertEqual(
            inf.version_support_string(True, "A12"),
            "iOS 15.0 - 18.7.1, 18.7.8, 26.0 - 26.0.1 (A12/A13, PPL)",
        )

    def test_version_support_string_arm64(self):
        self.assertEqual(
            inf.version_support_string(False, "A12"),
            "iOS 15.0 - 18.7.1, 18.7.8 (arm64)",
        )


if __name__ == "__main__":
    unittest.main()
