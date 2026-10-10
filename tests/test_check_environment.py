import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS = REPO_ROOT / "tools"
sys.path.insert(0, str(TOOLS))

import check_environment as ce  # noqa: E402


class TestCheckEnvironment(unittest.TestCase):
    def test_repo_layout_ok(self):
        problems = ce.check_repo_layout(REPO_ROOT)
        self.assertEqual(problems, [])

    def test_repo_layout_detects_missing(self):
        problems = ce.check_repo_layout(REPO_ROOT / "does-not-exist")
        self.assertTrue(any("missing" in p for p in problems))

    def test_main_returns_zero(self):
        rc = ce.main(["--root", str(REPO_ROOT)])
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
