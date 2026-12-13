"""Checks that the plugin ships whole: manifests parse, the CLI starts, the skill has frontmatter."""
import json, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills" / "shieldwright" / "scripts" / "sw.py"


class Packaging(unittest.TestCase):
    def test_manifests_parse(self):
        for name in ("plugin.json", "marketplace.json"):
            with self.subTest(name=name):
                json.loads((ROOT / ".claude-plugin" / name).read_text(encoding="utf-8"))

    def test_plugin_version_is_semver(self):
        v = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))["version"]
        self.assertRegex(v, r"^\d+\.\d+\.\d+$")

    def test_cli_help_runs(self):
        r = subprocess.run([sys.executable, str(SCRIPT), "--help"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("usage", r.stdout.lower())

    def test_skill_frontmatter(self):
        text = (ROOT / "skills" / "shieldwright" / "SKILL.md").read_text(encoding="utf-8").replace("\r\n", "\n")
        self.assertTrue(text.startswith("---\n"))
        head = text.split("---", 2)[1]
        self.assertIn("name: shieldwright", head)
        self.assertIn("description:", head)


if __name__ == "__main__":
    unittest.main()
