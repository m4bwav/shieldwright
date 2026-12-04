import hashlib, io, os, sys, tempfile, unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "skills", "shieldwright", "scripts"))
import sw  # noqa: E402

FX = os.path.join(os.path.dirname(__file__), "fixtures", "agentperms")


def codes(name, sev):
    rep = sw.agentperms_report([os.path.join(FX, name)])
    return {c for s, c, _ in next(iter(rep.values()))["findings"] if s == sev}


def run(*args):
    with redirect_stdout(io.StringIO()) as out:
        rc = sw.main(["agentperms", *args])
    return rc, out.getvalue()


class AgentPerms(unittest.TestCase):
    def test_bad(self):
        self.assertEqual(codes("bad.json", "high"), {"bash-wide-open", "no-secret-deny", "bypass-mode"})
        self.assertEqual(codes("bad.json", "warn"), {"no-net-allowlist", "no-pretooluse-hook", "webfetch-wide-open"})
        rc, out = run(os.path.join(FX, "bad.json"))
        self.assertEqual(rc, 1)
        self.assertIn("Read(**/.ssh/**)", out)

    def test_good(self):
        self.assertEqual(codes("good.json", "high") | codes("good.json", "warn"), set())
        self.assertEqual(run(os.path.join(FX, "good.json"))[0], 0)

    def test_partial(self):
        self.assertEqual(codes("partial.json", "high"), {"bash-wide-open"})
        self.assertIn("no-secret-deny", codes("partial.json", "warn"))
        rc, out = run("--json", os.path.join(FX, "partial.json"))
        self.assertEqual(rc, 1)
        self.assertNotIn('"Read(**/.env*)"', out)

    def test_warn_only_exits_zero(self):
        with tempfile.TemporaryDirectory() as d:
            fp = os.path.join(d, "s.json")
            with open(fp, "w", encoding="utf-8") as f:
                f.write('{"permissions": {"deny": ["Read(**/.env*)", "Read(**/.ssh/**)", "Read(**/*.pem)", '
                        '"Read(**/*id_rsa*)", "Read(**/*.key)", "Read(**/credentials*)"]}}')
            self.assertEqual(run(fp)[0], 0)

    def test_malformed_is_high(self):
        with tempfile.TemporaryDirectory() as d:
            fp = os.path.join(d, "s.json")
            with open(fp, "w", encoding="utf-8") as f:
                f.write("{not json")
            self.assertEqual(run(fp)[0], 1)

    def test_fake_secret_denies_do_not_count(self):
        self.assertEqual(codes("fake-deny.json", "high"), {"bash-wide-open", "no-secret-deny"})

    def test_bash_star_star(self):
        self.assertIn("bash-wide-open", codes("bash-star-star.json", "high"))

    def test_webfetch_wildcard_is_not_allowlist(self):
        w = codes("webfetch-wide.json", "warn")
        self.assertTrue({"no-net-allowlist", "webfetch-wide-open"} <= w, w)

    def test_schema(self):
        self.assertIn("schema", codes("schema.json", "high"))
        self.assertEqual(run(os.path.join(FX, "schema.json"))[0], 1)

    def test_mode_from_permissions(self):
        self.assertIn("bypass-mode", codes("mode-nested.json", "high"))

    def test_never_writes(self):
        fps = [os.path.join(FX, n) for n in ("bad.json", "good.json", "partial.json")]
        before = [hashlib.sha256(open(p, "rb").read()).hexdigest() for p in fps]
        run(*fps)
        self.assertEqual(before, [hashlib.sha256(open(p, "rb").read()).hexdigest() for p in fps])


if __name__ == "__main__":
    unittest.main()
