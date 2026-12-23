"""`sw.py names`: names in skills that nobody owns. The registries here are made up, no test touches the network.

harvestwright: composio-awesome-codex-skills https://github.com/composio-community/awesome-codex-skills tier - 2026-12-23
"""
import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "skills", "shieldwright", "scripts")
sys.path.insert(0, SCRIPTS)
import names  # noqa: E402
import sw  # noqa: E402

READ = {
    "`pip install 'Zeta_Tool[pdf]>=1.2,<2' other.pkg`": {"pypi zeta-tool", "pypi other-pkg"},
    "```bash\n$ sudo pip3 install -r requirements.txt -t lib zeta  # then alpha\n```": {"pypi zeta"},
    "```bash\npip install zeta \\\n  yota && npm i -g kappa@latest\n```": {"pypi zeta", "pypi yota", "npm kappa"},
    "`python3.13 -m pip install --implementation cp zeta`": {"pypi zeta"},
    "`uvx --from zeta-cli zeta run`": {"pypi zeta-cli"},
    "`npx -y @kap/server@1.2 /data --port 80`": {"npm @kap/server"},
    "`npx -p kappa kap file`": {"npm kappa"},
    "`cargo add zeta --features macros,rt`": {"crates zeta"},
    '```json\n{"command": "npx",\n "args": ["-y",\n  "@kap/server"]}\n```': {"npm @kap/server"},
    '```python\nsubprocess.run(["pip", "install", "zeta"])\n```': {"pypi zeta"},
    "`pip install 'zeta @ git+https://github.com/kap/zeta.git'`": {"github kap/zeta", "host github.com"},
    "`pip install zeta from source and then run it`": {"pypi zeta"},
    "`npx skills add kap/skills`": {"npm skills", "github kap/skills"},
    '<script src="https://unpkg.com/kappa@1/x.js">': {"npm kappa", "host unpkg.com"},
    "Add `https://kap.dev/mcp` as an MCP server.": {"host kap.dev"},
}
LEAVES = (
    "Run pip install zeta if you like.",                                       # prose, no code
    "```\nRaises ImportError with a clear pip install hint if redis is missing\n```",
    "`pip install <package>` `npm install your-package` `npx @scope/name` `npm i X@[version] some-icons`",
    "`pip install -e . ./local wheel.whl $NAME`",
    "`npm i ./cli@${{ vars.CLI_VERSION }} Upper`",
    "`pip install -i https://example.com/simple zeta`",                         # another index
    "`pip install sqlite3`",                                                    # part of Python, PyPI gives it to nobody
    "`git clone https://github.com/OWNER/REPO` and https://docs.github.com/en/copilot",
    "https://api.example.com https://your-shop.dev http://localhost:80 https://kap.internal/x",
)


def registry(have, broken=()):
    def ask(url, method="HEAD"):
        if any(b in url for b in broken):
            raise names.NoAnswer("HTTP 503")
        if "dns.json" in url:
            return 200, b'{"services": [[["dev"], ["https://rdap.test/"]]]}'
        held = b'{"description":"security holding package"}' if "held" in url else b"{}"
        return (200, held) if any(url.rstrip("/").endswith(h) for h in have) else (404, b"")
    return ask


class FindTest(unittest.TestCase):
    def test_names_in_commands_and_links(self):
        for text, want in READ.items():
            with self.subTest(text):
                self.assertEqual({" ".join(k) for k in names.find(text)}, want)

    def test_what_is_no_name(self):
        for text in LEAVES:
            with self.subTest(text):
                self.assertEqual({k for k in names.find(text) if k != ("host", "github.com")} - {("host", "docs.github.com")}, set())

    def test_source_code_counts_where_it_starts_a_program(self):
        text = 'say("pip install yota")  # pip install iota\nsubprocess.run(["npx", "-y", "kappa"])\nrun(["uvx", "--from", PIN, "iota"])\nos.system("pip install zeta")\n'
        self.assertEqual(set(names.find(text, "source")), {("npm", "kappa"), ("pypi", "zeta")})

    def test_a_command_counts_more_than_a_link(self):
        found = names.find("See https://github.com/kap/zeta\n\n`git clone https://github.com/kap/zeta`")
        self.assertEqual(found["github", "kap/zeta"], (3, True))
        self.assertEqual(names.find("Never run a bare `npx kappa`.")["npm", "kappa"], (1, False))


class LookUpTest(unittest.TestCase):
    def say(self, *key, have=(), dns=False):
        return (names.look_up(key, registry(have), lambda h: dns, {"dev": "https://rdap.test/"}) or ("", "somebody has it"))[:2]

    def test_who_could_take_the_name(self):
        for key, have, want in (
                (("pypi", "zeta"), (), "unclaimed-name"), (("pypi", "zeta"), ("simple/zeta",), "somebody has it"),
                (("crates", "Zeta"), ("ze/ta/zeta",), "somebody has it"), (("crates", "abc"), ("3/a/abc",), "somebody has it"), (("gems", "zeta"), (), "unclaimed-name"),
                (("npm", "@kap/zeta"), (), "unclaimed-name"), (("npm", "@kap/zeta"), ("org/kap/package",), "missing-name"), (("npm", "@kap/zeta"), ("@kap%2fzeta/latest",), "somebody has it"), (("npm", "held"), ("held/latest",), "placeholder"),
                (("github", "kap/zeta"), (), "unclaimed-name"), (("github", "kap/zeta"), ("github.com/kap",), "missing-name"),
                (("host", "mcp.kap.dev"), (), "unclaimed-name"), (("host", "mcp.kap.dev"), ("domain/kap.dev",), "dead-host"), (("host", "kap.gov.dev"), (), "dead-host")):
            with self.subTest(key=key, have=have):
                self.assertEqual(self.say(*key, have=have)[1], want)
        self.assertEqual(self.say("host", "kap.dev", dns=True)[1], "somebody has it")
        with self.assertRaises(names.NoAnswer):                                 # no public register for .zz: no verdict
            self.say("host", "kap.zz")

    def test_no_answer_is_no_finding(self):
        found = {("pypi", "zeta"): [("a", 1, True)], ("npm", "kappa"): [("a", 2, True)]}
        finds, unknown = names.check(found, registry((), broken=("pypi.org",)))
        self.assertEqual([(f[0], f[4].split()[0]) for f in finds], [("high", "npm")])
        self.assertEqual(unknown, {("pypi", "zeta"): "HTTP 503"})

    def test_links_warn_only_when_the_name_is_free(self):
        finds, _ = names.check({("github", "kap/zeta"): [("a", 1, False)]}, registry(()))
        self.assertEqual([f[:2] for f in finds], [("warn", "unclaimed-name")])
        self.assertEqual(names.check({("github", "kap/zeta"): [("a", 1, False)]}, registry(("github.com/kap",)))[0], [])


class CommandTest(unittest.TestCase):
    def run_it(self, *args, ask=registry(())):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), mock.patch.object(names.check, "__defaults__", (ask, lambda h: True)):
            return sw.main(["names", *args]), out.getvalue()

    def test_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            for name, text in (("SKILL.md", "`pip install zeta`"), ("setup.sh", "pip install zeta\n"), ("package-lock.json", '"npx kappa"')):
                with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                    f.write(text)
            code, out = self.run_it(d)
            self.assertEqual((code, out.count("HIGH unclaimed-name PyPI has no zeta"), "+1 more" in out, "kappa" in out), (1, 1, True, False))
            self.assertEqual(self.run_it(d, ask=registry(("simple/zeta",)))[0], 0)
            self.assertEqual(self.run_it(d, ask=registry((), broken=("pypi",)))[0], 2)      # nobody answered: not a clean bill
            code, out = self.run_it("--list", d, ask=None)
            self.assertEqual((code, "nobody was asked" in out), (0, True))
            self.assertEqual(self.run_it(os.path.join(d, "gone"))[0], 2)


if __name__ == "__main__":
    unittest.main()
