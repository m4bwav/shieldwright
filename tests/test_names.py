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

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "skills", "shieldwright", "scripts"))
import names  # noqa: E402
import sw  # noqa: E402

READ = {
    "`pip install 'Zeta_Tool[pdf]>=1.2,<2' other.pkg`": "pypi zeta-tool, pypi other-pkg",
    "```bash\n$ sudo pip3 install -r requirements.txt -t lib zeta  # then alpha\n```": "pypi zeta",
    "```bash\npip install zeta \\\n  yota && npm i -g kappa@latest\n```": "pypi zeta, pypi yota, npm kappa",
    "`python3.13 -m pip install --implementation cp zeta`": "pypi zeta",
    "`pip install zeta from source and then run it`": "pypi zeta",
    "`uvx --with extra --from zeta-cli zeta run`": "pypi extra, pypi zeta-cli",
    "`npx -y @kap/server@1.2 /data --port 80` or `npx -p kappa kap file`": "npm @kap/server, npm kappa",
    "`cargo add zeta --features macros,rt`": "crates zeta",
    '```json\n{"command": "npx",\n "args": ["-y",\n  "@kap/server"]}\n```': "npm @kap/server",
    "`pip install 'zeta @ git+https://github.com/kap/zeta.git'`": "github kap/zeta, host github.com",
    "`npx skills add kap/skills`": "npm skills, github kap/skills",
    '<script src="https://unpkg.com/kappa@1/x.js">': "npm kappa, host unpkg.com",
    "Add `https://kap.dev/mcp` as an MCP server.": "host kap.dev",
    # and what is no name: prose, stand-ins, paths, another index, a part of Python
    "Run pip install zeta if you like.\n```\nImportError with a clear pip install hint if redis is missing\n```": "",
    "`pip install <package>` `npm install your-package` `npx @scope/name` `npm i X@[version] some-icons ./cli@${{ vars.V }}`": "",
    "`pip install -e . ./local wheel.whl $NAME` `pip install -i https://example.com/simple zeta` `pip install sqlite3`": "",
    "`git clone git@github.com:OWNER/REPO` https://api.example.com https://your-shop.dev http://localhost:80 https://kap.internal/x": "",
}


def registry(*have, broken="no address"):
    def ask(url, method="HEAD"):
        if broken in url:
            raise names.NoAnswer("HTTP 503")
        if "dns.json" in url:
            return 200, b'{"services": [[["dev", "gov"], ["https://rdap.test/"]]]}'
        return (200, b'{"description":"%s"}' % (b"security holding package" if "held" in url else b"")) if any(url.rstrip("/").endswith(h) for h in have) else (404, b"")
    return ask


class NamesTest(unittest.TestCase):
    def test_what_is_a_name(self):
        for text, want in READ.items():
            with self.subTest(text):
                self.assertEqual({" ".join(k) for k in names.find(text)}, set(filter(None, want.split(", "))))
        source = 'say("pip install yota")\nrun(["npx", "-y", "kappa"])\nrun(["uvx", "--from", PIN, "iota"])\nos.system("pip install zeta")'
        self.assertEqual(set(names.find(source, "source")), {("npm", "kappa"), ("pypi", "zeta")})
        self.assertEqual(names.find("https://github.com/kap/zeta\n\n`git clone https://github.com/kap/zeta`")["github", "kap/zeta"], (3, True))
        self.assertEqual(names.find("Never run a bare `npx kappa`.")["npm", "kappa"], (1, False))

    def test_who_could_take_it(self):
        for key, have, want in (
                ("pypi zeta", "", "high unclaimed-name"), ("pypi zeta", "simple/zeta", ""), ("crates Zeta", "ze/ta/zeta", ""), ("crates abc", "3/a/abc", ""),
                ("npm @kap/zeta", "", "high unclaimed-name"), ("npm @kap/zeta", "org/kap/package", "warn missing-name"), ("npm @kap/zeta", "@kap%2fzeta/latest", ""),
                ("npm held", "held/latest", "warn placeholder"), ("github kap/zeta", "", "high unclaimed-name"), ("github kap/zeta", "github.com/kap", "warn missing-name"),
                ("host mcp.kap.dev", "", "high unclaimed-name"), ("host mcp.kap.dev", "domain/kap.dev", "warn dead-host"), ("host kap.gov", "", "warn dead-host")):
            finds, unknown = names.check({tuple(key.split()): [("a", 1, True)]}, registry(*have.split()), lambda host: False)
            self.assertEqual((" ".join(finds[0][:2]) if finds else "", unknown), (want, {}), (key, have))
        link = {("github", "kap/zeta"): [("a", 1, False)]}                      # only a link: a free name is worth a warning, a dead page is not
        self.assertEqual([f[:2] for have in ("-", "github.com/kap") for f in names.check(link, registry(have))[0]], [("warn", "unclaimed-name")])

    def test_no_answer_is_no_finding(self):
        found = {("pypi", "zeta"): [("a", 1, True)], ("host", "kap.zz"): [("a", 1, True)]}      # the ending .zz has no public register
        self.assertEqual(names.check(found, registry(broken="pypi"), lambda host: False), ([], {("pypi", "zeta"): "HTTP 503", ("host", "kap.zz"): "no public register for this ending"}))

    def test_the_command(self):
        def run(*args, ask=registry()):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), mock.patch.object(names.check, "__defaults__", (ask, None)):
                return sw.main(["names", *args]), out.getvalue()
        with tempfile.TemporaryDirectory() as d:
            for name, text in (("SKILL.md", "`pip install zeta`"), ("setup.sh", "pip install zeta\n"), ("package-lock.json", '"npx kappa"')):
                with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                    f.write(text)
            code, out = run(d)
            self.assertEqual((code, out.count("HIGH unclaimed-name PyPI has no zeta"), "+1 more" in out, "kappa" in out), (1, 1, True, False))
            self.assertEqual([run(d, ask=ask)[0] for ask in (registry("simple/zeta"), registry(broken="pypi"))], [0, 2])     # nobody answered: not a clean bill
            self.assertIn("nobody was asked", run("--list", d, ask=None)[1])
            self.assertEqual(run(os.path.join(d, "gone"))[0], 2)


if __name__ == "__main__":
    unittest.main()
