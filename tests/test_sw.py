import contextlib, io, os, re, subprocess, sys, tempfile, unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "skills", "shieldwright", "scripts"))
import sw  # noqa: E402

FAKE_GH = "ghp_" + "a1B2c3D4e5" * 4  # built at runtime so this file holds no literal token


class Scan(unittest.TestCase):
    def test_masks_and_locates(self):
        log = f"commit abcdef1234567890\n+++ b/app.py\n+TOKEN = '{FAKE_GH}'\n"
        f = sw.scan_text(log)
        self.assertTrue(any(x["rule"] == "github-token" and x["file"] == "app.py" for x in f))
        self.assertNotIn(FAKE_GH, repr(f))

    def test_key_assignments_inside_longer_names(self):
        val = "wJalrXUtnFEMI" + "K7MDENGbPxRfiCY"  # built at runtime
        for line in (f'AWS_SECRET_ACCESS_KEY = "{val}"', f"db_password: '{val}'",
                     f'"apiKey": "{val}"', f'export GITHUB_TOKEN="{val}"', f"private_key => '{val}'"):
            f = sw.scan_text(f"commit 1\n+++ b/x\n+{line}\n")
            self.assertTrue(any(x["rule"] == "generic-assignment" for x in f), line)
            self.assertNotIn(val, repr(f))

    def test_short_or_unquoted_values_ignored(self):
        self.assertEqual(sw.scan_text("commit 1\n+++ b/x\n+password = 'short'\n+token = os.environ['X']\n"), [])

    def test_removed_lines_ignored(self):
        self.assertEqual(sw.scan_text(f"commit 1\n+++ b/a\n-{FAKE_GH}\n"), [])

    def test_stateless_github_app_token(self):
        part = "a1B2c3D4-_" * 6
        tok = "ghs_" + "1234567_" + "eyJ" + part + "." + "eyJ" + part + "." + part  # ghs_APPID_JWT, fake
        f = sw.scan_text(f"commit 1\n+++ b/ci.log\n+remote: https://x-access-token:{tok}@github.com/o/r\n")
        self.assertEqual([x["rule"] for x in f], ["github-app-token"])
        self.assertNotIn(tok[8:], repr(f))
        self.assertEqual(sw.scan_text("commit 1\n+++ b/x\n+ghs_APPID_JWT is the new format\n"), [])

    def test_app_token_found_when_gitleaks_is_the_engine(self):
        from unittest import mock
        tok = "ghs_" + "1234567_eyJ" + "aB3dE5fG7h" * 3 + ".eyJ" + "kL9mN1pQ3r" * 3 + "." + "sT5uV7wX9y" * 3
        log = f"commit abcdef1234567890\n+++ b/ci.log\n+{tok}\n+{FAKE_GH}\n"
        leaks = '[{"RuleID": "github-pat", "Commit": "abcdef1234567890", "File": "ci.log"}]'
        def run(cmd, **kw):
            return subprocess.CompletedProcess(cmd, 0, leaks if cmd[0] == "gitleaks" else log, "")
        with mock.patch.object(sw.shutil, "which", return_value="gitleaks"), mock.patch.object(sw.subprocess, "run", run):
            engine, f = sw.scan_repo(".")
        self.assertEqual((engine, [x["rule"] for x in f]), ("gitleaks", ["github-pat", "github-app-token"]))

    def test_real_git_history(self):
        with tempfile.TemporaryDirectory() as d:
            run = lambda *a: subprocess.run(["git", "-C", d, *a], capture_output=True, check=True)
            run("init", "-q"); run("config", "user.email", "t@t"); run("config", "user.name", "t")
            open(os.path.join(d, "k.txt"), "w").write("-----BEGIN OPENSSH PRIVATE KEY-----\n")
            run("add", "."); run("commit", "-qm", "a")
            os.remove(os.path.join(d, "k.txt")); run("commit", "-qam", "rm")
            engine, f = sw.scan_repo(d)
            if engine == "builtin":
                self.assertEqual([x["rule"] for x in f], ["private-key"])


class Changed(unittest.TestCase):
    def test_uncommitted_untracked_and_staged(self):
        with tempfile.TemporaryDirectory() as d:
            run = lambda *a: subprocess.run(["git", "-C", d, *a], capture_output=True, check=True)
            run("init", "-q"); run("config", "user.email", "t@t"); run("config", "user.name", "t")
            open(os.path.join(d, "a.txt"), "w").write("clean\n")
            run("add", "."); run("commit", "-qm", "a")
            self.assertEqual(sw.scan_changed(d)[1], [])
            open(os.path.join(d, "new.cfg"), "w").write(f"tok={FAKE_GH}\n")
            files, f = sw.scan_changed(d)
            self.assertEqual((files, [x["rule"] for x in f]), (["new.cfg"], ["github-token"]))
            self.assertNotIn(FAKE_GH, str(f))
            self.assertEqual(sw.scan_repo(d)[1] if sw.scan_repo(d)[0] == "builtin" else [], [])
            self.assertEqual(sw.scan_changed(d, staged=True)[1], [])
            run("add", "new.cfg")
            self.assertEqual([x["file"] for x in sw.scan_changed(d, staged=True)[1]], ["new.cfg"])


class Gh(unittest.TestCase):
    def test_classify(self):
        self.assertEqual(sw.classify(404, "Vulnerability alerts are disabled."), "off")
        self.assertEqual(sw.classify(403, "Upgrade to GitHub Pro or make this repository public to enable this feature."), "unavailable")
        self.assertEqual(sw.classify(204, ""), "on")
        self.assertEqual(sw.classify(404, "Not Found"), "unknown")
        self.assertEqual(sw.classify(404, "Branch not protected"), "none")

    def test_parse_gh(self):
        st, data, msg = sw.parse_gh('HTTP/2.0 403 Forbidden\r\nX: y\r\n\r\n{"message":"Dependabot alerts are disabled for this repository."}')
        self.assertEqual((st, sw.classify(st, msg)), (403, "off"))

    def test_audit_with_fake_api(self):
        answers = {
            "repos/o/r": (200, {"default_branch": "main"}, ""),
            "repos/o/r/vulnerability-alerts": (204, None, ""),
            "repos/o/r/dependabot/alerts?state=open&per_page=100": (200, [{"state": "open"}, {"state": "fixed"}], ""),
            "repos/o/r/secret-scanning/alerts?state=open&per_page=100": (404, {}, "Secret scanning is disabled on this repository."),
            "repos/o/r/branches/main/protection": (403, {}, "Upgrade to GitHub Pro or make this repository public to enable this feature."),
            "repos/o/r/rulesets": (200, [], ""),
            "repos/o/r/actions/permissions/workflow": (200, {"default_workflow_permissions": "write"}, ""),
            "repos/o/r/actions/permissions": (200, {"sha_pinning_required": False}, ""),
        }
        r = sw.audit_repo("o/r", api=lambda ep: answers.get(ep, (404, {}, "Not Found")))
        self.assertEqual(r["dependabot_alerts"]["state"], "on (1 open)")
        self.assertEqual(r["secret_scanning"]["state"], "off")
        self.assertEqual(r["branch_protection"]["state"], "unavailable")
        self.assertEqual(r["rulesets"]["state"], "none")
        self.assertTrue(r["workflow_token"]["warn"])
        self.assertTrue(r["secret_scanning"]["warn"])
        self.assertTrue(r["dependabot_alerts"]["warn"])
        self.assertFalse(r["vulnerability_alerts"]["warn"])
        self.assertFalse(r["branch_protection"]["warn"])

    def test_gh_exit_codes(self):
        from unittest import mock
        ok = {"vulnerability_alerts": {"state": "on", "warn": False}, "workflow_token": {"state": "read", "warn": False}}
        bad = {"secret_scanning": {"state": "off", "warn": True}}
        with mock.patch.object(sw.shutil, "which", return_value="gh"), mock.patch("sys.stdout"):
            with mock.patch.object(sw, "audit_repo", return_value=ok):
                self.assertEqual(sw.main(["gh", "o/r"]), 0)
            with mock.patch.object(sw, "audit_repo", return_value=bad):
                self.assertEqual(sw.main(["gh", "o/r"]), 1)

    def test_workflow_findings(self):
        sha = "a" * 40
        t = f"permissions: write-all\non: pull_request_target\njobs:\n x:\n  steps:\n   - uses: actions/checkout@v4\n   - uses: o/a@{sha}\n   - uses: ./local\n"
        issues = sorted(x["issue"] for x in sw.workflow_findings({"ci.yml": t}))
        self.assertEqual(issues, ["pull_request_target", "unpinned-action", "write-all-permissions"])


class ClientEnv(unittest.TestCase):
    """A credential behind a front-end public prefix is shipped to every visitor (Vite, Next.js docs)."""

    def test_names(self):
        flag = ("GITHUB_TOKEN", "OPENAI_API_KEY", "STRIPE_SECRET_KEY", "SUPABASE_SERVICE_ROLE_KEY", "DB_PASSWORD",
                "WALLET_PRIVATE_KEY", "CLIENT_SECRET", "ALGOLIA_ADMIN_API_KEY", "AWS_ACCESS_KEY", "GH_PAT", "APIKEY")
        clean = ("API_URL", "CLIENT_ID", "SUPABASE_ANON_KEY", "STRIPE_PUBLISHABLE_KEY", "FIREBASE_API_KEY",
                 "MAPBOX_ACCESS_TOKEN", "GOOGLE_MAPS_API_KEY", "RECAPTCHA_SITE_KEY", "ALGOLIA_SEARCH_API_KEY",
                 "PASSWORDLESS", "SECRETARY_NAME", "PRIVATE_KEYBOARD", "MAX_TOKENS", "TOKEN_EXPIRY_DAYS", "AUTH_TOKEN_KEY",
                 "TOKEN_ADDRESS", "CHAIN1_TOKEN", "PASSWORD_MIN_LENGTH", "OIDC_TOKEN_ENDPOINT", "SUPABASE_KEY", "")
        for n in flag:
            self.assertTrue(sw.client_env_credential(n), n)
        for n in clean:
            self.assertFalse(sw.client_env_credential(n), n)

    def test_text_one_finding_per_name_with_line(self):
        js = "const a = 1;\nconst t = import.meta.env.VITE_GITHUB_TOKEN;\nfetch(u, {h: import.meta.env.VITE_GITHUB_TOKEN});\n" \
             "const k = process.env.NEXT_PUBLIC_OPENAI_API_KEY, u = process.env.NEXT_PUBLIC_API_URL;\n"
        f = sw.client_env_text(js, "src/a.js")
        self.assertEqual([(x["match"], x["file"], x["framework"]) for x in f],
                         [("VITE_GITHUB_TOKEN", "src/a.js:2", "Vite"), ("NEXT_PUBLIC_OPENAI_API_KEY", "src/a.js:4", "Next.js")])
        # a server-side name, a lookalike prefix and a lower-case word are not public-prefix variables
        self.assertEqual(sw.client_env_text("GITHUB_TOKEN: x\nMY_VITE_API_TOKEN: y\nvite_api_token = 1\nINVITE_TOKEN=1\n"), [])

    def test_repo_scan_tracked_files_names_only(self):
        with tempfile.TemporaryDirectory() as d:
            run = lambda *a: subprocess.run(["git", "-C", d, *a], capture_output=True, check=True)
            run("init", "-q"); run("config", "user.email", "t@t"); run("config", "user.name", "t")
            os.makedirs(os.path.join(d, "src")); os.makedirs(os.path.join(d, ".github", "workflows"))

            def put(rel, text):
                with open(os.path.join(d, rel), "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(text)
            put("src/token.js", "export const T = import.meta.env.VITE_GITHUB_TOKEN;\n")
            put(".github/workflows/deploy.yml", "jobs:\n b:\n  steps:\n   - run: npm run build\n     env:\n"
                "      VITE_GITHUB_TOKEN: ${{ vars.VITE_GITHUB_TOKEN }}\n      VITE_API_URL: https://example.invalid\n")
            put(".env.example", f"VITE_GITHUB_TOKEN={FAKE_GH}\nVITE_SUPABASE_ANON_KEY=x\n")
            put("README.md", "Set VITE_STRIPE_SECRET_KEY in .env\n")  # prose is not scanned
            run("add", "."); run("commit", "-qm", "a")
            put("untracked.js", "import.meta.env.VITE_DB_PASSWORD\n")  # not tracked, not scanned
            f = sw.client_env_findings(d)
            self.assertEqual([(x["match"], x["places"], x["file"]) for x in f],
                             [("VITE_GITHUB_TOKEN", 3, ".env.example:1")])
            self.assertNotIn(FAKE_GH, repr(f))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(sw.main(["repo", d]), 1)
            printed = out.getvalue()
            self.assertIn("client-env-secret", printed); self.assertIn("VITE_GITHUB_TOKEN", printed)
            self.assertNotIn(FAKE_GH, printed)

    def test_clean_repo_and_missing_file(self):
        with tempfile.TemporaryDirectory() as d:
            run = lambda *a: subprocess.run(["git", "-C", d, *a], capture_output=True, check=True)
            run("init", "-q"); run("config", "user.email", "t@t"); run("config", "user.name", "t")
            for rel, text in (("a.ts", "process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY; process.env.OPENAI_API_KEY;\n"),
                              ("gone.ts", "process.env.NEXT_PUBLIC_CLIENT_SECRET\n")):
                with open(os.path.join(d, rel), "w", encoding="utf-8") as fh:
                    fh.write(text)
            run("add", "."); run("commit", "-qm", "a")
            os.remove(os.path.join(d, "gone.ts"))  # tracked but not on disk, as in a sparse checkout
            self.assertEqual(sw.client_env_findings(d), [])
        self.assertEqual(sw.client_env_findings(os.path.join(os.path.dirname(__file__), "..")), [])  # this repo itself


if __name__ == "__main__":
    unittest.main()


class Device(unittest.TestCase):
    def test_findings(self):
        raw = {"defender": {"realtime": True, "sig_age_days": 9, "tamper": True},
               "firewall": [{"name": "Public", "enabled": False}], "last_update": "2026-11-01",
               "bitlocker": 2, "uac": 1, "smb1": 1, "rdp_deny": 0}
        f = {c: ok for c, _, ok in sw.device_findings(raw)}
        self.assertFalse(f["defender signatures age"]); self.assertFalse(f["firewall"])
        self.assertFalse(f["drive encryption"]); self.assertFalse(f["SMB1 server"]); self.assertFalse(f["remote desktop"])
        self.assertTrue(f["UAC"])

    def test_secure_boot(self):
        def f(**d):
            return {c: ok for c, _, ok in sw.device_findings(d) if c.startswith("Secure Boot")}
        self.assertEqual(f(secure_boot=1, sb_cert="Updated", sb_cert_error=None), {"Secure Boot": True, "Secure Boot 2023 certs": True})
        self.assertIsNone(f(secure_boot=1, sb_cert="NotStarted")["Secure Boot 2023 certs"])
        self.assertFalse(f(secure_boot=1, sb_cert="InProgress", sb_cert_error=2147942750)["Secure Boot 2023 certs"])
        self.assertEqual(f(secure_boot=0), {"Secure Boot": False})
        self.assertEqual(f(), {"Secure Boot": None})  # older BIOS machine: no key

    def test_unknowns_not_failures(self):
        f = {c: ok for c, _, ok in sw.device_findings({"defender": "unavailable", "bitlocker": 0, "uac": 1, "rdp_deny": 1})}
        self.assertIsNone(f["defender"]); self.assertIsNone(f["drive encryption"])


class Pwned(unittest.TestCase):
    def test_only_prefix_sent(self):
        sent = []
        body = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3\r\n0000000000000000000000000000000000A:1"
        n = sw.pwned_count("password", fetch=lambda pre: sent.append(pre) or body)
        self.assertEqual((sent, n), (["5BAA6"], 3))
        self.assertEqual(sw.pwned_count("not-in-list-xyz", fetch=lambda pre: body), 0)


class Incident(unittest.TestCase):
    def test_listing_and_unknown(self):
        self.assertEqual(sw.main(["incident"]), 0)
        self.assertEqual(sw.main(["incident", "nope"]), 2)
        self.assertEqual(sw.main(["incident", "token-in-commit"]), 0)

    def test_every_incident_is_listed_where_people_look(self):
        root = Path(__file__).resolve().parents[1]
        for page in ("README.md", "skills/shieldwright/references/incidents.md"):
            text = (root / page).read_text(encoding="utf-8")
            for name in sw.INCIDENTS:
                self.assertRegex(text, r"(?<![\w-])" + name + r"(?![\w-])", (page, name))

    def test_a_playbook_names_only_playbooks_that_exist(self):
        for name, steps in sw.INCIDENTS.items():
            for other in re.findall(r"sw\.py incident ([\w-]+)", " ".join(steps)):
                self.assertIn(other, sw.INCIDENTS, name)

    def test_a_picture_of_a_minor_is_never_copied(self):
        adult, minor = sw.INCIDENTS["private-images"], sw.INCIDENTS["private-images-minor"]
        self.assertIn("private-images-minor", adult[0])                        # the age comes before "save a screenshot"
        self.assertIn("no screenshot, no copy", minor[1])
        self.assertNotRegex(" ".join(minor), r"(?i)delete|stopncii|844-878")    # a model read "delete no messages" as "delete all messages"


class Optout(unittest.TestCase):
    def test_ledger_due_rules(self):
        import datetime
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "optout.csv")
            day = datetime.date(2026, 1, 1)
            sw.optout(f, "BigSite", "removed", day)
            sw.optout(f, "SmallSite", "pending", day)
            self.assertEqual(sw.optout(f, today=day + datetime.timedelta(days=3)), [])
            due = sw.optout(f, today=day + datetime.timedelta(days=8))
            self.assertEqual([r[0] for r in due], ["SmallSite"])  # pending past a week
            due = sw.optout(f, today=day + datetime.timedelta(days=183))
            self.assertEqual([r[0] for r in due], ["BigSite", "SmallSite"])  # six-month re-search
            sw.optout(f, "bigsite", "removed", day + datetime.timedelta(days=183))  # same site, any case
            with open(f, encoding="utf-8") as h:
                self.assertEqual(h.read().lower().count("bigsite"), 1)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(sw.main(["optout", os.path.join(d, "none.csv")]), 0)
