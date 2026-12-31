"""A result says how much was read: a cut list, a shallow clone or a mistyped owner is no clean result."""
import contextlib, io, json, os, subprocess, sys, tempfile, unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "skills", "shieldwright", "scripts"))
import sw  # noqa: E402

RULESET = {"id": 7, "target": "branch", "enforcement": "active"}
ADMIN = {"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}
WRITE = {"actor_id": 4, "actor_type": "RepositoryRole", "bypass_mode": "always"}


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = sw.main(list(args))
    return code, out.getvalue(), err.getvalue()


def git(folder, *args):
    subprocess.run(["git", "-C", folder, "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], check=True, capture_output=True)


class Alerts(unittest.TestCase):
    def audit(self, alerts):
        def api(ep):  # like GitHub: 30 a page and every state, unless asked otherwise
            path, _, query = ep.partition("?")
            if not path.endswith("alerts") or path.endswith("vulnerability-alerts"):
                return 404, {}, "Not Found"
            asked = dict(q.split("=") for q in query.split("&") if q)
            rows = [a for a in alerts if a["state"] == asked.get("state", a["state"])]
            return 200, rows[:int(asked.get("per_page", 30))], ""
        return sw.audit_repo("o/r", api=api)["dependabot_alerts"]

    def test_an_open_alert_behind_a_page_of_closed_ones(self):
        r = self.audit([{"state": "fixed"}] * 30 + [{"state": "open"}])
        self.assertEqual((r["state"], r["warn"]), ("on (1 open)", True))

    def test_a_full_page_says_so(self):
        self.assertEqual(self.audit([{"state": "open"}] * 99)["state"], "on (99 open)")
        self.assertEqual(self.audit([{"state": "open"}] * 140)["state"], "on (100 open; first 100 read, there may be more)")
        self.assertEqual(self.audit([])["state"], "on (0 open)")


class Rulesets(unittest.TestCase):
    def audit(self, rules, *actors, one=None):
        base = "repos/owner/r"
        answers = {base: (200, {"default_branch": "release/1"}, ""), f"{base}/branches/release/1/protection": (404, {}, "Branch not protected"),
                   f"{base}/rulesets": (200, [RULESET], ""), f"{base}/rules/branches/release%2F1?per_page=100": rules,
                   f"{base}/rulesets/7": one or (200, dict(RULESET, bypass_actors=list(actors)), ""),
                   f"{base}/collaborators?per_page=100": (200, [{"login": "owner", "role_name": "admin", "permissions": {"push": True}},
                                                                {"login": "ann", "role_name": "write", "permissions": {"push": True}}], "")}
        r = sw.audit_repo("owner/r", api=lambda ep: answers.get(ep, (404, {}, "Not Found")))
        return r["rulesets"]["state"], r["can_push"]["warn"]

    RULES = (200, [{"type": "deletion", "ruleset_id": 7}, {"type": "non_fast_forward", "ruleset_id": 7}], "")

    def test_the_rules_and_who_may_go_round_them(self):
        kinds = "on; release/1: deletion, non_fast_forward; "
        self.assertEqual(self.audit(self.RULES), (kinds, False))
        self.assertEqual(self.audit(self.RULES, ADMIN), (kinds + "may go round it: role admin", False))
        others = [{"actor_id": 9, "actor_type": "User"}, {"actor_id": 3, "actor_type": "Integration"}, {"actor_type": "DeployKey", "actor_id": None},
                  {"actor_type": "OrganizationAdmin", "actor_id": 1}, {"actor_id": 77, "actor_type": "RepositoryRole", "bypass_mode": "pull_request"}]
        self.assertEqual(self.audit(self.RULES, *others)[0],
                         kinds + "may go round it: user 9, app 3, deploy keys, organization admins, role 77 (pull requests only)")

    def test_a_rule_the_write_role_may_go_round_stops_nobody(self):
        self.assertTrue(self.audit(self.RULES, WRITE)[1])
        self.assertTrue(self.audit(self.RULES, dict(WRITE, bypass_mode="exempt"))[1])
        self.assertFalse(self.audit(self.RULES, dict(WRITE, bypass_mode="pull_request"))[1])

    def test_a_ruleset_for_other_branches_is_no_rule_here(self):
        for rules in ([], [{"type": "copilot_code_review", "ruleset_id": 7}]):
            self.assertEqual(self.audit((200, rules, "")), ("on; none protects release/1", True))

    def test_no_ruleset_that_counts(self):
        off = {"repos/o/r/rulesets": (200, [dict(RULESET, enforcement="disabled")], "")}
        self.assertEqual(sw.audit_repo("o/r", api=lambda ep: off.get(ep, (404, {}, "Not Found")))["rulesets"]["state"], "on; none protects main")

    def test_what_cannot_be_read_is_unknown_and_never_a_warning(self):
        self.assertEqual(self.audit((403, {}, "")), ("on", False))
        for one in ((404, None, ""), (200, dict(RULESET), ""), (200, dict(RULESET, bypass_actors=None), "")):
            self.assertEqual(self.audit(self.RULES, one=one), ("on; release/1: deletion, non_fast_forward; who may go round it: unknown", False))
        for odd in (None, "x", {}):
            self.assertEqual(self.audit((200, [odd], "")), ("on; release/1: rule without a name; who may go round it: unknown", False))
        self.assertIn("unnamed", self.audit(self.RULES, None)[0])


class Owner(unittest.TestCase):
    def owner(self, *more, stdout="", code=0, stderr=""):
        done = subprocess.CompletedProcess([], code, stdout, stderr)
        with mock.patch.object(sw.shutil, "which", return_value="gh"), mock.patch.object(sw.subprocess, "run", return_value=done) as ran, \
                mock.patch.object(sw, "audit_repo", return_value={}):
            return run("gh", "someone", *more), ran

    def test_an_owner_that_cannot_be_read_is_not_clean(self):
        (code, _, err), _ = self.owner(code=1, stderr="unknown owner type")
        self.assertEqual((code, err.strip()), (2, "no repository read for someone: unknown owner type"))
        self.assertEqual(self.owner()[0][0], 2)

    def test_a_repository_that_answers_nothing(self):
        done = subprocess.CompletedProcess([], 1, "", "gh: not logged in")
        with mock.patch.object(sw.shutil, "which", return_value="gh"), mock.patch.object(sw.subprocess, "run", return_value=done):
            code, _, err = run("gh", "o/typo")
        self.assertEqual((code, "nothing could be read about o/typo" in err), (2, True))

    def test_repositories_left_out_are_said(self):
        (code, out, err), ran = self.owner("--limit", "2", stdout="o/a\no/b\no/c\n")
        self.assertIn("3", ran.call_args[0][0])
        self.assertEqual((code, "o/c" in out, "only the first 2 repositories" in err), (0, False, True))
        self.assertEqual(self.owner("--limit", "2", stdout="o/a\no/b\n")[0][2], "")
        for limit in ("0", "-3"):
            (code, _, err), ran = self.owner("--limit", limit, stdout="o/a\n")
            self.assertEqual((code, err.strip(), ran.called), (2, "--limit must be 1 or more", False))


class Ledger(unittest.TestCase):
    def test_a_file_that_is_not_there(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "removals.csv")
            self.assertIn("no such file", run("optout", path)[1])
            run("optout", path, "--add", "Somesite", "--status", "removed")
            self.assertEqual(run("optout", path)[:2], (0, "nothing due\n"))


class History(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.full = os.path.join(self.dir, "full")
        os.mkdir(self.full)
        git(self.full, "init", "-q", "-b", "main")
        for text in ("key = 'AKIA" + "Q3EGRNB4" + "XWZTPLMK'", "nothing here"):
            with open(os.path.join(self.full, "a.txt"), "w") as f:
                f.write(text + "\n")
            git(self.full, "add", ".")
            git(self.full, "commit", "-qm", "c")
        git(self.full, "branch", "side")

    def scan(self, name, *clone):
        target = os.path.join(self.dir, name)
        subprocess.run(["git", "clone", "-q", *clone, "file://" + self.full.replace(os.sep, "/"), target], check=True, capture_output=True)
        return run("repo", target, "--json")

    def test_a_shallow_clone_is_named(self):
        with mock.patch.object(sw.shutil, "which", return_value=None):
            code, out, _ = run("repo", self.full, "--json")
            self.assertEqual((code, json.loads(out)["commits"], json.loads(out)["partial"]), (1, 2, ""))
            code, out, _ = self.scan("whole")
            self.assertEqual((code, json.loads(out)["partial"]), (1, ""))
            code, out, _ = self.scan("one", "--depth", "1")
            self.assertEqual((code, json.loads(out)["commits"]), (0, 1))  # the key is in the commit that was not fetched
            self.assertIn("shallow clone", json.loads(out)["partial"])
            self.assertIn("single branches", json.loads(out)["partial"])
            self.assertIn("NOT THE WHOLE HISTORY", run("repo", os.path.join(self.dir, "one"))[1])
            self.assertNotIn("shallow", json.loads(self.scan("single", "--single-branch")[1])["partial"])
            self.assertIn("single branches", json.loads(self.scan("other", "--single-branch", "-o", "upstream")[1])["partial"])
            second = os.path.join(self.dir, "whole")  # one remote read whole, a second for one branch only
            git(second, "remote", "add", "-t", "side", "fork", self.full)
            self.assertEqual(json.loads(run("repo", second, "--json")[1])["partial"], "")
            with mock.patch.object(sw, "git_history", return_value=subprocess.CompletedProcess([], 128, "", "fatal: bad object")):
                with self.assertRaisesRegex(SystemExit, "could not read the whole history.*bad object"):
                    run("repo", self.full)

    def test_gitleaks_that_fails_is_no_clean_result(self):
        real, failed = subprocess.run, subprocess.CompletedProcess([], 1, "", "fatal")
        def fake(command, *args, **more):
            return failed if command[0] == "gitleaks" else real(command, *args, **more)
        with mock.patch.object(sw.shutil, "which", return_value="gitleaks"), mock.patch.object(sw.subprocess, "run", side_effect=fake):
            engine, found = sw.scan_repo(self.full)
        self.assertEqual((engine, len(found)), ("builtin", 1))

    def test_a_secret_written_while_merging(self):
        def put(text):
            with open(os.path.join(self.full, "a.txt"), "w") as f:
                f.write(text + "\n")
        git(self.full, "checkout", "-q", "side")
        put("theirs")
        git(self.full, "commit", "-qam", "theirs")
        git(self.full, "checkout", "-q", "main")
        put("ours")
        git(self.full, "commit", "-qam", "ours")
        with self.assertRaises(subprocess.CalledProcessError):
            git(self.full, "merge", "-q", "side")
        put("key = 'AKIA" + "ZZ4PLMQ7" + "RTYWXCVB'")
        git(self.full, "commit", "-qam", "merged")
        found = sw.scan_text(sw.git_history(self.full).stdout)
        self.assertEqual((len(found), {f["file"] for f in found}), (2, {"a.txt"}))

    def test_no_repository(self):
        with self.assertRaises(SystemExit):
            run("repo", self.dir)


if __name__ == "__main__":
    unittest.main()
