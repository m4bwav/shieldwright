# harvestwright: ishandutta2007-invite-github-users https://github.com/ishandutta2007/Invite-GitHub-Users tier - 2026-12-23
"""`sw.py gh` names who besides the owner can change a repository. Fake API only; no real account is read."""
import contextlib, datetime, io, os, sys, unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "skills", "shieldwright", "scripts"))
import sw  # noqa: E402

NOW = datetime.datetime(2026, 12, 23, tzinfo=datetime.timezone.utc)
FORBIDDEN = (403, {}, "Must have admin rights to Repository.")


def person(login, role="write", push=True):
    return {"login": login, "role_name": role, "permissions": {"pull": True, "push": push}}


def access(people=(200, [], ""), invites=(200, [], ""), keys=(200, [], ""), unprotected=False):
    answers = {"collaborators": people, "invitations": invites, "keys": keys}
    return sw.access_findings("Owner/r", lambda ep: answers[ep.split("?")[0].rsplit("/", 1)[-1]], unprotected, NOW)


def audit(protection, rulesets, people):
    base = "repos/owner/r"
    answers = {base: (200, {"default_branch": "main"}, ""), f"{base}/branches/main/protection": protection,
               f"{base}/rulesets": rulesets, f"{base}/collaborators?per_page=100": people}
    return sw.audit_repo("owner/r", api=lambda ep: answers.get(ep, (404, {}, "Not Found")))


class Access(unittest.TestCase):
    def test_owner_alone(self):
        r = access(people=(200, [person("owner", "admin")], ""))
        self.assertEqual((r["can_push"]["state"], r["open_invitations"]["state"], r["deploy_keys"]["state"]),
                         ("only the owner", "none", "none"))
        self.assertFalse(any(v["warn"] for v in r.values()))

    def test_people_who_can_push_are_named(self):
        people = (200, [person("owner", "admin"), person("ann"), person("bob", "admin"), person("eve", "read", False)], "")
        r = access(people=people)["can_push"]
        self.assertEqual((r["state"], r["warn"]), ("2 besides the owner: ann (write), bob (admin)", False))
        r = access(people=people, unprotected=True)["can_push"]
        self.assertTrue(r["warn"])
        self.assertIn("default branch has no rule", r["state"])

    def test_no_rights_is_unknown_never_nobody(self):
        r = access(FORBIDDEN, FORBIDDEN, (404, {}, "Not Found"), unprotected=True)
        self.assertEqual({(v["state"], v["warn"]) for v in r.values()}, {("unknown", False)})
        self.assertEqual(access(people=(200, None, ""))["can_push"]["state"], "unknown")
        self.assertEqual(access(people=(0, None, ""))["can_push"]["state"], "unknown")

    def test_a_full_page_says_there_may_be_more(self):
        r = access(people=(200, [person(f"u{i}") for i in range(100)], ""))["can_push"]
        self.assertEqual(r["state"], "100+ besides the owner: u0 (write), u1 (write), u2 (write), u3 (write), u4 (write) and 95 more")

    def test_open_invitations(self):
        r = access(invites=(200, [{"invitee": {"login": "ann"}, "permissions": "write", "expired": False},
                                  {"invitee": None, "permissions": "admin"},
                                  {"invitee": {"login": "old"}, "permissions": "write", "expired": True}], ""))
        self.assertEqual(r["open_invitations"]["state"], "2: ann (write), by email (admin)")
        self.assertEqual(access(invites=(200, [{"expired": True}], ""))["open_invitations"]["state"], "none")

    def test_deploy_keys(self):
        def key(title, read_only=False, used=None, made="2026-01-01T00:00:00Z", **more):
            return dict(title=title, read_only=read_only, last_used=used, created_at=made, key="ssh-ed25519 AAAA", **more)
        r = access(keys=(200, [key("reads", True), key("busy", used="2026-12-20T08:00:00Z")], ""))["deploy_keys"]
        self.assertEqual((r["state"], r["warn"]), ("2, 1 can write", False))
        r = access(keys=(200, [key("never"), key("stale", used="2026-02-01T00:00:00Z"), key("new", made="2026-12-22T00:00:00Z"),
                               key("off", enabled=False), key("odd", made="yesterday")], ""))["deploy_keys"]
        self.assertTrue(r["warn"])
        self.assertEqual(r["state"], "5, 4 can write; idle: never (never used, added 356 days ago), stale (last used 325 days ago)")
        self.assertNotIn("AAAA", repr(r))

    def test_warns_only_where_a_rule_was_possible_and_missing(self):
        two = (200, [person("owner", "admin"), person("ann")], "")
        none, paid = (404, {}, "Branch not protected"), (403, {}, "Upgrade to GitHub Pro or make this repository public to enable this feature.")
        rule = {"target": "branch", "enforcement": "active"}
        for protection, rulesets, warn in (
                (none, (200, [], ""), True),
                (none, (200, [dict(rule, enforcement="disabled")], ""), True),
                (none, (200, [dict(rule, target="tag")], ""), True),
                (none, (200, [rule], ""), False),
                (none, FORBIDDEN, False),
                ((200, {}, ""), (200, [], ""), False),
                (paid, paid, False)):
            with self.subTest(protection=protection, rulesets=rulesets):
                self.assertEqual(audit(protection, rulesets, two)["can_push"]["warn"], warn)

    def test_printed_and_exit_code(self):
        for warn, code in ((True, 1), (False, 0)):
            res = {"can_push": {"state": "1 besides the owner: ann (write)", "warn": warn}}
            out = io.StringIO()
            with mock.patch.object(sw.shutil, "which", return_value="gh"), mock.patch.object(sw, "audit_repo", return_value=res), \
                    contextlib.redirect_stdout(out):
                self.assertEqual(sw.main(["gh", "o/r"]), code)
            self.assertIn("ann (write)", out.getvalue())
            self.assertIn("only the owner knows", out.getvalue())


if __name__ == "__main__":
    unittest.main()
