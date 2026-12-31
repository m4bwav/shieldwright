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


OWNER = person("owner", "admin")
MORE = "; first 100 read, there may be more"


def access(people=(200, [OWNER], ""), invites=(200, [], ""), keys=(200, [], ""), unprotected=False):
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

    def push_state(self, *people, **more):
        return access(people=(200, list(people), ""), **more)["can_push"]["state"]

    def test_a_full_page_says_there_may_be_more(self):
        self.assertEqual(self.push_state(OWNER, *[person(f"u{i}") for i in range(99)]),
                         "99 besides the owner: u0 (write), u1 (write), u2 (write), u3 (write), u4 (write) and 94 more" + MORE)
        # nothing to list on a full page is not the same as nobody
        self.assertEqual(self.push_state(OWNER, *[person(f"u{i}", "read", False) for i in range(99)]), "nobody else so far" + MORE)
        self.assertEqual(self.push_state(OWNER, *[person(f"u{i}", "read", False) for i in range(98)]), "only the owner")
        r = access(invites=(200, [{"expired": True}] * 100, ""), keys=(200, [{"read_only": True}] * 100, ""))
        self.assertEqual(r["open_invitations"]["state"], "none so far" + MORE)
        self.assertEqual(r["deploy_keys"]["state"], "100, 0 can write" + MORE)

    def test_permissions_left_out_fall_back_to_the_role(self):
        for perms in ({"permissions": None}, {"permissions": {}}, {}):
            for role, state in (("admin", "1 besides the owner: bob (admin)"), ("maintain", "1 besides the owner: bob (maintain)"),
                                ("read", "only the owner"), ("triage", "only the owner"),
                                (None, "access not known for 1: bob"), ("release-manager", "access not known for 1: bob")):
                with self.subTest(perms=perms, role=role):
                    self.assertEqual(self.push_state(OWNER, dict(perms, login="bob", role_name=role)), state)
        self.assertEqual(self.push_state(OWNER, {"login": "bob", "permissions": {"admin": True}}), "1 besides the owner: bob (role not given)")
        r = access(people=(200, [OWNER, {"login": "bob", "role_name": "admin", "permissions": None}], ""), unprotected=True)
        self.assertTrue(r["can_push"]["warn"])
        r = access(people=(200, [OWNER, person("ann"), {"login": "bob"}], ""), unprotected=True)["can_push"]
        self.assertEqual((r["state"], r["warn"]),
                         ("1 besides the owner: ann (write); access not known for 1: bob; default branch has no rule against them", True))

    def test_unreadable_entries_are_counted_not_dropped(self):
        for bad in (None, "x", [], {}):
            with self.subTest(bad=bad):
                r = access((200, [bad], ""), (200, [bad], ""), (200, [bad], ""), unprotected=True)
                self.assertEqual([v["state"] for v in r.values()], [
                    "access not known for 1: no name given", "1: no name given (permission not given)", "1, 0 can write, not known for 1"])
                self.assertFalse(any(v["warn"] for v in r.values()))

    def test_an_organization_is_no_person(self):
        nobody = "unknown (the list shows nobody who can push, not even an owner)"
        self.assertEqual(self.push_state(), nobody)
        self.assertEqual(self.push_state(person("al", "read", False)), nobody)
        self.assertEqual(self.push_state(person("alice", "admin"), person("bob")), "2 can push: alice (admin), bob (write)")

    def test_open_invitations(self):
        r = access(invites=(200, [{"invitee": {"login": "ann"}, "permissions": "write", "expired": False},
                                  {"invitee": None, "permissions": "admin"},
                                  {"invitee": {"login": "old"}, "permissions": "write", "expired": True}], ""))
        self.assertEqual(r["open_invitations"]["state"], "2: ann (write), no name given (admin)")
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
        for used, how in (("not a date", "last use not known, added"), ("0001-01-01T00:00:00Z", "last use not known, added"), (None, "never used, added")):
            r = access(keys=(200, [key(None, used=used)], ""))["deploy_keys"]
            self.assertEqual((r["state"], r["warn"]), (f"1, 1 can write; idle: no title ({how} 356 days ago)", True))
        self.assertFalse(access(keys=(200, [key("new", used="0001-01-01T00:00:00Z", made="2026-12-20T00:00:00Z")], ""))["deploy_keys"]["warn"])
        half = [{"title": "t", "created_at": "2020-01-01T00:00:00Z"}, key("null", None), key("ok", True)]
        r = access(keys=(200, half, ""))["deploy_keys"]
        self.assertEqual((r["state"], r["warn"]), ("3, 0 can write, not known for 2", False))

    def test_warns_only_where_a_rule_was_possible_and_missing(self):
        two = (200, [person("owner", "admin"), person("ann")], "")
        none, paid = (404, {}, "Branch not protected"), (403, {}, "Upgrade to GitHub Pro or make this repository public to enable this feature.")
        rule = {"target": "branch", "enforcement": "active"}
        for protection, rulesets, warn in (
                (none, (200, [], ""), True),
                (none, (200, [dict(rule, enforcement="disabled")], ""), True),
                (none, (200, [dict(rule, target="tag")], ""), True),
                (none, (200, [rule], ""), False),
                (none, (200, [None], ""), False),
                (none, (200, [dict(rule, target=None, enforcement=None)], ""), False),
                (none, FORBIDDEN, False),
                ((200, {}, ""), (200, [], ""), False),
                (paid, paid, False)):
            with self.subTest(protection=protection, rulesets=rulesets):
                self.assertEqual(audit(protection, rulesets, two)["can_push"]["warn"], warn)

    def test_a_null_message_or_default_branch_does_not_stop_the_audit(self):
        self.assertEqual(sw.classify(403, None), "unknown")
        r = sw.audit_repo("owner/r", api=lambda ep: (200, {"default_branch": None}, "") if ep == "repos/owner/r" else (403, {}, None))
        self.assertEqual((r["branch_protection"]["state"], r["can_push"]["state"]), ("unknown", "unknown"))

    def test_no_content_is_not_an_answer(self):
        self.assertEqual({v["state"] for v in access((204, None, ""), (204, None, ""), (204, None, "")).values()}, {"unknown"})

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
