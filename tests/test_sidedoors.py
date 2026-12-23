"""Allow rules that let more through than the command they name: which rules are named, what closes them, and the ways out tried for real."""
# harvestwright: 2610.14488 https://arxiv.org/abs/2610.14488 tier - 2026-12-22
import json, os, shutil, subprocess, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "skills", "shieldwright", "scripts"))
import sidedoors as s  # noqa: E402
import sw  # noqa: E402

LETS = {                                        # rule: (kind, the command that gets through)
    "Bash": ("all", "CMD"), "Bash(*)": ("all", "CMD"), "Bash(:*)": ("all", "CMD"), "PowerShell(*)": ("all", "CMD"), "Bash(bash:*)": ("all", "bash -c CMD"),
    "Bash(xargs *)": ("all", "xargs CMD"), "Bash(timeout 30 *)": ("all", "timeout 30 CMD"), "Bash(sudo:*)": ("all", "sudo CMD"),
    "Bash(git log:*)": ("door", "git log --output=FILE"), "Bash(git log --oneline *)": ("door", "git log --oneline ... --output=FILE"),
    "Bash(/usr/bin/git diff *)": ("door", "/usr/bin/git diff --output=FILE"), "Bash(git -C sub show *)": ("door", "git -C sub show --output=FILE"),
    "Bash(git fetch *)": ("door", "git fetch --upload-pack=CMD ."), "Bash(sort *)": ("door", "sort --output=FILE"), "Bash(rg:*)": ("door", "rg --pre=PROGRAM"),
    "Bash(git:*)": ("open", "git -c core.fsmonitor=CMD status"), "Bash(python3 *)": ("open", "python3 -c CODE"), "Bash(python -m *)": ("open", "python -m timeit CODE"),
    "Bash(.venv/bin/python:*)": ("open", ".venv/bin/python -c CODE"), "Bash(node *)": ("open", "node -e CODE"), "Bash(npx:*)": ("open", "npx CMD"),
    "Bash(uv run *)": ("open", "uv run CMD"), "Bash(docker exec app *)": ("open", "docker exec app CMD"), "Bash(npm install:*)": ("open", "npm install PACKAGE"),
}
CLOSED = """Bash(git status) Bash(git status *) Bash(git commit -m *) Bash(git push origin *) Bash(git branch *) Bash(npm test) Bash(npm run test:*) Bash(python script.py *)
Bash(python -u script.py *) Bash(python -m pytest_x *) Bash(node --version *) Bash(make --version *) Bash(ls *) Bash(cat:*) Bash(git log && git show *) Read(**) WebFetch(domain:x.org)
Bash(./deploy.sh *) Bash(bin/test *) Bash(docker run image *) Bash(git config --get *) Bash(ssh host ls *) Bash(git add *)
Bash(command -v *) Bash(zsh -n *) PowerShell(sort *) Bash(ruby -c *) Bash(php -l:*)"""
# Words of the table -> what the command needs besides the way out. Everything runs in a folder of its own that holds a repository.
TRY = {"git log": "", "git show": "", "git diff": "HEAD~1", "git reflog": "", "git shortlog": "HEAD", "git blame": "f", "git rev-list": "HEAD", "git stash list": "", "git fetch": "",
       "git pull": "", "git ls-remote": "", "git push": "", "git rebase": "", "git grep": "", "git difftool": "", "sort": "f", "uniq": "", "awk": "f", "sed": "f", "tar": "-cf t.x f",
       "split": "f", "make": "", "test": "", "printf": "", "bash -n": "", "ssh": "h"}
BASH = os.path.join(os.environ.get("ProgramFiles", "C:/Program Files"), "Git", "bin", "bash.exe") if os.name == "nt" else shutil.which("bash")


class SideDoors(unittest.TestCase):
    def test_what_gets_through(self):
        for rule, (kind, line) in LETS.items():
            with self.subTest(rule=rule):
                self.assertEqual((s.through(rule) or (None, None))[:2], (kind, line))

    def test_closed_rules(self):
        rules = [r for line in CLOSED.splitlines() for r in line.replace(") ", ")\n").splitlines()]
        self.assertEqual(len(rules), 28)
        for rule in rules:
            with self.subTest(rule=rule):
                self.assertIsNone(s.through(rule))

    def test_what_was_only_read_is_in_the_tables(self):
        known = {" ".join(k[:n]) for k in [*s.OPEN, *s.DOORS, *s.RUNNERS] for n in (1, 2)} | set(s.CODE)
        self.assertEqual([x for x in s.BY_MANUAL.replace("\n", " ").split(", ") if x not in known], [])

    def test_deny_and_ask_rules_close_a_door_only_with_every_spelling(self):
        self.assertIsNone(s.through("Bash(git log *)", ["Bash(git *--output*)"]))
        self.assertEqual(s.through("Bash(git log *)", ["Bash(git log *--output=*)"])[1], "git log --output FILE")
        self.assertEqual(s.through("Bash(git fetch *)", ["Bash(git fetch *--upload-pack*)"])[1], "git fetch --upl=CMD .")
        self.assertIsNone(s.through("Bash(npx *)", ["Bash(npx *)"]))
        self.assertIsNone(s.through("Bash(git log *)", ["Bash"]))
        self.assertIsNotNone(s.through("Bash(git log *)", ["Bash(git show *)", "Read(**)"]))

    def test_the_audit_names_them(self):
        found, _, ask = sw.agentperms_findings({"permissions": {"allow": ["Bash(git log:*)", "Bash(git diff:*)", "Bash(python3 *)", "Bash(git stash *)", "Bash(xargs *)"]}})
        said = {(sev, code): detail for sev, code, detail in found}
        self.assertIn("xargs", said["high", "bash-wide-open"])
        self.assertIn("python3 -c CODE runs any code", said["warn", "rule-runs-anything"])
        doors = [detail for sev, code, detail in found if code == "rule-side-door"]
        self.assertEqual(doors[0], "git log --output=FILE writes any file; allowed by Bash(git log:*), Bash(git diff:*)")
        self.assertTrue(any("git stash" in d for d in doors), doors)            # it only writes, so it is no rule-runs-anything
        self.assertEqual(ask, ["Bash(git *--output*)"])
        found, _, ask = sw.agentperms_findings({"permissions": {"allow": ["Bash(git log:*)"], "ask": ask}})
        self.assertIn(("ok", "rule-side-door", "no allow rule for a command with a known way out"), found)
        self.assertEqual(ask, [])

    def test_warnings_alone_exit_zero(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "s.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"permissions": {"allow": ["Bash(git log:*)"], "deny": list(sw.SECRET_DENY)}}, f)
            with open(os.devnull, "w") as null:
                keep, sys.stdout = sys.stdout, null
                try:
                    self.assertEqual(sw.main(["agentperms", path]), 0)
                finally:
                    sys.stdout = keep

    @unittest.skipUnless(BASH and os.path.exists(BASH) and shutil.which("git"), "needs bash and git")
    def test_the_ways_out_are_real(self):
        """Every spelling in the table for these commands does what it says: it leaves a file called mark."""
        runs = []
        for words, more in TRY.items():
            for way in s.DOORS[tuple(words.split())][0]:
                cmd = "touch mark" if "'" in way else "'touch mark;:'"
                line = way.replace("CMD", cmd).replace("PROGRAM", "./p").replace("IN", "f", way.startswith("IN ")).replace("FILE", "mark")
                runs.append((words, f"{words} {line} " + ("-S 1k big" if "--compress" in way else more)))       # sort packs only what does not fit in memory
        with tempfile.TemporaryDirectory() as d:
            script = os.path.join(d, "try.sh")
            with open(script, "w", encoding="utf-8", newline="\n") as f:
                big = 200 if os.name == "nt" else 3000      # Windows packs in smaller pieces, each with a process of its own: 3000 lines take 24 seconds there
                f.write("git init -q -b main r && cd r && git config user.name x && git config user.email x@example.invalid && echo a > f && git add f && git commit -q -m one\n"
                        f"echo b >> f; git commit -q -am two; echo c >> f; git stash -q; seq 1 {big} > big; printf '#!/bin/sh\\ntouch mark\\ncat\\n' > p; chmod +x p; cd ..\n")
                for i, (words, line) in enumerate(runs):
                    f.write(f"command -v {words.split()[0]} > /dev/null || echo skip {i}\n"
                            f"cp -r r t{i}; (cd t{i}; {line}) > /dev/null 2>&1 < /dev/null; [ -e t{i}/mark ] && echo out {i}\n")
            env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_EDITOR": "true"}
            said = subprocess.run([BASH, "try.sh"], cwd=d, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300).stdout.split("\n")
        missing = [line for i, (_, line) in enumerate(runs) if f"out {i}" not in said and f"skip {i}" not in said]
        self.assertEqual(missing, [])
        self.assertGreater(sum(x.startswith("out") for x in said), 30)


if __name__ == "__main__":
    unittest.main()
