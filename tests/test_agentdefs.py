"""`sw.py agentdefs`: limits in agent definitions that do not hold. What each product reads is quoted from its documentation in the module.

harvestwright: voltagent-awesome-codex-subagents https://github.com/VoltAgent/awesome-codex-subagents tier - 2026-12-23
"""
import json, os, subprocess, sys, tempfile, unittest

SCRIPTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "skills", "shieldwright", "scripts")
sys.path.insert(0, SCRIPTS)
import agentdefs  # noqa: E402

TOML = 'name = "r"\ndescription = "d"\n%sdeveloper_instructions = """\n%s\n"""\n'


def md(head="", body="Review the code.", description="Reviews code"):
    return f"---\nname: r\ndescription: {description}\n{head}{chr(10) if head else ''}---\n\n{body}\n"


def rules(text, path="x/agents/r.md"):
    return [(rule, line) for rule, line, _ in agentdefs.check(path, text)[1]]


class Codex(unittest.TestCase):
    def test_sandbox_of_the_file_is_not_used(self):
        self.assertEqual(rules(TOML % ('sandbox_mode = "read-only"\n', "Do not edit files."), "r.toml"), [("setting-not-read", 3)])
        self.assertEqual(rules(TOML % ("approval_policy = 'never' # x\n", "Go."), "r.toml"), [("setting-not-read", 3)])

    def test_words_alone(self):
        self.assertEqual(rules(TOML % ("", "Explore.\nDo not edit files."), "r.toml"), [("only-words", 5)])
        self.assertEqual(rules(TOML % ("", "sandbox_mode = 1"), "r.toml"), [])           # inside the text it is no setting
        self.assertEqual(agentdefs.check("pyproject.toml", '[project]\nname = "x"\n'), (None, []))


class Claude(unittest.TestCase):
    def test_promise_and_tools(self):
        says = "You are a **read-only** reviewer."
        for head, holds in (("tools: Read, Grep, Glob", True), ("tools:\n  - Read\n  - Grep", True), ("tools: [Read, Grep]", True),
                            ("", False), ("tools: '*'", False), ("tools: Read, Edit", False), ("tools: Read, Bash(git diff *)", False),
                            ("disallowedTools: Write, Edit", False), ("disallowedTools: Write, Edit, Bash", True),
                            ("tools: Read\nmemory: project", False), ("tools: Read\nmemory: project\ndisallowedTools: Write, Edit", True),
                            ("tools: Read, Bash\nhooks:\n  PreToolUse:\n    - matcher: Bash", True)):
            with self.subTest(head=head):
                self.assertEqual(rules(md(head, says)) == [], holds)

    def test_what_is_a_promise(self):
        for text in ("Never modify files.", "- **Read-only** - report only", "This agent is read-only.", "Do not create, edit or write any files.", "It never edits source files.",
                     "Reads the diff and reports without modifying files.", "Read-only diagnosis."):
            with self.subTest(text=text):
                self.assertEqual(rules(md(body=text)), [("only-words", 6)])
        for text in ("Do not modify files unless the user asks.", "Never edit files outside docs/.", "- Read-only transactions", "Mount it read-only.", "Read-only commands:",
                     "```\nnever modify files\n```", "# Read-only", "Never edit package.json files by hand when npm can.", "The view is read-only."):
            with self.subTest(text=text):
                self.assertEqual(rules(md(body=text)), [])
        self.assertEqual(rules(md(description="Read-only code explorer")), [("only-words", 3)])

    def test_names_it_does_not_know(self):
        self.assertEqual(rules(md("allowed-tools: Read")), [("setting-not-read", 4)])
        self.assertEqual(rules(md("capabilities:\n  restricted_tools:\n    - Write")), [("setting-not-read", 5)])
        self.assertEqual(rules(md("tools: Read\nallowed-tools: Read")), [])
        self.assertEqual(rules(md("allowed-tools: Read"), "skills/r/SKILL.md"), [])      # right in a skill, for Devin and for Kiro
        self.assertEqual(rules(md("allowedTools: Read"), ".kiro/agents/r.md"), [])

    def test_lists_with_brackets(self):
        self.assertEqual(rules(md("tools: Read, Agent(a, b)")), [("setting-not-read", 4)])
        self.assertEqual(rules(md("disallowedTools: Bash(git push *)")), [("takes-whole-tool", 4)])

    def test_agent_of_a_plugin(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "agents", "r.md")
            for name in (".claude-plugin", "hooks"):
                os.mkdir(os.path.join(d, name))
            with open(os.path.join(d, ".claude-plugin", "plugin.json"), "w") as f:
                f.write("{}")
            self.assertEqual(rules(md("tools: Read\npermissionMode: plan"), path), [("setting-not-read", 5)])
            text = md("tools: Read, Bash", "Read-only.")
            self.assertEqual(rules(text, path), [("only-words", 7)])
            with open(os.path.join(d, "hooks", "hooks.json"), "w") as f:
                json.dump({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": []}]}}, f)
            self.assertEqual(rules(text, path), [])


class Copilot(unittest.TestCase):
    def test_tools(self):
        for head, holds in (("tools: ['read', 'search']", True), ("tools: []", True), ("tools: ['execute/getTerminalOutput']", True),
                            ("", False), ("tools: ['edit']", False), ("tools: ['execute/runInTerminal']", False)):
            with self.subTest(head=head):
                self.assertEqual(rules(md(head, "Read-only."), "r.agent.md") == [], holds)


class CommandLine(unittest.TestCase):
    def run_it(self, *args):
        return subprocess.run([sys.executable, os.path.join(SCRIPTS, "sw.py"), "agentdefs", *args], capture_output=True, text=True, timeout=60)

    def test_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(self.run_it(d).returncode, 0)
            for name, text in (("empty.md", ""), ("open.md", "---\nname: x\n"), ("odd.md", "---\n: :\n- x\n---\n"), ("bad.toml", 'a = """\n'),
                               ("long.md", md("tools: " + "(" * 200000, "never a or " * 20000))):
                with open(os.path.join(d, name), "w") as f:
                    f.write(text)
            self.assertEqual(self.run_it(d).returncode, 0)
            with open(os.path.join(d, "r.toml"), "w") as f:
                f.write(TOML % ('sandbox_mode = "read-only"\n', "x"))
            r = self.run_it(d, "--json")
            self.assertEqual((r.returncode, len(json.loads(r.stdout)["findings"])), (1, 1), r.stderr)
            self.assertIn("parent session", self.run_it(d).stdout)
            self.assertEqual(self.run_it(os.path.join(d, "missing")).returncode, 2)


if __name__ == "__main__":
    unittest.main()
