"""Limits in an agent definition that do not hold: a setting the product does not read there, or a promise not to write beside tools that write.

Somebody who picks a "read-only reviewer" from a collection reads the file and believes it. But Codex takes the sandbox from the parent session
and drops `sandbox_mode` from an agent file; Claude Code ignores a field whose name it does not know without a word, and gives an agent without
a `tools` line every tool. The text may still keep the agent from writing. Nothing stops it when a page it reads says otherwise.

What each product reads, as documented on 2026-12-23:
  Codex        https://learn.chatgpt.com/docs/agent-configuration/subagents
  Claude Code  https://code.claude.com/docs/en/sub-agents
  Copilot      https://docs.github.com/en/copilot/reference/custom-agents-configuration

harvestwright: voltagent-awesome-codex-subagents https://github.com/VoltAgent/awesome-codex-subagents tier - 2026-12-23
"""
import json, os, re

from oversight import LIMIT, SKIP_DIRS, cut, newest

# Names people write for a field of Claude Code, and the one it reads. The first belongs to skills and commands, where it is right.
MEANT = {"allowed-tools": "tools", "allowedtools": "tools", "allowed_tools": "tools", "tool": "tools", "disallowed-tools": "disallowedTools",
         "disallowed_tools": "disallowedTools", "denied-tools": "disallowedTools", "deniedtools": "disallowedTools", "permission-mode": "permissionMode",
         "permission_mode": "permissionMode", "permissions": "permissionMode", "max-turns": "maxTurns", "max_turns": "maxTurns"}
NOT_FROM_A_PLUGIN = ("permissionMode", "hooks")
WRITERS = {"write", "edit", "multiedit", "notebookedit", "editfiles", "createfile", "createfiles"}
SHELLS = {"bash", "powershell", "shell", "execute", "monitor", "repl", "runcommands", "runinterminal", "runtask", "runtasks"}

NOT = r"(?:do not|don['\u2019]t|never|must not|may not|cannot|can['\u2019]t|will not|won['\u2019]t|does not|doesn['\u2019]t|not allowed to|without)"
VERB = r"(?:modif(?:y|ies|ying)|edit(?:s|ing)?|writ(?:e|es|ing)|chang(?:e|es|ing)|alter(?:s|ing)?|touch(?:es|ing)?|mak(?:e|es|ing)|creat(?:e|es|ing)|updat(?:e|es|ing)|delet(?:e|es|ing))"
# What is not written has to be all of it. "Never write application code" is said by agents that write plans or tests.
OBJECT = (r"(?:(?:any|the|your|its|their|all|existing|actual|user['\u2019]?s|source|project|repository|repo|local|workspace|direct|code|file)[ -]){0,4}"
          r"(?:source|files?|codebase|repo(?:sitory)?|project|work(?:ing tree|space)|anything|changes|edits|modifications)\b"
          r"(?![.-]\w| (?:history|names?|structure|format|state|board|director(?:y|ies)|folders?)\b| (?:to|in) (?:the |your |any )?(?!code|files?|source|repo|project|codebase|workspace)\w)")
PROMISE = re.compile(
    rf"(?i)(?<![\w-])(?:{NOT} (?:ever |directly |attempt to |try to )?(?:\w+(?: \w+){{0,2}}(?:,? (?:or|and|nor) |, )){{0,4}}{VERB} {OBJECT}"
    rf"|(?:{NOT} (?:ever |directly )?(?:\w+(?: \w+){{0,2}} or )?(?:modif(?:y|ies)|edits?|changes?|alters?|touch(?:es)?)(?:,? or \w+)* (?:any |the |your |their )?(?:source )?code\b)"
    r"|\bonly reads?(?=\W*$|[.;,:])|\bwrites? nothing\b"
    r"|no (?:direct |code |file |source ){0,2}(?:editing|edits|modifications?|writes|changes)\b(?! (?:to|in|of|for|needed|required|detected|found|since)\b))")
# "Read-only" said of the agent itself: at the start of a sentence, or after "you are", "this agent is", "strictly".
LABEL = re.compile(
    r"(?i)(?:^(?:\W|\d+[.)])*(?:(?:an?|strict(?:ly)?|restricted|fast|dedicated|independent|autonomous|specialized|expert) )*|\b(?:you are|you're|you operate|agent is|subagent is|reviewer is|it is|strictly|purely|fully) (?:an? |in |strictly |fully )*)read[- ]only(?![\w-])"
    r"(?=\W*$|\W*[.:;,\u2014\u2013(]|\*\*| - | (?:agent|sub-?agent|reviewer|auditor|analyst|explorer|investigat\w+|audit|analysis|review|role|mode|by design|specialist|scout|"
    r"advisor|researcher|codebase|code|security|verifier|planner|and)\b)")
# "Migrations never alter anything": not the agent.
OTHERS = re.compile(r"(?i)\b(?!always|this|does|is|agents)\w{3,}s $")
# "Unless the user asks", "until approved", "outside docs/": the agent is meant to write something, so its tools are no mistake.
LATER = re.compile(r"(?i)\b(?:unless|until|before|without (?:\w+ ){0,3}(?:approval|permission|confirm\w*|consent|showing|asking|reading|tests?)|except|only (?:if|when|after|to)|"
                   r"directly (?:to|on)|outside|other|beyond|besides|merely|just because|that (?:could|would|might|are|is)|not (?:requested|asked|listed|related|in scope)|"
                   r"unrelated|via|while|if|when)\b")


def fields(text):
    """The settings at the head of a definition as {name: (value, line)}, and the rest of the text with its first line number. A value is a string
    or a list. Front matter in the wild is often no valid YAML, so only what stands at the margin is read. (None, ...) without any."""
    lines = text.lstrip("\ufeff").splitlines()
    if not lines or lines[0].strip() != "---":
        return None, text, 1
    end = next((n for n, x in enumerate(lines[1:], 1) if x.rstrip() in ("---", "...")), None)
    if end is None:
        return None, text, 1
    out, name = {}, None
    for n, line in enumerate(lines[1:end], 2):
        m = re.match(r"([A-Za-z][\w-]*)\s*:(?:\s+(.*)|$)", line)
        if m:
            name, value = m.group(1), re.sub(r"\s+#.*$", "", m.group(2) or "").strip()
            out[name] = (items(value) if value.startswith("[") else value.strip("\"'"), n)
        elif name and line.strip():
            old, at = out[name]
            entry = re.match(r"\s*-\s+(.*)$", line)
            if entry and (old == "" or isinstance(old, list)):
                out[name] = ((old or []) + [entry.group(1).strip().strip("\"'")], at)
            elif isinstance(old, list):
                out[name] = (old + items(line), at)
            else:
                out[name] = ((old + " " + line.strip()).strip(), at)
    return out, "\n".join(lines[end + 1:]), end + 2


def toml_fields(text):
    """The same for the settings of a TOML file before its first table (Python reads TOML by itself only from 3.11 on)."""
    out, lines, n = {}, text.lstrip("\ufeff").splitlines(), 0
    while n < len(lines) and not re.match(r"\s*\[", lines[n]):
        m = re.match(r"\s*[\"']?([\w-]+)[\"']?\s*=\s*(.*)$", lines[n])
        n += 1
        if not m:
            continue
        at, value = n, m.group(2)
        if value[:3] in ('"""', "'''"):
            quote, value = value[:3], value[3:]
            while quote not in value and n < len(lines):
                value += "\n" + lines[n]
                n += 1
            value = value.split(quote)[0]
        else:
            value = re.match(r"\"[^\"]*\"|'[^']*'|[^#]*", value).group().strip().strip("\"'")
        out[m.group(1)] = (value, at)
    return out


def items(value):
    """The entries of a list of tools: `Read, Bash(git diff *), Agent(a, b)` has three."""
    if isinstance(value, list):
        return [y for x in value for y in items(x)]
    return [x.strip().strip("\"'") for x in re.findall(r"(?:[^,()\[\]]|\([^)]*\))+", value) if x.strip().strip("\"'")]


def promise(description, body, start):
    """(line, text) of the first sentence that says without a condition that the agent writes nothing, or None."""
    fence = False
    for n, line in [(0, description)] + list(enumerate(body.splitlines(), start)):
        if re.match(r"\s*(?:```|~~~)", line):
            fence = not fence
        if fence and n:
            continue
        for sentence in re.split(r"(?<=[.!?;])\s+", line[:5000]):
            if sentence.endswith(":"):              # the head of a list: a mode, a phase, a kind of command
                continue
            m = PROMISE.search(sentence)
            if (m and not OTHERS.search(sentence[:m.start()]) or not line.startswith("#") and LABEL.search(sentence)) and not LATER.search(sentence):
                return n, " ".join(sentence.split())
    return None


def in_plugin(path):
    """The folder of the plugin that brings this agent (it holds .claude-plugin/plugin.json), or None."""
    d = os.path.dirname(os.path.abspath(path))
    for _ in range(5):
        if os.path.isfile(os.path.join(d, ".claude-plugin", "plugin.json")):
            return d
        d = os.path.dirname(d)
    return None


def shell_hook(plugin):
    """True when the plugin's own hooks look at shell commands before they run. What they let through is for the reader to see."""
    try:
        with open(os.path.join(plugin, "hooks", "hooks.json"), encoding="utf-8") as f:
            entries = json.load(f)["hooks"]["PreToolUse"]
        return any(re.search(r"Bash|^\*?$", str(x.get("matcher", ""))) for x in entries)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False


def product(path, head):
    """Which product reads this file as an agent, or None."""
    parts, name = os.path.normpath(path).lower().split(os.sep), os.path.basename(path).lower()
    if name.endswith(".toml"):
        return "Codex" if "developer_instructions" in head else None
    if name.endswith(".agent.md") or ".github" in parts and "agents" in parts:
        return "Copilot"
    if not {"name", "description"} <= set(head) or "on" in head or name == "skill.md":     # with "on" it is a workflow for GitHub
        return None
    if "agents" in parts[:-1]:
        return "Claude Code"
    return "Claude Code" if {"tools", "disallowedTools"} & set(head) and not {"skills", "commands", "prompts", "rules"} & set(parts[:-1]) else None


def ways_to_write(who, head, plugin):
    """What lets this agent change files although it says that it does not. An empty list when nothing does."""
    given = "tools" in head and items(head["tools"][0]) not in ([], ["*"])
    denied = {x.split("(")[0].strip().lower() for x in items(head.get("disallowedTools", ("", 0))[0])} if who == "Claude Code" else set()
    names = {}
    for x in items(head["tools"][0]) if given else []:
        group, _, one = x.split("(")[0].strip().partition("/")          # VS Code: execute/runInTerminal writes, execute/getTerminalOutput reads
        if not one or re.match(r"(?i)run|create|edit|send", one):
            names.setdefault(group.lower(), x.split("(")[0].strip())
    has = set(names)
    if who == "Copilot" and head.get("tools", ("x", 0))[0] == []:
        return []                               # `tools: []` takes every tool away
    hooked = who == "Claude Code" and (shell_hook(plugin) if plugin else "PreToolUse" in str(head.get("hooks", ("", 0))[0]))
    out = []
    if not given:
        left = [] if {"write", "edit"} <= denied else ["Write and Edit"]
        left += [] if "bash" in denied or hooked else ["Bash"]
        out += [f"it has no tools line, so it gets every tool, {' and '.join(left)} too"] if left else []
    else:
        some = sorted((has & WRITERS) - denied)
        out += ["its tools line has " + ", ".join(names[x] for x in some)] if some else []
        out += [f"{names[x]} can change files too" for x in sorted((has & SHELLS) - denied)[:1] if not hooked]
    if who == "Claude Code" and given and head.get("memory", ("", 0))[0] in ("user", "project", "local") and not {"write", "edit"} <= denied | has:
        out.append("its memory line adds Write and Edit, for every folder")
    return out


def check(path, text):
    """(product, findings) of one file; findings are (rule, line, what). (None, []) when the file defines no agent."""
    if path.lower().endswith(".toml"):
        head = toml_fields(text)
        body, start = head.get("developer_instructions", ("", 0))
    else:
        head, body, start = fields(text)
    who = product(path, head) if head else None
    if not who:
        return None, []
    out, plugin = [], in_plugin(path) if who == "Claude Code" else None
    if who == "Codex":
        for name in ("sandbox_mode", "approval_policy"):
            if name in head:
                out.append(("setting-not-read", head[name][1], f"{name} = {head[name][0]}: Codex takes it from the parent session, not from an agent file"))
    if who == "Claude Code":
        for name, (value, line) in head.items():
            right = MEANT.get(name.lower()) if name not in ("tools", "disallowedTools", "permissionMode", "maxTurns") else None
            if right and right not in head:
                out.append(("setting-not-read", line, f"{name}: Claude Code does not know this field and says nothing; it reads {right}"))
            if plugin and name in NOT_FROM_A_PLUGIN:
                out.append(("setting-not-read", line, f"{name}: ignored in an agent that comes with a plugin"))
        for x in items(head.get("tools", ("", 0))[0]):
            if re.match(r"(?:Agent|Task)\(", x):
                out.append(("setting-not-read", head["tools"][1], f"{x}: the list of agents counts only under claude --agent; as a subagent it may start any"))
        for x in items(head.get("disallowedTools", ("", 0))[0]):
            if re.match(r"\w+\(.+\)$", x) and x.split("(")[1] not in ("*)", ":*)"):
                out.append(("takes-whole-tool", head["disallowedTools"][1], f"{x}: takes all of {x.split('(')[0]} away, not only this command"))
    description = head.get("description", ("", 0))
    said = promise(str(description[0]), body, start)
    if said and who == "Codex":
        if not any(x[2].startswith("sandbox_mode") for x in out):
            out.append(("only-words", said[0] or description[1], f"\"{cut(said[1], most=120)}\": Codex has no read-only sandbox for one agent"))
    elif said:
        ways = ways_to_write(who, head, plugin)
        if ways:
            out.append(("only-words", said[0] or description[1], f"\"{cut(said[1], most=120)}\", but " + "; ".join(ways)))
    return who, sorted(out, key=lambda x: x[1])


REMEDY = {
    ("Codex", "setting-not-read"): "Codex: start the parent session itself read-only (sandbox_mode in config.toml or --sandbox read-only) when an agent must not write.",
    ("Codex", "only-words"): "Codex: start the parent session itself read-only (sandbox_mode in config.toml or --sandbox read-only) when an agent must not write.",
    ("Claude Code", "only-words"): "Claude Code: `tools: Read, Grep, Glob` is a limit that holds. An agent that needs Bash can write; a PreToolUse hook can check its commands.",
    ("Claude Code", "setting-not-read"): "Claude Code: give the field its right name; copy a plugin's agent to ~/.claude/agents if it needs hooks or permissionMode.",
    ("Claude Code", "takes-whole-tool"): "Claude Code: to forbid one command, put the rule into permissions.deny of the settings.",
    ("Copilot", "only-words"): "Copilot: `tools: [\"read\", \"search\"]` is a limit that holds; execute runs any command.",
}


def default_roots():
    home = os.path.expanduser("~")
    some = [os.path.join(home, *p) for p in ((".claude", "agents"), (".claude", "plugins"), (".codex", "agents"), (".copilot", "agents"))]
    return [d for d in some + [os.path.join(".claude", "agents"), os.path.join(".codex", "agents"), os.path.join(".github", "agents")] if os.path.isdir(d)]


def agent_files(root):
    if os.path.isfile(root):
        return [root]
    out = []
    for d, dirs, names in os.walk(os.path.normpath(root)):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        out += [os.path.join(d, x) for x in sorted(names) if x.lower().endswith((".md", ".toml"))]
    return out


def report(paths, as_json=False):
    """Print the findings; 1 when there are any."""
    count, finds, unread, seen = {}, [], [], set()
    for fp in newest([f for p in paths for f in agent_files(p)]):
        try:
            if os.path.getsize(fp) > LIMIT:
                unread.append(fp)
                continue
            with open(fp, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            unread.append(fp)
            continue
        if os.path.realpath(fp) in seen:
            continue
        seen.add(os.path.realpath(fp))
        who, some = check(fp, text)
        if who:
            count[who] = count.get(who, 0) + 1
            finds += [{"product": who, "rule": rule, "path": fp, "line": line, "what": what} for rule, line, what in some]
    if as_json:
        print(json.dumps({"roots": paths, "agents": count, "not_read": unread, "findings": finds}, indent=1))
        return 1 if finds else 0
    bad = len({x["path"] for x in finds})
    print(f"read {sum(count.values())} agent definitions ({', '.join(f'{n} {who}' for who, n in sorted(count.items())) or 'none found'}): "
          f"{bad} with a limit that does not hold")
    for x in finds:
        print(f"  {x['rule']:17} {x['path']}:{x['line']}  {x['what']}")
    for line in dict.fromkeys(REMEDY[x["product"], x["rule"]] for x in finds):
        print(line)
    if finds:
        print("The agent may still do as its text says. It is not held to it: a page or file it reads can talk it out of a promise, not out of a missing tool.")
    for fp in unread:
        print(f"not read (over 1 MB, or no access): {fp}")
    return 1 if finds else 0
