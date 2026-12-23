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

# Names people write for a field of Claude Code, and the one it reads. (`allowed-tools` is right in a skill or a command.) Some collections put
# them under a heading of their own, such as `capabilities:`.
MEANT = {"tool": "tools", "allowedtools": "tools", "restrictedtools": "disallowedTools", "deniedtools": "disallowedTools", "forbiddentools": "disallowedTools",
         "disallowedtools": "disallowedTools", "permissions": "permissionMode", "permissionmode": "permissionMode", "maxturns": "maxTurns"}
# Folders of products with fields of their own. `allowedTools` is right for Kiro, `allowed-tools` for Devin.
ELSEWHERE = {"kiro", "devin", "grok", "cursor", "opencode", "gemini", "windsurf", "qwen", "factory", "codex"}
NOT_FROM_A_PLUGIN = ("permissionMode", "hooks")
WRITERS = {"write", "edit", "multiedit", "notebookedit", "editfiles", "createfile", "createfiles"}
SHELLS = {"bash", "powershell", "shell", "execute", "monitor", "repl", "runcommands", "runinterminal", "runtask", "runtasks"}

# Only the plain ways to say it: "read-only" as a label of the agent, and "never modify files". Wider rules (no code edits, analysis only, never
# touch the source) were right for 3 lines in 7 of collections they had not seen, so they are gone.
NOT = r"(?:do not|don['\u2019]t|never|must not|may not|cannot|can['\u2019]t|will not|won['\u2019]t|does not|doesn['\u2019]t|without)"
SAYS = re.compile(
    r"(?i)(?:^(?:\W|\d+[.)])*(?:(?:an?|strict(?:ly)?|restricted|fast|purely|fully) )*|\b(?:you are|you're|agent is|strictly) (?:\W|an? |strictly |fully )*)"
    r"read[- ]only(?=\W*$|\*\*|[.:;,]| [\u2014\u2013-] | by design| (?:[\w-]+ )?(?:(?:sub-?)?agent|(?:review|explor|research|plann|verifi|check)er|(?:audit|investigat|advis|validat)or|critic|analyst|specialist|scout|review|audit|analysis|"
    r"diagnosis|investigation|research|role)\b)"
    rf"|\b{NOT} (?:ever |directly )?(?:(?:\w+,? or |\w+, )*(?:modify|edit|write|change|create|touch)|(?:modifie|edit|write|change|touche?)s|modifying|editing|writing|changing)"
    r" (?:any |the |your |source |project |code |repository |existing )*files?\b(?![.-]\w)")
# "Unless the user asks", "outside docs/": the agent is meant to write something, so its tools are no mistake.
LATER = re.compile(r"(?i)\b(?:unless|until|before|without (?!\w+ing (?:any |the |source |project )*files?\b)|except|only (?:if|when|after|to)|outside|other|beyond|besides|"
                   r"that|not (?:requested|asked|listed|related|in scope)|unrelated|via|while|if|when|directly (?:to|on))\b")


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
    """(line, text) of the first sentence that says plainly and without a condition that the agent only reads, or None."""
    fence = False
    for n, line in [(0, description)] + list(enumerate(body.splitlines(), start)):
        if re.match(r"\s*(?:```|~~~)", line):
            fence = not fence
        if n and (fence or line.startswith("#")):
            continue
        for sentence in re.split(r"(?<=[.!?;])\s+", line[:5000]):
            if SAYS.search(sentence) and not sentence.endswith(":") and not LATER.search(sentence):      # with ":" at its end it heads a list of commands
                return n, " ".join(sentence.split())
    return None


def in_plugin(path):
    """The folder of the plugin that brings this agent (it holds agents/ and .claude-plugin/plugin.json), or None."""
    d = os.path.dirname(os.path.abspath(path))
    while os.path.basename(d).lower() != "agents":
        if d == os.path.dirname(d):
            return None
        d = os.path.dirname(d)
    d = os.path.dirname(d)
    return d if os.path.isfile(os.path.join(d, ".claude-plugin", "plugin.json")) else None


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
    if not {"name", "description"} <= set(head) or "on" in head or name == "skill.md":      # with "on" it is a workflow for GitHub
        return None
    folders = {x.lstrip(".") for x in parts[-7:-1]}
    if ELSEWHERE & folders:
        return None
    return "Claude Code" if "agents" in parts[:-1] or {"tools", "disallowedTools"} & set(head) and not {"skills", "commands", "prompts", "rules"} & folders else None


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
        left = [x for x in ("Write", "Edit", "Bash") if x.lower() not in denied and not (x == "Bash" and hooked)]
        out += [f"it has no tools line and so every tool, {', '.join(left)} too"] if left else []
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
        for n, line in enumerate(text.splitlines()[1:start - 2], 2):
            m = re.match(r"(\s*)([\w-]+)\s*:", line)
            right = MEANT.get(re.sub("[_-]", "", m.group(2)).lower()) if m else None
            if right and right not in head and (not m.group(1) or "tools" in m.group(2).lower()):
                out.append(("setting-not-read", n, f"{m.group(2)}: Claude Code does not know this field and says nothing; it reads {right}"))
        out += [("setting-not-read", head[x][1], f"{x}: ignored in an agent that comes with a plugin") for x in NOT_FROM_A_PLUGIN if plugin and x in head]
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
