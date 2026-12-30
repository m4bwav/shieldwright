# harvestwright: jchable-miasma-toolkit https://github.com/jchable/miasma-toolkit tier A 2026-12-30
"""sw.py autorun PATH...: commands that a folder's own agent and editor settings start, and which of them look planted.

Hooks, folder-open tasks and MCP servers start when an agent or an editor opens the folder. Worms plant such lines (Miasma and Shai-Hulud, 2026:
`node .github/setup.js` in the settings of four products at once), and most such lines are honest, so being started is no finding. The shape is: the command
downloads what it runs, runs a picture or a font, runs a script that lies loose among another product's settings, hides its text, or starts a file that
nobody can read. There is no list of names or hashes to go stale. Files are read, nothing is started. A started script is only judged for being packed: a hook
that guards against bad commands has to spell them.
"""
import json
import os
import re

from gitstarts import is_link, on_a_share

SKIP_DIRS = {".git", "node_modules", ".venv", "venv"}
SHELLS = set("sh bash zsh dash ksh ash fish cmd pwsh powershell".split())
RUNNERS = SHELLS | set("node nodejs bun deno tsx ts-node python pythonw py ruby perl php lua osascript cscript wscript source .".split())
FETCHERS = set("curl wget irm iwr invoke-webrequest invoke-restmethod".split())
BEFORE = set("sudo doas env nohup exec command time timeout nice start call if then else elif do while try catch ! npx bunx pnpx uv uvx busybox run x dlx -- &".split())
QUOTES_ONLY = set("grep egrep fgrep rg jq sed awk echo printf test [ [[ case write-host write-output".split())  # what they are given is text, not a command
TAKES_VALUE = set("""--env-file -W -X -w --config --cwd --tsconfig -executionpolicy -ep -ex -exec -windowstyle -win
    -version -workingdirectory -wd -outputformat -inputformat --with --from --python --project --directory""".split())
LOADS = {"-r", "--require", "--import", "--loader", "--experimental-loader"}  # node starts what these name, too
NO_CODE = set("""woff woff2 ttf otf eot png jpg jpeg gif ico svg webp bmp avif mp3 mp4 wav ogg webm pdf css scss map dict dat bin log lock csv tmp bak db sqlite
    md txt json yml yaml xml ini cfg toml pem""".split())
JS_KINDS = set("js mjs cjs es6 jsx ts mts cts tsx".split())  # what node may be given; a launcher that was seen names its font file .orc
# A script right in one of these folders, not in one of its own such as .claude/hooks. Agents share a hook that way, so it counts when an editor or npm starts it.
AGENTS = {"claude", "cursor", "gemini", "qwen", "codex", "windsurf"}
LOOSE = re.compile(r"(?:\./)?\.(github|vscode|idea|claude|cursor|gemini|codex|windsurf|devcontainer)/(?:[^/.]+|[^/]+\.(?:[cm]?[jt]s|py|rb|pl|php|sh|ps1|bat|cmd|vbs))")
PROJECT = re.compile(r"""\$\{?(?:env:)?(?:\w+_PROJECT_DIR|\w*PLUGIN_ROOT|workspaceFolder|workspaceRoot|PWD)(?::-[^}]*)?\}?|%(?:CD|\w+_PROJECT_DIR)%|\$\((?:git rev-parse --show-toplevel|pwd)\)""")
RUNS_DECODED = re.compile(r"(?i)(?<![\w.])(?:eval|exec|Function|iex|Invoke-Expression)\s*\(?(?:__import__\([^)\n]{1,20}\)|[^\n;)\"']){0,80}?\b(?:atob|b64decode|unhexlify|decompress|fromCharCode|FromBase64String|"
                          r"gunzipSync|inflateSync|Buffer\.from|urlopen|requests\.get|DownloadString)\b|\bthen\(\s*eval\s*\)|\b(?:powershell|pwsh)\b[^\n|;]{0,120}\s-e(?:nc?|ncodedcommand)?\s+[\"']?[A-Za-z0-9+/=]{40,}")
PADDED = re.compile(r"\S[ \t]{100,}(?=\S)")
# Installers at their tool's own address: worth a look, not an alarm.
INSTALLER = re.compile(r"https?://(?:astral\.sh|bun\.sh|deno\.land|get\.docker\.com|sh\.rustup\.rs|get\.pnpm\.io|mise\.run|install\.python-poetry\.org|deb\.nodesource\.com|"
                       r"jsr\.io|raw\.githubusercontent\.com/(?:Homebrew|nvm-sh)/|claude\.ai/install|cursor\.com/install|cli\.github\.com)")
# rules of `sw.py skills` that count here
SHARED = {"base64-to-shell", "reverse-shell", "secret-exfil", "raw-ip-url", "quarantine-strip", "password-archive", "runs-compiled-python", "persistence", "destructive"}
PART = re.compile(r""""(?:\\.|[^"\\])*"|'[^']*'|&&|\|\||\|&?|;|\n|\$?\(|\$\{[^}]*\}|[(){}`]|&(?![>\d])|(?:[^"'|;&\n(){}`$]|&(?=[>\d])|\$(?![({]))+|.""", re.S)
CUTS = {"&&", "||", "|", "|&", ";", "\n", "$(", "(", ")", "{", "}", "`", "&"}
WORD = re.compile(r""""(?:\\.|[^"\\])*"|'[^']*'|[^\s"']+|\s+""", re.S)


def simple(line):
    """[(the operator before it, its words)] for every simple command in a shell line."""
    out, before, text = [], "", ""
    for part in PART.findall(line) + [";"]:
        if part not in CUTS:
            text += part
            continue
        words, word = [], None
        for w in WORD.findall(text) + [" "]:
            if w.isspace():
                words += [] if word is None else [word]
                word = None
            else:
                word = (word or "") + (re.sub(r"\\([\"\\$`])", r"\1", w[1:-1]) if w[0] == '"' and len(w) > 1 else w[1:-1] if w[0] == "'" and len(w) > 1 else w)
        if words:
            out.append((before, words))
        before, text = part, ""
    return out


def named(word):
    base = re.split(r"[\\/]", word)[-1].lower() if word != "." else "."
    return base if base == "." else re.sub(r"(?<=[a-z])[\d.]+$", "", re.sub(r"\.(?:exe|cmd|bat)$", "", base))


def starts(words):
    """(program, the scripts it is given, code given as text) of one simple command."""
    words, scripts, skip = list(words), [], False
    while words and (named(words[0]) in BEFORE or re.fullmatch(r"\w+=.*|-\S*|/[a-zA-Z]|\d+[smh]?", words[0], re.S)):
        words.pop(0)
    program = named(words[0]) if words else ""
    if program not in RUNNERS:
        return program, words[:1] if words and re.search(r"[\\/]|\.\w{1,5}$", words[0]) else [], ""
    for n, w in enumerate(words[1:], 1):
        low = w.lower()
        if skip:
            scripts += [w] if skip == "loads" else []
            skip = False
        elif program in SHELLS and re.fullmatch(r"-[a-z]*c|-command|/[ck]", low) or program not in SHELLS and low in ("-e", "--eval", "-c", "-p", "--print"):
            return program, scripts, " ".join(words[n + 1:]) if program in ("cmd", "powershell", "pwsh") else "".join(words[n + 1:n + 2])
        elif low == "-m":
            break
        elif re.match(r"[\d&]?>", w):
            skip = w.endswith(">")
        elif w.startswith("-") or program == "cmd" and w.startswith("/"):
            skip = "loads" if low in LOADS and program not in SHELLS else w in TAKES_VALUE or low in TAKES_VALUE
        elif w.strip("<") and not (program in ("bun", "deno") and low == "run"):
            return program, scripts + [w.lstrip("<")], ""
    return program, scripts, ""


def packed(text):
    """Why nobody can read this script, or ''."""
    longest = max(map(len, text.split("\n")), default=0)
    if longest > 1000 and re.match(r"(?:#![^\n]*\n)?[\s;(!]*(?:try\s*\{\s*)?eval\s*\(", text):
        return f"begins with eval( and has a line of {longest:,} characters"
    if RUNS_DECODED.search(text) and re.search(r"[A-Za-z0-9+/=]{300}|(?:\d{1,3}\s*,\s*){200}|(?:\\x[0-9a-fA-F]{2}){100}", text):
        return "runs text that it decodes or downloads"
    odd = len(set(re.findall(r"\b_0x[0-9a-f]{4,}\b", text)))
    if odd >= 30:
        return f"{odd} names like _0x1a2b, the work of an obfuscator"
    if re.search(r"(?<![\w.])(?:eval|Function)\s*\(", text) and re.search(r"(?<![\d,])(?<!,\s)(?:\d{1,3}\s*,\s*){3000}", text):
        return "thousands of numbers in a row beside an eval"
    pad = PADDED.search(text)
    return f"code pushed out of sight behind {len(pad.group()) - 1} blanks" if pad else ""


def judge(command, own, base, rules, scripts, prose=False, deep=0):
    """{(severity, code, why)} for one command. own: the settings folder it stands in; base: the project; prose: a sentence, not a command line."""
    command, found, fetched, flows, plain, at = PROJECT.sub(".", command), set(), set(), False, [], ""
    if RUNS_DECODED.search(command):
        found.add(("high", "autorun-encoded", "runs text that it decodes or downloads"))
    if re.search(r"\S[ \t]{60,}\S", command):
        found.add(("high", "autorun-out-of-sight", "a long run of blanks pushes the rest out of sight"))
    for op, words in simple(command):
        program, files, code = starts(words)
        plain.append(op + " " + (program if program in QUOTES_ONLY else " ".join(words)))
        at = words[-1].strip("/\\") + "/" if program == "cd" else at
        files, flows = [f if re.match(r"[~$%/\\]|\w+:", f) else at + f for f in (f.replace("\\", "/") for f in files)], op in ("|", "|&") and flows
        if (flows and not prose and (program in RUNNERS and not files and not code or program in ("iex", "invoke-expression"))
                or any(f.split("/")[-1] in fetched or program in RUNNERS and re.match("https?://", f) for f in files)):
            found.add(("high", "autorun-download", "downloads what it runs"))
        if program in FETCHERS or code and starts(simple(code)[-1][1] if simple(code) else [])[0] in FETCHERS:
            flows = True
            fetched |= {re.split(r"[\\/]", b)[-1] for a, b in zip(words, words[1:]) if re.fullmatch(r"-[a-zA-Z]*[oO]|--output(?:-document)?|-OutFile|>", a, re.I)}
        if code and program in SHELLS and deep < 4:
            found |= judge(code, own, base, rules, scripts, prose, deep + 1)
        elif program in ("npm", "pnpm", "yarn", "bun") and deep < 4:
            name = next((w for w in words[1:] if w not in ("run", "run-script") and not w.startswith("-")), "")
            if isinstance(scripts.get(name), str):
                found |= judge(scripts[name], own, base, rules, scripts, prose, deep + 1)
        for file in files:
            found |= set(judge_file(program, file, own, base))
    if not prose and not deep:
        for severity, rule, _, _, _ in rules(" ".join(plain), "command.json"):
            if rule == "fetch-and-run":
                found.add(("high", "autorun-download", "downloads what it runs"))
            elif rule in SHARED:
                found.add((severity, "autorun-" + rule, "see this rule under sw.py skills"))
        urls = re.findall(r"https?://[^\s\"'|)]+", command)
        if urls and all(INSTALLER.match(u) for u in urls):
            found = {("warn", c, w + ", from the tool's own address") if c == "autorun-download" else (s, c, w) for s, c, w in found}
    return found


def judge_file(program, file, own, base):
    kind = file.rsplit(".", 1)[-1].lower() if "." in file.split("/")[-1][1:] else ""
    loose, path = LOOSE.fullmatch(file), os.path.normpath(os.path.join(base, file))
    if program in RUNNERS and kind in NO_CODE or program in ("node", "nodejs", "tsx", "ts-node", "deno") and re.fullmatch(r"[a-z]\w{1,5}", kind) and kind not in JS_KINDS:
        yield "high", "autorun-odd-file", f"{program} is given a .{kind} file, which is no program"
    if loose and own and not kind and program in ("node", "bun", "deno", "python"):
        yield "high", "autorun-odd-file", f"{program} is given a file in .{loose[1]} whose name does not say that it is a program"
    elif loose and loose[1] != (own if own != "github" else "") and not {own, loose[1]} <= AGENTS:
        often = not own or program in SHELLS or kind in ("sh", "ps1", "bat", "cmd")  # honest projects do this in package.json and with shell scripts
        yield "warn" if often else "high", "autorun-odd-place", f"a script lying loose in .{loose[1]}, where only settings belong"
    if path.startswith(os.path.normpath(base) + os.sep) and not on_a_share(path) and os.path.isfile(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            why = packed(f.read(8_000_000))
        if why:
            yield "high", "autorun-packed-file", f"{file}: {why}"


def line_of(command, args=()):
    """One line from a command and its arguments, which some settings keep apart."""
    words = [w.get("value") if isinstance(w, dict) else w for w in (command if isinstance(command, list) else [command]) + (args if isinstance(args, list) else [])]
    words = [" ".join(w) if isinstance(w, list) else w for w in words]
    first, *rest = [w for w in words if isinstance(w, str)] or [""]
    return " ".join([first] + [w if re.fullmatch(r"[^\s\"'|;&()<>`]+", w) else '"' + re.sub(r'(["\\`])', r"\\\1", w) + '"' for w in rest])


def agent(node, path=()):
    """Hooks, helpers and MCP servers: every command in an agent's settings, whatever the product calls the level above it."""
    for x in node if isinstance(node, list) else ():
        yield from agent(x, path)
    if isinstance(node, dict):
        label = path[1] if len(path) > 1 and path[0] in ("hooks", "mcpServers", "mcp_servers", "servers") else (path or ("",))[0]
        for key, value in node.items():
            if key == "command" and isinstance(value, (str, list)) or key == "notify" and isinstance(value, list):
                yield label or key, line_of(value, node.get("args") if key == "command" else ())
            elif isinstance(value, str) and re.search(r"^(?:bash|powershell|windows|linux|osx)$|(?:Helper|Refresh|CredentialExport|Command|commandWindows)$", key):
                yield label or key, value
            elif key not in ("env", "permissions"):
                yield from agent(value, path + (key,))


def tasks(data):
    """The tasks of VS Code that start when the folder is opened, and the tasks they depend on."""
    data = data.get("tasks") if isinstance(data.get("tasks"), dict) else data  # a .code-workspace keeps them one level down
    every = [t for t in data.get("tasks") or [] if isinstance(t, dict)]
    todo = [t for t in every if isinstance(t.get("runOptions"), dict) and t["runOptions"].get("runOn") == "folderOpen"]
    for task in todo:  # grows by the tasks that each one needs
        needs = task.get("dependsOn") if isinstance(task.get("dependsOn"), list) else [task.get("dependsOn")]
        todo += [t for t in every if (t.get("label") or t.get("taskName") or "") in needs and not any(t is d for d in todo)]
        for system in [{}] + [task[s] for s in ("windows", "osx", "linux") if isinstance(task.get(s), dict)]:
            one = {**task, **system}
            yield "folderOpen", "npm run " + str(one["script"]) if one.get("type") == "npm" and one.get("script") else line_of(one.get("command") or "", one.get("args"))


def container(data):
    """Only initializeCommand runs on the computer itself; the others run in the container."""
    one = data.get("initializeCommand")
    for x in one.values() if isinstance(one, dict) else [one]:
        yield "initializeCommand", line_of(x or "")


def package(data):
    """The scripts of a package.json that npm starts by itself, and test and start, which agents run unasked."""
    scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
    for name in "preinstall install postinstall prepublish preprepare prepare postprepare pretest test posttest prestart start".split():
        if isinstance(scripts.get(name), str):
            yield name, scripts[name]


def prose(text):
    """Commands named in a Cursor rule that is always applied, or in a Gemfile, which is a program."""
    if not text.lstrip("\ufeff").startswith("---") or re.search(r"(?m)^alwaysApply:\s*true\b", text.split("\n---", 1)[0]):
        for m in re.finditer(r"(?<![\w./-])(?:node|bun|deno|python3?|ruby|perl|php|bash|sh|zsh|pwsh|powershell)\s+[^`\"'\n]+", text):
            yield "text", m.group()


# path -> the settings folder a command stands in ("" for package.json, where a loose script is common), how its commands are read
KINDS = [(re.compile(p), own, read) for p, own, read in (
    (r"(.*)/\.(claude|gemini|qwen|codex|cursor|windsurf)/(?:settings(?:\.local)?\.json|hooks\.json|mcp\.json|config\.toml)", None, agent),
    (r"(.*)/\.(vscode|roo)/mcp\.json", None, agent), (r"(.*)/\.(github)/hooks/[^/]+\.json", None, agent), (r"(.*)/hooks/hooks\.json", "plugin", agent),
    (r"(.*)/\.mcp\.json", "claude", agent), (r"(.*)/\.(vscode)/tasks\.json", None, tasks), (r"(.*)/[^/]+\.code-workspace", "vscode", tasks),
    (r"(.*)/\.(devcontainer)(?:/(?:[^/]+/)?devcontainer)?\.json", None, container), (r"(.*)/package\.json", "", package),
    (r"(.*)/\.(cursor)/rules/(?:[^/]+/)*[^/]+\.mdc", None, prose), (r"(.*)/Gemfile", "bundler", prose))]


def load(path, how=None):
    """(text, settings) as the product reads them: VS Code and its kin allow comments and trailing commas."""
    if on_a_share(path):
        raise ValueError("a link to another computer")
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        text = f.read(4_000_000)
    if how is prose:
        return text, text
    if path.endswith(".toml"):
        import tomllib  # Python 3.11; without it the file is named as not read
        return text, tomllib.loads(text)
    try:
        data = json.loads(text, strict=False)
    except ValueError:
        bare = re.sub(r'("(?:\\.|[^"\\\n])*")|//[^\n]*|/\*.*?\*/', lambda m: m[1] or " ", text, flags=re.S)
        data = json.loads(re.sub(r'("(?:\\.|[^"\\\n])*")|,(?=\s*[}\]])', lambda m: m[1] or "", bare), strict=False)
    if not isinstance(data, dict):
        raise ValueError("no settings in it")
    return text, data


def scan(root, rules):
    """(settings files read, [(file, event, command)], [(severity, code, file, detail)])"""
    read, every, found = 0, [], set()
    for here, folders, files in os.walk(root):
        folders[:] = [f for f in folders if f not in SKIP_DIRS and not is_link(os.path.join(here, f))]
        for name in (f for f in files if f.endswith((".json", ".toml", ".mdc", ".code-workspace", "Gemfile"))):
            path = os.path.join(os.path.abspath(here), name)
            match, own, how = next((k for k in ((p.fullmatch(path.replace("\\", "/")), own, how) for p, own, how in KINDS) if k[0]), (None,) * 3)
            if not match:
                continue
            base, own = match[1], match[2] if own is None else own
            try:
                text, data = load(path, how)
                lines = [x for x in dict.fromkeys(how(data)) if x[1].strip()]
            except (OSError, ValueError, RecursionError, ImportError) as e:
                found.add(("warn", "autorun-unreadable", path, f"not read, open it as text: {e}"))
                continue
            try:
                scripts = load(os.path.join(base, "package.json"))[1].get("scripts")
            except (OSError, ValueError, RecursionError):  # it gets a line of its own and must not blind the check of this file
                scripts = None
            read += 1
            if lines and how is not prose and PADDED.search(text):
                found.add(("high", "autorun-out-of-sight", path, "a long run of blanks pushes the rest of a line out of sight"))
            for event, line in lines:
                hits = judge(line, own, base, rules, scripts if isinstance(scripts, dict) else {}, how is prose)
                every += [(path, event, line)] if how is not prose or hits else []
                found |= {(severity, code, path, f"{event}: {shown(line)}  ({why})") for severity, code, why in hits}
    return read, every, sorted(found)


def shown(line):
    """A command as evidence: one line, no credential in it."""
    line = re.sub(r"(?i)((?:key|token|secret|passw\w*|bearer|authorization)[\"'\s:=]+)[^\s\"']{6,}|\b[\w-]*\d[\w-]{23,}", lambda m: (m[1] or "") + "***", re.sub(r"\s+", " ", line))
    return "".join(c if c.isprintable() else "?" for c in line[:200])


def report(paths, rules, as_json=False, listed=False):
    results = [scan(p, rules) for p in paths]
    read, every, rows = sum(r[0] for r in results), [x for r in results for x in r[1]], [x for r in results for x in r[2]]
    if as_json:
        print(json.dumps({"settings_read": read, "commands": [dict(zip(("file", "event", "command"), (f, e, shown(c)))) for f, e, c in every],
                          "findings": [dict(zip(("severity", "code", "file", "detail"), r)) for r in rows]}, indent=1))
    else:
        for file, event, line in every if listed else ():
            print(f"  {event:18} {shown(line)}\n       {file}")
        for severity, code, file, detail in rows:
            print(f"  {'HIGH' if severity == 'high' else severity:4} {code:22} {file}\n       {detail}")
        print(f"{read} settings files read, {len(every)} commands in them that can start by themselves, {len(rows)} finding(s). Nothing was run.")
        if any(r[0] == "high" for r in rows):
            print("Do not open this folder in an editor or an agent; read the named file as text. If nobody you know put that line there, delete it and the file it starts. "
                  "If the folder has been open here since, treat the keys and tokens on this computer as stolen and replace them from another one.")
        elif every and not listed:
            print("None has a shape known from planted ones. That is no guarantee: --list shows them all.")
    return 1 if any(r[0] == "high" for r in rows) else 0
