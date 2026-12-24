# harvestwright: composio-awesome-codex-skills https://github.com/composio-community/awesome-codex-skills tier - 2026-12-23
"""Names that a skill tells the agent to install, clone or open, and that nobody owns.

A skill says `pip install some-tool`. If no such project exists (deleted, renamed, never published, made up by a model), anyone can register the name, and
the next agent that follows the skill runs that person's code: skill rotsquatting (bloom.security/blog/skill-rotsquatting, 2026-12-15). Nothing in the skill
looks wrong, so only the registry can tell. Only a clear "no such name" is a finding; an answer that did not come is counted as not checked.
"""
import functools
import json
import os
import re
import socket
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

# registry and what follows ("all" words are names, or only the "one" that is started) | launchers
_LAUNCHERS = """pypi all | pip install, pip3 install, uv add, poetry add, pdm add
pypi one | uv tool install, uv tool run, uvx, pipx install, pipx run
npm all | npm install, npm i, npm add, bun add, pnpm add, pnpm install, pnpm i, yarn add, yarn global add
npm one | npx, npm exec, bunx, bun x, pnpm dlx, yarn dlx
crates all | cargo install, cargo add"""
LAUNCHERS = {tuple(x.split()): row.split(" | ")[0].split() for row in _LAUNCHERS.splitlines() for x in row.split(" | ")[1].split(", ")}
_MAY_LAUNCH = re.compile(r"\b(?:pip3?|uvx?|pipx|poetry|pdm|npm|npx|bunx?|pnpm|yarn|cargo)\b")
# Options that take the next word. After the first kind it is a name as well, after the second everything comes from another registry.
_NAMED = {"--from", "--with", "-p", "--package"}
_ELSEWHERE = {"-i", "--index-url", "--index", "--default-index", "--registry", "--git", "--path", "--source", "-e", "--editable"}
_TAKES = set("""-r --requirement -c --constraint -t --target --prefix --python --python-version --platform --root --group --extra --optional --extra-index-url -f --find-links
--implementation --abi --only-binary --no-binary --trusted-host --cache-dir --log --timeout -C --dir --cwd --filter -w --workspace --version --features -F --call --bin --example
--branch --tag --rev --project --directory -v -p""".split())
# What may stand in front of a launcher when the line is a command and no sentence: a prompt, a wrapper, a label, a call in a script.
_BEFORE = re.compile(r"(?i)\W*|\d+\.|sudo|doas|env|time|exec|cmd(?:\.exe)?|/c|RUN|-m|uv|(?:\S*/)?py(?:thon)?[\d.]*(?:\.exe)?|\w+=\S*|\S+:|"
                     r"[\w.]*(?:run|call|output|popen|system|spawnSync|execSync)")
# A sentence goes on behind the command: `pip install zeta from source and run it`. What follows is no name.
_SENTENCE = set("a an and are as at by does for from if in into is it its listed must needed of on once only or so that the then this to unless until via when which will with you your".split())
_BUT_NOT = re.compile(r"(?i)\b(?:not|never|don't|avoid|no longer|instead of|deprecated)\b")
_STAND_IN = re.compile(r"(?i)(?:.*[^a-z0-9])?(?:your\w*|my(?:org|repo|app|project|package|company)?|example|sample|placeholder|acme|foo|bar|baz|xxx+)(?:[^a-z0-9].*)?|some-[\w-]+|"
                       r"(?:(?:the|a|an|this|new|other|any)-)?(?:org|owner|user|username|company|scope|packages?|pkg|name|repo|repository|project|collection|module|library|lib|tool|author|plugin)"
                       r"(?:-(?:name|a|b|x|\d+))*")
_STAND_IN_HOST = re.compile(r"(?:your|my|example|sample|some|test|dummy|fake|internal)[\w-]*|api|app|site|website|service|server|host|domain|company|partner|customer|client|"
                            r"[a-z]|acme|contoso|fabrikam|foo|bar|baz|evil|attacker|malicious|corp|org|vendor")
_SHAPE = {"npm": r"(?:@[a-z0-9~][a-z0-9_.~-]*/)?[a-z0-9~][a-z0-9_.~-]*", "pypi": r"[A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?", "crates": r"[A-Za-z][\w-]*"}
_CONFIG = re.compile(r"""["']?command["']?\s*[:=]\s*["'](?:cmd["'],?\s*["']?args["']?\s*[:=]\s*\[\s*["']/c["'],\s*["'])?([\w./-]+)["']\s*,?\s*"""
                     r"""(?:["']?args["']?\s*[:=]\s*\[)?([^\]]{0,600})\]""")
_CALL = re.compile(r"""(?i)(?:run|call|output|popen|system|spawn(?:sync)?|exec(?:file)?(?:sync)?)\(\s*\[?\s*f?["'`]|^\s*\[\s*["']""")
_FETCHES = re.compile(r"(?i)\b(?:git clone|curl|wget|irm|iwr|git\+https|(?:skills|marketplace|mcp) add|degit|gh repo clone)\b|://[^\s\"'`]*/(?:mcp|sse)\b")
_GITHUB = re.compile(r"(?i)(?:(?<![\w.-])(?:www\.)?github\.com[/:]|\braw\.githubusercontent\.com/|\b(?:skills add|marketplace add|gh repo clone|degit)\s+)"
                     r"([a-z0-9][a-z0-9-]*)/([\w.-]+)")
_NOT_OWNERS = set("topics features orgs apps marketplace settings sponsors login about search users collections trending enterprise https advisories user-attachments".split())
_CDN = re.compile(r"(?i)\b(?:cdn\.jsdelivr\.net/npm|unpkg\.com|esm\.sh)/((?:@[\w.~-]+/)?[\w.~-]+)")
_HOST = re.compile(r"(?i)\bhttps?://((?:[a-z0-9-]+\.)+(?:[a-z]{2,}|xn--[a-z0-9-]+))(?![\w{$<%*-]|\.\w)")
_RESERVED = re.compile(r"(?:^|\.)(?:example\.\w+|(?:your|example)[^.]*\..*|example|test|invalid|localhost|local|internal|lan|corp|home|svc|onion)$")


def _code(text, kind):
    """(line number, code, whether the text tells to run it). Prose: fenced blocks and `spans`; source: the strings in a call that starts a program;
    a script or a configuration: every line. A line that ends in a backslash goes on."""
    fence, held, first = "", "", 0
    for n, line in enumerate(text.splitlines(), 1):
        mark = re.match(r"\s*(?:>\s*)?(`{3,}|~{3,})", line) if kind == "prose" else None
        if kind == "source":
            if _CALL.search(line):
                yield n, " ".join(m[2] or "$" for m in re.finditer(r"""(["'`])(.*?)\1|(?<=,)\s*[^\s"'`,\])]+""", line)), True
        elif mark and (not fence or mark[1].startswith(fence)):
            fence = "" if fence else mark[1]
        elif kind == "prose" and not fence and not line.startswith(("    ", "\t")):
            yield from ((n, x, not _BUT_NOT.search(line)) for x in re.findall(r"`([^`]+)`", line))
        else:
            first, held = first or n, held + line.rstrip().rstrip("\\") + " "
            if not line.rstrip().endswith("\\"):
                yield first, held, True
                held, first = "", 0
    if held:
        yield first, held, True


def _words(command):
    command = re.sub(r"[@=]+\[[^\]]*\]|(?<=[\w.-])\[[\w\s,.-]*\]", "", re.sub(r"\$\{\{.*?\}\}", "$", command))        # the extras in name[extra]
    command = re.sub(r"""\s\([^()"']*\)|\S+ @ (?=\w+\+)""", " ", command)           # a remark in brackets; `name @ git+https://...` comes from there
    command = re.split(r"\s#|\s>|\s&\s", command)[0]
    return [w for w in re.split(r"""(?:[\s"'`()\[\]]|(?<![\w.*]),|,(?![\w<>=!~]))+""", command) if w]


def _name(word, registry):
    """The bare name in `name@1.2`, `name==1.2` or `name>=1`; "" for a path, a file, a variable or a stand-in."""
    if re.search(r"[<>]\w*[a-z][\w -]*>?$|[$%{}*\\:…]|^[.~/-]|\.(?:whl|txt|gz|tgz|zip|toml|git|vsix|json|py|js|sh|exe|cmd|bat)$", word):
        return ""
    bare = re.split(r"(?<!^)@|[<>=!~^]=?", word)[0].rstrip(".")
    if not re.fullmatch(_SHAPE[registry], bare) or bare.isdigit() or any(map(_STAND_IN.fullmatch, bare.lstrip("@").split("/"))):
        return ""
    if registry == "pypi":                          # it gives the names of the standard library to nobody
        bare = "" if bare.lower() in getattr(sys, "stdlib_module_names", ()) else re.sub(r"[-_.]+", "-", bare).lower()
    return bare


def _from_command(words):
    for at, size in ((at, size) for at in range(len(words)) for size in (3, 2, 1)):
        registry, how = LAUNCHERS.get((re.split(r"[/\\]", words[at])[-1], *words[at + 1:at + size]), ("", ""))
        if not registry:
            continue
        rest, got, extra, i = words[at + size:], [], [], 0
        rest = rest[:next((n for n, w in enumerate(rest) if w.lower() in _SENTENCE), len(rest))]
        if not all(map(_BEFORE.fullmatch, words[:at])) or any(w.split("=")[0] in _ELSEWHERE for w in rest):
            return []
        while i < len(rest) and not (how == "one" and got):
            if rest[i] in _NAMED and not (rest[i] == "-p" and registry == "pypi"):
                (extra if rest[i] == "--with" else got).extend(rest[i + 1:i + 2])     # after --with the command itself is still to come
            elif rest[i][0] != "-":
                got.append(rest[i])
            i += 2 if rest[i] in _TAKES | _NAMED else 1
        return [(registry, x) for x in (_name(w, registry) for w in extra + got) if x]
    return []


@functools.lru_cache(None)                          # each version of a plugin brings the same files again
def find(text, kind="prose"):
    """{(registry, name): (first line, in a command)} for one file. Registries: pypi, npm, crates, github (owner/repository), host."""
    out, commands = {}, [(text.count("\n", 0, m.start()) + 1, m[1] + " " + m[2], True) for m in _CONFIG.finditer(text)]

    def add(key, line, command):
        if key not in out or command and not out[key][1]:
            out[key] = (line, command)
    for n, code, told in _code(text, kind):
        if _MAY_LAUNCH.search(code):
            commands += [(n, part, told) for part in re.split(r"&&|\|\||[;|]|\$\(", code)]
    for n, command, told in commands:
        for key in _from_command(_words(command)):
            add(key, n, told)
    for n, line in enumerate(text.splitlines(), 1):
        if not re.search(r"(?i)://|github|\b(?:add|clone|degit)\b", line):
            continue
        told = bool(_FETCHES.search(line)) and not _BUT_NOT.search(line)
        for m in _GITHUB.finditer(line):
            repo = re.sub(r"\.git$|\.+$", "", m[2])
            if repo and m[1].lower() not in _NOT_OWNERS and not _STAND_IN.fullmatch(m[1]) and not _STAND_IN.fullmatch(repo):
                add(("github", f"{m[1]}/{repo}"), n, told)
        for name in filter(None, (_name(m[1].lower(), "npm") for m in _CDN.finditer(line))):
            add(("npm", name), n, True)
        for host in (m[1] for m in _HOST.finditer(line) if not re.search(r"(?:^|\.)[A-Z_]{3,}\b", m[1])):
            if not _RESERVED.search(host.lower()) and not _STAND_IN_HOST.fullmatch(_domain(host.lower()).split(".")[0]):
                add(("host", host.lower()), n, told)
    return out


class NoAnswer(Exception):
    """No clear yes or no: a timeout, a rate limit, a server error."""


def status(url, method="HEAD"):
    """(HTTP status, body). 404 is an answer; whatever else goes wrong is not. The only place that sends a name anywhere, beside resolves()."""
    try:
        with urllib.request.urlopen(urllib.request.Request(url, method=method, headers={"User-Agent": "shieldwright"}), timeout=20) as r:
            return r.status, r.read(2_000_000) if method == "GET" else b""
    except urllib.error.HTTPError as e:
        if e.code in (404, 410):
            return 404, b""
        raise NoAnswer(f"HTTP {e.code}") from None
    except (OSError, ValueError) as e:
        raise NoAnswer(type(e).__name__) from None


def resolves(host):
    try:
        return bool(socket.getaddrinfo(host, 443))
    except (socket.gaierror, UnicodeError) as e:
        if getattr(e, "errno", 0) in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME), 11001, 11004):
            return False
        raise NoAnswer("DNS") from None


def _domain(host):
    parts = host.split(".")
    return ".".join(parts[-3 if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "ac", "gov", "edu", "ne", "or") else -2:])


def look_up(key, ask=status, dns=resolves, rdap=None, command=True):
    """None when somebody has the name, else (severity, rule, what it means). Raises NoAnswer."""
    registry, name = key
    owner = name.split("/")[0]
    if registry == "github":
        if ask(f"https://github.com/{owner}")[0] == 404:
            return "high", "unclaimed-name", f"GitHub has no account {owner}: whoever takes the name can publish {name}"
        if not command or ask(f"https://github.com/{name}")[0] != 404:              # few questions: GitHub soon refuses them
            return None
        return "warn", "missing-name", f"GitHub shows no {name}: deleted, renamed or private; only that account can fill it"
    if registry == "host":
        if dns(name):
            return None
        domain = _domain(name)
        server = (rdap or {}).get(domain.rsplit(".", 1)[-1])
        if not server:
            raise NoAnswer("no public register for this ending")
        if ask(f"{server.rstrip('/')}/domain/{domain}", "GET")[0] == 404 and not re.search(r"\.(?:gov|mil|edu|int)(?:\.|$)", domain):
            return "high", "unclaimed-name", f"the domain {domain} is not registered: anyone can buy it"
        return "warn", "dead-host", f"{name} has no address; nobody can take {domain} today, but maybe once its registration lapses"
    if registry == "npm":
        code, body = ask(f"https://registry.npmjs.org/{name.replace('/', '%2f')}/latest", "GET")
        held = re.search(rb'"description":"([^"]*(?:security holding|placeholder reserved)[^"]*)"', body, re.I)
        if held:                                    # npm keeps the names of removed malware so, and Bloom Security the free ones it found
            return "warn", "placeholder", f"npm has {name} only as a stand-in ({held[1].decode('utf-8', 'replace')[:80]}): the real package is not there"
        if code == 404 and name[0] == "@" and ask(f"https://registry.npmjs.org/-/org/{owner[1:]}/package")[0] != 404:
            return "warn", "missing-name", f"npm has no {name}; only who holds {owner} can publish it: is that the maker you expect?"
    elif registry == "pypi":
        code = ask(f"https://pypi.org/simple/{name}/")[0]
    else:
        low = name.lower()
        code = ask("https://index.crates.io/" + (f"{len(low)}/" if len(low) < 3 else f"3/{low[0]}/" if len(low) == 3 else f"{low[:2]}/{low[2:4]}/") + low)[0]
    where = {"pypi": "PyPI", "npm": "npm", "crates": "crates.io"}[registry]
    return ("high", "unclaimed-name", f"{where} has no {name}: anyone can publish it") if code == 404 else None


def check(found, ask=status, dns=resolves):
    """found: {key: [(path, line, in a command), ...]}. ([(severity, rule, path, line, detail)], {key: why it was not checked}).
    In a link that no command uses, a free name is a warning and the rest is left out: a dead link is no way in."""
    finds, unknown, rdap, once = [], {}, {}, functools.lru_cache(None)(ask)

    def one(key):
        try:
            return look_up(key, once, dns, rdap, any(command for _, _, command in found[key]))
        except NoAnswer as e:
            return e
    if any(k[0] == "host" for k in found):
        try:
            rdap = {tld: urls[0] for tlds, urls in json.loads(ask("https://data.iana.org/rdap/dns.json", "GET")[1])["services"] for tld in tlds}
        except (NoAnswer, ValueError, KeyError):
            pass                                    # then no dead host gets a verdict
    with ThreadPoolExecutor(16) as pool:
        for key, answer in zip(found, pool.map(one, found)):
            if isinstance(answer, NoAnswer):
                unknown[key] = str(answer)
            elif answer:
                finds += [(answer[0] if told else "warn", answer[1], path, line, answer[2]) for path, line, told in found[key] if told or answer[1] == "unclaimed-name"]
    return sorted(finds, key=lambda x: (x[0] != "high", x[2], x[3])), unknown


KINDS = {**dict.fromkeys((".md", ".mdc", ".prompt", ".txt", ""), "prose"), **dict.fromkeys((".py", ".js", ".mjs", ".cjs", ".ts"), "source"),
         **dict.fromkeys((".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".json", ".toml", ".yaml", ".yml"), "script")}


def gather(roots):
    """({key: [(path, line, in a command), ...]}, number of files). Lock files name what was installed once, not what to install."""
    found, files = {}, 0
    for root in roots:
        for d, dirs, names in [(os.path.dirname(root), [], [os.path.basename(root)])] if os.path.isfile(root) else os.walk(root):
            dirs[:] = sorted(x for x in dirs if x not in (".git", "node_modules", ".venv", "venv", "__pycache__"))
            for fp, kind in ((os.path.join(d, x), KINDS.get(os.path.splitext(x)[1].lower())) for x in sorted(names) if not re.search(r"(?i)lock|\.min\.js$", x)):
                try:
                    if not kind or os.path.getsize(fp) > 1_000_000:
                        continue
                    with open(fp, encoding="utf-8", errors="replace") as f:
                        text = f.read()
                except OSError:
                    continue
                files += 1
                for key, (line, command) in find(text, kind).items():
                    found.setdefault(key, []).append((fp, line, command))
    return found, files


def report(roots, as_json=False, only_list=False):
    found, files = gather(roots)
    if only_list:
        for (registry, name), where in sorted(found.items()):
            print(f"{registry:7} {name}  {where[0][0]}:{where[0][1]}")
        print(f"{len(found)} names in {files} files; nobody was asked")
        return 0
    finds, unknown = check(found)
    if as_json:
        print(json.dumps({"roots": roots, "files": files, "names": len(found), "findings": [dict(zip(("severity", "rule", "path", "line", "detail"), f)) for f in finds],
                          "not_checked": [{"registry": k[0], "name": k[1], "why": why} for k, why in unknown.items()]}, indent=1))
    else:
        print(f"{len(found)} names in {files} files, {len(found) - len(unknown)} looked up")
        rows = {}
        for sev, rule, path, line, detail in finds:
            rows.setdefault((rule, detail), []).append((sev, path, line))
        for (rule, detail), where in rows.items():
            print(f"  {'HIGH' if where[0][0] == 'high' else 'warn'} {rule:14} {detail}\n       {where[0][1]}:{where[0][2]}" + (f"  +{len(where) - 1} more" if len(where) > 1 else ""))
        if any(f[1] == "unclaimed-name" for f in finds):
            print("unclaimed-name: do not run that line, and do not register the name for somebody else. It may be the project's own code (install it from its folder), a package "
                  "from another index, a misspelling, or gone. Correct the skill or remove it.")
        if any(f[1] != "unclaimed-name" for f in finds):
            print("missing-name, placeholder, dead-host: the line does not work today. Do not put a similar name in its place by guessing.")
        if unknown:
            print(f"not checked, no clear answer: {', '.join(k[1] for k in list(unknown)[:8])}{' and more' if len(unknown) > 8 else ''}. Run it again later.")
        print("A name that exists is not a safe name: this does not say who holds it, and it does not look at container images, Homebrew, Go, Ruby or editor extensions.")
    return 1 if any(f[0] == "high" for f in finds) else 2 if found and len(unknown) == len(found) else 0
