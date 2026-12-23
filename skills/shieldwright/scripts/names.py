# harvestwright: composio-awesome-codex-skills https://github.com/composio-community/awesome-codex-skills tier - 2026-12-23
"""Names that a skill tells the agent to install, clone or open, and that nobody owns.

A skill says `pip install some-tool`. If no such project exists (deleted, renamed, never published, made up by a model), anyone can
register the name, and the next agent that follows the skill runs that person's code. Bloom Security calls it skill rotsquatting
(bloom.security/blog/skill-rotsquatting, 2026-12-15). Nothing in the skill looks wrong, so only the registry can tell.

find() reads names out of commands and links, look_up() asks the registries themselves. Only a clear "no such name" is a finding;
an answer that did not come is counted as not checked.
"""
import json
import os
import re
import socket
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

# launcher | registry | what follows: "all" words are names, or only the "one" that is started
_LAUNCHERS = """pip install|pypi|all; pip3 install|pypi|all; uv add|pypi|all; uv tool install|pypi|one; pipx install|pypi|one; pipx run|pypi|one; uvx|pypi|one;
uv tool run|pypi|one; poetry add|pypi|all; pdm add|pypi|all; npm install|npm|all; npm i|npm|all; npm add|npm|all; npm exec|npm|one; npx|npm|one; bunx|npm|one;
bun add|npm|all; bun x|npm|one; pnpm add|npm|all; pnpm install|npm|all; pnpm i|npm|all; pnpm dlx|npm|one; yarn add|npm|all; yarn global add|npm|all;
yarn dlx|npm|one; cargo install|crates|all; cargo add|crates|all; gem install|gems|all"""
_MAY_LAUNCH = re.compile(r"\b(?:pip3?|uvx?|pipx|poetry|pdm|npm|npx|bunx?|pnpm|yarn|cargo|gem)\b")
LAUNCHERS = sorted((tuple(x.split("|")[0].split()), *x.split("|")[1:]) for x in _LAUNCHERS.replace("\n", " ").split("; "))[::-1]
# Options that take the next word. After the first kind it is a name as well, after the second everything comes from another registry.
_NAMED = {"--from", "--with", "-p", "--package"}
_ELSEWHERE = {"-i", "--index-url", "--index", "--default-index", "--registry", "--git", "--path", "--source", "-e", "--editable"}
_TAKES = set("""-r --requirement -c --constraint -t --target --prefix --python --python-version --platform --root --group --extra --optional --extra-index-url -f --find-links
--implementation --abi --only-binary --no-binary --trusted-host --progress-bar --cache-dir --log --timeout -C --dir --cwd --filter -w --workspace --version --features -F --call --bin --example --branch --tag --rev --project --directory -v""".split())
_PLACEHOLDER = re.compile(r"(?i)(?:.*[^a-z0-9])?(?:your\w*|my(?:org|repo|app|project|package|company)?|example|sample|placeholder|acme|foo|bar|baz|xxx+)(?:[^a-z0-9].*)?"
                          r"|some-[\w-]+|(?:(?:the|a|an|this|new|other|any)-)?(?:org|owner|user|username|company|scope|packages?|pkg|name|repo|repository|project|module|library|lib|tool|"
                          r"author|plugin)(?:-(?:name|a|b|x|\d+))*")
_STAND_IN_HOST = re.compile(r"(?:your|my|example|sample|some|test|dummy|fake|internal)[\w-]*|api|app|site|website|service|server|host|domain|company|partner|customer|client|"
                            r"[a-z]|acme|contoso|fabrikam|foo|bar|baz|evil|attacker|malicious|corp|org|vendor")
# What may stand in front of a launcher when the line is a command and no sentence: a prompt, a wrapper, a label, a call in a script.
_BEFORE = re.compile(r"\W*|\d+\.|sudo|doas|env|time|exec|cmd(?:\.exe)?|/c|RUN|CMD|-m|uv|(?:\S*/)?py(?:thon)?[\d.]*(?:\.exe)?|\w+=\S*|\S+:|[\w.]*(?:run|call|output|popen|system|spawnSync|execSync)", re.I)
# A sentence goes on behind the command: `pip install zeta from source and run it`. What follows is no name.
_SENTENCE = set("""a an and are as at by does for from if in into is it its listed must needed of on once only or so that the then this to unless until via when which while will with
you your""".split())
_SHAPE = {"npm": re.compile(r"(?:@[a-z0-9~][a-z0-9_.~-]*/)?[a-z0-9~][a-z0-9_.~-]*"), "pypi": re.compile(r"[A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?"),
          "crates": re.compile(r"[A-Za-z][\w-]*"), "gems": re.compile(r"[A-Za-z0-9][\w.-]*")}
_CONFIG = re.compile(r"""["']?command["']?\s*[:=]\s*["'](?:cmd["'],?\s*["']?args["']?\s*[:=]\s*\[\s*["']/c["'],\s*["'])?([\w./-]+)["']\s*,?\s*(?:["']?args["']?\s*[:=]\s*\[)?([^\]]{0,600})\]""")
_GITHUB = re.compile(r"(?i)(?:(?<![\w.-])(?:www\.)?github\.com[/:]|\braw\.githubusercontent\.com/|\b(?:skills add|marketplace add|gh repo clone|degit)\s+)([a-z0-9][a-z0-9-]*)/([\w.-]+)")
_CDN = re.compile(r"(?i)\b(?:cdn\.jsdelivr\.net/npm|unpkg\.com|esm\.sh)/((?:@[\w.~-]+/)?[\w.~-]+)")
_NOT_OWNERS = {"topics", "features", "orgs", "apps", "marketplace", "settings", "sponsors", "login", "about", "search", "users", "collections", "trending", "enterprise", "https", "advisories", "user-attachments"}
_HOST = re.compile(r"(?i)\bhttps?://((?:[a-z0-9-]+\.)+(?:[a-z]{2,}|xn--[a-z0-9-]+))(?![\w{$<%*-]|\.\w)")
_RESERVED = re.compile(r"(?i)(?:^|\.)(?:example\.\w+|example|test|invalid|localhost|local|internal|lan|corp|home|svc|onion)$")


def _code(text, kind):
    """(line number, code, whether the text tells to run it). Prose: fenced blocks and `spans`; source: the strings in a call that starts a program;
    a script or a configuration: every line. A line that ends in a backslash goes on."""
    if kind == "source":
        for n, line in enumerate(text.splitlines(), 1):
            if _CALL.search(line):
                yield n, " ".join(m[2] or "$" for m in re.finditer(r"""(["'`])(.*?)\1|(?<=,)\s*[^\s"'`,\])]+""", line)), True
        return
    prose = kind == "prose"
    fence, held, first = "", "", 0
    for n, line in enumerate(text.splitlines(), 1):
        mark = re.match(r"\s*(?:>\s*)?(`{3,}|~{3,})", line) if prose else None
        if mark and (not fence or mark[1].startswith(fence)):
            fence = "" if fence else mark[1]
        elif prose and not fence and not line.startswith(("    ", "\t")):
            yield from ((n, x, not _BUT_NOT.search(line)) for x in re.findall(r"`([^`]+)`", line))
        else:
            first = first or n
            held += line.rstrip().rstrip("\\") + " "
            if not line.rstrip().endswith("\\"):
                yield first, held, True
                held, first = "", 0
    if held:
        yield first, held, True


_CALL = re.compile(r"""(?i)(?:run|call|output|popen|system|spawn(?:sync)?|exec(?:file)?(?:sync)?)\(\s*\[?\s*f?["'`]|^\s*\[\s*["']""")
_BUT_NOT = re.compile(r"(?i)\b(?:not|never|don't|avoid|no longer|instead of|deprecated)\b")


def _words(command):
    command = re.sub(r"\$\{\{.*?\}\}", "$", command)
    command = re.sub(r"(?<=[\w.-])\[[\w\s,.-]*\]", "", re.sub(r"[@=]+\[[^\]]*\]", "", command))          # the extras in name[extra]
    command = re.sub(r"""\s\([^()"']*\)|\S+ @ (?=\w+\+)""", " ", command)           # a remark in brackets; `name @ git+https://...` comes from there
    command = re.split(r"\s#|&&|\|\||[;|]|\s>|\s&\s", command)[0]
    return [w for w in re.split(r"""(?:[\s"'`()\[\]]|(?<![\w.*]),|,(?![\w<>=!~]))+""", command) if w]


def _name(word, registry):
    """The bare name in `name@1.2`, `name==1.2` or `name>=1`; "" for a path, a file, a variable or a stand-in."""
    if re.search(r"[<>]\w*[a-z][\w -]*>?$|[$%{}*\\:…]|^[.~/-]|\.(?:whl|txt|gz|tgz|zip|toml|git|vsix|json|py|js|sh|exe|cmd|bat)$", word):
        return ""
    bare = re.split(r"(?<!^)@|[<>=!~^]=?", word)[0].rstrip(".")
    if not _SHAPE[registry].fullmatch(bare) or bare.isdigit() or any(map(_PLACEHOLDER.fullmatch, bare.lstrip("@").split("/"))):
        return ""
    if registry == "pypi" and bare.lower() in {x.lower() for x in getattr(sys, "stdlib_module_names", ())}:       # PyPI gives these to nobody
        return ""
    return re.sub(r"[-_.]+", "-", bare).lower() if registry == "pypi" else bare


def _from_command(words):
    for at in range(len(words)):
        for launcher, registry, how in LAUNCHERS:
            if tuple(re.split(r"[/\\]", w)[-1] if not i else w for i, w in enumerate(words[at:at + len(launcher)])) != launcher:
                continue
            if not all(_BEFORE.fullmatch(w) for w in words[:at]):
                return
            rest, got, i = words[at + len(launcher):], [], 0
            rest = rest[:next((n for n, w in enumerate(rest) if w.lower() in _SENTENCE), len(rest))]
            if any(w.split("=")[0] in _ELSEWHERE for w in rest):
                return
            while i < len(rest):
                w = rest[i]
                if w in _NAMED and i + 1 < len(rest) and not (w == "-p" and registry == "pypi"):
                    got.append(rest[i + 1])
                    how, i = ("named", i + 2) if w != "--with" else (how, i + 2)
                elif w in _TAKES or w == "-p":
                    i += 2
                elif w.startswith("-"):
                    i += 1
                elif how == "named":
                    break
                else:
                    got.append(w)
                    if how == "one":
                        break
                    i += 1
            yield from ((registry, x) for x in (_name(w, registry) for w in got) if x)
            return


def find(text, kind="prose"):
    """{(registry, name): (first line, in a command)} for one file. Registries: pypi, npm, crates, gems, github (owner/repository), host."""
    out = {}

    def add(key, line, command):
        if key not in out or command and not out[key][1]:
            out[key] = (line, command)
    commands = []
    for n, code, told in _code(text, kind):
        if _MAY_LAUNCH.search(code):
            commands += [(n, _words(part), told) for part in re.split(r"&&|\|\||[;|]|\$\(", code)]
    commands += [(text.count("\n", 0, m.start()) + 1, _words(m[1] + " " + m[2]), True) for m in _CONFIG.finditer(text)]
    for n, words, told in commands:
        for key in _from_command(words):
            add(key, n, told)
    for n, line in enumerate(text.splitlines(), 1):
        if not re.search(r"(?i)://|github|\b(?:add|clone|degit)\b", line):
            continue
        run = bool(re.search(r"(?i)\b(?:git clone|curl|wget|irm|iwr|git\+https|(?:skills|marketplace|mcp) add|degit|gh repo clone)\b|://[^\s\"'`]*/(?:mcp|sse)\b", line)) and not _BUT_NOT.search(line)
        for m in _GITHUB.finditer(line):
            repo = re.sub(r"\.git$|\.+$", "", m[2])
            if repo and m[1].lower() not in _NOT_OWNERS and not _PLACEHOLDER.fullmatch(m[1]) and not _PLACEHOLDER.fullmatch(repo):
                add(("github", f"{m[1]}/{repo}"), n, run)
        for name in (_name(m[1].lower(), "npm") for m in _CDN.finditer(line)):
            if name:
                add(("npm", name), n, True)
        for m in _HOST.finditer(line):
            host = m[1].lower()
            if not _RESERVED.search(host) and not re.search(r"(?:^|\.)[A-Z_]{3,}\b", m[1]) and not _STAND_IN_HOST.fullmatch(_domain(host).split(".")[0]) and not re.search(r"(?:^|\.)(?:your|example)", host):
                add(("host", host), n, run)
    return out


# ---- asking the registries

class NoAnswer(Exception):
    """No clear yes or no: a timeout, a rate limit, a server error."""


def status(url, method="HEAD"):
    """(HTTP status, body). 404 is an answer; whatever else goes wrong is not."""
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
    except socket.gaierror as e:
        if e.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME), 11001, 11004):
            return False
        raise NoAnswer("DNS") from None


def _domain(host):
    parts = host.split(".")
    return ".".join(parts[-3 if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "ac", "gov", "edu", "ne", "or") else -2:])


def look_up(key, ask=status, dns=resolves, rdap=None, command=True):
    """None when somebody has the name, else (severity, rule, what it means). Raises NoAnswer."""
    registry, name = key
    if registry == "pypi":
        gone = ask(f"https://pypi.org/simple/{name}/")[0] == 404
    elif registry == "npm":
        code, body = ask(f"https://registry.npmjs.org/{name.replace('/', '%2f')}/latest", "GET")
        gone = code == 404
        held = re.search(rb'"description":"([^"]*(?:security holding|placeholder reserved)[^"]*)"', body, re.I)
        if held:                                # npm keeps names of removed malware so, and Bloom Security the free ones it found
            return "warn", "placeholder", f"npm has {name} only as a stand-in ({held[1].decode('utf-8', 'replace')[:80]}): the package that the skill means is not there"
        if gone and name[0] == "@":
            scope = name.split("/")[0]
            if ask(f"https://registry.npmjs.org/-/org/{scope[1:]}/package")[0] != 404:
                return "warn", "missing-name", f"npm has no {name}; only who holds {scope} can publish it: is that the maker you expect?"
            return "high", "unclaimed-name", f"npm has no {name}, and nobody holds {scope}: anyone can take it"
    elif registry == "crates":
        low = name.lower()
        folder = {1: "1", 2: "2", 3: f"3/{low[:1]}"}.get(len(low), f"{low[:2]}/{low[2:4]}")
        gone = ask(f"https://index.crates.io/{folder}/{low}")[0] == 404
    elif registry == "gems":
        gone = ask(f"https://rubygems.org/api/v1/gems/{name}.json")[0] == 404
    elif registry == "github":
        if ask(f"https://github.com/{name.split('/')[0]}")[0] == 404:
            return "high", "unclaimed-name", f"GitHub has no account {name.split('/')[0]}: whoever takes the name can publish {name}"
        if not command or ask(f"https://github.com/{name}")[0] != 404:          # few questions: GitHub soon refuses them
            return None
        return "warn", "missing-name", f"GitHub shows no {name}: deleted, renamed or private; only that account can fill it"
    else:
        if dns(name):
            return None
        domain = _domain(name)
        servers = rdap or {}
        base = servers.get(domain.rsplit(".", 1)[-1])
        if not base:
            raise NoAnswer("no public register for this ending")
        if ask(f"{base.rstrip('/')}/domain/{domain}", "GET")[0] == 404 and not re.search(r"\.(?:gov|mil|edu|int)(?:\.|$)", domain):
            return "high", "unclaimed-name", f"the domain {domain} is not registered"
        return "warn", "dead-host", f"{name} has no address, so the line cannot work; not anyone can take {domain} today, but maybe once its registration lapses"
    return ("high", "unclaimed-name", f"{ {'pypi': 'PyPI', 'npm': 'npm', 'crates': 'crates.io', 'gems': 'RubyGems'}[registry]} has no {name}: anyone can publish it") if gone else None


def rdap_servers(ask=status):
    try:
        table = json.loads(ask("https://data.iana.org/rdap/dns.json", "GET")[1])
        return {tld: urls[0] for tlds, urls in table["services"] for tld in tlds}
    except (NoAnswer, ValueError, KeyError):
        return {}


def check(found, ask=status, dns=resolves):
    """found: {key: [(path, line, in a command), ...]}. ([(severity, rule, path, line, detail)], {key: why it was not checked}).
    In a link that no command uses, a free name is a warning and the rest is left out: a dead link is no way in."""
    finds, unknown, said_before = [], {}, {}

    def once(url, method="HEAD"):
        if url not in said_before:
            said_before[url] = ask(url, method)
        return said_before[url]
    rdap = rdap_servers(ask) if any(k[0] == "host" for k in found) else {}

    def one(key):
        try:
            return look_up(key, once, dns, rdap, any(command for _, _, command in found[key]))
        except NoAnswer as e:
            return e
    with ThreadPoolExecutor(16) as pool:
        for key, said in zip(found, pool.map(one, found)):
            if isinstance(said, NoAnswer):
                unknown[key] = str(said)
            elif said:
                sev, rule, detail = said
                finds += [(sev if command else "warn", rule, path, line, detail) for path, line, command in found[key] if command or rule == "unclaimed-name"]
    return sorted(finds, key=lambda x: (x[0] != "high", x[2], x[3])), unknown


# ---- the command

KINDS = {**dict.fromkeys((".md", ".mdc", ".prompt", ".txt", ""), "prose"), **dict.fromkeys((".py", ".js", ".mjs", ".cjs", ".ts"), "source"),
         **dict.fromkeys((".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".json", ".toml", ".yaml", ".yml"), "script")}
SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__"}


def gather(roots):
    """({key: [(path, line, in a command), ...]}, number of files). Lock files name what was installed once, not what to install."""
    found, files, texts = {}, 0, {}
    for root in roots:
        walk = [(os.path.dirname(root), [], [os.path.basename(root)])] if os.path.isfile(root) else os.walk(root)
        for d, dirs, names in walk:
            dirs[:] = sorted(x for x in dirs if x not in SKIP)
            for nm in sorted(names):
                kind = KINDS.get(os.path.splitext(nm)[1].lower())
                fp = os.path.join(d, nm)
                if not kind or re.search(r"(?i)lock|\.min\.js$", nm):
                    continue
                try:
                    if os.path.getsize(fp) > 1_000_000:
                        continue
                    with open(fp, encoding="utf-8", errors="replace") as f:
                        text = f.read()
                except OSError:
                    continue
                files += 1
                if (kind, text) not in texts:           # each version of a plugin brings the same files again
                    texts[kind, text] = find(text, kind)
                for key, (line, command) in texts[kind, text].items():
                    found.setdefault(key, []).append((fp, line, command))
    return found, files


def report(roots, as_json=False, only_list=False):
    found, files = gather(roots)
    if only_list:
        for (registry, name), where in sorted(found.items()):
            print(f"{registry:7} {name}  {where[0][0]}:{where[0][1]}" + (f"  +{len(where) - 1} more" if len(where) > 1 else ""))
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
            sev, path, line = where[0]
            print(f"  {'HIGH' if sev == 'high' else 'warn'} {rule:14} {detail}\n       {path}:{line}" + (f"  +{len(where) - 1} more" if len(where) > 1 else ""))
        if any(f[1] == "unclaimed-name" for f in finds):
            print("unclaimed-name: do not run that line, and do not register the name for somebody else. Is it the project's own code (install it from the folder), a misspelling, "
                  "or gone? Correct the skill or remove it.")
        if any(f[1] != "unclaimed-name" for f in finds):
            print("missing-name, placeholder, dead-host: the line does not work today, and only the present holder can change that. Do not put a similar name in its place by guessing.")
        if unknown:
            print(f"not checked, no clear answer: {', '.join(k[1] for k in list(unknown)[:8])}{' and more' if len(unknown) > 8 else ''}. Run it again later.")
        print("A name that exists is not a safe name: this says nothing about who holds it, and nothing about container images, Homebrew, Go or editor extensions.")
    return 1 if any(f[0] == "high" for f in finds) else 2 if found and len(unknown) == len(found) else 0
