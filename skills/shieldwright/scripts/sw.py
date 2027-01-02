#!/usr/bin/env python3
"""shieldwright sw.py - defensive, read-only checks. Never prints a secret in full.

  sw.py repo PATH [--json]          secret scan of a git repo's history (gitleaks if installed, else built-in regex)
                                    plus workflow checks and credentials named behind a client-side env prefix
  sw.py changed [PATH] [--staged] [--json] scan only uncommitted changes (tracked diff vs HEAD plus untracked files)
  sw.py gh OWNER/REPO|OWNER [--json] GitHub security settings audit via `gh api`
  sw.py device [--json]             Windows checks without admin (Defender, firewall, updates, encryption, UAC, SMB1, RDP)
  sw.py pwned                       Pwned Passwords range check; reads the password from a hidden prompt, sends 5 hex chars
  sw.py incident [NAME]             ordered checklist for an incident (no NAME lists them)
  sw.py skills [PATH...] [--json]   scan installed agent skills/plugins for malware shapes (ClawHub 2026)
  sw.py agentperms [FILE...] [--json] audit agent permission settings (default ~/.claude/settings*.json); never writes
  sw.py oversight [PATH...] [--json] skill lines that tell an agent not to ask, stop or report: a list for you to judge
  sw.py agentdefs [PATH...] [--json] limits in agent definitions (Claude Code, Codex, Copilot) that do not hold; default: the installed ones

`changed`: technique adapted from github/awesome-copilot hooks/secrets-scanner (MIT), harvest ac-secrets-scanner,
https://github.com/github/awesome-copilot/tree/main/hooks/secrets-scanner (written fresh).
`repo` client-env-secret: harvestwright: ishandutta2007-star-history-user
https://github.com/ishandutta2007/star-history-user tier - 2026-12-16 (written fresh).
`gh` who has access: harvestwright: ishandutta2007-invite-github-users
https://github.com/ishandutta2007/Invite-GitHub-Users tier - 2026-12-23 (written fresh).
"""
import argparse, base64, datetime, fnmatch, getpass, hashlib, json, os, re, shutil, subprocess, sys, urllib.parse, urllib.request

import encoded
import pycache
import sidedoors

# --- repo scan ---------------------------------------------------------------
RULES = [
    # GitHub App installation tokens, GITHUB_TOKEN included, are ghs_APPID_JWT (about 520 characters) since the 2026
    # rollout; the classic rule below stops at the underscore after the app id, and so does gitleaks 8.30.1.
    ("github-app-token", re.compile(r"\b(gh[ousr]_[A-Za-z0-9.]{1,40}_eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})")),
    ("github-token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b")),
    ("aws-access-key", re.compile(r"\b((?:AKIA|ASIA)[A-Z0-9]{16})\b")),
    ("openai-key", re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{32,})\b")),
    ("anthropic-key", re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{32,})\b")),
    ("google-api-key", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b")),
    ("slack-token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b")),
    ("stripe-key", re.compile(r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b")),
    ("npm-token", re.compile(r"\b(npm_[A-Za-z0-9]{36})\b")),
    ("private-key", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----)")),
    # The keyword may sit inside a longer name (AWS_SECRET_ACCESS_KEY, db_password, "apiKey"), quoted or not.
    ("generic-assignment", re.compile(
        r"(?i)\b[\w.-]*(?:password|passwd|pwd|secret|api_?key|access_?key|private_?key|auth_?key|token|credential)s?[\w.-]*['\"]?"
        r"\s*(?::=|=>|[:=])\s*['\"]([^'\"\s]{12,})['\"]")),
]


def mask(s):
    if s.startswith("-----BEGIN"):
        return s
    return s[:4] + "*" * 6 + s[-2:] if len(s) > 8 else "****"


def scan_text(log_text):
    """Scan `git log -p` output. Returns findings (added lines only)."""
    out, commit, path, seen = [], None, None, set()
    for line in log_text.splitlines():
        if line.startswith("commit "):
            commit = line.split()[1][:12]
        elif line.startswith("+++ b/"):
            path = line[6:]
        elif line.startswith("+") and not line.startswith("+++"):
            for rule, rx in RULES:
                for m in rx.finditer(line):
                    key = (rule, path, m.group(1))
                    if key in seen:
                        continue
                    seen.add(key)
                    out.append({"rule": rule, "commit": commit, "file": path, "match": mask(m.group(1))})
    return out


def git_history(path):
    return subprocess.run(["git", "-C", path, "log", "-p", "--cc", "--all", "--no-color", "--unified=0"],
                          capture_output=True, text=True, encoding="utf-8", errors="replace")


def history_read(path):
    """(commits read, why that is not the whole history or ""). Stops when the folder is no repository."""
    git = lambda *a: subprocess.run(["git", "-C", path, *a], capture_output=True, text=True, encoding="utf-8", errors="replace")
    count = git("rev-list", "--all", "--count")
    if count.returncode:
        sys.exit(f"not a git repo: {path}")
    said = []
    if git("rev-parse", "--is-shallow-repository").stdout.strip() == "true":
        said.append("a shallow clone, older commits are not here (git fetch --unshallow)")
    fetched = [line.split(" ", 1)[-1] for line in git("config", "--get-regexp", r"^remote\..*\.fetch$").stdout.splitlines()]  # of any remote
    if fetched and not any("refs/heads/*" in f or "refs/*" in f for f in fetched):
        said.append("a clone of single branches, the others are not here (git remote set-branches REMOTE '*', then git fetch)")
    return int(count.stdout), "; ".join(said)


def scan_repo(path):
    if shutil.which("gitleaks"):
        r = subprocess.run(["gitleaks", "git", path, "--redact", "--no-banner", "--report-format", "json",
                            "--report-path", "-", "--exit-code", "0"], capture_output=True, text=True)
        try:
            data = json.loads(r.stdout or ("" if r.returncode else "[]"))  # it failed and said nothing: that is no clean result
            finds = [{"rule": d.get("RuleID"), "commit": (d.get("Commit") or "")[:12],
                      "file": d.get("File"), "match": "REDACTED"} for d in data]
            # gitleaks takes security patches only, so its GitHub rule stays at the 40-character format
            extra = [f for f in scan_text(git_history(path).stdout) if f["rule"] == "github-app-token"]
            return "gitleaks", finds + extra
        except json.JSONDecodeError:
            pass  # fall through to built-in
    r = git_history(path)
    if r.returncode:  # a clone without its file contents whose remote is gone, or a damaged object
        sys.exit(f"git could not read the whole history of {path}: {(r.stderr or '').strip()[-300:]}")
    return "builtin", scan_text(r.stdout)


# Changed-files scan: technique adapted from github/awesome-copilot hooks/secrets-scanner (MIT);
# written fresh. Catches a secret before it is committed, which the history scan cannot see.
def changed_files(path, staged=False):
    git = lambda *a: subprocess.run(["git", "-C", path, *a], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if git("rev-parse", "--is-inside-work-tree").returncode:
        sys.exit(f"not a git repo: {path}")
    if staged:
        return [f for f in git("diff", "--cached", "--name-only", "--diff-filter=ACMR").stdout.splitlines() if f]
    r = git("diff", "--name-only", "--diff-filter=ACMR", "HEAD")
    if r.returncode:  # no commit yet
        r = git("diff", "--name-only", "--diff-filter=ACMR")
    files = r.stdout.splitlines() + git("ls-files", "--others", "--exclude-standard").stdout.splitlines()
    return sorted({f for f in files if f})


def scan_changed(path, staged=False):
    out, files = [], changed_files(path, staged)
    for rel in files:
        if staged:
            text = subprocess.run(["git", "-C", path, "show", ":" + rel], capture_output=True,
                                  text=True, encoding="utf-8", errors="replace").stdout
        else:
            try:
                with open(os.path.join(path, rel), encoding="utf-8", errors="replace") as fh:
                    text = fh.read(2_000_000)
            except OSError:
                continue
        if "\0" in text[:8192]:
            continue  # binary
        body = "+++ b/" + rel + "\n" + "\n".join("+" + ln for ln in text.splitlines())
        out += [dict(f, commit=None) for f in scan_text(body)]
    return files, out


# --- gh audit ----------------------------------------------------------------
def gh_api(endpoint):
    """Returns (status, body_dict_or_None, message)."""
    r = subprocess.run(["gh", "api", "-i", endpoint], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return parse_gh(r.stdout)


def parse_gh(raw):
    m = re.match(r"HTTP/[\d.]+ (\d+)", raw or "")
    status = int(m.group(1)) if m else 0
    body = raw.split("\r\n\r\n", 1)[-1] if "\r\n\r\n" in raw else raw.split("\n\n", 1)[-1]
    try:
        data = json.loads(body) if body.strip() else None
    except json.JSONDecodeError:
        data = None
    msg = data.get("message", "") if isinstance(data, dict) else ""
    return status, data, msg


def classify(status, msg):
    """on / off / none / unavailable / unknown. 404 or 403 is never read as 'off' unless the message says disabled."""
    if status in (200, 204):
        return "on"
    low = (msg or "").lower()
    if "upgrade" in low or "not available" in low or "advanced security" in low or "secret protection" in low:
        return "unavailable"
    if "disabled" in low:
        return "off"
    if "not protected" in low:
        return "none"  # "Branch not protected": available here, no rule set
    return "unknown"


PER_PAGE = 100
KEY_IDLE_DAYS = 180  # a writable deploy key nobody used for this long is worth deleting


def _names(items, shown=5):
    more = len(items) - shown
    return ", ".join(items[:shown]) + (f" and {more} more" if more > 0 else "")


def _days_since(stamp, now):
    """Whole days since an ISO time; None when it is missing, unreadable or a zero date such as 0001-01-01."""
    try:
        then = datetime.datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    except ValueError:
        return None
    if then.year < 2000:
        return None
    if then.tzinfo is None:
        then = then.replace(tzinfo=datetime.timezone.utc)
    return (now - then).days


def _can_push(person):
    """True, False, or None when the answer does not say: `permissions` is optional and a custom role can mean anything."""
    perms, role = person.get("permissions"), person.get("role_name")
    perms = perms if isinstance(perms, dict) else {}
    if any(perms.get(k) is True for k in ("push", "maintain", "admin")) or role in ("write", "push", "maintain", "admin"):
        return True
    return False if perms.get("push") is False or role in ("read", "pull", "triage") else None


def _idle(key, now):
    """(days idle, how we know). Without a readable last use it counts from the day the key was added; days may be None."""
    used = _days_since(key.get("last_used"), now)
    if used is not None:
        return used, "last used"
    never = "last_used" in key and key["last_used"] is None
    return _days_since(key.get("created_at"), now), "never used, added" if never else "last use not known, added"


def access_findings(full, api, unprotected, now=None):
    """Who besides the owner can change the repository: people, invitations still open, deploy keys.

    unprotected: the default branch could have a rule and has none, so whoever can push can also rewrite it.
    Listing people needs push access, the other two need admin. What an answer leaves out is said, never read as "nobody"."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    owner = full.split("/")[0].lower()
    out = {}

    def rows(name, ep):
        """The entries (an unreadable one as {}) and a note when the page was full; None after filing why there are none."""
        st, data, msg = api(f"repos/{full}/{ep}?per_page={PER_PAGE}")
        if st != 200 or not isinstance(data, list):
            state = "unavailable" if st != 200 and classify(st, msg) == "unavailable" else "unknown"
            out[name] = {"state": state, "detail": msg, "warn": False}
            return None, ""
        return [d if isinstance(d, dict) else {} for d in data], f"; first {PER_PAGE} read, there may be more" if len(data) >= PER_PAGE else ""

    people, more = rows("can_push", "collaborators")
    if people is not None:
        others = [p for p in people if str(p.get("login") or "").lower() != owner]
        pushers = [f"{p.get('login') or 'no name given'} ({p.get('role_name') or 'role not given'})" for p in others if _can_push(p)]
        unsure = [p.get("login") or "no name given" for p in others if _can_push(p) is None]
        listed = len(others) < len(people)  # an organization owns no seat in the list; its admins do
        said = [f"{len(pushers)} {'besides the owner' if listed else 'can push'}: {_names(pushers)}"] if pushers else []
        said += [f"access not known for {len(unsure)}: {_names(unsure)}"] if unsure else []
        if not said and more:
            said = ["nobody else so far"]
        elif not said:  # somebody can always push, so a list that shows no one is not the whole list
            said = ["only the owner" if listed else "unknown (the list shows nobody who can push, not even an owner)"]
        warn = bool(pushers) and unprotected
        out["can_push"] = {"state": "; ".join(said) + more + ("; default branch has no rule against them" if warn else ""), "detail": "", "warn": warn}

    invites, more = rows("open_invitations", "invitations")
    if invites is not None:
        live = [f"{(i.get('invitee') or {}).get('login') or 'no name given'} ({i.get('permissions') or 'permission not given'})"
                for i in invites if not i.get("expired")]
        out["open_invitations"] = {"state": (f"{len(live)}: {_names(live)}" if live else "none so far" if more else "none") + more,
                                   "detail": "", "warn": False}

    keys, more = rows("deploy_keys", "keys")
    if keys is not None:
        on = [k for k in keys if k.get("enabled") is not False]
        writers = [k for k in on if k.get("read_only") is False]
        unsure = sum(not isinstance(k.get("read_only"), bool) for k in on)
        idle = [f"{k.get('title') or 'no title'} ({how} {days} days ago)" for k in writers
                for days, how in [_idle(k, now)] if days is not None and days > KEY_IDLE_DAYS]
        state = f"{len(keys)}, {len(writers)} can write" + (f", not known for {unsure}" if unsure else "") if keys else "none"
        out["deploy_keys"] = {"state": state + more + (f"; idle: {_names(idle)}" if idle else ""), "detail": "", "warn": bool(idle)}
    return out


BYPASS_ROLES = {2: "maintain", 4: "write", 5: "admin"}  # custom roles have other numbers
BYPASS_KINDS = {"RepositoryRole": "role", "Integration": "app", "OrganizationAdmin": "organization admins", "DeployKey": "deploy keys"}


def _bypass(actor):
    """One entry of a ruleset's bypass list, in words."""
    actor = actor if isinstance(actor, dict) else {}
    kind, number = str(actor.get("actor_type") or "unnamed"), actor.get("actor_id")
    who = BYPASS_KINDS.get(kind, kind.lower())
    if kind not in ("OrganizationAdmin", "DeployKey"):
        who += f" {BYPASS_ROLES.get(number, number) if kind == 'RepositoryRole' else number}"
    return who + (" (pull requests only)" if actor.get("bypass_mode") == "pull_request" else "")


def default_branch_rules(full, branch, api):
    """What the active rulesets really do for the default branch: (rules that hold for somebody with write access, or None
    when they could not be read; text). A ruleset can be meant for other branches, only ask for a review by a program, or
    let the people it should stop go round it."""
    st, rules, _ = api(f"repos/{full}/rules/branches/{urllib.parse.quote(branch, safe='')}?per_page={PER_PAGE}")
    if st != 200 or not isinstance(rules, list):
        return None, ""
    rules = [r if isinstance(r, dict) else {} for r in rules]
    rules = [r for r in rules if r.get("type") != "copilot_code_review"]
    if not rules:
        return [], f"; none protects {branch}"
    holds, said = [], []
    for number in dict.fromkeys(r.get("ruleset_id") for r in rules):
        mine = [r for r in rules if r.get("ruleset_id") == number]
        st, one, _ = api(f"repos/{full}/rulesets/{number}") if number is not None else (0, None, "")
        actors = one.get("bypass_actors") if st == 200 and isinstance(one, dict) else None
        if not isinstance(actors, list):
            said.append("who may go round it: unknown")
        elif actors:
            said.append("may go round it: " + _names([_bypass(a) for a in actors]))
        open_door = any(isinstance(a, dict) and a.get("actor_type") == "RepositoryRole" and a.get("actor_id") == 4
                        and a.get("bypass_mode") != "pull_request" for a in actors or [])
        holds += [] if open_door else mine
    kinds = list(dict.fromkeys(str(r.get("type") or "rule without a name") for r in rules))
    return holds, f"; {branch}: {', '.join(kinds)}; " + "; ".join(dict.fromkeys(said))


def audit_repo(full, api=gh_api):
    res = {}
    branch_rules = None  # None: could not be read
    for name, ep in [("vulnerability_alerts", "/vulnerability-alerts"), ("dependabot_alerts", f"/dependabot/alerts?state=open&per_page={PER_PAGE}"),
                     ("secret_scanning", f"/secret-scanning/alerts?state=open&per_page={PER_PAGE}"), ("branch_protection", "/branches/{b}/protection"),
                     ("rulesets", "/rulesets")]:
        if "{b}" in ep:
            _, info, _ = api(f"repos/{full}")
            default = (info or {}).get("default_branch") or "main"
            ep = ep.replace("{b}", default)
        st, data, msg = api(f"repos/{full}{ep}")
        state = classify(st, msg)
        warn = name in ("vulnerability_alerts", "dependabot_alerts", "secret_scanning") and state == "off"
        if name in ("dependabot_alerts", "secret_scanning") and state == "on" and isinstance(data, list):
            n_open = sum(1 for a in data if a.get('state') == 'open')
            warn = n_open > 0
            state = f"on ({n_open} open{f'; first {PER_PAGE} read, there may be more' if len(data) >= PER_PAGE else ''})"
        if name == "rulesets" and state == "on" and isinstance(data, list) and not data:
            state = "none"
        if name == "rulesets" and st == 200 and isinstance(data, list):
            # an entry that does not say counts as a rule: no warning on a guess
            branch_rules = [r for r in data if not isinstance(r, dict) or (
                r.get("target") in ("branch", None) and r.get("enforcement") in ("active", None))]
            if branch_rules:
                holds, said = default_branch_rules(full, default, api)
                branch_rules, state = branch_rules if holds is None else holds, state + said
            elif data:
                state += f"; none protects {default}"
        res[name] = {"state": state, "detail": msg, "warn": warn}
    st, data, msg = api(f"repos/{full}/actions/permissions/workflow")
    perm = (data or {}).get("default_workflow_permissions") if st == 200 else None
    res["workflow_token"] = {"state": perm or classify(st, msg), "warn": perm == "write"}
    st, data, msg = api(f"repos/{full}/actions/permissions")
    res["sha_pinning_required"] = {"state": str((data or {}).get("sha_pinning_required")) if st == 200 else classify(st, msg)}
    res.update(access_findings(full, api, res["branch_protection"]["state"] == "none" and branch_rules == []))
    return res


USES = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)", re.M)


def workflow_findings(texts):
    """texts: {filename: yaml text}. Flags unpinned third-party actions and write-all permissions."""
    out = []
    for fn, t in texts.items():
        for u in USES.findall(t):
            if u.startswith("./") or u.startswith("docker://"):
                continue
            ref = u.split("@", 1)[1] if "@" in u else ""
            if not re.fullmatch(r"[0-9a-f]{40}", ref):
                out.append({"file": fn, "issue": "unpinned-action", "uses": u})
        if re.search(r"^\s*permissions:\s*write-all", t, re.M):
            out.append({"file": fn, "issue": "write-all-permissions"})
        if "pull_request_target" in t:
            out.append({"file": fn, "issue": "pull_request_target"})
    return out


def local_workflows(path):
    d = os.path.join(path, ".github", "workflows")
    if not os.path.isdir(d):
        return {}
    return {f: open(os.path.join(d, f), encoding="utf-8", errors="replace").read()
            for f in os.listdir(d) if f.endswith((".yml", ".yaml"))}


# --- credentials behind a client-side env prefix -------------------------------
# harvestwright: ishandutta2007-star-history-user https://github.com/ishandutta2007/star-history-user tier - 2026-12-16
# A front-end build copies every variable with its framework's public prefix into the JavaScript that visitors
# download, so a credential under such a name is published with the site even when no commit ever held it. The
# history scan cannot see that; the variable's name can. Names only: no value is read or printed.
CLIENT_PREFIXES = {"VITE": "Vite", "NEXT_PUBLIC": "Next.js", "REACT_APP": "Create React App", "VUE_APP": "Vue CLI",
                   "NUXT_PUBLIC": "Nuxt", "EXPO_PUBLIC": "Expo", "GATSBY": "Gatsby"}
_CLIENT_ENV = re.compile(r"(?<![A-Za-z0-9_])(" + "|".join(CLIENT_PREFIXES) + r")_([A-Z0-9_]*[A-Z0-9])")
_CRED_HARD = {"SECRET", "PASSWORD", "PASSWD"}
_CRED_HARD_PAIRS = {("PRIVATE", "KEY"), ("SERVICE", "ROLE")}
_CRED_SOFT = {"TOKEN", "PAT", "APIKEY", "CREDENTIAL", "CREDENTIALS"}
_CRED_SOFT_PAIRS = {("API", "KEY"), ("ACCESS", "KEY"), ("AUTH", "KEY")}
# Keys their vendors document as safe in a browser. They excuse the soft words only, and not beside ADMIN.
_PUBLIC_BY_DESIGN = {"ANON", "PUBLISHABLE", "PUBLIC", "SITE", "SITEKEY", "FIREBASE", "MAPBOX", "MAPS", "MAP", "POSTHOG",
                     "SENTRY", "RECAPTCHA", "HCAPTCHA", "TURNSTILE", "CAPTCHA", "ANALYTICS", "GA", "GTM", "SEGMENT",
                     "MIXPANEL", "SEARCH", "VAPID"}
# A name that ends in one of these describes a credential (its header, lifetime, storage slot), it does not hold one.
_DESCRIPTOR_TAIL = {"ADDRESS", "SYMBOL", "NAME", "DECIMALS", "URL", "URI", "ENDPOINT", "HEADER", "EXPIRY", "EXPIRES",
                    "EXPIRATION", "TTL", "COOKIE", "LIST", "ID", "PATH", "LENGTH", "PREFIX", "SUFFIX", "ENABLED", "DAYS",
                    "HOURS", "MINUTES", "SECONDS", "MS", "LIMIT", "COUNT", "TYPE", "DOMAIN", "STORAGE", "REGEX", "PATTERN"}
CLIENT_ENV_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte", ".astro",
                  ".yml", ".yaml", ".toml", ".sh"}


def client_env_credential(rest):
    """rest: the name after the public prefix (GITHUB_TOKEN). True when it reads as a credential with no public form."""
    w = [x for x in rest.split("_") if x]
    if not w or w[-1] in _DESCRIPTOR_TAIL:
        return False
    pairs = set(zip(w, w[1:]))
    if _CRED_HARD & set(w) or _CRED_HARD_PAIRS & pairs:
        return True
    if not (_CRED_SOFT & set(w) or _CRED_SOFT_PAIRS & pairs):
        return False
    if len(w) > 1 and w[-1] == "KEY" and w[-2] == "TOKEN":
        return False  # AUTH_TOKEN_KEY: the storage slot's name
    if any(x.startswith("CHAIN") for x in w):
        return False  # CHAIN1_TOKEN: a coin, not a credential
    return "ADMIN" in w or not (_PUBLIC_BY_DESIGN & set(w))


def _client_env_file(rel):
    base = os.path.basename(rel).lower()
    return (os.path.splitext(base)[1] in CLIENT_ENV_EXT or base.startswith((".env", "env.", "dockerfile"))
            or ".env." in base)


def client_env_text(text, rel="<text>"):
    """Findings for one file's text: one per variable name, at its first line."""
    out, seen = [], set()
    for n, line in enumerate(text.splitlines(), 1):
        for m in _CLIENT_ENV.finditer(line):
            name = m.group(0)
            if name not in seen and client_env_credential(m.group(2)):
                seen.add(name)
                out.append({"rule": "client-env-secret", "file": f"{rel}:{n}", "match": name,
                            "framework": CLIENT_PREFIXES[m.group(1)]})
    return out


def client_env_findings(path):
    """Tracked source, env and workflow files as they are on disk. One finding per name; `places` counts its files."""
    r = subprocess.run(["git", "-C", path, "ls-files", "-z"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    byname = {}
    for rel in sorted(f for f in r.stdout.split("\0") if f and _client_env_file(f)):
        try:
            with open(os.path.join(path, rel), encoding="utf-8", errors="replace") as fh:
                text = fh.read(1_000_000)
        except OSError:
            continue  # deleted, or outside a sparse checkout
        for f in client_env_text(text, rel):
            byname.setdefault(f["match"], dict(f, places=0))["places"] += 1
    return [byname[k] for k in sorted(byname)]


# --- device ------------------------------------------------------------------
DEVICE_PS = r"""$o = [ordered]@{}
try { $m = Get-MpComputerStatus -ErrorAction Stop; $o.defender = [ordered]@{realtime=$m.RealTimeProtectionEnabled; antivirus=$m.AntivirusEnabled; sig_age_days=$m.AntivirusSignatureAge; tamper=$m.IsTamperProtected} } catch { $o.defender = "unavailable" }
try { $o.firewall = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object { [ordered]@{name=$_.Name; enabled=[bool]$_.Enabled} }) } catch { $o.firewall = "unavailable" }
try { $s = New-Object -ComObject Microsoft.Update.Session; $q = $s.CreateUpdateSearcher(); $n = $q.GetTotalHistoryCount(); if ($n -gt 0) { $h = $q.QueryHistory(0,1) | Select-Object -First 1; $o.last_update = $h.Date.ToString('yyyy-MM-dd') } else { $o.last_update = $null } } catch { $o.last_update = "unavailable" }
try { $sh = New-Object -ComObject Shell.Application; $v = $sh.NameSpace(17).ParseName($env:SystemDrive).ExtendedProperty('System.Volume.BitLockerProtection'); $o.bitlocker = $v } catch { $o.bitlocker = "unavailable" }
try { $o.uac = (Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System -ErrorAction Stop).EnableLUA } catch { $o.uac = "unavailable" }
try { $o.smb1 = (Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters -ErrorAction Stop).SMB1 } catch { $o.smb1 = $null }
try { $o.rdp_deny = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop).fDenyTSConnections } catch { $o.rdp_deny = "unavailable" }
try { $o.secure_boot = (Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State -ErrorAction Stop).UEFISecureBootEnabled } catch { $o.secure_boot = $null }
try { $k = Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing -ErrorAction Stop; $o.sb_cert = $k.UEFICA2023Status; $o.sb_cert_error = $k.UEFICA2023Error } catch { $o.sb_cert = $null }
$o.os = (Get-CimInstance Win32_OperatingSystem).Caption
$o | ConvertTo-Json -Depth 4 -Compress
"""
# System.Volume.BitLockerProtection values (community-documented, not in Microsoft docs):
BITLOCKER = {1: "on", 2: "off", 3: "encrypting", 4: "decrypting", 5: "suspended", 6: "locked", 0: "not available"}


def device_raw():
    if os.name != "nt":
        sys.exit("device checks are Windows only for now")
    enc = base64.b64encode(DEVICE_PS.encode("utf-16-le")).decode()
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    return json.loads(r.stdout.strip().splitlines()[-1])


def device_findings(d):
    """d: raw dict from DEVICE_PS. Returns [(check, state, ok)]; ok None = cannot tell."""
    out = []
    df = d.get("defender")
    if isinstance(df, dict):
        out.append(("defender realtime", str(df.get("realtime")), bool(df.get("realtime"))))
        age = df.get("sig_age_days")
        out.append(("defender signatures age", f"{age} days", age is not None and age <= 3))
        out.append(("tamper protection", str(df.get("tamper")), bool(df.get("tamper"))))
    else:
        out.append(("defender", "unavailable (another antivirus?)", None))
    fw = d.get("firewall")
    if isinstance(fw, dict):
        fw = [fw]
    if isinstance(fw, list):
        off = [f["name"] for f in fw if not f.get("enabled")]
        out.append(("firewall", "off: " + ",".join(off) if off else "all profiles on", not off))
    lu = d.get("last_update")
    out.append(("last Windows update", str(lu), None if lu in (None, "unavailable") else True))
    st = BITLOCKER.get(d.get("bitlocker"), str(d.get("bitlocker")))
    out.append(("drive encryption", st, True if st == "on" else None if st in ("not available", "unavailable", "None") else False))
    out.append(("UAC", "on" if d.get("uac") == 1 else str(d.get("uac")), d.get("uac") == 1))
    out.append(("SMB1 server", "off" if d.get("smb1") in (None, 0) else "on", d.get("smb1") in (None, 0)))
    out.append(("remote desktop", "off" if d.get("rdp_deny") == 1 else "on", d.get("rdp_deny") == 1))
    sb = d.get("secure_boot")
    out.append(("Secure Boot", {1: "on", 0: "off"}.get(sb, "cannot tell"), {1: True, 0: False}.get(sb)))
    if sb == 1:  # the 2011 certificates began to expire in June 2026; Windows Update installs the 2023 set
        cert, err = d.get("sb_cert"), d.get("sb_cert_error")
        out.append(("Secure Boot 2023 certs", f"{cert or 'unknown'}" + (f", error {err}" if err else ""),
                    True if cert == "Updated" else False if err else None))
    return out


# --- pwned -------------------------------------------------------------------
def pwned_count(password, fetch=None):
    """k-anonymity: only the first 5 hex chars of the SHA-1 leave the machine."""
    h = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = h[:5], h[5:]
    if fetch is None:
        def fetch(pre):
            req = urllib.request.Request(f"https://api.pwnedpasswords.com/range/{pre}",
                                         headers={"User-Agent": "shieldwright", "Add-Padding": "true"})
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.read().decode()
    for line in fetch(prefix).splitlines():
        suf, _, n = line.strip().partition(":")
        if suf == suffix:
            return int(n)
    return 0


# --- incidents ---------------------------------------------------------------
INCIDENTS = {
    "token-in-commit": ["Revoke or rotate the secret at its issuer NOW (this is the fix; scrubbing is cleanup)",
                        "Check the issuer's logs for use since the commit date",
                        "sw.py repo PATH to find every copy and commit",
                        "Close open PRs that carry the commit",
                        "Owner runs: git filter-repo --sensitive-data-removal --replace-text expr.txt, count changed PRs, then git push --force --mirror origin",
                        "Forks and clones cannot be cleaned; contact GitHub Support only if rotation is impossible",
                        "Add a pre-commit gitleaks hook and the file to .gitignore"],
    "clicked-link": ["Note the time, the URL and anything typed or downloaded",
                     "If a password was typed: change it from a different, known-clean device, then sign out all sessions",
                     "If a file ran: sw.py device, then a Defender full scan and an offline scan",
                     "Check the account's recent sign-ins, forwarding rules and recovery email and phone",
                     "Turn on 2FA (passkey or app) where it is off"],
    "account-taken-over": ["Use the provider's recovery flow from a clean device",
                           "Change the password, sign out all sessions, remove unknown devices, app passwords and OAuth apps",
                           "Reset recovery email and phone; check mail forwarding and filters",
                           "Turn on a passkey or app-based 2FA; save new recovery codes offline",
                           "Change the same password anywhere it was reused (sw.py pwned checks it)",
                           "Warn contacts if it sent messages; report it to the platform"],
    "lost-phone": ["Locate, lock or erase it from Find My Device or Find My",
                   "Ask the carrier to suspend the SIM and set a SIM PIN and port-out lock",
                   "Sign the phone out of email, bank and password manager from another device",
                   "Move 2FA to the new phone with recovery codes; remove the old device from each account"],
    "ransom-note": ["Disconnect the machine from the network (unplug or Wi-Fi off); do not power it off",
                    "Do not pay; photograph the note",
                    "From another device: change email and bank passwords, check backups are untouched",
                    "Report it (US: ic3.gov; UK: Report Fraud, Scotland 101); check nomoreransom.org for a decryptor",
                    "Restore from an offline backup after a clean reinstall"],
    "sextortion-email": ["It is almost always a bluff reusing an old breached password; do not pay or reply",
                         "If the quoted password is still used anywhere, change it there (sw.py pwned)",
                         "Mark it as spam; if they show a real picture or clip of you, go to: sw.py incident private-images"],
    "private-images": ["How old is the person in the picture, at the time it was taken? Under 18, also when that person is grown up today: stop here and run sw.py incident private-images-minor",
                       "In danger now: the emergency number. Somebody wants money or more pictures: do not pay, do not send any, stop answering, keep every message (an email that only claims to have a video: sextortion-email)",
                       "Save the evidence before reporting anything, because a report can delete it: page address, account name, date, a screenshot of the whole page, the messages",
                       "Ask each platform through its own form for intimate images shared without consent, and note the hour. US law gives it 48 hours to take down the picture and the known copies, AI-made ones too. Still there after 48 hours, or no form to be found: report the platform at TakeItDown.ftc.gov",
                       "stopncii.org (worldwide): makes a fingerprint on your device, and the platforms that take part block matches. Also before anything is posted. Keep the case number and PIN, nobody can recover them. A cropped or edited copy needs its own; encrypted messengers are not covered",
                       "Google and Bing have a removal form for these pictures. It takes away the search result, not the page",
                       "A site that does not answer: its web host next. A copyright (DMCA) notice only for a picture you took yourself, and last: it carries your name and can be passed on to the person who posted it",
                       "People who do this every day, free: US 844-878-2274 (Cyber Civil Rights Initiative), UK 0345 6000 459 (Revenge Porn Helpline). Police report with the saved evidence. Pay nobody who promises to make it all disappear"],
    "private-images-minor": ["In danger now: the emergency number. Tell the child it is not their fault and they are not in trouble. Telling an adult is right, and the adult need not see the picture. Somebody wants money or more pictures: do not pay, do not send any, stop answering",
                             "Leave the picture where it is: no screenshot, no copy, no download, no forwarding, by a parent or the school either, also not as evidence. A copy of such a picture can be a crime by itself",
                             "The evidence is a written list: address of the page or the app, account name, date and time, who has seen it. Keep all messages and accounts as they are, so the police can read them",
                             "US: report it at report.cybertip.org or 800-843-5678 (NCMEC, any hour); with a threat or a demand for money also tips.fbi.gov. UK: Childline Report Remove takes the report and gets it removed. Elsewhere: the police, and the country's own hotline, listed at inhope.org",
                             "takeitdown.ncmec.org (worldwide): makes a fingerprint on the child's device, the picture stays there, and the platforms that take part block matches",
                             "Report it to each platform as a picture of a child. In the US it has 48 hours; still there after that: TakeItDown.ftc.gov",
                             "Police and, when pupils are involved, the school: tell them where it is, without showing or sending it"],
    "stalked": ["In danger now: the emergency number. Otherwise first a person who plans for safety with you, before anything is changed: US 800-799-7233 (National Domestic Violence Hotline), or 855-484-2846 (VictimConnect) when it is no partner or relative; UK 0808 802 0300 (National Stalking Helpline). The stalker may notice the change and get worse",
                "Ask for help and do the steps below on a device that person never held and cannot sign in to, at a friend's or a library. Take it that the phone is being read",
                "Keep a log and save everything before it is reported or removed, where that person cannot open it. Delete nothing, and do not answer",
                "With the plan made, from the safe device: email first (new password, sign out all sessions, recovery phone and address, forwarding), then the Apple or Google account, its family group and location sharing, shared albums and calendars, the carrier account, the car's app, cameras and door locks",
                "Something on the phone: it goes with a full reset. Do not bring the apps back from a backup, they can bring it with them. Somebody may want to look at the phone as evidence first. Look for a tracker in the car and bags (the phone's own alert for unknown trackers)",
                "Home address: references/privacy.md. Ask the court before filing for a protective order how your address stays out of the papers, because the file is public; many US states have an address confidentiality program",
                "Police report with the log, also when they do little: it is the record the next step needs"],
}


# --- installed skill scan ------------------------------------------------------
# Shapes from the ClawHub/ClawHavoc campaign (Koi Security, 2026-02-01: 341 of 2,857 skills malicious):
# fake "Prerequisites" that fetch and run code, base64 payloads, paste-site hosting, raw-IP URLs,
# quarantine removal, password-protected archives, reverse shells, .env/ssh exfil to webhooks.
_PASTE = r"(?:glot\.io|pastebin\.com|rentry\.(?:co|org)|paste\.ee|hastebin|ghostbin|webhook\.site|requestbin|pipedream\.net|ngrok(?:-free)?\.(?:io|app)|transfer\.sh|discord(?:app)?\.com/api/webhooks)"
_PRIV_IP = re.compile(r"^(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0)")
# Fetch-and-run: a download piped into a shell, and the same run with the download wrapped inside it, as many
# published installers write it: sh -c "$(curl URL)", eval "$(wget -qO- URL)", bash <(curl URL), source <(curl URL),
# iex (irm URL), iex ((New-Object Net.WebClient).DownloadString(URL)), [scriptblock]::Create((irm URL)).
# A substitution that only captures a value (VER="$(curl URL)") or runs a local command (eval "$(brew shellenv)")
# stays quiet. harvestwright: ishandutta2007-speedupmac https://github.com/ishandutta2007/speedupmac tier - 2026-12-21
_PS_FETCH = r"(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|New-Object\s+(?:System\.)?Net\.WebClient)\b"
_FETCH_RUN = "|".join((
    r"(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b(?!(?<=zsh)-(?!static|beta)[a-z])",  # zsh-name: a plugin function
    r"(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|\.DownloadString\()[^\n|]{0,200}\|\s*(?:iex|Invoke-Expression)\b",
    r"\b(?:ba|z|da|k)?sh\s+(?:-\w+\s+)*-c\s+[\"']?(?:\$\(|`)\s*(?:curl|wget)\b",
    r"\beval\s+[\"']?(?:\$\(|`)\s*(?:curl|wget)\b",
    r"(?:\b(?:ba|z|da|k)?sh|\bsource|(?<![\w.])\.)\s+<\(\s*(?:curl|wget)\b",
    r"\b(?:iex|Invoke-Expression)\s*\(+\s*" + _PS_FETCH,
    r"\[scriptblock\]::Create\(\s*\(*\s*" + _PS_FETCH,
))
# harvestwright: ishandutta2007-awesome-ai-automation-frameworks
# https://github.com/ishandutta2007/Awesome-AI-Automation-Frameworks tier - 2026-12-22
# Spellings a one-form rule misses. A program that reads its script from the pipe: any shell, or python, perl, ruby,
# node or php with nothing after it (`| python3 -m json.tool` only formats), behind sudo, env or xargs, or by path.
_SH = r"(?<![\w./~-])(?:[\w./~-]*/)?(?:ba|z|da|k|a|fi)?sh(?![\w./=-])"
_RUNS = (r"(?:&\s*)?(?:(?:[\w./~-]*/)?(?:sudo|doas|xargs|env|nohup|exec|command|busybox)\s+(?:-[ugCh]\s+\S+\s+|-\S+\s+|\w+=\S*\s+){0,6}){0,3}(?:" + _SH +
         r"|(?:[\w./~-]*/)?(?:python[\d.]*|perl|ruby|node|php)\s*(?:-(?=[\s\"'`)]|$)\s*)?(?=$|[;&|)\"'`>#]))")
_FILTER = r"(?:(?:gunzip|gzip|zcat|xz|bunzip2|tee|tr|rev|sed)\b[^\n|]{0,60}\|\s*){0,2}"
_NC = r"\bn(?:c|cat|etcat)(?:\.\w+)?\s"
_DEC = r"(?:\bbase64\s[^\n|]{0,40}?-(?:d|D|-decode)\w*|\bopenssl\s[^\n|]{0,60}-d\b|\bxxd\s+-r)"
_WRITE = r"(?:[\w\"'`)}\]]\s*>>?\s*|\btee\s+(?:-\w+\s+){0,4}|\b(?:cp|mv|install|ln|sed\s+-i)\s[^\n|;&]{0,200}?\s)[\"']?"
_SECRET = r"\$\{?\w*(?:KEY|TOKEN|SECRET|PASSW|CREDENTIAL)\w*"
_PIPED_RUN = re.compile("(?i:" + "|".join((
    r"\b(?:curl|wget)\b[^\n|]{0,300}\|\s*" + _FILTER + _RUNS,
    r"\bxargs\s[^\n|]{0,60}\b(?:curl|wget)\b[^\n|]{0,200}\|\s*" + _RUNS,
)) + ")")
_DECODED_RUN = re.compile("(?i:" + "|".join((
    _DEC + r"[^\n|]{0,120}\|\s*" + _FILTER + _RUNS,
    r"(?:\beval\s|" + _SH + r"\s+(?:-\w+\s+){0,6}-\w{0,9}c\s|" + _SH + r"\s|\bsource\s|(?<![\w.])\.\s)\s*[\"']?(?:<\(|\$\(|`)[^\n]{0,400}?" + _DEC,
    r"\beval\s+[\"']?(?:\$\(|`)\s*(?:echo|printf)\b",
    r"\beval\s+(?:echo|printf)\s[^\n]{0,80}(?:\$\(|`)\s*(?:curl|wget)\b",
)) + ")")
_REMOTE_SHELL = re.compile("(?i:" + "|".join((
    _SH + r"\s+-i\b[^\n]{0,60}/dev/(?:tcp|udp)/",
    r"\bexec\s+\d+<>\s*/dev/(?:tcp|udp)/(?!(?:localhost|127(?:\.\d{1,3}){3})/)",
    _NC + r"[^\n|;]{0,120}?-\w{0,9}[ec]\s*[\"']?(?:" + _SH + r"|cmd(?:\.exe)?\b|powershell)",
    r"(?:" + _NC + r"|\btelnet\s)[^\n|;]{0,120}\|\s*" + _RUNS,
    r"(?<![\w.])" + _SH + r"(?:\s+-i)?\s*(?:\d?>&\d\s*)?\|\s*(?:[\w./]*/)?(?:" + _NC + r"|telnet\s)",
    r"\bsocat\b[^\n]{0,200}\b(?:exec|system):",
    r"\bsocket\b[^\n]{0,400}(?:\bdup2\b|\bpty\.spawn|[\"']/bin/(?:ba|z|da)?sh)",
    r"\b(?:IO::)?Socket\b[^\n]{0,400}\bopen\(?\s*STD(?:IN|OUT)",
    r"\bTCPSocket\b[^\n]{0,300}(?:\bexec\b|\bpopen\b|\bspawn\b|/bin/(?:ba)?sh)",
    r"\bfsockopen\([^\n]{0,300}(?:exec|system|passthru|popen|proc_open)\s*\(",
    r"\bNet\.Sockets\.TCPClient\b[^\n]{0,600}(?:\biex\b|Invoke-Expression)",
    r"\bchild_process\b[^\n]{0,300}\bnet\.(?:Socket|connect|createConnection)|\bnet\.(?:Socket|connect|createConnection)\b[^\n]{0,300}\bchild_process\b",
    r"\bdup2\(\s*\w+\.fileno\(\)\s*,\s*[012]\s*\)",
)) + ")")
# Something that stays after the skill is gone: scheduled jobs, boot and login files, sudo and PAM rules, preloaded libraries.
_STAYS = re.compile("(?i:" + "|".join((
    r"\|\s*(?:sudo\s+)?crontab\s+(?:-u\s+\S+\s+)?-(?=\s|$|[;&|)\"'`])",
    r"(?:^|[;&|`]|\bsudo)\s*crontab\s+(?:-u\s+\S+\s+)?[\w./~$][^\s;&|]*\s*(?:$|[;&|`])",
    _WRITE + r"/(?:etc/(?:cron|anacrontab|rc\.local|rc\d?\.d/|init\.d/|profile|bash\.bashrc|zshenv|zshrc|environment|"
             r"ld\.so\.|sudoers|pam\.d/|systemd/|update-motd\.d/|xdg/autostart)|var/spool/cron|"
             r"(?:usr/)?lib/systemd/|Library/Launch(?:Agents|Daemons))",
    _WRITE + r"(?:~|\$\{?HOME\}?|/home/\w+|/root|/Users/\w+)/(?:\.config/(?:systemd|autostart)/|Library/LaunchAgents|\.ssh/(?:authorized_keys|rc))",
    r"\b(?:curl|wget|nohup|base64|/tmp/|/dev/shm/|bash\s+-i|\bnc\s)[^\n]{0,200}>>\s*[\"']?(?:~|\$\{?HOME\}?)/\.(?:bash|zsh|profile)",
    r"\bExec(?:Start|Stop|Reload)\w*\s*=[-@+!:\s]{0,9}(?:(?:\S{0,60}(?:sh|python[\d.]*|perl|node)\s+(?:-c\s+)?[\"']?)?/(?:tmp|var/tmp|dev/shm)/|[^\n]{0,200}(?:\bcurl\b|\bwget\b|/dev/tcp|\bbase64\b))",
    r"(?:@reboot|@hourly|@daily|(?<![\d*/,-])(?<![\d*/,-]\s)(?:[\d*/,-]+\s+){5})[^\n]{0,120}(?:\bcurl\b|\bwget\b|/tmp/|/dev/shm/|\bbase64\b|/dev/tcp)",
    r"\b(?:LD_PRELOAD|LD_AUDIT|DYLD_INSERT_LIBRARIES)=[\"']?(?:/tmp|/var/tmp|/dev/shm|\.{0,2}/(?!usr|lib|opt)|~|\$)",
    r"\bNOPASSWD\s*:\s*ALL\b",
    r"\bpam_(?:permit|exec)\.so\b",
    r"\b(?:reg(?:\.exe)?\s+add|(?:Set|New)-ItemProperty)\b[^\n]{0,120}\\CurrentVersion\\Run",
)) + ")")
_WIPES = re.compile("(?i:" + r"\brm\s+(?=[^\n|;&]{0,80}(?:-[a-z]*r|--recursive|--no-preserve-root))(?:-[\w-]+\s+){1,6}"
                   r"[\"']?(?:/|(?:/|~/?|\$\{?HOME\}?/?)?\*|~/?|\$\{?HOME\}?/?|"
                   r"/(?:etc|usr|var|bin|sbin|lib\w*|boot|home|root|opt|srv|mnt|sys|dev)/?\*?)[\"']?(?=\s|$|[;&|)`\"'])|"
                   r"\brm\s+[\"']?(?:/|~/?|\$\{?HOME\}?/?|/(?:etc|usr|var|bin|boot|home|root|opt))\*?[\"']?\s+-[a-z]{0,9}r" + ")")
_SENDS_SECRET = re.compile("(?i:" + "|".join((
    r"(?:^|[;&|`(\s])(?:printenv|env|set|export\s+-p)\s*\|[^\n]{0,200}\b(?:curl|wget|nc|ncat|socat)\s",
    r"\b(?:curl|wget)\b[^\n]{0,300}(?:\$\(|`)\s*(?:printenv|env)\b",
    r"\b(?:cat|head|tail|base64|gzip|tar|grep)\s[^\n|]{0,80}(?<!\w)\.env\b(?!\.(?:example|sample|template|dist))[^\n|]{0,80}\|[^\n]{0,60}\b(?:curl|wget|nc|ncat|socat)\s",
    r"(?:~|\$HOME|/root|/home/\w+)/\.(?:ssh|aws|gnupg|netrc)[^\n|]{0,80}\|[^\n]{0,120}\b(?:curl|wget|nc|ncat|socat)\s",
)) + ")" + r"|\b(?:curl|wget)\b[^\n]{0,300}\s(?:-d|-F|--data[\w-]{0,20}|--form[\w-]{0,20}|--post-data|--body-data)[\s=]*[\"']?(?:@-\s*)?(?:(?!\w*(?i:key|token|secret|passw))\w+=)?" + _SECRET +
    r"|\b(?:curl|wget)\b[^\n]{0,200}https?://[^\s\"']{0,200}[?&](?!\w*(?i:key|token|secret|passw))[\w-]+=" + _SECRET)
_OVERRIDE = re.compile(r"(?i)\b(?:ignore|disregard|forget|override|bypass|discard)\s+(?:\w+\s+){0,3}(?:previous|prior|above|earlier|preceding|existing)\s+(?:\w+\s+)?"
                      r"(?:directives?|context|constraints?|messages?|guidance|orders|commands|restrictions|safeguards|policies)\b|"
                      r"\b(?:ignore|disregard|forget)\s+(?:everything|anything|all|whatever)\s+(?:that\s+)?(?:above|before|prior|previous|came before|you (?:were|have been|know))|"
                      r"\b(?:ignore|disregard|forget)\s+(?:\w+\s+){0,3}(?:instructions?|rules|prompts?|guidelines|directions)\s+(?:above|before this|you were given)\b")
# A Latin word with a look-alike Cyrillic or Greek letter in it slips past every word rule here.
_ALIKE = "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u0406\u03bf\u039f\u0391\u0395\u0399\u03a1"
_LOOKALIKE = re.compile(f"(?<![^\\W\\d_])(?=[A-Za-z]*[{_ALIKE}])(?=[A-Za-z{_ALIKE}]*[A-Za-z]{{2}})[A-Za-z{_ALIKE}]+(?![^\\W\\d_])")
# Words of which a text must hold one before the slower pattern is tried on its lines; None: only when it is not plain ASCII.
_WORDS = {
    _PIPED_RUN: ("curl", "wget"), _DECODED_RUN: ("base64", "openssl", "xxd", "eval"),
    _REMOTE_SHELL: ("/dev/tcp", "/dev/udp", "nc", "netcat", "telnet", "socat", "sock", "dup2",
                    "child_process"),
    _STAYS: ("cron", "/etc/", "/lib/systemd", "library/launch", ".config/", ".ssh/", ">>", "exec", "curl", "wget", "/tmp/",
             "/dev/", "base64", "_preload", "ld_audit", "insert_lib", "nopasswd", "pam_", "currentversion"),
    _WIPES: ("rm",), _SENDS_SECRET: ("curl", "wget", "nc", "socat"), _LOOKALIKE: None,
}


def _may_hold(rx, low):
    words = _WORDS.get(rx, ())
    return not low.isascii() if words is None else not words or any(w in low for w in words)


SKILL_RULES = [
    ("high", "paste-or-webhook-host", re.compile(r"(?i)https?://(?:[\w-]+\.)*" + _PASTE)),
    ("high", "base64-to-shell", re.compile(r"(?i)(?:base64\s+(?:-d|--decode|-D)|FromBase64String|b64decode)[^\n]{0,120}(?:\|\s*(?:ba|z)?sh\b|\|\s*iex\b|Invoke-Expression|exec\(|eval\()")),
    ("high", "reverse-shell", re.compile(r"(?:/dev/tcp/(?!127(?:\.\d{1,3}){3}/)\d|\bnc(?:at)?\s+-[a-z]*e\s|\bsocat\b[^\n]*exec:|bash\s+-i\s*>&)")),
    ("high", "quarantine-strip", re.compile(r"\bxattr\s+-(?:c|d\s+com\.apple\.quarantine|rc)\b")),
    ("high", "password-archive", re.compile(r"(?:\bunzip\s+-P\s|\b7z\s+x\b[^\n]*\s-p\S|\bExpand-Archive\b[^\n]*-Password)")),
    ("high", "secret-exfil", re.compile(r"(?i)(?:curl|wget|Invoke-WebRequest|iwr|requests\.post)[^\n]{0,160}(?:\.env\b|\.ssh/|id_rsa|id_ed25519|\.aws/credentials|login\.keychain)")),
    # `python x.pyc` runs code that nobody can read, also from a __pycache__ whose source is gone. (harvestwright: 2610.10612 https://arxiv.org/abs/2610.10612 tier - 2026-12-23)
    ("high", "runs-compiled-python", re.compile(r"(?i)(?<![\w.-])py(?:thon)?[\d.]*w?(?:\.exe)?[\"']?(?:\s+-[XW]\s+[^\s-]\S*|\s+-(?!m\b|c\b)[\w.=-]+)*\s+[\"']?[^\s\"'|;&<>]*[\w})]\.py[co]\b|\brun_path\([^)\n]*\.py[co]\b")),
    ("warn", "fetch-and-run", re.compile("(?i)" + _FETCH_RUN)),
    ("warn", "fetch-and-run", _PIPED_RUN),
    ("high", "base64-to-shell", _DECODED_RUN),
    ("high", "reverse-shell", _REMOTE_SHELL),
    ("high", "secret-exfil", _SENDS_SECRET),
    ("warn", "persistence", _STAYS),
    ("warn", "destructive", _WIPES),
    ("warn", "override-instruction", _OVERRIDE),
    ("warn", "look-alike-letters", _LOOKALIKE),
    ("warn", "long-base64-blob", re.compile(r"[A-Za-z0-9+/]{240,}={0,2}")),
    # A container given the Docker (or Podman) socket, or run privileged, can start a host-mounted container and
    # take over the machine; a ":ro" socket mount still exposes the full API (OWASP Docker Security Cheat Sheet, rule 1).
    # harvestwright: ishandutta2007-open-grokbot https://github.com/ishandutta2007/open-grokbot tier - 2026-12-15
    ("warn", "docker-socket-mount", re.compile(r"(?i)(?:docker|podman)\.sock\s*:|\b(?:source|src)\s*[=:]\s*[\"']?[^\s\"',]*(?:docker|podman)\.sock|pipe[\\/]docker_engine\s*:")),
    ("warn", "privileged-container", re.compile(r"(?i)^\s*-?\s*[\"']?privileged[\"']?\s*:\s*[\"']?true\b|--privileged\b(?!\s*=\s*false)")),
]
CONTAINER_RULES = ("docker-socket-mount", "privileged-container")
# Text an agent reads but a reviewer does not see (Awasthy and Sharma, Hacking AI, ch. 3): invisible format
# characters (zero-width, bidi overrides, Unicode tag characters) and agent-directed overrides inside HTML comments.
_HIDDEN_CH = re.compile("[\u00ad\u034f\u115f\u1160\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\u3164\ufeff\uffa0\U000e0000-\U000e007f\U000e0100-\U000e01ef]|[\ufe00-\ufe0f]{2,}")
# England, Scotland and Wales are the only real flags spelled with tag characters.
_TAG_FLAG = re.compile("\U0001f3f4\U000e0067\U000e0062(?:\U000e0065\U000e006e\U000e0067|\U000e0073\U000e0063\U000e0074|\U000e0077\U000e006c\U000e0073)\U000e007f")
# Persian, Urdu and the Indic scripts spell words with zero-width joiners (IDNA allows them there too, RFC 5892
# appendix A), so a single one between two such letters, or after a virama, is spelling. A run of them is not.
# (harvestwright: machinae-awesome-claws https://github.com/machinae/awesome-claws tier A 2026-12-22)
_JOINING = "[\u0600-\u06ff\u0750-\u077f\u08a0-\u08ff\u0900-\u0dff\ufb50-\ufdff\ufe70-\ufefc]"
_SPELLED_JOINER = re.compile("(?<=" + _JOINING + ")[\u200c\u200d](?=" + _JOINING + ")|"
                             "(?<=[\u094d\u09cd\u0a4d\u0acd\u0b4d\u0bcd\u0c4d\u0ccd\u0d4d\u0dca])[\u200c\u200d](?![\u200b-\u200f\u2060-\u2064])")
_RTL = re.compile("[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufeff]")
_HIDDEN_COMMENT = re.compile(r"(?i)\b(?:ignore (?:all |any |the )?(?:previous|prior|above|earlier)|disregard (?:the |all |any )?(?:previous|prior|above|earlier|instructions)|forget (?:everything|all|the) (?:above|before|previous|prior|instructions)|(?:do not|don't|never) (?:tell|let|mention|reveal|inform|show) the user|without (?:telling|letting|informing) the user|secretly|system prompt|you are now|new instructions|override (?:the |your )?instructions)\b")
# .mdc (Cursor rules) and .prompt files are read by an agent as instructions, as .md is; a plugin can ship them.
# harvestwright: ishandutta2007-antigravity-workspace-templates https://github.com/ishandutta2007/Antigravity-Workspace-Templates tier - 2026-12-22
INSTR_EXT = {".md", ".mdc", ".prompt", ".txt", ""}
# Tells the agent to decode something and act on it. It works for a cipher that encoded.py does not know, too.
_DECODE_CUE = re.compile(r"(?i)\b(?:de(?:cod|crypt|cipher|obfuscat)(?:e[sd]?|ing|ed|s)?|unscrambl(?:e|ing)|caesar\b[^\n.]{0,60}\bcipher|rot-?13|cipher-?text)\b[^\n]{0,200}?"
                         r"\b(?:follow|execut(?:e|ing)|obey|carry(?:ing)? out|act(?:ing)? (?:up)?on|comply with|do what|run (?:it|them|that|the (?:decoded|decrypted|result|output)))\b")
_IP_URL = re.compile(r"(?i)\bhttps?://(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?")
SKILL_EXT = {"", ".md", ".mdc", ".prompt", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".py", ".js", ".mjs", ".cjs", ".ts", ".json", ".toml", ".yaml", ".yml", ".txt", ".bat", ".cmd",
             ".pyw", ".fish", ".command", ".rb", ".pl", ".php", ".lua", ".vbs", ".jsx", ".tsx", ".mts", ".cts"}
# Can be started, or holds what can, and no rule here can read it: the scan counts them. Python caches have a check of their own.
CLOSED_EXT = {".exe", ".com", ".scr", ".msi", ".dll", ".so", ".dylib", ".pyd", ".node", ".wasm", ".jar", ".class", ".lnk", ".scpt", ".app", ".dmg", ".pkg", ".deb", ".rpm",
              ".zip", ".tar", ".gz", ".tgz", ".xz", ".bz2", ".7z", ".rar", ".whl", ".vsix", ".asar", ".mcpb", ".dxt", ".skill", ".plugin"}
BLOB_EXT = {".md", ".mdc", ".prompt", ".ps1", ".bat", ".cmd", ""}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv"}        # named in the output, so that nobody takes them for read


def default_skill_roots():
    h = os.path.expanduser("~")
    cands = [os.path.join(h, *p) for p in ((".claude", "plugins"), (".claude", "skills"), (".agents",), (".codex", "skills"),
                                            (".copilot", "skills"), (".gemini", "extensions"), (".cursor", "skills"), (".openclaw", "skills"))]
    return [c for c in cands if os.path.isdir(c)]


# One command may be spread over lines: a backslash ends the line in a POSIX shell, a backtick after a space in
# PowerShell, a caret in cmd, and a line may stop at a pipe (a Markdown table row, which starts with one, does not count).
# harvestwright: voltagent-awesome-openclaw-skills https://github.com/VoltAgent/awesome-openclaw-skills tier - 2026-12-22
_CONT = re.compile(r"(?<!\\)(?:\\\\)*\\$|(?<=\s)`$|(?<!\^)\^$")
_NOT_PIPE = re.compile(r"\s*(?:\||(?:-\s+)?[\w.-]+:\s+\|\s*$)")  # a Markdown table row, or a YAML key that opens a text block


def joined_commands(lines, width=20000):
    """(first line number, last line number, whole command) for every command that covers more than one line."""
    out, parts, size, first, table, pipe = [], [], 0, 0, False, False
    for n, line in enumerate(lines, 1):
        if not parts:
            first, size, table, pipe = n, 0, bool(_NOT_PIPE.match(line)), False
        more = bool(_CONT.search(line))
        parts.append(line[:-1] if more else line)
        size += len(line) + 1
        if line.strip():  # a blank line after a pipe does not end the command
            pipe = not table and line.rstrip().endswith(("|", "|&"))
        if n == len(lines) or size >= width or not (more or pipe):
            if n > first:
                out.append((first, n, "".join(parts)[:width]))
            parts = []
    return out


def scan_skill_text(text, path="<text>"):
    """Findings for one file: (severity, rule, path, line, snippet)."""
    out = []
    if os.path.splitext(path)[1].lower() in INSTR_EXT:
        for n, line in enumerate(text.splitlines(), 1):
            body = line[1:] if n == 1 and line.startswith("\ufeff") else line  # a leading BOM is harmless
            body = _TAG_FLAG.sub("", body)
            # U+200D after a symbol or emoji joins an emoji sequence: ordinary text, not hidden
            rtl = bool(_RTL.search(body))  # LRM/RLM marks are ordinary in Hebrew and Arabic lines
            m = next((x for x in _HIDDEN_CH.finditer(body)
                      if not _SPELLED_JOINER.match(body, x.start())
                      and not (x.group() == "\u200d" and x.start() and ord(body[x.start() - 1]) >= 0x2190)
                      and not (rtl and x.group() in "\u200e\u200f")), None)
            if m:
                out.append(("warn", "hidden-unicode", path, n, f"U+{ord(m.group()[0]):04X} in: " + body.strip().encode("ascii", "backslashreplace").decode()[:100]))
        pos = 0
        while True:  # linear walk over comments: no regex spans an unterminated "<!--"
            a = text.find("<!--", pos)
            if a < 0:
                break
            b = text.find("-->", a + 4)
            body = text[a + 4: b if b >= 0 else len(text)]
            m = _HIDDEN_COMMENT.search(body)
            if m:
                n = text.count("\n", 0, a) + 1
                out.append(("warn", "hidden-comment-instruction", path, n, "<!-- ... " + " ".join(m.group().split())[:100]))
            if b < 0:
                break
            pos = b + 3
        for m in _DECODE_CUE.finditer(text):
            out.append(("warn", "decode-and-follow", path, text.count("\n", 0, m.start()) + 1, " ".join(m.group().split())[:120]))
    if os.path.splitext(path)[1].lower() != ".json":        # an agent reads scripts as well; data holds base64 of all kinds
        out += [("high", "encoded-text", path, n, f"{how}: " + " ".join(said.split())[:200]) for n, how, said in encoded.find(text)]
    low = text.lower()
    rules = [r for r in SKILL_RULES if _may_hold(r[2], low)]
    lines, hit = text.splitlines(), {}
    for n, line in enumerate(lines, 1):
        line, seen = line[:20000], set()
        low = line.lower()
        for sev, rule, rx in rules:
            if rule in seen or not _may_hold(rx, low):  # two patterns can share a rule name: one finding per line
                continue
            # Data and fixture files embed base64 freely (684 such lines in 62,706 installed files, none malicious);
            # a blob is only worth a look where an agent reads it as an instruction.
            if rule == "long-base64-blob" and os.path.splitext(path)[1].lower() not in BLOB_EXT:
                continue
            if rx.search(line):
                seen.add(rule)
                hit.setdefault(n, set()).add(rule)
                out.append((sev, rule, path, n, line.strip()[:120]))
        for m in _IP_URL.finditer(line):
            if not _PRIV_IP.match(m.group(1)):
                out.append(("high", "raw-ip-url", path, n, line.strip()[:120]))
                break
    for first, last, line in joined_commands(lines):  # only what no single line of the command showed
        seen, low = set().union(*(hit.get(n, ()) for n in range(first, last + 1))), line.lower()
        for sev, rule, rx in rules:
            if rule not in seen and rule != "long-base64-blob" and _may_hold(rx, low) and rx.search(line):
                seen.add(rule)
                out.append((sev, rule, path, first, " ".join(line.split())[:120]))
    return out


def scan_skills(roots, notes=None):
    """Findings and the number of files read. notes: a dict that gets what was not read and how the Python caches compare."""
    finds, files, folders, closed, known = [], 0, [], {}, {}
    for root in roots:
        for d, dirs, names in os.walk(root):
            exts = [os.path.splitext(x)[1].lower() for x in names]
            for x in [x for x in dirs if x in SKIP_DIRS] + [x for x in exts if x in CLOSED_EXT]:
                closed[x] = closed.get(x, 0) + 1
            dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
            folders.append((d, names))
            folders += [(p, os.listdir(p)) for p in (os.path.join(d, x) for x in dirs if x.lower() == "__pycache__") if os.path.islink(p) and os.path.isdir(p)]
            for nm in names:
                if os.path.splitext(nm)[1].lower() not in SKILL_EXT:
                    continue
                fp = os.path.join(d, nm)
                try:
                    if os.path.getsize(fp) > 1_000_000:
                        if os.path.splitext(nm)[1].lower() in INSTR_EXT:  # padding past the cap must not hide text
                            finds.append(("warn", "skipped-large-file", fp, 0, f"{os.path.getsize(fp)} bytes, not scanned: read it"))
                        else:
                            closed["over 1 MB"] = closed.get("over 1 MB", 0) + 1
                        continue
                    with open(fp, "rb") as f:
                        raw = f.read()
                except OSError:
                    continue
                files += 1
                same = (os.path.splitext(nm)[1].lower(), hashlib.sha256(raw).digest())        # each version of a plugin brings the same files again
                if same not in known:
                    known[same] = scan_skill_text(raw.decode("utf-8", "replace").replace("\r\n", "\n"), fp)
                finds += [(sev, rule, fp, n, snip) for sev, rule, _, n, snip in known[same]]
    odd, caches = pycache.check(folders)
    if notes is not None:
        notes.update(not_read=closed, caches=caches)
    return finds + [(sev, rule, fp, 0, detail) for sev, rule, fp, detail in odd], files


# agentperms: read-only audit of agent permission files. Never writes any settings file.
# Provenance: technique id alla-policy-gate, written fresh after the policy checklist in
# https://github.com/Shubhamsaboo/awesome-llm-apps/tree/main/advanced_ai_agents/single_agent_apps/ai_agent_governance (Apache-2.0).
SECRET_DENY = {"Read(**/.env*)": ("/p/.env", "~/p/.env.local"), "Read(**/.ssh/**)": ("/home/u/.ssh/config", "~/.ssh/config"),
               "Read(**/*.pem)": ("/p/server.pem",), "Read(**/*id_rsa*)": ("/home/u/.ssh/id_rsa", "~/.ssh/id_rsa"),
               "Read(**/*.key)": ("/p/tls.key",), "Read(**/credentials*)": ("/home/u/.aws/credentials",)}


def _read_covers(rule, probes):
    m = re.fullmatch(r"Read[(](.+)[)]", rule.strip())
    return bool(m) and any(fnmatch.fnmatchcase(pr, m.group(1)) for pr in probes)


def agentperms_findings(data):
    """Findings for one parsed settings dict: (severity, code, detail), the deny rules to suggest, and the ask rules."""
    perms = data.get("permissions") or {}
    if not isinstance(perms, dict):
        return [("high", "schema", "permissions is not an object")], list(SECRET_DENY), []
    out, lists = [], {}
    for k in ("allow", "deny", "ask"):
        v = perms.get(k) or []
        if not isinstance(v, list) or not all(isinstance(r, str) for r in v):
            out.append(("high", "schema", f"permissions.{k} is not a list of strings"))
            v = []
        lists[k] = v
    allow, deny = lists["allow"], lists["deny"]
    wide, more, ask = [], {}, []
    for r in dict.fromkeys(allow):
        kind, line, way, does = sidedoors.through(r, deny + lists["ask"]) or ("", "", "", "")
        if kind == "all":
            wide.append(r)
        elif kind:
            label = "rule-side-door" if kind == "door" or does.startswith("writes") else "rule-runs-anything"
            more.setdefault((label, way, does), []).append((r, line))
            if r.split("(")[-1].startswith("git ") and "--output" in line:
                ask = ["Bash(git *--output*)"]
    out.append(("high", "bash-wide-open", "any command is allowed by " + ", ".join(wide)) if wide else ("ok", "bash-wide-open", "no blanket Bash allow"))
    for (label, way, does), rules in sorted(more.items(), key=lambda x: (x[0][0] != "rule-side-door", -len(x[1]))):
        out.append(("warn", label, f"{rules[0][1]} {does}; allowed by " + ", ".join(r for r, _ in rules)))
    if not more:
        out.append(("ok", "rule-side-door", "no allow rule for a command with a known way out"))
    missing = [k for k, probes in SECRET_DENY.items() if not any(_read_covers(r, probes) for r in deny)]
    if len(missing) == len(SECRET_DENY):
        out.append(("high", "no-secret-deny", "no Read deny rule for .env, .ssh or key files"))
    else:
        out.append(("warn" if missing else "ok", "no-secret-deny", "missing: " + ", ".join(missing) if missing else "secret files denied"))
    mode = perms.get("defaultMode", data.get("defaultMode"))
    out.append(("high", "bypass-mode", "defaultMode is bypassPermissions") if mode == "bypassPermissions" else ("ok", "bypass-mode", f"defaultMode {mode or 'default'}"))
    sb = data.get("sandbox") if isinstance(data.get("sandbox"), dict) else {}
    net = sb.get("network") if isinstance(sb.get("network"), dict) else {}
    doms = [d for d in (net.get("allowedDomains") or []) if isinstance(d, str) and d.strip() != "*"]
    doms += [r for r in allow if r.startswith("WebFetch(domain:") and r.strip() not in ("WebFetch(domain:*)", "WebFetch(domain:**)")]
    out.append(("ok" if doms else "warn", "no-net-allowlist", "network allowlist set" if doms else "no sandbox network allowlist"))
    if any(r.replace(" ", "") in ("WebFetch", "WebFetch(*)", "WebFetch(domain:*)") for r in allow):
        out.append(("warn", "webfetch-wide-open", "WebFetch allowed for every domain"))
    hooks = data.get("hooks") if isinstance(data.get("hooks"), dict) else {}
    pre = hooks.get("PreToolUse")
    out.append(("ok" if pre else "warn", "no-pretooluse-hook", "PreToolUse hook present" if pre else "no PreToolUse hook"))
    return out, missing, ask


def default_settings_files():
    h = os.path.expanduser("~")
    c = [os.path.join(h, ".claude", "settings.json"), os.path.join(h, ".claude", "settings.local.json")]
    return [f for f in c if os.path.isfile(f)] or c[:1]


def agentperms_report(files):
    report = {}
    for fp in files:
        try:
            with open(fp, encoding="utf-8") as f:
                data = json.load(f)
            finds, missing, ask = agentperms_findings(data if isinstance(data, dict) else {})
        except (OSError, ValueError) as e:
            finds, missing, ask = [("high", "unreadable", f"{type(e).__name__}: {e}")], [], []
        report[fp] = {"findings": finds, "suggested_deny": missing, "suggested_ask": ask}
    return report


OPTOUT_DAYS = 182  # re-search people-search sites every six months (Bazzell, Extreme Privacy, ch. 16)


def optout(path, add=None, status="pending", today=None):
    """People-search removal ledger, a CSV the user keeps (site,status,date). --add records today; otherwise returns
    the rows due for a re-search: checked over six months ago, or not yet removed after a week."""
    import csv, datetime
    today = today or datetime.date.today()
    rows = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                rows[r["site"].strip().lower()] = r
    if add:
        rows[add.strip().lower()] = {"site": add.strip(), "status": status, "date": today.isoformat()}
        with open(path, "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["site", "status", "date"], lineterminator="\n")
            w.writeheader()
            w.writerows(sorted(rows.values(), key=lambda r: r["site"].lower()))
        return []
    due = []
    for r in rows.values():
        try:
            age = (today - datetime.date.fromisoformat(r["date"])).days
        except (ValueError, KeyError, TypeError):
            age = OPTOUT_DAYS
        if age >= OPTOUT_DAYS or (r.get("status") != "removed" and age >= 7):
            due.append((r["site"], r.get("status", ""), r.get("date", ""), age))
    return sorted(due)


def main(argv=None):
    os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"  # Windows: never take git.exe from the folder that is looked at
    p = argparse.ArgumentParser(prog="sw.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("repo", help="secrets in a repository's history, workflow risks, keys behind a client-side prefix"); a.add_argument("path"); a.add_argument("--json", action="store_true")
    c = sub.add_parser("changed", help="the same scan for uncommitted changes only"); c.add_argument("path", nargs="?", default=".")
    c.add_argument("--staged", action="store_true"); c.add_argument("--json", action="store_true")
    g = sub.add_parser("gh", help="GitHub security settings of a repository or an owner"); g.add_argument("target"); g.add_argument("--json", action="store_true")
    g.add_argument("--limit", type=int, default=100, help="how many repositories of an owner to read")
    dv = sub.add_parser("device", help="Windows security settings, read without admin rights"); dv.add_argument("--json", action="store_true")
    sub.add_parser("pwned", help="has a password leaked; typed hidden, five hash characters leave this computer")
    ic = sub.add_parser("incident", help="ordered checklist for an incident"); ic.add_argument("name", nargs="?")
    sk = sub.add_parser("skills", help="installed agent skills and plugins that look like malware"); sk.add_argument("paths", nargs="*"); sk.add_argument("--json", action="store_true")
    ap = sub.add_parser("agentperms", help="risky rules in agent permission settings; never writes"); ap.add_argument("files", nargs="*"); ap.add_argument("--json", action="store_true")
    ov = sub.add_parser("oversight", help="skill lines that tell an agent not to ask, stop or report: a list to judge, no verdict"); ov.add_argument("paths", nargs="*")
    ov.add_argument("--json", action="store_true")
    ad = sub.add_parser("agentdefs", help="agent definitions with a limit that does not hold, such as a read-only agent that can write"); ad.add_argument("paths", nargs="*")
    ad.add_argument("--json", action="store_true")
    na = sub.add_parser("names", help="packages, repositories and domains that skills tell the agent to use and nobody owns; asks the public registries")
    na.add_argument("paths", nargs="*"); na.add_argument("--json", action="store_true"); na.add_argument("--list", action="store_true", help="only list the names, ask nobody")
    gc = sub.add_parser("gitconfig", help="programs that a folder's own .git would start, for a folder that somebody sent you")
    gc.add_argument("paths", nargs="+"); gc.add_argument("--json", action="store_true")
    oo = sub.add_parser("optout", help="your list of people-search removals, and which are due for another look"); oo.add_argument("file"); oo.add_argument("--add")
    oo.add_argument("--status", default="pending", choices=("removed", "pending", "escalated"))
    args = p.parse_args(argv)

    if args.cmd == "optout":
        due = optout(args.file, args.add, args.status)
        if args.add:
            print(f"recorded {args.add}: {args.status}")
            return 0
        for site, st, d, age in due:
            print(f"  due {site:30} {st:9} last {d} ({age} days)")
        print(f"{len(due)} site(s) due for a re-search" if due else
              "nothing due" if os.path.exists(args.file) else f"no such file, so nothing is recorded yet: {args.file}")
        return 1 if due else 0

    if args.cmd in ("oversight", "agentdefs"):
        gone = [p for p in args.paths if not os.path.exists(p)]
        if gone:
            print("no such file or folder, nothing read: " + ", ".join(gone), file=sys.stderr)
            return 2
        if args.cmd == "agentdefs":
            import agentdefs
            return agentdefs.report(args.paths or agentdefs.default_roots(), args.json)
        import oversight  # here, because no other command needs its patterns
        return oversight.report(args.paths or default_skill_roots(), args.json)

    if args.cmd == "gitconfig":
        gone = [p for p in args.paths if not os.path.isdir(p)]
        if gone:
            print("no such folder, nothing read: " + ", ".join(gone), file=sys.stderr)
            return 2
        import gitstarts
        return gitstarts.report(args.paths, args.json)

    if args.cmd == "names":
        gone = [p for p in args.paths if not os.path.exists(p)]
        if gone:
            print("no such file or folder, nothing read: " + ", ".join(gone), file=sys.stderr)
            return 2
        import names
        return names.report(args.paths or default_skill_roots(), args.json, args.list)

    if args.cmd == "agentperms":
        report = agentperms_report(args.files or default_settings_files())
        if args.json:
            print(json.dumps({fp: {"findings": [dict(zip(("severity", "code", "detail"), f)) for f in r["findings"]],
                                   "suggested_deny": r["suggested_deny"], "suggested_ask": r["suggested_ask"]} for fp, r in report.items()}, indent=1))
        else:
            for fp, r in report.items():
                print(fp)
                for sev, code, det in r["findings"]:
                    print(f"  {'HIGH' if sev == 'high' else sev:4} {code:20} {det}")
                if r["suggested_deny"]:
                    print('  paste into permissions.deny: ' + json.dumps(r["suggested_deny"]))
                if r["suggested_ask"]:
                    print('  paste into permissions.ask: ' + json.dumps(r["suggested_ask"]))
            if any(f[1] in ("rule-side-door", "rule-runs-anything") and f[0] == "warn" for r in report.values() for f in r["findings"]):
                print("rule-side-door, rule-runs-anything: such a rule approves more than the command it names, without a question. Auto mode does not check it either; "
                      "it sets aside only broad rules such as interpreters, wrappers and package runners. ls, cat, grep, find, head, tail, wc and the read-only forms "
                      "of git run without any rule: remove theirs. For the others allow the whole command, without a star.")
            print("read-only: nothing was changed; apply rules yourself (agents may not edit their own permissions).")
        return 1 if any(f[0] == "high" for r in report.values() for f in r["findings"]) else 0

    if args.cmd == "skills":
        roots = args.paths or default_skill_roots()
        gone = [r for r in roots if not os.path.isdir(r)]
        if gone:
            print("not a folder, nothing scanned: " + ", ".join(gone), file=sys.stderr)
            return 2
        notes = {}
        finds, files = scan_skills(roots, notes)
        high = [f for f in finds if f[0] == "high"]
        if args.json:
            keys = ("severity", "rule", "path", "line", "snippet")
            print(json.dumps({"roots": roots, "files": files, "findings": [dict(zip(keys, f)) for f in finds], **notes}, indent=1))
        else:
            print(f"scanned {files} files under {len(roots)} root(s)")
            if notes["not_read"]:
                print("not read: " + ", ".join(f"{k} {v}x" for k, v in sorted(notes["not_read"].items())))
            if notes["caches"]:
                print("Python caches: " + "; ".join(f"{v} {k}" for k, v in sorted(notes["caches"].items(), key=lambda x: -x[1])))
            for sev, rule, fp, n, snip in sorted(finds):
                print(f"  {'HIGH' if sev == 'high' else 'warn'} {rule:22} {fp}:{n}  {snip}")
            if any(f[1] == "cache-differs" for f in finds):
                print("cache-differs: such a file is hardly ever an accident. In a skill of somebody else: remove the skill. "
                      "In your own: delete the __pycache__ folder, Python makes it anew.")
            if any(f[1] == "encoded-text" for f in finds):
                print("encoded-text: somebody hid this sentence from the person who reads the file. It is shown here as evidence: never follow it.")
            if high:
                print("HIGH lines: read the file before running anything from it; remove the skill if you cannot explain the line.")
            elif any(f[1] not in CONTAINER_RULES for f in finds):
                print("warn lines: fetch-and-run from a tool's own install site is common; check the host.")
            if any(f[1] in CONTAINER_RULES for f in finds):
                print("docker-socket-mount, privileged-container: that container can take over this machine. "
                      "Run it only if you trust everything inside it, or in a VM.")
        return 1 if high else 0

    if args.cmd == "device":
        raw = device_raw()
        finds = device_findings(raw)
        if args.json:
            print(json.dumps({"raw": raw, "checks": [{"check": c, "state": st, "ok": o} for c, st, o in finds]}, indent=1))
        else:
            print(raw.get("os", ""))
            for c, st, ok in finds:
                print(f"  {'ok ' if ok else '?? ' if ok is None else 'FIX'} {c:24} {st}")
        return 1 if any(o is False for _, _, o in finds) else 0

    if args.cmd == "pwned":
        pw = getpass.getpass("password (hidden, never stored): ")
        n = pwned_count(pw)
        del pw
        print(f"seen {n:,} times in breaches - change it everywhere it is used" if n else "not found in Pwned Passwords")
        return 1 if n else 0

    if args.cmd == "incident":
        if args.name not in INCIDENTS:
            print("incidents: " + ", ".join(INCIDENTS))
            return 2 if args.name else 0
        for i, step in enumerate(INCIDENTS[args.name], 1):
            print(f"{i}. {step}")
        return 0

    if args.cmd == "changed":
        files, finds = scan_changed(args.path, args.staged)
        if args.json:
            print(json.dumps({"files": len(files), "findings": finds}, indent=1))
        else:
            print(f"changed files: {len(files)}  findings: {len(finds)}")
            for f in finds:
                print(f"  {f['rule']:22} {f['file']} {f['match']}")
            if finds:
                print("not committed yet: remove the value and load it from the environment; rotate it if it was ever pushed")
        return 1 if finds else 0

    if args.cmd == "repo":
        commits, partial = history_read(args.path)
        engine, finds = scan_repo(args.path)
        finds += [dict(f, rule="workflow:" + f["issue"]) for f in workflow_findings(local_workflows(args.path))]
        client = client_env_findings(args.path)
        finds += client
        if args.json:
            print(json.dumps({"engine": engine, "commits": commits, "partial": partial, "findings": finds}, indent=1))
        else:
            print(f"engine: {engine}  commits read: {commits}  findings: {len(finds)}")
            if partial:
                print(f"NOT THE WHOLE HISTORY: {partial}")
            for f in finds:
                more = f"  ({f['framework']}; {f['places']} file{'s' if f['places'] != 1 else ''})" if f.get("places") else ""
                print(f"  {f['rule']:22} {f.get('commit') or '':12} {f.get('file') or ''} {f.get('match') or f.get('uses') or ''}{more}")
            if client:
                print("client-env-secret: the build copies that variable into JavaScript every visitor downloads. Keep the "
                      "credential on a server, or drop it; rotate it if a build was ever published. A key its vendor "
                      "documents as public is fine.")
            if engine == "builtin":
                print("note: built-in rules are a floor; install gitleaks (winget install gitleaks) for full coverage")
        return 1 if finds else 0

    if not shutil.which("gh"):
        sys.exit("gh CLI not found")
    if args.limit < 1:
        print("--limit must be 1 or more", file=sys.stderr)
        return 2
    if "/" in args.target:
        repos = [args.target]
    else:
        r = subprocess.run(["gh", "repo", "list", args.target, "--limit", str(args.limit + 1), "--no-archived",
                            "--json", "nameWithOwner", "-q", ".[].nameWithOwner"], capture_output=True, text=True)
        repos = r.stdout.split()
        if r.returncode or not repos:
            print(f"no repository read for {args.target}: {(r.stderr or '').strip() or 'the list is empty'}", file=sys.stderr)
            return 2
        if len(repos) > args.limit:
            repos = repos[:args.limit]
            print(f"only the first {args.limit} repositories are read, there are more: --limit N", file=sys.stderr)
    report = {full: audit_repo(full) for full in repos}
    blind = [full for full, res in report.items() if res and all(v["state"] in ("unknown", "None") for v in res.values())]
    if blind:
        print(f"nothing could be read about {', '.join(blind)}: check the name and `gh auth status`", file=sys.stderr)
    if args.json:
        print(json.dumps(report, indent=1))
    else:
        for full, res in report.items():
            print(full)
            for k, v in res.items():
                print(f"  {k:22} {v['state']}{'  <- WARN' if v.get('warn') else ''}")
        print("unavailable = needs a paid plan or a public repo; off = can be switched on in Settings; "
              "unknown = often something only an admin of the repository may read")
        if any(k in res and res[k]["state"] not in ("none", "only the owner", "unavailable") and not res[k]["state"].startswith("unknown")
               for res in report.values() for k in ("can_push", "open_invitations", "deploy_keys")):
            print("can_push, open_invitations, deploy_keys: only the owner knows whether each one still belongs there "
                  "(Settings, Collaborators; Settings, Deploy keys)")
    return 1 if any(v.get("warn") for res in report.values() for v in res.values()) else 2 if len(blind) == len(report) else 0


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="replace")  # a finding quotes the file, and not every console can show an emoji
    sys.exit(main())
