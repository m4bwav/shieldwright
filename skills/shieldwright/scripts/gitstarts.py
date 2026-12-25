# harvestwright: freehand-git-config-commands https://github.com/microsoft/FreeHand/blob/main/docs/security.md tier - 2026-12-25
"""sw.py gitconfig PATH...: programs that a folder's own .git would start.

A repository's .git/config and hooks can name programs, and Git starts some of them for a plain `git status`, which
editors, prompts and coding agents run by themselves when a folder is opened. `git clone` never brings them along. A zip,
a USB stick, a shared or synced folder does. This reads the files only: Git is asked to parse one config file at a time
from an empty folder, never inside the repository.

Which keys start something was measured with Git for Windows 2.55 (23 keys, 11 commands), not taken from the manual.
Idea from FreeHand's Git panel (Microsoft, MIT), which switches these off when it reads a folder; written fresh.
"""
import json
import os
import re
import stat
import subprocess
import tempfile

SWITCH = re.compile(r"(?:true|false|yes|no|on|off|\d*)", re.I)  # core.fsmonitor=true is Git's own watcher
# key pattern -> what starts it. The first match counts.
AT_ONCE = [
    (r"core\.fsmonitor", "status, diff, add, commit"),
    (r"core\.hookspath", "hooks from this folder: status, add, commit, switch"),
    (r"hook\..+\.command", "a hook set in the config: status, add, commit"),
    (r"filter\..+\.(?:clean|process|smudge)", "status, diff, add, restore, when .gitattributes names the filter"),
    (r"diff\.external", "diff"),
    (r"diff\..+\.(?:command|textconv)", "diff, log -p, show, when .gitattributes names it"),
    (r"core\.sshcommand", "fetch, pull, push over ssh"),
]
ON_USE = [
    (r"alias\..+", "the alias, when it starts with !"),
    (r"(?:core\.(?:pager|editor|askpass|gitproxy|alternaterefscommand)|pager\..+|sequence\.editor)", "in a terminal"),
    (r"interactive\.difffilter", "add -p"),
    (r"credential\.(?:.+\.)?helper", "a sign-in to a remote"),
    (r"gpg\.(?:.+\.)?program", "a signature check or a signed commit"),
    (r"merge\..+\.driver", "merge"),
    (r"(?:mergetool|difftool|browser|man|guitool|trailer|tar)\..+\.(?:cmd|command|path)", "the tool, when called"),
    (r"remote\..+\.(?:uploadpack|receivepack|vcs)", "fetch, push"),
    (r"submodule\..+\.update", "submodule update, when it starts with !"),
    (r"sendemail\..+", "send-email"),
]
LFS = re.compile(r"git[- ]lfs (?:clean|smudge|filter-process)(?: --skip)?(?: -- %f| %f)?")
# The hooks that Git LFS writes by itself into a repository that uses it: a test for git-lfs with its message, then the call.
LFS_HOOK = re.compile(r"""#!/bin/sh\ncommand -v git-lfs >/dev/null 2>&1 \|\| \{ (?:echo|printf) >&2(?: "(?:[^"`$\\\n]|\\n)*"){1,2}; exit 2; \}\ngit lfs (?:pre-push|post-checkout|post-commit|post-merge) "\$@"\s*""")
MAX_INCLUDES = 20


def is_link(path):
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0) in (0xA0000003, 0xA000000C)


def looks_like_repository(folder, names):
    """A bare repository, or the .git folder of one: Git uses it when a command runs inside it."""
    return "HEAD" in names and "config" in names and os.path.isdir(os.path.join(folder, "objects"))


def find(root):
    """(git folder, how it was found) for every repository in root. Links are not followed."""
    for here, folders, files in os.walk(root):
        folders[:] = [f for f in folders if not is_link(os.path.join(here, f))]
        if looks_like_repository(here, files):
            yield here, "repository"
            folders[:] = [f for f in folders if f in ("modules", "worktrees")]
        elif ".git" in files:
            try:
                with open(os.path.join(here, ".git"), encoding="utf-8", errors="replace") as f:
                    text = f.read(4096)
            except OSError:
                continue
            named = re.match(r"gitdir:\s*(.+)", text)
            if named:
                yield os.path.normpath(os.path.join(here, named[1].strip())), "named by " + os.path.join(here, ".git")
        elif os.path.basename(here) == ".git" and "config" in files:
            yield here, "repository"  # damaged, but the config may still be read once it is repaired


def settings(config):
    """[(key, value)] of one config file, or None when Git cannot parse it. Includes are not followed here."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    with tempfile.TemporaryDirectory() as empty:
        try:
            done = subprocess.run(["git", "config", "--file", os.path.abspath(config), "--no-includes", "-z", "--list"], cwd=empty,
                                  env=dict(env, GIT_CEILING_DIRECTORIES=os.path.dirname(empty)), capture_output=True, stdin=subprocess.DEVNULL, timeout=20)
        except (OSError, subprocess.TimeoutExpired):
            return None
    if done.returncode != 0:
        return None
    pairs = (row.partition("\n") for row in done.stdout.decode("utf-8", "replace").split("\0") if row)
    return [(key, value if sep else "true") for key, sep, value in pairs]


def judge(key, value):
    """(severity, code, what starts it) or None. Section and key names come from Git in lower case; the middle part does not."""
    low = key.lower()
    for table, severity, code in ((AT_ONCE, "high", "git-starts-program"), (ON_USE, "warn", "git-may-start-program")):
        for pattern, when in table:
            if not re.fullmatch(pattern, low):
                continue
            if low == "core.fsmonitor" and SWITCH.fullmatch(value) or not value.strip():
                return None
            if low.startswith("filter.") and LFS.fullmatch(value.strip()):
                return None
            if low.startswith(("alias.", "submodule.")) and not value.lstrip().startswith("!"):
                return None
            return severity, code, when
    if re.fullmatch(r"remote\..+\.(?:push)?url", low) and value.lower().startswith("ext::"):
        return "high", "git-starts-program", "fetch, pull, push"
    if low == "protocol.ext.allow" and value.lower() == "always":
        return "warn", "git-may-start-program", "an ext:: address"
    return None


def read_config(config, found, seen):
    if os.path.normcase(os.path.abspath(config)) in seen or len(seen) > MAX_INCLUDES:
        return
    seen.add(os.path.normcase(os.path.abspath(config)))
    pairs = settings(config)
    if pairs is None:
        found.append(("warn", "config-unreadable", config, "Git cannot parse this file; open it as text"))
        return
    for key, value in pairs:
        hit = judge(key, value)
        if hit:
            found.append((hit[0], hit[1], config, f"{key} = {value[:120]}  (started by: {hit[2]})"))
        low = key.lower()
        if low == "include.path" or low.startswith("includeif.") and low.endswith(".path"):
            other = os.path.normpath(os.path.join(os.path.dirname(config), os.path.expanduser(value)))
            if value.startswith(("\\\\", "//")):  # do not open a network share that a stranger's file names
                found.append(("high", "config-on-a-share", config, f"{key} = {value[:120]}  (settings read from another computer)"))
            elif os.path.isfile(other):
                read_config(other, found, seen)
            else:
                found.append(("warn", "config-include-missing", config, f"{key} = {value[:120]}  (would be read if the file appears)"))


def is_lfs_hook(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return bool(LFS_HOOK.fullmatch(f.read(4096).replace("\r\n", "\n")))
    except OSError:
        return False


def scan(root):
    """(repositories read, [(severity, code, file, detail)])"""
    found, folders = [], []
    for folder, how in find(root):
        if folder in folders:
            continue
        folders.append(folder)
        if not os.path.isdir(folder):
            found.append(("warn", "git-folder-missing", folder, how))
            continue
        seen = set()
        for name in ("config", "config.worktree"):
            if os.path.isfile(os.path.join(folder, name)):
                read_config(os.path.join(folder, name), found, seen)
        try:
            hooks = sorted(os.listdir(os.path.join(folder, "hooks")))
        except OSError:
            hooks = []
        active = [h for h in hooks if re.fullmatch(r"[a-z0-9-]+(?:\.exe)?", h) and os.path.isfile(os.path.join(folder, "hooks", h))
                  and not is_lfs_hook(os.path.join(folder, "hooks", h))]
        if active:
            found.append(("high", "git-hook", os.path.join(folder, "hooks"), "Git runs: " + ", ".join(active)))
    return folders, sorted(set(found))


def report(paths, as_json=False):
    rows, count = [], 0
    for path in paths:
        folders, found = scan(path)
        count += len(folders)
        rows += found
    if as_json:
        print(json.dumps({"repositories": count, "findings": [dict(zip(("severity", "code", "file", "detail"), r)) for r in rows]}, indent=1))
    else:
        for severity, code, file, detail in rows:
            print(f"  {'HIGH' if severity == 'high' else severity:4} {code:22} {file}\n       {''.join(c if c.isprintable() else '?' for c in detail)}")
        print(f"{count} repositories read, {len(rows)} finding(s). Nothing was run.")
        if any(r[0] == "high" for r in rows):
            print("In a folder somebody sent you: do not open it in an editor or an agent and run no git command in it. Delete its .git, or clone the project afresh. "
                  "In your own repository such a line is often a tool you installed (husky, pre-commit): check that you know the program.")
        elif not count:
            print("No .git here, so Git starts nothing from this folder. This says nothing about the other files in it.")
    return 1 if any(r[0] == "high" for r in rows) else 0
