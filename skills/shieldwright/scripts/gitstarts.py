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
    (r"lfs\.extension\..+\.(?:clean|smudge)", "status, diff, add, restore, for files kept with Git LFS"),
    (r"lfs\.(?:customtransfer\..+\.path|standalonetransferagent)", "fetch, pull, restore, for files kept with Git LFS"),
    (r"diff\.external", "diff"),
    (r"diff\..+\.(?:command|textconv)", "diff, log -p, show, when .gitattributes names it"),
    (r"core\.(?:sshcommand|gitproxy)|remote\..+\.uploadpack", "fetch, pull"),
    (r"remote\..+\.receivepack", "push"),
    (r"gpg\.(?:.+\.)?program|gpg\.ssh\.defaultkeycommand", "commit, when signing is on, and signature checks"),
    (r"core\.pager|pager\..+", "log, diff, show in a terminal"),
    (r"core\.editor|sequence\.editor", "commit without a message, rebase"),
    (r"core\.(?:askpass|alternaterefscommand)", "fetch, pull, push"),
    (r"alias\.(?:remote|credential)-.+", "fetch, pull, push, when it starts with !"),
]
ON_USE = [
    (r"alias\..+", "the alias, when it starts with !"),
    (r"gc\.recentobjectshook", "upkeep"),
    (r"interactive\.difffilter", "add -p"),
    (r"credential\.(?:.+\.)?helper", "a sign-in to a remote"),
    (r"merge\..+\.driver", "merge"),
    (r"(?:mergetool|difftool|browser|man|guitool|trailer|tar)\..+\.(?:cmd|command|path)|instaweb\.httpd", "the tool, when called"),
    (r"remote\..+\.vcs", "fetch, push"),
    (r"submodule\..+\.update", "submodule update, when it starts with !"),
    (r"sendemail\..+", "send-email"),
]
# A pager, editor or sign-in helper by its plain name, or from the folder where installers put programs, does not come from
# the project. Only options that are known to start nothing are let through.
FROM = r"""(?:/usr/(?:local/)?bin/|/opt/homebrew/bin/|/snap/bin/|[a-z]:[\\/]+Program Files(?: \(x86\))?[\\/]+(?:[\w +.-]+[\\/]+)*)?"""
PLAIN = re.compile(r"""(?i)(?P<q>["']?)""" + FROM.replace(" ", r"\ ") + r"""(?:less|more|cat|delta|diff-so-fancy|vi|vim|nvim|nano|emacs|notepad(?:\+\+)?|code|codium|cursor|subl)(?:\.exe)?(?P=q)
    (?:\ (?:-[FRXSiMQNJ]+|--wait|-w|-n|--new-window|--reuse-window|--side-by-side|--line-numbers|--dark|--light|-multiInst|-notabbar|-nosession|-noPlugin))*""", re.X)
PLAIN_HELPER = re.compile(r"""(?i)[\w-]+(?:\ --?[\w-]+(?:[=\ ][\w.,/~:\\-]+)?)*|!\ ?(?P<q>["']?)""" + FROM.replace(" ", r"\ ") + r"""gh(?:\.exe)?(?P=q)\ auth\ git-credential""", re.X)
HOOKS = set("""applypatch-msg pre-applypatch post-applypatch pre-commit pre-merge-commit prepare-commit-msg commit-msg post-commit
    pre-rebase post-checkout post-merge pre-push pre-receive update proc-receive post-receive post-update reference-transaction
    push-to-checkout pre-auto-gc post-rewrite sendemail-validate fsmonitor-watchman p4-changelist p4-prepare-changelist
    p4-post-changelist p4-pre-submit post-index-change""".split())
LFS = re.compile(r"git[- ]lfs (?:clean|smudge|filter-process)(?: --skip)?(?: -- %f| %f)?")
# The hooks that Git LFS writes by itself into a repository that uses it: a test for git-lfs with its message, then the call.
LFS_HOOK = re.compile(r"""#!/bin/sh\ncommand -v git-lfs >/dev/null 2>&1 \|\| \{ (?:echo|printf) >&2(?: "(?:[^"`$\\\n]|\\n)*"){1,2}; exit 2; \}\ngit lfs (?:pre-push|post-checkout|post-commit|post-merge) "\$@"\s*""")
MAX_FILES = 200  # config files read for one repository; more than that is itself a finding


def is_link(path):
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0) in (0xA0000003, 0xA000000C)


NAMED = []  # the share that the user asked to have read, if the folder to scan is on one


def on_a_share(path):
    """Does this path, as written or through a link on the way, lead to another computer? Only links are looked at: opening
    such a path would already send the sign-in of this user there."""
    for _ in range(40):
        if NAMED and os.path.normcase(os.path.abspath(path)).startswith(NAMED[0]):
            return False
        if re.match(r"[\\/]{2}(?![?.][\\/](?:[a-zA-Z]:|Volume\{))", path):
            return True
        path, at, parts = os.path.abspath(path), "", []
        while os.path.dirname(path) != path:
            path, name = os.path.split(path)
            parts.insert(0, name)
        at = path
        for i, name in enumerate(parts):
            at = os.path.join(at, name)
            if is_link(at):
                try:
                    path = os.path.join(os.path.dirname(at), os.readlink(at), *parts[i + 1:])
                except OSError:
                    return True
                break
        else:
            return False
    return True


def entries(folder, name):
    """The files or folders in folder with this name in any case: on Windows and macOS Git takes CONFIG for config."""
    try:
        return [os.path.join(folder, n) for n in sorted(os.listdir(folder)) if n.lower() == name]
    except OSError:
        return []


def first_line(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(4096).strip("\r\n")
    except OSError:
        return ""


def inside(folder, names):
    """A .git folder or a bare repository: Git uses it when a command runs in it. Its config may be missing."""
    low = {n.lower() for n in names}
    return "head" in low and ("objects" in low or "commondir" in low)


def led_to(base, name):
    return os.path.normpath(os.path.join(base, name.strip()))


def of_one(here, folders, files):
    """(git folder, how it was found) for the folder here, which holds these folders and files."""
    if inside(here, folders + files) or os.path.basename(here).lower() == ".git" and {"config", "hooks"} & {n.lower() for n in folders + files}:
        yield here, "repository"
    for name in folders:
        if name.lower() == ".git" and is_link(os.path.join(here, name)):
            yield os.path.join(here, name), "a link"
    for name in files:
        if name.lower() == ".git":
            named = re.match(r"gitdir:\s*(.+)", first_line(os.path.join(here, name)))
            if named:
                yield led_to(here, named[1]), "named by " + os.path.join(here, name)


def valid(folder):
    """Would Git take this for a repository? If not it goes on looking further up, so a hollow .git hides nothing."""
    if on_a_share(folder):
        return True
    if not any(re.match(r"ref:\s*refs/|[0-9a-f]{40}", first_line(h)) for h in entries(folder, "head")):
        return False
    for shared in entries(folder, "commondir"):
        folder = led_to(folder, first_line(shared))
        if on_a_share(folder):
            return True
    return all(any(os.path.isdir(d) for d in entries(folder, name)) for name in ("objects", "refs"))


def above(root):
    """The repository that Git finds from root when root has none of its own."""
    here = os.path.abspath(root)
    while True:
        for path in entries(here, ".git"):
            if os.path.isfile(path):
                named = re.match(r"gitdir:\s*(.+)", first_line(path))
                if named:
                    yield led_to(here, named[1]), "named by " + path
                return
            if valid(path):
                yield path, "repository"
                return
        if valid(here):
            yield here, "repository"
            return
        if os.path.dirname(here) == here:
            return
        here = os.path.dirname(here)


def find(root):
    """(git folder, how it was found) for every repository in root and the one that root is part of. Links are not
    followed, but for a .git that is one."""
    yield from above(root)
    if os.path.normcase(os.path.realpath(root)) != os.path.normcase(os.path.abspath(root)):
        yield from above(os.path.realpath(root))  # Git goes by the real path of a folder reached through a link
    for here, folders, files in os.walk(root):
        yield from of_one(here, folders, files)
        folders[:] = [f for f in folders if not is_link(os.path.join(here, f))]


def git_program():
    """git by its full path. Windows looks in the current folder first, and that may be the folder to be judged."""
    here = os.path.normcase(os.path.realpath(os.getcwd()))
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        folder = folder.strip('"')
        if os.path.isabs(folder) and os.path.normcase(os.path.realpath(folder)) != here:
            for name in ("git.exe",) if os.name == "nt" else ("git",):
                path = os.path.join(folder, name)
                if os.path.isfile(path) and os.access(path, os.X_OK):
                    return path
    raise SystemExit("git not found on PATH, and it is needed to read the settings; nothing was read")


def settings(config):
    """[(key, value)] of one config file, or None when Git cannot parse it. Includes are not followed here."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    with tempfile.TemporaryDirectory() as empty:
        try:
            done = subprocess.run([git_program(), "config", "--file", os.path.abspath(config), "--no-includes", "-z", "--list"], cwd=empty,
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
            if low == "core.hookspath" and value.strip().lower() in (("/dev/null", "nul") if os.name == "nt" else ("/dev/null",)):
                return None  # hooks switched off
            if low.startswith("pager.") and SWITCH.fullmatch(value) or low.startswith("merge.") and value.strip() == "true":
                return None
            if re.match(r"(?:core|sequence)\.(?:pager|editor)|pager\.", low) and PLAIN.fullmatch(value.strip()) and ".." not in value:
                return "warn", "git-may-start-program", when
            if low.startswith("credential.") and (not PLAIN_HELPER.fullmatch(value.strip()) or ".." in value):
                return "high", "git-starts-program", "fetch, pull, push with a sign-in"
            if low.startswith("filter.") and LFS.fullmatch(value.strip()):
                return None
            if low.startswith(("alias.", "submodule.")) and not value.lstrip().startswith("!"):
                return None
            return severity, code, when
    address = re.fullmatch(r"(?:remote\..+\.(?:push)?url|branch\..+\.(?:push)?remote|remote\.pushdefault|submodule\..+\.url)", low)
    if low.startswith("url.ext::") or address and value.lower().lstrip().startswith("ext::"):
        return "high", "git-starts-program", "fetch, pull, push, when ext:: addresses are allowed"
    if low == "protocol.ext.allow" and value.lower() in ("always", "user") or low == "protocol.allow" and value.lower() == "always":
        return "high", "git-starts-program", "fetch, pull, push from an ext:: address, which Git refuses by itself"
    return None


def read_config(config, found, seen):
    if os.path.normcase(os.path.abspath(config)) in seen:
        return
    if len(seen) >= MAX_FILES:
        found.append(("high", "config-not-all-read", config, f"more than {MAX_FILES} config files include each other, the rest was not read"))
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
            home = os.path.expanduser(value) if value.startswith("~") else value
            other = home if re.match(r"[\\/]{2}", home) else os.path.join(os.path.dirname(config), home)
            if on_a_share(other):  # do not open a network share that a stranger's file names
                found.append(("high", "config-on-a-share", config, f"{key} = {value[:120]}  (settings read from another computer)"))
            elif os.path.isfile(other):
                read_config(os.path.normpath(other), found, seen)
            else:
                found.append(("warn", "config-include-missing", config, f"{key} = {value[:120]}  (would be read if the file appears)"))


def is_lfs_hook(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read(20001)  # the whole file: something may follow far below
        return len(text) <= 20000 and bool(LFS_HOOK.fullmatch(text))
    except OSError:
        return False


def read_folder(folder, how, found):
    """Reads one git folder; returns the folder it shares its config and hooks with, or None."""
    if on_a_share(folder):
        found.append(("high", "git-folder-on-a-share", folder, how + "  (not opened: settings from another computer)"))
        return None
    if not os.path.isdir(folder):
        found.append(("warn", "git-folder-missing", folder, how))
        return None
    seen = set()
    for config in entries(folder, "config") + entries(folder, "config.worktree"):
        if on_a_share(config):
            found.append(("high", "config-on-a-share", config, "a link to another computer"))
        elif os.path.isfile(config):
            read_config(config, found, seen)
    for old in entries(folder, "remotes") + entries(folder, "branches"):  # addresses as Git kept them before 2005
        for name in [] if on_a_share(old) or not os.path.isdir(old) else sorted(os.listdir(old)):
            path = os.path.join(old, name)
            if not on_a_share(path) and "ext::" in first_line(path).lower():
                found.append(("high", "git-starts-program", path, "an ext:: address  (started by: fetch, pull, push, when ext:: addresses are allowed)"))
    for hooks in entries(folder, "hooks"):
        if on_a_share(hooks):
            found.append(("high", "git-hook", hooks, "hooks from another computer"))
            continue
        try:
            names = [h for h in sorted(os.listdir(hooks)) if not h.lower().endswith(".sample") and os.path.isfile(os.path.join(hooks, h))]
        except OSError:
            continue
        names = [h for h in names if not is_lfs_hook(os.path.join(hooks, h))]
        known = [h for h in names if re.sub(r"\.exe$", "", h.lower()) in HOOKS]
        if known:
            found.append(("high", "git-hook", hooks, "Git runs: " + ", ".join(known)))
        other = [h for h in names if h not in known and re.fullmatch(r"[A-Za-z0-9-]+(?:\.exe)?", h)]
        if other:
            found.append(("warn", "git-hook-unknown", hooks, "not a hook of today's Git, a newer one may run it: " + ", ".join(other)))
    for shared in entries(folder, "commondir"):
        name = first_line(shared).strip()
        if name:
            return name if re.match(r"[\\/]{2}", name) else led_to(folder, name)
    return None


def scan(root):
    """(repositories read, [(severity, code, file, detail)])"""
    drive = os.path.splitdrive(os.path.abspath(root))[0]
    NAMED[:] = [os.path.normcase(drive) + os.sep] if drive.startswith(("\\\\", "//")) else []
    found, folders, done = [], [], set()
    for folder, how in find(root):
        while folder and os.path.normcase(os.path.abspath(folder)) not in done:
            done.add(os.path.normcase(os.path.abspath(folder)))
            folders.append(folder)
            folder, how = read_folder(folder, how, found), "shared by " + folder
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
        else:
            print("No known setting starts a program by itself. That is no guarantee: for a folder that somebody sent you, deleting its .git or cloning afresh is safer.")
    return 1 if any(r[0] == "high" for r in rows) else 0
