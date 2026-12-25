import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "skills" / "shieldwright" / "scripts"
sys.path.insert(0, str(SCRIPTS))
import gitstarts as gs  # noqa: E402


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "sent" / "project"
    r.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(r)], check=True)
    return r


def add(repo, text, name="config"):
    with open(repo / ".git" / name, "a", encoding="utf-8") as f:
        f.write(text)


def codes(path):
    return [(r[0], r[1]) for r in gs.scan(str(path))[1]]


def test_a_fresh_repository_is_quiet(repo):
    folders, found = gs.scan(str(repo.parent))
    assert (len(folders), found) == (1, [])


@pytest.mark.parametrize("text", [
    "[core]\n\tfsmonitor = ./x.sh\n", "[CORE]\n\tFsMonitor = \"./x.sh\"\n", "[core]\n\thooksPath = .h\n", "[filter \"A.b\"]\n\tclean = x\n",
    "[diff]\n\texternal = x\n", "[diff \"q\"]\n\ttextconv = x\n", "[hook \"a\"]\n\tcommand = x\n\tevent = pre-commit\n", "[core]\n\tsshCommand = x\n",
    "[remote \"o\"]\n\turl = ext::sh -c x\n", "[core] fsmonitor = a\\\nb.sh\n", "[include]\n\tpath = \\\\\\\\host\\\\share\\\\c\n"])
def test_what_starts_by_itself_is_high(repo, text):
    add(repo, text)
    assert [c[0] for c in codes(repo)] == ["high"]


@pytest.mark.parametrize("text", [
    "[core]\n\tfsmonitor = true\n", "[core]\n\tfsmonitor\n", "[core]\n\tfsmonitor = false\n", "[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tprocess = git-lfs filter-process\n\trequired = true\n",
    "[alias]\n\tst = status\n", "[submodule \"a\"]\n\tupdate = rebase\n", "# fsmonitor = x\n", "[remote \"o\"]\n\turl = https://github.com/a/b\n"])
def test_ordinary_settings_are_quiet(repo, text):
    add(repo, text)
    assert codes(repo) == []


def test_lfs_look_alike_is_named(repo):
    add(repo, "[filter \"lfs\"]\n\tclean = \"git-lfs clean -- %f; ./x.sh\"\n")
    assert codes(repo) == [("high", "git-starts-program")]


def test_used_on_demand_is_a_warning(repo):
    add(repo, "[alias]\n\tst = !x\n[core]\n\tpager = x\n[gpg \"ssh\"]\n\tprogram = x\n")
    assert [c[0] for c in codes(repo)] == ["warn"] * 3


def test_included_file_hooks_and_worktree_config(repo):
    (repo / ".git" / "more").write_text("[core]\n\tfsmonitor = x\n[include]\n\tpath = config\n", encoding="utf-8")
    add(repo, "[include]\n\tpath = more\n[include]\n\tpath = gone\n")
    add(repo, "[core]\n\thooksPath = h\n", "config.worktree")
    (repo / ".git" / "hooks").mkdir(exist_ok=True)
    (repo / ".git" / "hooks" / "post-index-change").write_text("#!/bin/sh\n", encoding="utf-8")
    assert sorted(codes(repo)) == [("high", "git-hook"), ("high", "git-starts-program"), ("high", "git-starts-program"), ("warn", "config-include-missing")]


def test_hooks_that_git_lfs_writes_are_quiet_until_changed(repo):
    text = ("#!/bin/sh\ncommand -v git-lfs >/dev/null 2>&1 || { printf >&2 \"\\n%s\\n\\n\" \"This repository is configured for Git LFS but 'git-lfs' "
            "was not found on your path. If you no longer wish to use Git LFS, remove this hook by deleting the 'post-commit' file in the hooks "
            "directory (set by 'core.hookspath'; usually '.git/hooks').\"; exit 2; }\ngit lfs post-commit \"$@\"\n")
    hook = repo / ".git" / "hooks" / "post-commit"
    hook.parent.mkdir(exist_ok=True)
    hook.write_bytes(text.encode())
    assert codes(repo) == []
    for changed in (text + "./x.sh\n", text.replace("exit 2", "./x.sh; exit 2"), text.replace("found on", "$(./x.sh)")):
        hook.write_bytes(changed.encode())
        assert codes(repo) == [("high", "git-hook")]


def test_bare_repository_submodule_and_git_file(repo, tmp_path):
    bare = repo / "docs" / "sample"
    subprocess.run(["git", "init", "-q", "--bare", str(bare)], check=True)
    with open(bare / "config", "a", encoding="utf-8") as f:
        f.write("[core]\n\tfsmonitor = x\n")
    away = tmp_path / "away"
    subprocess.run(["git", "init", "-q", "--bare", str(away)], check=True)
    with open(away / "config", "a", encoding="utf-8") as f:
        f.write("[diff]\n\texternal = x\n")
    (repo / "sub").mkdir()
    (repo / "sub" / ".git").write_text("gitdir: ../../../away\n", encoding="utf-8")
    folders, found = gs.scan(str(repo))
    assert len(folders) == 3 and [f[0] for f in found] == ["high", "high"]


def test_reading_starts_nothing(repo, tmp_path):
    ran = tmp_path / "ran"
    program = tmp_path / "p.sh"
    program.write_bytes(f"#!/bin/sh\necho x > '{ran.as_posix()}'\n".encode())
    os.chmod(program, 0o755)
    subprocess.run(["git", "-C", str(repo), "config", "core.fsmonitor", program.as_posix()], check=True)
    gs.scan(str(repo))
    assert not ran.exists()
    subprocess.run(["git", "-C", str(repo), "status"], capture_output=True)
    assert ran.exists()  # the control: git status does start it


def test_command_line(repo):
    def sw(*a):
        return subprocess.run([sys.executable, str(SCRIPTS / "sw.py"), "gitconfig", *a], capture_output=True, text=True, encoding="utf-8")
    assert sw(str(repo)).returncode == 0
    add(repo, "[core]\n\tfsmonitor = x\n")
    done = sw(str(repo), "--json")
    assert done.returncode == 1 and json.loads(done.stdout)["findings"][0]["code"] == "git-starts-program"
    assert sw(str(repo / "none")).returncode == 2
    add(repo, "[broken\n")
    assert "config-unreadable" in sw(str(repo)).stdout
