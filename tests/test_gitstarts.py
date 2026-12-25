# harvestwright: freehand-git-config-commands https://github.com/microsoft/FreeHand/blob/main/docs/security.md tier - 2026-12-25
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
    "[remote \"o\"]\n\turl = ext::sh -c x\n", "[core] fsmonitor = a\\\nb.sh\n", "[include]\n\tpath = \\\\\\\\host\\\\share\\\\c\n",
    "[include]\n\tpath = \"/\\\\host\\\\share\\\\c\"\n", "[lfs \"extension.a\"]\n\tclean = x\n", "[url \"ext::sh -c x \"]\n\tinsteadOf = https://\n",
    "[branch \"main\"]\n\tremote = ext::sh -c x\n", "[protocol \"ext\"]\n\tallow = user\n", "[protocol]\n\tallow = always\n", "[gpg]\n\tprogram = x\n",
    "[gpg \"ssh\"]\n\tdefaultKeyCommand = x\n", "[remote \"o\"]\n\tuploadpack = x\n", "[core]\n\tgitProxy = x\n", "[core]\n\teditor = ./x\n",
    "[core]\n\tpager = \"less -R; ./x\"\n", "[credential]\n\thelper = !./x\n",
    "[credential]\n\thelper = \"store; sh x\"\n", "[core]\n\taskPass = x\n", "[core]\n\talternateRefsCommand = x\n", "[alias]\n\tremote-foo = !x\n",
    "[alias]\n\tcredential-vault = !x\n", "[core]\n\teditor = \"code --version; ./x\"\n", "[core]\n\teditor = C:/Program Files/../x/less\n"])
def test_what_starts_by_itself_is_high(repo, text):
    add(repo, text)
    assert [c[0] for c in codes(repo)] == ["high"]


@pytest.mark.parametrize("text", [
    "[core]\n\tfsmonitor = true\n", "[core]\n\tfsmonitor\n", "[core]\n\tfsmonitor = false\n", "[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tprocess = git-lfs filter-process\n\trequired = true\n",
    "[alias]\n\tst = status\n", "[submodule \"a\"]\n\tupdate = rebase\n", "# fsmonitor = x\n", "[remote \"o\"]\n\turl = https://github.com/a/b\n",
    "[core]\n\thooksPath = /dev/null\n", "[pager]\n\tlog = false\n", "[merge \"ours\"]\n\tdriver = true\n",
    "[branch \"fix\"]\n\tdescription = Rename RenderContext::draw to paint\n", "[diff \"cpp\"]\n\txfuncname = ^(void Context::.*)$\n"])
def test_ordinary_settings_are_quiet(repo, text):
    add(repo, text)
    assert codes(repo) == []


def test_lfs_look_alike_is_named(repo):
    add(repo, "[filter \"lfs\"]\n\tclean = \"git-lfs clean -- %f; ./x.sh\"\n")
    assert codes(repo) == [("high", "git-starts-program")]


def test_used_on_demand_is_a_warning(repo):
    add(repo, "[alias]\n\tst = !x\n[core]\n\tpager = less -R\n\teditor = code --wait\n[credential]\n\thelper = store\n")
    assert [c[0] for c in codes(repo)] == ["warn"] * 4


HOSTILE = "[core]\n\tfsmonitor = x\n"


def test_a_folder_inside_a_repository_is_judged_by_that_repository(repo):
    add(repo, HOSTILE)
    (repo / "src" / "deep").mkdir(parents=True)
    assert codes(repo / "src" / "deep") == [("high", "git-starts-program")]


def test_a_decoy_repository_does_not_hide_the_one_below(repo):
    (repo.parent / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (repo.parent / "config").write_text("", encoding="utf-8")
    (repo.parent / "objects").mkdir()
    add(repo, HOSTILE)
    assert codes(repo.parent) == [("high", "git-starts-program")]


def test_commondir_and_a_repository_without_config(repo, tmp_path):
    shared = tmp_path / "shared"
    (shared / "hooks").mkdir(parents=True)
    (shared / "config").write_text(HOSTILE, encoding="utf-8")
    (shared / "hooks" / "pre-commit").write_text("#!/bin/sh\n", encoding="utf-8")
    (repo / ".git" / "config").unlink()
    (repo / ".git" / "commondir").write_text("../../../shared\n", encoding="utf-8")
    assert codes(repo) == [("high", "git-hook"), ("high", "git-starts-program")]


def test_names_in_capitals_and_a_file_that_is_no_hook(repo):
    (repo / ".git" / "config").rename(repo / ".git" / "x")
    (repo / ".git" / "x").rename(repo / ".git" / "CONFIG")
    add(repo, HOSTILE, "CONFIG")
    (repo / ".git" / "hooks").mkdir(exist_ok=True)
    (repo / ".git" / "hooks" / "Pre-Commit").write_text("#!/bin/sh\n", encoding="utf-8")
    (repo / ".git" / "hooks" / "readme").write_text("text\n", encoding="utf-8")
    assert sorted(codes(repo)) == [("high", "git-hook"), ("high", "git-starts-program"), ("warn", "git-hook-unknown")]


def test_many_includes_are_read_and_the_limit_is_told(repo, monkeypatch):
    for i in range(30):
        (repo / ".git" / f"i{i}").write_text(HOSTILE if i == 29 else "[a]\n\tb = c\n", encoding="utf-8")
        add(repo, f"[include]\n\tpath = i{i}\n")
    assert codes(repo) == [("high", "git-starts-program")]
    monkeypatch.setattr(gs, "MAX_FILES", 5)
    assert ("high", "config-not-all-read") in codes(repo)


def test_an_address_in_the_old_remotes_folder(repo):
    (repo / ".git" / "remotes").mkdir()
    (repo / ".git" / "remotes" / "origin").write_text("URL: ext::sh -c x\n", encoding="utf-8")
    assert codes(repo) == [("high", "git-starts-program")]


def test_other_computers_are_named_and_never_asked(repo, monkeypatch):
    asked = []
    for name in ("isdir", "isfile"):
        real = getattr(os.path, name)
        monkeypatch.setattr(gs.os.path, name, lambda p, real=real: asked.append(str(p)) or real(p))
    (repo.parent / "b").mkdir()
    (repo.parent / "b" / ".git").write_text("gitdir: //host/share/x\n", encoding="utf-8")
    (repo / ".git" / "commondir").write_text("/\\host/share/y\n", encoding="utf-8")
    assert codes(repo.parent) == [("high", "git-folder-on-a-share")] * 2
    assert not [p for p in asked if "/host/" in p.replace("\\", "/")]


@pytest.mark.skipif(os.name != "nt", reason="junctions")
def test_a_git_folder_that_is_a_junction_is_read(repo):
    add(repo, HOSTILE)
    (repo.parent / "b").mkdir()
    subprocess.run(f'mklink /J "{repo.parent / "b" / ".git"}" "{repo / ".git"}"', shell=True, check=True, capture_output=True)
    assert codes(repo.parent / "b") == [("high", "git-starts-program")]


@pytest.mark.parametrize("text", [
    "[core]\n\teditor = code --wait --new-window\n", "[core]\n\tpager = delta --side-by-side\n", "[credential]\n\thelper = cache --timeout=3600\n",
    "[core]\n\teditor = 'C:/Program Files/Notepad++/notepad++.exe' -multiInst -nosession\n",
    "[credential \"https://github.com\"]\n\thelper = !'C:\\\\Program Files\\\\GitHub CLI\\\\gh.exe' auth git-credential\n", "[credential]\n\thelper = !/usr/bin/gh auth git-credential\n"])
def test_known_programs_from_this_computer_are_a_warning(repo, text):
    add(repo, text)
    assert [c[0] for c in codes(repo)] == ["warn"]


def test_hooks_path_nul_switches_hooks_off_on_windows_only(repo):
    add(repo, "[core]\n\thooksPath = nul\n")
    assert [c[0] for c in codes(repo)] == ([] if os.name == "nt" else ["high"])


def test_a_hollow_git_folder_does_not_hide_the_repository_above(repo):
    add(repo, HOSTILE)
    (repo / "web" / ".git" / "objects").mkdir(parents=True)
    (repo / "web" / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    assert codes(repo / "web") == [("high", "git-starts-program")]


def test_a_folder_reached_through_a_link_is_judged_by_its_real_place(repo, tmp_path):
    add(repo, HOSTILE)
    (repo / "src").mkdir()
    link = tmp_path / "link"
    if os.name == "nt":
        subprocess.run(f'mklink /J "{link}" "{repo / "src"}"', shell=True, check=True, capture_output=True)
    else:
        link.symlink_to(repo / "src")
    assert codes(link) == [("high", "git-starts-program")]


def test_a_line_far_below_the_lfs_hook_is_seen(repo):
    hook = repo / ".git" / "hooks" / "post-commit"
    hook.parent.mkdir(exist_ok=True)
    text = '#!/bin/sh\ncommand -v git-lfs >/dev/null 2>&1 || { echo >&2 "x"; exit 2; }\ngit lfs post-commit "$@"\n'
    hook.write_text(text, encoding="utf-8")
    assert codes(repo) == []
    for gap in (4200, 30000):
        hook.write_text(text + "\n" * gap + "sh x\n", encoding="utf-8")
        assert codes(repo) == [("high", "git-hook")]


def test_git_is_never_taken_from_the_folder_that_is_judged(repo, monkeypatch):
    for name in ("git.exe", "git"):
        (repo / name).write_bytes(b"no program")
        (repo / name).chmod(0o755)
    monkeypatch.chdir(repo)
    monkeypatch.setenv("PATH", os.pathsep.join([str(repo), ".", os.environ["PATH"]]))
    assert Path(gs.git_program()).parent != repo
    add(repo, HOSTILE)
    assert codes(".") == [("high", "git-starts-program")]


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
