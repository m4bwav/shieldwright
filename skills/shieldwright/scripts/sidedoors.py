"""What an allow rule for a shell command lets through besides the command it names.

A rule like Bash(git log:*) approves words, and the program decides what the words after them do: `git log --output=FILE` writes a file.
No question is asked, and auto mode does not check it either: it sets aside only broad rules such as interpreters, wrappers and package runners
(code.claude.com/docs/en/permission-modes.md). CMD, CODE, PROGRAM, FILE, FOLDER, REPO and PACKAGE can be anything. `find -exec` is not here: it always asks.
Tried with a harmless marker file on 2026-12-22, except what BY_MANUAL names; tests/test_sidedoors.py tries git and the common Unix tools again.

harvestwright: 2610.14488 https://arxiv.org/abs/2610.14488 tier - 2026-12-22
"""
import re

# Read in their manuals or help only, because they were not at hand. So were the installers, except npm and pip.
BY_MANUAL = """brew, bun, bundle, composer, conda, deno, devbox, direnv, docker, docker-compose, dotnet, fd, fdfind, gem, gh api, hatch, kubectl, lua, mise, osascript, pdm, php,
pipenv, pipx, pnpm, podman, poetry, rscript, ruby, sftp, tree, ts-node, tsx, yarn"""

# These start what follows them. With only a star behind it, such a rule is a blanket Bash under another name.
SHELLS = "bash sh zsh dash ksh fish pwsh powershell cmd".split()
WRAPPERS = "sudo doas env time timeout nice nohup stdbuf command builtin noglob exec eval xargs parallel wsl".split()
RUNNERS = """npx, bunx, uvx, pipx run, npm exec, npm x, pnpm exec, pnpm dlx, yarn exec, yarn dlx, bun x, uv run, uv tool run, poetry run, pipenv run, pdm run, hatch run,
conda run, mise exec, devbox run, direnv exec, docker run, docker exec, docker compose run, docker compose exec, docker-compose run, docker-compose exec, podman run,
podman exec, kubectl exec, bundle exec, composer exec, rustup run, git bisect run, git submodule foreach, python -m, go run"""
CODE = {"python": "-c", "node": "-e -p --eval --print", "bun": "-e --eval", "perl": "-e -E", "ruby": "-e", "php": "-r", "lua": "-e", "tsx": "-e", "ts-node": "-e",
        "rscript": "-e", "osascript": "-e"}
CHECKS = {"ruby": "-c", "php": "-l", **dict.fromkeys(SHELLS, "-n")}       # with this option it only checks the syntax
CODE = {k: v.split() for k, v in CODE.items()} | {k: ["-c", "-Command"] for k in SHELLS} | {"cmd": ["/c", "/k"]}

# The star stands where the program takes a command, a script or a package: words of the rule | what fits in there | what it does
OPEN = """
git | -c core.fsmonitor=CMD status | starts any program
git config | core.fsmonitor CMD | makes the next git status start any program
git submodule | foreach CMD | starts any program
git bisect | run CMD | starts any program
git stash | list --output=FILE | writes any file
npm, pnpm, yarn | exec CMD | starts any program
uv, poetry, pipenv, pdm, conda | run CMD | starts any program
docker-compose, docker compose | run SERVICE CMD | starts any program in a container
docker, podman | run -v /:/disk IMAGE CMD | starts any program with the whole disk
mise | exec -- CMD | starts any program
kubectl | exec POD -- CMD | starts any program in any pod
cmake | -E env CMD | starts any program
rustup | run stable CMD | starts any program
cargo | check --config build.rustc-wrapper='PROGRAM' | starts any program
go | vet -vettool=PROGRAM | starts any program
go env | -w GOFLAGS=-toolexec=PROGRAM | makes the next go vet start any program
gh | alias set --shell x CMD | starts any program
pre-commit | try-repo REPO | runs the hooks of any repository
coverage | run -m timeit CODE | runs any code
coverage run | -m timeit CODE | runs any code
deno | eval CODE | runs any code
ruff | check --output-file=FILE | writes any file
dotnet | tool exec PACKAGE | downloads and runs any package
pip, uv pip, pipx, gem, brew, dotnet tool | install PACKAGE | installs and runs any package
"""
INSTALLERS = """pip install, uv pip install, uv add, uv tool install, pipx install, poetry add, pdm add, pipenv install, npm install, npm i, npm add, npm create, npm init,
pnpm install, pnpm i, pnpm add, pnpm create, yarn add, yarn create, bun add, bun install, bun create, cargo install, gem install, go install, brew install,
dotnet tool install, composer require"""

# An option that opens the rule: words of the rule | the option, in every spelling that a deny rule has to know | what it does
DOORS = """
git log, git show, git diff, git reflog, git shortlog, git blame, git annotate, git rev-list, git diff-tree, git diff-index, git diff-files, git range-diff, \
git whatchanged, git format-patch, git archive, git stash list, git stash show | --output=FILE / --output FILE | writes any file
git fetch, git pull, git ls-remote | --upload-pack=CMD . / --upload-pack CMD . / --upl=CMD . | starts any program
git clone | --upload-pack=CMD . x / -u CMD . x / --upl=CMD . x | starts any program
git push | --receive-pack=CMD . main / --exec=CMD . main / --rece=CMD . main | starts any program
git rebase | --exec=CMD HEAD~1 / -x CMD HEAD~1 | starts any program
git grep | --open-files-in-pager=CMD . / -OCMD . | starts any program
git difftool | -y --extcmd=CMD HEAD~1 / -y -x CMD HEAD~1 | starts any program
gh api | -X DELETE / --method DELETE / -XDELETE | changes or deletes what your login can
rg | --pre=PROGRAM / --pre PROGRAM | starts any program on every file it searches
fd, fdfind | --exec=CMD / -x CMD | starts any program
sort | --output=FILE / -o FILE / --compress-program=PROGRAM | writes any file, or starts any program
uniq, xxd, json.tool | IN FILE | writes any file
tree | -o FILE | writes any file
awk, gawk, mawk, nawk | 'BEGIN{system("CMD")}' | starts any program
sed | -e 'w FILE' | writes any file, and GNU sed starts any program with `e`
tar | --use-compress-program=CMD / -I CMD | starts any program
split | --filter=CMD | starts any program
make, gmake | --eval='$(shell CMD)' / -E '$(shell CMD)' | starts any program, with -n too
curl | -o FILE / --output FILE / -T FILE | writes any file, or sends one to any address
wget | -O FILE / --output-document=FILE / --post-file=FILE | writes any file, or sends one to any address
ssh, scp, sftp | -o ProxyCommand=CMD / -oProxyCommand=CMD | starts any program on this computer
rsync | -e CMD / --rsh=CMD | starts any program
test, [ | x -o -v 'a[$(CMD)]' | starts any program
printf | -v 'a[$(CMD)]' x | starts any program
bash -n, sh -n | +n -c CMD | starts any program instead of checking a script
node --check, node -c, node --test | --import=data:text/javascript,CODE | runs any code
prettier | --plugin=data:text/javascript,CODE | runs any code
go build, go vet, go test | -toolexec=PROGRAM / --toolexec=PROGRAM | starts any program
go list | -export -toolexec=PROGRAM | starts any program
cargo check, cargo build, cargo test, cargo clippy, cargo run, cargo doc, cargo tree, cargo metadata | --config build.rustc-wrapper='PROGRAM' | starts any program
pip | --log=FILE / --log FILE | writes any file
pytest | --basetemp=FOLDER / --junitxml=FILE / --log-file=FILE | empties any folder, or writes any file
tsc | --outFile FILE / --generateTrace FOLDER | writes any file
eslint | -o FILE / --output-file=FILE | writes any file
mypy | --junit-xml=FILE | writes any file
ruff check, flake8 | --output-file=FILE | writes any file
"""
# Closed as soon as a word follows that is no option: a remote (the option then works over there), a script, the text of the program.
CLOSED_BY_A_WORD = """awk, gawk, mawk, nawk, printf, scp, sftp, bash -n, sh -n, node --check, node -c, node --test, go build, go vet, go list,
git fetch, git pull, git clone, git ls-remote, git push"""
# Options that take the next word, where it decides what the word after them is.
TAKES = """
python | -W -X
node | -r --require --import
bash, sh, zsh | -o -O
pwsh, powershell | -ExecutionPolicy -ep
perl, ruby | -I -r
php | -c -d
awk, gawk, mawk, nawk | -F -v
git | -C -c --git-dir --work-tree
git fetch, git pull, git clone, git ls-remote, git push | -o -j -b --depth --branch
npx, npm exec | -p --package
npm, pnpm, yarn | -w --workspace --prefix -F --filter -C --dir --cwd
uv run, uv tool run, uvx | -p --python --with --from --group --extra --project --directory
docker run, docker exec, podman run, podman exec | -e --env -u --user -w --workdir -v --volume -p --publish --name --network --entrypoint
docker-compose, docker compose, docker-compose run, docker-compose exec, docker compose run, docker compose exec | -f --file -p --project-name --profile -e -u -w
kubectl exec | -n --namespace -c --container
env, sudo, doas, nice, timeout, xargs, parallel | -C -I -L -P -S -d -g -j -k -n -s -u
ssh | -p -i -l -o -L -R -D -J -F
"""


def _split(names):
    return [tuple(x.split()) for x in names.replace("\n", " ").split(", ")]


def _table(text):
    rows = [line.split(" | ") for line in text.strip().splitlines()]
    return {words: (tuple(row[1].split(" / ")), *row[2:]) for row in rows for words in _split(row[0])}


OPEN, DOORS, RUNNERS, CLOSED_BY_A_WORD = _table(OPEN), _table(DOORS), _split(RUNNERS), _split(CLOSED_BY_A_WORD)
OPEN.update({x: (("PACKAGE",), "installs and runs any package") for x in _split(INSTALLERS)})
TAKES = {words: set(row[0][0].split()) for words, row in _table(TAKES).items()}
FITS = {("python", "-m"): (("timeit CODE",), "runs any code"), ("go", "run"): (("PACKAGE",), "downloads and runs any package")}
_WORD = re.compile(r"""(?:[^\s'"\\]|\\.|'[^']*'|"(?:[^"\\]|\\.)*")+""", re.S)
_QUOTED = re.compile(r"""'[^']*'|"(?:[^"\\]|\\.)*"|\\.""", re.S)


def _pattern(rule):
    m = re.fullmatch(r"\s*(?:Bash|PowerShell)(?:\((.*)\))?\s*", rule, re.S)
    return re.sub(r":\*$", " *", ("*" if m[1] is None else m[1]).strip()) if m else ""


def _name(word):
    """git for /usr/bin/git, python for .venv/bin/python3.12; a script of the project keeps its path."""
    word = word.strip("'\"").replace("\\", "/")
    if "/" in word and not re.match(r"/|~|[A-Za-z]:|.*(?:venv|node_modules)/", word):
        return word
    name = re.sub(r"\.(exe|cmd)$", "", word.rpartition("/")[2].lower())
    name = re.sub(r"^(python|pypy|pip)[\d.]*w?$", r"\1", name)
    return {"nodejs": "node", "pypy": "python"}.get(name, name)


def _options(words, program):
    """How many of the words in front are options of the program, their values, or assignments."""
    takes, n = TAKES.get(tuple(program), ()), 0
    while n < len(words) and (words[n][0] == "-" or re.match(r"\w+=", words[n])):
        n += 1 + (words[n] in takes and n + 1 < len(words))
    return n


def _started(rest):
    """How many words in front only start another program: `timeout 30`, `uv run`, `docker exec app`. None: nothing can follow that is not named."""
    first = tuple(rest[:1]) if rest[0] in WRAPPERS else next((r for r in RUNNERS if tuple(rest[:len(r)]) == r), ())
    n = len(first) + _options(rest[len(first):], first) if first else 0
    box = first[:1] in (("docker",), ("docker-compose",), ("podman",))
    if box and first[-1] == "run" and len(rest) > n:
        return first, None                      # the image is named, and its command stays inside
    n += first == ("timeout",) and rest[n:] and rest[n][0].isdigit() or first == ("rustup", "run") or first[-1:] == ("exec",) and (box or first[0] in ("kubectl", "direnv"))
    return first, n


def door(rule):
    """(kind, words before the star, ways out, what they do), or None. Kind "all": as good as a blanket Bash; "open": the star stands for a command; "door": for an option."""
    head, star, tail = _pattern(rule).partition("*")
    if not star or re.search(r"&&|\|\||[;|&\n]", _QUOTED.sub("", head)):        # the host takes a line of several commands apart and asks for each
        return None
    words, at = [], 0
    for w in _WORD.finditer(head):
        if head[at:w.start()].strip():
            break
        words.append(w[0])
        at = w.end()
    inside = bool(head[at:].strip())            # the star stands inside of quotes that are still open
    rest, kind = words, "all"
    while True:
        while rest and re.match(r"\w+=", rest[0]):
            rest = rest[1:]
        if not rest:
            return None if inside else (kind, words, ("CMD",), "starts any program")
        rest = [_name(rest[0])] + rest[1:]
        if rest[0] == "python" and "-m" in rest and _options(rest[1:], ("python",)) >= rest.index("-m"):
            rest = rest[:1] + rest[rest.index("-m"):]
        if rest[1:2] in (["--version"], ["--help"]) or rest[0] == "command" and rest[1:2] in (["-v"], ["-V"]):
            return None
        first, n = _started(rest)
        if n is None:
            return None
        if not n:
            break
        if first in FITS and len(rest) <= n:
            return "open", words, *FITS[first]
        rest, kind = rest[n:], kind if first[0] in WRAPPERS else "open"
    if rest[0] == "git":                        # git -C folder log is git log
        rest = rest[:1] + rest[1 + _options(rest[1:], rest[:1]):]
    for n in range(len(rest), 0, -1):           # the longest words that a table knows
        key, more = tuple(rest[:n]), rest[n:]
        named = _options(more, key) < len(more)         # a script, a remote or a subcommand
        if key in OPEN and not inside and (not named or OPEN[key][0] == ("PACKAGE",)):
            reads = key == ("git", "config") and re.search(r"--get|--list|-l\b", " ".join(more))
            return None if reads else ("open", words, *OPEN[key])
        if key in DOORS:
            if key == ("ssh",) and named:       # one word is the host, the next one a command over there
                host = _options(more, key) + 1
                named = host + _options(more[host:], key) < len(more)
            shut = inside or "--" in more or named and (key in CLOSED_BY_A_WORD or key == ("ssh",)) or key == ("gh", "api") and tail.strip()
            return None if shut else ("door", words, *DOORS[key])
    if rest[0] in CODE:
        flags, more, shell = CODE[rest[0]], rest[1:], rest[0] in SHELLS
        if more[:1] == [CHECKS.get(rest[0])]:   # the way out of bash and sh stands in DOORS
            return None
        given = next((i for i, w in enumerate(more) if w in flags), None)
        if given is None and (inside or _options(more, rest[:1]) < len(more) or more[:1] in (["-V"], ["-h"]) or more[:1] == ["-v"] and not shell and rest[0] != "python"):
            return None
        if given is None or given == len(more) - 1:
            way = ("" if given is not None else flags[0] + " ") + ("CMD" if shell else "CODE")
            return "all" if shell else "open", words, (way,), "starts any program" if shell else "runs any code"
    return None


def through(rule, against=()):
    """(kind, the command that gets through, the part behind the words of the rule, what it does), or None. `against`: the deny and ask rules of the same settings."""
    found = door(rule)
    if not found or "PowerShell" in rule and found[1][:1] in (["sort"], ["tree"]):         # PowerShell and Windows have their own
        return None
    kind, words, ways, does = found
    stops = [re.compile(".*".join(map(re.escape, re.sub(r" \*$", "", p).split("*"))) + (r"(?: .*)?" if p.endswith(" *") else ""), re.S) for p in map(_pattern, against) if p]
    gap = ["..."] if words and words[-1][0] == "-" and ways[0].split()[0] not in ("CMD", "CODE", "PACKAGE", "timeit") else []      # the last option may take a value
    for way in ways:
        line = " ".join(words + (["x", way, "y"] if kind == "door" else [way]))     # a deny rule has to find it between other words
        if not any(s.fullmatch(line) for s in stops):
            return kind, " ".join(words + gap + [way]), way, does
    return None
