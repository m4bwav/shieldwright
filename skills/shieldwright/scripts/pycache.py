"""Does a Python cache say what the source beside it says? `sw.py skills` asks this for every cache in a skill.

Python runs __pycache__/x.cpython-314.pyc instead of x.py when the header of the cache fits, and no reviewer opens a cache.
The header proves nothing: anybody can write the source's time and size into it, and a cache marked "unchecked" (PEP 552)
runs whatever the source says. So the source is compiled again, by the Python that the cache is for, and both are compared.
Nothing in a cache is run or given to marshal.loads, which is not safe against made-up data: read() below only knows the format.

harvestwright: 2610.10612 https://arxiv.org/abs/2610.10612 tier - 2026-12-22

Trustworthy: "differs" for a cache of a CPython found here (3.8 to 3.15), which that Python would run now.
Hints only: "steps differ": the same names and texts, other steps or numbers. Two patch releases of one Python do that (3.13.0 and 3.13.15 in half
of all modules), and so does somebody who turns a check around. Compiled code without a source, or beside a source of the same name:
honest packages ship both.
Cannot judge: caches of a Python that is not here or newer than the table below, of PyPy and of pytest; they are counted. A cache
that is older than its source is counted too: Python makes it anew.
"""
import base64
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import threading

MAGIC = {3413: 8, 3425: 9, 3439: 10, 3495: 11, 3531: 12, 3571: 13, 3627: 14, 3666: 15}      # of the released versions: 3.8 to 3.15
WAIT = 60               # seconds for one source
MOST = 20_000_000       # values in one cache, each reference counted in full
NAME = re.compile(r"(.+)\.cpython-3(\d+)(?:\.opt-([12]))?\.pyc", re.I)        # Python takes no other name than these
OTHER = re.compile(r"(.+?)\.[a-z]+-?\d[\w.-]*\.pyc", re.I)                   # of pytest, PyPy
NATIVE = re.compile(r"([^.]+)(?:\.(?:cp|cpython-|abi|pypy)\w[\w-]*)?\.(?:pyd|so)", re.I)
COMPILE = """import base64, importlib.util, json, marshal, sys
for line in sys.stdin:
    path, level = json.loads(line)
    mark = "-"
    try:
        with open(path, "rb") as f:
            text = f.read()
        mark = importlib.util.source_hash(text).hex()
        out = base64.b64encode(marshal.dumps(compile(text, "", "exec", dont_inherit=True, optimize=level))).decode()
    except Exception as e:
        out = "!" + type(e).__name__
    print(mark, out, flush=True)
"""


def read(data, minor):
    """What marshal wrote, as nested tuples with the kind of each value. File names and line numbers of code are left out."""
    at, refs, size = 0, [], 0       # refs: (value, how many values it unfolds to). Sixty pairs of references to one another unfold to 2 ** 60

    def take(n):
        nonlocal at
        if n < 0 or at + n > len(data):
            raise ValueError("it ends too early")
        at += n
        return data[at - n:at]

    def number(form="<i"):
        return struct.unpack(form, take(struct.calcsize(form)))[0]

    def many(n):
        if not 0 <= n <= len(data) - at:
            raise ValueError("a length that cannot be")
        return tuple([value() for _ in range(n)])

    def code():
        """("code", its steps, its constants, all the rest)"""
        new = minor > 10
        ints = [number() for _ in range(5 if new else 6)]
        parts = [value() for _ in range(8)]                     # steps, constants, names ... file name, name (and qualified name)
        parts.pop(5 if new else 6)                              # the file name
        if parts[1][0] != "tuple":
            raise ValueError("constants that are no tuple")
        number(), value()                                       # line numbers
        stack = ints.pop(-2)
        return "code", (stack, parts[0], value() if new else None), parts[1], (*ints, *parts[2:])

    def value():
        nonlocal size
        before, byte = size, take(1)[0]
        kind, slot = chr(byte & 127), len(refs)
        size += 1
        if byte & 128:
            refs.append(None)
        if kind in "NFTS.0":
            v = (kind,)
        elif kind in "iI":
            v = ("int", number("<i" if kind == "i" else "<q"))
        elif kind == "l":
            n = number()
            digits = struct.unpack("<%dH" % abs(n), take(2 * abs(n)))
            v = ("int", (-1 if n < 0 else 1) * sum(d << 15 * i for i, d in enumerate(digits)))
        elif kind in "gy":
            v = ("float", take(8 if kind == "g" else 16))
        elif kind in "satuAzZ":
            v = ("bytes" if kind == "s" else "text", take(take(1)[0] if kind in "zZ" else number()))
        elif kind in "()[":
            v = ("list" if kind == "[" else "tuple", many(take(1)[0] if kind == ")" else number()))
        elif kind in "<>":
            v = ("set", frozenset(many(number())))
        elif kind == ":":
            v = ("slice", many(3))
        elif kind == "c":
            v = code()
        elif kind == "r":
            n = number()
            if not 0 <= n < len(refs) or refs[n] is None:
                raise ValueError("a reference to nothing")
            v = refs[n][0]
            size += refs[n][1]
            if size > MOST:
                raise ValueError("it unfolds to more than any source holds")
        else:
            raise ValueError("an unknown kind of value")
        if byte & 128:
            refs[slot] = v, size - before
        return v
    try:
        return value()
    except (struct.error, RecursionError, MemoryError) as e:
        raise ValueError(str(e) or type(e).__name__)


def python_for(minor):
    """The command of a Python 3.minor on this computer, or None."""
    if minor == sys.version_info[1] and sys.implementation.name == "cpython":
        return [sys.executable]
    tries = [["python3.%d" % minor], ["py", "-3.%d" % minor]]
    if shutil.which("uv"):
        r = subprocess.run(["uv", "python", "find", "--no-project", "3.%d" % minor], capture_output=True, text=True, stdin=subprocess.DEVNULL)
        tries += [[r.stdout.strip()]] if r.returncode == 0 else []
    for cmd in tries:
        if shutil.which(cmd[0]):
            r = subprocess.run(cmd + ["-I", "-S", "-c", "import importlib.util as u; print(u.MAGIC_NUMBER[:2].hex())"],
                               capture_output=True, text=True, stdin=subprocess.DEVNULL)
            if r.returncode == 0 and MAGIC.get(int.from_bytes(bytes.fromhex(r.stdout.strip() or "00"), "little")) == minor:
                return cmd
    return None


class Compiler:
    """One Python that compiles sources and runs none. It works in a process of its own, which a hostile source may bring down."""

    def __init__(self, cmd):
        self.cmd, self.p = cmd, None

    def __call__(self, source, level):
        """(hash of the source as this Python counts it, what the source compiles to or "!" and why not)"""
        if self.p is None:
            self.p = subprocess.Popen(self.cmd + ["-I", "-S", "-B", "-W", "ignore", "-c", COMPILE], stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        stop = threading.Timer(WAIT, self.p.kill)
        stop.start()
        try:
            self.p.stdin.write((json.dumps([source, level]) + "\n").encode())
            self.p.stdin.flush()
            line = self.p.stdout.readline().decode().split()
        except OSError:
            line = []
        stop.cancel()
        if len(line) == 2:
            return line
        self.close()                # the next source gets a new one
        return "-", "!it brings the compiler down or takes over a minute"

    def close(self):
        if self.p:
            self.p.kill()
            for pipe in (self.p.stdin, self.p.stdout):
                try:
                    pipe.close()
                except OSError:
                    pass
            self.p.wait()
            self.p = None


def runs_now(head, source):
    """Would Python take this cache for the source as it is? (importlib._bootstrap_external does the same.) With flags 3 the header holds
    a hash of the source that only the Python it is for can count again: its version is the key, and 3.11 changed the method. check() asks it."""
    flags, a, b = struct.unpack("<III", head[4:16])
    if flags in (0, 2):             # the second bit alone means nothing, and Python goes by the time
        st = os.stat(source)
        return a == int(st.st_mtime) & 0xFFFFFFFF and b == st.st_size & 0xFFFFFFFF
    return flags in (1, 3)


def check(folders):
    """folders: (path, file names) of every folder. Returns findings (severity, rule, path, detail) and how many caches were what."""
    finds, count, todo = [], {}, []

    def note(what):
        count[what] = count.get(what, 0) + 1
    for folder, names in folders:
        inside = os.path.basename(folder).lower() == "__pycache__"
        low = {n.lower() for n in names}
        for n in sorted(names):
            path, m = os.path.join(folder, n), NATIVE.fullmatch(n)
            if m and m.group(1).lower() + ".py" in low:
                finds.append(("warn", "native-before-source", path, "Python loads this and not %s.py beside it" % m.group(1)))
            if not n.lower().endswith((".pyc", ".pyo")):
                continue
            m = NAME.fullmatch(n) if inside else None
            stem = (m or OTHER.fullmatch(n) or re.match("(.+)[.]", n)).group(1) if inside else os.path.splitext(n)[0]
            source = os.path.join(os.path.dirname(folder) if inside else folder, stem + ".py")
            source = source if os.path.isfile(source) or not os.path.isfile(source + "w") else source + "w"        # .pyw
            if not os.path.isfile(source):
                if inside:
                    note("without a source, so no import takes it")
                else:
                    finds.append(("high", "code-without-source", path, "Python runs this, and no source says what it does"))
                continue
            if not inside:
                note("beside its source, which Python prefers")
                continue
            try:
                with open(path, "rb") as f:
                    head = f.read(16)
                minor = int(m.group(2)) if m else None
                if not m:
                    note("made by another program than Python")
                elif len(head) < 16 or head[2:4] != b"\r\n" or minor in MAGIC.values() and MAGIC.get(int.from_bytes(head[:2], "little")) != minor:
                    note("not a cache that Python would take")
                elif not runs_now(head, source):
                    note("older than its source, so Python makes it anew")
                else:
                    todo.append((minor, path, source, int(m.group(3) or 0), head[4:]))
            except OSError:
                note("not readable")
    known, minor, build = {}, None, None
    for m, path, source, level, stamp in sorted(todo):
        if m != minor:
            if build:
                build.close()
            cmd = python_for(m) if m in MAGIC.values() else None
            minor, build = m, Compiler(cmd) if cmd else None
        if not build:
            note("for Python 3.%d, which %s" % (m, "is not here" if m in MAGIC.values() else "this check does not know"))
            if stamp[0] == 1:
                finds.append(("warn", "cache-never-checked", path, "Python 3.%d runs this whatever the source says" % m))
            continue
        try:
            with open(path, "rb") as f:
                body = f.read()[16:]
            with open(source, "rb") as f:
                key = (m, level, hashlib.sha256(body).digest(), hashlib.sha256(f.read()).digest())
            if key not in known:
                mark, fresh = build(source, level)
                known[key] = mark, compare(body, fresh, m)
        except OSError:
            note("not readable")
            continue
        mark, wrong = known[key]
        if stamp[0] == 3 and mark not in ("-", stamp[4:].hex()):
            note("older than its source, so Python makes it anew")
        elif wrong:
            finds.append((*wrong[:2], path, wrong[2]))
        else:
            note("the same as its source")
    if build:
        build.close()
    return finds, count


def steps_only(a, b):
    """Two code objects with the same names, texts and arguments, all the way down. Bare numbers count as steps: 3.14 keeps small ones there,
    and 3.10.0 left some behind that nothing uses."""
    inner = [[c for c in x[2][1] if c[0] == "code"] for x in (a, b)]
    values = [{c for c in x[2][1] if c[0] not in ("code", "N", "T", "F", "int", "float")} for x in (a, b)]
    return a[3] == b[3] and values[0] == values[1] and len(inner[0]) == len(inner[1]) and all(map(steps_only, *inner))


def compare(body, fresh, minor):
    """None when the cache holds what the source compiles to, else (severity, rule, what is wrong with it)."""
    if fresh[:1] == "!":
        return "high", "cache-differs", "Python runs this, and its source does not compile (%s)" % fresh[1:]
    try:
        cached = read(body, minor)
    except ValueError as e:
        return "high", "cache-differs", "Python runs this instead of its source, and it cannot be read: %s" % e
    fresh = read(base64.b64decode(fresh), minor)
    if cached == fresh:
        return None
    if cached[0] == "code" and steps_only(cached, fresh):
        return "warn", "cache-steps-differ", ("the same names and texts as in its source, but other steps or numbers: another patch release of Python 3.%d "
                                              "made it, or somebody changed it. Delete the __pycache__ folder, Python makes it anew" % minor)
    return "high", "cache-differs", "Python runs this instead of its source, and it holds other names or texts"
