"""A Python cache that says something else than the source beside it. Every cache here is made at run time and only prints."""
# harvestwright: 2610.10612 https://arxiv.org/abs/2610.10612 tier - 2026-12-22
import importlib.util
import io
import json
import marshal
import os
import py_compile
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "skills", "shieldwright", "scripts"))
import pycache  # noqa: E402
import sw  # noqa: E402

MINE = sys.version_info[1]
CHECKED, UNCHECKED = py_compile.PycInvalidationMode.CHECKED_HASH, py_compile.PycInvalidationMode.UNCHECKED_HASH
SOURCE, OTHER = 'def f():\n    return "the source"\n', 'def f():\n    return "the cache!"\n'
# One of every kind of value that a compiler puts into a cache, and code of every shape.
RICH = '''\ufeff# -*- coding: utf-8 -*-
"""A doc \u00fc \U0001f600 text."""
from __future__ import annotations
import os, sys
A = (1, -1, 0, 2**31, -2**63, 2**100, -2**100 + 1, 1.5, -0.0, 1e400, 2j, -1.5j, True, False, None, ..., b"\\x00\\xff", "caf\u00e9", "\\ud800", ("a", (1, ("b",))))
B = {"x": 1, "y": [1, 2, 3], "z": {4, 5}}
C = 3 in {1, 2, 3} or "k" in {"k", "l", b"m", 1.0, (1, 2)}
D = [1, 2, 3, 4, 5][1:3], "abc"[::-1], lambda q, /, r=1, *s, t=2, **u: (q, r, s, t, u)
class K(dict, metaclass=type):
    x: int = 5
    def m(self, *a, k: str = "v") -> "K":
        def inner():
            nonlocal a
            a = [i ** 2 for i in a if i]
            yield from (super(K, self).__len__() for _ in a)
            return __class__
        return inner
    async def n(self):
        async with self as s, self:
            async for i in s:
                await i
        return {i async for i in s}
def g(n):
    global Z
    Z = f"{n!r:>{10}} {n:%Y}" "tail"
    try:
        with open(os.devnull) as f, open(os.devnull):
            while (m := n) and n > 1:
                n -= 1
                if n == 7: break
                else: continue
            else:
                del m
    except (OSError, ValueError) as e:
        raise RuntimeError("x") from e
    finally:
        assert n, "gone"
    return sys.maxsize + 0x7fffffffffff
'''


class Folder(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)

    def file(self, name, text):
        p = self.dir / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8", "surrogatepass"))
        return p

    def plant(self, name, source, other, mode=None, level=-1, body=None):
        """name with this source, and a cache that Python takes for its own but that was compiled from `other`."""
        p = self.file(name, source)
        cache = Path(importlib.util.cache_from_source(str(p), optimization="" if level < 1 else level))
        cache.parent.mkdir(exist_ok=True)
        body = marshal.dumps(compile(other, str(p), "exec", dont_inherit=True, optimize=max(level, 0))) if body is None else body
        st = p.stat()
        head = (struct.pack("<III", 0, int(st.st_mtime) & 0xFFFFFFFF, st.st_size & 0xFFFFFFFF) if mode is None else
                struct.pack("<I", 3 if mode == CHECKED else 1) + (importlib.util.source_hash(p.read_bytes()) if mode == CHECKED else bytes(8)))
        cache.write_bytes(importlib.util.MAGIC_NUMBER + head + body)
        return cache

    def look(self):
        notes = {}
        finds, _ = sw.scan_skills([str(self.dir)], notes)
        return [(f[0], f[1], os.path.relpath(f[2], self.dir).replace("\\", "/")) for f in finds], notes["caches"]


class Trap(Folder):
    def test_the_cache_runs_and_not_the_source_and_the_scan_says_so(self):
        for mode in (None, CHECKED, UNCHECKED):
            with self.subTest(mode=mode):
                cache = self.plant("scripts/helper.py", SOURCE, OTHER, mode)
                r = subprocess.run([sys.executable, "-B", "-c", "import helper; print(helper.f())"], cwd=self.dir / "scripts", capture_output=True, text=True)
                self.assertEqual(r.stdout.strip(), "the cache!", r.stderr)      # this is what the reader of the source does not expect
                self.assertEqual(self.look()[0], [("high", "cache-differs", cache.relative_to(self.dir).as_posix())])
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(sw.main(["skills", str(self.dir)]), 1)
        self.assertIn("HIGH cache-differs", out.getvalue())
        self.assertIn("delete the __pycache__ folder", out.getvalue())
        with redirect_stdout(io.StringIO()) as out:
            sw.main(["skills", str(self.dir), "--json"])
        got = json.loads(out.getvalue())
        self.assertEqual((got["findings"][0]["rule"], got["caches"]), ("cache-differs", {}))

    def test_an_unchecked_cache_survives_a_copy_and_an_edit(self):
        cache = self.plant("a/helper.py", SOURCE, OTHER, UNCHECKED)
        shutil.copytree(self.dir / "a", self.dir / "b", copy_function=shutil.copyfile)
        os.utime(self.dir / "b/helper.py", (1, 1))
        with open(self.dir / "a/helper.py", "a") as f:
            f.write("# edited\n")
        self.assertEqual([f[2] for f in self.look()[0]], ["a/__pycache__/" + cache.name, "b/__pycache__/" + cache.name])

    def test_small_changes_are_seen(self):
        for source, other in (("x = True\n", "x = 1\n"), ("x = 0.0\n", "x = -0.0\n"), ("x = 'a'\n", "x = b'a'\n"), ("x = 1\n", "y = 1\n"), ("x = 2**70\n", "x = 2**70 + 1\n"),
                              ("f = lambda a, b: a\n", "f = lambda b, a: a\n"), ("def f(a, *, b): pass\n", "def f(a, b): pass\n"), ("if x < 1: y()\n", "if x > 1: y()\n"),
                              ("x = i in {1, 2}\n", "x = i in {1, 3}\n"), ("def f():\n    'a doc'\n", "def f():\n    'a dog'\n"), ("x = (1, (2, 3))\n", "x = (1, (2, 4))\n"),
                              ("try:\n    a()\nexcept E:\n    b()\n", "try:\n    a()\nexcept F:\n    b()\n"), ("class A:\n    def f(self): 1\n", "class B:\n    def f(self): 1\n")):
            with self.subTest(source=source):
                self.plant("m.py", source, other)
                self.assertEqual([f[1] for f in self.look()[0]], ["cache-differs"])
                self.plant("m.py", source, source)
                self.assertEqual(self.look(), ([], {"the same as its source": 1}))

    def test_a_cache_that_cannot_be_read_or_has_a_source_that_does_not_compile(self):
        good = marshal.dumps(compile(SOURCE, "", "exec"))
        for source, body in ((SOURCE, b""), (SOURCE, good[:-9]), (SOURCE, b"\xff" * 40), (SOURCE, b"(\xff\xff\xff\x7f"), (SOURCE, b")\x01" * 5000 + b"N"), (SOURCE, b"r\x00\x00\x00\x00"),
                             ("def f(:\n", good), ("x = '\x00'\n", good)):
            with self.subTest(body=body[:20]):
                self.plant("m.py", source, "", body=body)
                self.assertEqual([f[1] for f in self.look()[0]], ["cache-differs"])
        self.assertIn("does not compile (", pycache.check([(str(self.dir / "__pycache__"), os.listdir(self.dir / "__pycache__"))])[0][0][3])

    def test_code_without_a_source_and_a_compiled_module_that_goes_first(self):
        py_compile.compile(str(self.file("tool.py", OTHER)), str(self.dir / "lib/tool.pyc"))
        self.file("kept.py", SOURCE)
        py_compile.compile(str(self.dir / "kept.py"), str(self.dir / "kept.pyc"))      # beside its source Python takes the source
        self.file("fast.py", SOURCE)
        for name in ("fast.pyd", "fast.cpython-313-x86_64-linux-gnu.so", "other.so", "libfast.so"):
            self.file(name, b"\x00")
        finds, count = self.look()
        self.assertEqual(finds, [("warn", "native-before-source", "fast.cpython-313-x86_64-linux-gnu.so"), ("warn", "native-before-source", "fast.pyd"),
                                 ("high", "code-without-source", "lib/tool.pyc")])
        self.assertEqual(count, {"beside its source, which Python prefers": 1})


    def test_a_linked_cache_folder_and_a_pyw_source(self):
        cache = self.plant("w/tool.pyw", SOURCE, OTHER, UNCHECKED)
        self.assertEqual(self.look()[0], [("high", "cache-differs", "w/__pycache__/" + cache.name)])
        try:
            os.symlink(self.dir / "w/__pycache__", self.dir / "__pycache__", target_is_directory=True)
        except OSError:
            self.skipTest("no right to make links")
        self.file("tool.py", SOURCE)
        self.assertEqual([f[2] for f in self.look()[0]], ["__pycache__/" + cache.name, "w/__pycache__/" + cache.name])


class Honest(Folder):
    def test_every_kind_of_value_and_level(self):
        for n, text in enumerate((RICH, RICH.replace("\n", "\r\n"), "x = 'caf\u00e9'\n".encode("latin-1").join([b"# coding: latin-1\n", b""]), "", "#")):
            p = self.file("m%d.py" % n, text)
            for mode in (None, CHECKED, UNCHECKED):
                for level in (0, 1, 2):
                    py_compile.compile(str(p), doraise=True, optimize=level, invalidation_mode=mode or py_compile.PycInvalidationMode.TIMESTAMP)
                self.assertEqual(self.look(), ([], {"the same as its source": 3}), (n, mode))
            shutil.rmtree(self.dir / "__pycache__")
            os.remove(p)

    def test_python_itself(self):
        """Modules of the standard library, compiled here and imported by Python, not by us."""
        for name in ("ast", "dataclasses", "decimal", "enum", "inspect", "typing", "turtle", "tarfile"):
            shutil.copy(importlib.util.find_spec(name).origin.replace("decimal.py", "_pydecimal.py"), self.dir / ("my_%s.py" % name))
        r = subprocess.run([sys.executable, "-c", "import my_ast, my_dataclasses, my_decimal, my_enum, my_inspect, my_typing, my_tarfile"], cwd=self.dir, capture_output=True, text=True,
                           env={k: v for k, v in os.environ.items() if k not in ("PYTHONDONTWRITEBYTECODE", "PYTHONPYCACHEPREFIX")})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.look(), ([], {"the same as its source": 7}))

    def test_what_is_not_compared_is_counted(self):
        old = self.plant("old.py", SOURCE, OTHER)
        os.utime(self.dir / "old.py", (1, 1))
        self.plant("edited.py", SOURCE, OTHER, CHECKED)
        self.file("edited.py", SOURCE + "# more\n")
        good = old.read_bytes()
        cache = self.dir / "__pycache__"
        for name, data in (("m.cpython-3%d.pyc" % MINE, struct.pack("<H", 3999) + good[2:]), ("m.cpython-3%d.opt-1.pyc" % MINE, b"short"), ("m.cpython-36.pyc", good),
                           ("m.cpython-3%d-pytest-9.1.1.pyc" % MINE, good), ("m.pypy310.pyc", good), ("gone.cpython-314.pyc", good), ("odd.pyc", good)):
            (cache / name).write_bytes(data)
        self.file("m.py", SOURCE)
        self.assertEqual(self.look(), ([], {"older than its source, so Python makes it anew": 2, "not a cache that Python would take": 3, "made by another program than Python": 2,
                                            "without a source, so Python does not take it": 2}))

    def test_a_python_that_is_not_here(self):
        minor = 8 if MINE != 8 else 9
        magic = next(k for k, v in pycache.MAGIC.items() if v == minor)
        for mode in (None, UNCHECKED):
            cache = self.plant("m%s.py" % (mode or ""), SOURCE, OTHER, mode)
            data = struct.pack("<H", magic) + cache.read_bytes()[2:]
            cache.unlink()
            cache.with_name(cache.name.replace("cpython-3%d" % MINE, "cpython-3%d" % minor)).write_bytes(data)
        keep, pycache.python_for = pycache.python_for, lambda minor: None
        self.addCleanup(setattr, pycache, "python_for", keep)
        finds, count = self.look()
        self.assertEqual(([f[:2] for f in finds], count), ([("warn", "cache-never-checked")], {"for Python 3.%d, which is not here" % minor: 2}))

    def test_another_python_compares_its_own(self):
        others = [m for m in pycache.MAGIC.values() if m != MINE and pycache.python_for(m)]
        if not others:
            self.skipTest("one Python only")
        for minor in others:
            with self.subTest(minor=minor):
                shutil.rmtree(self.dir / "__pycache__", True)
                for name, text in (("rich.py", RICH), ("bad.py", SOURCE)):
                    self.file(name, text)
                    subprocess.run(pycache.python_for(minor) + ["-c", "import py_compile, sys; py_compile.compile(sys.argv[1], doraise=True)", str(self.dir / name)], check=True)
                self.assertEqual(self.look(), ([], {"the same as its source": 2}))
                self.file("bad.py", SOURCE.replace("source", "sauce!"))
                bad = self.dir / ("__pycache__/bad.cpython-3%d.pyc" % minor)
                st = os.stat(self.dir / "bad.py")
                bad.write_bytes(bad.read_bytes()[:8] + struct.pack("<II", int(st.st_mtime), st.st_size) + bad.read_bytes()[16:])
                self.assertEqual([f[1] for f in self.look()[0]], ["cache-differs"])

    def test_the_magic_numbers(self):
        self.assertEqual(pycache.MAGIC.get(int.from_bytes(importlib.util.MAGIC_NUMBER[:2], "little")), MINE)


class Reader(unittest.TestCase):
    def test_made_up_data_ends_in_an_error_or_in_another_value(self):
        good = marshal.dumps(compile(RICH.encode("utf-8", "surrogatepass"), "x", "exec"))
        want, rng, broken = pycache.read(good, MINE), random.Random(5), 0
        self.assertEqual(pycache.read(marshal.dumps(marshal.loads(good)), MINE), want)       # written again, with other references
        for _ in range(1500):
            bad = bytearray(good)
            for _ in range(rng.choice((1, 1, 3, 40))):
                bad[rng.randrange(len(bad))] = rng.randrange(256)
            try:
                pycache.read(bytes(bad[:rng.choice((len(bad), len(bad), rng.randrange(len(bad))))]), MINE)
            except ValueError:
                broken += 1
        self.assertGreater(broken, 500)


if __name__ == "__main__":
    unittest.main()
