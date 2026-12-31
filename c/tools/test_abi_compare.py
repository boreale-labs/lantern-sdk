"""What abi_compare.py lets pass, on two small libraries compiled here:

    python3 -m unittest discover -s c/tools

A struct may grow at its end, also one that a callback's parameter points to
and one with `struct_size` that a function returns a pointer to; anything else
is a break. Needs gcc and abidiff, skipped without them.
"""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HEADER = """#define LANTERN_C_ABI_VERSION 1
#include <stddef.h>
typedef struct request { size_t size; int kind; } request;
typedef struct found { size_t size; int port; } found;
typedef int (*handler)(void*, const found*);
typedef struct callbacks { size_t size; handler on_found; int (*send)(void*, const request*); void* user; } callbacks;
int api(const callbacks* c);
typedef struct info { size_t struct_size; int value; } info;
typedef struct bare { size_t count; int value; } bare;
const info* get_info(void);
const bare* get_bare(void);
"""
SOURCE = """#include "lantern/lantern.h"
int api(const callbacks* c) { return (int)c->size; }
const info* get_info(void) { static info made; return &made; }
const bare* get_bare(void) { static bare made; return &made; }
"""

ALLOWED = {
    "nothing": ("", ""),
    "a member appended behind a callback": ("int kind; }", "int kind; void* check; }"),
    "a member appended behind a named callback": ("int port; }", "int port; void* uid; }"),
    "a member appended": ("void* user; }", "void* user; int more; }"),
    "a member appended to a returned struct": ("int value; } info;", "int value; void* more; } info;"),
}
BREAKS = {
    "a parameter added": ("const request*)", "const request*, int)"),
    "a parameter's type": ("const request*)", "const char*)"),
    "a callback's return type": ("int (*send)", "long (*send)"),
    "a named callback's parameter": ("const found*)", "const char*)"),
    "a named callback's return type": ("int (*handler)", "long (*handler)"),
    "a member's type, behind a named callback": ("int port;", "long port;"),
    "members swapped": ("int (*send)(void*, const request*); void* user;", "void* user; int (*send)(void*, const request*);"),
    "a member's type, behind a callback": ("int kind;", "long kind;"),
    "a member inserted, behind a callback": ("int kind;", "void* check; int kind;"),
    "a member removed, behind a callback": ("int kind; }", "}"),
    "a returned struct's member type": ("int value; } info;", "long value; } info;"),
    "a member inserted in a returned struct": ("int value; } info;", "void* more; int value; } info;"),
    "a returned struct without struct_size grows": ("int value; } bare;", "int value; void* more; } bare;"),
}


@unittest.skipUnless(shutil.which("abidiff") and shutil.which("gcc"), "abidiff and gcc")
class AbiCompare(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.build("old", HEADER)

    def build(self, name: str, header: str) -> None:
        include = self.root / name / "lantern"
        include.mkdir(parents=True, exist_ok=True)
        (include / "lantern.h").write_text(header, encoding="utf-8")
        source = self.root / f"{name}.c"
        source.write_text(SOURCE, encoding="utf-8")
        subprocess.run(
            ["gcc", "-g", "-shared", "-fPIC", f"-I{self.root / name}", str(source), "-o", str(self.root / f"{name}.so")],
            check=True,
        )

    def compare(self, change: tuple[str, str]) -> int:
        self.assertIn(change[0], HEADER)
        self.build("new", HEADER.replace(*change) if change[0] else HEADER)
        return subprocess.run(
            [
                sys.executable, str(Path(__file__).with_name("abi_compare.py")),
                "--old-library", str(self.root / "old.so"), "--old-include", str(self.root / "old"),
                "--new-library", str(self.root / "new.so"), "--new-include", str(self.root / "new"),
            ],
            capture_output=True, check=False,
        ).returncode

    def test_appending_is_allowed(self) -> None:
        for name, change in ALLOWED.items():
            with self.subTest(name):
                self.assertEqual(self.compare(change), 0)

    def test_a_break_is_refused(self) -> None:
        for name, change in BREAKS.items():
            with self.subTest(name):
                self.assertEqual(self.compare(change), 1)


if __name__ == "__main__":
    unittest.main()
