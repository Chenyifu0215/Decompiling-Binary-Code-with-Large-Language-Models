"""Tests for transactional conflict quarantine."""

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLUGIN_DIR = HERE.parent / "plugins"
sys.path.insert(0, str(PLUGIN_DIR))

import fix_conflicts as fc


def _make_build(tmp_path):
    build = tmp_path / "build"
    build.mkdir()
    (build / "Makefile").write_text("SRCS = foo.c\n", encoding="utf-8")
    (build / "function_prototypes.h").write_text(
        "extern int foo(int);\n", encoding="utf-8")
    (build / "foo.c").write_text("int foo(int x) { return x; }\n", encoding="utf-8")
    return build


def test_conflict_quarantine_is_journaled_and_kept(tmp_path, monkeypatch):
    build = _make_build(tmp_path)
    outputs = iter([
        "foo.c:1:1: error: conflicting types for 'foo'\n",
        "",
    ])
    monkeypatch.setattr(fc, "compile_output", lambda _build: next(outputs))
    monkeypatch.setattr(sys, "argv", ["fix_conflicts.py", str(build)])
    assert fc.main() == 0
    assert (build / "foo.c.bak").is_file()
    assert not (build / "foo.c").exists()
    journals = list((build / ".conflicts_journal").glob("*/journal.json"))
    assert len(journals) == 1
    assert json.loads(journals[0].read_text(encoding="utf-8"))["status"] == \
        "quarantined"


def test_conflict_quarantine_rolls_back_on_regression(tmp_path, monkeypatch):
    build = _make_build(tmp_path)
    outputs = iter([
        "foo.c:1:1: error: conflicting types for 'foo'\n",
        "foo.c:1:1: error: conflicting types for 'foo'\n"
        "bar.c:2:1: error: invalid operands\n",
    ])
    monkeypatch.setattr(fc, "compile_output", lambda _build: next(outputs))
    monkeypatch.setattr(sys, "argv", ["fix_conflicts.py", str(build)])
    assert fc.main() == 1
    assert (build / "foo.c").is_file()
    assert not (build / "foo.c.bak").exists()
    assert (build / "Makefile").read_text(encoding="utf-8") == "SRCS = foo.c\n"
    journals = list((build / ".conflicts_journal").glob("*/journal.json"))
    assert json.loads(journals[0].read_text(encoding="utf-8"))["status"] == \
        "rolled_back"
