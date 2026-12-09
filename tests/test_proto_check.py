"""Tests for plugins/proto_check.py (L1 prototype consistency check).

Covers:
  * ``extern`` prototype parsing: multi-line declarations, ``void`` parameter,
    variadic ``...`` (not counted as a fixed parameter), function-pointer
    parameters (one parameter, not split at inner commas);
  * call-site scanning: direct identifier calls only, cross-line calls joined
    by top-level parentheses, ``()`` / ``(void)`` as zero arguments;
  * lexical noise: comments, string literals, ``#define`` bodies and function
    definitions/declarations must not be reported;
  * report shape and summary counters, ``--report`` path resolution relative
    to the build directory, and exit codes 0 / 1 / 2;
  * one optional end-to-end run over the current real cat build
    (``ignore/generated/rerun_full2/cat/cat_build``), skipped when that build
    is absent.  It asserts the known ``FUN_00105270`` too-few call sites and
    the ``FUN_001050b0`` mismatch are found.

The real-build test is read-only for the build: it writes its report into
``tmp_path``.  Nothing here needs gcc; proto_check is purely lexical.
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PLUGIN_DIR = ROOT / "plugins"
PLUGIN = PLUGIN_DIR / "proto_check.py"
sys.path.insert(0, str(PLUGIN_DIR))

import proto_check as pc  # noqa: E402

CAT_BUILD = ROOT / "ignore" / "generated" / "rerun_full2" / "cat" / "cat_build"


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _make_build(tmp_path, header, c_files, name="build"):
    """Create a temp build dir with function_prototypes.h and .c files."""
    build = tmp_path / name
    build.mkdir()
    (build / "function_prototypes.h").write_text(header, encoding="utf-8")
    for filename, text in c_files.items():
        (build / filename).write_text(text, encoding="utf-8")
    return build


def _line_of(text, source_line):
    """1-based line number of the first line whose stripped text matches."""
    target = source_line.strip()
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.strip() == target:
            return lineno
    raise AssertionError("source line not found: %r" % source_line)


# --------------------------------------------------------------------------- #
# Prototype parsing
# --------------------------------------------------------------------------- #


def test_parse_prototypes_multiline_void_variadic_and_function_pointer():
    header = (
        "/* extern int bogus(void); is inside a comment */\n"
        "#ifndef FUNCTION_PROTOTYPES_H\n"
        "#define FUNCTION_PROTOTYPES_H\n"
        "extern int f(int a,\n"
        "             int b);\n"
        "extern int g(void);\n"
        "extern int h(int a,...);\n"
        "extern int apply(int (*cb)(int, int), int x);\n"
        "extern char * FUN_00102eb0(char *p,int n);\n"
        "extern undefined8 a_global;\n"
        "#endif\n"
    )
    protos = pc.parse_prototypes(header)

    assert set(protos) == {"f", "g", "h", "apply", "FUN_00102eb0"}
    assert (protos["f"].fixed, protos["f"].variadic) == (2, False)
    assert (protos["g"].fixed, protos["g"].variadic) == (0, False)
    assert (protos["h"].fixed, protos["h"].variadic) == (1, True)
    # `int (*cb)(int, int)` is one parameter, not two.
    assert (protos["apply"].fixed, protos["apply"].variadic) == (2, False)
    assert (protos["FUN_00102eb0"].fixed,
            protos["FUN_00102eb0"].variadic) == (2, False)
    # A plain global declaration is not a function prototype.
    assert "a_global" not in protos
    assert "bogus" not in protos


def test_strip_noncode_preserves_offsets_and_blanks_noise():
    src = (
        'const char *s = "f(1)";\n'
        "char c = '\\'';\n"
        "/* f(2)\n"
        "   f(3) */\n"
        "// f(4)\n"
        "#define F_CALL(x) f(x)\n"
        "x = y;\n"
    )
    cleaned = pc.strip_noncode(src)

    assert len(cleaned) == len(src)
    assert cleaned.count("\n") == src.count("\n")
    assert "f(" not in cleaned
    assert "x = y;" in cleaned


def test_count_args_void_empty_and_nested():
    assert pc._count_args("") == 0
    assert pc._count_args("  ") == 0
    assert pc._count_args("void") == 0
    assert pc._count_args(" void ") == 0
    assert pc._count_args("(void)0") == 1       # cast inside an argument
    assert pc._count_args("f(1, 2), 3") == 2    # inner comma is not top level


# --------------------------------------------------------------------------- #
# Call-site scanning and rules
# --------------------------------------------------------------------------- #


def test_temp_build_reports_too_few_too_many_and_accepts_ok_calls(tmp_path):
    header = (
        "extern int f(int,int);\n"
        "extern int g(void);\n"
        "extern int h(int,...);\n"
    )
    calls = (
        "// f(1) in a comment must not count\n"
        "/* f(1, 2, 3) in a block comment must not count either */\n"
        "extern int f(int a, int b);\n"
        "int f(int a, int b) { return a + b; }\n"
        "int g(void) { return 0; }\n"
        "int h(int a, ...) { return a; }\n"
        "const char *msg = \"f(1) and f(\";\n"
        "#define F_CALL(x) f(x)\n"
        "\n"
        "void run(void) {\n"
        "  f(1);\n"
        "  f(1, 2, 3);\n"
        "  g();\n"
        "  h(1);\n"
        "  h();\n"
        "}\n"
    )
    build = _make_build(tmp_path, header, {"calls.c": calls})

    report = pc.check_build(build)

    assert set(report) == {"summary", "mismatches"}
    assert report["summary"] == {
        "files": 1,
        "prototypes": 3,
        "calls": 5,       # only the five real calls, noise is not counted
        "mismatches": 3,
        "too_few": 2,
        "too_many": 1,
    }
    assert report["mismatches"] == [
        {
            "file": "calls.c",
            "line": _line_of(calls, "f(1);"),
            "callee": "f",
            "expected": 2,
            "actual": 1,
            "kind": "TOO_FEW",
        },
        {
            "file": "calls.c",
            "line": _line_of(calls, "f(1, 2, 3);"),
            "callee": "f",
            "expected": 2,
            "actual": 3,
            "kind": "TOO_MANY",
        },
        {
            "file": "calls.c",
            "line": _line_of(calls, "h();"),
            "callee": "h",
            "expected": 1,
            "actual": 0,
            "kind": "TOO_FEW",
        },
    ]


def test_cross_line_call_and_function_pointer_parameter(tmp_path):
    header = (
        "extern int apply(int (*cb)(int,int), int x);\n"
        "extern int sum3(int a,int b,int c);\n"
    )
    calls = (
        "int inc(int x) { return x + 1; }\n"
        "int apply(int (*cb)(int,int), int x) { return cb(x, x); }\n"
        "int sum3(int a,int b,int c) { return a + b + c; }\n"
        "void run(void) {\n"
        "  apply(inc,\n"
        "        1);\n"
        "  apply(inc);\n"
        "  sum3(1,\n"
        "       2,\n"
        "       3);\n"
        "}\n"
    )
    build = _make_build(tmp_path, header, {"calls.c": calls})

    report = pc.check_build(build)

    # apply(inc, 1) and the three-line sum3(...) are OK; only apply(inc) is
    # too few.  The function-pointer parameter must not become two params.
    assert report["summary"] == {
        "files": 1,
        "prototypes": 2,
        "calls": 3,
        "mismatches": 1,
        "too_few": 1,
        "too_many": 0,
    }
    assert report["mismatches"] == [{
        "file": "calls.c",
        "line": _line_of(calls, "apply(inc);"),
        "callee": "apply",
        "expected": 2,
        "actual": 1,
        "kind": "TOO_FEW",
    }]


def test_variadic_accepts_extra_arguments(tmp_path):
    header = "extern int h(int a,...);\n"
    calls = (
        "int h(int a,...) { return a; }\n"
        "void run(void) {\n"
        "  h(1, 2, 3);\n"
        "  h();\n"
        "}\n"
    )
    build = _make_build(tmp_path, header, {"variadic.c": calls})

    report = pc.check_build(build)

    assert report["summary"]["calls"] == 2
    assert report["summary"]["mismatches"] == 1
    assert report["mismatches"][0]["callee"] == "h"
    assert report["mismatches"][0]["kind"] == "TOO_FEW"
    assert report["mismatches"][0]["actual"] == 0


def test_member_and_indirect_calls_are_not_counted(tmp_path):
    header = "extern int f(int a,int b);\n"
    calls = (
        "struct S { int (*f)(int, int); };\n"
        "void run(struct S *s) {\n"
        "  s->f(1);\n"
        "  (*s).f(1, 2);\n"
        "  (*s->f)(1);\n"
        "}\n"
    )
    build = _make_build(tmp_path, header, {"member.c": calls})

    report = pc.check_build(build)

    assert report["summary"]["calls"] == 0
    assert report["mismatches"] == []


def test_keywords_and_definitions_are_not_calls(tmp_path):
    header = "extern int f(int a,int b);\n"
    calls = (
        "int f(int a,int b) { return a + b; }\n"
        "void run(void) {\n"
        "  if (1) { }\n"
        "  while (0) { }\n"
        "  sizeof(int);\n"
        "  f(1, 2);\n"
        "}\n"
    )
    build = _make_build(tmp_path, header, {"keywords.c": calls})

    report = pc.check_build(build)

    assert report["summary"]["calls"] == 1
    assert report["mismatches"] == []


def test_single_string_or_char_argument_counts_as_one(tmp_path):
    # Regression: blanking the literal body must not erase the whole argument
    # list; `puts("x")` is one argument, not zero.
    header = (
        "extern int puts(const char *s);\n"
        "extern int putc(int c);\n"
    )
    calls = (
        "int puts(const char *s) { return 0; }\n"
        "int putc(int c) { return c; }\n"
        "void run(void) {\n"
        "  puts(\"hello\");\n"
        "  putc('x');\n"
        "  puts(\"a\" \"b\");\n"
        "}\n"
    )
    build = _make_build(tmp_path, header, {"literal.c": calls})

    report = pc.check_build(build)

    assert report["summary"]["calls"] == 3
    assert report["mismatches"] == []


# --------------------------------------------------------------------------- #
# CLI contract: report paths and exit codes
# --------------------------------------------------------------------------- #


def test_cli_exit_codes_and_report_paths(tmp_path):
    clean = _make_build(
        tmp_path,
        "extern int f(int a,int b);\n",
        {"clean.c": "int f(int a,int b) { return a + b; }\n"
                    "void run(void) { f(1, 2); }\n"},
        name="clean",
    )
    assert pc.main([str(clean)]) == 0
    default_report = clean / "proto_check.json"
    assert default_report.is_file()
    assert json.loads(default_report.read_text("utf-8"))["summary"]["mismatches"] == 0

    # Relative --report paths resolve against build_dir (link_stage convention).
    assert pc.main([str(clean), "--report", "reports/custom.json"]) == 0
    assert (clean / "reports" / "custom.json").is_file()

    bad = _make_build(
        tmp_path,
        "extern int f(int a,int b);\n",
        {"bad.c": "int f(int a,int b) { return a + b; }\n"
                  "void run(void) { f(1); }\n"},
        name="bad",
    )
    bad_report = tmp_path / "bad_report.json"
    assert pc.main([str(bad), "--report", str(bad_report)]) == 1
    assert json.loads(bad_report.read_text("utf-8"))["summary"]["too_few"] == 1

    # Input errors -> 2.
    assert pc.main([str(tmp_path / "does_not_exist")]) == 2
    empty = tmp_path / "empty"
    empty.mkdir()
    assert pc.main([str(empty)]) == 2


def test_cli_entrypoint_subprocess(tmp_path):
    build = _make_build(
        tmp_path,
        "extern int f(int a,int b);\n",
        {"bad.c": "int f(int a,int b) { return a + b; }\n"
                  "void run(void) { f(1, 2, 3); }\n"},
    )
    report_path = tmp_path / "subprocess_report.json"
    proc = subprocess.run(
        [sys.executable, str(PLUGIN), str(build), "--report", str(report_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    assert proc.returncode == 1
    assert report_path.is_file()
    data = json.loads(report_path.read_text("utf-8"))
    assert data["mismatches"][0]["kind"] == "TOO_MANY"
    assert data["mismatches"][0]["callee"] == "f"


# --------------------------------------------------------------------------- #
# Optional: the current real cat build
# --------------------------------------------------------------------------- #


@pytest.mark.skipif(not CAT_BUILD.is_dir(),
                    reason="real cat build not available")
def test_real_cat_build_finds_known_mismatches(tmp_path):
    report_path = tmp_path / "cat_proto_check.json"
    rc = pc.main([str(CAT_BUILD), "--report", str(report_path)])
    assert rc == 1

    data = json.loads(report_path.read_text("utf-8"))
    summary = data["summary"]
    assert summary["files"] == 77
    assert summary["prototypes"] >= 70
    assert summary["calls"] > 50
    assert summary["mismatches"] == len(data["mismatches"])
    assert 1 <= summary["mismatches"] <= 20
    assert summary["mismatches"] == summary["too_few"] + summary["too_many"]

    for mismatch in data["mismatches"]:
        assert set(mismatch) == {
            "file", "line", "callee", "expected", "actual", "kind"}
        assert mismatch["kind"] in {"TOO_FEW", "TOO_MANY"}
        assert isinstance(mismatch["line"], int) and mismatch["line"] > 0
        assert isinstance(mismatch["expected"], int)
        assert isinstance(mismatch["actual"], int)

    callees = {m["callee"] for m in data["mismatches"]}
    assert {"FUN_001050b0", "FUN_00105270"} <= callees

    # In this snapshot FUN_00105270 (2 fixed params) is called with one
    # argument twice; FUN_001050b0 is the reverse (5 fixed params, one
    # 7-argument call), i.e. TOO_MANY, and only its presence is asserted here.
    few = [m for m in data["mismatches"] if m["kind"] == "TOO_FEW"]
    assert any(m["callee"] == "FUN_00105270" for m in few)
    assert any(m["callee"] == "FUN_001049e0" for m in few)
