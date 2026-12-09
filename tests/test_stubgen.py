"""test_stubgen.py - unit tests for plugins/stubgen.py.

These tests use throw-away build directories (Makefile + prototypes + fake
.o files) and never invoke gcc/Ghidra.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN_DIR = os.path.join(os.path.dirname(HERE), "plugins")
sys.path.insert(0, PLUGIN_DIR)

import stubgen  # noqa: E402


GHIDRA_TYPES = """\
#ifndef GHIDRA_TYPES_H
#define GHIDRA_TYPES_H
typedef unsigned char undefined1;
typedef unsigned char byte;
typedef unsigned int uint;
typedef unsigned long ulong;
typedef int bool;
#endif
"""


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _make_build(tmp_path, srcs, prototypes, objects=(), c_bodies=None,
                headers=None):
    """Create a minimal decompile_helper-style build directory."""
    build = tmp_path / "build"
    build.mkdir(parents=True)
    _write(
        build / "Makefile",
        "CC = gcc\nCFLAGS = -w -I.\nSRCS = %s\n" % " ".join(srcs),
    )
    _write(
        build / "function_prototypes.h",
        "#ifndef FUNCTION_PROTOTYPES_H\n#define FUNCTION_PROTOTYPES_H\n\n"
        "%s\n\n#endif\n" % prototypes,
    )
    base_headers = {
        "ghidra_types.h": GHIDRA_TYPES,
        "compat.h": "#ifndef COMPAT_H\n#define COMPAT_H\n#endif\n",
        "globals.h": "#ifndef GLOBALS_H\n#define GLOBALS_H\n#endif\n",
    }
    if headers:
        base_headers.update(headers)
    for name, text in base_headers.items():
        _write(build / name, text)
    for src in srcs:
        body = (c_bodies or {}).get(src, "/* placeholder for %s */\n" % src)
        _write(build / src, body)
    for obj in objects:
        _write(build / obj, "")
    return build


def _run(build, *args):
    return stubgen.main([str(build), *args])


def _manifest(build, out_name="stubgen"):
    path = build / out_name / "stub_manifest.json"
    return json.loads(path.read_text(encoding="utf-8"))


def _stubs(build, out_name="stubgen"):
    return (build / out_name / "stubs.c").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# end-to-end stub generation
# ---------------------------------------------------------------------------


def test_missing_object_makes_unit_fail(tmp_path):
    """a.c/b.c exist, only b.o does: a.c fails, b.c does not."""
    build = _make_build(
        tmp_path,
        ["a.c", "b.c", "C.c", "D.c", "E.c", "data_defs.c"],
        "extern void a(void);\n"
        "extern int b(int);\n"
        "extern struct S C(void);\n"
        "extern void D(int, ...);\n"
        "extern void E(void) __attribute__((noreturn));\n",
        objects=["b.o"],
    )
    assert _run(build) == 0
    out = build / "stubgen"
    stubs = _stubs(build)

    assert "__attribute__((weak)) void a(void)" in stubs
    assert "__attribute__((weak)) void D(int, ...)" in stubs
    assert "__attribute__((weak)) void E(void)" in stubs
    assert "__attribute__((weak)) int b(int)" not in stubs  # b.c compiled

    manifest = _manifest(build)
    by_file = {entry["file"]: entry for entry in manifest}
    assert by_file["a.c"]["status"] == "stub"
    assert by_file["C.c"]["status"] == "skipped_incomplete"
    assert "incomplete" in by_file["C.c"]["reason"]
    assert by_file["C.c"]["signature"] == "struct S C(void)"
    assert by_file["D.c"]["status"] == "stub"
    assert by_file["E.c"]["status"] == "stub"
    assert "b.c" not in by_file          # b.o exists -> not a failure
    assert "data_defs.c" not in by_file  # excluded by contract
    assert len(manifest) == 4

    assert (out / "stub_runtime.c").is_file()
    assert (out / "stub_runtime.h").is_file()
    assert (out / "harness_main.c").is_file()  # no main in this build


def test_all_failed_functions_get_weak_stubs(tmp_path):
    """Every failed function with a prototype becomes one weak definition."""
    build = _make_build(
        tmp_path,
        ["A.c", "B.c", "C.c", "D.c", "E.c", "E2.c", "good.c", "data_defs.c"],
        "extern void A(void);\n"
        "extern int B(int);\n"
        "extern struct S C(void);\n"
        "extern void D(int, ...);\n"
        "extern void E(void) __attribute__((noreturn));\n"
        "extern void E2(void) __attribute__((noreturn));\n",
        objects=["good.o"],
    )
    assert _run(build) == 0
    out = build / "stubgen"
    stubs = _stubs(build)

    # Every failed function with a usable prototype gets one weak definition.
    assert "__attribute__((weak)) void A(void)" in stubs
    assert "__attribute__((weak)) int B(int)" in stubs
    assert "__attribute__((weak)) void D(int, ...)" in stubs
    assert "__attribute__((weak)) void E(void)" in stubs
    assert "__attribute__((weak)) void E2(void)" in stubs
    assert stubs.count("__attribute__((weak))") == 5
    assert "good" not in stubs

    # void / scalar / noreturn / vararg bodies
    assert 'stub_hit("A");\n    return;' in stubs
    assert 'stub_hit("B");\n    return (int){0};' in stubs
    assert 'stub_hit("E");\n    abort();' in stubs
    assert 'stub_hit("E2");\n    abort();' in stubs

    # struct S has no definition anywhere -> no bad code is emitted.
    assert "struct S" not in stubs

    manifest = _manifest(build)
    by_file = {entry["file"]: entry for entry in manifest}
    for src in ("A.c", "B.c", "D.c", "E.c", "E2.c"):
        assert by_file[src]["status"] == "stub"
    assert by_file["C.c"]["status"] == "skipped_incomplete"
    assert by_file["C.c"]["signature"] == "struct S C(void)"
    assert "good.c" not in by_file
    assert "data_defs.c" not in by_file
    assert len(manifest) == 6

    runtime = (out / "stub_runtime.c").read_text(encoding="utf-8")
    assert 'getenv("STUB_LOG")' in runtime
    assert 'fopen(log_path, "a")' in runtime
    assert "[STUB] %s" in runtime
    assert (out / "harness_main.c").is_file()

    # Required include set for the stub translation unit.
    assert '#include "ghidra_types.h"' in stubs
    assert '#include "compat.h"' in stubs
    assert '#include "function_prototypes.h"' in stubs
    assert "#include <string.h>" not in stubs  # only needed for memset


def test_complete_struct_and_typedef_returns_are_zero_initialised(tmp_path):
    headers = {
        "ghidra_types.h": GHIDRA_TYPES + (
            "struct P { int x; int y; };\n"
            "union U { int i; char c; };\n"
            "typedef struct { int v; } WType;\n"
            "typedef struct fwd FwdType;\n"
        ),
    }
    build = _make_build(
        tmp_path,
        ["P.c", "GetU.c", "GetW.c", "GetF.c", "Q.c"],
        "extern struct P P(void);\n"
        "extern union U GetU(void);\n"
        "extern WType GetW(void);\n"
        "extern FwdType GetF(void);\n"
        "extern struct Q Q(void);\n",
        headers=headers,
    )
    assert _run(build) == 0
    stubs = _stubs(build)

    assert "#include <string.h>" in stubs
    assert "__attribute__((weak)) struct P P(void)" in stubs
    assert "struct P stub_ret;" in stubs
    assert "memset(&stub_ret, 0, sizeof(stub_ret));" in stubs
    assert "return stub_ret;" in stubs
    assert "__attribute__((weak)) union U GetU(void)" in stubs
    assert "union U stub_ret;" in stubs
    assert "__attribute__((weak)) WType GetW(void)" in stubs
    assert "WType stub_ret;" in stubs
    assert "GetF" not in stubs
    assert "GetQ" not in stubs

    by_file = {entry["file"]: entry for entry in _manifest(build)}
    assert by_file["P.c"]["status"] == "stub"
    assert by_file["GetU.c"]["status"] == "stub"
    assert by_file["GetW.c"]["status"] == "stub"
    assert by_file["GetF.c"]["status"] == "skipped_incomplete"
    assert by_file["Q.c"]["status"] == "skipped_incomplete"


def test_pointer_return_uses_null_cast(tmp_path):
    build = _make_build(tmp_path, ["P.c"], "extern void *P(int);\n")
    assert _run(build) == 0
    stubs = _stubs(build)
    assert "__attribute__((weak)) void * P(int)" in stubs
    assert "return (void *){0};" in stubs


def test_array_return_is_skipped_incomplete(tmp_path):
    build = _make_build(tmp_path, ["Arr.c"], "extern undefined1 [16] Arr(void);\n")
    assert _run(build) == 0
    assert "__attribute__((weak))" not in _stubs(build)
    entry = _manifest(build)[0]
    assert entry["status"] == "skipped_incomplete"
    assert "array return type" in entry["reason"]


def test_no_prototype_is_skipped_no_proto(tmp_path):
    build = _make_build(tmp_path, ["nope.c"], "extern void A(void);\n")
    assert _run(build) == 0
    assert "nope" not in _stubs(build)
    manifest = _manifest(build)
    assert manifest == [{
        "name": "nope",
        "file": "nope.c",
        "status": "skipped_no_proto",
        "signature": None,
        "reason": "no extern prototype for nope in function_prototypes.h",
    }]


def test_duplicate_prototypes_and_sources_generate_once(tmp_path):
    build = _make_build(
        tmp_path,
        ["A.c", "A.c"],
        "extern int A(void);\nextern int A(void);\n",
    )
    assert _run(build) == 0
    assert _stubs(build).count("__attribute__((weak))") == 1
    assert len(_manifest(build)) == 1


# ---------------------------------------------------------------------------
# prototype parsing
# ---------------------------------------------------------------------------


def test_split_top_level_respects_function_pointers_and_varargs():
    assert stubgen.split_top_level("int a, char (*f)(int, char), ...") == [
        "int a", "char (*f)(int, char)", "...",
    ]
    assert stubgen.split_top_level("undefined1 (*p) [16], int x") == [
        "undefined1 (*p) [16]", "int x",
    ]


def test_bare_noreturn_return_type():
    """Ghidra sometimes prints `noreturn` as a return-type prefix."""
    proto = stubgen.parse_prototypes("extern noreturn void E(void);\n")[0]
    assert proto["ret"] == "void"
    assert proto["noreturn"] is True
    assert proto["signature"] == "noreturn void E(void)"


def test_multiline_and_function_pointer_prototypes(tmp_path):
    text = (
        "extern void A(void);\n"
        "extern int\n"
        "Mixed(int first,\n"
        "      int (*cb)(int, int),\n"
        "      char *name);\n"
        "extern void Vararg(int a,\n"
        "                   ...);\n"
        "extern void Arr(undefined1 (*p) [16]);\n"
    )
    protos = {p["name"]: p for p in stubgen.parse_prototypes(text)}
    assert set(protos) == {"A", "Mixed", "Vararg", "Arr"}
    assert protos["A"]["params"] == "void"
    assert protos["Mixed"]["ret"] == "int"
    assert protos["Mixed"]["params"] == "int first, int (*cb)(int, int), char *name"
    assert protos["Vararg"]["params"] == "int a, ..."
    assert protos["Arr"]["params"] == "undefined1 (*p) [16]"
    assert protos["Mixed"]["signature"] == (
        "int Mixed(int first, int (*cb)(int, int), char *name)"
    )

    # The same declarations also survive end-to-end generation.
    build = _make_build(
        tmp_path / "gen", ["Mixed.c", "Vararg.c"], text,
    )
    assert _run(build) == 0
    stubs = _stubs(build)
    assert ("__attribute__((weak)) int Mixed("
            "int first, int (*cb)(int, int), char *name)" in stubs)
    assert "__attribute__((weak)) void Vararg(int a, ...)" in stubs


def test_parse_makefile_srcs_handles_continuation(tmp_path):
    makefile = tmp_path / "Makefile"
    _write(
        makefile,
        "CC = gcc\n"
        "SRCS = a.c \\\n"
        "       b.c data_defs.c\n"
        "OBJS = $(SRCS:.c=.o)\n",
    )
    assert stubgen.parse_makefile_srcs(makefile) == ["a.c", "b.c", "data_defs.c"]


# ---------------------------------------------------------------------------
# harness main
# ---------------------------------------------------------------------------


def test_harness_main_generated_only_without_main(tmp_path):
    no_main = _make_build(
        tmp_path / "no_main", ["x.c"], "extern void helper(void);\n",
        objects=["x.o"],
        c_bodies={"x.c": "void helper(void) { }\n"},
    )
    assert _run(no_main) == 0
    harness = no_main / "stubgen" / "harness_main.c"
    assert harness.is_file()
    assert "int main(void)" in harness.read_text(encoding="utf-8")

    # main() in a comment or string literal must not suppress the harness.
    comment_only = _make_build(
        tmp_path / "comment_only", ["c.c"], "extern void helper(void);\n",
        objects=["c.o"],
        c_bodies={"c.c": (
            '/* int main(void) { return 0; } */\n'
            'const char *s = "main(";\n'
            "void helper(void) { }\n"
        )},
    )
    assert _run(comment_only) == 0
    assert (comment_only / "stubgen" / "harness_main.c").is_file()

    with_main = _make_build(
        tmp_path / "with_main", ["y.c"], "extern void helper(void);\n",
        objects=["y.o"],
        c_bodies={"y.c": (
            "void helper(void) { }\n"
            "int main(int argc, char **argv) { (void)argc; (void)argv; return 0; }\n"
        )},
    )
    # Stale harness from an earlier run must be removed once main exists.
    (with_main / "stubgen").mkdir()
    (with_main / "stubgen" / "harness_main.c").write_text("stale", encoding="utf-8")
    assert _run(with_main) == 0
    assert not (with_main / "stubgen" / "harness_main.c").exists()

    # main() declared in function_prototypes.h also counts.
    proto_main = _make_build(
        tmp_path / "proto_main", ["z.c"],
        "extern int main(int argc, char **argv);\n",
        objects=["z.o"],
        c_bodies={"z.c": "/* no main here */\n"},
    )
    assert _run(proto_main) == 0
    assert not (proto_main / "stubgen" / "harness_main.c").exists()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def test_json_summary_and_custom_out_dir(tmp_path, capsys):
    build = _make_build(tmp_path, ["A.c", "nope.c"], "extern int A(void);\n")
    custom = tmp_path / "custom_out"
    assert stubgen.main([str(build), "--out-dir", str(custom), "--json"]) == 0
    captured = capsys.readouterr()
    summary = json.loads(captured.out)
    assert summary["stub_count"] == 1
    assert summary["skipped_count"] == 1
    assert summary["failed_count"] == 2
    assert summary["harness_main"] is True
    assert len(summary["manifest"]) == 2
    assert (custom / "stubs.c").is_file()
    assert (custom / "stub_manifest.json").is_file()
    assert not (build / "stubgen").exists()


def test_cli_errors(tmp_path, capsys):
    assert stubgen.main([str(tmp_path / "missing")]) == 1
    assert "not found" in capsys.readouterr().err

    empty = tmp_path / "empty"
    empty.mkdir()
    assert stubgen.main([str(empty)]) == 1
    assert "no Makefile" in capsys.readouterr().err
