"""Tests for plugins/link_stage.py (M0 link gate).

Covers pure helpers (Makefile SRCS parsing, linker undefined parsing, data-stub
name matching, compat header rendering) and end-to-end links in temporary build
directories.  End-to-end tests need a working gcc; on Windows that means WSL
gcc, so they are skipped when the toolchain is unavailable.

The fake stubgen lives only in the test temp directory: link_stage calls the
stubgen CLI, so a minimal stand-in is enough to exercise the link gate.  When
the real plugins/stubgen.py exists, one additional test uses it unchanged.
"""

import json
import platform
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
PLUGIN_DIR = HERE.parent / "plugins"
sys.path.insert(0, str(PLUGIN_DIR))

import link_stage as ls  # noqa: E402


# --------------------------------------------------------------------------- #
# Environment helpers
# --------------------------------------------------------------------------- #


def _toolchain_available() -> bool:
    if platform.system() == "Windows":
        if shutil.which("wsl") is None:
            return False
        cmd = ["wsl", "-e", "gcc", "--version"]
    else:
        if shutil.which("gcc") is None:
            return False
        cmd = ["gcc", "--version"]
    try:
        return subprocess.run(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60
        ).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


HAVE_TOOLCHAIN = _toolchain_available()
needs_gcc = pytest.mark.skipif(
    not HAVE_TOOLCHAIN, reason="gcc (wsl gcc on Windows) not available"
)

REQUIRED_REPORT_KEYS = {
    "link_ok",
    "exe",
    "exe_size",
    "stub_count",
    "failed_count",
    "main_added",
    "data_stubs",
    "intrinsic_stubs",
    "unresolved",
}


def _compile(build_dir: Path, name: str) -> Path:
    """Compile one test source with the same toolchain link_stage uses."""
    src = build_dir / name
    obj = src.with_suffix(".o")
    cmd = ls.gcc_command(
        ["-c", ls.tool_path(src), "-o", ls.tool_path(obj)]
    )
    proc = subprocess.run(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, encoding="utf-8", errors="replace",
    )
    assert proc.returncode == 0, "gcc failed for %s:\n%s" % (name, proc.stdout)
    return obj


def _write_headers(build_dir: Path, prototypes: str = "") -> None:
    """Minimal ghidra build headers (the real ones come from decompile_helper)."""
    (build_dir / "ghidra_types.h").write_text(
        "#ifndef GHIDRA_TYPES_H\n"
        "#define GHIDRA_TYPES_H\n"
        "typedef unsigned char undefined1;\n"
        "typedef unsigned long long undefined8;\n"
        "#endif\n",
        encoding="utf-8",
    )
    (build_dir / "compat.h").write_text(
        "#ifndef COMPAT_H\n#define COMPAT_H\n#endif\n", encoding="utf-8"
    )
    (build_dir / "function_prototypes.h").write_text(
        "#ifndef FUNCTION_PROTOTYPES_H\n"
        "#define FUNCTION_PROTOTYPES_H\n" + prototypes + "\n#endif\n",
        encoding="utf-8",
    )
    (build_dir / "globals.h").write_text(
        "#ifndef GLOBALS_H\n#define GLOBALS_H\n#endif\n", encoding="utf-8"
    )


def _write_makefile(build_dir: Path, srcs) -> None:
    (build_dir / "Makefile").write_text(
        "CC = gcc\n"
        "CFLAGS = -w -include ghidra_types.h -include compat.h "
        "-include function_prototypes.h -include globals.h -I.\n"
        "SRCS = " + " ".join(srcs) + "\n"
        "OBJS = $(SRCS:.c=.o)\n"
        "\n"
        "rebuilt.exe: $(OBJS)\n"
        "\t$(CC) -o $@ $(OBJS)\n"
        "\n"
        "%.o: %.c ghidra_types.h compat.h function_prototypes.h globals.h\n"
        "\t$(CC) $(CFLAGS) -c $< -o $@\n"
        "\n"
        ".PHONY: clean\n"
        "clean:\n"
        "\trm -f $(OBJS) rebuilt.exe\n",
        encoding="utf-8",
    )


def _fake_stubgen() -> str:
    """A minimal CLI-compatible stubgen that stubs foo() only."""
    return (
        "import json, sys\n"
        "from pathlib import Path\n"
        "build = Path(sys.argv[1])\n"
        "stub = build / 'stubgen'\n"
        "stub.mkdir(parents=True, exist_ok=True)\n"
        "(stub / 'stubs.c').write_text(\n"
        "    'void foo(void) __attribute__((weak));\\n'\n"
        "    'void foo(void) { }\\n', encoding='utf-8')\n"
        "(stub / 'stub_runtime.c').write_text(\n"
        "    '/* fake stub runtime */\\n', encoding='utf-8')\n"
        "(stub / 'stub_manifest.json').write_text(json.dumps([\n"
        "    {'name': 'foo', 'file': 'foo.c', 'status': 'stub',\n"
        "     'signature': 'void foo(void)', 'reason': 'compile_failed'}\n"
        "]), encoding='utf-8')\n"
    )


# --------------------------------------------------------------------------- #
# Pure unit tests
# --------------------------------------------------------------------------- #


def test_parse_makefile_srcs_with_continuation():
    text = (
        "CC = gcc\n"
        "CFLAGS = -w -include ghidra_types.h\n"
        "SRCS = a.c b.c \\\n"
        "       c.c data_defs.c\n"
        "OBJS = $(SRCS:.c=.o)\n"
    )
    assert ls.parse_makefile_srcs(text) == [
        "a.c",
        "b.c",
        "c.c",
        "data_defs.c",
    ]


def test_parse_makefile_srcs_append_and_replace():
    text = (
        "SRCS = a.c b.c\n"
        "SRCS += c.c\n"
        "SRCS ?= ignored.c\n"
        "SRCS := d.c e.c\n"
    )
    assert ls.parse_makefile_srcs(text) == ["d.c", "e.c"]


def test_parse_makefile_srcs_requires_assignment():
    with pytest.raises(ValueError):
        ls.parse_makefile_srcs("CC = gcc\nCFLAGS = -w\n")


def test_parse_makefile_srcs_ignores_comments():
    text = "SRCS = a.c # keep me? no\n# SRCS = hidden.c\nSRCS += b.c\n"
    assert ls.parse_makefile_srcs(text) == ["a.c", "b.c"]


def test_collect_objects_excludes_data_defs_from_missing(tmp_path):
    (tmp_path / "a.o").write_bytes(b"")
    (tmp_path / "data_defs.o").write_bytes(b"")
    (tmp_path / "data_defs.c").write_text("int data;\n", encoding="utf-8")

    objs, missing = ls.collect_objects(
        tmp_path, ["a.c", "b.c", "data_defs.c"]
    )
    assert [p.name for p in objs] == ["a.o", "data_defs.o"]
    assert missing == ["b.c"]


def test_is_data_defs_basename_only():
    assert ls.is_data_defs("data_defs.c")
    assert ls.is_data_defs("sub/data_defs.c")
    assert not ls.is_data_defs("data_defs_extra.c")


def test_parse_linker_undefined_counts_and_quotes():
    text = (
        "/usr/bin/ld: a.o: in function `FUN_1':\n"
        "a.c:(.text+0x1): undefined reference to `foo'\n"
        "a.c:(.text+0x2): undefined reference to `foo'\n"
        "/usr/bin/ld: b.o: undefined reference to `bar'\n"
        "/usr/bin/ld: c.o: undefined reference to \u2018qux\u2019\n"
        "ld.lld: error: undefined symbol: baz\n"
    )
    counts = ls.parse_linker_undefined(text)
    assert counts["foo"] == 2
    assert counts["bar"] == 1
    assert counts["qux"] == 1
    assert counts["baz"] == 1


def test_parse_linker_undefined_empty():
    assert ls.parse_linker_undefined("gcc: all good\n") == {}


def test_parse_nm_output_subtracts_defined():
    text = (
        "a.o:\n"
        "0000000000000000 T defined_here\n"
        "                 U missing\n"
        "                 U defined_here\n"
        "b.o:\n"
        "0000000000000000 B data_obj\n"
        "                 U missing\n"
    )
    counts = ls.parse_nm_output(text)
    assert counts["missing"] == 2
    assert "defined_here" not in counts
    assert "data_obj" not in counts


@pytest.mark.parametrize(
    "name",
    [
        "iRam00000000001040a4",
        "uRam00000000001040a8",
        "pcRam00000000001040a0",
        "Ram00000000001040a0",
        "switchD_0010164e_switchdataD_00104020",
    ],
)
def test_is_data_stub_name_positive(name):
    assert ls.is_data_stub_name(name)


@pytest.mark.parametrize(
    "name",
    [
        "DAT_00104010",
        "FUN_00101330",
        "SUB168",
        "ZEXT816",
        "CONCAT26",
        "iRamzz",
        "Ram",
        "switchD_0010164e",
    ],
)
def test_is_data_stub_name_negative(name):
    assert not ls.is_data_stub_name(name)


def test_render_data_stubs():
    text = ls.render_data_stubs(
        ["pcRam00000000001040a8", "switchD_1_switchdataD_2"]
    )
    assert (
        "unsigned long long pcRam00000000001040a8 "
        "__attribute__((weak)) = 0;" in text
    )
    assert (
        "unsigned long long switchD_1_switchdataD_2 "
        "__attribute__((weak)) = 0;" in text
    )


def test_render_compat_header_sub168_accepts_int128_and_pointers():
    text = ls.render_compat_header({"SUB168", "ZEXT816"})
    assert "__attribute__((weak))" in text
    assert "SUB168" in text and "ZEXT816" in text
    assert "_Generic" in text
    assert "memcpy" in text
    assert "__int128" in text
    # declared markers are what read_intrinsic_names() round-trips
    assert "/* M0_INTRINSIC: SUB168 */" in text
    assert "/* M0_INTRINSIC: ZEXT816 */" in text


def test_render_compat_header_ignores_unknown_intrinsics():
    text = ls.render_compat_header({"SUB1612"})
    assert "M0_INTRINSIC" not in text
    # helpers may exist, but no weak SUB1612 definition is invented
    assert "__attribute__((weak)) unsigned" not in text


def test_read_generated_stub_names_roundtrip(tmp_path):
    stub_dir = tmp_path / "stubgen"
    stub_dir.mkdir()
    ls.write_data_stubs(stub_dir, {"pcRam00000000001040a8"})
    ls.write_compat(stub_dir, {"SUB168"})
    assert ls.read_data_stub_names(stub_dir) == {"pcRam00000000001040a8"}
    assert ls.read_intrinsic_names(stub_dir) == {"SUB168"}


def test_count_manifest_stubs(tmp_path):
    stub_dir = tmp_path / "stubgen"
    stub_dir.mkdir()
    (stub_dir / "stub_manifest.json").write_text(
        json.dumps(
            [
                {"name": "a", "status": "stub"},
                {"name": "b", "status": "skipped_no_proto"},
                {"name": "c", "status": "stub"},
            ]
        ),
        encoding="utf-8",
    )
    assert ls.count_manifest_stubs(stub_dir) == 2
    (stub_dir / "stub_manifest.json").write_text("{not json", encoding="utf-8")
    assert ls.count_manifest_stubs(stub_dir) == 0


def test_link_stage_missing_makefile_writes_failed_report(tmp_path):
    rc = ls.main([str(tmp_path)])
    assert rc == 1
    report = json.loads((tmp_path / "link_report.json").read_text("utf-8"))
    assert report["link_ok"] is False
    assert REQUIRED_REPORT_KEYS <= set(report)
    assert report["unresolved"] == []


# --------------------------------------------------------------------------- #
# End-to-end link tests
# --------------------------------------------------------------------------- #


@needs_gcc
def test_link_stage_with_fake_stubgen(tmp_path, monkeypatch):
    build = tmp_path / "build"
    build.mkdir()
    _write_headers(build, "extern void foo(void);\n")
    (build / "main.c").write_text(
        "extern void foo(void);\n"
        "int main(void) { foo(); return 0; }\n",
        encoding="utf-8",
    )
    _compile(build, "main.c")
    _write_makefile(build, ["main.c", "foo.c"])

    fake = tmp_path / "fake_stubgen.py"
    fake.write_text(_fake_stubgen(), encoding="utf-8")
    monkeypatch.setattr(ls, "STUBGEN_PATH", fake)

    rc = ls.main(
        [
            str(build),
            "--out-exe",
            "custom_rebuilt.exe",
            "--report",
            "reports/link.json",
            "--allow-stubs",
        ]
    )
    assert rc == 0

    report = json.loads(
        (build / "reports" / "link.json").read_text("utf-8")
    )
    assert REQUIRED_REPORT_KEYS <= set(report)
    assert report["link_ok"] is True
    assert report["exe_size"] > 0
    assert Path(report["exe"]).name == "custom_rebuilt.exe"
    assert Path(report["exe"]).is_file()
    assert report["failed_count"] == 1
    assert report["stub_count"] == 1
    assert report["main_added"] is False
    assert report["data_stubs"] == []
    assert report["intrinsic_stubs"] == []
    assert report["unresolved"] == []
    assert report["unresolved_detail"] == []
    # the fake stub was really compiled into the executable
    exe = Path(report["exe"])
    assert exe.stat().st_size > 0


@needs_gcc
def test_link_stage_generates_main_harness(tmp_path, monkeypatch):
    build = tmp_path / "build"
    build.mkdir()
    _write_headers(build)
    (build / "f.c").write_text(
        "int probe(void) { return 0; }\n", encoding="utf-8"
    )
    _compile(build, "f.c")
    _write_makefile(build, ["f.c"])
    monkeypatch.delenv("LINK_STAGE_STUBGEN", raising=False)

    rc = ls.main([str(build), "--allow-synthetic-main"])
    assert rc == 0

    report = json.loads((build / "link_report.json").read_text("utf-8"))
    assert report["link_ok"] is True
    assert report["main_added"] is True
    assert report["failed_count"] == 0
    assert (build / "stubgen" / "harness_main.c").read_text(
        "utf-8"
    ) == "int main(void){return 0;}\n"
    assert report["unresolved"] == []


@needs_gcc
def test_link_stage_generates_data_and_intrinsic_stubs(tmp_path, monkeypatch):
    build = tmp_path / "build"
    build.mkdir()
    _write_headers(build)
    (build / "f.c").write_text(
        "extern unsigned long long pcRam00000000001040a8;\n"
        "extern unsigned long long SUB168(unsigned long long, int);\n"
        "int probe(void) {\n"
        "    return (int)(pcRam00000000001040a8 + SUB168(1, 0));\n"
        "}\n",
        encoding="utf-8",
    )
    (build / "main.c").write_text(
        "int probe(void);\n"
        "int main(void) { return probe(); }\n",
        encoding="utf-8",
    )
    _compile(build, "f.c")
    _compile(build, "main.c")
    _write_makefile(build, ["main.c", "f.c"])
    monkeypatch.delenv("LINK_STAGE_STUBGEN", raising=False)

    rc = ls.main([str(build), "--allow-stubs"])
    assert rc == 0

    report = json.loads((build / "link_report.json").read_text("utf-8"))
    assert report["link_ok"] is True
    assert report["main_added"] is False
    assert report["failed_count"] == 0
    assert report["data_stubs"] == ["pcRam00000000001040a8"]
    assert report["intrinsic_stubs"] == ["SUB168"]
    assert report["unresolved"] == []
    assert (build / "stubgen" / "data_stubs.c").is_file()
    compat = (build / "stubgen" / "compat_m0.h").read_text("utf-8")
    assert "__attribute__((weak)) unsigned long long SUB168(" in compat


@needs_gcc
def test_link_stage_reports_unresolved_and_exits_2(tmp_path, monkeypatch):
    build = tmp_path / "build"
    build.mkdir()
    _write_headers(build)
    (build / "f.c").write_text(
        "extern int totally_undefined_symbol(int);\n"
        "int probe(void) { return totally_undefined_symbol(1); }\n",
        encoding="utf-8",
    )
    (build / "main.c").write_text(
        "int probe(void);\n"
        "int main(void) { return probe(); }\n",
        encoding="utf-8",
    )
    _compile(build, "f.c")
    _compile(build, "main.c")
    _write_makefile(build, ["main.c", "f.c"])
    # a stale artifact must not be reported as this run's output
    (build / "rebuilt_stub.exe").write_bytes(b"stale")
    monkeypatch.delenv("LINK_STAGE_STUBGEN", raising=False)

    rc = ls.main([str(build)])
    assert rc == 2

    report = json.loads((build / "link_report.json").read_text("utf-8"))
    assert report["link_ok"] is False
    assert report["exe_size"] == 0
    assert not Path(report["exe"]).exists()
    assert "totally_undefined_symbol" in report["unresolved"]
    detail = {item["name"]: item["count"] for item in report["unresolved_detail"]}
    assert detail["totally_undefined_symbol"] >= 1
    assert (build / "link_report.json").is_file()

    # the nm fallback subtracts cross-object definitions
    nm_counts = ls.nm_undefined([build / "f.o", build / "main.o"])
    assert "totally_undefined_symbol" in nm_counts
    assert "main" not in nm_counts
    assert "probe" not in nm_counts


REAL_STUBGEN = PLUGIN_DIR / "stubgen.py"


@pytest.mark.skipif(
    not REAL_STUBGEN.is_file(), reason="plugins/stubgen.py not available yet"
)
@needs_gcc
def test_link_stage_with_real_stubgen(tmp_path, monkeypatch):
    build = tmp_path / "build"
    build.mkdir()
    _write_headers(build, "extern void foo(void);\n")
    (build / "main.c").write_text(
        "extern void foo(void);\n"
        "int main(void) { foo(); return 0; }\n",
        encoding="utf-8",
    )
    _compile(build, "main.c")
    _write_makefile(build, ["main.c", "foo.c"])
    monkeypatch.delenv("LINK_STAGE_STUBGEN", raising=False)
    monkeypatch.setattr(ls, "STUBGEN_PATH", REAL_STUBGEN)

    rc = ls.main([str(build), "--allow-stubs"])
    assert rc == 0

    report = json.loads((build / "link_report.json").read_text("utf-8"))
    assert report["link_ok"] is True
    assert report["failed_count"] == 1
    assert report["stub_count"] == 1
    assert report["main_added"] is False
    assert report["unresolved"] == []
    assert Path(report["exe"]).is_file()
