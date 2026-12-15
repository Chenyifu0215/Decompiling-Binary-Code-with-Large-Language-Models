"""Tests for the M2 data-override mechanism in plugins/link_stage.py.

Covers:
  * ``read_data_overrides`` -- missing, malformed and valid
    ``stubgen/data_overrides.json``;
  * rewriting of the generated ``stubgen/data_stubs.c`` and
    ``stubgen/decl_data_stubs.S``: overridden names are removed, unrelated
    names are kept;
  * overridden names are not re-stubbed from the linker's undefined list by
    any runtime fallback (Ram/declared data, missing functions, intrinsics,
    prototyped functions);
  * ``stubgen/recovered*.S`` is compiled by ``compile_stub_sources`` and its
    strong definitions satisfy the link (end-to-end through gcc / WSL gcc).

End-to-end tests are skipped when gcc (WSL gcc on Windows) is unavailable.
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


def _write_headers(build_dir: Path, prototypes: str = "") -> None:
    """Minimal Ghidra build headers (the real ones come from decompile_helper)."""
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
        "SRCS = " + " ".join(srcs) + "\n"
        "OBJS = $(SRCS:.c=.o)\n"
        "\n"
        "rebuilt.exe: $(OBJS)\n"
        "\t$(CC) -o $@ $(OBJS)\n",
        encoding="utf-8",
    )


def _compile(build_dir: Path, name: str) -> Path:
    """Compile one test source with the toolchain link_stage uses."""
    src = build_dir / name
    obj = src.with_suffix(".o")
    cmd = ls.gcc_command(["-c", ls.tool_path(src), "-o", ls.tool_path(obj)])
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=300,
    )
    assert proc.returncode == 0, "gcc failed for %s:\n%s" % (name, proc.stdout)
    return obj


def _run_exe(exe, *args) -> subprocess.CompletedProcess:
    """Run an executable built by link_stage (through WSL on Windows)."""
    exe = Path(exe)
    if platform.system() == "Windows":
        cmd = ["wsl", "-e", ls.tool_path(exe)] + list(args)
    else:
        cmd = [str(exe)] + list(args)
    return subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=300,
    )


def _write_overrides(stub_dir: Path, names) -> None:
    stub_dir.mkdir(parents=True, exist_ok=True)
    (stub_dir / "data_overrides.json").write_text(
        json.dumps({"defined": list(names)}), encoding="utf-8"
    )


def _build_dir(tmp_path: Path) -> Path:
    build = tmp_path / "build"
    build.mkdir()
    return build


#: Assembly strong definitions used by the filtering test: 5 + 7 = 12.
RECOVERED_TWO_DATA = """\
/* recovered data objects for the data-override tests */
.section .data,"aw",@progbits

.globl override_ram
.type override_ram, @object
.size override_ram, 8
override_ram:
    .quad 5

.globl override_decl
.type override_decl, @object
.size override_decl, 8
override_decl:
    .quad 7

.section .note.GNU-stack,"",@progbits
"""


# --------------------------------------------------------------------------- #
# read_data_overrides
# --------------------------------------------------------------------------- #


def test_read_data_overrides_missing_file_is_empty(tmp_path):
    stub_dir = tmp_path / "stubgen"
    stub_dir.mkdir()
    assert ls.read_data_overrides(stub_dir) == set()
    assert ls.read_data_overrides(tmp_path / "does_not_exist") == set()


def test_read_data_overrides_malformed_file_is_empty(tmp_path):
    stub_dir = tmp_path / "stubgen"
    stub_dir.mkdir()
    path = stub_dir / "data_overrides.json"

    for text in (
        "{not json",          # broken JSON
        "[]",                 # not an object
        '"defined"',          # not an object
        '{"defined": "X"}',   # not a list
        '{"defined": 3}',     # not a list
        '{"other": ["A"]}',   # no "defined" key
    ):
        path.write_text(text, encoding="utf-8")
        assert ls.read_data_overrides(stub_dir) == set(), text

    # A valid file ignores non-string/blank entries and strips whitespace.
    path.write_text(
        '{"defined": [" A ", "", null, 7, "B", "B"]}', encoding="utf-8"
    )
    assert ls.read_data_overrides(stub_dir) == {"A", "B"}


def test_data_overrides_key_is_in_failed_report(tmp_path):
    rc = ls.main([str(tmp_path)])
    assert rc == 1
    report = json.loads((tmp_path / "link_report.json").read_text("utf-8"))
    assert report["data_overrides"] == []


# --------------------------------------------------------------------------- #
# End-to-end: override filtering + recovered sources
# --------------------------------------------------------------------------- #


@needs_gcc
def test_override_removed_from_stub_sources_others_kept(tmp_path):
    """data_stubs.c / decl_data_stubs.S are rewritten without the overrides."""
    build = _build_dir(tmp_path)
    _write_headers(build)
    (build / "main.c").write_text(
        "extern unsigned long long override_ram;\n"
        "extern unsigned long long keep_ram;\n"
        "extern unsigned long long override_decl;\n"
        "extern unsigned long long keep_decl;\n"
        "int main(void)\n"
        "{\n"
        "    return (int)(override_ram + keep_ram + override_decl + keep_decl\n"
        "                 - 12);\n"
        "}\n",
        encoding="utf-8",
    )
    _compile(build, "main.c")
    _write_makefile(build, ["main.c"])

    stub_dir = build / "stubgen"
    stub_dir.mkdir()
    (stub_dir / "data_stubs.c").write_text(
        ls.render_data_stubs(["override_ram", "keep_ram"]), encoding="utf-8"
    )
    (stub_dir / "decl_data_stubs.S").write_text(
        ls.render_asm_data_stubs(["override_decl", "keep_decl"]),
        encoding="utf-8",
    )
    _write_overrides(stub_dir, ["override_ram", "override_decl"])
    (stub_dir / "recovered_data.S").write_text(
        RECOVERED_TWO_DATA, encoding="utf-8"
    )

    report = ls.link_build(build, allow_stubs=True, allow_synthetic_main=True)
    assert report["link_ok"] is True, report["unresolved"]
    assert report["unresolved"] == []
    assert report["data_overrides"] == ["override_decl", "override_ram"]
    # only the unrelated symbols remain auto-stubbed
    assert report["data_stubs"] == ["keep_ram"]
    assert report["declared_data_stubs"] == ["keep_decl"]

    data_src = (stub_dir / "data_stubs.c").read_text("utf-8")
    assert "override_ram" not in data_src
    assert "keep_ram" in data_src
    decl_src = (stub_dir / "decl_data_stubs.S").read_text("utf-8")
    assert "override_decl" not in decl_src
    assert "keep_decl" in decl_src

    # recovered_data.S was picked up by compile_stub_sources()
    assert (stub_dir / "recovered_data.o").is_file()
    assert _run_exe(report["exe"]).returncode == 0


@needs_gcc
def test_overrides_block_ram_and_declared_data_fallbacks(tmp_path):
    """Undefined override names are not re-stubbed by the data fallbacks."""
    build = _build_dir(tmp_path)
    _write_headers(build)
    (build / "main.c").write_text(
        "extern unsigned long long pcRam00000000001040a8;\n"
        "extern unsigned long long PTR_DAT_00deadbe;\n"
        "int main(void)\n"
        "{\n"
        "    return (int)(pcRam00000000001040a8 + PTR_DAT_00deadbe - 11);\n"
        "}\n",
        encoding="utf-8",
    )
    _compile(build, "main.c")
    _write_makefile(build, ["main.c"])

    stub_dir = build / "stubgen"
    _write_overrides(stub_dir, ["pcRam00000000001040a8", "PTR_DAT_00deadbe"])
    (stub_dir / "recovered_data.S").write_text(
        """\
.section .data,"aw",@progbits

.globl pcRam00000000001040a8
.type pcRam00000000001040a8, @object
.size pcRam00000000001040a8, 8
pcRam00000000001040a8:
    .quad 4

.globl PTR_DAT_00deadbe
.type PTR_DAT_00deadbe, @object
.size PTR_DAT_00deadbe, 8
PTR_DAT_00deadbe:
    .quad 7

.section .note.GNU-stack,"",@progbits
""",
        encoding="utf-8",
    )

    report = ls.link_build(build, allow_stubs=True, allow_synthetic_main=True)
    assert report["link_ok"] is True, report["unresolved"]
    assert report["data_overrides"] == [
        "PTR_DAT_00deadbe",
        "pcRam00000000001040a8",
    ]
    # neither fallback generated a zero stub for an overridden symbol
    assert report["data_stubs"] == []
    assert report["declared_data_stubs"] == []
    assert not (stub_dir / "data_stubs.c").exists()
    assert not (stub_dir / "decl_data_stubs.S").exists()
    assert _run_exe(report["exe"]).returncode == 0


@needs_gcc
def test_overrides_block_function_intrinsic_and_proto_fallbacks(tmp_path):
    """Function/intrinsic/prototype trampolines never redefine overrides."""
    build = _build_dir(tmp_path)
    _write_headers(
        build,
        "extern unsigned long long SUB168(unsigned long long, int);\n"
        "extern unsigned long long FUN_00123450(void);\n"
        "extern unsigned long long helper_generic(void);\n",
    )
    (build / "main.c").write_text(
        '#include "function_prototypes.h"\n'
        "int main(void)\n"
        "{\n"
        "    return (int)(SUB168(0, 0) + FUN_00123450()\n"
        "                 + helper_generic() - 13);\n"
        "}\n",
        encoding="utf-8",
    )
    _compile(build, "main.c")
    _write_makefile(build, ["main.c"])

    stub_dir = build / "stubgen"
    _write_overrides(
        stub_dir, ["SUB168", "FUN_00123450", "helper_generic"]
    )
    (stub_dir / "recovered_funcs.S").write_text(
        """\
.text

.globl SUB168
.type SUB168, @function
SUB168:
    mov $5, %eax
    ret
.size SUB168, .-SUB168

.globl FUN_00123450
.type FUN_00123450, @function
FUN_00123450:
    mov $7, %eax
    ret
.size FUN_00123450, .-FUN_00123450

.globl helper_generic
.type helper_generic, @function
helper_generic:
    mov $1, %eax
    ret
.size helper_generic, .-helper_generic

.section .note.GNU-stack,"",@progbits
""",
        encoding="utf-8",
    )

    report = ls.link_build(build, allow_stubs=True, allow_synthetic_main=True)
    assert report["link_ok"] is True, report["unresolved"]
    assert report["data_overrides"] == [
        "FUN_00123450",
        "SUB168",
        "helper_generic",
    ]
    # none of the fallbacks redefined an overridden symbol
    assert report["intrinsic_stubs"] == []
    assert report["unknown_intrinsic_stubs"] == []
    assert report["function_stubs"] == []
    assert not (stub_dir / "compat_m0.h").exists()
    assert not (stub_dir / "missing_funcs.S").exists()
    assert not (stub_dir / "unknown_intrinsics.S").exists()
    assert _run_exe(report["exe"]).returncode == 0


@needs_gcc
def test_no_override_file_keeps_existing_stub_behavior(tmp_path):
    """Without data_overrides.json the generated stubs are untouched."""
    build = _build_dir(tmp_path)
    _write_headers(build)
    (build / "main.c").write_text(
        "extern unsigned long long keep_ram;\n"
        "extern unsigned long long keep_decl;\n"
        "int main(void) { return (int)(keep_ram + keep_decl); }\n",
        encoding="utf-8",
    )
    _compile(build, "main.c")
    _write_makefile(build, ["main.c"])

    stub_dir = build / "stubgen"
    stub_dir.mkdir()
    data_src = ls.render_data_stubs(["keep_ram"])
    decl_src = ls.render_asm_data_stubs(["keep_decl"])
    (stub_dir / "data_stubs.c").write_text(data_src, encoding="utf-8")
    (stub_dir / "decl_data_stubs.S").write_text(decl_src, encoding="utf-8")

    report = ls.link_build(build, allow_stubs=True, allow_synthetic_main=True)
    assert report["link_ok"] is True, report["unresolved"]
    assert report["data_overrides"] == []
    assert report["data_stubs"] == ["keep_ram"]
    assert report["declared_data_stubs"] == ["keep_decl"]
    assert (stub_dir / "data_stubs.c").read_text("utf-8") == data_src
    assert (stub_dir / "decl_data_stubs.S").read_text("utf-8") == decl_src
    assert _run_exe(report["exe"]).returncode == 0


@needs_gcc
def test_override_defined_by_recovered_source_links(tmp_path):
    """Minimal e2e: an overridden auto data symbol is defined by recovered.S."""
    build = _build_dir(tmp_path)
    _write_headers(build)
    (build / "main.c").write_text(
        "extern unsigned long long pcRam00000000001040a8;\n"
        "int main(void) { return (int)pcRam00000000001040a8; }\n",
        encoding="utf-8",
    )
    _compile(build, "main.c")
    _write_makefile(build, ["main.c"])

    stub_dir = build / "stubgen"
    _write_overrides(stub_dir, ["pcRam00000000001040a8"])
    (stub_dir / "recovered_weak.S").write_text(
        """\
.section .data,"aw",@progbits

.globl pcRam00000000001040a8
.type pcRam00000000001040a8, @object
.size pcRam00000000001040a8, 8
pcRam00000000001040a8:
    .quad 42

.section .note.GNU-stack,"",@progbits
""",
        encoding="utf-8",
    )

    report = ls.link_build(build, allow_stubs=True, allow_synthetic_main=True)
    assert report["link_ok"] is True, report["unresolved"]
    assert report["data_overrides"] == ["pcRam00000000001040a8"]
    assert report["data_stubs"] == []
    # the recovered strong definition (42) is what runs, not a zero stub
    assert _run_exe(report["exe"]).returncode == 42
