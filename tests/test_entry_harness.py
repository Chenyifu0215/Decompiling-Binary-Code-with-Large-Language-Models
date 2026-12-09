"""Tests for the M1 real-entry harness in plugins/link_stage.py.

Covers:
  * ``parse_entry_main`` -- ``entry.c`` first, ``*.c`` fallback, ``None``;
  * ``write_entry_harness`` -- ``harness_main.S`` + removal of the synthetic
    ``harness_main.c``, synthetic C when there is no entry, and the
    ``synthesize=False`` path for builds that bring their own main();
  * end-to-end links (WSL gcc on Windows) proving that the generated ``main``
    really jumps to the reconstructed function with argc/argv intact, and that
    ``--no-real-entry`` keeps the synthetic ``return 0`` main.

End-to-end tests are skipped when gcc (wsl gcc on Windows) is unavailable.
"""

import json
import platform
import re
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

ENTRY_C = """\
// Function: entry
// Address:  00102710
// Type:     undefined processEntry entry(void)
// ============================================================

void processEntry entry(undefined8 param_1,undefined8 param_2)
{
  undefined1 auStack_8 [8];

  __libc_start_main(FUN_00123450,param_2,&stack0x00000008,0,0,param_1,
                    auStack_8);

  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}
"""

#: Deliberately wrong prototype: the real function is int(int, char **).
#: The harness must stay assembly, otherwise this header would conflict.
WRONG_PROTOTYPE = "extern void FUN_00123450(void);\n"


def _write_headers(build_dir: Path, prototypes: str = "") -> None:
    """Minimal Ghidra build headers (real ones come from decompile_helper)."""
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
    """Run a Linux executable built by link_stage (through WSL on Windows)."""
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


def _report(build_dir: Path) -> dict:
    return json.loads((build_dir / "link_report.json").read_text("utf-8"))


# --------------------------------------------------------------------------- #
# parse_entry_main
# --------------------------------------------------------------------------- #


def test_parse_entry_main_prefers_entry_c(tmp_path):
    decomp = tmp_path / "decomp"
    decomp.mkdir()
    (decomp / "entry.c").write_text(ENTRY_C, encoding="utf-8")
    # would be found first by a plain sorted scan; entry.c must still win
    (decomp / "aaa.c").write_text(
        "void entry(void){__libc_start_main(FUN_00999999, 0);}\n",
        encoding="utf-8",
    )

    assert ls.parse_entry_main(decomp) == ("FUN_00123450", "entry.c")


def test_parse_entry_main_multiline_call(tmp_path):
    decomp = tmp_path / "decomp"
    decomp.mkdir()
    (decomp / "entry.c").write_text(
        "void entry(void)\n{\n  __libc_start_main(\n"
        "                    FUN_00123450,param_2);\n}\n",
        encoding="utf-8",
    )

    assert ls.parse_entry_main(decomp) == ("FUN_00123450", "entry.c")


def test_parse_entry_main_scans_any_c_without_entry_c(tmp_path):
    decomp = tmp_path / "decomp"
    decomp.mkdir()
    (decomp / "zz_entry_ish.c").write_text(
        "void processEntry entry(void)\n"
        "{\n  __libc_start_main ( FUN_00abcdef , 0 );\n}\n",
        encoding="utf-8",
    )

    assert ls.parse_entry_main(decomp) == ("FUN_00abcdef", "zz_entry_ish.c")


def test_parse_entry_main_falls_back_when_entry_c_has_no_call(tmp_path):
    decomp = tmp_path / "decomp"
    decomp.mkdir()
    (decomp / "entry.c").write_text(
        "void entry(void) { /* no libc start main here */ }\n",
        encoding="utf-8",
    )
    (decomp / "other.c").write_text(
        "void entry(void){ __libc_start_main(FUN_00112233, 0); }\n",
        encoding="utf-8",
    )

    assert ls.parse_entry_main(decomp) == ("FUN_00112233", "other.c")


def test_parse_entry_main_none(tmp_path):
    empty = tmp_path / "decomp"
    empty.mkdir()
    assert ls.parse_entry_main(empty) is None

    no_call = tmp_path / "no_call"
    no_call.mkdir()
    (no_call / "a.c").write_text(
        "int f(void) { return 0; }\n/* __libc_start_main */\n",
        encoding="utf-8",
    )
    assert ls.parse_entry_main(no_call) is None

    assert ls.parse_entry_main(tmp_path / "missing") is None
    assert ls.parse_entry_main(None) is None


# --------------------------------------------------------------------------- #
# write_entry_harness (unit)
# --------------------------------------------------------------------------- #


def _assert_real_entry_asm(asm_path: Path, func: str) -> None:
    assert asm_path.is_file()
    asm = asm_path.read_text(encoding="utf-8")
    assert ".text" in asm
    assert ".globl main" in asm
    assert ".type main, @function" in asm
    assert re.search(r"(?m)^main:$", asm)
    assert ".size main, .-main" in asm
    assert re.search(r"(?m)^\s+jmp\s+%s$" % re.escape(func), asm)
    # the whole body is exactly one tail jump -- no prologue, no C call
    body = asm.split("main:", 1)[1].split(".size", 1)[0].strip()
    assert body == "jmp %s" % func
    assert "call" not in body


def test_write_entry_harness_writes_asm_and_drops_c(tmp_path):
    stub = tmp_path / "stubgen"
    stub.mkdir()
    stale_c = stub / "harness_main.c"
    stale_c.write_text("int main(void){return 0;}\n", encoding="utf-8")
    decomp = tmp_path / "decomp"
    decomp.mkdir()
    (decomp / "entry.c").write_text(ENTRY_C, encoding="utf-8")

    info = ls.write_entry_harness(stub, decomp)

    assert info == {
        "entry_main": "FUN_00123450",
        "entry_source": "entry.c",
        "harness": "harness_main.S",
    }
    _assert_real_entry_asm(stub / "harness_main.S", "FUN_00123450")
    assert not stale_c.exists(), "harness_main.c must be removed (duplicate main)"
    assert ls.has_main_harness(stub) is True


def test_write_entry_harness_is_idempotent(tmp_path):
    stub = tmp_path / "stubgen"
    decomp = tmp_path / "decomp"
    decomp.mkdir()
    (decomp / "entry.c").write_text(ENTRY_C, encoding="utf-8")

    first = ls.write_entry_harness(stub, decomp)
    second = ls.write_entry_harness(stub, decomp)

    assert first == second
    assert (stub / "harness_main.S").is_file()
    assert not (stub / "harness_main.c").exists()


def test_write_entry_harness_synthetic_c_without_entry(tmp_path):
    stub = tmp_path / "stubgen"
    stub.mkdir()
    decomp = tmp_path / "decomp"
    decomp.mkdir()

    info = ls.write_entry_harness(stub, decomp)

    assert info is False
    assert (stub / "harness_main.c").read_text("utf-8") == (
        "int main(void){return 0;}\n"
    )
    assert not (stub / "harness_main.S").exists()

    # a stale real-entry harness must never survive into a synthetic run
    (stub / "harness_main.S").write_text("jmp FUN_00123450\n", encoding="utf-8")
    assert ls.write_entry_harness(stub, None) is False
    assert not (stub / "harness_main.S").exists()
    assert (stub / "harness_main.c").is_file()


def test_write_entry_harness_keeps_build_main(tmp_path):
    stub = tmp_path / "stubgen"
    stub.mkdir()
    stubgen_c = stub / "harness_main.c"
    stubgen_c.write_text(
        "/* Auto-generated by stubgen.py */\nint main(void)\n{\n    return 0;\n}\n",
        encoding="utf-8",
    )
    (stub / "harness_main.S").write_text("jmp FUN_00123450\n", encoding="utf-8")

    assert ls.write_entry_harness(stub, None, synthesize=False) is False
    assert not (stub / "harness_main.S").exists()
    assert "stubgen.py" in stubgen_c.read_text("utf-8")


def test_build_defines_main_detection(tmp_path):
    build = tmp_path / "build"
    build.mkdir()
    (build / "FUN_0001.c").write_text(
        "int FUN_0001(void) { return 0; }\n", encoding="utf-8"
    )
    (build / "main.c").write_text(
        "int main(void) { return 0; }\n", encoding="utf-8"
    )

    assert ls.build_defines_main(build, ["FUN_0001.c"]) is False
    assert ls.build_defines_main(build, ["FUN_0001.c", "main.c"]) is True
    assert ls.build_defines_main(build, ["FUN_0001.c"], {"main"}) is True


def test_report_exposes_entry_fields_on_failure(tmp_path):
    rc = ls.main([str(tmp_path)])
    assert rc == 1
    report = json.loads((tmp_path / "link_report.json").read_text("utf-8"))
    assert report["entry_main"] == ""
    assert report["entry_source"] == ""


# --------------------------------------------------------------------------- #
# End-to-end: generated main jumps to the reconstructed entry
# --------------------------------------------------------------------------- #


def _real_entry_build(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Build dir with ``FUN_00123450(int, char**)`` + a decompiled entry.c."""
    build = tmp_path / "build"
    build.mkdir()
    _write_headers(build, WRONG_PROTOTYPE)
    (build / "FUN_00123450.c").write_text(
        "/* argc/argv must arrive in the original registers. */\n"
        "int FUN_00123450(int argc, char **argv)\n"
        "{\n"
        "    if (argc == 2 && argv[1][0] == 'h')\n"
        "        return 7;\n"
        "    return 9;\n"
        "}\n",
        encoding="utf-8",
    )
    _compile(build, "FUN_00123450.c")
    _write_makefile(build, ["FUN_00123450.c"])

    decomp = tmp_path / "decomp"
    decomp.mkdir()
    (decomp / "entry.c").write_text(ENTRY_C, encoding="utf-8")
    return build, decomp, build / "rebuilt_stub.exe"


@needs_gcc
def test_e2e_real_entry_main_runs(tmp_path):
    build, decomp, exe = _real_entry_build(tmp_path)

    rc = ls.main([str(build), "--decomp-dir", str(decomp)])
    assert rc == 0, "link_stage failed, see captured output"

    report = _report(build)
    assert report["link_ok"] is True
    assert report["entry_main"] == "FUN_00123450"
    assert report["entry_source"] == "entry.c"
    assert report["main_added"] is True
    assert report["unresolved"] == []
    assert report["decomp_dir"] == str(decomp.resolve())

    stub = build / "stubgen"
    _assert_real_entry_asm(stub / "harness_main.S", "FUN_00123450")
    assert not (stub / "harness_main.c").exists()

    # argc == 2 and argv[1][0] == 'h' -> 7; no argument -> 9.  A synthetic
    # main (or a C prototype call with a (void) signature) could not do this.
    proc = _run_exe(exe, "hello")
    assert proc.returncode == 7, proc.stdout
    proc = _run_exe(exe)
    assert proc.returncode == 9, proc.stdout


@needs_gcc
def test_e2e_no_entry_generates_synthetic_main(tmp_path):
    build = tmp_path / "build"
    build.mkdir()
    _write_headers(build)
    (build / "probe.c").write_text(
        "int probe(void) { return 0; }\n", encoding="utf-8"
    )
    _compile(build, "probe.c")
    _write_makefile(build, ["probe.c"])
    decomp = tmp_path / "decomp"
    decomp.mkdir()
    exe = build / "rebuilt_stub.exe"

    rc = ls.main(
        [str(build), "--decomp-dir", str(decomp), "--allow-synthetic-main"]
    )
    assert rc == 0

    report = _report(build)
    assert report["link_ok"] is True
    assert report["entry_main"] == ""
    assert report["entry_source"] == ""
    assert report["main_added"] is True
    assert (build / "stubgen" / "harness_main.c").read_text("utf-8") == (
        "int main(void){return 0;}\n"
    )
    assert not (build / "stubgen" / "harness_main.S").exists()
    assert _run_exe(exe).returncode == 0


@needs_gcc
def test_e2e_no_real_entry_flag_forces_synthetic_main(tmp_path):
    build, decomp, exe = _real_entry_build(tmp_path)

    rc = ls.main(
        [str(build), "--decomp-dir", str(decomp), "--no-real-entry"]
    )
    assert rc == 0

    report = _report(build)
    assert report["link_ok"] is True
    assert report["entry_main"] == ""
    assert report["entry_source"] == ""
    assert report["main_added"] is True
    assert not (build / "stubgen" / "harness_main.S").exists()
    assert (build / "stubgen" / "harness_main.c").is_file()
    # synthetic main ignores argc/argv and returns 0
    assert _run_exe(exe, "hello").returncode == 0


@needs_gcc
def test_e2e_build_main_not_duplicated(tmp_path):
    """A build that already defines main() must not get a harness main."""
    build = tmp_path / "build"
    build.mkdir()
    _write_headers(build)
    (build / "main.c").write_text(
        "int main(void) { return 3; }\n", encoding="utf-8"
    )
    _compile(build, "main.c")
    _write_makefile(build, ["main.c"])
    exe = build / "rebuilt_stub.exe"

    rc = ls.main([str(build)])
    assert rc == 0

    report = _report(build)
    assert report["link_ok"] is True
    assert report["main_added"] is False
    assert report["entry_main"] == ""
    assert not ls.has_main_harness(build / "stubgen")
    assert _run_exe(exe).returncode == 3
