"""Tests for dynamic stripped ELF linking support."""

import platform
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
PLUGIN_DIR = HERE.parent / "plugins"
sys.path.insert(0, str(PLUGIN_DIR))

import decompile_helper as dh
from orchestrator import to_wsl


def _toolchain_available():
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
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=60).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


HAVE_TOOLCHAIN = _toolchain_available()
needs_gcc = pytest.mark.skipif(
    not HAVE_TOOLCHAIN, reason="gcc (wsl gcc on Windows) not available")


@needs_gcc
def test_parse_elf_dynamic_stripped_metadata(tmp_path):
    source = tmp_path / "sample.c"
    source.write_text(
        "#include <stdio.h>\n"
        "extern char **environ;\n"
        "int main(int argc, char **argv) {\n"
        "  puts(\"ok\");\n"
        "  return argc + (environ == 0);\n"
        "}\n",
        encoding="utf-8")
    binary = tmp_path / "sample"
    prefix = ["wsl", "-e"] if platform.system() == "Windows" else []
    subprocess.run(
        prefix + ["gcc", "-O0", to_wsl(source), "-o", to_wsl(binary)],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    subprocess.run(
        prefix + ["strip", to_wsl(binary)],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    meta = dh.parse_elf(binary)
    assert meta is not None
    assert meta["link_kind"] == "dynamic"
    assert meta["pie"] is True
    assert meta["interp"]
    assert "libc.so.6" in meta["needed_libs"]
    assert "puts" in meta["imported_functions"]
    assert "__environ" in meta["copy_relocations"]
    assert "environ" not in meta["imported_objects"]


def test_dynamic_imports_header_declares_but_does_not_define(tmp_path):
    decomp = tmp_path / "decomp"
    decomp.mkdir()
    (decomp / "main.c").write_text(
        "int use(void) { return *external_data; }\n", encoding="utf-8")
    binary = {"imported_objects": {"external_data", "stdout", "in6addr_any"}}
    out = tmp_path / "dynamic_imports.h"

    dh.write_dynamic_imports(binary, decomp, out)

    text = out.read_text(encoding="utf-8")
    assert "extern undefined8 *external_data;" in text
    assert "stdout" not in text
    assert "external_data =" not in text


def test_makefile_includes_dynamic_imports_header(tmp_path):
    dh.write_makefile(tmp_path, ["main.c", "data_defs.c"], "rebuilt.exe")
    text = (tmp_path / "Makefile").read_text(encoding="utf-8")
    assert "-include dynamic_imports.h" in text
    assert "dynamic_imports.h" in text.split("%.o:", 1)[1].splitlines()[0]
