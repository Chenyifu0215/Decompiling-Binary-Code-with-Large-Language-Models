"""test_e2e.py - 端到端测试：decompile_helper all 生成工程 → make 编译通过。

用已反编译好的 test_out_fixed（44 个 .c）作为输入，不依赖 Ghidra JVM，
但依赖 gcc（Linux）或 WSL make（Windows）。
"""

import os
import platform
import shutil
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN_DIR = os.path.join(os.path.dirname(HERE), "plugins")
sys.path.insert(0, PLUGIN_DIR)
BINARY = os.path.join(HERE, "test_complex.o")
DECOMP_DIR = os.path.join(HERE, "test_out_fixed")


def _to_wsl(path):
    p = os.path.abspath(path)
    if platform.system() != "Windows":
        return p
    if len(p) >= 2 and p[1] == ":":
        return "/mnt/" + p[0].lower() + p[2:].replace("\\", "/")
    return p.replace("\\", "/")


def _make_available():
    """检测 make 是否可用（Windows 用 wsl）。"""
    try:
        if platform.system() == "Windows":
            r = subprocess.run(["wsl", "make", "--version"], capture_output=True)
            return r.returncode == 0
        r = subprocess.run(["make", "--version"], capture_output=True)
        return r.returncode == 0
    except FileNotFoundError:
        return False


@pytest.mark.skipif(not _make_available(), reason="make/wsl 不可用")
class TestEndToEnd:
    def test_decompile_helper_all_and_make(self, tmp_path):
        build_dir = str(tmp_path / "build")

        # 1. decompile_helper all 生成工程
        r = subprocess.run(
            [sys.executable, os.path.join(PLUGIN_DIR, "decompile_helper.py"), "all",
             BINARY, DECOMP_DIR, "-o", build_dir],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        assert r.returncode == 0, r.stderr
        assert os.path.isfile(os.path.join(build_dir, "Makefile"))
        assert os.path.isfile(os.path.join(build_dir, "ghidra_types.h"))

        # 2. make 编译
        if platform.system() == "Windows":
            make_cmd = ["wsl", "make", "-C", _to_wsl(build_dir)]
        else:
            make_cmd = ["make", "-C", build_dir]
        r2 = subprocess.run(make_cmd, capture_output=True, text=True,
                            encoding="utf-8", errors="replace")
        assert r2.returncode == 0, "make 失败:\n" + r2.stderr[-2000:] + r2.stdout[-2000:]
        assert os.path.isfile(os.path.join(build_dir, "rebuilt.exe"))

    def test_generated_headers_contain_expected_types(self, tmp_path):
        """生成的头文件应包含补全的 longlong/uchar typedef。"""
        build_dir = str(tmp_path / "build")
        subprocess.run(
            [sys.executable, os.path.join(PLUGIN_DIR, "decompile_helper.py"), "all",
             BINARY, DECOMP_DIR, "-o", build_dir],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        text = open(os.path.join(build_dir, "ghidra_types.h"),
                    encoding="utf-8").read()
        assert "typedef long long          longlong;" in text
        assert "typedef unsigned char      uchar;" in text


@pytest.mark.skipif(platform.system() != "Linux" or not shutil.which("objcopy"), reason="Linux object comparison")
def test_restored_variadic_fixture_matches_original_object(tmp_path):
    """Check integer, pointer and floating-point varargs against the actual fixture ELF."""
    harness = tmp_path / "harness.c"
    harness.write_text('void log_message(int, const char *, ...);\n'
                       'int main(void) { log_message(4, "%s %d %.1f", "value", -2, 1.5); }\n')
    original = tmp_path / "original.o"
    subprocess.run(["objcopy", "--redefine-sym", "main=fixture_original_main",
                    "--globalize-symbol", "log_message", BINARY, str(original)], check=True)
    reference, repaired = tmp_path / "reference", tmp_path / "repaired"
    subprocess.run(["gcc", "-no-pie", str(harness), str(original), "-lm", "-o", str(reference)], check=True)
    subprocess.run(["gcc", "-include", "stdio.h", "-include", "stdarg.h", str(harness),
                    os.path.join(DECOMP_DIR, "log_message.c"), "-o", str(repaired)], check=True)
    assert subprocess.check_output([str(repaired)]) == subprocess.check_output([str(reference)]) == b"[4] value -2 1.5\n"
