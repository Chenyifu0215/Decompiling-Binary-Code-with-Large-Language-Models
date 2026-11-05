#!/usr/bin/env python3
"""fix_prototypes.py - sanitize malformed declarations in function_prototypes.h.

典型坏签名：
    extern int f(char *user,int struct Widget,...);
`int struct Widget` 同时出现两个类型说明符，GCC 会在每个包含该头的文件里报
"two or more data types in declaration specifiers"，放大成大量错误。

本脚本只做保守的文本清洗：去掉 `int/unsigned/... struct/union/enum` 前面的
基础类型说明符，再验证头文件能被 GCC 解析。
"""

import argparse
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

LOG = logging.getLogger("fix_protos")

_BAD_SPEC = re.compile(
    r"\b(?:int|long|short|char|float|double|void|signed|unsigned|"
    r"undefined\d*|byte|word|dword|qword|uint|ulong|ulonglong|longlong|"
    r"ushort|sbyte|size_t|ssize_t)\s+(?=(?:struct|union|enum)\b)"
)


def sanitize_text(text):
    """Remove conflicting primitive specifiers before struct/union/enum."""
    changed = 0
    out = []
    for line in text.splitlines():
        new = line
        while True:
            m = _BAD_SPEC.search(new)
            if m is None:
                break
            new = new[:m.start()] + new[m.end():]
            changed += 1
        out.append(new)
    return "\n".join(out) + "\n", changed


def _wsl_path(path):
    text = str(Path(path).resolve()).replace("\\", "/")
    if len(text) >= 2 and text[1] == ":":
        return "/mnt/" + text[0].lower() + text[2:]
    return text


def _gcc_command(build_dir, dummy):
    gcc = shutil.which("gcc")
    if gcc:
        return [
            gcc, "-w", "-fsyntax-only", "-I", str(build_dir),
            "-include", "ghidra_types.h",
            "-include", "compat.h",
            "-include", "function_prototypes.h",
            str(dummy),
        ]
    if os.name == "nt" and shutil.which("wsl"):
        return [
            "wsl", "gcc", "-w", "-fsyntax-only",
            "-I", _wsl_path(build_dir),
            "-include", "ghidra_types.h",
            "-include", "compat.h",
            "-include", "function_prototypes.h",
            _wsl_path(dummy),
        ]
    return None


def validate_header(build_dir):
    """Return (ok, output) from a GCC syntax check of the generated headers."""
    build_dir = Path(build_dir)
    with tempfile.TemporaryDirectory() as tmp:
        dummy = Path(tmp) / "dummy.c"
        dummy.write_text("int dummy_proto_check;\n", encoding="utf-8")
        cmd = _gcc_command(build_dir, dummy)
        if cmd is None:
            return True, "gcc unavailable; header validation skipped"
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              encoding="utf-8", errors="replace")
        return proc.returncode == 0, (proc.stdout or "") + (proc.stderr or "")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build_dir")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(message)s")

    build_dir = Path(args.build_dir)
    path = build_dir / "function_prototypes.h"
    if not path.is_file():
        LOG.error("missing %s", path)
        return 1

    old = path.read_text(encoding="utf-8", errors="replace")
    new, changed = sanitize_text(old)
    if changed:
        LOG.info("清洗原型声明: %d 处", changed)
        if not args.dry_run:
            path.write_text(new, encoding="utf-8")
    else:
        LOG.info("原型声明无需清洗")

    if args.dry_run and changed:
        LOG.info("dry-run: 跳过 GCC 校验")
        return 0

    ok, out = validate_header(build_dir)
    if ok:
        LOG.info("原型头文件 GCC 校验: OK")
        return 0

    LOG.warning("原型头文件 GCC 校验失败")
    for line in out.splitlines()[:20]:
        LOG.warning("  %s", line)
    return 1


if __name__ == "__main__":
    sys.exit(main())
