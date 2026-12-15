#!/usr/bin/env python3
"""Shared cross-platform build, WSL path, and atomic JSON report helpers."""

import json
import os
import platform
import tempfile
from pathlib import Path


# Keep generated projects and runtime rebuilds on the same header order.
PSEUDOC_HEADERS = (
    "ghidra_types.h", "compat.h", "dynamic_imports.h", "function_prototypes.h", "globals.h",
)
PSEUDOC_COMPAT_FLAGS = ("-Wno-error=int-conversion", "-Wno-error=incompatible-pointer-types")
PSEUDOC_COMPAT_LINE = "PSEUDOC_COMPAT ?= " + " ".join(PSEUDOC_COMPAT_FLAGS)


def is_windows_platform() -> bool:
    return platform.system() == "Windows"


def to_wsl(path, *, is_windows=None) -> str:
    """Translate a Windows filesystem path to its WSL /mnt/<drive>/... form.

    On non-Windows hosts this returns the resolved POSIX path string unchanged.
    """
    win = is_windows_platform() if is_windows is None else bool(is_windows)
    raw = str(path)
    if not win:
        return str(Path(raw).resolve())
    # When testing Windows conversion on Linux, avoid Path.resolve() prefixing POSIX cwd.
    p = str(Path(raw).resolve()) if is_windows_platform() else raw
    if len(p) >= 2 and p[1] == ":" and p[0].isalpha():
        return "/mnt/" + p[0].lower() + p[2:].replace("\\", "/")
    return p.replace("\\", "/")


def default_make_cmd(build_dir, *, keep_going=True, parallel=True, jobs=None, is_windows=None):
    """Build a cross-platform `make -C <build_dir>` command list."""
    win = is_windows_platform() if is_windows is None else bool(is_windows)
    target_dir = to_wsl(build_dir, is_windows=win) if win else str(build_dir)
    cmd = ["wsl", "make"] if win else ["make"]
    cmd += ["-C", target_dir]
    if keep_going:
        cmd.append("-k")
    if parallel:
        cmd.append(f"-j{int(jobs)}" if jobs else "-j")
    return cmd


def write_json_atomic(path, payload, *, indent=2) -> Path:
    """Atomically write JSON to `path` (creates parent dirs, uses same-dir temp + os.replace)."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, ensure_ascii=False, indent=indent) + "\n"
    tmp_path = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=target.name + ".", suffix=".tmp", dir=str(target.parent)
        )
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(str(tmp_path), str(target))
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
    return target
