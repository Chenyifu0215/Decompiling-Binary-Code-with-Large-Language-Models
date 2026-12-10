#!/usr/bin/env python3
"""sig_txn.py - Low-cost apply / verify / rollback transaction for signatures.

The default transaction stores an inverse signature journal instead of copying
the Ghidra ``.rep``:

    1. prepare    ``fix_signatures`` records old signature fields and backs up
                  only the affected decomp files before mutating the project;
    2. baseline   run ``make clean`` then ``make -k -j4`` on the current build;
    3. apply      re-decompile the requested related-function closure;
    4. candidate  run ``decompile_helper.py all`` into a staging directory,
                  compare sha256 hashes, then back up/promote only changed
                  build files;
    5. verify     clean build and compare ``after_errors`` with baseline;
    6. rollback   re-apply old signatures, restore affected decomp files and
                  the build delta, then rebuild.

``--full-snapshot`` retains the old conservative behaviour: copy all decomp /
build sources and the Ghidra ``.rep``.  It is intended for bulk or risky edits.

Usage:
    python plugins/sig_txn.py <binary> <decomp_dir> <build_dir> \\
        --signatures sigs.json [--scope related|callers|changed|all] \\
        [--full-snapshot] [--ghidra-dir DIR] [--report report.json] [--dry-run]

Exit codes: 0 kept / dry-run, 1 rolled back or child failed, 2 bad input.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import repair_metrics

LOG = logging.getLogger("sig_txn")

HERE = Path(__file__).resolve().parent
FIX_SIGNATURES = HERE / "fix_signatures.py"
DECOMPILE_HELPER = HERE / "decompile_helper.py"

SNAPSHOT_ROOT = ".sig_txn"
TRACKED_BUILD_FILES = (
    "Makefile",
    "function_prototypes.h",
    "globals.h",
    "ghidra_types.h",
    "compat.h",
)
PROJECT_SUFFIX = "_ghidra_decomp.rep"
PROJECT_SNAPSHOT_WARN_MB = 100
BUILD_TRACKED_SUFFIXES = {".c", ".h"}
BUILD_TRACKED_NAMES = {"Makefile", "build.ps1"}

MAKE_JOBS = 4
MAKE_TIMEOUT = 1800
APPLY_TIMEOUT = 7200
HELPER_TIMEOUT = 3600

MAX_STEP_OUTPUT = 3000
MAX_NOTES = 30000
MAX_ERROR_SIGNATURES = 200
MAX_NEW_SIGNATURES = 50

IS_WINDOWS = platform.system() == "Windows"

try:  # the project's own Windows -> WSL path translation
    from orchestrator import to_wsl as _orchestrator_to_wsl
except Exception:  # pragma: no cover - only when imported out of tree
    _orchestrator_to_wsl = None

HIDDEN_DECISIONS = [
    "默认回滚：fix_signatures 在修改前持久化旧签名字段；回滚时重新应用旧签名。"
    "这是签名语义回滚，不是 .rep 字节级快照，也不会删除新签名可能创建的孤儿数据类型。",
    "decomp 只备份 related 闭包内的函数文件；build 的 helper 输出先写 candidate，"
    "按 sha256 只备份和提升变化文件。无关文件不复制、不 touch。",
    "--full-snapshot 才复制全部 decomp/build 和 Ghidra .rep；用于批量或高风险操作。"
    "项目快照假设 Ghidra 已关闭，本工具不检测锁。",
    "related 范围：changed + 直接/传递引用者 + 直接 callee + thunk；"
    "函数外引用无法归属到 C 文件，只记录 unresolved_references。",
    "回滚判据：C 错误数、缺失对象数、可编译对象数多指标；错误数不变时，"
    "仅在缺失对象减少或没有新错误签名时接受。",
    "编译验证：整个 build 跑 make -k -j4，不是只编受影响文件；默认先 make clean，"
    "避免陈旧 .o 低估基线/掩盖回滚（--no-clean 可关，报告分别记录 clean rc）。",
    "错误统计主口径是 error: 行；缺失 .o 与可编译对象数参与多指标回滚判据，"
    "undefined reference 单独记录。",
    "应用签名默认 reuse；永不传 --no-reuse。journal 支持由源码探测，旧脚本可降级到 full snapshot。",
    "回滚恢复后 touch 被恢复文件再 make（默认还先 clean），避免 after 阶段更新的陈旧 .o "
    "让 make 跳过重编译，从而掩盖回滚结果。",
    "子进程输出截断后写入 notes（保留头尾），完整日志不落盘。",
]


class InputError(RuntimeError):
    """Bad CLI input / unusable build directory."""


# --------------------------------------------------------------------------- #
# Platform / command helpers
# --------------------------------------------------------------------------- #


def to_wsl(path):
    """Translate a Windows path for WSL (delegates to orchestrator.to_wsl)."""
    if _orchestrator_to_wsl is not None:
        return _orchestrator_to_wsl(path)
    p = str(Path(path).resolve())
    if not IS_WINDOWS:
        return p
    if len(p) >= 2 and p[1] == ":":
        return "/mnt/" + p[0].lower() + p[2:].replace("\\", "/")
    return p.replace("\\", "/")


def make_command(build_dir, jobs=MAKE_JOBS):
    """Command list for ``make -C <build> -k -j<jobs>`` (WSL on Windows)."""
    if IS_WINDOWS:
        inner = "make -C %s -k -j%d" % (shlex.quote(to_wsl(build_dir)), jobs)
        return ["wsl", "-e", "bash", "-lc", inner]
    return ["make", "-C", str(build_dir), "-k", "-j%d" % jobs]


def make_clean_command(build_dir):
    """Command list for ``make -C <build> clean`` (best effort)."""
    if IS_WINDOWS:
        inner = "make -C %s clean" % shlex.quote(to_wsl(build_dir))
        return ["wsl", "-e", "bash", "-lc", inner]
    return ["make", "-C", str(build_dir), "clean"]


_REUSE_SUPPORT = None
_JOURNAL_SUPPORT = None


def fix_signatures_supports_reuse(script=None):
    """True when fix_signatures.py defines a ``--reuse`` flag.

    The current script only has ``--no-reuse`` and reuses by default; probing
    the source keeps us compatible if that flag is added later, without ever
    passing ``--no-reuse``.
    """
    global _REUSE_SUPPORT
    if script is None and _REUSE_SUPPORT is not None:
        return _REUSE_SUPPORT
    path = Path(script) if script is not None else FIX_SIGNATURES
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        supported = False
    else:
        supported = bool(re.search(r"""["']--reuse["']""", text))
    if script is None:
        _REUSE_SUPPORT = supported
    return supported


def fix_signatures_supports_journal(script=None):
    """True when fix_signatures.py can persist an inverse signature journal."""
    global _JOURNAL_SUPPORT
    if script is None and _JOURNAL_SUPPORT is not None:
        return _JOURNAL_SUPPORT
    path = Path(script) if script is not None else FIX_SIGNATURES
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        supported = False
    else:
        supported = "--rollback-journal" in text and "--restore-journal" in text
    if script is None:
        _JOURNAL_SUPPORT = supported
    return supported


def build_fix_signatures_cmd(binary, signatures, decomp_dir, scope,
                             ghidra_dir=None, journal_path=None):
    cmd = [
        sys.executable,
        str(FIX_SIGNATURES),
        str(binary),
        "--signatures", str(signatures),
        "-o", str(decomp_dir),
        "--scope", scope,
    ]
    if fix_signatures_supports_reuse():
        cmd.append("--reuse")
    if journal_path and fix_signatures_supports_journal():
        cmd += ["--rollback-journal", str(journal_path)]
    if ghidra_dir:
        cmd += ["--ghidra-dir", str(ghidra_dir)]
    return cmd


def build_restore_journal_cmd(binary, journal_path, ghidra_dir=None):
    cmd = [sys.executable, str(FIX_SIGNATURES), str(binary),
           "--restore-journal", str(journal_path)]
    if ghidra_dir:
        cmd += ["--ghidra-dir", str(ghidra_dir)]
    return cmd


def build_decompile_helper_cmd(binary, decomp_dir, build_dir):
    return [
        sys.executable,
        str(DECOMPILE_HELPER),
        "all",
        str(binary),
        str(decomp_dir),
        "-o", str(build_dir),
    ]


def run_command(command, cwd=None, timeout=None):
    """Run a child, capture merged stdout/stderr, never raise on failure."""
    started = time.monotonic()
    timed_out = False
    error = None
    try:
        proc = subprocess.run(
            command,
            cwd=str(cwd) if cwd else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        output = proc.stdout or ""
        returncode = proc.returncode
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout or ""
        if isinstance(output, bytes):  # pragma: no cover - text=True normally
            output = output.decode("utf-8", errors="replace")
        returncode = 124
        timed_out = True
        error = "timeout after %ss" % timeout
    except OSError as exc:
        output = ""
        returncode = 127
        error = str(exc)
    return {
        "command": [str(part) for part in command],
        "returncode": returncode,
        "output": output,
        "timed_out": timed_out,
        "error": error,
        "duration_s": round(time.monotonic() - started, 3),
    }


# --------------------------------------------------------------------------- #
# Diagnostic parsing (pure functions)
# --------------------------------------------------------------------------- #

_DIAG_ERROR_RE = re.compile(r"^.*?:\d+(?::\d+)?:\s*(?:fatal\s+)?error:")
_TOOL_ERROR_RE = re.compile(
    r"^[A-Za-z0-9_.+\-/ ]+:\s*(?:fatal\s+)?error:")
_BARE_ERROR_RE = re.compile(r"^(?:fatal\s+)?error:")
_UNDEF_RE = re.compile(r"undefined reference to")
_DIAG_SIG_RE = re.compile(
    r"^(?P<file>.*?):\d+(?::\d+)?:\s*(?:fatal\s+)?error:\s*(?P<msg>.*)$")
_TOOL_SIG_RE = re.compile(
    r"^(?P<tool>[A-Za-z0-9_.+\-]+):\s*(?:fatal\s+)?error:\s*(?P<msg>.*)$")


def is_error_line(line):
    """True for a GCC/cc1 style ``error:`` diagnostic line."""
    text = line.strip()
    if not text:
        return False
    return bool(
        _DIAG_ERROR_RE.match(text)
        or _TOOL_ERROR_RE.match(text)
        or _BARE_ERROR_RE.match(text)
    )


def count_errors(output):
    """Number of ``error:`` diagnostic lines (the transaction's main metric)."""
    return sum(1 for line in (output or "").splitlines() if is_error_line(line))


def count_undefined_references(output):
    return sum(1 for line in (output or "").splitlines()
               if _UNDEF_RE.search(line))


def parse_error_signatures(output):
    """Normalised error signatures (basename + message), order-preserving.

    Line/column numbers are dropped so code motion does not look like a new
    error; the set difference baseline/after is only a review aid.
    """
    signatures = []
    seen = set()
    for line in (output or "").splitlines():
        stripped = line.strip()
        if not is_error_line(stripped):
            continue
        match = _DIAG_SIG_RE.match(stripped)
        if match:
            name = os.path.basename(match.group("file").replace("\\", "/"))
            signature = "%s: %s" % (name, match.group("msg").strip())
        else:
            match = _TOOL_SIG_RE.match(stripped)
            if match:
                signature = "%s: %s" % (
                    match.group("tool"), match.group("msg").strip())
            else:
                signature = stripped
        if signature not in seen:
            seen.add(signature)
            signatures.append(signature)
    return signatures


def truncate_output(text, limit=MAX_STEP_OUTPUT):
    """Keep head and tail of a long child output, marking what was dropped."""
    text = text or ""
    if len(text) <= limit:
        return text
    head = max(1, limit // 5)
    tail = max(1, limit - head)
    dropped = len(text) - head - tail
    return "%s\n... <truncated %d chars> ...\n%s" % (
        text[:head], dropped, text[-tail:])


# --------------------------------------------------------------------------- #
# Build state (missing objects)
# --------------------------------------------------------------------------- #


def parse_makefile_objects(build_dir):
    """Expected ``.o`` names derived from the generated Makefile ``SRCS``."""
    makefile = Path(build_dir) / "Makefile"
    if not makefile.is_file():
        return []
    try:
        text = makefile.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    text = text.replace("\\\n", " ")
    sources = []
    explicit_objects = []
    for line in text.splitlines():
        match = re.match(r"^\s*SRCS\s*(?::=|\+=|\?=|=)\s*(.*)$", line)
        if match:
            sources.extend(match.group(1).split())
            continue
        match = re.match(r"^\s*OBJS\s*(?::=|\+=|\?=|=)\s*(.*)$", line)
        if match and "$(" not in match.group(1):
            explicit_objects.extend(match.group(1).split())
    if sources:
        return [Path(name).stem + ".o" for name in sources
                if name.endswith(".c") or name.endswith(".cc")]
    return explicit_objects


def list_missing_objects(build_dir):
    """Return ``(expected_objects, missing_objects)`` for the build directory."""
    expected = parse_makefile_objects(build_dir)
    if not expected:
        return [], []
    present = {path.name for path in Path(build_dir).glob("*.o")}
    missing = [name for name in expected if name not in present]
    return expected, missing


# --------------------------------------------------------------------------- #
# Snapshot / restore
# --------------------------------------------------------------------------- #


def utc_stamp(now=None):
    """UTC timestamp used as the snapshot directory name."""
    now = now or datetime.now(timezone.utc)
    return now.strftime("%Y%m%dT%H%M%SZ")


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _copy_tracked(source, target):
    shutil.copy2(source, target)
    return {
        "name": source.name,
        "size": target.stat().st_size,
        "sha256": sha256_file(target),
    }


def _unique_snapshot_dir(root, stamp):
    candidate = root / stamp
    index = 1
    while candidate.exists():
        index += 1
        candidate = root / ("%s-%d" % (stamp, index))
    return candidate


def project_path_for_binary(binary):
    """Ghidra project directory used by decompile_binary for ``binary``."""
    binary = Path(binary)
    return binary.parent / (binary.name + PROJECT_SUFFIX)


def copy_ghidra_project(project_dir, dest_dir):
    """Copy a Ghidra project tree and its ``.gpr`` metadata for reuse.

    ``ProjectLocator`` uses the sibling ``.gpr`` file to decide whether a
    project exists.  Copying only the ``.rep`` tree makes decompile_binary
    create a fresh project and repeat auto-analysis.
    """
    project_dir = Path(project_dir)
    dest_dir = Path(dest_dir)
    shutil.copytree(project_dir, dest_dir)
    source_gpr = project_dir.with_suffix(".gpr")
    dest_gpr = dest_dir.with_suffix(".gpr")
    copied_gpr = False
    if source_gpr.is_file():
        shutil.copy2(source_gpr, dest_gpr)
        copied_gpr = True
    return {
        "project_dir": str(dest_dir.resolve()),
        "gpr": str(dest_gpr.resolve()) if copied_gpr else "",
        "gpr_copied": copied_gpr,
    }


def _tree_manifest(root):
    """Sorted file names/bytes/sha256 + aggregate hash for a directory tree."""
    root = Path(root)
    files = []
    aggregate = hashlib.sha256()
    total = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        size = path.stat().st_size
        digest = sha256_file(path)
        total += size
        files.append({"path": rel, "size": size, "sha256": digest})
        aggregate.update(rel.encode("utf-8"))
        aggregate.update(b"\0")
        aggregate.update(digest.encode("ascii"))
        aggregate.update(b"\n")
    return {
        "file_count": len(files),
        "bytes": total,
        "sha256": aggregate.hexdigest(),
        "files": files,
    }


def create_project_snapshot(binary, snapshot_dir):
    """Copy the Ghidra ``.rep`` next to *binary* into *snapshot_dir*.

    The project must be closed; the copy is a full directory copy so the
    committed signatures/types are restorable, not just the exported .c files.
    """
    project = project_path_for_binary(binary)
    info = {
        "enabled": True,
        "found": False,
        "path": str(project.resolve()),
        "target": str(project.resolve()),
        "snapshot_path": "",
        "file_count": 0,
        "bytes": 0,
        "sha256": "",
        "warning": "",
    }
    if not project.is_dir():
        info["warning"] = "project directory not found; project_snapshot=false"
        return info

    target = Path(snapshot_dir) / "project" / project.name
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        shutil.copytree(project, target, symlinks=True)
    except OSError as exc:
        raise InputError(
            "cannot snapshot Ghidra project %s: %s" % (project, exc)
        ) from exc
    tree = _tree_manifest(target)
    info.update({
        "found": True,
        "snapshot_path": str(target.resolve()),
        "file_count": tree["file_count"],
        "bytes": tree["bytes"],
        "sha256": tree["sha256"],
    })
    if tree["bytes"] > PROJECT_SNAPSHOT_WARN_MB * 1024 * 1024:
        info["warning"] = (
            "project snapshot is %.1f MB (> %d MB); consider "
            "--no-project-snapshot or filesystem snapshot"
            % (tree["bytes"] / (1024 * 1024), PROJECT_SNAPSHOT_WARN_MB)
        )
    return info


def _tracked_build_files(build_dir):
    build_dir = Path(build_dir)
    return {
        path.name: path for path in sorted(build_dir.iterdir())
        if path.is_file() and (
            path.suffix in BUILD_TRACKED_SUFFIXES
            or path.name in BUILD_TRACKED_NAMES
        )
    }


def _file_manifest(path):
    path = Path(path)
    return {
        "name": path.name,
        "size": path.stat().st_size,
        "sha256": sha256_file(path),
        "mtime_ns": path.stat().st_mtime_ns,
    }


def create_delta_snapshot(decomp_dir, build_dir, stamp=None, binary=None,
                          project_snapshot=False):
    """Create a metadata-only transaction with room for delta backups."""
    decomp_dir = Path(decomp_dir)
    build_dir = Path(build_dir)
    if not decomp_dir.is_dir():
        raise InputError("decomp dir not found: %s" % decomp_dir)
    if not build_dir.is_dir():
        raise InputError("build dir not found: %s" % build_dir)

    root = build_dir / SNAPSHOT_ROOT
    root.mkdir(parents=True, exist_ok=True)
    snapshot_dir = _unique_snapshot_dir(root, stamp or utc_stamp())
    for name in ("decomp_backup", "build_backup", "candidate"):
        (snapshot_dir / name).mkdir(parents=True)

    decomp_files = [_file_manifest(path) for path in sorted(decomp_dir.glob("*.c"))]
    build_manifest = _tracked_build_files(build_dir)
    build_files = [_file_manifest(path) for path in build_manifest.values()]
    build_c_files = [item for item in build_files if item["name"].endswith(".c")]
    tracked_files = [item for item in build_files if not item["name"].endswith(".c")]

    if project_snapshot and binary is not None:
        project = create_project_snapshot(binary, snapshot_dir)
    else:
        project = {
            "enabled": bool(project_snapshot),
            "found": False,
            "path": "",
            "target": "",
            "snapshot_path": "",
            "file_count": 0,
            "bytes": 0,
            "sha256": "",
            "warning": "project snapshot disabled; signature journal is authoritative",
        }

    snapshot = {
        "dir": str(snapshot_dir.resolve()),
        "stamp": snapshot_dir.name,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "decomp_dir": str(decomp_dir.resolve()),
        "build_dir": str(build_dir.resolve()),
        "delta": True,
        "decomp_files": decomp_files,
        "build_files": tracked_files,
        "build_c_files": build_c_files,
        "missing_build_files": [],
        "decomp_c_count": len(decomp_files),
        "decomp_c_bytes": sum(item["size"] for item in decomp_files),
        "build_c_count": len(build_c_files),
        "build_c_bytes": sum(item["size"] for item in build_c_files),
        "build_manifest": build_files,
        "build_delta": None,
        "signature_journal": str((snapshot_dir / "signature_journal.json").resolve()),
        "project": project,
        "project_snapshot": bool(project.get("found")),
        "strategy": "metadata manifest + affected decomp backup + changed build files"
                    + (" + Ghidra .rep" if project.get("found") else ""),
    }
    manifest = {
        "schema": 2,
        "created_at": snapshot["created_at"],
        "stamp": snapshot["stamp"],
        "decomp_dir": snapshot["decomp_dir"],
        "build_dir": snapshot["build_dir"],
        "strategy": snapshot["strategy"],
        "decomp": {"count": len(decomp_files), "files": decomp_files},
        "build": {"files": build_files},
        "build_delta": None,
        "signature_journal": snapshot["signature_journal"],
        "project": project,
    }
    manifest_path = snapshot_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    snapshot["manifest"] = str(manifest_path.resolve())
    return snapshot


def create_snapshot(decomp_dir, build_dir, stamp=None, binary=None,
                    project_snapshot=True):
    """Back up everything the apply/rebuild step can overwrite.

    Returns a JSON-serialisable dict (also written to ``manifest.json``).
    """
    decomp_dir = Path(decomp_dir)
    build_dir = Path(build_dir)
    if not decomp_dir.is_dir():
        raise InputError("decomp dir not found: %s" % decomp_dir)
    if not build_dir.is_dir():
        raise InputError("build dir not found: %s" % build_dir)

    root = build_dir / SNAPSHOT_ROOT
    root.mkdir(parents=True, exist_ok=True)
    stamp = stamp or utc_stamp()
    snapshot_dir = _unique_snapshot_dir(root, stamp)
    (snapshot_dir / "decomp").mkdir(parents=True)
    (snapshot_dir / "build" / "c").mkdir(parents=True)

    decomp_files = []
    for source in sorted(decomp_dir.glob("*.c")):
        decomp_files.append(
            _copy_tracked(source, snapshot_dir / "decomp" / source.name))

    build_files = []
    missing_build_files = []
    for name in TRACKED_BUILD_FILES:
        source = build_dir / name
        if source.is_file():
            build_files.append(
                _copy_tracked(source, snapshot_dir / "build" / name))
        else:
            missing_build_files.append(name)

    build_c_files = []
    for source in sorted(build_dir.glob("*.c")):
        build_c_files.append(
            _copy_tracked(source, snapshot_dir / "build" / "c" / source.name))

    if project_snapshot and binary is not None:
        project = create_project_snapshot(binary, snapshot_dir)
    else:
        project = {
            "enabled": False,
            "found": False,
            "path": "",
            "target": "",
            "snapshot_path": "",
            "file_count": 0,
            "bytes": 0,
            "sha256": "",
            "warning": "project snapshot disabled",
        }

    decomp_bytes = sum(item["size"] for item in decomp_files)
    build_c_bytes = sum(item["size"] for item in build_c_files)
    snapshot = {
        "dir": str(snapshot_dir.resolve()),
        "stamp": snapshot_dir.name,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "decomp_dir": str(decomp_dir.resolve()),
        "build_dir": str(build_dir.resolve()),
        "decomp_files": decomp_files,
        "build_files": build_files,
        "missing_build_files": missing_build_files,
        "build_c_files": build_c_files,
        "decomp_c_count": len(decomp_files),
        "decomp_c_bytes": decomp_bytes,
        "build_c_count": len(build_c_files),
        "build_c_bytes": build_c_bytes,
        "project": project,
        "project_snapshot": bool(project.get("found")),
        "strategy": (
            "full decomp/*.c backup + tracked build files "
            "(Makefile, function_prototypes.h, globals.h, ghidra_types.h, "
            "compat.h) + all build/*.c"
            + (" + Ghidra .rep" if project.get("found") else "")
        ),
    }
    manifest = {
        "schema": 1,
        "created_at": snapshot["created_at"],
        "stamp": snapshot["stamp"],
        "decomp_dir": snapshot["decomp_dir"],
        "build_dir": snapshot["build_dir"],
        "strategy": snapshot["strategy"],
        "decomp": {
            "count": len(decomp_files),
            "bytes": decomp_bytes,
            "files": decomp_files,
        },
        "build": {
            "tracked": [item["name"] for item in build_files],
            "missing": missing_build_files,
            "files": build_files,
        },
        "build_c": {
            "count": len(build_c_files),
            "bytes": build_c_bytes,
            "files": build_c_files,
        },
        "project": project,
    }
    manifest_path = snapshot_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    snapshot["manifest"] = str(manifest_path.resolve())
    return snapshot


def _write_delta_manifest(snapshot):
    manifest_path = Path(snapshot["manifest"])
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["build_delta"] = snapshot.get("build_delta")
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def promote_build_delta(snapshot, build_dir, candidate_dir):
    """Back up and promote only files whose content differs from baseline."""
    build_dir = Path(build_dir)
    candidate_dir = Path(candidate_dir)
    before = {item["name"]: item for item in snapshot.get("build_manifest", [])}
    after = {path.name: _file_manifest(path)
             for path in _tracked_build_files(candidate_dir).values()}
    changed = []
    for name in sorted(set(before) | set(after)):
        if name in before and name in after and before[name]["sha256"] == after[name]["sha256"]:
            continue
        existed = name in before
        entry = {"name": name, "existed": existed}
        if existed:
            backup = Path(snapshot["dir"]) / "build_backup" / name
            backup.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(build_dir / name, backup)
            entry["backup"] = str(backup.resolve())
        changed.append(entry)

    snapshot["build_delta"] = {
        "changed": changed,
        "candidate_dir": str(candidate_dir.resolve()),
    }
    _write_delta_manifest(snapshot)

    promoted = 0
    removed = 0
    for entry in changed:
        name = entry["name"]
        target = build_dir / name
        source = candidate_dir / name
        if source.is_file():
            shutil.copy2(source, target)
            promoted += 1
        elif target.exists():
            target.unlink()
            removed += 1
    return {"changed": changed, "promoted": promoted, "removed": removed}


def restore_delta_snapshot(snapshot, touch=True):
    """Restore only affected decomp files and the recorded build delta."""
    snapshot_dir = Path(snapshot["dir"])
    decomp_dir = Path(snapshot["decomp_dir"])
    build_dir = Path(snapshot["build_dir"])
    stats = {
        "project_restored": 0,
        "decomp_restored": 0,
        "decomp_removed": 0,
        "build_restored": 0,
        "build_removed": 0,
        "build_c_restored": 0,
        "build_c_removed": 0,
        "touched": 0,
    }
    restored = []

    project = snapshot.get("project") or {}
    if project.get("found"):
        source = Path(project["snapshot_path"])
        target = Path(project["target"])
        if not source.is_dir():
            raise InputError("project snapshot missing: %s" % source)
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(source, target, symlinks=True)
        stats["project_restored"] = 1

    journal_path = Path(snapshot.get("signature_journal") or "")
    if journal_path.is_file():
        journal = json.loads(journal_path.read_text(encoding="utf-8"))
        backup = journal.get("decomp_backup") or {}
        backup_dir = Path(backup.get("backup_dir") or "")
        for name in backup.get("files", []):
            source = backup_dir / name
            target = decomp_dir / name
            if source.is_file():
                shutil.copy2(source, target)
                restored.append(target)
                stats["decomp_restored"] += 1
        for name in backup.get("missing", []):
            target = decomp_dir / name
            if target.exists():
                target.unlink()
                stats["decomp_removed"] += 1

    delta = snapshot.get("build_delta") or {}
    for entry in delta.get("changed", []):
        name = entry["name"]
        target = build_dir / name
        if entry.get("existed"):
            source = Path(entry["backup"])
            if not source.is_file():
                raise InputError("build delta backup missing: %s" % source)
            shutil.copy2(source, target)
            restored.append(target)
            stats["build_restored"] += 1
            if name.endswith(".c"):
                stats["build_c_restored"] += 1
        elif target.exists():
            target.unlink()
            stats["build_removed"] += 1
            if name.endswith(".c"):
                stats["build_c_removed"] += 1

    if touch:
        for path in restored:
            if path.exists():
                os.utime(path, None)
                stats["touched"] += 1
    return stats


def snapshot_summary(snapshot):
    """Compact view of a snapshot for the top-level report."""
    return {
        "dir": snapshot["dir"],
        "manifest": snapshot["manifest"],
        "stamp": snapshot["stamp"],
        "strategy": snapshot["strategy"],
        "decomp_c_count": snapshot["decomp_c_count"],
        "decomp_c_bytes": snapshot["decomp_c_bytes"],
        "decomp_c_files": [item["name"] for item in snapshot["decomp_files"]],
        "build_files": [item["name"] for item in snapshot["build_files"]],
        "missing_build_files": list(snapshot["missing_build_files"]),
        "build_c_count": snapshot["build_c_count"],
        "build_c_bytes": snapshot["build_c_bytes"],
        "build_c_files": [item["name"] for item in snapshot["build_c_files"]],
        "project": snapshot.get("project", {}),
        "project_snapshot": bool(snapshot.get("project_snapshot")),
        "delta": bool(snapshot.get("delta")),
        "signature_journal": snapshot.get("signature_journal"),
        "build_delta": snapshot.get("build_delta"),
    }


def restore_snapshot(snapshot, touch=True):
    """Restore a full snapshot or a metadata/delta transaction."""
    if snapshot.get("delta"):
        return restore_delta_snapshot(snapshot, touch=touch)
    snapshot_dir = Path(snapshot["dir"])
    decomp_dir = Path(snapshot["decomp_dir"])
    build_dir = Path(snapshot["build_dir"])
    decomp_dir.mkdir(parents=True, exist_ok=True)
    build_dir.mkdir(parents=True, exist_ok=True)

    restored = []
    stats = {
        "project_restored": 0,
        "decomp_restored": 0,
        "decomp_removed": 0,
        "build_restored": 0,
        "build_removed": 0,
        "build_c_restored": 0,
        "build_c_removed": 0,
        "touched": 0,
    }

    # Project first: the .rep is the authority; .c files are derived from it.
    project = snapshot.get("project") or {}
    if project.get("found"):
        source = Path(project["snapshot_path"])
        target = Path(project["target"])
        if not source.is_dir():
            raise InputError(
                "project snapshot missing: %s" % source)
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(source, target, symlinks=True)
        stats["project_restored"] = 1

    for item in snapshot["decomp_files"]:
        target = decomp_dir / item["name"]
        shutil.copy2(snapshot_dir / "decomp" / item["name"], target)
        restored.append(target)
        stats["decomp_restored"] += 1
    keep = {item["name"] for item in snapshot["decomp_files"]}
    for path in decomp_dir.glob("*.c"):
        if path.name not in keep:
            path.unlink()
            stats["decomp_removed"] += 1

    for item in snapshot["build_files"]:
        target = build_dir / item["name"]
        shutil.copy2(snapshot_dir / "build" / item["name"], target)
        restored.append(target)
        stats["build_restored"] += 1
    for name in snapshot["missing_build_files"]:
        path = build_dir / name
        if path.exists():
            path.unlink()
            stats["build_removed"] += 1

    for item in snapshot["build_c_files"]:
        target = build_dir / item["name"]
        shutil.copy2(snapshot_dir / "build" / "c" / item["name"], target)
        restored.append(target)
        stats["build_c_restored"] += 1
    keep_c = {item["name"] for item in snapshot["build_c_files"]}
    for path in build_dir.glob("*.c"):
        if path.name not in keep_c:
            path.unlink()
            stats["build_c_removed"] += 1

    if touch:
        for path in restored:
            if path.exists():
                os.utime(path, None)
                stats["touched"] += 1
    return stats


# --------------------------------------------------------------------------- #
# Compile / apply / regenerate steps
# --------------------------------------------------------------------------- #


def compile_stats(output, returncode=0, build_dir=None, duration_s=0.0,
                  timed_out=False, missing_before=None, command=None):
    """Turn a make output into the statistics used by the transaction."""
    signatures = parse_error_signatures(output)
    expected, missing = list_missing_objects(build_dir) if build_dir else ([], [])
    return {
        "command": command,
        "returncode": returncode,
        "timed_out": timed_out,
        "duration_s": round(duration_s, 3),
        "errors": count_errors(output),
        "undefined_references": count_undefined_references(output),
        "error_signatures": signatures[:MAX_ERROR_SIGNATURES],
        "error_signature_count": len(signatures),
        "objects_expected": len(expected),
        "missing_objects": missing[:MAX_ERROR_SIGNATURES],
        "missing_object_count": len(missing),
        "compiled_object_count": len(expected) - len(missing),
        "missing_objects_before": missing_before,
        "output_tail": truncate_output(output, MAX_STEP_OUTPUT),
    }


def compile_build(build_dir):
    """Run ``make -k -j4`` and return :func:`compile_stats`."""
    expected_before, missing_before = list_missing_objects(build_dir)
    command = make_command(build_dir)
    started = time.monotonic()
    result = run_command(command, timeout=MAKE_TIMEOUT)
    return compile_stats(
        result["output"],
        returncode=result["returncode"],
        build_dir=build_dir,
        duration_s=time.monotonic() - started,
        timed_out=result["timed_out"],
        missing_before=len(missing_before),
        command=result["command"],
    )


def clean_build(build_dir):
    """Run ``make clean`` and return a small status dict (never raises)."""
    command = make_clean_command(build_dir)
    started = time.monotonic()
    result = run_command(command, timeout=MAKE_TIMEOUT)
    return {
        "command": result["command"],
        "returncode": result["returncode"],
        "timed_out": result["timed_out"],
        "duration_s": round(time.monotonic() - started, 3),
        "output_tail": truncate_output(result["output"], MAX_STEP_OUTPUT),
    }


def parse_applied_names(output):
    """Function names from fix_signatures' ``Applied <name> -> <sig>`` logs."""
    names = []
    seen = set()
    for match in re.finditer(r"\bApplied\s+(\S+)\s+->", output or ""):
        name = match.group(1)
        if name not in seen:
            seen.add(name)
            names.append(name)
    return names


def parse_applied_counts(output):
    match = re.search(r"Signatures applied:\s*(\d+)\s*/\s*(\d+)", output or "")
    if not match:
        return None, None
    return int(match.group(1)), int(match.group(2))


def run_fix_signatures(binary, signatures, decomp_dir, scope, ghidra_dir=None,
                       journal_path=None):
    command = build_fix_signatures_cmd(
        binary, signatures, decomp_dir, scope, ghidra_dir=ghidra_dir,
        journal_path=journal_path)
    result = run_command(command, cwd=HERE, timeout=APPLY_TIMEOUT)
    result["changed"] = parse_applied_names(result["output"])
    result["applied"], result["requested"] = parse_applied_counts(
        result["output"])
    return result


def run_restore_journal(binary, journal_path, ghidra_dir=None):
    command = build_restore_journal_cmd(binary, journal_path, ghidra_dir=ghidra_dir)
    return run_command(command, cwd=HERE, timeout=APPLY_TIMEOUT)


def run_decompile_helper(binary, decomp_dir, build_dir):
    command = build_decompile_helper_cmd(binary, decomp_dir, build_dir)
    return run_command(command, cwd=HERE, timeout=HELPER_TIMEOUT)


def step_summary(result, limit=MAX_STEP_OUTPUT):
    return {
        "command": result.get("command"),
        "returncode": result.get("returncode"),
        "timed_out": result.get("timed_out"),
        "duration_s": result.get("duration_s"),
        "error": result.get("error"),
        "output_tail": truncate_output(result.get("output") or "", limit),
    }


def should_rollback(after_errors, baseline_errors):
    """Compatibility helper for the legacy count-only criterion."""
    if after_errors is None or baseline_errors is None:
        return False
    return after_errors > baseline_errors


def should_rollback_stats(before, after):
    """Rollback when the agreed multi-metric acceptance rule rejects a candidate."""
    accepted, _reason, _details = repair_metrics.acceptance_decision(
        before, after)
    return not accepted


def make_unusable(stats):
    """True for an environment failure (no make/gcc, no Makefile targets)."""
    if stats.get("timed_out"):
        return True
    if stats.get("returncode") == 0:
        return False
    text = stats.get("output_tail") or ""
    if re.search(
        r"No rule to make target|No targets specified|command not found|"
        r"make: .*No such file or directory|Permission denied",
        text,
    ):
        return True
    return (
        stats.get("errors", 0) == 0
        and stats.get("undefined_references", 0) == 0
        and stats.get("missing_object_count", 0) == 0
    )


# --------------------------------------------------------------------------- #
# Signatures / report I/O
# --------------------------------------------------------------------------- #


def load_signatures(path):
    path = Path(path)
    try:
        # utf-8-sig: Windows editors/tools often write a BOM.
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise InputError("cannot read signatures: %s" % exc) from exc
    except json.JSONDecodeError as exc:
        raise InputError("signatures is not valid JSON: %s" % exc) from exc
    if not isinstance(data, list):
        raise InputError("--signatures must be a JSON list")
    if not data:
        raise InputError("--signatures list is empty")
    for index, spec in enumerate(data):
        if not isinstance(spec, dict):
            raise InputError("signature entry %d is not an object" % index)
        if not spec.get("name") and not spec.get("address"):
            raise InputError("signature entry %d has no name/address" % index)
        if not isinstance(spec.get("signature"), str) or not spec["signature"].strip():
            raise InputError("signature entry %d has no signature string" % index)
    return data


def signature_names(specs):
    return [str(spec.get("name") or spec.get("address")) for spec in specs]


def write_report(report, path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    path.write_text(text, encoding="utf-8")
    return path


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _append_step_note(notes, label, summary, extra=""):
    head = "[%s] rc=%s timed_out=%s duration=%ss%s" % (
        label,
        summary.get("returncode"),
        summary.get("timed_out"),
        summary.get("duration_s"),
        (" " + extra) if extra else "",
    )
    notes.append(head)
    tail = (summary.get("output_tail") or "").strip()
    if tail:
        notes.append(tail)


def summarize_compile(stats):
    keys = (
        "command",
        "returncode",
        "timed_out",
        "duration_s",
        "errors",
        "undefined_references",
        "error_signature_count",
        "error_signatures",
        "objects_expected",
        "missing_object_count",
        "missing_objects_before",
        "output_tail",
    )
    return {key: stats.get(key) for key in keys}


# --------------------------------------------------------------------------- #
# Transaction
# --------------------------------------------------------------------------- #


def _report_skeleton(command, args, binary, decomp, build, signatures,
                     specs, snapshot):
    return {
        "tool": "sig_txn",
        "schema": 2,
        "ok": False,
        "error": None,
        "dry_run": bool(args.dry_run),
        "timestamp": _now_iso(),
        "finished_at": None,
        "command": list(command),
        "command_line": " ".join(str(part) for part in command),
        "binary": str(binary),
        "decomp_dir": str(decomp),
        "build_dir": str(build),
        "scope": args.scope,
        "signatures": str(signatures),
        "signature_count": len(specs),
        "signature_names": signature_names(specs),
        "signature_specs": specs,
        "snapshot_dir": snapshot["dir"],
        "snapshot": snapshot_summary(snapshot),
        "baseline_errors": None,
        "after_errors": None,
        "restored_errors": None,
        "rolled_back": False,
        "changed": [],
        "affected": [],
        "scope_details": None,
        "project_snapshot": bool(snapshot.get("project_snapshot")),
        "project_rollback": ("full-snapshot" if snapshot.get("project_snapshot")
                             else "signature-journal"),
        "signature_journal": snapshot.get("signature_journal"),
        "baseline": None,
        "after": None,
        "steps": {},
        "rollback": None,
        "new_error_signatures": [],
        "notes": "",
        "hidden_decisions": list(HIDDEN_DECISIONS),
    }


def execute(args, command=None):
    """Run the transaction described by argparse ``args``.

    Returns ``(report, exit_code)``; the report is written both to
    ``<snapshot>/report.json`` and to ``--report``.
    """
    command = command or ([sys.executable, str(Path(__file__).resolve())]
                          + list(sys.argv[1:]))
    binary = Path(args.binary).expanduser().resolve()
    decomp = Path(args.decomp_dir).expanduser().resolve()
    build = Path(args.build_dir).expanduser().resolve()
    signatures = Path(args.signatures).expanduser().resolve()
    report_path = (Path(args.report).expanduser().resolve()
                   if args.report else Path.cwd() / "sig_txn_report.json")

    if not binary.is_file():
        raise InputError("binary not found: %s" % binary)
    if not decomp.is_dir():
        raise InputError("decomp dir not found: %s" % decomp)
    if not build.is_dir():
        raise InputError("build dir not found: %s" % build)
    if not (build / "Makefile").is_file():
        raise InputError("build dir has no Makefile: %s" % build)
    specs = load_signatures(signatures)
    names = signature_names(specs)

    full_snapshot = (bool(getattr(args, "full_snapshot", False))
                     or not fix_signatures_supports_journal())
    project_snapshot = full_snapshot and not getattr(args, "no_project_snapshot", False)
    if full_snapshot:
        snapshot = create_snapshot(
            decomp, build, binary=binary, project_snapshot=project_snapshot)
    else:
        snapshot = create_delta_snapshot(
            decomp, build, binary=binary, project_snapshot=project_snapshot)
    journal_path = snapshot.get("signature_journal")
    snapshot_report = Path(snapshot["dir"]) / "report.json"
    report = _report_skeleton(command, args, binary, decomp, build,
                              signatures, specs, snapshot)
    notes = []
    LOG.info("snapshot: %s (%d decomp .c, %d build .c, project=%s)",
             snapshot["dir"], snapshot["decomp_c_count"],
             snapshot["build_c_count"], snapshot.get("project_snapshot"))
    notes.append(
        "[snapshot] dir=%s decomp_c=%d decomp_bytes=%d build_files=%d "
        "missing_build_files=%s build_c=%d project_snapshot=%s "
        "project_bytes=%d strategy=%s"
        % (snapshot["dir"], snapshot["decomp_c_count"],
           snapshot["decomp_c_bytes"], len(snapshot["build_files"]),
           snapshot["missing_build_files"], snapshot["build_c_count"],
           snapshot.get("project_snapshot"),
           (snapshot.get("project") or {}).get("bytes", 0),
           snapshot["strategy"]))
    project_warning = (snapshot.get("project") or {}).get("warning")
    if project_warning:
        notes.append("[project] " + project_warning)

    def finalize(exit_code):
        joined = "\n".join(notes)
        report["notes"] = truncate_output(joined, MAX_NOTES)
        report["finished_at"] = _now_iso()
        write_report(report, snapshot_report)
        write_report(report, report_path)
        LOG.info("report: %s | snapshot report: %s", report_path,
                 snapshot_report)
        return report, exit_code

    # Make sure even a crash right after the snapshot leaves a report behind.
    write_report(report, snapshot_report)

    # -- baseline --------------------------------------------------------- #
    if getattr(args, "clean", True):
        cleaned = clean_build(build)
        report["steps"]["baseline_clean"] = cleaned
        _append_step_note(notes, "baseline_clean", cleaned)
        LOG.info("baseline clean: rc=%s", cleaned["returncode"])
    baseline = compile_build(build)
    report["baseline_errors"] = baseline["errors"]
    report["baseline"] = summarize_compile(baseline)
    report["steps"]["baseline"] = summarize_compile(baseline)
    _append_step_note(
        notes, "baseline", report["steps"]["baseline"],
        extra="errors=%d undefined=%d missing_objects=%d/%d"
        % (baseline["errors"], baseline["undefined_references"],
           baseline["missing_object_count"], baseline["objects_expected"]))
    LOG.info("baseline: %d error(s), %d missing object(s)",
             baseline["errors"], baseline["missing_object_count"])

    if make_unusable(baseline):
        report["error"] = (
            "baseline make failed without usable diagnostics "
            "(rc=%s); is WSL/gcc/make available?"
            % baseline["returncode"])
        notes.append("[abort] " + report["error"])
        return finalize(2)

    if args.dry_run:
        report["ok"] = True
        notes.append("[dry-run] apply/decompile-helper skipped by design")
        LOG.info("dry-run: snapshot + baseline only")
        return finalize(0)

    # -- apply ------------------------------------------------------------ #
    if not fix_signatures_supports_reuse():
        notes.append(
            "[apply] fix_signatures.py has no --reuse flag; relying on its "
            "default reuse (never passing --no-reuse)")
    apply_result = run_fix_signatures(
        binary=binary,
        signatures=signatures,
        decomp_dir=decomp,
        scope=args.scope,
        ghidra_dir=args.ghidra_dir,
        journal_path=journal_path,
    )
    changed = list(apply_result.get("changed") or [])
    if not changed and apply_result.get("returncode") == 0:
        changed = list(names)
        notes.append(
            "[apply] could not parse 'Applied ' lines; "
            "changed falls back to the signature list")
    report["changed"] = changed
    if journal_path and Path(journal_path).is_file():
        journal = json.loads(Path(journal_path).read_text(encoding="utf-8"))
        affected = journal.get("affected") or {}
        report["affected"] = list(affected.get("names") or [])
        report["scope_details"] = affected
    apply_summary = step_summary(apply_result)
    apply_summary["applied"] = apply_result.get("applied")
    apply_summary["requested"] = apply_result.get("requested")
    apply_summary["changed"] = changed
    report["steps"]["fix_signatures"] = apply_summary
    _append_step_note(
        notes, "fix_signatures", apply_summary,
        extra="changed=%d/%d" % (len(changed), len(names)))
    LOG.info("fix_signatures: rc=%s changed=%d",
             apply_result["returncode"], len(changed))

    def rollback(reason):
        LOG.warning("rollback: %s", reason)
        report["rolled_back"] = True
        report["ok"] = False
        report["error"] = reason
        notes.append("[rollback] " + reason)
        rollback_info = {"reason": reason, "restored": None}
        try:
            if (snapshot.get("delta") and journal_path
                    and Path(journal_path).is_file()
                    and not snapshot.get("project_snapshot")):
                restore_result = run_restore_journal(
                    binary, journal_path, ghidra_dir=args.ghidra_dir)
                rollback_info["signature_restore"] = step_summary(restore_result)
                if restore_result["returncode"] != 0:
                    raise RuntimeError(
                        "signature journal restore failed (rc=%s)"
                        % restore_result["returncode"])
            stats = restore_snapshot(snapshot, touch=True)
            rollback_info["restored"] = stats
            notes.append(
                "[restore] project=%(project_restored)d decomp=%(decomp_restored)d "
                "(+%(decomp_removed)d removed) build=%(build_restored)d build_c="
                "%(build_c_restored)d (+%(build_c_removed)d removed) "
                "touched=%(touched)d" % stats)
        except Exception as exc:  # restore must never abort the report
            rollback_info["error"] = str(exc)
            notes.append("[restore] FAILED: %s" % exc)
            LOG.error("restore failed: %s", exc)
        report["rollback"] = rollback_info

        if getattr(args, "clean", True):
            cleaned = clean_build(build)
            report["steps"]["restored_clean"] = cleaned
            _append_step_note(notes, "restored_clean", cleaned)
        restored = compile_build(build)
        report["restored_errors"] = restored["errors"]
        restored_summary = summarize_compile(restored)
        report["steps"]["restored"] = restored_summary
        _append_step_note(
            notes, "restored", restored_summary,
            extra="errors=%d missing_objects=%d/%d"
            % (restored["errors"], restored["missing_object_count"],
               restored["objects_expected"]))
        LOG.info("restored build: %d error(s)", restored["errors"])
        return finalize(1)

    if apply_result["returncode"] != 0:
        return rollback(
            "fix_signatures failed (rc=%s)" % apply_result["returncode"])

    # -- regenerate build + compile --------------------------------------- #
    if snapshot.get("delta"):
        candidate = Path(snapshot["dir"]) / "candidate"
        helper_result = run_decompile_helper(
            binary=binary, decomp_dir=decomp, build_dir=candidate)
    else:
        candidate = build
        helper_result = run_decompile_helper(
            binary=binary, decomp_dir=decomp, build_dir=build)
    helper_summary = step_summary(helper_result)
    report["steps"]["decompile_helper"] = helper_summary
    _append_step_note(notes, "decompile_helper", helper_summary)
    LOG.info("decompile_helper: rc=%s", helper_result["returncode"])
    if helper_result["returncode"] != 0:
        return rollback(
            "decompile_helper failed (rc=%s)" % helper_result["returncode"])

    if snapshot.get("delta"):
        try:
            delta = promote_build_delta(snapshot, build, candidate)
            report["build_delta"] = delta
            notes.append(
                "[build-delta] changed=%d promoted=%d removed=%d"
                % (len(delta["changed"]), delta["promoted"], delta["removed"]))
        except Exception as exc:
            return rollback("build delta promotion failed: %s" % exc)

    if getattr(args, "clean", True):
        cleaned = clean_build(build)
        report["steps"]["after_clean"] = cleaned
        _append_step_note(notes, "after_clean", cleaned)
        LOG.info("after clean: rc=%s", cleaned["returncode"])
    after = compile_build(build)
    report["after_errors"] = after["errors"]
    report["after"] = summarize_compile(after)
    report["steps"]["after"] = summarize_compile(after)
    _append_step_note(
        notes, "after", report["steps"]["after"],
        extra="errors=%d undefined=%d missing_objects=%d/%d"
        % (after["errors"], after["undefined_references"],
           after["missing_object_count"], after["objects_expected"]))
    LOG.info("after: %d error(s) (baseline %d)",
             after["errors"], baseline["errors"])

    baseline_signatures = set(baseline.get("error_signatures") or [])
    new_signatures = [signature for signature in
                      (after.get("error_signatures") or [])
                      if signature not in baseline_signatures]
    report["new_error_signatures"] = new_signatures[:MAX_NEW_SIGNATURES]
    report["new_error_signature_count"] = len(new_signatures)

    if make_unusable(after):
        return rollback(
            "after make failed without usable diagnostics (rc=%s)"
            % after["returncode"])
    accepted, acceptance_reason, acceptance_details = \
        repair_metrics.acceptance_decision(baseline, after)
    report["acceptance"] = {
        "accepted": accepted,
        "reason": acceptance_reason,
        "details": acceptance_details,
    }
    if not accepted:
        return rollback(
            "multi-metric regression (%s): errors %d->%d, missing %d->%d, "
            "compiled %d->%d, new_error_signatures=%d"
            % (acceptance_reason,
               baseline["errors"], after["errors"],
               baseline["missing_object_count"], after["missing_object_count"],
               baseline["compiled_object_count"], after["compiled_object_count"],
               len(new_signatures)))

    if journal_path and Path(journal_path).is_file():
        try:
            journal = json.loads(Path(journal_path).read_text(encoding="utf-8"))
            journal["status"] = "kept"
            journal["kept_at"] = _now_iso()
            Path(journal_path).write_text(
                json.dumps(journal, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        except OSError as exc:
            notes.append("[journal] could not mark kept: %s" % exc)

    report["ok"] = True
    if new_signatures:
        notes.append(
            "[note] %d new error signature(s) appeared but multi-metric "
            "acceptance kept the transaction (%s). Sample: %s"
            % (len(new_signatures), acceptance_reason,
               "; ".join(new_signatures[:5])))
    notes.append(
        "[result] kept: errors=%d->%d missing_objects=%d->%d compiled=%d->%d (%s)"
        % (baseline["errors"], after["errors"],
           baseline["missing_object_count"], after["missing_object_count"],
           baseline["compiled_object_count"], after["compiled_object_count"],
           acceptance_reason))
    LOG.info("kept by multi-metric acceptance: %s", acceptance_reason)
    return finalize(0)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def build_parser():
    parser = argparse.ArgumentParser(
        description="Signature transaction: snapshot -> apply -> rebuild -> "
                    "rollback if the build gets worse.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("binary", help="binary the decompilation came from")
    parser.add_argument("decomp_dir", help="directory of Ghidra .c files")
    parser.add_argument("build_dir", help="generated build dir (with Makefile)")
    parser.add_argument("--signatures", required=True,
                        help="JSON list of {name/address, signature}")
    parser.add_argument("--scope", choices=("related", "callers", "changed", "all"),
                        default="related",
                        help="related closure (default), transitive callers, "
                             "changed only, or every function")
    parser.add_argument("--ghidra-dir", default=None,
                        help="Ghidra install dir forwarded to fix_signatures.py")
    parser.add_argument("--report", default=None,
                        help="report path (default: ./sig_txn_report.json)")
    parser.add_argument("--dry-run", action="store_true",
                        help="only snapshot + baseline; do not apply signatures")
    parser.add_argument(
        "--no-clean", action="store_true",
        help="do not run make clean before baseline/after/restored builds "
             "(default: clean, so stale .o files cannot hide errors)")
    parser.add_argument(
        "--full-snapshot", action="store_true",
        help="also copy all decomp/build sources and the Ghidra .rep; "
             "default is signature journal plus changed-file backups")
    parser.add_argument(
        "--no-project-snapshot", action="store_true",
        help="with --full-snapshot, omit the Ghidra .rep copy (deprecated)")
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    args.clean = not args.no_clean
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )
    command = ([sys.executable, str(Path(__file__).resolve())]
               + list(sys.argv[1:] if argv is None else argv))
    try:
        report, code = execute(args, command=command)
    except InputError as exc:
        LOG.error("input error: %s", exc)
        print("sig_txn: input error: %s" % exc, file=sys.stderr)
        return 2
    print(
        "sig_txn: baseline_errors=%s after_errors=%s restored_errors=%s "
        "rolled_back=%s changed=%d snapshot=%s"
        % (report["baseline_errors"], report["after_errors"],
           report["restored_errors"], report["rolled_back"],
           len(report["changed"]), report["snapshot_dir"]))
    return code


if __name__ == "__main__":
    sys.exit(main())
