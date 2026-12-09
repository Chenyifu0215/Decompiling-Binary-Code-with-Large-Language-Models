#!/usr/bin/env python3
"""fix_conflicts.py - 错误驱动移除与系统头冲突的函数声明/实现。

动态二进制里可能有「与 libc 同名但自己实现」的函数（如 bash 的 getenv），
其原型/定义会和系统头 conflicting——每个 include prototype.h 的文件都报，
一个函数能放大成几千条错误。

流程：
  1. 编译，收集 `conflicting types for 'X'`
  2. 从 function_prototypes.h 移除这些声明
  3. 从 Makefile 的 SRCS 移除对应的 .c（并在目录里重命名为 .c.bak）
  4. 重新编译验证

用法：
    python fix_conflicts.py <build_dir> [--dry-run]
"""

import argparse
import json
import logging
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import repair_metrics

LOG = logging.getLogger("fix_conf")

_CONF_RE = re.compile(r"conflicting types for .([A-Za-z_]\w*).")


def compile_output(build_dir):
    import platform
    from orchestrator import to_wsl
    make_cmd = (
        ["wsl", "make", "-C", to_wsl(build_dir), "-k", "-j"]
        if platform.system() == "Windows"
        else ["make", "-C", str(build_dir), "-k", "-j"]
    )
    proc = subprocess.run(make_cmd, capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    return (proc.stdout or "") + "\n" + (proc.stderr or "")


def _matches(basename, names):
    return basename in names or any(basename.startswith(n + "_") for n in names)


def _stats_from_output(output, build_dir):
    from orchestrator import parse_errors
    errors = [error for error in parse_errors(output)
              if error.get("kind") == "error"
              and str(error.get("file", "")).endswith(".c")
              and int(error.get("line", 0) or 0) > 0]
    stats = {
        "errors": len(errors),
        "error_signatures": [repair_metrics.error_signature(error)
                             for error in errors],
    }
    stats.update(repair_metrics.object_stats(build_dir))
    return stats


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build_dir")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(message)s")

    build_dir = Path(args.build_dir)
    out = compile_output(build_dir)
    names = sorted({m.group(1) for m in _CONF_RE.finditer(out)})
    LOG.info("conflicting 函数: %d 个：%s", len(names),
             ", ".join(names[:20]) + (" ..." if len(names) > 20 else ""))
    if not names or args.dry_run:
        return 0

    before_stats = _stats_from_output(out, build_dir)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    journal_dir = build_dir / ".conflicts_journal" / stamp
    journal_dir.mkdir(parents=True, exist_ok=True)
    backed_up = []
    for filename in ("function_prototypes.h", "Makefile"):
        source = build_dir / filename
        if source.is_file():
            shutil.copy2(source, journal_dir / filename)
            backed_up.append(filename)

    proto = build_dir / "function_prototypes.h"
    if proto.exists():
        text = proto.read_text(encoding="utf-8", errors="replace")
        for name in names:
            text = re.sub(
                r"(?m)^extern[^\n]*\b%s\s*\([^;]*\);\s*\n" % re.escape(name),
                "", text)
        proto.write_text(text, encoding="utf-8")
        LOG.info("已从 function_prototypes.h 移除 %d 个声明", len(names))

    mk = build_dir / "Makefile"
    if mk.exists():
        text = mk.read_text(encoding="utf-8", errors="replace")

        def _repl(match):
            keep = [item for item in match.group(2).split()
                    if not _matches(item[:-2] if item.endswith(".c") else item,
                                    names)]
            return match.group(1) + " ".join(keep)

        new = re.sub(r"(?m)^(SRCS = )(.+)$", _repl, text)
        if new != text:
            mk.write_text(new, encoding="utf-8")
            LOG.info("已从 Makefile 的 SRCS 移除对应 .c")

    moved = []
    for path in build_dir.glob("*.c"):
        if _matches(path.stem, names):
            backup = path.with_suffix(".c.bak")
            if backup.exists():
                LOG.info("备份已存在，保留源文件并跳过：%s", path)
                continue
            path.rename(backup)
            moved.append(backup.name)
    LOG.info("已隔离 %d 个 .c（→ .c.bak）", len(moved))

    after_out = compile_output(build_dir)
    after_stats = _stats_from_output(after_out, build_dir)
    accepted, reason, details = repair_metrics.acceptance_decision(
        before_stats, after_stats)
    journal = {
        "status": "quarantined" if accepted else "rolled_back",
        "names": names,
        "moved": moved,
        "backed_up": backed_up,
        "acceptance": {"accepted": accepted, "reason": reason,
                       "details": details},
    }
    journal_path = journal_dir / "journal.json"
    journal_path.write_text(json.dumps(journal, ensure_ascii=False, indent=2)
                            + "\n", encoding="utf-8")
    if accepted:
        LOG.info("冲突隔离验证通过（%s），journal=%s", reason, journal_path)
        return 0

    for filename in backed_up:
        shutil.copy2(journal_dir / filename, build_dir / filename)
    for backup_name in moved:
        backup = build_dir / backup_name
        target = build_dir / backup_name[:-4] if backup_name.endswith(".bak") \
            else backup.with_suffix(".c")
        if backup.is_file():
            backup.rename(target)
    LOG.error("冲突隔离验证失败（%s），已恢复 journal=%s", reason, journal_path)
    return 1


if __name__ == "__main__":
    sys.exit(main())
