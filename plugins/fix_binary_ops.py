#!/usr/bin/env python3
"""fix_binary_ops.py - 修复「指针/向量参与位运算」（invalid operands to binary）。

GCC 报 `invalid operands to binary >> (have 'unsigned char *' and 'int')`：
Ghidra 把 SIMD 向量/整数反编译成了指针类型，位运算报错。
把位运算左操作数 cast 成整数：`ptr >> n` -> `(unsigned long)ptr >> n`。

只处理「编译真正报错的行」，避免误伤。

用法：
    python fix_binary_ops.py <build_dir> [--dry-run]
"""

import argparse
import logging
import re
import subprocess
import sys
from pathlib import Path

import repair_metrics

LOG = logging.getLogger("fix_binop")

_ERR_RE = re.compile(
    r"^([A-Za-z0-9_./-]+\.c):(\d+):(\d+): error: invalid operands to binary")
# 行内二元运算：标识符 OP 操作数。操作数可为标识符、字面量，或带一层简单
# cast 的标识符（Ghidra 常见 `DAT_x ^ (uint)DAT_y`）。+/- 也在列：只处理编译
# 真正报错的行，指针相减/相加正是要 cast 的场景。
_OPERAND = r"(?:\(\s*[A-Za-z_]\w*\s*\)\s*)?(?:[A-Za-z_]\w*|0x[0-9a-fA-F]+|\d+)"
_OP_RE = re.compile(
    r"\b([A-Za-z_]\w*)(\s*(?:>>|<<|&|\||\^|\*|/|%|\+|-)\s*)(" + _OPERAND + r")")
# 主规则要求左侧是简单标识符；Ghidra 常见左侧是整段表达式（以 `)` 结尾），
# 右侧是简单变量（如 `... >> 3) - iVar2;`）。此时只给右侧加 cast。
_TAIL_OP_RE = re.compile(r"\)(\s*(?:>>|<<|&|\||\^|\*|/|%|\+|-)\s*)([A-Za-z_]\w*)\s*;")


def _rewrite_line(src):
    new = src
    # 反复替换直到稳定：`a + b + c` 这类链式表达式一次只能包住一对
    for _ in range(5):
        nxt = _OP_RE.sub(r"(unsigned long)\1\2(unsigned long)\3", new)
        if nxt == new:
            break
        new = nxt
    new = _TAIL_OP_RE.sub(r")\1(unsigned long)\2;", new)
    return new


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
    before_stats = _stats_from_output(out, build_dir)

    # 收集 (file, line)
    targets = {}
    for line in out.splitlines():
        m = _ERR_RE.match(line.strip())
        if m:
            targets.setdefault(m.group(1), set()).add(int(m.group(2)))
    total = sum(len(v) for v in targets.values())
    LOG.info("invalid operands 错误行: %d（%d 个文件）", total, len(targets))

    if args.dry_run:
        for f, lines in sorted(targets.items())[:5]:
            LOG.info("  %s: %d 行", f, len(lines))
        return

    # 对每个错误行，给位运算左操作数加 (unsigned long) cast
    changed_files = 0
    changed_lines = 0
    backup = {}
    for fname, lines in targets.items():
        path = build_dir / fname
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        rows = text.splitlines()
        for ln in sorted(lines):
            if ln - 1 >= len(rows):
                continue
            src = rows[ln - 1]
            new = _rewrite_line(src)
            if new != src:
                rows[ln - 1] = new
                changed_lines += 1
        if rows != text.splitlines():
            backup[str(path)] = text
            path.write_text("\n".join(rows) + "\n", encoding="utf-8")
            changed_files += 1
    LOG.info("已改写 %d 行（%d 个文件）", changed_lines, changed_files)

    if backup:
        after_out = compile_output(build_dir)
        after_stats = _stats_from_output(after_out, build_dir)
        accepted, reason, details = repair_metrics.acceptance_decision(
            before_stats, after_stats)
        if not accepted:
            for filename, content in backup.items():
                Path(filename).write_text(content, encoding="utf-8")
            LOG.error("位运算规则验证失败（%s），已回滚 %d 个文件",
                      reason, len(backup))
        else:
            LOG.info("位运算规则验证通过（%s）", reason)


if __name__ == "__main__":
    main()
