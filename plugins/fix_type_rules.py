#!/usr/bin/env python3
"""Deterministic repairs for common decompiled-C type errors.

The rules are intentionally line-driven: they only rewrite source lines that
GCC actually reported, plus the matching local declaration when a Ghidra
variable was emitted with the wrong pointer/scalar type.
"""

import argparse
import logging
import platform
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

from orchestrator import parse_errors, to_wsl
import repair_metrics

LOG = logging.getLogger("fix_type_rules")


def _line_at(text, line_no):
    lines = text.splitlines()
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1]
    return ""


def _replace_line(text, line_no, new_line):
    lines = text.splitlines()
    if not (1 <= line_no <= len(lines)):
        return text, False
    if lines[line_no - 1] == new_line:
        return text, False
    lines[line_no - 1] = new_line
    return "\n".join(lines) + "\n", True


def _has_pointer_decl(text, name):
    pattern = rf"(?m)^[ \t]+(?:double|float)\s+\*\s*{re.escape(name)}\s*;"
    return re.search(pattern, text) is not None


def _retag_pointer_local(text, name):
    pattern = rf"(?m)^([ \t]+)double\s+\*\s*{re.escape(name)}\s*;"
    updated, count = re.subn(pattern, rf"\1double {name};", text, count=1)
    return updated, count > 0


def retag_double_local(text, line_no, message):
    """Fix a local ``double *`` that is used as a scalar double."""
    line = _line_at(text, line_no)
    if not line:
        return text, False

    candidate = None
    if "assigning to type ‘double *’ from type ‘double’" in message:
        lhs = line.split("=", 1)[0].strip() if "=" in line else ""
        match = re.fullmatch(r"([A-Za-z_]\w*)", lhs)
        if match:
            candidate = match.group(1)
    elif "assigning to type ‘double’ from type ‘double *’" in message:
        rhs = line.split("=", 1)[1] if "=" in line else line
        for name in re.findall(r"\b[A-Za-z_]\w*\b", rhs):
            if _has_pointer_decl(text, name):
                candidate = name
                break
    elif "pointer value used where a floating-point was expected" in message:
        for name in re.findall(r"\b[A-Za-z_]\w*\b", line):
            if _has_pointer_decl(text, name):
                candidate = name
                break

    if not candidate or not _has_pointer_decl(text, candidate):
        return text, False
    return _retag_pointer_local(text, candidate)


def slice_member_to_offset(text, line_no, message):
    """Rewrite Ghidra ``var._offset_size_`` member syntax on a reported line."""
    if "request for member" not in message:
        return text, False
    line = _line_at(text, line_no)
    updated, count = re.subn(
        r"(\b[A-Za-z_]\w*)\._(\d+)_(\d+)_",
        r"*(undefined\3 *)((char *)\1 + \2)",
        line,
    )
    if count == 0:
        return text, False
    return _replace_line(text, line_no, updated)


def widen_scalar_subscript(text, line_no, message):
    """Turn a local scalar used as an array into a pointer declaration."""
    if "subscripted value is neither array nor pointer nor vector" not in message:
        return text, False
    line = _line_at(text, line_no)
    match = re.search(r"\b([A-Za-z_]\w*)\s*\[", line)
    if not match:
        return text, False
    name = match.group(1)
    pattern = rf"(?m)^([ \t]+)([A-Za-z_]\w*[ \t]+){re.escape(name)}\s*;"
    updated, count = re.subn(pattern, rf"\1\2*{name};", text, count=1)
    return updated, count > 0


def array_assignment_to_memcpy(text, line_no, message):
    """Rewrite whole-array assignment to a size-correct memcpy."""
    if "assignment to expression with array type" not in message:
        return text, False
    line = _line_at(text, line_no)
    match = re.match(
        r"^(\s*)([A-Za-z_]\w*(?:\s*\[[^\]]+\])?)\s*=\s*(.+?);\s*(//.*)?$",
        line,
    )
    if not match:
        return text, False
    indent, lhs, rhs, comment = match.groups()
    lhs = lhs.strip()
    replacement = "%smemcpy((char *)%s, (char *)%s, sizeof(%s));" % (
        indent, lhs, rhs.strip(), lhs)
    if comment:
        replacement += " " + comment
    return _replace_line(text, line_no, replacement)


def switch_to_integer(text, line_no, message):
    """Make a non-integer switch controlling expression explicitly integer."""
    if "switch quantity not an integer" not in message:
        return text, False
    line = _line_at(text, line_no)
    updated, count = re.subn(
        r"\bswitch\s*\((.*)\)", r"switch ((long)(\1))", line, count=1)
    if count != 1:
        return text, False
    return _replace_line(text, line_no, updated)


def bit_complement_to_ulong(text, line_no, message):
    """Normalize a simple bit-complement operand to unsigned long."""
    if "wrong type argument to bit-complement" not in message:
        return text, False
    line = _line_at(text, line_no)
    updated, count = re.subn(
        r"~\s*([A-Za-z_]\w*)", r"~(unsigned long)(\1)", line, count=1)
    if count != 1:
        return text, False
    return _replace_line(text, line_no, updated)


def apply_rule(text, error):
    """Apply the first matching deterministic rule to one reported line."""
    line_no = int(error.get("line", 0) or 0)
    message = str(error.get("message", ""))
    for rule in (
        retag_double_local,
        slice_member_to_offset,
        widen_scalar_subscript,
        array_assignment_to_memcpy,
        switch_to_integer,
        bit_complement_to_ulong,
    ):
        updated, changed = rule(text, line_no, message)
        if changed:
            return updated, rule.__name__
    return text, ""


def compile_errors(build_dir):
    make_cmd = (
        ["wsl", "make", "-C", to_wsl(build_dir), "-k", "-j"]
        if platform.system() == "Windows"
        else ["make", "-C", str(build_dir), "-k", "-j"]
    )
    proc = subprocess.run(
        make_cmd, capture_output=True, text=True,
        encoding="utf-8", errors="replace")
    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    return [
        error for error in parse_errors(output)
        if error.get("kind") == "error"
        and str(error.get("file", "")).endswith(".c")
        and int(error.get("line", 0) or 0) > 0
    ]


def compile_stats(build_dir):
    errors = compile_errors(build_dir)
    stats = {
        "errors": len(errors),
        "error_signatures": [repair_metrics.error_signature(error)
                             for error in errors],
    }
    stats.update(repair_metrics.object_stats(build_dir))
    return stats


def repair(build_dir, max_rounds=10, dry_run=False):
    build_dir = Path(build_dir)
    total_files = 0
    total_lines = 0
    total_rules = defaultdict(int)
    backup = {}
    before_stats = None if dry_run else compile_stats(build_dir)
    for round_no in range(1, max_rounds + 1):
        errors = compile_errors(build_dir)
        if not errors:
            break
        by_file = defaultdict(dict)
        for error in errors:
            by_file[str(error.get("file", ""))][int(error.get("line", 0) or 0)] = error
        changed_files = 0
        changed_lines = 0
        for fname, line_errors in sorted(by_file.items()):
            path = build_dir / fname
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            updated = text
            for line_no, error in sorted(line_errors.items()):
                updated, rule = apply_rule(updated, error)
                if rule:
                    changed_lines += 1
                    total_rules[rule] += 1
            if updated != text:
                changed_files += 1
                if not dry_run:
                    backup.setdefault(str(path), text)
                    path.write_text(updated, encoding="utf-8")
        LOG.info("第 %d 轮：错误 %d，改写 %d 个文件/%d 行",
                 round_no, len(errors), changed_files, changed_lines)
        total_files += changed_files
        total_lines += changed_lines
        if changed_files == 0:
            break
    acceptance = None
    rolled_back = False
    if not dry_run and backup and before_stats is not None:
        after_stats = compile_stats(build_dir)
        accepted, reason, details = repair_metrics.acceptance_decision(
            before_stats, after_stats)
        acceptance = {"accepted": accepted, "reason": reason,
                      "details": details}
        if not accepted:
            for filename, content in backup.items():
                Path(filename).write_text(content, encoding="utf-8")
            rolled_back = True
            LOG.error("类型规则验证失败（%s），已回滚 %d 个文件",
                      reason, len(backup))
    return {
        "files": total_files,
        "lines": total_lines,
        "rules": dict(total_rules),
        "dry_run": bool(dry_run),
        "rolled_back": rolled_back,
        "acceptance": acceptance,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir")
    parser.add_argument("--max-rounds", type=int, default=10)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(message)s")
    summary = repair(args.build_dir, args.max_rounds, args.dry_run)
    logging.info("常见类型规则修复：%s", summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
