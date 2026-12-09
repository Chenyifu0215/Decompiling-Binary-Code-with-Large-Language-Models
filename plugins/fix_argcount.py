#!/usr/bin/env python3
"""fix_argcount.py - 从调用点推断正确参数数，修正函数声明/定义。

GCC 报 too few/many arguments 说明「被调函数声明的参数数」与「调用点实际
参数数」不一致。若某函数的多数调用点都传 N 个参数，则声明应为 N。

流程：
  1. make -k 收集 too few/many 报错的被调函数名。
  2. 扫描 build 的 .c，统计这些函数在所有调用点的参数数（取众数 N）。
  3. 对所有有调用点证据的函数采用众数 N，不再以最小调用点参数数拒绝。
  4. 把 function_prototypes.h 和 .c 里的函数定义改成 N 个参数（保留原类型）。
  5. too few 调用点不填 0，保留给 ABI 阶段用二进制寄存器证据恢复真实实参。

只改声明/定义文本，不重反编译调用者，也不改调用点。

用法：
    python fix_argcount.py <build_dir> [--min-votes N] [--min-ratio R]
                            [--dry-run] [--report-only]
"""

import argparse
import bisect
import collections
import logging
import re
import subprocess
import sys
from pathlib import Path

LOG = logging.getLogger("fix_argc")

_ARG_ERR_RE = re.compile(
    r"too (?:few|many) arguments to function .([A-Za-z_]\w*)")


def compile_error_details(build_dir):
    import platform
    from orchestrator import parse_errors, to_wsl
    make_cmd = (
        ["wsl", "make", "-C", to_wsl(build_dir), "-k", "-j"]
        if platform.system() == "Windows"
        else ["make", "-C", str(build_dir), "-k", "-j"]
    )
    proc = subprocess.run(make_cmd, capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    return [e for e in parse_errors(output) if e.get("kind") == "error"]


def compile_errors(build_dir):
    errs = compile_error_details(build_dir)
    return len(errs), [e.get("message", "") for e in errs]


def count_args_at(text, pos):
    """从 text[pos] == '(' 开始，返回该调用的参数个数。"""
    depth = 1
    commas = 0
    j = pos + 1
    in_str = None
    while j < len(text):
        c = text[j]
        if in_str:
            if c == "\\":
                j += 2
                continue
            if c == in_str:
                in_str = None
        elif c in "\"'":
            in_str = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                break
        elif c == "," and depth == 1:
            commas += 1
        j += 1
    body = text[pos + 1:j].strip()
    return 0 if not body else commas + 1


def parse_prototype_argcounts(proto_path):
    """Return ``{name: nargs}`` and variadic names from the prototype header."""
    proto_path = Path(proto_path)
    counts = {}
    variadic = set()
    if not proto_path.is_file():
        return counts, variadic
    for line in proto_path.read_text(encoding="utf-8", errors="replace").splitlines():
        match = re.match(
            r"^\s*extern\s+.*?\b([A-Za-z_]\w*)\s*\(", line)
        if not match:
            continue
        name = match.group(1)
        opening = line.find("(", match.start(1))
        params = line[opening + 1:line.rfind(")")] if ")" in line else ""
        if "..." in params:
            variadic.add(name)
            continue
        counts[name] = 0 if params.strip() in ("", "void") else count_args_at(
            line, opening)
    return counts, variadic


def _noncode_spans(text):
    """返回注释/字符串/字符常量覆盖的 [start, end) 区间（升序、不重叠）。

    只为排除「文本里长得像调用」的假调用点（如 Ghidra 的
    ``// Type: undefined FUN_xxx(void)`` 元数据行）；不做完整 C 词法分析。
    """
    spans = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            j = n if j < 0 else j
            spans.append((i, j))
            i = j if j > i else i + 1
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            spans.append((i, j))
            i = j
        elif c in "\"'":
            quote = c
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == quote:
                    j += 1
                    break
                j += 1
            j = min(j, n)
            spans.append((i, j))
            i = j
        else:
            i += 1
    return spans


def _span_checker(spans):
    """返回 pos -> 是否落在 spans 内的判定函数（二分）。"""
    starts = [s for s, _ in spans]
    ends = [e for s, e in spans]

    def inside(pos):
        idx = bisect.bisect_right(starts, pos) - 1
        return idx >= 0 and pos < ends[idx]

    return inside


def collect_arg_votes(build_dir, names):
    """统计 names 里每个函数在各调用点的参数数分布 {name: Counter}。

    只数真实调用点：排除定义/声明行（原实现按行首位置记录 skip，与调用点
    记录的函数名位置永远不相等，等于没排除）以及注释/字符串里的同名文本。
    """
    votes = collections.defaultdict(collections.Counter)
    pats = {n: re.compile(r"\b" + re.escape(n) + r"\s*\(") for n in names}
    # 定义/声明行：行首（可选 extern）返回类型 + 函数名 + (
    def_re = {n: re.compile(r"(?m)^(?:extern\s+)?[A-Za-z_][\w \*]*?\b"
                            + re.escape(n) + r"\s*\(") for n in names}
    for p in build_dir.glob("*.c"):
        text = p.read_text(encoding="utf-8", errors="replace")
        inside_noncode = _span_checker(_noncode_spans(text))
        for n in names:
            skip_spans = set()
            for dm in def_re[n].finditer(text):
                name_m = pats[n].search(dm.group(0))
                if name_m:
                    skip_spans.add(dm.start() + name_m.start())
            for m in pats[n].finditer(text):
                if m.start() in skip_spans or inside_noncode(m.start()):
                    continue
                votes[n][count_args_at(text, m.end() - 1)] += 1
    return votes


def observed_min_args(call_counts):
    """所有调用点实参数的最小值；没有调用点时返回 None。

    ``call_counts`` 既可以是 {参数数: 次数} 的 Counter/字典，也可以是
    实参数序列（如 ``[3, 3, 2]``）。
    """
    if not call_counts:
        return None
    if hasattr(call_counts, "keys"):
        counts = [int(k) for k in call_counts.keys()]
    else:
        counts = [int(x) for x in call_counts]
    return min(counts) if counts else None


def select_mode(counter, min_votes=1, min_ratio=0.0):
    """Select the observed mode for every function with call-site evidence.

    ``min_votes`` and ``min_ratio`` remain accepted for CLI compatibility but
    no longer reject low-frequency or mixed distributions.
    """
    if not counter:
        return None
    return counter.most_common(1)[0]


def plan_changes(votes, min_votes=1, min_ratio=0.0):
    """Build repairs for all observed functions.

    The second return value is kept for report compatibility and is always
    empty; parameter recovery is no longer blocked by a minimum-arity gate.
    """
    changed = []
    for name in sorted(votes):
        counter = votes[name]
        picked = select_mode(counter, min_votes, min_ratio)
        if picked is None:
            continue
        new_nargs, cnt = picked
        changed.append({
            "name": name,
            "new_nargs": new_nargs,
            "votes": cnt,
            "observed_min": observed_min_args(counter),
            "distribution": dict(counter),
        })
    return changed, []


def _split_param(p):
    """拆分参数为 (类型, 数组后缀)。

    ``long *param_1`` -> ('long *', '')；
    ``undefined1 param_1 [16]`` -> ('undefined1', '[16]')；
    解析不了返回 None（调用方保留原样，避免把参数名写重）。
    """
    p = p.strip()
    m = re.match(r"^(.*?)\s*\b([A-Za-z_]\w*)\s*(\[[^\]]*\])?\s*$", p)
    if m and m.group(1).strip():
        return m.group(1).strip(), (m.group(3) or "")
    return None


def _strip_param_name(p):
    """从 'long *param_1' 提取类型 'long *'；无参数名则原样返回。"""
    sp = _split_param(p)
    return sp[0] if sp else p.strip()


def _split_params(params_str):
    """按顶层逗号切分参数（忽略函数指针参数里的括号内逗号）。"""
    out, depth, cur = [], 0, []
    for ch in params_str:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur))
    return [p.strip() for p in out if p.strip()]


def rewrite_params(text, name, nargs):
    """只把「定义/声明行」里 name(...) 调成 nargs 个参数。

    保留已有参数类型；若需要新增参数但没有类型证据，则原样保留并交给 ABI
    二进制证据阶段恢复，禁止合成 undefined8。
    """
    pat = re.compile(
        r"(?m)^((?:extern\s+)?[A-Za-z_][\w \*]*?\b" + re.escape(name) + r"\s*)"
        r"\(([^();]*)\)")

    def repl(m):
        prefix, params_str = m.group(1), m.group(2)
        raw = _split_params(params_str)
        if raw == ["void"]:
            raw = []
        specs = []
        for p in raw:
            sp = _split_param(p)
            specs.append((sp[0], sp[1]) if sp else (None, p))
        if nargs > len(specs):
            return m.group(0)
        specs = specs[:nargs]
        parts = []
        for i, (typ, extra) in enumerate(specs):
            if typ is None:
                parts.append(extra)  # 解析不了的参数保持原样（含原名）
            else:
                parts.append("%s param_%d%s" % (typ, i + 1, extra))
        new_params = ", ".join(parts) if parts else "void"
        return prefix + "(" + new_params + ")"

    return pat.sub(repl, text)


def apply_changes(build_dir, changed):
    """只改写 allowed 列表里的函数声明/定义。

    返回 ``(touched 函数名集合, proto 是否改写, 改写的 .c 文件数)``。
    调用点不在此处理；参数类型沿用 rewrite_params 的保留逻辑。
    """
    touched = set()
    proto_changed = False
    proto = build_dir / "function_prototypes.h"
    if proto.exists() and changed:
        original = proto.read_text(encoding="utf-8", errors="replace")
        text = original
        for item in changed:
            new = rewrite_params(text, item["name"], item["new_nargs"])
            if new != text:
                touched.add(item["name"])
                text = new
        if text != original:
            proto.write_text(text, encoding="utf-8")
            proto_changed = True
    c_files = 0
    for p in build_dir.glob("*.c"):
        if p.name == "data_defs.c":
            continue
        original = p.read_text(encoding="utf-8", errors="replace")
        text = original
        for item in changed:
            new = rewrite_params(text, item["name"], item["new_nargs"])
            if new != text:
                touched.add(item["name"])
                text = new
        if text != original:
            p.write_text(text, encoding="utf-8")
            c_files += 1
    return touched, proto_changed, c_files


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build_dir")
    ap.add_argument("--min-votes", type=int, default=1,
                    help="deprecated; accepted for compatibility and ignored")
    ap.add_argument("--min-ratio", type=float, default=0.0,
                    help="deprecated; accepted for compatibility and ignored")
    ap.add_argument("--dry-run", action="store_true",
                    help="只分析/报告，不修改文件")
    ap.add_argument("--report-only", action="store_true",
                    help="只输出拟修改 changed 和 rejected_unsafe，不写任何文件")
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(message)s")

    build_dir = Path(args.build_dir)
    before, msgs = compile_errors(build_dir)
    names = sorted({m.group(1) for m in
                    (_ARG_ERR_RE.search(x) for x in msgs) if m})
    LOG.info("编译错误 %d；too few/many 被调函数 %d 个", before, len(names))

    votes = collect_arg_votes(build_dir, names)
    changed, rejected = plan_changes(votes, args.min_votes, args.min_ratio)
    candidates = len(changed)
    LOG.info("候选函数（全量处理）: %d", candidates)
    LOG.info("可修正函数: %d", len(changed))
    for item in changed:
        LOG.info("  changed %-28s -> %d 参 (票数 %d, observed_min %s)",
                 item["name"], item["new_nargs"], item["votes"],
                 item["observed_min"])

    too_few = sum("too few arguments" in str(message) for message in msgs)
    summary = {
        "build_dir": str(build_dir),
        "errors": before,
        "callees": len(names),
        "candidates": candidates,
        "changed": changed,
        "rejected_unsafe": rejected,
        "written_functions": 0,
        "written_files": 0,
        "proto_changed": False,
        "call_site": {
            "files": 0,
            "calls": 0,
            "deferred_to_abi_evidence": too_few,
        },
        "report_only": bool(args.report_only),
        "dry_run": bool(args.dry_run),
    }

    if args.report_only or args.dry_run:
        LOG.info("实际改写数: 0（%s 不写文件; changed=%d）",
                 "report-only" if args.report_only else "dry-run",
                 len(changed))
        return summary

    touched, proto_changed, c_files = apply_changes(build_dir, changed)
    summary["written_functions"] = len(touched)
    summary["written_files"] = c_files + (1 if proto_changed else 0)
    summary["proto_changed"] = proto_changed
    LOG.info("实际改写数: %d 个函数（prototypes.h %s + %d 个 .c 文件）",
             len(touched), "已改" if proto_changed else "未改", c_files)
    LOG.info("too few 调用点 %d 处：不填 0，保留给 ABI 二进制证据恢复",
             summary["call_site"]["deferred_to_abi_evidence"])
    return summary


if __name__ == "__main__":
    main()
