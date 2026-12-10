#!/usr/bin/env python3
"""proto_check.py - 原型一致性检查：调用点实参数 vs function_prototypes.h。

解析 ``<build_dir>/function_prototypes.h`` 里的 ``extern RET NAME(PARAMS);``，
再扫描 ``<build_dir>/*.c`` 里的直接标识符调用 ``NAME(...)``，比较实参数与
声明的固定参数：

  * 非变参：``actual < fixed`` -> ``TOO_FEW``；``actual > fixed`` -> ``TOO_MANY``；
  * 变参（参数表含 ``...``）：``actual < fixed`` -> ``TOO_FEW``；
    ``actual >= fixed`` 合法（``...`` 不计入 ``fixed``）。

用法::

    python plugins/proto_check.py <build_dir> [--report proto_check.json]

``--report`` 为相对路径时相对 ``<build_dir>``（与 link_stage.py 的约定一致），
默认写 ``<build_dir>/proto_check.json``。退出码：0 无 mismatch；1 有 mismatch；
2 输入错误（目录/头文件缺失、报告不可写等）。

已知限制（本工具刻意保持词法级、不依赖编译器；以下也是设计口径）：

  1. 只识别「直接标识符调用」``NAME(...)``；函数指针调用 ``(*fp)(...)``、
     ``obj.m(...)``、``p->m(...)``、宏、``goto`` 标签间接跳转都不覆盖。
  2. 只比较参数个数；不检查类型、默认实参提升、ABI、可变参数格式串。
  3. 注释、字符串/字符字面量、``#define`` 等预处理指令按词法屏蔽；不做
     宏展开，因此宏生成的调用不计数，与原型同名的宏调用可能误判。
  4. 跨行调用从 ``(`` 按顶层括号拼接到匹配的 ``)``；括号不配对时该调用跳过。
  5. 只扫描 ``<build_dir>/*.c``（不递归，避免备份/子目录重复计数）；未在
     ``function_prototypes.h`` 声明的函数不检查、也不计入 ``summary.calls``。
  6. 函数定义/声明按「文件作用域且 ``)`` 后是 ``{``/``;``」以及「行首类型
     前缀」排除；文件作用域的初始化器调用可能被当成声明跳过。
  7. ``void`` 单参数视为 0 个固定参数；``()`` 与 ``(void)`` 的实参都记 0；
     函数指针参数（如 ``int (*cb)(int, int)``）按顶层逗号视为一个参数。
  8. ``summary.calls`` 只统计能匹配原型的调用点，即真正被检查的那些。
"""

from __future__ import annotations

import argparse
import bisect
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence

DEFAULT_REPORT = "proto_check.json"

# 字符串/字符字面量在清理后的文本里留下的哨兵（非空白、非标识符字符）。
# 目的：让「只有一个字符串实参」的调用仍被计为 1 个实参。
_LITERAL_MARK = "\x01"

# C/Ghidra 关键字与内建类型名：它们不是可检查的被调函数。
# 只用于「NAME(」的第 1 个标识符，正常原型名不会撞上。
_NON_CALL_NAMES = frozenset(
    """
    auto break case char const continue default do double else enum extern
    float for goto if inline int long register restrict return short signed
    sizeof static struct switch typedef union unsigned void volatile while
    _Alignas _Alignof _Atomic _Bool _Complex _Generic _Imaginary _Noreturn
    _Static_assert _Thread_local
    asm __asm__ __typeof__ typeof __attribute__ __declspec
    bool byte uchar uint ulong ushort undefined undefined1 undefined2
    undefined4 undefined8 undefined16 code size_t ssize_t wchar_t FILE
    """.split()
)

# 行首声明前缀里允许出现的 C/Ghidra 类型词。用于排除函数体内的局部声明；
# 故意不包含 return/if 等语句关键字。
_DECL_TYPE_WORDS = frozenset(
    """
    extern static const volatile register inline signed unsigned long short
    struct union enum typedef
    void char int float double _Bool bool byte uchar uint ulong ushort
    undefined undefined1 undefined2 undefined4 undefined8 undefined16
    code size_t ssize_t wchar_t FILE longlong
    """.split()
)

_IDENT_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_NAME_BEFORE_PAREN_RE = re.compile(r"([A-Za-z_]\w*)\s*$")
_EXTERN_RE = re.compile(r"\bextern\b")


class InputError(Exception):
    """输入错误：由 main() 转成退出码 2。"""


@dataclass(frozen=True)
class Prototype:
    """一个函数原型声明。"""

    name: str
    fixed: int
    variadic: bool


@dataclass(frozen=True)
class CallSite:
    """一个可检查的直接调用点。"""

    file: str
    line: int
    callee: str
    actual: int


# --------------------------------------------------------------------------- #
# 词法清理：注释 / 字符串 / 预处理器指令
# --------------------------------------------------------------------------- #


def _blank_comments_and_strings(text: str) -> str:
    """把注释、字符串、字符字面量替换成空格，保留长度与换行。

    字符串/字符字面量的*第一个字符*写成一个非空白占位符：这样
    ``f("x")`` 仍是一个实参（若整段变成空白会被误数成 0 个），而字面量
    内部的 ``(``/`,`/``)`` 都被抹掉，不影响括号拼接与顶层逗号计数。
    """
    out = list(text)
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            out[i] = out[i + 1] = " "
            i += 2
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
        elif ch == "/" and nxt == "*":
            out[i] = out[i + 1] = " "
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out[i] = out[i + 1] = " "
                    i += 2
                    break
                if text[i] != "\n":
                    out[i] = " "
                i += 1
        elif ch in ("'", '"'):
            quote = ch
            out[i] = _LITERAL_MARK
            i += 1
            while i < n:
                cur = text[i]
                if cur == "\\":
                    if cur != "\n":
                        out[i] = " "
                    if i + 1 < n and text[i + 1] != "\n":
                        out[i + 1] = " "
                    i += 2
                elif cur == quote:
                    out[i] = " "
                    i += 1
                    break
                else:
                    if cur != "\n":
                        out[i] = " "
                    i += 1
        else:
            i += 1
    return "".join(out)


def _blank_preprocessor(code: str) -> str:
    """屏蔽 ``#`` 指令（含反斜杠续行），保留换行以维持行号。"""
    out: List[str] = []
    continuation = False
    for line in code.splitlines(keepends=True):
        stripped = line.lstrip(" \t")
        if continuation or stripped.startswith("#"):
            out.append("".join(c if c in "\r\n" else " " for c in line))
            body = line.rstrip("\r\n")
            continuation = body.rstrip(" \t").endswith("\\")
        else:
            out.append(line)
    return "".join(out)


def strip_noncode(text: str) -> str:
    """注释/字符串/预处理指令 -> 空白（字符串留哨兵），长度和行号不变。"""
    return _blank_preprocessor(_blank_comments_and_strings(text))


# --------------------------------------------------------------------------- #
# 顶层切分 / 括号匹配
# --------------------------------------------------------------------------- #


def split_top_level(text: str, sep: str = ",") -> List[str]:
    """按顶层 ``sep`` 切分，忽略 ``()``/``[]``/``{}`` 内部的分隔符。"""
    parts: List[str] = []
    cur: List[str] = []
    depth = 0
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth > 0:
                depth -= 1
        if ch == sep and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return [p.strip() for p in parts]


def _match_close_paren(code: str, open_idx: int) -> Optional[int]:
    """返回与 ``code[open_idx] == '('`` 匹配的 ``)`` 下标；不配对返回 None。"""
    depth = 0
    for i in range(open_idx, len(code)):
        ch = code[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
    return None


def _count_args(body: str) -> int:
    """顶层逗号计数实参；``()`` 与 ``(void)`` 记 0。"""
    if not body.strip() or body.strip() == "void":
        return 0
    depth = 0
    commas = 0
    for ch in body:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth > 0:
                depth -= 1
        elif ch == "," and depth == 0:
            commas += 1
    return commas + 1


def _count_params(params_text: str) -> tuple:
    """返回 ``(fixed, variadic)``；``void`` 单参数为 0，``...`` 不计入 fixed。"""
    parts = [p for p in split_top_level(params_text) if p]
    variadic = "..." in parts
    if parts == ["void"]:
        return 0, False
    fixed = sum(1 for p in parts if p != "...")
    return fixed, variadic


# --------------------------------------------------------------------------- #
# 头文件原型解析
# --------------------------------------------------------------------------- #


def _iter_extern_decls(code: str):
    """产出 ``extern ... ;`` 声明文本（跨行，按顶层分号结束）。"""
    for m in _EXTERN_RE.finditer(code):
        j = m.end()
        while j < len(code) and code[j].isspace():
            j += 1
        if j >= len(code) or code[j] in '"{':
            # extern "C" / extern { ... }，交给内部声明处理
            continue
        depth = 0
        i = j
        end = -1
        while i < len(code):
            ch = code[i]
            if ch == "(":
                depth += 1
            elif ch == ")":
                if depth > 0:
                    depth -= 1
            elif ch == ";" and depth == 0:
                end = i
                break
            elif ch == "{" and depth == 0:
                break
            i += 1
        if end >= 0:
            yield code[m.start():end + 1]


def _parse_extern_decl(decl: str) -> Optional[Prototype]:
    """解析单个 ``extern RET NAME(PARAMS);``；不是函数原型则返回 None。"""
    open_idx = decl.find("(")
    if open_idx < 0:
        # 变量声明，如 extern undefined8 program_name;
        return None
    name_m = _NAME_BEFORE_PAREN_RE.search(decl[:open_idx])
    if not name_m:
        return None
    name = name_m.group(1)
    if name in _NON_CALL_NAMES:
        # 如 extern int (*handler)(int); 的首个 '(' 前是类型名
        return None
    close_idx = _match_close_paren(decl, open_idx)
    if close_idx is None:
        return None
    rest = decl[close_idx + 1:].strip()
    if rest != ";":
        # 函数指针变量（后面还有参数表）或带 attribute，不按函数原型处理
        return None
    fixed, variadic = _count_params(decl[open_idx + 1:close_idx])
    return Prototype(name=name, fixed=fixed, variadic=variadic)


def parse_prototypes(header_text: str) -> Dict[str, Prototype]:
    """解析头文件文本，返回 ``{name: Prototype}``（同名声明后者覆盖）。"""
    code = strip_noncode(header_text)
    protos: Dict[str, Prototype] = {}
    for decl in _iter_extern_decls(code):
        proto = _parse_extern_decl(decl)
        if proto is not None:
            protos[proto.name] = proto
    return protos


# --------------------------------------------------------------------------- #
# 调用点扫描
# --------------------------------------------------------------------------- #


def _prev_nonspace(code: str, pos: int) -> int:
    i = pos - 1
    while i >= 0 and code[i] in " \t\r\n":
        i -= 1
    return i


def _is_member_call(code: str, name_start: int) -> bool:
    """``obj.f(...)`` / ``p->f(...)`` 不是直接标识符调用。"""
    i = _prev_nonspace(code, name_start)
    if i < 0:
        return False
    if code[i] == ".":
        return True
    return code[i] == ">" and i > 0 and code[i - 1] == "-"


def _line_prefix_is_declaration(code: str, name_start: int) -> bool:
    """行首到 NAME 之间只由类型词/限定符/星号组成 -> 视为局部声明。"""
    line_start = code.rfind("\n", 0, name_start) + 1
    prefix = code[line_start:name_start].strip()
    if not prefix:
        return False
    for token in re.findall(r"[A-Za-z_]\w*|.", prefix):
        if token in " \t":
            continue
        if token == "*":
            continue
        if token in _DECL_TYPE_WORDS:
            continue
        return False
    return True


def _is_decl_or_def(code: str, name_start: int, close_idx: int,
                    brace_depth: int) -> bool:
    """排除函数定义/声明行（不是调用点）。"""
    pos = close_idx + 1
    while pos < len(code) and code[pos] in " \t\r\n":
        pos += 1
    nxt = code[pos] if pos < len(code) else ""
    if brace_depth == 0 and nxt in "{;":
        # 文件作用域：`void f(...) {`（定义）或 `extern void f(...);`（声明）
        return True
    return _line_prefix_is_declaration(code, name_start)


def scan_calls(code: str, prototypes: Dict[str, Prototype],
               filename: str = "<source>") -> List[CallSite]:
    """扫描已清理的 C 代码，返回与原型匹配的直接调用点。"""
    calls: List[CallSite] = []
    line_starts = [0]
    for idx, ch in enumerate(code):
        if ch == "\n":
            line_starts.append(idx + 1)

    brace_depth = 0
    last = 0
    for m in _IDENT_CALL_RE.finditer(code):
        for ch in code[last:m.start()]:
            if ch == "{":
                brace_depth += 1
            elif ch == "}":
                brace_depth = max(0, brace_depth - 1)
        last = m.start()

        name = m.group(1)
        if name not in prototypes or name in _NON_CALL_NAMES:
            continue
        if _is_member_call(code, m.start()):
            continue
        open_idx = m.end() - 1
        close_idx = _match_close_paren(code, open_idx)
        if close_idx is None:
            continue
        if _is_decl_or_def(code, m.start(), close_idx, brace_depth):
            continue
        actual = _count_args(code[open_idx + 1:close_idx])
        line = bisect.bisect_right(line_starts, m.start())
        calls.append(CallSite(file=filename, line=line, callee=name,
                              actual=actual))
    return calls


# --------------------------------------------------------------------------- #
# 检查与报告
# --------------------------------------------------------------------------- #


def check_build(build_dir) -> dict:
    """检查一个 build 目录，返回报告 dict；输入问题抛 InputError。"""
    build = Path(build_dir)
    if not build.is_dir():
        raise InputError("build 目录不存在或不是目录: %s" % build)
    header = build / "function_prototypes.h"
    if not header.is_file():
        raise InputError("找不到原型头文件: %s" % header)
    try:
        header_text = header.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise InputError("读取 %s 失败: %s" % (header, exc)) from exc

    prototypes = parse_prototypes(header_text)
    files = sorted(build.glob("*.c"))
    mismatches: List[dict] = []
    total_calls = 0
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise InputError("读取 %s 失败: %s" % (path, exc)) from exc
        code = strip_noncode(text)
        for call in scan_calls(code, prototypes, filename=path.name):
            proto = prototypes[call.callee]
            total_calls += 1
            kind = None
            if call.actual < proto.fixed:
                kind = "TOO_FEW"
            elif not proto.variadic and call.actual > proto.fixed:
                kind = "TOO_MANY"
            if kind:
                mismatches.append({
                    "file": call.file,
                    "line": call.line,
                    "callee": call.callee,
                    "expected": proto.fixed,
                    "actual": call.actual,
                    "kind": kind,
                })

    mismatches.sort(key=lambda m: (m["file"], m["line"], m["callee"],
                                   m["kind"]))
    too_few = sum(1 for m in mismatches if m["kind"] == "TOO_FEW")
    too_many = sum(1 for m in mismatches if m["kind"] == "TOO_MANY")
    return {
        "summary": {
            "files": len(files),
            "prototypes": len(prototypes),
            "calls": total_calls,
            "mismatches": len(mismatches),
            "too_few": too_few,
            "too_many": too_many,
        },
        "mismatches": mismatches,
    }


def _resolve_report_path(build_dir: Path, value: str) -> Path:
    """相对 --report 相对 build_dir（与 link_stage.py 一致）。"""
    path = Path(value)
    return path if path.is_absolute() else build_dir / path


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="proto_check.py",
        description="检查 .c 调用点实参数与 function_prototypes.h 声明是否一致",
        epilog=(
            "已知限制：只查直接标识符调用；函数指针/宏/goto 不覆盖；"
            "只比参数个数，不检查类型/ABI；跨行调用按顶层括号拼接。"
        ),
    )
    ap.add_argument("build_dir", help="包含 function_prototypes.h 和 .c 的目录")
    ap.add_argument("--report", default=DEFAULT_REPORT,
                    help="报告 JSON 路径（相对路径相对 build_dir；"
                         "默认 %s）" % DEFAULT_REPORT)
    args = ap.parse_args(argv)

    try:
        report = check_build(args.build_dir)
    except InputError as exc:
        print("proto_check: error: %s" % exc, file=sys.stderr)
        return 2

    report_path = _resolve_report_path(Path(args.build_dir), args.report)
    try:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    except OSError as exc:
        print("proto_check: error: 无法写报告 %s: %s" % (report_path, exc),
              file=sys.stderr)
        return 2

    summary = report["summary"]
    print("proto_check: %d files, %d prototypes, %d calls, "
          "%d mismatches (%d TOO_FEW, %d TOO_MANY); report: %s" % (
              summary["files"], summary["prototypes"], summary["calls"],
              summary["mismatches"], summary["too_few"],
              summary["too_many"], report_path))
    for mismatch in report["mismatches"][:50]:
        print("  %(file)s:%(line)d: %(kind)s %(callee)s "
              "expected=%(expected)d actual=%(actual)d" % mismatch)
    if len(report["mismatches"]) > 50:
        print("  ... %d more in report" % (len(report["mismatches"]) - 50))

    return 1 if report["mismatches"] else 0


if __name__ == "__main__":
    sys.exit(main())
