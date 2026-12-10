#!/usr/bin/env python3
"""fix_undeclared.py - 错误驱动补全未声明的符号（函数/数据）。

只处理「编译 log 里真正报 undeclared」的名字（不会像全量符号表反查那样
把系统函数也生成出来导致冲突）：

  * 名字在二进制符号表里是 OBJECT -> 追加数据定义到 data_defs.c
  * 明确的 PTR_*/RAM/DAT_/switchdata 形态 -> 生成对应数据声明
  * 函数形态或无法判断的符号 -> 保持未解析，不猜 undefined8 类型

另外处理链接期 `undefined reference to 'X'`（编译全过、链接才暴露）：
  * Ghidra RAM 伪符号（pcRam/iRam/uRam...）、switchdataD 等 -> data_defs.c 兜底定义
  * 符号表里是 OBJECT                                      -> 追加数据定义
  * 函数（含 main）不做桩，避免掩盖真实缺失

用法：
    python fix_undeclared.py <binary> <build_dir> [--log LOG] [--map MAP]
"""

import argparse
import logging
import re
import subprocess
import sys
from pathlib import Path

import decompile_helper as dh

LOG = logging.getLogger("fix_und")

_UND_RE = re.compile(r"error: .([A-Za-z_]\w*). undeclared")
_UNDEF_REF_RE = re.compile(r"undefined reference to [`'‘’\"]([A-Za-z_]\w*)")
# 明显属于 libc 内部/编译器内建的，跳过（避免和系统头冲突）。
# __DT_* 是 Ghidra 给动态段数据起的名字（如 __DT_INIT_ARRAY），不是 libc
# 符号，必须补声明。
_SKIP_PREFIX = ("__", "_IO_", "_nl_")
_ALLOW_PREFIX = ("__DT_",)


def _is_skipped(name):
    return name.startswith(_SKIP_PREFIX) and not name.startswith(_ALLOW_PREFIX)


def _is_pointer_name(name):
    return name.startswith("PTR_") or "_PTR_" in name


def _is_data_like(name):
    return (_is_pointer_name(name)
            or name.startswith(("DAT_", "pcRam", "iRam", "uRam", "Ram",
                                "switchD_", "switchdataD", "__DT_")))


def collect_undeclared(log_text):
    """从编译 log 提取未声明的标识符（保持出现顺序去重）。"""
    names = []
    seen = set()
    for m in _UND_RE.finditer(log_text):
        n = m.group(1)
        if n in seen:
            continue
        seen.add(n)
        names.append(n)
    return names


def collect_undefined_refs(log_text, exclude=()):
    """从链接 log 提取 `undefined reference to 'X'`（保持顺序去重）。

    编译阶段失败的工程不会走到链接，所以这批名字只会在「文件级已全部
    编译通过」时出现（例如 Ghidra RAM 伪符号 pcRam_*/iRam_*、switchdataD）。"""
    names = []
    seen = set(exclude)
    for m in _UNDEF_REF_RE.finditer(log_text):
        n = m.group(1)
        if n in seen:
            continue
        seen.add(n)
        names.append(n)
    return names


def compile_and_get_errors(build_dir):
    """make -k 编译，返回 (错误数, 输出文本)。"""
    import platform
    from orchestrator import to_wsl
    make_cmd = (
        ["wsl", "make", "-C", to_wsl(build_dir), "-k", "-j"]
        if platform.system() == "Windows"
        else ["make", "-C", str(build_dir), "-k", "-j"]
    )
    proc = subprocess.run(make_cmd, capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    from orchestrator import parse_errors
    errs = [e for e in parse_errors(output) if e.get("kind") == "error"]
    return len(errs), output


def append_decl(path, decl):
    text = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
    if decl in text:
        return False
    path.write_text(text.rstrip("\n") + "\n" + decl + "\n", encoding="utf-8")
    return True


def _looks_like_call(build_dir, name):
    """Heuristic for symbol-less C inputs: does the identifier appear as a call?"""
    pattern = re.compile(r"\b" + re.escape(name) + r"\s*\(")
    for path in Path(build_dir).glob("*.c"):
        text = path.read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines():
            if line.lstrip().startswith(("//", "/*", "*")):
                continue
            if pattern.search(line):
                return True
    return False


def append_header_decl(path, decl):
    text = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
    if decl in text:
        return False
    marker = text.rfind("#endif")
    if marker == -1:
        new_text = text.rstrip("\n") + "\n" + decl + "\n"
    else:
        new_text = text[:marker].rstrip("\n") + "\n" + decl + "\n" + text[marker:]
    path.write_text(new_text, encoding="utf-8")
    return True


def add_data_symbol(binary, build_dir, name):
    """Add a normalized object symbol declaration and initialized definition."""
    symbol = binary.get("norm_syms", {}).get(name)
    if symbol is None:
        return False
    file_offset, symbol_size = symbol
    size = symbol_size or 16
    declaration = "extern unsigned char %s[0x%x];" % (name, size)
    raw = dh.read_raw(binary, file_offset, symbol_size) if symbol_size else None
    definition = "unsigned char %s[0x%x]" % (name, size)
    if raw is not None:
        definition += " = {%s}" % ", ".join("0x%02x" % byte for byte in raw)
    definition += ";"
    header_added = append_header_decl(Path(build_dir) / "globals.h", declaration)
    definition_added = append_decl(Path(build_dir) / "data_defs.c", definition)
    return header_added or definition_added


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("binary", nargs="?")
    ap.add_argument("build_dir")
    ap.add_argument("--log", default=None, help="已有的编译 log（缺省则现编译）")
    ap.add_argument("--no-binary", action="store_true",
                    help="C-only input: infer undeclared functions from call syntax")
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(message)s")

    build_dir = Path(args.build_dir)
    binary = None
    if not args.no_binary:
        if not args.binary:
            ap.error("binary is required unless --no-binary is used")
        binary = dh.parse_elf(Path(args.binary)) or dh.parse_pe(Path(args.binary))
        if binary is None:
            sys.exit("Unsupported binary: %s" % args.binary)

    func_syms = (binary or {}).get("func_syms", set())
    norm_syms = (binary or {}).get("norm_syms", {})
    proto_path = build_dir / "function_prototypes.h"
    defs_path = build_dir / "data_defs.c"

    n_func = n_data = n_skip = n_fallback = n_undef = n_unresolved = 0
    unresolved_names = []
    # 编译期 undeclared 修完才可能出现链接期 undefined reference，多迭代两轮
    # 让一次调用内收敛（--log 模式无法重新编译，只跑一轮）。
    rounds = 1 if args.log else 10
    for rnd in range(1, rounds + 1):
        if args.log:
            output = Path(args.log).read_text(encoding="utf-8", errors="replace")
        else:
            before, output = compile_and_get_errors(build_dir)
            LOG.info("第 %d 轮编译错误数: %d", rnd, before)

        names = collect_undeclared(output)
        undef_names = collect_undefined_refs(output, exclude=set(names))
        LOG.info("第 %d 轮: undeclared %d 个, undefined reference %d 个",
                 rnd, len(names), len(undef_names))

        added = 0
        for name in names:
            if _is_skipped(name):
                n_skip += 1
                continue
            if name in func_syms:
                if append_decl(proto_path, "extern undefined8 %s();" % name):
                    n_func += 1
                    added += 1
            elif name in norm_syms:
                if add_data_symbol(binary, build_dir, name):
                    n_data += 1
                    added += 1
            elif _is_pointer_name(name):
                if append_decl(proto_path, "extern undefined8 *%s;" % name):
                    n_fallback += 1
                    added += 1
            elif _is_data_like(name):
                if append_decl(proto_path, "extern unsigned char %s[];" % name):
                    n_fallback += 1
                    added += 1
            else:
                # Function-like or unknown symbols need real signature/type
                # evidence. Do not synthesize undefined8 declarations.
                n_unresolved += 1
                unresolved_names.append(name)

        for name in undef_names:
            # main 和函数体缺失的符号不做桩：定义空实现会掩盖真实缺失
            if name == "main" or _is_skipped(name) or name in func_syms:
                n_skip += 1
                continue
            if name in norm_syms:
                size = norm_syms[name][1] or 16
                decl = "char %s[0x%x];" % (name, size)
            elif _is_pointer_name(name):
                decl = "undefined8 *%s;" % name
            else:
                n_unresolved += 1
                unresolved_names.append(name)
                continue
            if append_decl(defs_path, decl):
                n_undef += 1
                added += 1

        if args.log or added == 0:
            break
        LOG.info("第 %d 轮新增 %d 条，继续编译验证...", rnd, added)

    LOG.info("补声明: 函数 %d, 数据 %d, 兜底 %d, 链接期数据 %d, 跳过 %d, 未解析 %d",
             n_func, n_data, n_fallback, n_undef, n_skip, n_unresolved)
    if unresolved_names:
        LOG.warning("保留未解析符号（不猜类型）: %s",
                    ", ".join(sorted(set(unresolved_names))[:50]))


if __name__ == "__main__":
    main()
