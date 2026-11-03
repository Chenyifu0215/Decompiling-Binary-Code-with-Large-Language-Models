#!/usr/bin/env python3
"""fix_jumptables.py - 从 Ghidra 侧重反编译前重建跳转表。

Ghidra 反编译器遇到「计算出来的间接跳转」时，如果没能把表项还原成 case
标签，就会输出::

    /* WARNING: Could not recover jumptable at 0x0013f233. Too many branches */
    /* WARNING: Treating indirect jump as call */
    x = (*(code *)((long)&UINT_001d9530 + (long)(int)(&UINT_001d9530)[i]))();

这等价于丢掉了整个 switch 的控制流。本脚本不猜伪 C 里的表符号（那可能是
别的 switch 的），而是回到指令流：

    ADD EAX,0xffffff20        ; 归一化 index
    CMP EAX,0x14              ; 上界
    JA  default
    LEA RCX,[0x1d9530]        ; 表基址
    MOVSXD RAX,dword ptr [RCX + RAX*0x4]
    ADD RAX,RCX
    JMP RAX

用「LEA 表基址 + CMP/ja 上界」恢复每个 index 的目标地址，再调用
``ghidra.program.model.pcode.JumpTable.writeOverride`` 把表写进函数的
override 命名空间，重新反编译该函数。输出会变成真正的
``switch (idx) { case ...: }``。

只处理「能找到表基址且能找到上界」的情况；纯函数指针尾调用
（如 bash 的 ``(**(code **)(x+0x18))(x)``）和没有边界检查的表会被跳过，
避免用错表把控制流改坏。

用法：
    python fix_jumptables.py <binary> <decomp_dir> [options]

依赖 PyGhidra 与 Ghidra 安装（同 decompile_binary.py）。
"""

import argparse
import json
import logging
import re
import sys
from pathlib import Path

LOG = logging.getLogger("fix_jt")

# Ghidra 的告警注释；反编译目录里还没被 decompile_helper 去掉
_WARN_RE = re.compile(
    r"Could not recover jumptable at (?:0x)?([0-9a-fA-F]+)", re.IGNORECASE
)

_LEA_ABS_RE = re.compile(r"^LEA\s+\S+,\[(0x[0-9a-fA-F]+)\]$", re.IGNORECASE)
_CMP_IMM_RE = re.compile(r"^CMP\s+\S+,\s*(0x[0-9a-fA-F]+|\d+)$", re.IGNORECASE)

_ADDR_MASK64 = (1 << 64) - 1

_PTR_TYPE_RE = (
    r"(?:undefined[1-8]?|byte|word|dword|qword|u?int|u?long(?:long)?|"
    r"longlong|ulonglong|char|short|float|double|code|bool|size_t|ssize_t|FILE)"
)
_PTR_DECL_RE = re.compile(
    r"\b(?:(?:unsigned|signed)\s+)?" + _PTR_TYPE_RE +
    r"\s*\*+\s*([A-Za-z_]\w*)\b"
)
_SWITCH_VAR_RE = re.compile(r"\bswitch\s*\(\s*([A-Za-z_]\w*)\s*\)")


def fix_pointer_switch(text):
    """``switch(ptr)`` -> ``switch((unsigned long)ptr)`` for pointer locals."""
    ptrs = set(_PTR_DECL_RE.findall(text))

    def repl(m):
        name = m.group(1)
        if name in ptrs:
            return "switch ((unsigned long)%s)" % name
        return m.group(0)

    return _SWITCH_VAR_RE.sub(repl, text)


# --------------------------------------------------------------------------- #
# 纯文本 / 纯数据函数（不依赖 Ghidra，便于单元测试）
# --------------------------------------------------------------------------- #
def parse_function_header(text):
    """从反编译 .c 头部解析 (函数名, 地址字符串)。"""
    name = addr = None
    for line in text.splitlines()[:8]:
        if line.startswith("// Function:"):
            name = line.split(":", 1)[1].strip()
        elif line.startswith("// Address:"):
            addr = line.split(":", 1)[1].strip()
        elif line.startswith("// ===="):
            break
    return name, addr


def find_switch_addresses(text):
    """伪 C 里所有「未恢复跳转」的 switch 地址（按出现顺序去重）。"""
    out = []
    for m in _WARN_RE.finditer(text):
        addr = int(m.group(1), 16)
        if addr not in out:
            out.append(addr)
    return out


def recover_cases(words, base, is_exec, mode="rel32", max_cases=4096):
    """按表项恢复目标地址；遇到第一个不可执行目标即认为表结束。"""
    cases = []
    for w in words[:max_cases]:
        if mode == "rel32":
            target = (base + w) & _ADDR_MASK64
        elif mode == "abs32":
            target = w & 0xFFFFFFFF
        elif mode == "abs64":
            target = w & _ADDR_MASK64
        else:
            raise ValueError("unknown table mode: %r" % mode)
        if not is_exec(target):
            break
        cases.append(target)
    return cases


def is_plausible_switch(cases, min_cases=2):
    """至少 min_cases 个目标，且不是全指向同一处（全相同多为尾调用）。"""
    return len(cases) >= min_cases and len(set(cases)) >= 2


def still_unrecovered(c_text, switch_int):
    """新伪 C 里是否仍报告同一个 switch 地址未恢复。"""
    return any(int(m.group(1), 16) == switch_int
               for m in _WARN_RE.finditer(c_text))


def parse_bound(count_instruction, branch_mnemonic):
    """由 ``CMP reg,imm`` 与其后的条件跳转推算表项个数；不认识则 None。"""
    m = _CMP_IMM_RE.match(count_instruction.strip())
    if not m:
        return None
    imm = int(m.group(1), 0)
    mn = (branch_mnemonic or "").upper()
    if mn == "JA":
        return imm + 1          # 0..imm 合法
    if mn == "JB":
        return imm              # 0..imm-1 合法
    return None


# --------------------------------------------------------------------------- #
# Ghidra 指令流恢复
# --------------------------------------------------------------------------- #
def _back(listing, instr, steps):
    cur = instr
    for _ in range(steps):
        cur = listing.getInstructionBefore(cur.getAddress())
        if cur is None:
            return
        yield cur


def find_table_base(listing, switch_instr, max_back=40):
    """在 switch 前找 ``LEA reg,[绝对地址]``，且其后（JMP 前）有 *4/*8 表读取。

    返回 (table_addr:int|None, lea_instr|None)。从最近的 LEA 往前试，
    取第一个后面真的出现 ``[reg + idx*0x4]``（相对表）或 ``*0x8``（绝对表）
    读取的。
    """
    candidates = []
    for ins in _back(listing, switch_instr, max_back):
        m = _LEA_ABS_RE.match(str(ins).strip())
        if m:
            candidates.append((int(m.group(1), 16), ins))

    for addr, ins in candidates:
        cur = ins
        for _ in range(60):
            cur = listing.getInstructionAfter(cur.getAddress())
            if cur is None or cur.getAddress().compareTo(switch_instr.getAddress()) >= 0:
                break
            text = str(cur)
            if "*0x4" in text or "*0x8" in text:
                return addr, ins
    return None, None


def find_table_bound(listing, lea_instr, max_back=12):
    """在 LEA 之前找 ``CMP reg,imm`` + ``JA/JB``，返回表项个数。"""
    for ins in _back(listing, lea_instr, max_back):
        m = _CMP_IMM_RE.match(str(ins).strip())
        if not m:
            continue
        nxt = listing.getInstructionAfter(ins.getAddress())
        if nxt is None:
            continue
        count = parse_bound(str(ins), nxt.getMnemonicString())
        if count is not None:
            return count
    return None


def _address(space, value):
    try:
        return space.getAddress(value & _ADDR_MASK64)
    except Exception:
        return None


def _read_words(mem, base_addr, entry_size, count):
    """连续读取 count 个表项；跨块/越界返回已读到的部分。"""
    words = []
    for i in range(count):
        addr = base_addr.add(i * entry_size)
        block = mem.getBlock(addr)
        if block is None or not block.contains(addr):
            break
        try:
            words.append(mem.getInt(addr) if entry_size == 4 else mem.getLong(addr))
        except Exception:
            break
    return words


def recover_table(program, switch_addr, max_cases=4096, min_cases=2):
    """从指令流恢复 (table_addr, count, cases, mode)；失败抛 ValueError(原因)。"""
    listing = program.getListing()
    mem = program.getMemory()
    space = program.getAddressFactory().getDefaultAddressSpace()

    instr = listing.getInstructionAt(switch_addr)
    if instr is None:
        raise ValueError("no-instruction")
    if not instr.getFlowType().isComputed():
        raise ValueError("not-computed-jump")

    table, lea = find_table_base(listing, instr)
    if table is None:
        raise ValueError("no-table-lea")

    table_addr = _address(space, table)
    if table_addr is None:
        raise ValueError("bad-table-address")
    block = mem.getBlock(table_addr)
    if block is None or block.isExecute():
        raise ValueError("table-not-in-data")

    count = find_table_bound(listing, lea)
    if count is None:
        raise ValueError("no-bound")
    if count < min_cases:
        raise ValueError("bound-too-small (%d)" % count)
    if count > max_cases:
        raise ValueError("bound-too-large (%d)" % count)

    table_addr = _address(space, table)

    def is_exec(value):
        a = _address(space, value)
        if a is None:
            return False
        b = mem.getBlock(a)
        return b is not None and b.isExecute()

    words32 = _read_words(mem, table_addr, 4, count)
    if len(words32) < count:
        raise ValueError("table-truncated")

    for mode in ("rel32", "abs32"):
        cases = recover_cases(words32, table, is_exec, mode, count)
        if len(cases) == count and is_plausible_switch(cases, min_cases):
            return table, count, cases, mode

    words64 = _read_words(mem, table_addr, 8, count)
    if len(words64) == count:
        cases = recover_cases(words64, table, is_exec, "abs64", count)
        if len(cases) == count and is_plausible_switch(cases, min_cases):
            return table, count, cases, "abs64"
    raise ValueError("bad-table-entries")


def write_override(program, switch_addr, case_addrs, func):
    """在事务里写 jump table override。"""
    from java.util import ArrayList
    from ghidra.program.model.pcode import JumpTable

    cases = ArrayList()
    for a in case_addrs:
        cases.add(a)
    tx = program.startTransaction("fix_jumptables: %s" % switch_addr)
    try:
        JumpTable(switch_addr, cases, True, 0).writeOverride(func)
    finally:
        program.endTransaction(tx, True)


def rollback_override(program, func):
    """删除函数 override 命名空间里的标签符号（写错了要能退回去）。"""
    from ghidra.program.model.pcode import HighFunction

    tx = program.startTransaction("fix_jumptables rollback")
    try:
        ns = HighFunction.findOverrideSpace(func)
        if ns is None:
            return
        symtab = program.getSymbolTable()
        HighFunction.clearNamespace(symtab, ns)
        sym = ns.getSymbol()
        if sym is not None:
            symtab.removeSymbolSpecial(sym)
    finally:
        program.endTransaction(tx, True)


def decompile_text(decompiler, func, timeout):
    res = decompiler.decompileFunction(func, timeout, None)
    if res is None or not res.decompileCompleted():
        return None
    return res.getDecompiledFunction().getC()


def replace_body(old_text, new_c):
    """保留 .c 顶部的 Function/Address/Type 注释，替换函数体。"""
    lines = old_text.splitlines()
    keep = 0
    for i, line in enumerate(lines[:8]):
        if line.startswith("// ===="):
            keep = i + 1
            break
    header = "\n".join(lines[:keep]) if keep else ""
    body = new_c.strip()
    return (header + "\n\n" + body + "\n") if header else (body + "\n")


# --------------------------------------------------------------------------- #
# 主流程
# --------------------------------------------------------------------------- #
def write_report(path, binary, decomp_dir, candidates, fixed, records):
    if not path:
        return
    Path(path).write_text(
        json.dumps({"binary": str(binary), "decomp_dir": str(decomp_dir),
                    "candidates": candidates, "fixed": fixed,
                    "records": records}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def main():
    ap = argparse.ArgumentParser(
        description="Rebuild unrecovered jump tables from the Ghidra side.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("binary")
    ap.add_argument("decomp_dir")
    ap.add_argument("--ghidra-dir", default=None)
    ap.add_argument("--project-dir", default=None)
    ap.add_argument("--project-name", default=None)
    ap.add_argument("--no-reuse", action="store_true",
                    help="强制重新导入分析（默认复用同 MD5 的已分析项目）")
    ap.add_argument("--max-functions", type=int, default=0,
                    help="最多处理多少个候选函数（0=全部）")
    ap.add_argument("--max-cases", type=int, default=4096,
                    help="单张表最多多少项（默认 4096）")
    ap.add_argument("--min-cases", type=int, default=2,
                    help="少于该值不认为是跳转表（默认 2）")
    ap.add_argument("--timeout", type=int, default=180,
                    help="单函数反编译超时秒数（默认 180）")
    ap.add_argument("--dry-run", action="store_true",
                    help="只报告候选与恢复结果，不写 override / 不改文件")
    ap.add_argument("--report", default=None, help="把处理结果写成 JSON")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )

    binary = Path(args.binary).resolve()
    decomp_dir = Path(args.decomp_dir).resolve()
    if not binary.is_file():
        LOG.error("binary not found: %s", binary)
        return 2
    if not decomp_dir.is_dir():
        LOG.error("decomp dir not found: %s", decomp_dir)
        return 2

    # 先扫一遍伪 C：没有告警就不启动 JVM（省 20s+，也避免为干净输入建项目）
    candidate_paths = []
    for p in sorted(decomp_dir.glob("*.c")):
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if _WARN_RE.search(text):
            candidate_paths.append(p)
    if not candidate_paths:
        LOG.info("未发现 Could not recover jumptable，跳过")
        write_report(args.report, binary, decomp_dir, 0, 0, [])
        return 0

    import decompile_binary as db

    db.start_ghidra(Path(args.ghidra_dir) if args.ghidra_dir else None)
    project, program, consumer = db.load_binary(
        str(binary),
        project_dir=args.project_dir or str(binary.parent),
        project_name=args.project_name or ("%s_ghidra_decomp" % binary.name),
        analyze=True,
        reuse=not args.no_reuse,
    )

    from ghidra.app.decompiler import DecompInterface, DecompileOptions
    from ghidra.util.task import TaskMonitor

    if program.getFunctionManager().getFunctionCount() == 0:
        LOG.warning("程序里没有函数，先跑一次 Ghidra 自动分析...")
        import pyghidra
        pyghidra.analyze(program)

    space = program.getAddressFactory().getDefaultAddressSpace()
    fm = program.getFunctionManager()

    decompiler = DecompInterface()
    decompiler.setOptions(DecompileOptions())
    if not decompiler.openProgram(program):
        LOG.error("decompiler failed to open program: %s", decompiler.getLastMessage())
        consumer.close()
        project.close()
        return 1

    records = []
    changed = 0
    candidates = 0

    def handle(path):
        nonlocal changed, candidates
        text = path.read_text(encoding="utf-8", errors="replace")
        switches = find_switch_addresses(text)
        if not switches:
            return
        name, addr_hex = parse_function_header(text)
        entry = _address(space, int(addr_hex, 16)) if addr_hex else None
        entry_func = fm.getFunctionAt(entry) if entry is not None else None
        if entry_func is None and entry is not None:
            entry_func = fm.getFunctionContaining(entry)
        old_bad = (text.count("Could not find normalized switch variable")
                   + text.count("truncation of jumptable"))
        for sw in switches:
            candidates += 1
            if args.max_functions and candidates > args.max_functions:
                return
            rec = {"file": path.name, "function": name, "switch": "0x%x" % sw}
            switch_addr = _address(space, sw)
            if switch_addr is None:
                rec["status"] = "skip:bad-address"
                records.append(rec)
                continue
            func = fm.getFunctionContaining(switch_addr)
            if func is None or not func.getBody().contains(switch_addr):
                rec["status"] = "skip:no-function"
                records.append(rec)
                continue
            # 告警有时被写进调用者的 .c，而跳转实际属于另一个函数；
            # 不能拿别的函数的 C 覆盖当前文件。
            if (entry_func is None
                    or not func.getEntryPoint().equals(entry_func.getEntryPoint())):
                rec["status"] = "skip:switch-in-other-function"
                records.append(rec)
                LOG.info("跳过 %s switch=0x%x（属于 %s，不是文件函数 %s）",
                         path.name, sw, func.getName(), name)
                continue

            try:
                table, count, cases, mode = recover_table(
                    program, switch_addr, args.max_cases, args.min_cases
                )
            except Exception as e:
                rec["status"] = "skip:%s" % e
                records.append(rec)
                LOG.info("跳过 %s switch=0x%x（%s）", path.name, sw, e)
                continue

            rec.update({"table": "0x%x" % table, "cases": count, "mode": mode})
            if args.dry_run:
                rec["status"] = "dry-run"
                records.append(rec)
                LOG.info("[dry-run] %s %s switch=0x%x table=0x%x %s cases=%d",
                         path.name, name, sw, table, mode, count)
                continue

            try:
                write_override(program, switch_addr,
                               [_address(space, c) for c in cases], func)
            except Exception as e:
                rec["status"] = "skip:write-override-failed (%s)" % e
                records.append(rec)
                continue

            new_c = decompile_text(decompiler, func, args.timeout)
            new_bad = 0
            if new_c is not None:
                new_c = fix_pointer_switch(new_c)
                new_bad = (new_c.count("Could not find normalized switch variable")
                           + new_c.count("truncation of jumptable"))
            ok = (
                new_c is not None
                and not still_unrecovered(new_c, sw)
                and new_c.count("case ") >= 2
                and new_bad <= old_bad
            )
            if not ok:
                rollback_override(program, func)
                rec["status"] = "rollback:no-switch-after-override"
                records.append(rec)
                LOG.warning("回退 %s switch=0x%x（override 后仍无 switch）", path.name, sw)
                continue

            path.write_text(replace_body(text, db.sanitize_qualified_names(new_c)),
                            encoding="utf-8")
            rec["status"] = "fixed"
            changed += 1
            records.append(rec)
            LOG.info("修复 %s %s switch=0x%x table=0x%x %s cases=%d",
                     path.name, name, sw, table, mode, count)

    try:
        for path in candidate_paths:
            handle(path)
    finally:
        decompiler.dispose()

    if changed and not args.dry_run:
        try:
            project.save(program)
            LOG.info("已保存 Ghidra 项目（override 可在后续 --reuse-project 中复用）")
        except Exception as e:
            try:
                program.save("fix_jumptables: %d function(s)" % changed,
                             TaskMonitor.DUMMY)
                LOG.info("已保存 Ghidra 项目（override 可在后续 --reuse-project 中复用）")
            except Exception as e2:
                LOG.warning(
                    "保存 Ghidra 项目失败（.c 已更新，override 仅本次会话有效）: %s",
                    e2,
                )

    write_report(args.report, binary, decomp_dir, candidates, changed, records)

    skipped = sum(1 for r in records if r.get("status", "").startswith("skip"))
    rolled = sum(1 for r in records if r.get("status", "").startswith("rollback"))
    LOG.info("候选=%d 修复=%d 跳过=%d 回退=%d", candidates, changed, skipped, rolled)

    consumer.close()
    project.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
