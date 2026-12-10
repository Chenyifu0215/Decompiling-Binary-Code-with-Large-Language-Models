#!/usr/bin/env python3
"""fix_signatures_llm.py - 用 LLM 从 Ghidra 证据推断并回灌函数签名。

流程：对每个函数导出「伪代码 + 汇编 + 调用点交叉引用」证据包，喂给 LLM
推断精确 C 签名，再用 ApplyFunctionSignatureCmd 回灌 Ghidra，最后重新反编译。

用法：
    python fix_signatures_llm.py <binary> [-o out_dir] [--max-functions N]
    python fix_signatures_llm.py <binary> --functions bb_strtou bb_strtoull

依赖 LLM_API_KEY（可选 LLM_BASE_URL / LLM_MODEL，默认 DeepSeek）。
"""

import argparse
import concurrent.futures
import json
import logging
import re
import shutil
import sys
from pathlib import Path

import decompile_binary as db
import repair_wave
from llm import LLMProposer
from orchestrator import to_wsl
from signature_abi import (
    discover_tail_wrapper_targets,
    discover_tail_wrappers,
)
from fix_signatures import (
    backup_decomp_files,
    collect_affected_details,
    create_signature_journal_for_functions,
    function_state,
    restore_signature_journal,
    update_signature_journal,
)

LOG = logging.getLogger("fix_sig")


def export_evidence(program, func, decompiler, listing, max_asm=40, max_xrefs=5):
    """导出函数证据：返回 (伪代码, 汇编文本, 调用点文本)。"""
    r = decompiler.decompileFunction(func, 60, None)
    c_code = r.getDecompiledFunction().getC() if r and r.decompileCompleted() else ""

    asm_lines = []
    it = listing.getInstructions(func.getEntryPoint(), True)
    n = 0
    while it.hasNext() and n < max_asm:
        ins = it.next()
        if not func.getBody().contains(ins.getAddress()):
            break
        asm_lines.append("%s: %s" % (ins.getAddress(), ins))
        n += 1

    rm = program.getReferenceManager()
    xrefs = []
    for ref in rm.getReferencesTo(func.getEntryPoint()):
        if not ref.getReferenceType().isCall():
            continue
        fr = ref.getFromAddress()
        before = []
        addr = fr
        for _ in range(6):
            prev = listing.getInstructionBefore(addr)
            if prev is None:
                break
            before.append(str(prev))
            addr = prev.getAddress()
        xrefs.append("call at %s; preceding:\n  %s" % (fr, "\n  ".join(reversed(before))))
        if len(xrefs) >= max_xrefs:
            break

    return c_code, "\n".join(asm_lines), "\n".join(xrefs)


_FUZZY_TYPES = {
    "undefined", "undefined1", "undefined2", "undefined3", "undefined4",
    "undefined5", "undefined6", "undefined7", "undefined8", "byte", "word",
    "dword", "qword", "void",
}


def collect_anchors(program):
    """收集「参数类型精确」的函数（libc 已注入签名等），作为类型传播锚点。"""
    fm = program.getFunctionManager()
    anchors = {}
    for f in fm.getFunctions(True):
        ps = f.getParameters()
        if not ps:
            continue
        types = []
        precise = True
        for p in ps:
            n = p.getDataType().getName()
            if n in _FUZZY_TYPES:
                precise = False
                break
            types.append(n)
        if precise:
            anchors[f.getName()] = types
    return anchors


def export_callee_anchors(program, func, listing, anchors):
    """找 func 内部调用的锚点函数，返回文本「名字: 签名」列表。"""
    fm = program.getFunctionManager()
    body = func.getBody()
    seen = set()
    lines = []
    it = listing.getInstructions(func.getEntryPoint(), True)
    while it.hasNext():
        ins = it.next()
        if not body.contains(ins.getAddress()):
            break
        if not ins.getFlowType().isCall():
            continue
        for ref in ins.getReferencesFrom():
            if not ref.getReferenceType().isCall():
                continue
            callee = fm.getFunctionAt(ref.getToAddress())
            if callee is None:
                continue
            name = callee.getName()
            if name in anchors and name not in seen:
                seen.add(name)
                lines.append("  %s(%s)" % (name, ", ".join(anchors[name])))
    return "\n".join(lines)


# LLM 输出的非标准类型名 → 合法类型名（Ghidra C parser 能解析的）
_TYPE_NAME_MAP = {
    "longlong": "long long",
    "uchar": "unsigned char",
    "schar": "signed char",
    "uint64": "uint64_t",
    "int64": "int64_t",
    "uint32": "uint32_t",
    "int32": "int32_t",
    "uint16": "uint16_t",
    "int16": "int16_t",
    "uint8": "uint8_t",
    "int8": "int8_t",
}


def _normalize_type(s):
    """把类型串里的非标准类型名翻译成合法类型名。"""
    # Ghidra 的 C parser 不接受 "noreturn void" 作为返回类型；noreturn 是
    # 函数属性，去掉后签名仍可回灌（调用点不再被当成无返回）。
    s = re.sub(r"^\s*noreturn\s+", "", s)
    for k, v in _TYPE_NAME_MAP.items():
        s = re.sub(r"\b%s\b" % re.escape(k), v, s)
    return s


def apply_signature(program, func, ret, params, attrs=None):
    """回灌签名和 ABI 属性；返回 (ok, err_msg)。"""
    from ghidra.app.util.parser import FunctionSignatureParser
    from ghidra.app.cmd.function import ApplyFunctionSignatureCmd
    from ghidra.program.model.symbol import SourceType

    attrs = attrs or {}
    ret = _normalize_type(ret.replace("const ", ""))
    normalized_params = [_normalize_type(p.replace("const ", "")) for p in params]
    if attrs.get("variadic") and "..." not in normalized_params:
        normalized_params.append("...")
    params_str = ", ".join(normalized_params) or "void"
    sig_str = "%s %s(%s)" % (ret, func.getName(), params_str)

    parser = FunctionSignatureParser(program.getDataTypeManager(), None)
    try:
        parsed = parser.parse(None, sig_str)
    except Exception as e:
        return False, "parse 失败(%s): %s" % (sig_str, e)
    if parsed is None:
        return False, "parser returned null for: %s" % sig_str

    # LLM 常只给类型不给参数名；FunctionSignatureParser 会把它们都命名为
    # "arg"，ApplyFunctionSignatureCmd 因重名拒绝回灌（Parameter name
    # conflict）。回灌前统一改成唯一名字。
    seen_names = set()
    for i, arg in enumerate(parsed.getArguments()):
        name = (arg.getName() or "").strip()
        if not name or name in seen_names:
            try:
                arg.setName("param_%d" % (i + 1))
                name = arg.getName()
            except Exception:
                pass
        seen_names.add(name)

    tx = program.startTransaction("apply inferred signature")
    err = None
    try:
        cmd = ApplyFunctionSignatureCmd(
            func.getEntryPoint(), parsed, SourceType.USER_DEFINED, False, True
        )
        ok = cmd.applyTo(program)
        if not ok:
            err = "applyTo=%r status=%r sig=%s" % (
                ok, cmd.getStatusMsg(), sig_str)
        else:
            if attrs.get("no_return") and hasattr(func, "setNoReturn"):
                func.setNoReturn(True)
            convention = attrs.get("calling_convention")
            if convention and convention != "unknown" and hasattr(func, "setCallingConvention"):
                try:
                    valid = set(str(x) for x in program.getCompilerSpec().getCallingConventionNames())
                except Exception:
                    valid = set()
                if convention in valid:
                    func.setCallingConvention(convention)
                else:
                    LOG.warning("忽略未知 calling convention %s；可用值=%s",
                                convention, sorted(valid))
    except Exception as e:
        ok = False
        err = "apply 异常(%s): %s" % (sig_str, e)
    finally:
        program.endTransaction(tx, True)
    return bool(ok), err


def collect_functions(program, only_names=None, max_funcs=0):
    """Collect all functions; ``max_funcs`` is deprecated and ignored."""
    funcs = list(program.getFunctionManager().getFunctions(True))
    if only_names:
        funcs = [f for f in funcs if f.getName() in set(only_names)]
    return funcs


def _skip_name(name):
    """Compatibility helper: full repair no longer skips symbol classes."""
    return False


_SIGNATURE_ERROR_PATTERNS = (
    "too few arguments",
    "too many arguments",
    "conflicting types",
    "declaration differs",
    "incompatible types",
    "called object is not a function",
    "function pointer",
    "calling convention",
    "argument is incompatible",
    "expected ‘",
    "expected '",
    "expected `",
    "invalid use of function",
)

_QUOTED_SYMBOL_RE = re.compile(r"[‘’'`\"]([A-Za-z_]\w*)[’'`\"]")
_FUNCTION_SYMBOL_RE = re.compile(
    r"\bfunction\s+[‘’'`\"]?([A-Za-z_]\w*)", re.IGNORECASE)


def _signature_error_symbols(error):
    """Extract candidate symbols from signature/ABI-related compiler errors."""
    message = str(error.get("message", ""))
    lowered = message.lower()
    if not any(pattern in lowered for pattern in _SIGNATURE_ERROR_PATTERNS):
        return set()
    symbols = set(_QUOTED_SYMBOL_RE.findall(message))
    if not symbols:
        match = _FUNCTION_SYMBOL_RE.search(message)
        if match:
            symbols.add(match.group(1))
    if not symbols:
        filename = Path(str(error.get("file", ""))).stem
        if filename:
            symbols.add(filename)
    return symbols


def prescreen_error_details(build_dir):
    """增量编译并返回签名/ABI 候选函数与完整 C 错误详情。"""
    LOG.info("增量 make -k 编译 build 目录以预筛签名错误...")
    errors = _compile_error_details(build_dir)
    names = set()
    for error in errors:
        names.update(_signature_error_symbols(error))
    LOG.info("预筛出 %d 个签名/ABI 报错函数（总错误 %d）",
             len(names), len(errors))
    return names, errors


def prescreen_errors(build_dir):
    """兼容旧接口：返回签名候选函数与错误总数。"""
    names, errors = prescreen_error_details(build_dir)
    return names, len(errors)


def sort_by_call_reference_count(program, funcs):
    """Sort *funcs* by call-site count (descending).

    A single high-frequency callee with a wrong signature cascades into many
    call-site errors. Fixing those first converges fastest; sorting does not
    truncate the candidate set.
    """
    rm = program.getReferenceManager()

    def refcount(f):
        return sum(
            1 for r in rm.getReferencesTo(f.getEntryPoint())
            if r.getReferenceType().isCall()
        )

    return sorted(funcs, key=refcount, reverse=True)


def param_type_names(params):
    """Extract bare type names from LLM-inferred param strings.

    ``["char *arg", "int base"]`` -> ``["char *", "int"]``. Used to feed a
    fixed function back into the anchor set for multi-level type propagation.
    Handles C's ``char *arg`` style (star glued to the arg name).
    """
    out = []
    for p in params:
        p = p.strip()
        m = re.match(r"^(.*?)(\*+)?\s*([A-Za-z_]\w*)$", p)
        if m and m.group(3) and m.group(1).strip():
            typ = m.group(1).strip()
            if m.group(2):
                typ += " " + m.group(2)
            out.append(typ)
        else:
            out.append(p)
    return out


def redecompile_selected(program, funcs, output_dir, decompiler):
    """只重新反编译指定的函数集合，写到 output_dir（一函数一文件）。"""
    output_dir = Path(output_dir)
    paths_by_address = {}
    for path in output_dir.glob("*.c"):
        try:
            header = path.read_text(encoding="utf-8", errors="replace")[:2048]
        except OSError:
            continue
        match = re.search(r"(?m)^// Address:\s*(\S+)\s*$", header)
        if match:
            paths_by_address[match.group(1)] = path

    name_counts = {}
    for existing in program.getFunctionManager().getFunctions(True):
        name = existing.getName()
        name_counts[name] = name_counts.get(name, 0) + 1

    count = 0
    for func in funcs:
        r = decompiler.decompileFunction(func, 30, None)
        if r is None or not r.decompileCompleted():
            continue
        c_code = db.sanitize_qualified_names(r.getDecompiledFunction().getC())
        address = str(func.getEntryPoint())
        path = paths_by_address.get(address)
        if path is None:
            path = output_dir / db.function_output_filename(
                func, duplicate=name_counts.get(func.getName(), 0) > 1,
            )
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write("// Function: %s\n" % func.getName())
            f.write("// Address:  %s\n" % func.getEntryPoint())
            f.write("// Type:     %s\n" % func.getSignature())
            f.write("// " + "=" * 60 + "\n")
            f.write(c_code)
        count += 1
    return count


def _compile_error_details(build_dir):
    """增量 make -k 编译，返回 C 源文件错误详情。"""
    import platform
    import subprocess
    from orchestrator import parse_errors, to_wsl
    make_cmd = (
        ["wsl", "make", "-C", to_wsl(build_dir), "-k", "-j"]
        if platform.system() == "Windows"
        else ["make", "-C", str(build_dir), "-k", "-j"]
    )
    proc = subprocess.run(make_cmd, capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    return [
        e for e in parse_errors(output)
        if e.get("kind") == "error"
        and str(e.get("file", "")).endswith(".c")
        and int(e.get("line", 0) or 0) > 0
    ]


def _compile_error_count(build_dir):
    """增量 make -k 编译，返回 C 源文件错误总数。"""
    return len(_compile_error_details(build_dir))


def _signature_validation_errors(errors, changed_names, changed_files=()):
    """Return all validation errors; baseline-known churn is filtered later."""
    return list(errors or [])


def _error_signature(error):
    return (str(error.get("file", "")), str(error.get("message", "")))


def _new_validation_errors(errors, baseline_signatures, changed_names,
                           changed_files=()):
    """Return genuinely new errors after removing expected arity churn."""
    baseline_signatures = set(baseline_signatures or ())
    return [
        error for error in _signature_validation_errors(
            errors, changed_names, changed_files)
        if _error_signature(error) not in baseline_signatures
    ]


def _attribute_validation_errors(errors, changed_names, changed_files=(),
                                callers=None):
    """Attribute new errors to changed functions without guessing across symbols."""
    changed_names = set(changed_names or ())
    file_to_name = {
        _safe_function_filename(name) + ".c": name for name in changed_names
    }
    callers = callers or {}
    bad_names = set()
    unattributed = []
    for error in errors:
        filename = Path(str(error.get("file", ""))).name
        message = str(error.get("message", ""))
        matches = set()
        if filename in file_to_name:
            matches.add(file_to_name[filename])
        matches.update(name for name in changed_names if name in message)
        if not matches:
            matches.update(callers.get(filename, set()))
        if matches:
            bad_names.update(matches)
        else:
            unattributed.append(error)
    return bad_names, unattributed


def _plan_partial_rollback(errors, changed_names, changed_files=(),
                          callers=None, journal_available=False):
    """Return (bad, kept, unattributed, can_partial) for signature verification."""
    changed_names = set(changed_names or ())
    bad_names, unattributed = _attribute_validation_errors(
        errors, changed_names, changed_files, callers)
    can_partial = bool(journal_available and bad_names and not unattributed
                       and bad_names != changed_names)
    kept_names = changed_names - bad_names if can_partial else set()
    return bad_names, kept_names, unattributed, can_partial


def _safe_function_filename(name):
    return "".join(c if c.isalnum() or c in "._-" else "_" for c in name)


def _prototype_name(line):
    match = re.match(
        r"^\s*extern\s+.*?\b([A-Za-z_]\w*)\s*\([^;{}]*\)\s*;",
        line or "")
    return match.group(1) if match else None


def restore_build_baseline(build_dir, backup, changed_names):
    """Restore the pre-signature build baseline after helper regeneration.

    Signature verification only needs the changed function sources and the
    refreshed prototype header.  Re-running the full rule chain here is both
    expensive and changes the baseline being compared.  Instead, keep every
    other generated source/header/Makefile from the journal backup, drop files
    that the baseline had removed (for example conflicting libc names), and
    merge only the changed function declarations into the baseline prototype
    header so earlier rule fixes remain intact.
    """
    build_dir = Path(build_dir)
    backup_dir = Path((backup or {}).get("backup_dir") or "")
    if not backup_dir.is_dir():
        return {"restored_files": 0, "removed_files": 0,
                "updated_prototypes": 0}

    changed_names = set(changed_names or ())
    changed_files = {_safe_function_filename(name) + ".c"
                     for name in changed_names}
    baseline_files = set(backup.get("files") or [])
    restored = 0
    for name in sorted(baseline_files):
        if name in changed_files or name == "function_prototypes.h":
            continue
        source = backup_dir / name
        target = build_dir / name
        if source.is_file():
            shutil.copy2(source, target)
            restored += 1

    removed = 0
    for path in build_dir.glob("*.c"):
        if path.name not in baseline_files and path.name not in changed_files:
            path.unlink()
            removed += 1

    updated_prototypes = 0
    backup_proto = backup_dir / "function_prototypes.h"
    current_proto = build_dir / "function_prototypes.h"
    if backup_proto.is_file():
        if not current_proto.is_file():
            shutil.copy2(backup_proto, current_proto)
        else:
            baseline_lines = backup_proto.read_text(
                encoding="utf-8", errors="replace").splitlines()
            current_lines = current_proto.read_text(
                encoding="utf-8", errors="replace").splitlines()
            changed_decls = {}
            for line in current_lines:
                name = _prototype_name(line)
                if name in changed_names:
                    changed_decls[name] = line
            merged = []
            seen = set()
            for line in baseline_lines:
                name = _prototype_name(line)
                if name in changed_decls:
                    merged.append(changed_decls[name])
                    seen.add(name)
                    updated_prototypes += 1
                else:
                    merged.append(line)
            for name, line in changed_decls.items():
                if name not in seen:
                    merged.append(line)
                    updated_prototypes += 1
            current_proto.write_text("\n".join(merged) + "\n", encoding="utf-8")

    return {"restored_files": restored, "removed_files": removed,
            "updated_prototypes": updated_prototypes}


def backup_build_sources(build_dir, backup_dir):
    """Copy generated build sources/headers before an automatic signature transaction."""
    build_dir = Path(build_dir)
    backup_dir = Path(backup_dir)
    backup_dir.mkdir(parents=True, exist_ok=True)
    files = []
    for source in sorted(build_dir.iterdir()):
        if not source.is_file():
            continue
        if source.suffix not in (".c", ".h") and source.name not in ("Makefile", "build.ps1"):
            continue
        shutil.copy2(source, backup_dir / source.name)
        files.append(source.name)
    return {"backup_dir": str(backup_dir.resolve()), "files": files}


def restore_build_sources(backup, build_dir):
    """Restore build sources saved by backup_build_sources."""
    if not backup or not build_dir:
        return 0
    build_dir = Path(build_dir)
    backup_dir = Path(backup.get("backup_dir") or "")
    restored = 0
    for name in backup.get("files", []):
        source = backup_dir / name
        target = build_dir / name
        if source.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read_bytes())
            restored += 1
    return restored


def restore_decomp_backup(backup, output_dir):
    """Restore affected decomp files recorded in a signature journal."""
    if not output_dir or not backup:
        return 0
    output_dir = Path(output_dir)
    backup_dir = Path(backup.get("backup_dir") or "")
    restored = 0
    for name in backup.get("files", []):
        source = backup_dir / name
        target = output_dir / name
        if source.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read_bytes())
            restored += 1
    for name in backup.get("missing", []):
        target = output_dir / name
        if target.exists():
            target.unlink()
    return restored


def finalize_signature_journal(journal_path, program, status, applied=None):
    """Update journal status and after-states for changed functions."""
    if not journal_path:
        return
    journal = json.loads(Path(journal_path).read_text(encoding="utf-8"))
    changes = []
    for change in journal.get("changes", []):
        func = next((f for f in program.getFunctionManager().getFunctions(True)
                     if f.getName() == change["requested_name"]), None)
        changes.append({
            "requested_name": change["requested_name"],
            "before": change["before"],
            "after": function_state(func) if func is not None else None,
        })
    update_signature_journal(
        journal_path, status=status, changes=changes,
        applied=applied or [f.getName() for f in program.getFunctionManager().getFunctions(True)
                            if f.getName() in {c["requested_name"] for c in changes}])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("binary")
    ap.add_argument("-o", "--output-dir", default=None,
                    help="重新反编译输出目录")
    ap.add_argument("--functions", nargs="*", default=None,
                    help="只处理这些函数名")
    ap.add_argument("--prescreen", action="store_true",
                    help="编译 build 目录，只对签名/ABI 相关报错的函数调 LLM")
    ap.add_argument("--build-dir", default=None,
                    help="prescreen 用的 build 目录（--prescreen 时必需）")
    ap.add_argument("--max-functions", type=int, default=0,
                    help="deprecated; accepted for compatibility and ignored")
    ap.add_argument("--function-budget", type=int, default=0,
                    help="deprecated; accepted for compatibility and ignored")
    ap.add_argument("--wave-size", type=int, default=40,
                    help="pending root-cause candidates to process in this wave")
    ap.add_argument("--state-file", default=None,
                    help="persistent wave backlog/cache JSON")
    ap.add_argument("--request-budget", type=int, default=None,
                    help="shared soft LLM request budget")
    ap.add_argument("--report", default=None,
                    help="write signature wave status JSON")
    ap.add_argument("--batch-size", type=int, default=4,
                    help="functions per batched signature request")
    ap.add_argument("--decompiler-workers", type=int, default=0,
                    help="重新反编译时的并行 worker 数（0=自动，1=顺序）")
    ap.add_argument("--refresh-callers", action="store_true",
                    help="also re-decompile direct callers (default: preserve known-good caller bodies)")
    ap.add_argument("--llm-workers", type=int, default=4,
                    help="同一批内并发 LLM 签名推断数（Ghidra 操作仍串行）")
    ap.add_argument("--no-sort", action="store_true",
                    help="不按被调次数排序（默认优先修高频被调函数）")
    ap.add_argument("--verify", action="store_true",
                    help="修复后重新生成工程并编译，新增错误按函数归因并部分回滚")
    ap.add_argument("--rollback-journal", default=None,
                    help="persist old signatures and affected decomp files before changes")
    ap.add_argument("--map", default=None,
                    help="GNU ld map 文件（--verify 时传给 decompile_helper）")
    ap.add_argument("--model", default=None,
                    help="快模型（默认 deepseek-chat）")
    ap.add_argument("--slow-model", default=None,
                    help="慢模型兜底（如 deepseek-v4-pro），对快模型失败的函数重试")
    ap.add_argument("--base-url", default=None)
    ap.add_argument("--api-key", default=None)
    ap.add_argument("--ghidra-dir", type=Path, default=None)
    ap.add_argument("--project-dir", default=None,
                    help="Ghidra project directory (default: binary directory)")
    ap.add_argument("--project-name", default=None,
                    help="Ghidra project name (default: <binary>_ghidra_decomp)")
    ap.add_argument("--no-analyze", action="store_true")
    ap.add_argument("--no-reuse", action="store_true",
                    help="Force re-import and re-analysis instead of reusing the project")
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(message)s")

    llm = LLMProposer(base_url=args.base_url, api_key=args.api_key, model=args.model)
    slow_llm = None
    if args.slow_model:
        slow_llm = LLMProposer(base_url=args.base_url, api_key=args.api_key,
                               model=args.slow_model)
    if not llm._available():
        LOG.error("需要 LLM_API_KEY（可选 LLM_BASE_URL / LLM_MODEL）")
        sys.exit(1)

    db.start_ghidra(args.ghidra_dir, verbose=False)
    project, program, primary = db.load_binary(
        args.binary,
        project_dir=args.project_dir,
        project_name=args.project_name,
        analyze=not args.no_analyze,
        reuse=not args.no_reuse,
    )

    from ghidra.app.decompiler import DecompInterface, DecompileOptions
    decompiler = DecompInterface()
    decompiler.setOptions(DecompileOptions())
    decompiler.toggleSyntaxTree(False)
    if not decompiler.openProgram(program):
        LOG.error("decompiler openProgram failed")
        sys.exit(1)

    listing = program.getListing()
    anchors = collect_anchors(program)
    # 全量收集，只排除已经具有精确签名的锚点。
    funcs = collect_functions(program, args.functions, 0)
    funcs = [f for f in funcs if f.getName() not in anchors]

    changed = []
    baseline = None
    baseline_signatures = set()
    suspicious = set()
    if args.prescreen:
        if not args.build_dir:
            LOG.error("--prescreen 需要 --build-dir")
            sys.exit(1)
        suspicious, baseline_errors = prescreen_error_details(args.build_dir)
        baseline = len(baseline_errors)
        baseline_signatures = {_error_signature(error) for error in baseline_errors}
        funcs = [f for f in funcs if f.getName() in suspicious]

    # Tail-jump wrappers are callers, not callees, so prescreen alone misses them.
    # Discover them before journaling, but infer their signatures only after the
    # target functions have received their LLM signatures.
    wrapper_targets = discover_tail_wrapper_targets(program, suspicious, listing)
    state_path = args.state_file
    if not state_path:
        base_dir = Path(args.build_dir) if args.build_dir else (
            Path(args.output_dir).parent if args.output_dir else Path.cwd())
        state_path = base_dir / ".repair_wave" / "state.json"
    wave_store = repair_wave.WaveStore(state_path, args.request_budget)
    all_funcs = list(funcs)
    for index, func in enumerate(all_funcs):
        wave_store.register("signature", func.getName(),
                            impact=max(1, len(all_funcs) - index))
    if args.rollback_journal:
        candidate_names = [func.getName() for func in funcs]
        candidate_names += [item["wrapper"].getName() for item in wrapper_targets]
        affected_details = collect_affected_details(
            program, candidate_names, include_callers=True,
            include_callees=False, transitive=True, include_thunks=True)
        affected_names = set(affected_details["names"])
        journal_functions = [func for func in program.getFunctionManager().getFunctions(True)
                             if func.getName() in affected_names]
        backup_info = {"backup_dir": "", "files": [], "missing": []}
        if args.output_dir:
            backup_dir = Path(args.rollback_journal).parent / "decomp_backup"
            names = [func.getName() for func in journal_functions]
            backup_info = backup_decomp_files(
                args.output_dir, names, backup_dir=backup_dir)
        create_signature_journal_for_functions(
            program, journal_functions, args.rollback_journal,
            affected={"names": sorted(affected_names),
                      "scope": "auto-signatures",
                      "details": affected_details},
            decomp_backup=backup_info)
        if args.build_dir:
            build_backup = backup_build_sources(
                args.build_dir, Path(args.rollback_journal).parent / "build_backup")
            update_signature_journal(args.rollback_journal, build_backup=build_backup)

    if not args.no_sort:
        funcs = sort_by_call_reference_count(program, funcs)
    wave = wave_store.next_wave("signature", max(1, args.wave_size))
    by_name = {func.getName(): func for func in funcs}
    funcs = [by_name[item["id"]] for item in wave if item["id"] in by_name]

    LOG.info("签名波次：待处理 %d，本波取 %d（锚点数 %d，批量大小 %d）",
             len(wave), len(funcs), len(anchors), max(1, args.batch_size))

    def infer_one(item):
        i, func, name, current_sig, c_code, asm, xrefs, callee_ctx = item
        def call(proposer):
            if hasattr(proposer, "infer_signature_ex"):
                return proposer.infer_signature_ex(
                    name, current_sig, c_code, asm, xrefs,
                    callee_ctx=callee_ctx or None)
            return proposer.infer_signature(
                name, current_sig, c_code, asm, xrefs,
                callee_ctx=callee_ctx or None)
        inferred = call(llm)
        if inferred is None and slow_llm is not None:
            inferred = call(slow_llm)
        return inferred

    ok_count = 0
    fail_count = 0
    skip_count = 0
    backup = {}
    candidate_keys = {}
    llm_workers = max(1, args.llm_workers)
    batch_size = max(1, args.batch_size)
    if llm_workers > 1:
        LOG.info("LLM 并发请求数: %d（签名批量大小 %d）", llm_workers, batch_size)
    try:
        for batch_start in range(0, len(funcs), batch_size):
            batch = funcs[batch_start:batch_start + batch_size]
            prepared = []
            for offset, func in enumerate(batch):
                i = batch_start + offset + 1
                name = func.getName()
                current_sig = str(func.getSignature())
                try:
                    c_code, asm, xrefs = export_evidence(
                        program, func, decompiler, listing
                    )
                    callee_ctx = export_callee_anchors(
                        program, func, listing, anchors
                    )
                except Exception as e:
                    LOG.warning("[%d/%d] %s: 证据导出失败 %s", i, len(funcs), name, e)
                    skip_count += 1
                    wave_store.set_status(wave_store.key("signature", name),
                                          "deferred", error="evidence-export-failed")
                    continue
                evidence = {
                    "name": name, "current_sig": current_sig, "c_code": c_code,
                    "asm": asm, "xrefs": xrefs, "callee_ctx": callee_ctx,
                }
                digest = repair_wave.evidence_hash(evidence)
                key = wave_store.register("signature", name, evidence,
                                          impact=max(1, len(all_funcs) - i))
                candidate_keys[name] = key
                prepared.append((i, func, name, current_sig, c_code, asm,
                                 xrefs, callee_ctx, key, digest))

            if not prepared:
                continue

            inferred_list = [None] * len(prepared)
            uncached = []
            for index, item in enumerate(prepared):
                cached = wave_store.get_cached(item[9])
                if cached is not None:
                    inferred_list[index] = (
                        cached.get("return_type"), cached.get("params"),
                        cached.get("attrs") or {})
                    wave_store.set_status(item[8], "closed", result=cached)
                else:
                    uncached.append((index, item))

            if uncached and not wave_store.consume_request():
                skip_count += len(uncached)
                LOG.warning("签名波次暂停：请求预算耗尽，剩余 %d 个候选保留在 backlog",
                            len(uncached))
                continue

            if uncached and len(uncached) > 1 and hasattr(llm, "infer_signatures_batch"):
                batch_items = [{
                    "name": item[2], "current_sig": item[3], "c_code": item[4],
                    "asm": item[5], "xrefs": item[6], "callee_ctx": item[7],
                } for _index, item in uncached]
                inferred_map = llm.infer_signatures_batch(batch_items)
                if not inferred_map and slow_llm is not None:
                    inferred_map = slow_llm.infer_signatures_batch(batch_items)
                for index, item in uncached:
                    inferred = inferred_map.get(item[2])
                    inferred_list[index] = inferred
                    if inferred is not None:
                        wave_store.put_cache(item[9], {
                            "return_type": inferred[0], "params": inferred[1],
                            "attrs": inferred[2] if len(inferred) > 2 else {},
                        })
            elif uncached:
                for index, item in uncached:
                    try:
                        inferred = infer_one(item[:8])
                        inferred_list[index] = inferred
                        if inferred is not None:
                            wave_store.put_cache(item[9], {
                                "return_type": inferred[0], "params": inferred[1],
                                "attrs": inferred[2] if len(inferred) > 2 else {},
                            })
                    except Exception as e:
                        LOG.warning("%s: LLM 调用失败 %s", item[2], e)
                        inferred_list[index] = None

            for item, inferred in zip(prepared, inferred_list):
                i, func, name, current_sig = item[0], item[1], item[2], item[3]
                if inferred is None:
                    LOG.warning("[%d/%d] %s: LLM 推断失败/无结果", i, len(funcs), name)
                    skip_count += 1
                    wave_store.set_status(candidate_keys.get(name),
                                          "deferred", error="llm-no-result")
                    continue

                if len(inferred) == 3:
                    ret, params, attrs = inferred
                else:
                    ret, params = inferred
                    attrs = {}
                ok, err = apply_signature(program, func, ret, params, attrs=attrs)
                if ok:
                    ok_count += 1
                    changed.append(func)
                    # 锚点回流：修好的函数加入 anchors，后续函数调用它时可做
                    # 多层类型传播（第一轮只有 libc 锚点，这里逐层扩充）。
                    anchors[func.getName()] = param_type_names(params)
                    suffix = []
                    if attrs.get("variadic"):
                        suffix.append("variadic")
                    if attrs.get("no_return"):
                        suffix.append("noreturn")
                    if attrs.get("calling_convention", "unknown") != "unknown":
                        suffix.append(attrs["calling_convention"])
                    LOG.info("[%d/%d] %s: %s -> %s %s(%s)%s",
                             i, len(funcs), name, current_sig, ret, name,
                             ", ".join(params),
                             (" [" + ", ".join(suffix) + "]") if suffix else "")
                else:
                    fail_count += 1
                    LOG.warning("[%d/%d] %s: 回灌失败 %s", i, len(funcs), name, err)
                    wave_store.set_status(candidate_keys.get(name),
                                          "deferred", error=err)
    finally:
        pass

    # Target signatures are now available, so tail wrappers can be inferred.
    wrapper_target_names = set(suspicious)
    wrapper_target_names.update(func.getName() for func in changed)
    wrapper_repairs = discover_tail_wrappers(program, wrapper_target_names, listing)
    for item in wrapper_repairs:
        wrapper = item["wrapper"]
        ok, err = apply_signature(
            program, wrapper, item["return_type"], item["params"])
        if ok:
            changed.append(wrapper)
            anchors[wrapper.getName()] = param_type_names(item["params"])
            LOG.info("尾跳转包装函数 %s -> %s(%s)，转发 %s",
                     wrapper.getName(), item["return_type"],
                     ", ".join(item["params"]), ", ".join(item["call_args"]))
        else:
            LOG.warning("尾跳转包装函数 %s 修复失败：%s", wrapper.getName(), err)

    LOG.info("签名回灌完成：成功 %d，失败 %d，跳过 %d", ok_count, fail_count, skip_count)

    if args.output_dir and changed:
        # 用交叉引用找出「被改函数」的所有调用者，只重编受影响函数
        rm = program.getReferenceManager()
        fm = program.getFunctionManager()
        to_redecompile = set(changed)
        changed_callers = {}
        for func in changed:
            for ref in rm.getReferencesTo(func.getEntryPoint()):
                if ref.getReferenceType().isCall():
                    caller = fm.getFunctionContaining(ref.getFromAddress())
                    if caller is not None:
                        caller_file = _safe_function_filename(caller.getName()) + ".c"
                        changed_callers.setdefault(caller_file, set()).add(
                            func.getName())
                        if args.refresh_callers:
                            to_redecompile.add(caller)
        if args.verify and args.build_dir:
            for _f in to_redecompile:
                _sname = "".join(c if c.isalnum() or c in "._-" else "_"
                                 for c in _f.getName())
                _fp = Path(args.output_dir) / (_sname + ".c")
                if str(_fp) not in backup and _fp.exists():
                    backup[str(_fp)] = _fp.read_text(encoding="utf-8", errors="replace")
        LOG.info("重新反编译 %d 个函数（被改 %d，refresh_callers=%s）",
                 len(to_redecompile), len(changed), args.refresh_callers)
        addrs = [str(f.getEntryPoint()) for f in to_redecompile]
        count, _ = db.decompile_all_functions(
            program,
            output_dir=args.output_dir,
            function_list=addrs,
            workers=args.decompiler_workers,
        )
        LOG.info("已重新反编译 %d 个函数 -> %s", count, args.output_dir)

    wave_status = "kept"
    if args.verify and baseline is not None and backup and args.build_dir:
        from orchestrator import prepare_build
        try:
            prepare_build(args.binary, args.output_dir, args.build_dir, args.map)
        except Exception as e:
            LOG.error("验证失败：decompile_helper 出错 %s", e)
        else:
            if args.rollback_journal:
                journal = json.loads(Path(args.rollback_journal).read_text(encoding="utf-8"))
                restored = restore_build_baseline(
                    args.build_dir, journal.get("build_backup"),
                    [func.getName() for func in changed])
                LOG.info("恢复签名验证基线：%d 个文件，移除 %d 个回归文件，更新 %d 条原型",
                         restored["restored_files"], restored["removed_files"],
                         restored["updated_prototypes"])
            raw_after_errors = _compile_error_details(args.build_dir)
            validation_changed_names = {func.getName() for func in changed}
            validation_changed_files = {
                _safe_function_filename(name) + ".c"
                for name in validation_changed_names
            }
            new_errors = _new_validation_errors(
                raw_after_errors, baseline_signatures,
                validation_changed_names, validation_changed_files)
            if new_errors:
                for error in new_errors[:20]:
                    LOG.error("验证新增错误：%(file)s:%(line)s: %(message)s", error)
                bad_names, kept_names, unattributed, can_partial = \
                    _plan_partial_rollback(
                        new_errors, validation_changed_names,
                        validation_changed_files, changed_callers,
                        journal_available=bool(args.rollback_journal))
                partial_done = False
                if can_partial:
                    journal = json.loads(
                        Path(args.rollback_journal).read_text(encoding="utf-8"))
                    try:
                        restore_signature_journal(program, journal, names=bad_names)
                        fm = program.getFunctionManager()
                        changed_by_name = {func.getName(): func for func in changed}
                        rollback_names = set(bad_names)
                        for name in bad_names:
                            func = changed_by_name.get(name)
                            if func is None:
                                continue
                            for ref in program.getReferenceManager().getReferencesTo(
                                    func.getEntryPoint()):
                                caller = fm.getFunctionContaining(ref.getFromAddress())
                                if caller is not None:
                                    rollback_names.add(caller.getName())
                        rollback_funcs = [
                            func for func in fm.getFunctions(True)
                            if func.getName() in rollback_names
                        ]
                        if args.output_dir and rollback_funcs:
                            redecompile_selected(
                                program, rollback_funcs, args.output_dir, decompiler)
                        prepare_build(
                            args.binary, args.output_dir, args.build_dir, args.map)
                        restore_build_baseline(
                            args.build_dir, journal.get("build_backup"),
                            sorted(kept_names))
                        remaining_errors = _compile_error_details(args.build_dir)
                    except Exception as exc:
                        LOG.error("签名部分回滚失败，转为全量回滚：%s", exc)
                    else:
                        finalize_signature_journal(
                            args.rollback_journal, program,
                            "partially_rolled_back", applied=sorted(kept_names))
                        update_signature_journal(
                            args.rollback_journal,
                            rolled_back=sorted(bad_names),
                            kept=sorted(kept_names),
                            remaining_errors=len(remaining_errors))
                        LOG.warning(
                            "签名验证部分回滚：回退 %d 个函数，保留 %d 个函数，剩余错误 %d",
                            len(bad_names), len(kept_names), len(remaining_errors))
                        partial_done = True
                        wave_status = "partially-rolled-back"
                if not partial_done:
                    wave_status = "rolled-back"
                    if args.rollback_journal:
                        journal = json.loads(
                            Path(args.rollback_journal).read_text(encoding="utf-8"))
                        restore_signature_journal(program, journal)
                        restored_decomp = restore_decomp_backup(
                            journal.get("decomp_backup"), args.output_dir)
                        restored_build = restore_build_sources(
                            journal.get("build_backup"), args.build_dir)
                        update_signature_journal(
                            args.rollback_journal, status="rolled_back",
                            restored_decomp=restored_decomp,
                            restored_build=restored_build)
                        LOG.error("验证不通过：新增 %d 条错误（基线 %d，原始 %d），已回退签名、%d 个 decomp、%d 个 build 文件",
                                  len(new_errors), baseline, len(raw_after_errors),
                                  restored_decomp, restored_build)
                    else:
                        for _fp_str, _content in backup.items():
                            Path(_fp_str).write_text(_content, encoding="utf-8")
                        LOG.error("验证不通过：新增 %d 条错误（基线 %d，原始 %d），已回退 %d 个文件",
                                  len(new_errors), baseline, len(raw_after_errors), len(backup))
            else:
                if args.rollback_journal:
                    finalize_signature_journal(
                        args.rollback_journal, program, "kept",
                        applied=[func.getName() for func in changed])
                LOG.info("验证通过：新增 0 条错误（基线 %d，原始 %d）",
                         baseline, len(raw_after_errors))
    elif args.rollback_journal:
        update_signature_journal(
            args.rollback_journal, status="applied",
            applied=[func.getName() for func in changed])

    for func in changed:
        key = candidate_keys.get(func.getName())
        if key:
            wave_store.set_status(
                key, "deferred" if wave_status == "rolled-back" else "closed",
                error="signature-validation-rollback"
                if wave_status == "rolled-back" else None)
    if wave_status == "partially-rolled-back":
        for name in bad_names:
            key = candidate_keys.get(name)
            if key:
                wave_store.set_status(key, "deferred",
                                      error="signature-validation-regression")

    wave_summary = wave_store.summary()
    if wave_summary["budget_exhausted"] and wave_summary["pending"]:
        report_status = "budget-paused"
    elif wave_summary["pending"]:
        report_status = "wave-complete"
    else:
        report_status = "complete"
    wave_report = {
        "status": report_status,
        "verification_status": wave_status,
        "wave_size": max(1, args.wave_size),
        "processed": len(funcs),
        "changed": len(changed),
        "skipped": skip_count,
        "failed": fail_count,
        "pending": wave_summary["pending"],
        "requests_used": wave_summary["requests_used"],
        "request_budget": wave_summary["request_budget"],
        "budget_exhausted": wave_summary["budget_exhausted"],
    }
    report_path = Path(args.report) if args.report else (
        Path(state_path).parent / "signature_wave_report.json")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(wave_report, ensure_ascii=False, indent=2)
                           + "\n", encoding="utf-8")
    wave_store.add_history({"stage": "signature", "report": wave_report})

    decompiler.closeProgram()
    decompiler.dispose()
    primary.close()
    project.close()


if __name__ == "__main__":
    main()
