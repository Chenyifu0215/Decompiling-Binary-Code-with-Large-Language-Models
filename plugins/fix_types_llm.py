#!/usr/bin/env python3
"""fix_types_llm.py - 用 LLM 从证据推断并修复函数体内部的类型错误。

流程：编译收集「array type / 指针被当整数 / 位运算类型不匹配」等类型错误，
对每个报错函数导出「伪代码 + 汇编 + 调用点」证据，喂 LLM 生成补丁修 .c 文件。

用法：
    python fix_types_llm.py <binary> <decomp_dir> --build-dir <build_dir> [--max N]
"""

import argparse
import concurrent.futures
import json
import logging
import platform
import subprocess
import sys
from pathlib import Path

import decompile_binary as db
import repair_metrics
import repair_wave
from llm import LLMProposer
from orchestrator import parse_errors, to_wsl
from patch import apply_patch_list
from fix_signatures_llm import export_evidence

LOG = logging.getLogger("fix_types")

TYPE_ERROR_PATTERNS = (
    "assignment to expression with array type",
    "incompatible types when assigning",
    "incompatible type for argument",
    "invalid type argument of unary",
    "invalid operands to binary",
    "request for member",
    "invalid use of void expression",
    "called object",        # 变量被当函数调用（声明类型错）
    "subscripted value",    # 标量被下标（声明应为数组/指针）
    "pointer value used where a floating-point",
    "cannot convert to a pointer type",
    "switch quantity not an integer",
    "wrong type argument to bit-complement",
    "lvalue required as left operand of assignment",
    "conversion to non-scalar type requested",
)


def prescreen_type_errors(build_dir):
    """编译 build，收集类型错误（file/line/message）。"""
    make_cmd = (
        ["wsl", "make", "-C", to_wsl(build_dir), "-k", "-j"]
        if platform.system() == "Windows"
        else ["make", "-C", str(build_dir), "-k"]
    )
    proc = subprocess.run(make_cmd, capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    errs = []
    for e in parse_errors(output):
        if any(p in e.get("message", "") for p in TYPE_ERROR_PATTERNS):
            errs.append(e)
    return errs


def parse_func_header(c_path):
    """从 decomp 目录的 .c 文件解析函数名 + 地址。"""
    name = addr = None
    try:
        for line in c_path.read_text(encoding="utf-8", errors="replace").splitlines()[:6]:
            if line.startswith("// Function:"):
                name = line.split(":", 1)[1].strip()
            elif line.startswith("// Address:"):
                addr = line.split(":", 1)[1].strip()
    except OSError:
        pass
    return name, addr


def _compile_error_stats(build_dir):
    """make -k 编译，返回多指标验证统计。"""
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


def _compile_error_count(build_dir):
    """Compatibility helper returning only the C error count."""
    return _compile_error_stats(build_dir)["errors"]


def _normalize_patch_files(patches, build_dir, fallback_file):
    """Validate patch targets, allowing safe cross-file source/header edits."""
    normalized = []
    cross_file = []
    errors = []
    for patch in patches:
        if not isinstance(patch, dict):
            errors.append("patch is not an object")
            continue
        raw = patch.get("file")
        if not raw:
            patch["file"] = fallback_file
            raw = fallback_file
        rel = Path(str(raw))
        if rel.is_absolute() or ".." in rel.parts:
            errors.append("unsafe patch path: %s" % raw)
            continue
        target = build_dir / rel
        if not target.is_file() or target.suffix not in (".c", ".h"):
            errors.append("patch target is not an existing source/header: %s" % raw)
            continue
        patch["file"] = str(rel)
        if str(rel) != str(fallback_file):
            cross_file.append(str(rel))
        normalized.append(patch)
    return normalized, sorted(set(cross_file)), errors


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("binary")
    ap.add_argument("decomp_dir", help="反编译 .c 目录")
    ap.add_argument("--build-dir", required=True, help="build 目录")
    ap.add_argument("--report", default=None, help="写入类型修复状态 JSON")
    ap.add_argument("--max-functions", type=int, default=0,
                    help="deprecated; accepted for compatibility and ignored")
    ap.add_argument("--file-budget", type=int, default=0,
                    help="deprecated; accepted for compatibility and ignored")
    ap.add_argument("--wave-size", type=int, default=40,
                    help="pending root-cause files to process in this wave")
    ap.add_argument("--state-file", default=None,
                    help="persistent wave backlog/cache JSON")
    ap.add_argument("--request-budget", type=int, default=None,
                    help="shared soft LLM request budget")
    ap.add_argument("--batch-size", type=int, default=4,
                    help="functions per batched type-repair request")
    ap.add_argument("--llm-workers", type=int, default=4,
                    help="Concurrent LLM requests while keeping Ghidra access serial")
    ap.add_argument("--verify", action="store_true",
                    help="按文件组编译验证并多指标回滚")
    ap.add_argument("--model", default=None)
    ap.add_argument("--slow-model", default=None)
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
        LOG.error("需要 LLM_API_KEY")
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
    decompiler.openProgram(program)

    listing = program.getListing()
    fm = program.getFunctionManager()

    errs = prescreen_type_errors(args.build_dir)
    LOG.info("类型错误总数: %d", len(errs))

    # 按 file 分组，每个 file 只处理一次
    by_file = {}
    for e in errs:
        by_file.setdefault(e.get("file"), []).append(e)

    decomp_dir = Path(args.decomp_dir)
    build_dir = Path(args.build_dir)

    baseline = _compile_error_stats(build_dir) if args.verify else None
    if baseline is not None:
        LOG.info("修复前: errors=%d missing_objects=%d compiled=%d",
                 baseline["errors"], baseline["missing_object_count"],
                 baseline["compiled_object_count"])
    backup = {}

    def infer_patches(task):
        fname, name, c_code, asm, xrefs, file_errs = task
        patches = llm.infer_type_fixes(name, c_code, asm, xrefs, file_errs)
        if patches is None and slow_llm is not None:
            patches = slow_llm.infer_type_fixes(name, c_code, asm, xrefs, file_errs)
        return patches

    # 第一阶段：串行访问 Ghidra，准备每个文件的证据包。
    tasks = []
    processed = 0
    state_path = args.state_file or str(
        build_dir / ".repair_wave" / "state.json")
    wave_store = repair_wave.WaveStore(state_path, args.request_budget)
    for fname, file_errs in by_file.items():
        wave_store.register("type", fname, impact=len(file_errs))
    wave = wave_store.next_wave("type", max(1, args.wave_size))
    wave_files = [item["id"] for item in wave]
    LOG.info("类型波次：待处理 %d，本波取 %d", len(wave), len(wave_files))
    for fname in wave_files:
        file_errs = by_file[fname]
        processed += 1

        # 从 decomp 目录找同名 .c，解析函数名 + 地址
        c_path = decomp_dir / fname
        name, addr = parse_func_header(c_path)
        if not name:
            LOG.warning("无法解析函数名: %s", fname)
            continue

        # 从 Ghidra 找函数
        func = None
        if addr:
            try:
                a = program.getAddressFactory().getAddress(addr)
                func = fm.getFunctionAt(a)
            except Exception:
                func = None
        if func is None:
            func = next((f for f in fm.getFunctions(True) if f.getName() == name), None)
        if func is None:
            LOG.warning("未找到函数: %s", name)
            continue

        try:
            # 汇编/调用点从 Ghidra 导出，仅作语义辅助证据。
            _, asm, xrefs = export_evidence(program, func, decompiler, listing)
        except Exception as e:
            LOG.warning("%s: 证据导出失败 %s", name, e)
            continue

        # 伪代码必须用 build 目录里「已处理」的 .c（decompile_helper 已改写过
        # slice/struct/全局名），否则 LLM 基于 Ghidra 原始反编译生成的补丁 old
        # 文本与补丁应用目标不一致，导致大量 "replace target not found"。
        build_c_path = build_dir / fname
        if build_c_path.exists():
            c_code = build_c_path.read_text(encoding="utf-8", errors="replace")
        else:
            c_code = export_evidence(program, func, decompiler, listing)[0]

        tasks.append((fname, name, c_code, asm, xrefs, file_errs))

    # 第二阶段：批量 LLM 请求；Ghidra 和文件补丁仍在主线程串行。
    results = []
    workers = max(1, args.llm_workers)
    batch_size = max(1, args.batch_size)
    LOG.info("类型修复批量大小: %d，并发请求数: %d", batch_size, workers)

    def infer_batch(batch):
        prepared = []
        for task in batch:
            evidence = {
                "name": task[1], "file": task[0], "c_code": task[2],
                "asm": task[3], "xrefs": task[4], "errors": task[5],
            }
            digest = repair_wave.evidence_hash(evidence)
            key = wave_store.register("type", task[0], evidence,
                                      impact=len(task[5]))
            cached = wave_store.get_cached(digest)
            prepared.append((task, key, digest, cached))
        results = [(task, cached) for task, _key, _digest, cached in prepared
                   if cached is not None]
        uncached = [item for item in prepared if item[3] is None]
        if not uncached:
            return results
        if not wave_store.consume_request():
            LOG.warning("类型波次暂停：请求预算耗尽，剩余 %d 个文件保留在 backlog",
                        len(uncached))
            return results + [(task, None) for task, _key, _digest, _cached in uncached]
        items = [{
            "name": task[1], "file": task[0], "c_code": task[2],
            "asm": task[3], "xrefs": task[4], "errors": task[5],
        } for task, _key, _digest, _cached in uncached]
        patch_map = llm.infer_type_fixes_batch(items)
        if not patch_map and slow_llm is not None:
            patch_map = slow_llm.infer_type_fixes_batch(items)
        for task, key, digest, _cached in uncached:
            patches = patch_map.get(task[1])
            if patches is not None:
                wave_store.put_cache(digest, patches)
            results.append((task, patches))
        return results

    batches = [tasks[start:start + batch_size]
               for start in range(0, len(tasks), batch_size)]
    if workers == 1:
        for batch in batches:
            try:
                results.extend(infer_batch(batch))
            except Exception as e:
                LOG.warning("类型批量 LLM 调用失败: %s", e)
                results.extend((task, None) for task in batch)
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            future_map = {executor.submit(infer_batch, batch): batch
                          for batch in batches}
            for future in concurrent.futures.as_completed(future_map):
                batch = future_map[future]
                try:
                    results.extend(future.result())
                except Exception as e:
                    LOG.warning("类型批量 LLM 调用失败: %s", e)
                    results.extend((task, None) for task in batch)

    # 第三阶段：按补丁目标文件组事务化应用；每组独立编译验证和回滚。
    patch_groups = {}
    failed = 0
    cross_file_total = 0
    for task, patches in results:
        fname, name = task[0], task[1]
        if not patches:
            failed += 1
            LOG.warning("%s: LLM 无补丁", name)
            wave_store.set_status(wave_store.key("type", fname),
                                  "deferred", error="llm-no-patches")
            continue
        normalized, cross_files, path_errors = _normalize_patch_files(
            patches, build_dir, fname)
        if path_errors or not normalized:
            failed += 1
            LOG.warning("%s: 补丁目标非法 %s", name, path_errors)
            wave_store.set_status(wave_store.key("type", fname),
                                  "deferred", error="invalid-patch-target")
            continue
        cross_file_total += len(cross_files)
        key = tuple(sorted({patch["file"] for patch in normalized}))
        patch_groups.setdefault(key, []).append((task, normalized, cross_files))

    fixed = 0
    current_stats = dict(baseline) if baseline is not None else None
    for group_index, (files, items) in enumerate(patch_groups.items(), 1):
        group_backup = {}
        if args.verify:
            for filename in files:
                path = build_dir / filename
                if path.is_file():
                    group_backup[filename] = path.read_text(
                        encoding="utf-8", errors="replace")
        applied_total = 0
        apply_errors = []
        for task, patches, cross_files in items:
            applied, app_errs = apply_patch_list(str(build_dir), patches)
            applied_total += applied
            apply_errors.extend(app_errs)
            if cross_files:
                LOG.info("%s: 跨文件补丁 %s", task[1], ", ".join(cross_files))
        if apply_errors or applied_total == 0:
            for filename, content in group_backup.items():
                (build_dir / filename).write_text(content, encoding="utf-8")
            failed += len(items)
            for task, _patches, _cross in items:
                wave_store.set_status(wave_store.key("type", task[0]),
                                      "deferred", error="patch-application-failed")
            LOG.warning("类型补丁组 %d 应用失败，已回滚：%s",
                        group_index, apply_errors)
            continue
        if args.verify:
            after = _compile_error_stats(build_dir)
            accepted, reason, details = repair_metrics.acceptance_decision(
                current_stats, after)
            if not accepted:
                for filename, content in group_backup.items():
                    (build_dir / filename).write_text(content, encoding="utf-8")
                failed += len(items)
                for task, _patches, _cross in items:
                    wave_store.set_status(wave_store.key("type", task[0]),
                                          "deferred", error=reason)
                LOG.warning(
                    "类型补丁组 %d 验证失败（%s），已回滚：errors %d->%d "
                    "missing %d->%d compiled %d->%d",
                    group_index, reason, current_stats["errors"], after["errors"],
                    current_stats["missing_object_count"],
                    after["missing_object_count"],
                    current_stats["compiled_object_count"],
                    after["compiled_object_count"])
                continue
            current_stats = after
        fixed += len(items)
        for task, _patches, _cross in items:
            wave_store.set_status(wave_store.key("type", task[0]), "closed")
        LOG.info("类型补丁组 %d/%d 接受：%d 个函数，%d 个文件",
                 group_index, len(patch_groups), len(items), len(files))

    LOG.info("类型修复完成：修复 %d，失败/跳过 %d（共处理 %d），跨文件补丁 %d",
             fixed, failed, processed, cross_file_total)
    if current_stats is not None:
        LOG.info("类型修复最终指标：errors=%d missing_objects=%d compiled=%d",
                 current_stats["errors"], current_stats["missing_object_count"],
                 current_stats["compiled_object_count"])
    if fixed and failed:
        status = "partially-rolled-back"
    elif fixed:
        status = "kept"
    elif failed:
        status = "rolled-back"
    else:
        status = "no-changes"
    wave_summary = wave_store.summary()
    if wave_summary["budget_exhausted"] and wave_summary["pending"]:
        wave_status = "budget-paused"
    elif wave_summary["pending"]:
        wave_status = "wave-complete"
    else:
        wave_status = "complete"
    report = {
        "status": status,
        "wave_status": wave_status,
        "wave_size": max(1, args.wave_size),
        "fixed": fixed,
        "failed": failed,
        "processed": processed,
        "cross_file_patches": cross_file_total,
        "final_metrics": current_stats,
        "pending": wave_summary["pending"],
        "requests_used": wave_summary["requests_used"],
        "request_budget": wave_summary["request_budget"],
        "budget_exhausted": wave_summary["budget_exhausted"],
    }
    wave_store.add_history({"stage": "type", "report": report})
    if args.report:
        report_path = Path(args.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2)
                               + "\n", encoding="utf-8")

    decompiler.closeProgram()
    decompiler.dispose()
    primary.close()
    project.close()
    return 1 if status in {"partially-rolled-back", "rolled-back"} else 0


if __name__ == "__main__":
    sys.exit(main())
