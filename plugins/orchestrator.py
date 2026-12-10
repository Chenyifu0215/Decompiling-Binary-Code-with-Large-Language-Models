#!/usr/bin/env python3
"""orchestrator.py - Closed-loop *static* repair: iterate until gcc compiles.

Convergence criterion is compile success only (no runtime oracle). The loop:

    prepare (regenerate a clean build via decompile_helper.py)
      -> apply persistent patch list
      -> compile
      -> if OK: done
      -> else: proposer (fallback rules or LLM) emits new patches
      -> append + persist, repeat

Patch state lives in a JSON file. Prepared builds replay it from a clean base
each iteration; `--no-prepare` applies each patch once to the current tree.

Usage:
    python orchestrator.py <binary> <decomp_dir> [options]

Examples:
    python orchestrator.py test_complex.o ./test_out/test_complex_decomp
    python orchestrator.py test_complex.o ./test_out_fixed --proposer llm
    python orchestrator.py test_complex.o ./test_out_fixed --no-prepare --build-dir demo_broken
"""

import argparse
import concurrent.futures
import hashlib
import json
import logging
import platform
import re
import shlex
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from patch import apply_patch_list, load_patches, save_patches

SCRIPT_DIR = Path(__file__).resolve().parent
from llm import make_proposer
import repair_metrics
import repair_wave

LOG = logging.getLogger("orchestrator")

_ERROR_RE = re.compile(
    r"^(.+?):(\d+)(?::(\d+))?:\s*(fatal error|error|warning):\s*(.*)$"
)

# 链接错误：/usr/bin/ld: foo.c:(.text+0xd): undefined reference to `bar'
_UNDEF_RE = re.compile(r"undefined reference to [`']([^`']+)[`']")
_UNDEF_FILE_RE = re.compile(r"([A-Za-z0-9_.\-]+\.(?:c|h)):\(")
_MULTIDEF_RE = re.compile(r"multiple definition of [`']([^`']+)[`']")


def to_wsl(path):
    p = str(Path(path).resolve())
    if platform.system() != "Windows":
        return p
    if len(p) >= 2 and p[1] == ":":
        return "/mnt/" + p[0].lower() + p[2:].replace("\\", "/")
    return p.replace("\\", "/")


def compile_build(build_dir, make_cmd=None):
    """Run make in build_dir; return (ok, errors). Streams output in real time."""
    if make_cmd is None:
        make_cmd = (
            ["wsl", "make", "-C", to_wsl(build_dir), "-k", "-j"]
            if platform.system() == "Windows"
            else ["make", "-C", str(build_dir), "-k", "-j"]
        )
    proc = subprocess.Popen(
        make_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    chunks = []
    for line in proc.stdout:
        chunks.append(line)
        sys.stderr.write(line)
        sys.stderr.flush()
    proc.wait()
    output = "".join(chunks)
    return proc.returncode == 0, parse_errors(output)


def compile_build_metrics(build_dir, make_cmd=None):
    """Compile and return error/object metrics used by repair acceptance."""
    ok, errors = compile_build(build_dir, make_cmd)
    static_errors = static_compile_errors(errors)
    stats = {
        "errors": len(static_errors),
        "error_signatures": [repair_metrics.error_signature(error)
                             for error in static_errors],
    }
    stats.update(repair_metrics.object_stats(build_dir))
    return ok, errors, stats


def parse_errors(output):
    errors = []
    for line in output.splitlines():
        m = _ERROR_RE.match(line.strip())
        if m:
            errors.append(
                {
                    "file": m.group(1),
                    "line": int(m.group(2)),
                    "col": int(m.group(3) or 0),
                    "kind": "error" if m.group(4) == "fatal error" else m.group(4),
                    "message": m.group(5),
                }
            )
            continue
        u = _UNDEF_RE.search(line)
        if u:
            fm = _UNDEF_FILE_RE.search(line)
            errors.append(
                {
                    "file": fm.group(1) if fm else "",
                    "line": 0,
                    "col": 0,
                    "kind": "error",
                    "message": "undefined reference to '%s'" % u.group(1),
                }
            )
            continue
        multiple = _MULTIDEF_RE.search(line)
        if multiple:
            fm = _UNDEF_FILE_RE.search(line)
            errors.append(
                {
                    "file": fm.group(1) if fm else "",
                    "line": 0,
                    "col": 0,
                    "kind": "error",
                    "message": "multiple definition of '%s'" % multiple.group(1),
                }
            )
    return errors


def static_compile_errors(errors):
    """Return only real C compiler errors; linker symbols are handled later."""
    return [error for error in errors
            if error.get("kind") == "error"
            and str(error.get("file", "")).endswith(".c")
            and int(error.get("line", 0) or 0) > 0]


def _needs_abi_evidence(errors):
    try:
        import abi_evidence
        return abi_evidence.needs_abi_evidence(errors)
    except Exception:
        return False


def prepare_build(binary, decomp_dir, build_dir, map_path=None):
    """Regenerate a clean build dir via decompile_helper.py `all`."""
    cmd = [
        sys.executable, str(SCRIPT_DIR / "decompile_helper.py"), "all",
        binary, decomp_dir, "-o", build_dir,
    ]
    if map_path:
        cmd += ["--map", map_path]
    # 不捕获输出，让 decompile_helper 的日志实时透传到上层（GUI）
    proc = subprocess.run(cmd)
    if proc.returncode != 0:
        raise RuntimeError("decompile_helper failed (exit %d)" % proc.returncode)
    return build_dir


def _snapshot_build(build_dir, snapshot_dir, extra_files=()):
    build_dir = Path(build_dir)
    snapshot_dir = Path(snapshot_dir)
    snapshot_dir.mkdir(parents=True, exist_ok=True)
    paths = [path for path in build_dir.iterdir()
             if path.is_file() and (
                 path.suffix in (".c", ".h")
                 or path.name in ("Makefile", "build.ps1", "patches.json"))]
    paths.extend(Path(path) for path in extra_files if Path(path).is_file())
    names = []
    for path in sorted(set(paths)):
        shutil.copy2(path, snapshot_dir / path.name)
        names.append(path.name)
    return names


def _restore_build(build_dir, snapshot_dir, names):
    build_dir = Path(build_dir)
    snapshot_dir = Path(snapshot_dir)
    for name in names:
        source = snapshot_dir / name
        target = build_dir / name
        if source.is_file():
            shutil.copy2(source, target)
            target.touch()


def _error_fingerprint(errors):
    return tuple(sorted((str(error.get("file", "")),
                         int(error.get("line", 0) or 0),
                         str(error.get("message", ""))) for error in errors))


def _abi_group_key(group_evidence):
    info = group_evidence.get("request_group") or {}
    error = ((group_evidence.get("errors") or [{}])[0].get("error") or {})
    return (str(info.get("symbol", "")), str(info.get("id", "")),
            tuple(group_evidence.get("required_call_site_files") or []),
            str(error.get("file", "")), str(error.get("message", "")))


def _patch_fingerprint(patches):
    payload = json.dumps(patches, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _write_report(path, report):
    if path:
        Path(path).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                              encoding="utf-8")


def run_repair_loop(build_dir, patch_file, proposer, max_iter=10,
                    stagnation_rounds=2, no_prepare=False, prepare_fn=None,
                    make_cmd=None, report_path=None, abi_evidence_fn=None,
                    abi_workers=4, abi_batch_size=6, request_budget=None,
                    state_file=None, wave_size=40):
    build_dir = Path(build_dir)
    patch_file = Path(patch_file)
    state_path = Path(state_file) if state_file else (
        build_dir / ".repair_wave" / "state.json")
    wave_store = repair_wave.WaveStore(state_path, request_budget)
    patches = load_patches(patch_file)
    report = {
        "stage": "static-compile-repair",
        "max_iter": int(max_iter),
        "stagnation_rounds": int(stagnation_rounds),
        "request_budget": request_budget,
        "initial_patches": len(patches),
        "rounds": [],
    }

    if not no_prepare:
        if prepare_fn is None:
            raise RuntimeError("prepare_fn is required when no_prepare is false")
        prepare_fn()
        if patches:
            applied, app_errs = apply_patch_list(build_dir, patches)
            if app_errs:
                LOG.warning("initial patch application issues: %s", app_errs)
    elif patches:
        # Apply the existing history once to a tree that will not be regenerated.
        applied, app_errs = apply_patch_list(build_dir, patches)
        if app_errs:
            LOG.warning("initial patch application issues: %s", app_errs)

    ok, errors, initial_metrics = compile_build_metrics(build_dir, make_cmd)
    all_errors = [error for error in errors if error.get("kind") == "error"]
    errs = static_compile_errors(all_errors)
    link_errors = [error for error in all_errors
                   if "undefined reference" in str(error.get("message", ""))]
    report["initial_errors"] = len(errs)
    report["initial_metrics"] = initial_metrics
    if ok or (not errs and link_errors):
        report["status"] = "already-clean"
        report["best_errors"] = len(errs)
        _write_report(report_path, report)
        return 0, report
    if not errs:
        report["status"] = "no-parseable-c-errors"
        _write_report(report_path, report)
        return 1, report

    best_errors = len(errs)
    best_metrics = dict(initial_metrics)
    non_improving = 0
    seen_patches = set()
    seen_error_fingerprints = {_error_fingerprint(errs)}
    stop_reason = "max-iter"

    for iteration in range(max_iter):
        LOG.info("=== iteration %d ===", iteration)
        for error in errs:
            LOG.info("  error: %(file)s:%(line)s: %(message)s", error)
        repair_mode = "local"
        abi_validation_errors = []
        abi_group_reports = []
        wave_ids = set()
        proposer_errors = []
        if (abi_evidence_fn is not None
                and hasattr(proposer, "propose_abi_repairs")
                and _needs_abi_evidence(errs)):
            import abi_evidence
            abi_errors = abi_evidence.select_abi_errors(errs)
            LOG.info("ABI evidence: %d/%d errors selected",
                     len(abi_errors), len(errs))
            evidence = abi_evidence_fn(abi_errors)
            new = []
            seen_group_patches = set()
            group_map = {}
            for group_evidence in abi_evidence.iter_abi_request_groups(evidence):
                info = dict(group_evidence.get("request_group") or {})
                candidate_id = "%s/%s" % (info.get("symbol", ""),
                                          info.get("id", ""))
                digest = repair_wave.evidence_hash(group_evidence)
                wave_store.register("abi", candidate_id, group_evidence,
                                    impact=1)
                group_map[candidate_id] = (digest, group_evidence)
            wave = wave_store.next_wave("abi", max(1, int(wave_size)))
            wave_ids = {item["id"] for item in wave}
            pending_groups = [group_map[item["id"]][1] for item in wave
                              if item["id"] in group_map]

            pending_batches = []
            batch_size = max(1, int(abi_batch_size))
            for start in range(0, len(pending_groups), batch_size):
                chunk = pending_groups[start:start + batch_size]
                pending_batches.append((
                    abi_evidence.make_abi_request_batch(evidence, chunk, batch_size),
                    chunk,
                ))

            def propose_batch(item):
                batch_evidence, groups = item
                batch_digest = repair_wave.evidence_hash(batch_evidence)
                cached = wave_store.get_cached(batch_digest)
                if cached is not None:
                    return groups, cached.get("patches", []), cached.get("reports", []), []
                proposed = []
                reports = []
                batch_errors = []
                try:
                    for _attempt in range(2):
                        if not wave_store.consume_request():
                            reports = [{
                                "symbol": (group.get("request_group") or {}).get(
                                    "symbol", ""),
                                "group": (group.get("request_group") or {}).get(
                                    "id", ""),
                                "files": list(group.get(
                                    "required_call_site_files") or []),
                                "proposed_patches": 0,
                                "validation_errors": [],
                                "status": "budget-skip",
                            } for group in groups]
                            return groups, [], reports, []
                        proposed = proposer.propose_abi_repairs(batch_evidence)
                        reports = []
                        batch_errors = []
                        accepted_files = {"function_prototypes.h"}
                        for group_evidence in groups:
                            info = dict(group_evidence.get("request_group") or {})
                            definition = str((group_evidence.get("errors") or [{}])[0]
                                             .get("error", {}).get("file", ""))
                            group_files = set(group_evidence.get(
                                "required_call_site_files") or [])
                            if definition:
                                group_files.add(definition)
                            touched = any(
                                isinstance(patch, dict)
                                and str(patch.get("file", "")) in group_files
                                and str(patch.get("file", "")) != "function_prototypes.h"
                                for patch in proposed)
                            group_patches = [
                                patch for patch in proposed
                                if isinstance(patch, dict)
                                and (str(patch.get("file", "")) in group_files
                                     or str(patch.get("file", "")) == "function_prototypes.h")
                            ]
                            validation = (abi_evidence.validate_abi_patches(
                                group_patches, group_evidence) if touched else [])
                            status = ("closed" if touched and not validation
                                      else "deferred" if touched else "no-patches")
                            reports.append({
                                "symbol": info.get("symbol", ""),
                                "group": info.get("id", ""),
                                "files": sorted(group_files),
                                "proposed_patches": len(group_patches) if touched else 0,
                                "validation_errors": validation,
                                "status": status,
                            })
                            if validation:
                                batch_errors.extend(
                                    "%s/%s: %s" % (info.get("symbol", ""),
                                                   info.get("id", ""), message)
                                    for message in validation)
                            elif status == "closed":
                                accepted_files.update(group_files)
                        if not batch_errors:
                            break
                        batch_evidence["validation_errors"] = batch_errors
                except Exception as exc:
                    batch_errors = ["proposer-error: %s" % exc]
                    proposer_errors.append(str(exc))
                if batch_errors:
                    return groups, [], reports, batch_errors
                accepted = [
                    patch for patch in proposed
                    if isinstance(patch, dict)
                    and str(patch.get("file", "")) in accepted_files
                ]
                wave_store.put_cache(batch_digest, {
                    "patches": accepted, "reports": reports,
                })
                return groups, accepted, reports, []

            if abi_workers > 1 and len(pending_batches) > 1:
                with concurrent.futures.ThreadPoolExecutor(
                        max_workers=min(abi_workers, len(pending_batches))) as executor:
                    futures = [executor.submit(propose_batch, item)
                               for item in pending_batches]
                    batch_results = [future.result() for future in futures]
            else:
                batch_results = [propose_batch(item) for item in pending_batches]

            for groups, batch_patches, reports, batch_errors in batch_results:
                abi_group_reports.extend(reports)
                if batch_errors:
                    abi_validation_errors.extend(batch_errors)
                    continue
                for patch in batch_patches:
                    fingerprint = json.dumps(
                        patch, ensure_ascii=False, sort_keys=True)
                    if fingerprint not in seen_group_patches:
                        seen_group_patches.add(fingerprint)
                        new.append(patch)
            non_abi_errors = [error for error in errs
                              if not abi_evidence.is_abi_error(error)]
            if non_abi_errors:
                try:
                    local_new = proposer.propose(non_abi_errors, build_dir)
                    for patch in local_new:
                        fingerprint = json.dumps(
                            patch, ensure_ascii=False, sort_keys=True)
                        if fingerprint not in seen_group_patches:
                            seen_group_patches.add(fingerprint)
                            new.append(patch)
                except Exception as exc:
                    proposer_errors.append(str(exc))
            repair_mode = "abi-evidence"
        else:
            try:
                new = proposer.propose(errs, build_dir)
            except Exception as exc:
                new = []
                proposer_errors.append(str(exc))
        if abi_validation_errors and not new:
            reason = "proposer-error" if proposer_errors else "incomplete-abi-patch"
            report["rounds"].append({
                "round": iteration + 1,
                "repair_mode": repair_mode,
                "status": "rejected",
                "reason": reason,
                "validation_errors": abi_validation_errors,
                "abi_groups": abi_group_reports,
                "proposer_errors": proposer_errors,
                "proposed_patches": 0,
            })
            stop_reason = reason
            break
        if abi_validation_errors:
            deferred_groups = sum(
                report["status"] == "deferred" for report in abi_group_reports)
            LOG.warning("ABI 分组未闭合 %d 个，先应用已闭合 %d 个补丁",
                        deferred_groups, len(new))
        if not new:
            for group_report in abi_group_reports:
                candidate_id = "%s/%s" % (group_report.get("symbol", ""),
                                          group_report.get("group", ""))
                if (candidate_id in wave_ids
                        and group_report.get("status") in {"deferred", "no-patches"}):
                    wave_store.set_status(wave_store.key("abi", candidate_id),
                                          "deferred",
                                          error="abi-group-no-patches")
            wave_summary = wave_store.summary()
            if wave_summary["budget_exhausted"] and wave_summary["pending"]:
                stop_reason = "budget-paused"
            else:
                stop_reason = "proposer-error" if proposer_errors else "no-patches"
            report["rounds"].append({
                "round": iteration + 1,
                "repair_mode": repair_mode,
                "status": "rejected",
                "reason": stop_reason,
                "proposer_errors": proposer_errors,
                "abi_groups": abi_group_reports,
                "proposed_patches": 0,
            })
            break
        patch_hash = _patch_fingerprint(new)
        if patch_hash in seen_patches:
            stop_reason = "repeated-patch"
            break
        seen_patches.add(patch_hash)
        LOG.info("proposer suggested %d patch(es).", len(new))

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        snapshot_dir = build_dir / ".orchestrator_txn" / stamp
        names = _snapshot_build(build_dir, snapshot_dir, extra_files=(patch_file,))
        applied, app_errs = apply_patch_list(build_dir, new)
        skipped_patches = []
        if app_errs or applied == 0:
            _restore_build(build_dir, snapshot_dir, names)
            successful = []
            skipped_patches = []
            for patch in new:
                patch_applied, patch_errors = apply_patch_list(build_dir, [patch])
                if patch_applied and not patch_errors:
                    successful.append(patch)
                else:
                    skipped_patches.append({"patch": patch, "errors": patch_errors})
            if not successful:
                stop_reason = "patch-application-error"
                report["rounds"].append({
                    "round": iteration + 1,
                    "status": "rolled-back",
                    "reason": stop_reason,
                    "proposed_patches": len(new),
                    "applied_patches": 0,
                    "patch_errors": app_errs,
                })
                break
            new = successful
            applied = len(new)
            app_errs = []
            patch_hash = _patch_fingerprint(new)
            LOG.warning("跳过 %d 个无法应用的补丁，继续应用 %d 个有效补丁",
                        len(skipped_patches), len(new))

        candidate_patches = patches + new
        save_patches(patch_file, candidate_patches)
        candidate_ok, candidate_errors, candidate_metrics = \
            compile_build_metrics(build_dir, make_cmd)
        candidate_all = [error for error in candidate_errors
                         if error.get("kind") == "error"]
        candidate_errs = static_compile_errors(candidate_all)
        candidate_link_errors = [error for error in candidate_all
                                 if "undefined reference" in str(error.get("message", ""))]
        candidate_fingerprint = _error_fingerprint(candidate_errs)
        round_entry = {
            "round": iteration + 1,
            "repair_mode": repair_mode,
            "before_errors": len(errs),
            "proposed_patches": len(new),
            "patches": new,
            "applied_patches": applied,
            "after_errors": len(candidate_errs),
            "patch_sha256": patch_hash,
            "abi_groups": abi_group_reports,
            "skipped_patches": skipped_patches,
            "metrics": candidate_metrics,
        }
        report["rounds"].append(round_entry)

        if candidate_ok or (not candidate_errs and candidate_link_errors):
            patches = candidate_patches
            report["status"] = "clean"
            report["best_errors"] = 0
            round_entry["status"] = "accepted"
            for group_report in abi_group_reports:
                candidate_id = "%s/%s" % (group_report.get("symbol", ""),
                                          group_report.get("group", ""))
                if candidate_id not in wave_ids:
                    continue
                if group_report.get("status") == "closed":
                    wave_store.set_status(wave_store.key("abi", candidate_id),
                                          "closed")
                elif group_report.get("status") in {"deferred", "no-patches"}:
                    wave_store.set_status(wave_store.key("abi", candidate_id),
                                          "deferred",
                                          error="abi-group-not-closed")
            _write_report(report_path, report)
            return 0, report

        accepted, acceptance_reason, acceptance_details = \
            repair_metrics.acceptance_decision(best_metrics, candidate_metrics)
        round_entry["acceptance"] = {
            "accepted": accepted,
            "reason": acceptance_reason,
            "details": acceptance_details,
        }
        if accepted:
            patches = candidate_patches
            errs = candidate_errs
            best_errors = len(errs)
            best_metrics = dict(candidate_metrics)
            non_improving = 0
            seen_error_fingerprints.add(candidate_fingerprint)
            round_entry["status"] = "accepted"
            for group_report in abi_group_reports:
                candidate_id = "%s/%s" % (group_report.get("symbol", ""),
                                          group_report.get("group", ""))
                if candidate_id not in wave_ids:
                    continue
                if group_report.get("status") == "closed":
                    wave_store.set_status(wave_store.key("abi", candidate_id),
                                          "closed")
                elif group_report.get("status") in {"deferred", "no-patches"}:
                    wave_store.set_status(wave_store.key("abi", candidate_id),
                                          "deferred",
                                          error="abi-group-not-closed")
            continue

        _restore_build(build_dir, snapshot_dir, names)
        for group_report in abi_group_reports:
            candidate_id = "%s/%s" % (group_report.get("symbol", ""),
                                      group_report.get("group", ""))
            if candidate_id in wave_ids and group_report.get("status") != "budget-skip":
                wave_store.set_status(wave_store.key("abi", candidate_id),
                                      "deferred", error="abi-round-rolled-back")
        round_entry["status"] = "rolled-back"
        non_improving += 1
        if candidate_fingerprint in seen_error_fingerprints:
            stop_reason = "repeated-error-state"
            break
        if non_improving >= stagnation_rounds:
            stop_reason = "stagnation"
            break

    report["status"] = stop_reason
    report["best_errors"] = best_errors
    report["best_metrics"] = best_metrics
    wave_summary = wave_store.summary()
    report["requests_used"] = wave_summary["requests_used"]
    report["wave"] = wave_summary
    report["accepted_patches"] = len(patches)
    _write_report(report_path, report)
    LOG.error("stopped: %s (best C errors: %d).", stop_reason, best_errors)
    return 1, report


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("binary")
    ap.add_argument("decomp_dir", help="directory of Ghidra .c output")
    ap.add_argument("-o", "--build-dir", default=None,
                    help="build dir (default: ./static_build)")
    ap.add_argument("--patches", default=None,
                    help="patch state file (default: <build-dir>/patches.json)")
    ap.add_argument("--proposer", choices=["fallback", "llm"], default="fallback")
    ap.add_argument("--rules-file", default=None,
                    help="custom fallback rules (JSON list)")
    ap.add_argument("--model", default=None,
                    help="LLM model id (default: $LLM_MODEL or deepseek-v4-pro)")
    ap.add_argument("--base-url", default=None,
                    help="API base URL (default: $LLM_BASE_URL or DeepSeek)")
    ap.add_argument("--api-key", default=None,
                    help="API key (default: $LLM_API_KEY)")
    ap.add_argument("--max-iter", type=int, default=10)
    ap.add_argument("--abi-workers", type=int, default=4,
                    help="concurrent ABI call-site group requests")
    ap.add_argument("--abi-batch-size", type=int, default=6,
                    help="maximum ABI groups per LLM request")
    ap.add_argument("--request-budget", type=int, default=None,
                    help="shared soft LLM request budget; None means unlimited")
    ap.add_argument("--state-file", default=None,
                    help="persistent wave backlog/cache JSON")
    ap.add_argument("--wave-size", type=int, default=40,
                    help="pending ABI root-cause groups to process per iteration")
    ap.add_argument("--stagnation-rounds", type=int, default=2,
                    help="stop after this many consecutive non-improving rounds")
    ap.add_argument("--report", default=None,
                    help="write a JSON repair report (default: <build-dir>/orchestrator_report.json)")
    ap.add_argument("--map", default=None,
                    help="GNU ld map file; filter out statically-linked libc code")
    ap.add_argument("--ghidra-dir", default=None)
    ap.add_argument("--project-dir", default=None)
    ap.add_argument("--project-name", default=None)
    ap.add_argument("--no-abi-evidence", action="store_true")
    ap.add_argument("--no-prepare", action="store_true",
                    help="skip decompile_helper; use existing build dir")
    ap.add_argument("--make-cmd", default=None,
                    help="override the make command (shell-style quotes allowed; include -C <dir> yourself)")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(message)s")

    build_dir = args.build_dir or "static_build"
    patch_file = args.patches or str(Path(build_dir) / "patches.json")
    make_cmd = shlex.split(args.make_cmd) if args.make_cmd else None

    proposer = make_proposer(
        args.proposer,
        rules_file=args.rules_file,
        base_url=args.base_url,
        api_key=args.api_key,
        model=args.model,
    )

    report_path = args.report or str(Path(build_dir) / "orchestrator_report.json")

    def prepare():
        return prepare_build(args.binary, args.decomp_dir, build_dir, args.map)

    def abi_evidence_fn(errors):
        import abi_evidence
        return abi_evidence.build_abi_evidence(
            args.binary, build_dir, errors, ghidra_dir=args.ghidra_dir,
            project_dir=args.project_dir, project_name=args.project_name)

    rc, _report = run_repair_loop(
        build_dir, patch_file, proposer, max_iter=args.max_iter,
        stagnation_rounds=args.stagnation_rounds,
        no_prepare=args.no_prepare, prepare_fn=prepare,
        make_cmd=make_cmd, report_path=report_path,
        abi_evidence_fn=None if args.no_abi_evidence else abi_evidence_fn,
        abi_workers=args.abi_workers,
        abi_batch_size=args.abi_batch_size,
        request_budget=args.request_budget,
        state_file=args.state_file,
        wave_size=args.wave_size)
    return rc


if __name__ == "__main__":
    sys.exit(main())
