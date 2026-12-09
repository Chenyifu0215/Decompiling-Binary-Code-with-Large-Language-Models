#!/usr/bin/env python3
"""Independent LLM repair for runtime semantic failures.

The stage consumes a strict differential report plus GDB crash evidence, asks
an LLM for narrowly scoped source patches, applies them transactionally,
rebuilds/relinks, and keeps a patch only when the strict corpus passes.
"""

import argparse
import json
import platform
import re
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import diff_harness
import fix_link_llm
import link_repair as lr
from llm import LLMProposer
from orchestrator import to_wsl
from patch import apply_patch_list


def _first_runtime_failure(report):
    failures = [case for case in report.get("cases", [])
                if case.get("status") == "FAIL"]
    for case in failures:
        rc = case.get("rc_rebuilt")
        if rc is not None and rc != 0:
            return case
    return failures[0] if failures else None


def _gdb_evidence(rebuilt, case, workdir, timeout=30):
    workdir = Path(workdir)
    stdin_path = workdir / "runtime_stdin.txt"
    stdin_path.write_text(str(case.get("stdin", "")), encoding="utf-8")
    binary = to_wsl(rebuilt) if platform.system() == "Windows" else str(rebuilt)
    stdin_file = to_wsl(stdin_path) if platform.system() == "Windows" else str(stdin_path)
    argv = " ".join(shlex.quote(str(arg)) for arg in case.get("argv", []))
    gdb_script = (
        "set pagination off\n"
        "run < %s\n"
        "bt 30\n"
        "x/20i $pc-24\n"
        "frame 1\n"
        "info registers rdi rsi rdx rcx\n"
        "x/24i $pc-40\n"
        "frame 0\n" % shlex.quote(stdin_file)
    )
    if platform.system() == "Windows":
        command = ["wsl", "-e", "bash", "-lc",
                   "cd %s && gdb -q -batch %s --args %s %s" % (
                       shlex.quote(to_wsl(workdir)),
                       " ".join("-ex %s" % shlex.quote(part)
                                for part in gdb_script.splitlines()),
                       shlex.quote(binary), argv)]
    else:
        command = ["gdb", "-q", "-batch"]
        for part in gdb_script.splitlines():
            command += ["-ex", part]
        command += ["--args", binary] + list(case.get("argv", []))
    proc = subprocess.run(command, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout)
    return proc.stdout or ""


def _crash_symbols(text):
    patterns = (r"\bFUN_[0-9a-fA-F]+\b", r"\bthunk_FUN_[0-9a-fA-F]+\b",
                r"\b_DT_INIT\b", r"\b_INIT_\d+\b", r"\bmain\b")
    found = []
    for pattern in patterns:
        for match in re.findall(pattern, text):
            if match not in found:
                found.append(match)
    return found


def _source_backed_symbols(text, build_dir):
    """Return any identifier in crash evidence that has a real source file."""
    build_dir = Path(build_dir)
    identifiers = re.findall(r"\b[A-Za-z_]\w*\b", text or "")
    return [name for name in dict.fromkeys(identifiers)
            if (build_dir / (name + ".c")).is_file()]


def _source_excerpt(path, symbols, context_lines=24):
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    selected = set(range(min(len(lines), 180)))
    tokens = list(symbols) + [
        "in_FS_OFFSET", "__stack_chk", "local_40", "free(", "malloc(",
        "extraout_RAX", "local_110", "local_118", "memcpy(", "memset(",
        "read(", "write(", "close(", "lseek(", "ioctl(",
        "getopt_long", "0x6e", "bVar19", "local_152", "number",
    ]
    for index, line in enumerate(lines):
        if any(token in line for token in tokens):
            selected.update(range(max(0, index - context_lines),
                                  min(len(lines), index + context_lines + 1)))
    ordered = sorted(selected)
    if not ordered:
        return []
    excerpts = []
    start = previous = ordered[0]
    for index in ordered[1:]:
        if index != previous + 1:
            excerpts.append({"start_line": start + 1,
                             "text": "\n".join(lines[start:previous + 1])})
            start = index
        previous = index
    excerpts.append({"start_line": start + 1,
                     "text": "\n".join(lines[start:previous + 1])})
    return excerpts


def build_evidence(report, case, gdb_output, build_dir, context_lines=24):
    symbols = list(dict.fromkeys(
        _crash_symbols(gdb_output)
        + _source_backed_symbols(gdb_output, build_dir)))
    if not symbols:
        for report_path in sorted(Path(build_dir).glob("strict_link*.json")):
            try:
                link_report = json.loads(report_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            entry = link_report.get("entry_main")
            if entry:
                symbols = [str(entry)]
                break
    sources = []
    for symbol in symbols:
        path = Path(build_dir) / (symbol + ".c")
        if not path.is_file():
            continue
        sources.append({
            "symbol": symbol,
            "file": path.name,
            "excerpts": _source_excerpt(path, symbols, context_lines),
        })
    prototypes = []
    prototype_symbols = set(symbols)
    for source in sources:
        for excerpt in source.get("excerpts", []):
            prototype_symbols.update(re.findall(
                r"\bFUN_[0-9a-fA-F]+\b", excerpt.get("text", "")))
    prototype_path = Path(build_dir) / "function_prototypes.h"
    if prototype_path.is_file():
        for line in prototype_path.read_text(
                encoding="utf-8", errors="replace").splitlines():
            if any(symbol in line for symbol in prototype_symbols):
                prototypes.append(line.strip())
    return {
        "failing_case": case,
        "crash": {"gdb": gdb_output, "symbols": symbols},
        "existing_prototypes": prototypes,
        "sources": sources,
    }


def validate_actions(actions, evidence, build_dir):
    symbols = set(evidence.get("crash", {}).get("symbols", []))
    files = {item.get("file") for item in evidence.get("sources", [])}
    valid = []
    errors = []
    for index, action in enumerate(actions):
        if not isinstance(action, dict):
            errors.append("action %d is not an object" % index)
            continue
        symbol = str(action.get("symbol", ""))
        kind = str(action.get("kind", ""))
        if symbol not in symbols:
            errors.append("unknown crash symbol: %s" % symbol)
            continue
        if kind == "unresolved":
            valid.append(action)
            continue
        if kind != "source_patch":
            errors.append("%s: only source_patch is allowed" % symbol)
            continue
        patches = action.get("patches")
        if not isinstance(patches, list) or not patches:
            errors.append("%s: empty source_patch" % symbol)
            continue
        okay = True
        for patch in patches:
            if not isinstance(patch, dict) or patch.get("op") not in ("replace", "regex"):
                okay = False
                break
            rel = Path(str(patch.get("file", "")))
            if not patch.get("file") or ".." in rel.parts or rel.name not in files:
                okay = False
                break
            path = Path(build_dir) / rel
            if not path.is_file():
                okay = False
                break
            text = path.read_text(encoding="utf-8", errors="replace")
            if patch["op"] == "replace":
                old = str(patch.get("old", ""))
                new = str(patch.get("new", ""))
                if not old or old not in text:
                    okay = False
                    break
                if re.fullmatch(r"\s*return\s+(?:0|NULL)\s*;\s*", new):
                    okay = False
                    break
                if re.search(
                        r"(?m)^\s*(?:extern\s+)?[A-Za-z_][\w\s\*]*"
                        r"\bFUN_[0-9a-fA-F]+\s*\([^;{}]*\)\s*;", new):
                    okay = False
                    break
            else:
                try:
                    if re.search(str(patch.get("pattern", "")), text) is None:
                        okay = False
                        break
                except re.error:
                    okay = False
                    break
        if not okay:
            errors.append("%s: invalid source_patch" % symbol)
            continue
        valid.append(action)
    return valid, errors


def _write_report(path, report):
    if path:
        Path(path).write_text(json.dumps(report, indent=2) + "\n",
                              encoding="utf-8")


def repair_runtime_llm(original, rebuilt, binary, build_dir, corpus, out_dir,
                       report_path=None, model=None, base_url=None,
                       context_lines=24, dry_run=False, timeout=10.0,
                       decomp_dir=None, ghidra_dir=None, project_dir=None,
                       project_name=None, max_rounds=10):
    build_dir = Path(build_dir)
    out_dir = Path(out_dir)
    before = diff_harness.run_harness(
        original, rebuilt, corpus, out_dir / "before", timeout=timeout)
    before_summary = before["summary"]
    report = {
        "stage": "llm-runtime-repair",
        "model": model,
        "before": before_summary,
        "dry_run": bool(dry_run),
        "rounds": [],
    }
    case = _first_runtime_failure(before)
    if case is None:
        report["status"] = "no-runtime-failure"
        report["ok"] = before_summary["fail"] == 0
        _write_report(report_path, report)
        return report
    proposer = LLMProposer(model=model, base_url=base_url,
                           context_lines=context_lines)
    if not proposer._available():
        report["status"] = "skipped-no-api-key"
        _write_report(report_path, report)
        return report

    current = before
    current_case = case
    first_evidence = None
    first_actions = None
    first_valid = None
    first_errors = None
    for round_no in range(1, max_rounds + 1):
        if current_case.get("rc_rebuilt") == 0:
            gdb_output = (
                "No crash: the rebuilt process exited 0. This is a black-box "
                "output mismatch; use the failing case stdout/stderr and the "
                "decompiled source evidence.")
        else:
            gdb_output = _gdb_evidence(
                rebuilt, current_case, current_case["workdir"])
        evidence = build_evidence(current, current_case, gdb_output, build_dir,
                                  context_lines=context_lines)
        try:
            actions = proposer.propose_runtime_repairs(evidence)
        except Exception as exc:
            report["error"] = str(exc)
            report["failed_round"] = round_no
            if round_no == 1:
                report["status"] = "llm-error"
            else:
                fix_link_llm._restore_build(build_dir, backup_dir, names)
                report["status"] = "rolled-back-llm-error"
                journal["status"] = report["status"]
                journal["rounds"] = report["rounds"]
                (journal_dir / "runtime_llm_journal.json").write_text(
                    json.dumps(journal, indent=2) + "\n", encoding="utf-8")
            _write_report(report_path, report)
            return report
        valid, errors = validate_actions(actions, evidence, build_dir)
        round_entry = {
            "round": round_no,
            "case": current_case.get("name"),
            "evidence": evidence,
            "proposed_actions": actions,
            "validation_errors": errors,
            "valid_actions": valid,
        }
        report["rounds"].append(round_entry)
        if first_evidence is None:
            first_evidence = evidence
            first_actions = actions
            first_valid = valid
            first_errors = errors
            report["evidence"] = evidence
            report["proposed_actions"] = actions
            report["validation_errors"] = errors
            report["valid_actions"] = valid
        actionable = [action for action in valid if action["kind"] == "source_patch"]
        if not actionable:
            report["failed_round"] = round_no
            if round_no == 1:
                report["status"] = "no-actionable-actions"
            else:
                fix_link_llm._restore_build(build_dir, backup_dir, names)
                report["status"] = "rolled-back-no-actionable"
                journal["status"] = report["status"]
                journal["rounds"] = report["rounds"]
                (journal_dir / "runtime_llm_journal.json").write_text(
                    json.dumps(journal, indent=2) + "\n", encoding="utf-8")
            _write_report(report_path, report)
            return report
        if dry_run:
            report["status"] = "dry-run"
            _write_report(report_path, report)
            return report

        if round_no == 1:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            journal_dir = build_dir / ".runtime_llm_journal" / stamp
            backup_dir = journal_dir / "build_backup"
            names = fix_link_llm._backup_build(build_dir, backup_dir)
            journal = {"status": "prepared", "backup_files": names,
                       "backup_dir": str(backup_dir), "rounds": []}
            (journal_dir / "runtime_llm_journal.json").write_text(
                json.dumps(journal, indent=2) + "\n", encoding="utf-8")

        applied = 0
        patch_errors = []
        for action in actionable:
            count, failures = apply_patch_list(build_dir, action["patches"])
            applied += count
            patch_errors.extend(failures)
        round_entry["applied_patches"] = applied
        round_entry["patch_errors"] = patch_errors
        if patch_errors:
            fix_link_llm._restore_build(build_dir, backup_dir, names)
            report["status"] = "patch-error"
            report["failed_round"] = round_no
            journal["status"] = report["status"]
            journal["rounds"] = report["rounds"]
            (journal_dir / "runtime_llm_journal.json").write_text(
                json.dumps(journal, indent=2) + "\n", encoding="utf-8")
            _write_report(report_path, report)
            return report

        make_rc, make_output = lr.run_make(build_dir)
        compile_errors = fix_link_llm._compile_errors(make_output)
        round_entry["make_rc"] = make_rc
        round_entry["compile_errors"] = len(compile_errors)
        round_entry["make_output_tail"] = make_output[-4000:]
        if compile_errors:
            fix_link_llm._restore_build(build_dir, backup_dir, names)
            report["status"] = "rolled-back-build"
            report["failed_round"] = round_no
            journal["status"] = report["status"]
            journal["rounds"] = report["rounds"]
            (journal_dir / "runtime_llm_journal.json").write_text(
                json.dumps(journal, indent=2) + "\n", encoding="utf-8")
            _write_report(report_path, report)
            return report

        import link_stage
        link_report = link_stage.link_build(
            build_dir, out_exe=Path(rebuilt).name,
            report_path=journal_dir / ("strict_link_%d.json" % round_no),
            binary=binary, decomp_dir=decomp_dir, llm_link_repair=False)
        round_entry["link"] = link_report
        if not link_report.get("link_ok"):
            fix_link_llm._restore_build(build_dir, backup_dir, names)
            report["status"] = "rolled-back-link"
            report["failed_round"] = round_no
            journal["status"] = report["status"]
            journal["rounds"] = report["rounds"]
            (journal_dir / "runtime_llm_journal.json").write_text(
                json.dumps(journal, indent=2) + "\n", encoding="utf-8")
            _write_report(report_path, report)
            return report

        after = diff_harness.run_harness(
            original, rebuilt, corpus, out_dir / ("round_%02d" % round_no),
            timeout=timeout)
        round_entry["after"] = after["summary"]
        report["after"] = after["summary"]
        passed = after["summary"]["fail"] == 0 and after["summary"]["incomplete"] == 0
        if passed:
            report["status"] = "kept"
            report["ok"] = True
            journal["status"] = "kept"
            journal["before"] = before_summary
            journal["after"] = after["summary"]
            journal["rounds"] = report["rounds"]
            (journal_dir / "runtime_llm_journal.json").write_text(
                json.dumps(journal, indent=2) + "\n", encoding="utf-8")
            _write_report(report_path, report)
            return report
        current = after
        current_case = _first_runtime_failure(after)
        if current_case is None:
            break

    fix_link_llm._restore_build(build_dir, backup_dir, names)
    report["status"] = "rolled-back-diff"
    report["ok"] = False
    journal["status"] = report["status"]
    journal["before"] = before_summary
    journal["after"] = report.get("after")
    journal["rounds"] = report["rounds"]
    (journal_dir / "runtime_llm_journal.json").write_text(
        json.dumps(journal, indent=2) + "\n", encoding="utf-8")
    _write_report(report_path, report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", required=True)
    parser.add_argument("--rebuilt", required=True)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--build-dir", required=True)
    parser.add_argument("--corpus", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--report")
    parser.add_argument("--model")
    parser.add_argument("--base-url")
    parser.add_argument("--context-lines", type=int, default=24)
    parser.add_argument("--max-rounds", type=int, default=10)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--decomp-dir")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--ghidra-dir")
    parser.add_argument("--project-dir")
    parser.add_argument("--project-name")
    args = parser.parse_args(argv)
    report = repair_runtime_llm(
        args.original, args.rebuilt, args.binary, args.build_dir,
        args.corpus, args.out, report_path=args.report, model=args.model,
        base_url=args.base_url, context_lines=args.context_lines,
        dry_run=args.dry_run, timeout=args.timeout, max_rounds=args.max_rounds,
        decomp_dir=args.decomp_dir, ghidra_dir=args.ghidra_dir,
        project_dir=args.project_dir,
        project_name=args.project_name)
    print(json.dumps(report, indent=2))
    return 0 if report.get("ok") else 2


if __name__ == "__main__":
    sys.exit(main())
