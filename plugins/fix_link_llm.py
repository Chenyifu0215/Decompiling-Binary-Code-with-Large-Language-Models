#!/usr/bin/env python3
"""Independent LLM repair for link-time errors.

This stage never consumes C compiler errors.  It builds a structured evidence
package for unresolved linker symbols, asks the LLM for strictly validated
actions, applies them transactionally, and keeps a separate journal/report.
"""

import argparse
import json
import re
import shutil
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import decompile_helper as dh
import link_repair as lr
from llm import LLMProposer
from orchestrator import parse_errors
from patch import apply_patch_list

GENERATED_SOURCE = "link_llm_recovered.c"
ACTIONS_FILE = "link_llm_actions.json"
COMMON_LIBC = {
    "strncpy", "strcpy", "memcpy", "memmove", "memset", "strlen", "strcmp",
    "strncmp", "abort", "exit", "_exit", "printf", "fprintf", "snprintf",
    "vsnprintf", "qsort", "malloc", "calloc", "realloc", "free", "open",
    "close", "read", "write", "lseek", "mmap", "munmap",
}


def _undefined_counts(output):
    return Counter(re.findall(
        r"undefined reference to\s+[`'‘’\"]([^`'‘’\"]+)[`'‘’\"]", output))


def _compile_errors(output):
    return [
        error for error in parse_errors(output)
        if error.get("kind") == "error"
        and str(error.get("file", "")).endswith(".c")
        and int(error.get("line", 0) or 0) > 0
    ]


def _references(name, build_dir, decomp_dir, limit=12):
    pattern = re.compile(r"\b" + re.escape(name) + r"\b")
    found = []
    for root in (build_dir, decomp_dir):
        if not root:
            continue
        for path in sorted(Path(root).glob("*.c")):
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            for index, line in enumerate(lines, 1):
                if pattern.search(line):
                    found.append({"file": path.name, "line": index,
                                  "text": line.strip()})
                    if len(found) >= limit:
                        return found
    return found


def build_evidence(binary_path, build_dir, decomp_dir, symbols,
                   ghidra_dir=None, project_dir=None, project_name=None):
    binary = dh.parse_elf(Path(binary_path))
    if binary is None:
        raise RuntimeError("unsupported ELF or missing symbol table")
    provider, cleanup = lr.open_ghidra_size_provider(
        binary_path, ghidra_dir, project_dir, project_name)
    try:
        usage_text = lr._usage_text(build_dir, decomp_dir)
        function_map = lr._decomp_function_map(decomp_dir)
        existing = set(function_map.values())
        existing.update(binary.get("func_syms", set()))
        existing.update(binary.get("object_meta", {}).keys())
        existing.update(COMMON_LIBC)
        ghidra_symbols = getattr(provider, "symbol_map", {}) if provider else {}
        known_addresses = {lr.parse_address(name) for name in symbols}
        known_addresses.update(info.get("address") for info in ghidra_symbols.values())
        known_addresses = {value for value in known_addresses if value is not None}
        entries = []
        for name in sorted(symbols):
            info = {"name": name, "count": int(symbols[name])}
            meta = binary.get("object_meta", {}).get(name)
            if meta is not None:
                info["elf"] = {"kind": "object", "address": meta.get("address"),
                               "size": meta.get("size"),
                               "section_type": meta.get("section_type"),
                               "section_flags": meta.get("section_flags")}
            elif name in binary.get("func_syms", set()):
                info["elf"] = {"kind": "function"}
            elif name in binary.get("imported", set()):
                info["elf"] = {"kind": "imported"}
            ghidra_info = ghidra_symbols.get(name)
            if ghidra_info:
                info["ghidra"] = dict(ghidra_info)
                if provider is not None:
                    info["ghidra"]["data_length"] = provider(
                        ghidra_info.get("address"))
            entry, _reason = lr.recover_symbol(
                binary, name, usage_text, known_addresses,
                size_provider=provider)
            if entry is not None:
                info["recoverable"] = {
                    "size": entry["size"], "source": entry["source"],
                    "writable": entry["writable"],
                }
                if entry["raw"] is not None:
                    info["bytes_hex"] = entry["raw"].hex()
            info["references"] = _references(name, build_dir, decomp_dir)
            entries.append(info)
        return {
            "symbols": entries,
            "existing_symbols": sorted(existing),
            "existing_symbol_count": len(existing),
        }
    finally:
        if cleanup is not None:
            cleanup()


def _is_empty_stub(code):
    compact = re.sub(r"\s+", "", code)
    if compact in ("{}", "{return0;}", "{returnNULL;}"):
        return True
    return re.fullmatch(
        r"[A-Za-z_]\w*\s+[A-Za-z_]\w*\s*\([^)]*\)\s*"
        r"\{\s*return\s+(?:0|NULL)\s*;\s*\}", code) is not None


def validate_actions(actions, evidence):
    by_name = {item["name"]: item for item in evidence.get("symbols", [])}
    existing = set(evidence.get("existing_symbols", []))
    valid = []
    errors = []
    for index, action in enumerate(actions):
        if not isinstance(action, dict):
            errors.append("action %d is not an object" % index)
            continue
        symbol = str(action.get("symbol", ""))
        kind = str(action.get("kind", ""))
        if symbol not in by_name:
            errors.append("unknown symbol: %s" % symbol)
            continue
        if kind == "data":
            expected = by_name[symbol].get("bytes_hex")
            initializer = str(action.get("initializer_hex", "")).replace(
                " ", "").lower()
            ctype = str(action.get("ctype", "")).strip()
            if not expected:
                errors.append("%s: data action without ELF bytes" % symbol)
                continue
            if initializer != expected.lower():
                errors.append("%s: initializer does not match ELF bytes" % symbol)
                continue
            try:
                size = int(action.get("size", 0))
            except (TypeError, ValueError):
                size = 0
            if size != len(bytes.fromhex(expected)):
                errors.append("%s: data size mismatch" % symbol)
                continue
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_\s]*", ctype):
                errors.append("%s: invalid ctype" % symbol)
                continue
            valid.append(action)
        elif kind in ("intrinsic", "wrapper"):
            code = str(action.get("code", "")).strip()
            code = re.sub(r"^\s*static\s+inline\s+", "", code)
            code = re.sub(r"^\s*inline\s+", "", code)
            action = dict(action)
            action["code"] = code
            if not code or not re.search(
                    r"\b" + re.escape(symbol) + r"\s*\([^;{}]*\)\s*\{", code):
                errors.append("%s: missing external function definition" % symbol)
                continue
            if _is_empty_stub(code):
                errors.append("%s: empty stubs are forbidden" % symbol)
                continue
            valid.append(action)
        elif kind == "alias":
            target = str(action.get("target", ""))
            if target not in existing:
                errors.append("%s: alias target is not an existing symbol" % symbol)
                continue
            valid.append(action)
        elif kind == "source_patch":
            patches = action.get("patches")
            if not isinstance(patches, list) or not patches:
                errors.append("%s: empty source_patch" % symbol)
                continue
            okay = True
            for patch in patches:
                if not isinstance(patch, dict) or patch.get("op") not in ("replace", "regex"):
                    okay = False
                    break
                if not patch.get("file") or ".." in Path(str(patch.get("file"))).parts:
                    okay = False
                    break
            if not okay:
                errors.append("%s: invalid source_patch" % symbol)
                continue
            valid.append(action)
        elif kind == "unresolved":
            valid.append(action)
        else:
            errors.append("%s: unknown action kind %s" % (symbol, kind))
    return valid, errors


def render_generated_source(actions):
    lines = [
        "/* Auto-generated by plugins/fix_link_llm.py.",
        " * Link-time repairs are validated against ELF/Ghidra evidence. */",
        "#include <string.h>",
        "",
    ]
    for action in actions:
        kind = action["kind"]
        symbol = action["symbol"]
        if kind == "data":
            raw = bytes.fromhex(action["initializer_hex"])
            body = ", ".join("0x%02x" % byte for byte in raw)
            lines.append("%s %s[%d] = {%s};" % (
                action["ctype"], symbol, action["size"], body))
        elif kind in ("intrinsic", "wrapper"):
            lines.append(action["code"])
        elif kind == "alias":
            lines += [
                "__asm__(",
                "  \".globl %s\\n\"" % symbol,
                "  \".type %s, @function\\n\"" % symbol,
                "  \"%s:\\n\"" % symbol,
                "  \"  jmp %s\\n\"" % action["target"],
                "  \".size %s, .-%s\\n\"" % (symbol, symbol),
                ");",
            ]
        lines.append("")
    return "\n".join(lines) + "\n"


def _backup_build(build_dir, backup_dir):
    backup_dir.mkdir(parents=True, exist_ok=True)
    names = []
    for path in sorted(Path(build_dir).iterdir()):
        if not path.is_file():
            continue
        if (path.suffix not in (".c", ".h")
                and path.name not in ("Makefile", "build.ps1", ACTIONS_FILE)):
            continue
        shutil.copy2(path, backup_dir / path.name)
        names.append(path.name)
    return names


def _restore_build(build_dir, backup_dir, names):
    for name in names:
        source = backup_dir / name
        target = build_dir / name
        if source.is_file():
            shutil.copy2(source, target)
    for name in (GENERATED_SOURCE, ACTIONS_FILE):
        path = build_dir / name
        if name not in names:
            path.unlink(missing_ok=True)


def apply_actions(build_dir, actions):
    generated = [action for action in actions
                 if action["kind"] in ("data", "intrinsic", "wrapper", "alias")]
    if generated:
        actions_path = build_dir / ACTIONS_FILE
        existing = []
        if actions_path.is_file():
            try:
                existing = json.loads(actions_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                existing = []
        merged = {action["symbol"]: action for action in existing
                  if isinstance(action, dict) and action.get("symbol")}
        for action in generated:
            merged[action["symbol"]] = action
        combined = [merged[name] for name in sorted(merged)]
        actions_path.write_text(
            json.dumps(combined, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8")
        (build_dir / GENERATED_SOURCE).write_text(
            render_generated_source(combined), encoding="utf-8")
        lr.add_source_to_makefile(build_dir, GENERATED_SOURCE)
    for action in actions:
        if action["kind"] == "source_patch":
            apply_patch_list(build_dir, action["patches"])


def repair_link_llm(binary_path, build_dir, decomp_dir=None, model=None,
                    max_symbols=0, ghidra_dir=None, project_dir=None,
                    project_name=None, dry_run=False, report_path=None,
                    base_url=None):
    """Repair all unresolved symbols; ``max_symbols`` is deprecated/ignored."""
    build_dir = Path(build_dir)
    before_rc, before_output = lr.run_make(build_dir)
    before_compile_errors = _compile_errors(before_output)
    before_undefined = _undefined_counts(before_output)
    report = {
        "stage": "llm-link-repair",
        "model": model,
        "before_rc": before_rc,
        "before_compile_errors": len(before_compile_errors),
        "before_undefined": dict(before_undefined),
        "dry_run": bool(dry_run),
    }
    if before_compile_errors:
        report["status"] = "skipped-compile-errors"
        if report_path:
            Path(report_path).write_text(json.dumps(report, indent=2) + "\n",
                                         encoding="utf-8")
        return report
    if not before_undefined:
        report["status"] = "already-linked"
        report["ok"] = True
        if report_path:
            Path(report_path).write_text(json.dumps(report, indent=2) + "\n",
                                         encoding="utf-8")
        return report

    selected = Counter(dict(before_undefined))
    evidence = build_evidence(
        binary_path, build_dir, decomp_dir, selected,
        ghidra_dir, project_dir, project_name)
    proposer = LLMProposer(model=model, base_url=base_url)
    if not proposer._available():
        report["status"] = "skipped-no-api-key"
        if report_path:
            Path(report_path).write_text(json.dumps(report, indent=2) + "\n",
                                         encoding="utf-8")
        return report
    actions = []
    try:
        for attempt in range(2):
            actions = proposer.propose_link_repairs(evidence)
            valid, errors = validate_actions(actions, evidence)
            if not errors:
                break
            evidence["validation_errors"] = errors
    except Exception as exc:
        report["status"] = "llm-error"
        report["error"] = str(exc)
        if report_path:
            Path(report_path).write_text(json.dumps(report, indent=2) + "\n",
                                         encoding="utf-8")
        return report
    valid, errors = validate_actions(actions, evidence)
    report["proposed_actions"] = actions
    report["validation_errors"] = errors
    report["valid_actions"] = valid
    if dry_run:
        report["status"] = "dry-run"
        if report_path:
            Path(report_path).write_text(json.dumps(report, indent=2) + "\n",
                                         encoding="utf-8")
        return report
    actionable = [action for action in valid if action["kind"] != "unresolved"]
    if not actionable:
        report["status"] = "no-actionable-actions"
        if report_path:
            Path(report_path).write_text(json.dumps(report, indent=2) + "\n",
                                         encoding="utf-8")
        return report

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    journal_dir = build_dir / ".link_llm_journal" / stamp
    backup_dir = journal_dir / "build_backup"
    names = _backup_build(build_dir, backup_dir)
    journal = {"status": "prepared", "actions": actionable,
               "evidence": evidence, "build_backup": str(backup_dir),
               "backup_files": names}
    (journal_dir / "link_llm_journal.json").write_text(
        json.dumps(journal, indent=2) + "\n", encoding="utf-8")
    apply_actions(build_dir, actionable)
    after_rc, after_output = lr.run_make(build_dir)
    after_compile_errors = _compile_errors(after_output)
    after_undefined = _undefined_counts(after_output)
    before_symbols = set(before_undefined)
    after_symbols = set(after_undefined)
    improved = (not after_compile_errors
                and after_symbols < before_symbols)
    if not improved:
        _restore_build(build_dir, backup_dir, names)
        journal["status"] = "rolled_back"
    else:
        journal["status"] = "kept"
    (journal_dir / "link_llm_journal.json").write_text(
        json.dumps(journal, indent=2) + "\n", encoding="utf-8")
    report.update({
        "status": journal["status"],
        "ok": after_rc == 0 and not after_compile_errors,
        "after_rc": after_rc,
        "after_compile_errors": len(after_compile_errors),
        "after_undefined": dict(after_undefined),
        "journal": str(journal_dir / "link_llm_journal.json"),
    })
    if report_path:
        Path(report_path).write_text(json.dumps(report, indent=2) + "\n",
                                     encoding="utf-8")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("build_dir")
    parser.add_argument("--decomp-dir", default=None)
    parser.add_argument("--report", default=None)
    parser.add_argument("--model", default=None)
    parser.add_argument("--base-url", default=None)
    parser.add_argument("--max-symbols", type=int, default=0,
                        help="deprecated; accepted for compatibility and ignored")
    parser.add_argument("--ghidra-dir", default=None)
    parser.add_argument("--project-dir", default=None)
    parser.add_argument("--project-name", default=None)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    report = repair_link_llm(
        args.binary, args.build_dir, args.decomp_dir, args.model,
        args.max_symbols, args.ghidra_dir, args.project_dir,
        args.project_name, args.dry_run, args.report, args.base_url)
    print(json.dumps(report, indent=2))
    return 0 if report.get("ok") else 2


if __name__ == "__main__":
    sys.exit(main())
