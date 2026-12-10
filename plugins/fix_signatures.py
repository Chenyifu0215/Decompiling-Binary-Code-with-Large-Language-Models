#!/usr/bin/env python3
"""fix_signatures.py - Apply function signatures to a binary via PyGhidra.

This is the bridge between an LLM (or manual analysis) and Ghidra: the model
emits a list of {name/address: signature string} entries, and this script
parses + applies them through Ghidra's API, then re-decompiles.

Usage:
    python fix_signatures.py <binary> --signatures sigs.json -o <out_dir>
    python fix_signatures.py <binary> --signatures sigs.json --dump apply_op
"""

import argparse
import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import decompile_binary as db


def find_function(program, spec):
    fm = program.getFunctionManager()
    try:
        addr = program.getAddressFactory().getAddress(spec)
        func = fm.getFunctionAt(addr)
        if func is not None:
            return func
    except Exception:
        pass
    for func in fm.getFunctions(True):
        if func.getName() == spec:
            return func
    return None


def signature_with_attrs(spec):
    """Build a parser-ready signature string from a manual spec."""
    sig = spec["signature"].strip()
    if spec.get("variadic") and "..." not in sig:
        if not sig.endswith(")"):
            raise ValueError("signature must end with ')': %s" % sig)
        body = sig[:-1].rstrip()
        if body.endswith("("):
            sig = body + "...)"
        else:
            sig = body + ", ...)"
    return sig


def apply_signatures(program, specs):
    """Apply all signatures atomically; a failed batch leaves no changes."""
    from ghidra.app.util.parser import FunctionSignatureParser
    from ghidra.app.cmd.function import ApplyFunctionSignatureCmd
    from ghidra.program.model.symbol import SourceType

    parser = FunctionSignatureParser(program.getDataTypeManager(), None)
    prepared = []
    results = []
    for spec in specs:
        name = spec.get("name") or spec.get("address")
        sig = spec["signature"]
        func = find_function(program, name)
        if func is None:
            logging.error("Function not found: %s", name)
            results.append((name, False, "not found"))
            continue
        try:
            sig = signature_with_attrs(spec)
            parsed = parser.parse(None, sig)
            if parsed is None:
                raise RuntimeError("parser returned null")
            prepared.append((name, sig, func, parsed, spec))
        except Exception as exc:
            logging.error("Failed to parse %s: %s", name, exc)
            results.append((name, False, str(exc)))

    if len(prepared) != len(specs):
        return results

    tx = program.startTransaction("fix_signatures")
    try:
        for name, sig, func, parsed, spec in prepared:
            cmd = ApplyFunctionSignatureCmd(
                func.getEntryPoint(), parsed,
                SourceType.USER_DEFINED, False, True,
            )
            if not cmd.applyTo(program):
                raise RuntimeError("ApplyFunctionSignatureCmd returned False")
            if spec.get("no_return") and hasattr(func, "setNoReturn"):
                func.setNoReturn(True)
            convention = spec.get("calling_convention")
            if convention and convention != "unknown" and hasattr(func, "setCallingConvention"):
                try:
                    valid = set(str(x) for x in program.getCompilerSpec().getCallingConventionNames())
                except Exception:
                    valid = set()
                if convention in valid:
                    func.setCallingConvention(convention)
                else:
                    logging.warning("Ignoring unknown calling convention %s; available=%s",
                                    convention, sorted(valid))
            logging.info("Applied %s -> %s", name, sig)
            results.append((name, True, None))
    except Exception as exc:
        program.endTransaction(tx, False)
        logging.error("Signature batch failed; rolled back Ghidra transaction: %s", exc)
        return [(spec.get("name") or spec.get("address"), False, str(exc))
                for spec in specs]
    program.endTransaction(tx, True)
    return results


def collect_affected_details(program, changed_names, include_callers=True,
                             include_callees=False, transitive=True,
                             include_thunks=True):
    """Return changed functions plus the requested reference closure.

    ``callers`` follows every reference that resolves to a containing function,
    including direct calls, tail calls and function-pointer uses.  With
    ``transitive=True`` the reverse-reference walk continues through callers.
    ``related`` additionally includes direct callees and thunk counterparts.
    References stored outside a function are counted but cannot name a C file to
    regenerate, so they are reported as unresolved instead of being silently
    ignored.
    """
    fm = program.getFunctionManager()
    refmgr = program.getReferenceManager()
    affected = []
    seen = set()
    reasons = {}
    caller_queue = []
    unresolved = []

    def add(func, reason):
        if func is None:
            return False
        name = func.getName()
        reasons.setdefault(name, set()).add(reason)
        if name in seen:
            return False
        seen.add(name)
        affected.append(name)
        return True

    def add_caller_queue(func):
        if func is not None and func.getName() not in caller_queue:
            caller_queue.append(func.getName())

    changed_funcs = []
    for name in changed_names:
        func = find_function(program, name)
        if func is None:
            continue
        changed_funcs.append(func)
        add(func, "changed")
        if include_callers:
            add_caller_queue(func)

    thunks_by_target = {}
    if include_thunks:
        try:
            all_functions = list(fm.getFunctions(True))
        except Exception:
            all_functions = []
        for func in all_functions:
            try:
                if func.isThunk():
                    target = func.getThunkedFunc()
                    if target is not None:
                        key = str(target.getEntryPoint())
                        thunks_by_target.setdefault(key, []).append(func)
            except Exception:
                continue

    def add_thunks(func):
        if not include_thunks:
            return
        try:
            if func.isThunk():
                target = func.getThunkedFunc()
                if add(target, "thunk-target"):
                    if include_callers:
                        add_caller_queue(target)
        except Exception:
            pass
        for thunk in thunks_by_target.get(str(func.getEntryPoint()), []):
            if add(thunk, "thunk-alias") and include_callers:
                add_caller_queue(thunk)

    for func in changed_funcs:
        add_thunks(func)

    if include_callers:
        index = 0
        while index < len(caller_queue):
            name = caller_queue[index]
            index += 1
            func = find_function(program, name)
            if func is None:
                continue
            add_thunks(func)
            for ref in refmgr.getReferencesTo(func.getEntryPoint()):
                ref_type = ref.getReferenceType()
                caller = fm.getFunctionContaining(ref.getFromAddress())
                if caller is None:
                    unresolved.append({
                        "function": name,
                        "from": str(ref.getFromAddress()),
                        "type": str(ref_type),
                    })
                    continue
                reason = "reference:%s" % ref_type
                if add(caller, reason):
                    if transitive:
                        caller_queue.append(caller.getName())

    if include_callees:
        for func in changed_funcs:
            add_thunks(func)
            try:
                callees = func.getCalledFunctions()
            except Exception:
                callees = []
            for callee in callees or []:
                add(callee, "callee")

    return {
        "names": affected,
        "reasons": {name: sorted(values) for name, values in reasons.items()},
        "unresolved_references": unresolved,
        "transitive": bool(transitive),
        "include_callees": bool(include_callees),
        "include_thunks": bool(include_thunks),
    }


def collect_affected(program, changed_names, include_callers=True,
                     include_callees=False, transitive=True,
                     include_thunks=True):
    """Compatibility wrapper returning only the affected function names."""
    return collect_affected_details(
        program, changed_names, include_callers=include_callers,
        include_callees=include_callees, transitive=transitive,
        include_thunks=include_thunks,
    )["names"]


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    os.replace(temporary, path)


def function_state(func):
    """Capture the signature fields needed for a semantic inverse operation."""
    signature = func.getSignature()
    return {
        "name": func.getName(),
        "address": str(func.getEntryPoint()),
        "prototype": signature.getPrototypeString(),
        "calling_convention": func.getCallingConventionName(),
        "varargs": bool(func.hasVarArgs()),
        "no_return": bool(func.hasNoReturn()),
    }


def create_signature_journal(program, specs, journal_path, affected,
                             decomp_backup=None):
    """Persist old signatures before the first project mutation."""
    changes = []
    for spec in specs:
        name = spec.get("name") or spec.get("address")
        func = find_function(program, name)
        if func is None:
            continue
        changes.append({
            "requested_name": name,
            "before": function_state(func),
            "after": None,
        })
    journal = {
        "schema": 1,
        "tool": "fix_signatures",
        "status": "prepared",
        "created_at": _now_iso(),
        "signatures": specs,
        "changes": changes,
        "affected": affected,
        "decomp_backup": decomp_backup or {},
        "applied": [],
    }
    _atomic_write_json(journal_path, journal)
    return journal


def create_signature_journal_for_functions(program, functions, journal_path,
                                           affected=None, decomp_backup=None):
    """Persist old states for an automatically discovered function set."""
    changes = []
    seen = set()
    for func in functions:
        name = func.getName()
        if name in seen:
            continue
        seen.add(name)
        changes.append({
            "requested_name": name,
            "before": function_state(func),
            "after": None,
        })
    journal = {
        "schema": 1,
        "tool": "fix_signatures_llm",
        "status": "prepared",
        "created_at": _now_iso(),
        "changes": changes,
        "affected": affected or {"names": sorted(seen)},
        "decomp_backup": decomp_backup or {},
        "applied": [],
    }
    _atomic_write_json(journal_path, journal)
    return journal


def update_signature_journal(journal_path, **updates):
    path = Path(journal_path)
    journal = json.loads(path.read_text(encoding="utf-8"))
    journal.update(updates)
    journal["updated_at"] = _now_iso()
    _atomic_write_json(path, journal)
    return journal


def apply_signature_state(program, state):
    """Apply one captured state through the same Ghidra command as forward edits."""
    from ghidra.app.util.parser import FunctionSignatureParser
    from ghidra.app.cmd.function import ApplyFunctionSignatureCmd
    from ghidra.program.model.symbol import SourceType

    func = find_function(program, state.get("address") or state.get("name"))
    if func is None:
        raise RuntimeError("function not found: %s" % state.get("name"))
    parser = FunctionSignatureParser(program.getDataTypeManager(), None)
    parsed = parser.parse(None, state["prototype"])
    if parsed is None:
        raise RuntimeError("cannot parse saved signature: %s" % state["prototype"])
    cmd = ApplyFunctionSignatureCmd(
        func.getEntryPoint(), parsed, SourceType.USER_DEFINED, False, True)
    if not cmd.applyTo(program):
        raise RuntimeError("ApplyFunctionSignatureCmd returned False")
    for method, value in (
        ("setCallingConvention", state.get("calling_convention")),
        ("setVarArgs", state.get("varargs")),
        ("setNoReturn", state.get("no_return")),
    ):
        if value is not None and hasattr(func, method):
            getattr(func, method)(value)


def restore_signature_journal(program, journal, names=None):
    """Restore captured signatures atomically, optionally only for ``names``."""
    selected = set(names or ())
    tx = program.startTransaction("restore_signatures")
    try:
        for change in journal.get("changes", []):
            before = change.get("before") or {}
            name = str(before.get("name") or change.get("requested_name") or "")
            if selected and name not in selected:
                continue
            apply_signature_state(program, before)
    except Exception:
        program.endTransaction(tx, False)
        raise
    program.endTransaction(tx, True)


def backup_decomp_files(output_dir, names, backup_dir=None):
    """Back up existing <name>.c before targeted re-decompilation."""
    import shutil

    out = Path(output_dir)
    backup = Path(backup_dir) if backup_dir else out / ".sig_backup"
    backup.mkdir(parents=True, exist_ok=True)
    saved = []
    missing = []
    for name in names:
        src = out / (name + ".c")
        if src.is_file():
            dst = backup / src.name
            shutil.copy2(src, dst)
            saved.append(dst.name)
        else:
            missing.append(name + ".c")
    return {"backup_dir": str(backup.resolve()), "files": saved, "missing": missing}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("binary")
    source = ap.add_mutually_exclusive_group(required=True)
    source.add_argument("--signatures", type=Path,
                        help="JSON list of {name/address, signature}")
    source.add_argument("--restore-journal", type=Path,
                        help="restore signatures from a rollback journal")
    ap.add_argument("-o", "--output-dir", type=Path, default=None,
                    help="Where to write re-decompiled functions")
    ap.add_argument("--scope", choices=("changed", "callers", "related", "all"),
                    default="related",
                    help="changed only, transitive callers, related closure, "
                         "or every function (default: related)")
    ap.add_argument("--rollback-journal", type=Path, default=None,
                    help="write old signatures and affected-file backup metadata")
    ap.add_argument("--no-reuse", action="store_true",
                    help="force re-import (default: reuse analyzed project)")
    ap.add_argument("--dump", nargs="*", default=None,
                    help="Print decompiled C for these function names")
    ap.add_argument("--ghidra-dir", type=Path, default=None)
    ap.add_argument("--no-analyze", action="store_true")
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(message)s")

    if args.restore_journal:
        journal = json.loads(args.restore_journal.read_text(encoding="utf-8"))
        db.start_ghidra(args.ghidra_dir, verbose=False)
        project, program, primary = db.load_binary(
            args.binary, analyze=False, reuse=True)
        try:
            restore_signature_journal(program, journal)
            update_signature_journal(args.restore_journal,
                                     status="rolled_back",
                                     restored_at=_now_iso())
            logging.info("Restored %d signature(s) from %s",
                         len(journal.get("changes", [])), args.restore_journal)
        finally:
            try:
                primary.close()
                project.close()
            except Exception:
                pass
        return

    specs = json.loads(args.signatures.read_text(encoding="utf-8-sig"))
    if not isinstance(specs, list) or not specs:
        logging.error("--signatures must be a non-empty JSON list")
        sys.exit(1)

    db.start_ghidra(args.ghidra_dir, verbose=False)
    project, program, primary = db.load_binary(
        args.binary, analyze=not args.no_analyze, reuse=not args.no_reuse)

    try:
        requested = [str(spec.get("name") or spec.get("address")) for spec in specs]
        if args.scope == "all":
            function_list = None
            affected_names = [func.getName() for func in
                              program.getFunctionManager().getFunctions(True)]
            scope_details = {"names": affected_names, "scope": "all"}
        else:
            scope_details = collect_affected_details(
                program, requested,
                include_callers=(args.scope in ("callers", "related")),
                include_callees=(args.scope == "related"),
                transitive=True,
                include_thunks=(args.scope in ("callers", "related")),
            )
            scope_details["scope"] = args.scope
            affected_names = scope_details["names"]
            function_list = affected_names

        backup_info = {"backup_dir": "", "files": [], "missing": []}
        if args.output_dir:
            backup_dir = (Path(args.rollback_journal).parent / "decomp_backup"
                          if args.rollback_journal else None)
            backup_info = backup_decomp_files(
                args.output_dir, affected_names, backup_dir=backup_dir)

        if args.rollback_journal:
            create_signature_journal(
                program, specs, args.rollback_journal,
                affected=scope_details, decomp_backup=backup_info)

        results = apply_signatures(program, specs)
        changed = [name for name, ok, _ in results if ok]
        if len(changed) != len(specs):
            if args.rollback_journal:
                update_signature_journal(args.rollback_journal, status="failed")
            logging.error("Signatures applied: %d/%d", len(changed), len(specs))
            sys.exit(1)

        if args.dump:
            from ghidra.app.decompiler import DecompInterface, DecompileOptions
            decomp = DecompInterface()
            decomp.setOptions(DecompileOptions())
            decomp.toggleSyntaxTree(False)
            if not decomp.openProgram(program):
                logging.error("openProgram failed")
            for name in args.dump:
                func = find_function(program, name)
                if func is None:
                    print("\n// %s: NOT FOUND" % name)
                    continue
                result = decomp.decompileFunction(func, 30, None)
                if result is None or not result.decompileCompleted():
                    print("\n// %s: decompile failed" % name)
                    continue
                print("\n// ===== %s =====\n%s" % (
                    name, result.getDecompiledFunction().getC()))
            decomp.closeProgram()
            decomp.dispose()

        decompiled = 0
        if args.output_dir:
            logging.info("Re-decompile scope: %s (%d function(s))",
                         args.scope, len(affected_names))
            if scope_details.get("unresolved_references"):
                logging.warning("Unresolved references outside functions: %d",
                                len(scope_details["unresolved_references"]))
            decompiled, nbytes = db.decompile_all_functions(
                program, output_dir=str(args.output_dir),
                function_list=function_list,
            )
            logging.info("Re-decompiled %d functions (%d bytes) to %s",
                         decompiled, nbytes, args.output_dir)

        if args.rollback_journal:
            journal = json.loads(
                args.rollback_journal.read_text(encoding="utf-8"))
            changes = []
            for change in journal["changes"]:
                func = find_function(program, change["requested_name"])
                changes.append({
                    "requested_name": change["requested_name"],
                    "before": change["before"],
                    "after": function_state(func) if func is not None else None,
                })
            update_signature_journal(
                args.rollback_journal,
                status="applied",
                applied=changed,
                decompiled=decompiled,
                changes=changes,
            )
        logging.info("Signatures applied: %d/%d", len(changed), len(specs))
    finally:
        try:
            primary.close()
            project.close()
        except Exception:
            pass


if __name__ == "__main__":
    main()
