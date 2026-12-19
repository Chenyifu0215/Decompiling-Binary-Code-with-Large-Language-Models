"""Read-only handoff, deterministic edits, dual builds and one final evaluation."""
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import shutil
import time
import uuid

from build_utils import write_json_atomic as write
from dynamic import controller as runtime
from dynamic.builder import compile_profiles, resolve_build
from dynamic.config import load_cases
from dynamic.oracle import collect_reference, evaluate
from dynamic.validator import failures
from dynamic.workspace import digest, snapshot
from llm import SemanticModelError
from proto_check import InputError

from .advisor import BudgetExhausted, LLMAdvisor, ReplayAdvisor
from .analyzer import make_analyzer
from .config import settings
from .operator import apply_local_renames, apply_function_comments
from .referee import select
from .report import finish
from .verify import (stage_verified_file_candidate, verify_local_edit, verify_semantic_candidate,
                     verify_comment_edit, check_preprocessed)

OPERATIONS = {"rename_local": (apply_local_renames, verify_local_edit),
              "add_comments": (apply_function_comments, verify_comment_edit)}


def inventory(source):
    return {p.relative_to(source).as_posix(): digest(p)
            for p in sorted(source.rglob("*")) if p.is_file()}


def freeze(root, args, config, upstream, analyzer, model=None):
    inputs = root / "inputs"
    inputs.mkdir()
    hashes = snapshot(Path(config["target"]["source_dir"]), root / "baseline/source")
    resolve_build(config, hashes)
    reference = inputs / "reference"
    shutil.copyfile(config["target"]["reference_binary"], reference)
    with reference.open("rb") as stream:
        header = stream.read(20)
    if (header[:6] != b"\x7fELF\x02\x01" or header[18:20] != b"\x3e\0"
            or header[16:18] not in (b"\x02\0", b"\x03\0")):
        raise ValueError("reference must be a Linux x86-64 executable ELF")
    reference.chmod(0o700)
    repair = inputs / "repair.json"
    shutil.copyfile(config["tests"]["repair_manifest"], repair)
    if upstream and (hashes != upstream["best_source_sha256"]
                     or digest(reference) != upstream["reference_sha256"]
                     or digest(repair) != upstream["repair_manifest_sha256"]):
        raise ValueError("upstream changed during snapshot")
    cases = load_cases(repair)
    if config["tests"]["regression_manifest"]:
        extra = load_cases(config["tests"]["regression_manifest"])
        for key in (lambda c: c["id"], runtime._input_key):
            if set(map(key, cases)).intersection(map(key, extra)):
                raise ValueError("duplicate regression ID or input")
        cases.extend(extra)
        write(repair, {"schema_version": 1, "cases": cases})
    replay = inputs / "replay.json"
    if args.replay_file:
        shutil.copyfile(args.replay_file, replay)
    evaluation_hash = digest(args.evaluation_manifest) if args.evaluation_manifest else None
    version = runtime.preflight(config, root)
    manifest = runtime._make_manifest(config, hashes, version)
    manifest.update(analyzer=analyzer.backend_name, model=model,
                    upstream_run_id=Path(args.dynamic_run).resolve().name
                    if upstream else None, operation=args.operations,
                    reference_sha256=digest(reference), repair_manifest_sha256=digest(repair),
                    evaluation_manifest_sha256=evaluation_hash, replay_sha256=digest(replay) if replay.exists() else None)
    package = Path(__file__).parent
    for path in [*sorted(package.glob("*.py")), package.parent / "semantic_refine.py", package.parent / "proto_check.py"]:
        manifest["tool_sha256"][path.relative_to(package.parent).as_posix()] = digest(path)
    write(root / "manifest.json", manifest)
    return cases, reference, manifest


def _clean_rejected_attempt(attempt_dir, row, keep_rejected=False):
    """Discard only reproducible candidate files, preserving build and decision evidence."""
    if keep_rejected or row["status"] == "ACCEPTED":
        return
    source = attempt_dir / "source"
    if source.exists():
        shutil.rmtree(source)
    for profile in ("normal", "instrumented"):
        directory = attempt_dir / profile
        if not directory.is_symlink():
            (directory / "program").unlink(missing_ok=True)


def attempt(root, result, advisor, selected, config, cases, expected, builds, preprocess_cache=None):
    started = time.monotonic()
    before = advisor.usage()
    func, plan = selected
    index = len(result["attempts"])
    directory = root / "attempts" / f"{index + 1:04d}"
    directory.mkdir()
    write(directory / "plan.json", plan)
    comments = plan["operation"] == "add_comments"
    row = dict(operation=plan["operation"], file=func.file_path, function=func.name, attempt=directory.name,
               status="REJECTED", reason="interrupted")
    source = root / "best/source"
    original = (source / func.file_path).read_bytes()
    start, end = func.func_span.start, func.func_span.end
    checks, advice, diff = {}, {}, ""
    try:
        suggestions = advisor.suggest(plan, original[start:end], index)
        advice = suggestions if comments else {"suggestions": suggestions}
        if not suggestions or (comments and suggestions == {"summary": "", "line_comments": []}):
            row.update(status="SKIPPED", reason="no suggestions")
            return
        transform, verify = OPERATIONS[plan["operation"]]
        edit = transform(original, func, plan, suggestions)
        candidate = edit.new_source_bytes
        key = "comment_only" if comments else "alpha_equivalent"
        checks[key] = verify(original, candidate, func, suggestions)
        if not checks[key]:
            raise ValueError("comment_verification_failed" if comments else "alpha_equivalence_failed")
        staged, diff = stage_verified_file_candidate(
            source, directory, result["best_source_sha256"], func.file_path, candidate)
        intended = dict(result["best_source_sha256"])
        intended[func.file_path] = hashlib.sha256(candidate).hexdigest()
        if inventory(staged) != intended:
            raise ValueError("candidate changed during staging")
        checks["preprocessing"] = check_preprocessed(
            source, staged, func, config, builds, None if comments else edit.applied_renames,
            baseline_cache=preprocess_cache)
        predicate = "unchanged" if comments else "equivalent"
        if not all(item[predicate] for item in checks["preprocessing"].values()):
            raise ValueError("preprocessed code changed")
        checks.update(verify_semantic_candidate(source, staged, directory, config, cases, expected,
                                                result["baseline_results"]))
        row.update(reason=checks["reason"])
        if checks["verdict"] == "ACCEPTED_DEV":
            hashes = inventory(staged)
            if hashes != intended:
                raise ValueError("candidate changed during verification")
            with runtime.commit_without_interrupts():
                runtime.promote(directory, root)
                # Another compilation unit may include the modified source.
                if preprocess_cache is not None:
                    preprocess_cache.clear()
                result["best_source_sha256"] = hashes
                row["status"] = "ACCEPTED"
                if comments:
                    row["comments"] = edit.applied_comments
                else:
                    row["renames"] = edit.applied_renames
    except BudgetExhausted as exc:
        row.update(status="SKIPPED", reason=str(exc))
        result["budget_exhausted"] = True
    except SemanticModelError as exc:
        if time.monotonic() >= config["_deadline"]:
            raise TimeoutError("total time budget exhausted") from exc
        row.update(status="MODEL_ERROR", reason=str(exc))
    except (ValueError, InputError) as exc:
        row.update(reason=str(exc))
    finally:
        row.update(elapsed_seconds=time.monotonic() - started, llm_delta=runtime._usage_delta(before, advisor.usage()))
        result["attempts"].append(row)
        write(directory / "advice.json", advice or {"error": row["reason"]})
        (directory / "patch.diff").write_text(diff, encoding="utf-8")
        write(directory / "checks.json", checks)
        write(directory / "decision.json", row)
        try:
            _clean_rejected_attempt(directory, row, config["artifacts"].get("keep_rejected_candidates", False))
        except TimeoutError:
            raise
        except OSError as exc:
            row["cleanup_error"] = str(exc)
            write(directory / "decision.json", row)


def evaluate_frozen(root, result, config, path, manifest, cases, reference):
    if digest(path) != manifest["evaluation_manifest_sha256"]:
        raise ValueError("evaluation manifest changed")
    frozen = root / "inputs/evaluation.json"
    shutil.copyfile(path, frozen)
    if digest(frozen) != manifest["evaluation_manifest_sha256"]:
        raise ValueError("evaluation manifest changed while freezing")
    heldout = load_cases(frozen)
    if set(map(runtime._input_key, cases)).intersection(map(runtime._input_key, heldout)):
        raise ValueError("independent evaluation must not repeat development inputs")
    write(root / "evaluation_manifest.json", {"schema_version": 1, "cases": heldout})
    expected, records = collect_reference(reference, heldout, config)
    write(root / "evaluation_reference.json", records)
    evaluated = evaluate(runtime.best_builds(root), heldout, expected, config)
    result["evaluation_results"] = evaluated
    if set(evaluated) != {c["id"] for c in heldout} or failures(evaluated):
        result.update(status="EVAL_REGRESSED", reason="independent validation failed")
    else:
        result.update(status="SEMANTIC_VALIDATED", reason="development and independent cases passed")


def run(args):
    config, upstream = settings(args)
    name = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:8]
    root = Path(config["artifacts"]["output_dir"]) / name
    root.mkdir(parents=True)
    (root / "attempts").mkdir()
    baseline = root / "baseline"
    result = dict(schema_version=1, run_dir=str(root), operation=args.operations, status="UNVERIFIED", reason="",
                  attempts=[], llm_requests=0, reserved_tokens=0, best_source_sha256={})
    advisor = None
    started = time.monotonic()
    config["_deadline"] = started + args.max_seconds
    restore = runtime.install_deadline(args.max_seconds)
    try:
        analyzer = make_analyzer(args.analyzer)
        if hasattr(analyzer, "parse_errors"):
            result["clang_parse_errors"] = analyzer.parse_errors
            result["clang_fallback_on_error"] = analyzer.fallback_on_error
        if args.mode == "llm":
            advisor = LLMAdvisor(config, result, model=getattr(args, "model", None),
                                 base_url=getattr(args, "base_url", None))
        cases, reference, manifest = freeze(root, args, config, upstream, analyzer,
                                            model=advisor.proposer.model if advisor else None)
        expected, records = collect_reference(reference, cases, config)
        write(baseline / "reference.json", records)
        builds = compile_profiles(baseline / "source", baseline, config)
        write(baseline / "builds.json", builds)
        if set(builds) != {"normal", "instrumented"} or not all(b["ok"] for b in builds.values()):
            result.update(status="NEEDS_REPAIR", reason="baseline build failed")
            return result
        current = evaluate(builds, cases, expected, config)
        result["baseline_results"] = current
        write(baseline / "cases.json", current)
        if inventory(baseline / "source") != manifest["source_sha256"]:
            raise ValueError("baseline source changed during verification")
        runtime.promote(baseline, root)
        result["best_source_sha256"] = manifest["source_sha256"]
        if set(current) != {c["id"] for c in cases} or failures(current):
            result.update(status="NEEDS_REPAIR", reason="baseline development cases failed")
            return result
        if args.mode == "replay":
            advisor = ReplayAdvisor(root / "inputs/replay.json")
        processed = set()
        preprocess_cache = {}
        for _ in range(args.max_attempts):
            selected = select(root / "best/source", config["build"]["sources"], analyzer, processed,
                              build_config=config["build"], operation=args.operations)
            if not selected:
                break
            processed.add((selected[0].file_path, selected[0].name))
            attempt(root, result, advisor, selected, config, cases, expected, builds, preprocess_cache)
            if result.get("budget_exhausted"):
                break
        if inventory(root / "best/source") != result["best_source_sha256"]:
            raise ValueError("best source changed during run")
        if args.evaluation_manifest:
            evaluate_frozen(root, result, config, args.evaluation_manifest, manifest, cases, reference)
        else:
            result.update(status="DEV_VALIDATED", reason="development cases passed only")
        if inventory(root / "best/source") != result["best_source_sha256"]:
            raise ValueError("best source changed during evaluation")
        if result["status"] != "EVAL_REGRESSED" and not any(r["status"] == "ACCEPTED" for r in result["attempts"]):
            if any(r["status"] == "MODEL_ERROR" for r in result["attempts"]):
                result.update(status="MODEL_ERROR", reason="model requests failed without accepted edits")
            elif result.get("budget_exhausted"):
                result.update(status="BUDGET_EXHAUSTED", reason="budget exhausted before any accepted edit")
    except KeyboardInterrupt:
        result.update(status="CANCELLED", reason="cancelled")
    except TimeoutError as exc:
        result.update(status="TIMEOUT", reason=str(exc))
    except (ValueError, RuntimeError, OSError) as exc:
        result.update(status="UNVERIFIED", reason=str(exc))
    finally:
        restore()
        if (root / "best").exists() and result["status"] not in ("SEMANTIC_VALIDATED", "DEV_VALIDATED", "NEEDS_REPAIR"):
            with runtime.commit_without_interrupts():
                runtime.promote(baseline, root)
                result["best_source_sha256"] = inventory(baseline / "source")
                result["reverted_to_baseline"] = True
        finish(root, result, time.monotonic() - started, advisor.usage() if advisor else {})
        if args.result_file:
            write(args.result_file, result)
    return result
