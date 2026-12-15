"""Runtime repair state machine. Original inputs are never patched in place."""
from datetime import datetime, timezone
from contextlib import contextmanager
import copy
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import sys
import threading
import time
import uuid

from .builder import compile_profiles, resolve_build
from .config import load_cases
from .diagnostics import parse_compile_errors
from .evidence import make_compile_evidence, make_evidence, output_file_difference
from .oracle import collect_reference, evaluate
from .report import write_report
from .runner import decode, environment, remaining_timeout, run_process
from .validator import accept_candidate, allow_functional_exploration, failures, score
from .workspace import apply_candidate, digest, snapshot, write_json


@contextmanager
def commit_without_interrupts():
    """Deliver cancellation after source promotion and its counters agree."""
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM, signal.SIGALRM})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


def install_deadline(seconds):
    """Bound even a trickling network response; CLI runs on the main thread."""
    if platform.system() != "Linux":
        return lambda: None  # preflight reports unsupported platforms
    if threading.current_thread() is not threading.main_thread():
        raise RuntimeError("run the dynamic controller in a separate process, not a worker thread")
    if signal.getitimer(signal.ITIMER_REAL)[0]:
        raise RuntimeError("an existing process alarm conflicts with the runtime deadline")
    previous = signal.getsignal(signal.SIGALRM)
    def expired(signum, frame):
        raise TimeoutError("total run time budget exhausted")
    signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    def restore():
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
    return restore


def promote(candidate, root):
    suffix = uuid.uuid4().hex[:8]
    next_best, best, previous = root / ("best-next-" + suffix), root / "best", root / ("best-previous-" + suffix)
    try:
        shutil.copytree(candidate, next_best)
        if best.exists():
            best.rename(previous)
        next_best.rename(best)
    except BaseException:
        if previous.exists() and not best.exists():
            previous.rename(best)
        raise
    finally:
        # Failed staging must not poison later attempts. Cleanup after commit
        # cannot turn a successful version switch into a rejected patch.
        if next_best.exists():
            shutil.rmtree(next_best, ignore_errors=True)
    if previous.exists():
        shutil.rmtree(previous, ignore_errors=True)


def best_builds(root):
    return {profile: {"binary": str(root / "best" / profile / "program")}
            for profile in ("normal", "instrumented")}


def preflight(config, root):
    if platform.system() != "Linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        raise OSError("V1 runtime backend requires Linux x86-64 (including WSL2)")
    compiler = shutil.which(config["build"]["compiler"])
    if not compiler:
        raise OSError("C compiler not found: " + config["build"]["compiler"])
    config["build"]["compiler"] = str(Path(compiler).resolve())
    version = run_process([compiler, "--version"], root, remaining_timeout(config, 10), 65536)
    probe = root / "probe"
    probe.mkdir()
    (probe / "probe.c").write_text("int main(void) { return 0; }\n")
    binary = probe / "probe"
    built = run_process([compiler, "-g", "-fsanitize=address,undefined", "-fno-pie", "-no-pie",
                         str(probe / "probe.c"), "-o", str(binary)], probe, remaining_timeout(config, 30), 65536)
    if built["exit_code"] != 0 or built["state"] != "exited":
        raise OSError("sanitizer compilation unavailable: " + decode(built["stderr"]).decode("utf-8", "replace"))
    runs = [run_process([binary], probe, remaining_timeout(config, 5), 65536, env=environment(config, True)) for _ in range(2)]
    write_json(probe / "checks.json", {"build": built, "runs": runs})
    if any(r["exit_code"] != 0 or r["state"] != "exited" or decode(r["stderr"]) for r in runs):
        raise OSError("ASan/UBSan runtime preflight failed; see probe/checks.json")
    return decode(version["stdout"]).decode("utf-8", "replace")


def reserve_proposal(config, proposer, result, prompt, evidence):
    settings = config["repair"]
    # Conservative byte reservation, not an exact tokenizer/billing estimate.
    reservation = len((prompt + json.dumps(evidence, ensure_ascii=False)).encode("utf-8")) + settings["max_completion_tokens"] + 1024

    def reserve_request():
        if (result["llm_requests"] >= settings["max_llm_calls"] or
                result["reserved_tokens"] + reservation > settings["max_total_tokens"]):
            return False
        result["llm_requests"] += 1
        result["reserved_tokens"] += reservation  # Failed requests consume reservation too.
        return True

    proposer.retry_reservation = reserve_request
    proposer.request_deadline = config.get("_deadline", float("inf"))
    proposer.timeout = remaining_timeout(config, 120)
    return reserve_request()


def _compile_errors(builds, inventory, source):
    return {
        profile: parse_compile_errors(decode(build.get("stderr", "")).decode("utf-8", "replace"),
                                      inventory, source)
        for profile, build in builds.items() if not build["ok"]
    }


def _usage_delta(before, after):
    return {key: max(0, after.get(key, 0) - before.get(key, 0))
            for key in ("calls", "cache_hits", "prompt_tokens", "completion_tokens")
            if key in before or key in after}


def build_attempt(attempt, base_source, entry, inventory, config, decision, compile_fix=None):
    """Apply cumulative corrections to fresh snapshots of the same baseline."""
    settings = config["repair"]
    scripted = isinstance(entry, dict)
    if scripted:
        if set(entry) != {"patches", "compile_retries"} or settings["proposer"] != "replay" or not settings.get("max_compile_retries"):
            raise ValueError("scripted compile retries require offline replay and an enabled retry budget")
        patches, retries = entry["patches"], entry["compile_retries"]
        if not isinstance(patches, list) or not patches or not isinstance(retries, list):
            raise ValueError("scripted replay requires patch and retry lists")
    else:
        patches, retries = entry, []
    if scripted:
        write_json(attempt / "patches.json", patches)
    retry_limit = settings.get("max_compile_retries", 0)
    limit = min(len(retries), retry_limit) if scripted else retry_limit if compile_fix else 0
    for index in range(1 + limit):
        candidate = attempt / "compile" / f"{index:04d}" if scripted or compile_fix else attempt
        candidate.mkdir(parents=True, exist_ok=True)
        if index:
            patches = patches + correction
        write_json(candidate / "patches.json", patches)
        shutil.copytree(base_source, candidate / "source")
        diff = apply_candidate(candidate / "source", patches, inventory, settings["max_files_per_patch"])
        (candidate / "patch.diff").write_text(diff, encoding="utf-8")
        decision["compile_retries"] = index
        decision["build_artifact"] = candidate.relative_to(attempt).as_posix()
        builds = compile_profiles(candidate / "source", candidate, config)
        errors = _compile_errors(builds, inventory, candidate / "source")
        if not errors:
            break
        write_json(candidate / "compile_errors.json", errors)
        if index == limit:
            break
        correction = retries[index] if scripted else compile_fix(candidate, errors, diff)
        if not scripted and correction == []:
            break
        if not isinstance(correction, list) or not correction:
            raise ValueError("compile correction must be a nonempty patch list")
    return candidate, patches, diff, builds


def _make_manifest(config, inventory, compiler_version):
    manifest = {"schema_version": 1, "config": {k: v for k, v in config.items() if not k.startswith("_")},
                "source_sha256": inventory, "python": sys.version, "platform": platform.platform(),
                "compiler_version": compiler_version, "tool_sha256": {},
                "reference_sha256": None, "repair_manifest_sha256": None,
                "evaluation_manifest_sha256": None,
                "model": os.environ.get("LLM_MODEL", "deepseek-chat") if config["repair"]["proposer"] == "llm" else None}
    for tool in sorted(Path(__file__).parent.glob("*.py")):
        manifest["tool_sha256"][tool.name] = digest(tool)
    manifest["tool_sha256"]["llm.py"] = digest(Path(__file__).parents[1] / "llm.py")
    return manifest


def _clean_candidate(attempt, row):
    staged = [attempt, *(attempt / "compile").glob("[0-9][0-9][0-9][0-9]")]
    for build_dir in staged:
        if (row["accepted"] or row.get("explored")) and build_dir.relative_to(attempt).as_posix() == row.get("build_artifact"):
            continue
        if (build_dir / "source").exists():
            shutil.rmtree(build_dir / "source")
        for profile in ("normal", "instrumented"):
            (build_dir / profile / "program").unlink(missing_ok=True)


def _input_key(case):
    return json.dumps({k: case[k] for k in ("args", "stdin", "files")}, sort_keys=True)


def _evaluate_heldout(evaluation_manifest, manifest, cases, reference, root, config, result):
    if digest(evaluation_manifest) != manifest["evaluation_manifest_sha256"]:
        raise ValueError("evaluation manifest changed during repair")
    heldout = load_cases(evaluation_manifest)
    repair_inputs = {_input_key(c) for c in cases}
    if any(_input_key(c) in repair_inputs for c in heldout):
        raise ValueError("independent evaluation must not repeat repair inputs")
    oracle, records = collect_reference(reference, heldout, config)
    write_json(root / "evaluation_reference.json", records)
    write_json(root / "evaluation_manifest.json", {"schema_version": 1, "cases": heldout})
    evaluated = evaluate(best_builds(root), heldout, oracle, config)
    result["evaluation_results"] = evaluated
    if not failures(result["repair_results"]) and not failures(evaluated):
        result.update(status="TEST_VALIDATED", reason="repair and independent evaluation cases passed")
    else:
        result.update(status="PARTIAL" if result["accepted_count"] else "NO_PROGRESS", reason="remaining failures on repair or independent evaluation cases")


def run(config, evaluation_manifest=None, progress=print):
    config = copy.deepcopy(config)
    name = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:8]
    root = Path(config["artifacts"]["output_dir"]) / name
    root.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    result = {"schema_version": 1, "project_id": config["project_id"], "run_dir": str(root),
              "status": "UNVERIFIED", "reason": "", "attempts": [], "accepted_count": 0,
              "llm_requests": 0, "reserved_tokens": 0, "repair_results": {}, "evaluation_results": None,
              "validation_scope": "Executed repair, fixed regression and independent cases only; not a proof of semantic equivalence."}
    write_json(root / "manifest.json", {"config": config})
    progress("动态修复运行目录: " + str(root))
    stage = "environment"
    restore_deadline = lambda: None
    try:
        config["_deadline"] = started + config["repair"]["max_total_seconds"]
        restore_deadline = install_deadline(config["repair"]["max_total_seconds"])
        compiler_version = preflight(config, root)
        stage = "inputs"
        baseline = root / "baseline"
        inventory = snapshot(Path(config["target"]["source_dir"]), baseline / "source")
        resolve_build(config, inventory)
        repair_path = config["tests"]["repair_manifest"]
        reference_path = config["target"]["reference_binary"]
        manifest = _make_manifest(config, inventory, compiler_version)
        if not repair_path or not reference_path:
            result["reason"] = "reference binary and nonempty repair manifest are required"
            write_json(root / "manifest.json", manifest)
            return result
        if evaluation_manifest and (Path(repair_path).samefile(evaluation_manifest)
                                    or digest(repair_path) == digest(evaluation_manifest)):
            raise ValueError("repair manifest cannot be the independent evaluation manifest")
        cases = load_cases(repair_path)

        regression_path = config["tests"].get("regression_manifest")
        if regression_path:
            if config["repair"]["proposer"] == "llm":
                raise ValueError("fixed regression manifests are only supported in offline modes")
            if evaluation_manifest and (Path(regression_path).samefile(evaluation_manifest)
                                        or digest(regression_path) == digest(evaluation_manifest)):
                raise ValueError("regression manifest cannot be the independent evaluation manifest")
            extra = load_cases(regression_path)
            if {c["id"] for c in cases} & {c["id"] for c in extra} or {_input_key(c) for c in cases} & {_input_key(c) for c in extra}:
                raise ValueError("regression cases must not repeat repair IDs or inputs")
            cases.extend(extra)
            result["fixed_regression_cases"] = [c["id"] for c in extra]
        inputs = root / "inputs"
        inputs.mkdir()
        shutil.copy2(reference_path, inputs / "reference")
        reference = inputs / "reference"
        with reference.open("rb") as stream:
            header = stream.read(20)
        if len(header) < 20 or header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[18:20], "little") != 62 or int.from_bytes(header[16:18], "little") not in (2, 3):
            raise ValueError("reference must be a Linux x86-64 executable ELF, not a relocatable object")
        reference.chmod(0o700)
        write_json(inputs / "repair.json", {"schema_version": 1, "cases": cases})
        manifest["reference_sha256"] = digest(reference)
        manifest["repair_manifest_sha256"] = digest(inputs / "repair.json")
        # Hash now, load evaluation contents only after the repair loop has finished.
        if evaluation_manifest:
            manifest["evaluation_manifest_sha256"] = digest(evaluation_manifest)
        write_json(root / "manifest.json", manifest)
        stage = "reference"
        expected, records = collect_reference(reference, cases, config)
        write_json(baseline / "reference.json", records)
        stage = "build"
        builds = compile_profiles(baseline / "source", baseline, config)
        result["baseline_compiled"] = all(b["ok"] for b in builds.values())
        if not result["baseline_compiled"]:
            result["baseline_compile_errors"] = _compile_errors(builds, inventory, baseline / "source")
            result.update(status="STATIC_BLOCKED", reason="baseline normal or instrumented compilation failed")
            return result
        stage = "repair"
        current = evaluate(builds, cases, expected, config)
        write_json(baseline / "cases.json", current)
        promote(baseline, root)
        result["baseline_results"] = current
        result["repair_results"] = current
        proposer = None
        replay = []
        settings = config["repair"]
        if failures(current) and settings["proposer"] == "llm":
            from llm import LLMProposer
            proposer = LLMProposer()
            if not proposer._available():
                result.update(status="ENVIRONMENT_ERROR", reason="LLM_API_KEY is not configured; baseline evaluation is retained")
                return result
        elif settings["proposer"] == "replay":
            replay = json.loads(Path(settings["replay_file"]).read_text(encoding="utf-8"))
            if not isinstance(replay, list):
                raise ValueError("replay file must be a list of patch lists, one per attempt")
            manifest["replay_sha256"] = digest(settings["replay_file"])
            write_json(inputs / "replay.json", replay)
            write_json(root / "manifest.json", manifest)
        no_progress = 0
        history = []
        extended_feedback = proposer is not None and proposer.runtime_feedback_enabled()

        def compile_fix(candidate, errors, diff):
            from llm import RUNTIME_COMPILE_PROMPT
            if not any(errors.values()):
                return []  # No project-local compiler locations to act on.
            evidence = make_compile_evidence(candidate / "source", inventory, errors, diff, history)
            if not reserve_proposal(config, proposer, result, RUNTIME_COMPILE_PROMPT, evidence):
                return []
            return proposer.propose_runtime_compile_fix(evidence, settings["max_completion_tokens"])

        active = root / "best"
        exploratory = settings.get("allow_functional_exploration", False) and settings["proposer"] == "replay"
        protected = {cid for cid, row in current.items() if row["passed"]}
        stop = "repair tests already passed" if not failures(current) else "evaluation only"
        for index in range(settings["max_attempts"]):
            if not failures(current) or settings["proposer"] == "none":
                break
            remaining_timeout(config, 1)
            if no_progress >= settings["max_no_progress"]:
                stop = "no-progress budget exhausted"
                break
            if settings["proposer"] == "replay" and index >= len(replay):
                stop = "replay exhausted"
                break
            attempt_started = time.monotonic()
            usage_before = proposer.usage() if proposer else None
            evidence = make_evidence(active / "source", inventory, cases, expected, current,
                                     history=history if not proposer or extended_feedback else None)
            completion = settings["max_completion_tokens"]
            if proposer:
                from llm import RUNTIME_PROMPT
                if not reserve_proposal(config, proposer, result, RUNTIME_PROMPT, evidence):
                    stop = "LLM call/token reservation budget exhausted"
                    break
            attempt = root / "attempts" / ("%04d" % (index + 1))
            attempt.mkdir(parents=True)
            row = {"attempt": index + 1, "accepted": False, "reason": ""}
            if active != root / "best":
                row["base_artifact"] = active.relative_to(root).as_posix()
            result["attempts"].append(row)
            local_evidence = evidence | {"previous_attempts": history[-3:]}
            if settings["proposer"] == "replay":
                checkpoints = {}
                for case in cases:
                    cid = case["id"]
                    if cid not in evidence["failures"] or not case["output_files"] or any(
                            current[cid][p]["issues"] for p in ("normal", "instrumented")):
                        continue
                    differences = {}
                    for profile in ("normal", "instrumented"):
                        diff = output_file_difference(case["output_files"], expected[cid]["output_files"],
                                                      current[cid][profile]["result"]["output_files"])
                        if diff is not None:
                            differences[profile] = diff
                    if differences:
                        checkpoints[cid] = differences
                local_evidence["ordered_output_differences"] = checkpoints
            write_json(attempt / "evidence.json", local_evidence)
            progress("候选补丁 %d：生成并验证" % (index + 1))
            diff = ""
            errors = {}
            try:
                entry = proposer.propose_runtime_fix(evidence, completion) if proposer else replay[index]
                candidate, patches, diff, proposed_builds = build_attempt(
                    attempt, active / "source", entry, inventory, config, row,
                    compile_fix=compile_fix if extended_feedback and settings.get("max_compile_retries") else None)
                if not all(b["ok"] for b in proposed_builds.values()):
                    row["reason"] = "candidate compilation failed"
                    errors = json.loads((candidate / "compile_errors.json").read_text(encoding="utf-8"))
                else:
                    proposed = evaluate(proposed_builds, cases, expected, config)
                    write_json(attempt / "cases.json", proposed)
                    if candidate != attempt:
                        write_json(candidate / "cases.json", proposed)
                    eligible, row["reason"] = accept_candidate(current, proposed)
                    if exploratory and not all(proposed[cid]["passed"] for cid in protected):
                        eligible = False
                        row["reason"] = "regression on a previously passing case"
                    if eligible and score(proposed) > score(result["repair_results"]):
                        parent_attempt = next((int(path.name) for path in (active, *active.parents)
                                               if path.parent == root / "attempts"), None)
                        with commit_without_interrupts():
                            promote(candidate, root)
                            row["accepted"] = True
                            current = proposed
                            active = root / "best"
                            protected.update(cid for cid, case_row in proposed.items() if case_row["passed"])
                            result["repair_results"] = current
                            result["accepted_count"] += 1
                            with (root / "accepted_patches.jsonl").open("a", encoding="utf-8") as stream:
                                stream.write(json.dumps({"attempt": index + 1, "patches": patches,
                                                         **({"parent_attempt": parent_attempt} if parent_attempt is not None else {})}, ensure_ascii=False) + "\n")
                    elif exploratory and (eligible or allow_functional_exploration(current, proposed, protected)):
                        row.update(explored=True, reason="offline functional exploration; historical best retained")
                        current, active = proposed, candidate
                        protected.update(cid for cid, case_row in proposed.items() if case_row["passed"])
                    elif eligible:
                        row["reason"] = "candidate did not exceed the historical best"
            except TimeoutError as exc:
                if not row["accepted"]:
                    row["reason"] = str(exc)
                raise
            except KeyboardInterrupt:
                if not row["accepted"]:
                    row["reason"] = "cancelled before candidate acceptance"
                raise
            except (ValueError, OSError, RuntimeError) as exc:
                row["reason"] = str(exc)
            finally:
                if not row["accepted"] and not row.get("explored"):
                    history.append({"attempt_id": index + 1, "rejection_reason": row["reason"][:500],
                                    "patch_diff": diff[:1500], "compiler_errors": errors})
                    history = history[-3:]
                row["elapsed_seconds"] = round(time.monotonic() - attempt_started, 3)
                if proposer:
                    result["llm_usage"] = proposer.usage()
                    row["llm_delta"] = _usage_delta(usage_before, result["llm_usage"])
                write_json(attempt / "decision.json", row)
                if not config["artifacts"]["keep_rejected_candidates"]:
                    _clean_candidate(attempt, row)
            progress(("接受" if row["accepted"] else "探索" if row.get("explored") else "拒绝") + "：" + row["reason"])
            no_progress = 0 if row["accepted"] else no_progress + 1
            stop = "attempt budget exhausted"
        current = result["repair_results"]
        if failures(current):
            result.update(status="PARTIAL" if result["accepted_count"] else "NO_PROGRESS", reason=stop)
        else:
            result.update(status="REPAIR_TESTS_PASSED", reason="repair cases passed; independent evaluation not supplied")
        # No more proposals after this point, even if held-out evaluation fails.
        if evaluation_manifest:
            stage = "evaluation"
            _evaluate_heldout(evaluation_manifest, manifest, cases, reference, root, config, result)
    except KeyboardInterrupt:
        result.update(status="CANCELLED", reason="cancelled; original source and accepted best snapshot retained")
    except TimeoutError as exc:
        result.update(status="PARTIAL" if result["accepted_count"] else "NO_PROGRESS", reason=str(exc))
    except (ValueError, OSError, RuntimeError) as exc:
        result.update(status="UNVERIFIED" if stage in ("reference", "evaluation") else "ENVIRONMENT_ERROR", reason=str(exc))
    finally:
        restore_deadline()
        result["elapsed_seconds"] = round(time.monotonic() - started, 3)
        if (root / "best" / "source").exists():
            result["best_source_sha256"] = {p.relative_to(root / "best" / "source").as_posix(): digest(p)
                                            for p in sorted((root / "best" / "source").rglob("*")) if p.is_file()}
            result["best_binary_sha256"] = {profile: digest(root / "best" / profile / "program")
                                            for profile in ("normal", "instrumented")}
        config.pop("_deadline", None)
        write_report(root, result)
        progress("最终状态: %s；报告: %s" % (result["status"], root / "report.html"))
    return result
