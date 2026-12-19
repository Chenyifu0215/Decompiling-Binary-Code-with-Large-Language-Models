"""Semantic candidates must keep every development case green."""
from collections import Counter
import difflib
from pathlib import Path
from typing import Dict, List, Tuple


def stage_verified_file_candidate(
    baseline_source: Path,
    attempt_dir: Path,
    expected_inventory: Dict[str, str],
    relative_file: str,
    new_file_bytes: bytes,
) -> Tuple[Path, str]:
    """在全新的 attempt_dir/source 中冻结副本并写入已通过 Alpha-等价校验的候选文件。"""
    from dynamic.workspace import snapshot

    candidate_source = Path(attempt_dir) / "source"
    actual_inventory = snapshot(Path(baseline_source), candidate_source)
    if actual_inventory != expected_inventory:
        raise ValueError("baseline snapshot changed unexpectedly")
    if relative_file not in actual_inventory:
        raise ValueError(f"target file not in snapshot allowlist: {relative_file}")

    target_path = candidate_source / relative_file
    old_text = target_path.read_text(encoding="utf-8", errors="replace")
    temporary = target_path.with_suffix(".tmp")
    temporary.write_bytes(new_file_bytes)
    temporary.replace(target_path)
    new_text = target_path.read_text(encoding="utf-8", errors="replace")

    diff = "".join(
        difflib.unified_diff(
            old_text.splitlines(True),
            new_text.splitlines(True),
            fromfile="before/" + relative_file,
            tofile="after/" + relative_file,
        )
    )
    if not diff:
        raise ValueError("candidate produced empty diff")
    return candidate_source, diff


def check_proto_non_regression(baseline_source: Path, candidate_source: Path) -> Dict[str, object]:
    """当工程包含 function_prototypes.h 时检查是否引入新增原型不匹配。"""
    if not (candidate_source / "function_prototypes.h").is_file():
        return {"status": "skipped", "reason": "no function_prototypes.h in snapshot"}

    import proto_check

    before = proto_check.check_build(baseline_source)["mismatches"]
    after = proto_check.check_build(candidate_source)["mismatches"]

    def _sig(m: dict) -> tuple:
        return (m["file"], m["callee"], m["expected"], m["actual"], m["kind"])

    existing = Counter(map(_sig, before))
    new_mismatches = []
    for mismatch in after:
        key = _sig(mismatch)
        if existing[key]:
            existing[key] -= 1
        else:
            new_mismatches.append(mismatch)
    return {
        "status": "failed" if new_mismatches else "passed",
        "before_count": len(before),
        "after_count": len(after),
        "new_mismatches": new_mismatches,
    }


def verify_semantic_candidate(
    baseline_source: Path,
    candidate_source: Path,
    attempt_dir: Path,
    config: dict,
    cases: List[dict],
    expected: dict,
    baseline_results: dict,
) -> Dict[str, object]:
    """语义优化专用门禁：要求基线全过、双构建全过、零新增原型错、零行为/Sanitizer 退化。"""
    from dynamic.builder import compile_profiles
    from dynamic.oracle import evaluate
    from dynamic.validator import failures

    ids = {case["id"] for case in cases}
    if not ids or set(baseline_results) != ids or set(expected) != ids:
        return {"verdict": "INCOMPLETE_EVIDENCE", "reason": "missing baseline or oracle coverage"}
    if failures(baseline_results):
        return {"verdict": "NEEDS_REPAIR", "reason": "baseline has failing cases; run dynamic repair first"}

    proto_res = check_proto_non_regression(baseline_source, candidate_source)
    if proto_res["status"] == "failed":
        return {"verdict": "PROTO_REGRESSION", "reason": "new prototype mismatches introduced", "proto": proto_res}

    builds = compile_profiles(candidate_source, Path(attempt_dir), config)
    if set(builds) != {"normal", "instrumented"} or not all(row["ok"] for row in builds.values()):
        return {"verdict": "BUILD_FAILED", "reason": "normal or instrumented compilation failed", "builds": builds}

    candidate_results = evaluate(builds, cases, expected, config)
    if set(candidate_results) != ids or failures(candidate_results):
        return {
            "verdict": "REGRESSION",
            "reason": "behavior mismatch or sanitizer issue on dev cases",
            "cases": candidate_results,
            "proto": proto_res,
        }

    return {
        "verdict": "ACCEPTED_DEV",
        "reason": "dual-build green, zero dev-case regression",
        "builds": builds,
        "cases": candidate_results,
        "proto": proto_res,
    }


def verify_local_edit(original, candidate, func, suggestions):
    """Verify both directions: undo names and account for every changed byte."""
    from .operator import check_alpha_equivalence

    reverse = {}
    spans = []
    for item in suggestions:
        binding = func.symbols[item["symbol"]]
        replacement = item["name"].encode("ascii")
        reverse[replacement] = binding.name.encode("ascii")
        spans.extend((s.start, s.end, replacement) for s in binding.ref_spans)
    start, end = func.func_span.start, func.func_span.end
    new_end = end + len(candidate) - len(original)
    if not check_alpha_equivalence(original, candidate, (start, end), (start, new_end), reverse):
        return False
    # Alpha verification already compared the full prefix and suffix.
    old_pos = new_pos = start
    for left, right, name in sorted(spans):
        if not start <= left < right <= end or left < old_pos:
            return False
        offset = new_pos + left - old_pos
        if original[old_pos:left] != candidate[new_pos:offset] or not candidate.startswith(name, offset):
            return False
        old_pos, new_pos = right, offset + len(name)
    return bool(spans) and original[old_pos:end] == candidate[new_pos:new_end]


def _matches_insertions(before, after, edits, *, masked=False):
    """Compare unchanged byte ranges directly, including the final suffix."""
    view = memoryview(before)
    cursor = offset = 0
    for pos, block, _ in edits:
        if not after.startswith(view[cursor:pos], cursor + offset):
            return False
        start = pos + offset
        if masked:
            if not after[start:start + len(block)].isspace():
                return False
        elif not after.startswith(block, start):
            return False
        cursor = pos
        offset += len(block)
    return len(after) == len(before) + offset and after.endswith(view[cursor:])


def verify_comment_edit(original, candidate, func, advice):
    """Reverse only the authorized insertions, including their indentation and EOL."""
    from .analyzer import mask_noncode_bytes
    from .operator import comment_insertions

    try:
        edits = comment_insertions(original, func, advice)
    except ValueError:
        return False
    if not _matches_insertions(original, candidate, edits):
        return False
    # Each inserted line must mask to whitespace. Comparing unchanged ranges
    # avoids allocating a list of every token in both translation units.
    before = mask_noncode_bytes(original)[0]
    after = mask_noncode_bytes(candidate)[0]
    return _matches_insertions(before, after, edits, masked=True)


def _expanded_rename_matches(before, after, function, renames):
    """Undo only whole identifiers in this function, preserving literals and pasted names."""
    from .analyzer import FallbackCAnalyzer, mask_noncode_bytes, _IDENT_RE, _prev_nonspace_bytes

    reverse = {item["new_name"].encode(): item["old_name"].encode() for item in renames}
    old_names = set(reverse.values())
    masked, _ = mask_noncode_bytes(after)
    matches = [(left, right) for name, _, _, left, right in FallbackCAnalyzer()._find_functions(masked)
               if name == function]
    if not matches:
        # The function may be compiled out in one profile.
        return before == after
    if len(matches) != 1:
        return False
    left, right = matches[0]
    # Only the target function can change. Compare the rest without copying
    # the entire preprocessed translation unit into the restoration buffer.
    view = memoryview(after)
    if not before.startswith(view[:left]) or not before.endswith(view[right:]):
        return False
    restored = bytearray()
    cursor = left
    for token in _IDENT_RE.finditer(masked, left, right):
        if token[0] not in reverse and token[0] not in old_names:
            continue
        if _prev_nonspace_bytes(masked, token.start()) in (b".", b"->"):
            continue
        # A macro can synthesize a reference to the old local, e.g. JOIN(local_, 1).
        if token[0] in old_names:
            return False
        restored.extend(after[cursor:token.start()])
        restored.extend(reverse[token[0]])
        cursor = token.end()
    restored.extend(view[cursor:right])
    original_end = len(before) - (len(after) - right)
    return left + len(restored) == original_end and before.startswith(restored, left)


def _preprocess_unit(argv, directory, config, timeout_seconds, profile):
    from dynamic.runner import run_process, remaining_timeout, decode

    timeout = remaining_timeout(config, timeout_seconds)
    result = run_process(argv, directory, timeout, 32 * 1024 * 1024)
    if result["state"] != "exited" or result["exit_code"] != 0:
        raise ValueError(f"{profile} preprocessing failed or exceeded limits")
    lines = decode(result["stdout"]).splitlines()
    return b"\n".join(line for line in lines if line.strip())


def check_preprocessed(before, after, func, config, builds, renames=None, baseline_cache=None):
    """Check actual macro expansion (including __LINE__) before accepting edits."""
    import hashlib

    build = config["build"]
    checks = {}
    for profile in ("normal", "instrumented"):
        # Reuse the exact flags that built this run's baseline, including forced headers.
        compile_args = builds[profile]["argv"]
        first_unit = compile_args.index("./" + build["sources"][0])
        argv = compile_args[:first_unit] + ["-E", "-P", "./" + func.file_path]
        cache_key = (profile, func.file_path, func.source_sha256)
        if baseline_cache is not None and cache_key in baseline_cache:
            before_out = baseline_cache[cache_key]
        else:
            before_out = _preprocess_unit(argv, before, config, build["timeout_seconds"], profile)
            if baseline_cache is not None:
                # A single preprocessed unit can approach 32 MiB per profile.
                if sum(map(len, baseline_cache.values())) + len(before_out) > 64 * 1024 * 1024:
                    baseline_cache.clear()
                baseline_cache[cache_key] = before_out
        after_out = _preprocess_unit(argv, after, config, build["timeout_seconds"], profile)
        outputs = [before_out, after_out]
        hashes = [hashlib.sha256(data).hexdigest() for data in outputs]
        check = dict(before=hashes[0], after=hashes[1], unchanged=hashes[0] == hashes[1])
        if renames:
            check["equivalent"] = _expanded_rename_matches(*outputs, func.name, renames)
        checks[profile] = check
    return checks
