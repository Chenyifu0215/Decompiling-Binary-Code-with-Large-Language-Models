"""Validate dynamic handoffs before creating a semantic run."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Dict

from dynamic.config import load_config
from dynamic.workspace import digest


def load_upstream_dynamic_run(run_dir: Path) -> Dict[str, object]:
    """加载并校验一次动态修复或上游语义优化运行目录，返回当前阶段所需的只读上下文。"""
    run_dir = Path(run_dir).resolve()
    manifest_path = run_dir / "manifest.json"
    results_path = run_dir / "results.json"
    best_source = run_dir / "best" / "source"
    ref_bin = run_dir / "inputs" / "reference"
    repair_manifest = run_dir / "inputs" / "repair.json"

    for required in (manifest_path, results_path, best_source, ref_bin, repair_manifest):
        if not required.exists():
            raise ValueError(f"upstream dynamic run missing required artifact: {required.name}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    results = json.loads(results_path.read_text(encoding="utf-8"))
    if not isinstance(results, dict) or not isinstance(manifest, dict):
        raise ValueError("invalid upstream JSON objects")
    expected_best_hashes = results.get("best_source_sha256")
    if not isinstance(expected_best_hashes, dict) or not expected_best_hashes:
        raise ValueError("upstream results.json missing best_source_sha256")

    # 校验 best/source 与 results.json 记录一致（注意：不是 manifest.source_sha256）
    if results.get("status") not in ("TEST_VALIDATED", "REPAIR_TESTS_PASSED", "SEMANTIC_VALIDATED", "DEV_VALIDATED"):
        raise ValueError("upstream run did not pass")
    fixed = (manifest_path, results_path, best_source.parent, best_source, ref_bin.parent, ref_bin, repair_manifest)
    if any(p.is_symlink() for p in fixed) or any(p.is_symlink() for p in best_source.rglob("*")):
        raise ValueError("upstream artifacts must not be symlinks")

    actual_hashes = {
        p.relative_to(best_source).as_posix(): digest(p)
        for p in sorted(best_source.rglob("*"))
        if p.is_file()
    }
    if actual_hashes != expected_best_hashes:
        raise ValueError("best/source SHA-256 mismatch against upstream results.json")

    if digest(ref_bin) != manifest.get("reference_sha256"):
        raise ValueError("inputs/reference SHA-256 mismatch against upstream manifest.json")
    if digest(repair_manifest) != manifest.get("repair_manifest_sha256"):
        raise ValueError("inputs/repair.json SHA-256 mismatch against upstream manifest.json")

    config = manifest.get("config")
    if not isinstance(config, dict):
        raise ValueError("upstream config missing")
    config.update(target={"source_dir": str(best_source), "reference_binary": str(ref_bin)},
                  tests={"repair_manifest": str(repair_manifest)}, repair={},
                  artifacts={"output_dir": str(run_dir / "unused")})
    with TemporaryDirectory() as temp:
        path = Path(temp) / "config.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        config = load_config(path)

    return {
        "reference_sha256": manifest["reference_sha256"],
        "repair_manifest_sha256": manifest["repair_manifest_sha256"],
        "upstream_run_dir": str(run_dir),
        "upstream_status": results.get("status"),
        "config": config,
        "best_source_dir": best_source,
        "best_source_sha256": actual_hashes,
        "reference_binary": ref_bin,
        "repair_manifest": repair_manifest,
    }


def settings(args):
    from dynamic_repair import validate_result_path

    upstream = load_upstream_dynamic_run(args.dynamic_run) if args.dynamic_run else None
    config = upstream["config"] if upstream else load_config(args.config)
    if args.operations not in ("rename_local", "add_comments"):
        raise ValueError("operation has no registered verifier")
    if not config["tests"]["repair_manifest"] or not config["target"]["reference_binary"]:
        raise ValueError("reference_binary and repair_manifest required")
    if (args.mode == "replay") != bool(args.replay_file):
        raise ValueError("--replay-file must be supplied only and always in replay mode")
    validate_result_path(args.result_file, config, args.config, args.evaluation_manifest)
    output = Path(args.output).resolve()
    protected = [Path(config["target"]["source_dir"])]
    if upstream:
        protected.append(Path(upstream["upstream_run_dir"]))
    for destination in (output, args.result_file):
        if destination:
            path = Path(destination).resolve()
            if any(path.is_relative_to(parent) for parent in protected):
                raise ValueError("cannot write into source or upstream")
            if args.replay_file and path == Path(args.replay_file).resolve():
                raise ValueError("cannot overwrite replay")
    if args.evaluation_manifest:
        for other in (args.replay_file, *config["tests"].values()):
            if other and digest(other) == digest(args.evaluation_manifest):
                raise ValueError("independent evaluation must use separate inputs")
    config["repair"].update(max_completion_tokens=args.max_completion_tokens,
                            max_llm_calls=args.max_llm_calls, max_total_tokens=args.max_total_tokens,
                            max_attempts=args.max_attempts, max_total_seconds=args.max_seconds,
                            proposer=args.mode, replay_file=None)
    config["artifacts"].update(output_dir=str(output),
                               keep_rejected_candidates=bool(getattr(args, "keep_rejected_candidates", False)))
    return config, upstream
