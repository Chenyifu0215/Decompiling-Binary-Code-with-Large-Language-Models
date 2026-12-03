"""Summarize saved dynamic repair runs without reopening test inputs or binaries."""
import argparse
from collections import Counter
import json
from pathlib import Path


def fraction(numerator, denominator):
    return {"numerator": numerator, "denominator": denominator,
            "rate": numerator / denominator if denominator else None}


def summarize(runs):
    metrics = [run["metrics"] for run in runs]
    compiled = [m for m in metrics if m["baseline_compiled"] is not None]
    evaluated = [m for m in metrics if m["independent_cases"] is not None and m["repair_cases"] is not None]
    repair_passed = [m for m in evaluated if m["repair_cases"]["passed"] == m["repair_cases"]["total"]]
    return {
        "runs": len(runs),
        "statuses": dict(Counter(run["status"] for run in runs)),
        "baseline_dual_compile_rate": fraction(sum(m["baseline_compiled"] for m in compiled), len(compiled)),
        "test_validated_rate_among_evaluated": fraction(sum(
            m["independent_cases"]["passed"] == m["independent_cases"]["total"] for m in repair_passed), len(evaluated)),
        "baseline_passed_case_regression_rate": fraction(sum(m["regressed_cases"] for m in metrics),
                                                         sum(m["baseline_passed_cases_compared"] for m in metrics)),
        "repair_pass_independent_fail_rate": fraction(sum(
            m["independent_cases"]["passed"] < m["independent_cases"]["total"] for m in repair_passed), len(repair_passed)),
        "false_rejection_rate": None,
        "total_attempts": sum(m.get("attempts", 0) for m in metrics),
        "total_compile_retries": sum(m.get("compile_retries", 0) for m in metrics),
        "total_llm_requests": sum(run.get("llm_requests", 0) for run in runs),
        "average_elapsed_seconds": mean(m.get("elapsed_seconds") for m in metrics),
    }


def mean(values):
    available = [value for value in values if value is not None]
    return sum(available) / len(available) if available else None


def format_markdown(summary):
    rows = [("样本数", summary["runs"])]
    for label, key in (
        ("初始双构建通过率", "baseline_dual_compile_rate"),
        ("已执行独立评估的运行中，修复集和独立集均通过的比例", "test_validated_rate_among_evaluated"),
        ("基线通过用例回归率", "baseline_passed_case_regression_rate"),
        ("修复集通过但独立集失败的比例", "repair_pass_independent_fail_rate"),
    ):
        count = summary[key]
        ratio = f'{count["numerator"]}/{count["denominator"]}'
        value = f'{count["rate"]:.2%}' if count["rate"] is not None else "不可计算"
        rows.append((label, f"{value}（{ratio}）"))
    elapsed = summary["average_elapsed_seconds"]
    rows.extend([
        ("误拒绝率", "不可计算（无真值标注）"),
        ("总候选轮数", summary["total_attempts"]),
        ("总编译重试次数", summary["total_compile_retries"]),
        ("总模型调用次数", summary["total_llm_requests"]),
        ("平均运行耗时", f"{elapsed:.3f} s" if elapsed is not None else "不可计算"),
    ])
    return "\n".join(["| 指标 | 数值 |", "| --- | --- |"] +
                     [f"| {label} | {value} |" for label, value in rows])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", type=Path, help="results.json files or directories containing runs")
    parser.add_argument("--markdown", action="store_true", help="output a Markdown summary table")
    args = parser.parse_args(argv)
    paths = set()
    for path in args.paths:
        if path.is_dir():
            paths.update(child.resolve() for child in path.rglob("results.json"))
        elif path.is_file():
            paths.add(path.resolve())
        else:
            parser.error(f"{path}: no such file or directory")
    if not paths:
        parser.error("no results.json files found")
    runs = []
    for path in sorted(paths):
        try:
            run = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(run.get("metrics"), dict):
                parser.error(f"{path} has no V2 metrics; use a directory of V2 runs")
            runs.append(run)
        except (AttributeError, OSError, ValueError) as exc:
            parser.error(f"{path}: {exc}")
    summary = summarize(runs)
    print(format_markdown(summary) if args.markdown else json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
