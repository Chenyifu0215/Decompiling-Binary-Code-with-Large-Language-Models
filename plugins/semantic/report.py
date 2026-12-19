"""Render only escaped data, without scripts or external resources."""
from html import escape
import json
from collections import Counter

from build_utils import write_json_atomic


def finish(root, result, elapsed, usage):
    counts = Counter(row["status"] for row in result["attempts"])
    reverted = bool(result.get("reverted_to_baseline"))
    renamed = sum(len(row.get("renames", [])) for row in result["attempts"])
    commented = sum(bool(row.get("comments")) for row in result["attempts"])
    metrics = dict(commented_functions_count=commented,
                   active_commented_functions_count=0 if reverted else commented,
                   attempted_functions=sum(counts.values()), accepted_attempts=counts["ACCEPTED"],
                   rejected_attempts=counts["REJECTED"], skipped_attempts=counts["SKIPPED"],
                   model_error_attempts=counts["MODEL_ERROR"],
                   renamed_symbols_count=renamed, active_renamed_symbols_count=0 if reverted else renamed,
                   reverted_to_baseline=reverted,
                   eval_regressed_reverts=int(result["status"] == "EVAL_REGRESSED"),
                   elapsed_seconds=elapsed, llm_usage=usage)
    result["metrics"] = metrics
    write_json_atomic(root / "results.json", result)
    html = ['<!doctype html><meta charset="utf-8"><title>语义优化报告</title>',
            '<style>body{max-width:1080px;margin:auto;font:16px system-ui}pre{white-space:pre-wrap;'
            'overflow-wrap:anywhere;background:#eff4f8;padding:1em}</style>',
            f'<h1>{escape(result["status"])}</h1><p>{escape(result["reason"])}</p>',
            ('<p style="background:#fff3cd;padding:1em"><strong>最终已回退至基线快照。'
             '以下改名或注释均未保留在 best/source 中。</strong></p>' if reverted else ''),
            '<p>验证范围仅限已执行的用例。</p>',
            '<pre>' + escape(json.dumps(metrics, indent=2)) + '</pre>']
    operations = {row.get("operation") for row in result["attempts"]}
    operations.add(result.get("operation"))
    for operation, field in (("rename_local", "renames"), ("add_comments", "comments")):
        if operation not in operations and not any(row.get(field) for row in result["attempts"]):
            continue
        with (root / f"accepted_{field}.jsonl").open("w", encoding="utf-8") as log:
            for row in result["attempts"]:
                for item in row.get(field, []):
                    entry = dict(item, file=row["file"], function=row["function"],
                                 attempt=row["attempt"], active_in_best=not reverted)
                    log.write(json.dumps(entry, ensure_ascii=False) + "\n")
    for row in result["attempts"]:
        diff = root / "attempts" / row["attempt"] / "patch.diff"
        html.append('<h2>' + escape(f'{row["attempt"]} {row["file"]} · {row["function"]}') + '</h2>')
        html.append('<pre>' + escape(json.dumps(row, ensure_ascii=False, indent=2)) + '</pre>')
        if diff.exists():
            html.append('<pre>' + escape(diff.read_text(encoding="utf-8")) + '</pre>')
    (root / "report.html").write_text("\n".join(html), encoding="utf-8")
