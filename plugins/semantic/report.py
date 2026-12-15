"""Render only escaped data, without scripts or external resources."""
from html import escape
import json
from collections import Counter

from build_utils import write_json_atomic


def finish(root, result, elapsed, usage):
    counts = Counter(row["status"] for row in result["attempts"])
    metrics = dict(attempted_functions=sum(counts.values()), accepted_attempts=counts["ACCEPTED"],
                   rejected_attempts=counts["REJECTED"], skipped_attempts=counts["SKIPPED"],
                   model_error_attempts=counts["MODEL_ERROR"],
                   renamed_symbols_count=sum(len(row.get("renames", [])) for row in result["attempts"]),
                   eval_regressed_reverts=int(result["status"] == "EVAL_REGRESSED"),
                   elapsed_seconds=elapsed, llm_usage=usage)
    result["metrics"] = metrics
    write_json_atomic(root / "results.json", result)
    html = ['<!doctype html><meta charset="utf-8"><title>语义优化报告</title>',
            '<style>body{max-width:1080px;margin:auto;font:16px system-ui}pre{white-space:pre-wrap;'
            'overflow-wrap:anywhere;background:#eff4f8;padding:1em}</style>',
            f'<h1>{escape(result["status"])}</h1><p>{escape(result["reason"])}</p>',
            '<p>仅验证已执行的用例。以下记录包含最终回退前的尝试。</p>',
            '<pre>' + escape(json.dumps(metrics, indent=2)) + '</pre>']
    with (root / "accepted_renames.jsonl").open("w", encoding="utf-8") as log:
        for row in result["attempts"]:
            for rename in row.get("renames", []):
                log.write(json.dumps(dict(rename, file=row["file"], function=row["function"],
                                          attempt=row["attempt"]), ensure_ascii=False) + "\n")
            diff = root / "attempts" / row["attempt"] / "patch.diff"
            html.append('<h2>' + escape(f'{row["attempt"]} {row["file"]} · {row["function"]}') + '</h2>')
            html.append('<pre>' + escape(json.dumps(row, ensure_ascii=False, indent=2)) + '</pre>')
            if diff.exists():
                html.append('<pre>' + escape(diff.read_text(encoding="utf-8")) + '</pre>')
    (root / "report.html").write_text("\n".join(html), encoding="utf-8")
