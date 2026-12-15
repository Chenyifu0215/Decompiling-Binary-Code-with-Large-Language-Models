"""Standalone, escaped HTML and machine-readable result files."""
import html
import json

from .workspace import write_json


def case_counts(cases):
    if not cases:
        return None
    return {"passed": sum(row["passed"] for row in cases.values()), "total": len(cases)}


def run_metrics(result):
    before = result.get("baseline_results") or {}
    after = result.get("repair_results") or {}
    comparable = [cid for cid, row in before.items() if row["passed"] and cid in after]
    return {
        "baseline_compile_error_count": sum(len(rows) for rows in (result.get("baseline_compile_errors") or {}).values()),
        "llm_usage": result.get("llm_usage"),
        "baseline_compiled": result.get("baseline_compiled"),
        "baseline_cases": case_counts(before),
        "repair_cases": case_counts(after),
        "independent_cases": case_counts(result.get("evaluation_results")),
        "fixed_regression_count": len(result.get("fixed_regression_cases", [])),
        "regressed_cases": sum(not after[cid]["passed"] for cid in comparable),
        "baseline_passed_cases_compared": len(comparable),
        "attempts": len(result["attempts"]),
        "accepted_attempts": result["accepted_count"],
        "exploratory_attempts": sum(bool(row.get("explored")) for row in result["attempts"]),
        "compile_retries": sum(row.get("compile_retries", 0) for row in result["attempts"]),
        "elapsed_seconds": result.get("elapsed_seconds"),
    }


def write_report(root, result):
    result["metrics"] = metrics = run_metrics(result)
    write_json(root / "results.json", result)
    payload = html.escape(json.dumps(result, ensure_ascii=False, indent=2))
    def escape(value):
        return html.escape(str(value))

    summaries = []
    for label, key in (("修复前", "baseline_cases"), ("修复后", "repair_cases"), ("独立评估", "independent_cases")):
        counts = metrics[key]
        value = "%d/%d" % (counts["passed"], counts["total"]) if counts else "未完成"
        summaries.append(f"<li>{label}：{value}</li>")
    summaries.append("<li>固定回归用例：%d；接受候选：%d/%d</li>" % (
        metrics["fixed_regression_count"], metrics["accepted_attempts"], metrics["attempts"]))
    for profile, errors in (result.get("baseline_compile_errors") or {}).items():
        detail = "未定位到工程源码，请查看编译日志"
        if errors:
            first = errors[0]
            detail = f'{first["file"]}:{first["line"]}:{first["col"]} {first["message"]}'
        summaries.append(f"<li>基线编译失败（{escape(profile)}，定位到 {len(errors)} 条错误） {escape(detail)}</li>")
    rows = []
    for label, key in (("修复前", "baseline_results"), ("修复后", "repair_results"), ("独立评估", "evaluation_results")):
        cases = result.get(key) or {}
        for cid, row in cases.items():
            issues = [p + ": " + ", ".join(row[p]["issues"]) for p in ("normal", "instrumented") if row[p]["issues"]]
            if any(not row[p]["matches_reference"] for p in ("normal", "instrumented")):
                issues.append("与参考行为不一致")
            rows.append("<tr>" + "".join("<td>" + escape(v) + "</td>" for v in
                                        (label, cid, "通过" if row["passed"] else "未通过", "; ".join(issues))) + "</tr>")
    attempts = []
    for row in result["attempts"]:
        number = row["attempt"]
        status = "接受" if row["accepted"] else "探索" if row.get("explored") else "拒绝"
        cost = []
        if "elapsed_seconds" in row:
            cost.append(f'{row["elapsed_seconds"]:.3f} 秒')
        usage = row.get("llm_delta")
        if usage:
            cost.append(f'输入 {usage.get("prompt_tokens", 0)} / 输出 {usage.get("completion_tokens", 0)} tokens')
        suffix = "（" + "，".join(cost) + "）" if cost else ""
        attempts.append(f'<li><a href="attempts/{number:04d}/decision.json">候选 {number:d}</a>'
                        f'{escape(suffix)} {status} — {escape(row["reason"])}</li>')
    content = """<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>动态修复报告</title><style>body{font:16px system-ui;max-width:1100px;margin:40px auto;padding:0 24px;color:#172433}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f3f5f8;padding:20px}a{color:#165abc}
table{border-collapse:collapse;width:100%;margin:24px 0}th,td{text-align:left;border-bottom:1px solid #ddd;padding:12px}
strong{background:#e8eef9;padding:5px 12px;border-radius:6px}td:last-child{overflow-wrap:anywhere}li{margin:12px 0}</style>
<h1>动态修复报告</h1><p>状态：<strong>STATUS</strong></p>
<p>REASON</p>
<p>测试通过仅说明已执行的用例通过，不构成程序语义等价证明。</p>
<p><a href="results.json">完整 JSON</a> · <a href="manifest.json">运行清单</a> · <a href="best/">最佳工程</a></p>
<h2>用例统计</h2><ul>METRICS</ul>
<table><thead><tr><th>阶段</th><th>用例</th><th>结果</th><th>问题</th></tr></thead><tbody>ROWS</tbody></table>
<h2>补丁决策</h2><ol>ATTEMPTS</ol>
<details><summary>完整结果（stdout/stderr 使用 base64 保存原始字节）</summary><pre>PAYLOAD</pre></details></html>"""
    # Replace template markers before inserting user-controlled content.
    import string
    for marker in ("STATUS", "REASON", "METRICS", "ROWS", "ATTEMPTS", "PAYLOAD"):
        content = content.replace(marker, "${" + marker + "}")
    content = string.Template(content).substitute(STATUS=escape(result["status"]), REASON=escape(result["reason"]),
                                                  METRICS="".join(summaries), ROWS="".join(rows),
                                                  ATTEMPTS="".join(attempts), PAYLOAD=payload)
    (root / "report.html").write_text(content, encoding="utf-8")
