"""Fast offline unit tests for Group 5 dynamic diagnostics and per-attempt observability.

Designed to run in <0.5s with zero network calls and without invoking ASan/LSan processes.
"""

import json
from pathlib import Path
import pytest

import llm
from eval_dynamic_metrics import summarize
from dynamic import controller, report


def _fake_elf(path: Path):
    # Minimal 20-byte Linux x86-64 ET_EXEC header so controller ELF check passes.
    header = bytearray(64)
    header[0:6] = b"\x7fELF\x02\x01"
    header[16:18] = (2).to_bytes(2, "little")   # ET_EXEC
    header[18:20] = (62).to_bytes(2, "little")  # EM_X86_64
    path.write_bytes(bytes(header))


@pytest.fixture
def config(monkeypatch, tmp_path):
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "main.c").write_text("int main(void) { return missing_var; }\n", encoding="utf-8")
    ref_bin = tmp_path / "ref.elf"
    _fake_elf(ref_bin)
    repair_manifest = tmp_path / "repair.json"
    repair_manifest.write_text(
        json.dumps({"schema_version": 1, "cases": [{"id": "c1", "args": [], "stdin": ""}]}),
        encoding="utf-8",
    )

    config = {
        "schema_version": 1,
        "project_id": "demo_blocked",
        "target": {"source_dir": str(src_dir), "reference_binary": str(ref_bin)},
        "build": {"compiler": "gcc", "sources": ["main.c"], "force_include": [], "libraries": [], "timeout_seconds": 30},
        "execution": {"timeout_seconds": 3, "instrumented_timeout_seconds": 5, "max_output_bytes": 65536,
                      "reference_repeats": 2, "compare_stderr": False, "environment": {}},
        "tests": {"repair_manifest": str(repair_manifest), "regression_manifest": None},
        "repair": {"proposer": "none", "replay_file": None, "max_attempts": 1, "max_compile_retries": 0,
                   "allow_functional_exploration": False, "max_no_progress": 1, "max_llm_calls": 1,
                   "max_total_tokens": 1000, "max_completion_tokens": 200, "max_files_per_patch": 1,
                   "max_total_seconds": 60},
        "artifacts": {"output_dir": str(tmp_path / "runs"), "keep_rejected_candidates": False},
    }

    monkeypatch.setattr(controller, "preflight", lambda _cfg, _root: "gcc 13.0")
    monkeypatch.setattr(controller, "collect_reference", lambda _ref, _cases, _cfg: ({"c1": {}}, {}))

    return config


def test_static_blocked_records_structured_compile_errors(monkeypatch, config):
    import base64
    err_b64 = base64.b64encode(b"main.c:1:25: error: 'missing_var' undeclared <script>\n").decode("ascii")
    monkeypatch.setattr(
        controller,
        "compile_profiles",
        lambda _src, _out, _cfg: {
            "normal": {"ok": False, "stderr": err_b64, "stdout": "", "exit_code": 1},
            "instrumented": {"ok": False, "stderr": err_b64, "stdout": "", "exit_code": 1},
        },
    )

    res = controller.run(config, progress=lambda _m: None)
    assert res["status"] == "STATIC_BLOCKED"
    assert "baseline_compile_errors" in res
    assert res["baseline_compile_errors"]["normal"]
    assert res["metrics"]["baseline_compile_error_count"] >= 1

    html_text = (Path(res["run_dir"]) / "report.html").read_text(encoding="utf-8")
    assert "STATIC_BLOCKED" in html_text
    visible = html_text.split("<details>")[0]
    assert "main.c:1:25" in visible and "missing_var" in visible
    assert "&lt;script&gt;" in visible and "<script>" not in html_text
    assert summarize([res])["baseline_dual_compile_rate"]["rate"] == 0


def test_report_metrics_and_html_include_attempt_elapsed_and_llm_usage(tmp_path):
    result = {
        "schema_version": 1,
        "project_id": "demo_metrics",
        "run_dir": str(tmp_path),
        "status": "PARTIAL",
        "reason": "attempt budget exhausted",
        "baseline_compiled": True,
        "baseline_results": {"c1": {"passed": False, "normal": {"issues": [], "matches_reference": False},
                                    "instrumented": {"issues": [], "matches_reference": False}}},
        "repair_results": {"c1": {"passed": False, "normal": {"issues": [], "matches_reference": False},
                                  "instrumented": {"issues": [], "matches_reference": False}}},
        "evaluation_results": None,
        "attempts": [{
            "attempt": 1,
            "accepted": False,
            "reason": "no improvement",
            "elapsed_seconds": 1.25,
            "llm_delta": {"calls": 1, "cache_hits": 0, "prompt_tokens": 120, "completion_tokens": 45},
        }],
        "accepted_count": 0,
        "llm_requests": 1,
        "reserved_tokens": 500,
        "llm_usage": {"calls": 1, "cache_hits": 0, "prompt_tokens": 120, "completion_tokens": 45},
        "elapsed_seconds": 2.5,
    }
    report.write_report(tmp_path, result)
    saved = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert saved["metrics"]["llm_usage"]["prompt_tokens"] == 120
    assert saved["metrics"]["baseline_compile_error_count"] == 0
    html_text = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "1.250 秒" in html_text.split("<details>")[0]


@pytest.fixture
def mock_builds(monkeypatch):
    def compile_profiles(source, out, cfg):
        for profile in ("normal", "instrumented"):
            (out / profile).mkdir()
            (out / profile / "program").touch()
        return {name: {"ok": True} for name in ("normal", "instrumented")}

    monkeypatch.setattr(controller, "compile_profiles", compile_profiles)


def test_failed_attempts_save_separate_usage_and_total(config, monkeypatch, mock_builds):
    config["repair"].update(proposer="llm", max_attempts=2, max_no_progress=2,
                            max_total_tokens=100000, max_llm_calls=2)

    profile = {"issues": [], "matches_reference": False}
    cases = {"c1": {"passed": False, "normal": profile, "instrumented": profile}}
    monkeypatch.setattr(controller, "evaluate", lambda *_: cases)
    monkeypatch.setattr(controller, "make_evidence", lambda *a, **kw: {})
    monkeypatch.setenv("LLM_API_KEY", "offline")

    def reject(self, *_):
        with self._stats_lock:
            self.stats["calls"] += 1
            self.stats["prompt_tokens"] += 25
        raise ValueError("invalid proposal")

    monkeypatch.setattr(llm.LLMProposer, "propose_runtime_fix", reject)
    result = controller.run(config, progress=lambda _: None)
    assert result["status"] == "NO_PROGRESS"
    assert result["metrics"]["llm_usage"]["prompt_tokens"] == 50
    assert summarize([result])["total_attempts"] == 2
    for row in result["attempts"]:
        path = Path(result["run_dir"]) / "attempts" / f'{row["attempt"]:04d}' / "decision.json"
        assert json.loads(path.read_text(encoding="utf-8")) == row
        assert row["elapsed_seconds"] >= 0
        assert row["llm_delta"]["prompt_tokens"] == 25
        assert row["llm_delta"]["calls"] == 1


def test_heldout_after_passing_baseline_without_proposer(config, mock_builds, tmp_path, monkeypatch):
    heldout = tmp_path / "evaluation.json"
    heldout.write_text(json.dumps({"schema_version": 1, "cases": [{"id": "independent", "args": ["2"]}]}))

    def evaluate(builds, cases, expected, cfg):
        profile = {"issues": [], "matches_reference": True}
        return {case["id"]: {"passed": True, "normal": profile, "instrumented": profile} for case in cases}

    monkeypatch.setattr(controller, "evaluate", evaluate)
    result = controller.run(config, heldout, progress=lambda _: None)
    assert result["status"] == "TEST_VALIDATED"
    assert list(result["evaluation_results"]) == ["independent"]
    assert result["metrics"]["llm_usage"] is None
    assert result["attempts"] == []
