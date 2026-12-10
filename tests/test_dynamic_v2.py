"""V2 evidence and fixed-regression tests; no external provider required."""
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from test_dynamic import project  # noqa: F401 - shared pytest fixture
from eval_dynamic_metrics import main as metrics_main, summarize

from dynamic import controller
from dynamic.diagnostics import parse_compile_errors, parse_locations
from dynamic.evidence import make_evidence, output_file_difference, output_preview
from dynamic.runner import encode


def test_diagnostics_resolve_only_known_unambiguous_paths():
    text = ("    #0 0xABC in compute /snapshot/main.c:430:8\n"
            "    #1 0xdef in __libc_start_main /usr/lib/start.c:19\n"
            "main.c:430:8: runtime error: example\n"
            "common.h:6:2: error: example\n"
            "src/common.h:13:2: warning: example")
    assert parse_locations(text, ["main.c", "src/common.h", "inc/common.h"], Path("/snapshot")) == [
        {"file": "main.c", "line": 430, "function": "compute", "kind": "stack"},
        {"file": "src/common.h", "line": 13, "function": None, "kind": "diagnostic"},
    ]


def test_compile_errors_only_map_to_candidate_snapshot():
    text = ("/snapshot/main.c:19:7: error: expected expression\n"
            "common.h:4:2: error: ambiguous\n"
            "/usr/include/stdio.h:3: fatal error: external\n"
            "main.c:20: warning: not a compiler error")
    assert parse_compile_errors(text, ["main.c", "src/common.h", "inc/common.h"], Path("/snapshot")) == [
        {"file": "main.c", "line": 19, "col": 7, "kind": "error", "message": "expected expression"},
    ]


def test_evidence_focuses_late_source_and_reports_byte_offset(tmp_path):
    source = tmp_path / "main.c"
    source.write_text("/* padding */\n" * 2500 + "int value = 7;\n")
    expected = {"sample": {"stdout": encode("你好!\n".encode())}}
    observed = {"result": {"stdout": encode("你好?\n".encode()), "stderr": encode(b"main.c:2501:3: runtime error: example"),
                           "exit_code": 1}, "issues": ["sanitizer:undefined-behavior"]}
    row = {"passed": False, "normal": observed, "instrumented": observed}
    evidence = make_evidence(tmp_path, {"main.c": "hash"}, [{"id": "sample"}], expected, {"sample": row}, history=list(range(5)))
    diff = evidence["failures"]["sample"]
    assert diff["expected"]["stdout"] == "你好!\n"
    assert diff["observed"]["normal"]["stdout_diff"] == {
        "first_different_byte": 6, "expected_bytes": 8, "observed_bytes": 8}
    assert "2501: int value = 7;" in evidence["sources"]["main.c"]["text"]
    assert "1: /* padding */" not in evidence["sources"]["main.c"]["text"].splitlines()
    assert evidence["previous_attempts"] == [2, 3, 4]


def test_binary_and_truncated_previews():
    assert output_preview(encode(b"\x00\xff"))["hex_preview"] == "00ff"
    assert output_preview(encode(b"abcdef"), 3) == {
        "preview": "abc", "truncated": True, "original_bytes": 6, "hex_preview": "616263646566"}


@pytest.mark.parametrize("key", ["repair_manifest", "regression_manifest"])
@pytest.mark.parametrize("alias", ["same", "hardlink", "copy"])
def test_heldout_alias_rejected_before_parsing(project, monkeypatch, key, alias):
    directory, config = project
    heldout = directory / "evaluation.json"
    candidate = heldout if alias == "same" else directory / "alias.json"
    if alias == "hardlink":
        candidate.hardlink_to(heldout)
    elif alias == "copy":
        shutil.copyfile(heldout, candidate)
    config["tests"][key] = str(candidate)
    original = controller.load_cases

    def guard(path):
        assert Path(path) not in (heldout, candidate)
        return original(path)

    monkeypatch.setattr(controller, "load_cases", guard)
    result = controller.run(config, heldout, progress=lambda _: None)
    assert "cannot be the independent evaluation manifest" in result["reason"]
    assert not result["attempts"]


def test_fixed_regression_gates_replay_and_records_rejection(project):
    directory, config = project
    extra = directory / "regression.json"
    extra.write_text(json.dumps({"schema_version": 1, "cases": [{"id": "fixed_four", "args": ["4"]}]}))
    config["tests"]["regression_manifest"] = str(extra)
    fix = {"op": "replace", "file": "main.c", "old": "i <= n", "new": "i < n"}
    overfit = {"op": "replace", "file": "main.c", "old": 'printf("%d\\n", values[n - 1]);',
               "new": 'printf("%d\\n", n == 4 ? 99 : values[n - 1]);'}
    (directory / "replay.json").write_text(json.dumps([[fix, overfit], [fix]]))
    result = controller.run(config, directory / "evaluation.json", progress=lambda _: None)
    assert result["status"] == "TEST_VALIDATED", result["reason"]
    assert result["fixed_regression_cases"] == ["fixed_four"]
    assert [r["accepted"] for r in result["attempts"]] == [False, True]
    assert "fixed_four" in result["attempts"][0]["reason"]
    path = Path(result["run_dir"]) / "attempts/0002/evidence.json"
    audit = json.loads(path.read_text())
    assert len(audit["previous_attempts"]) == 1
    assert "fixed_four" in audit["previous_attempts"][0]["rejection_reason"]
    assert "heldout_five" not in path.read_text()
    saved = json.loads((path.parents[2] / "results.json").read_text())
    assert saved["metrics"]["repair_cases"] == {"passed": 4, "total": 4}
    assert saved["metrics"]["independent_cases"] == {"passed": 2, "total": 2}
    assert saved["metrics"]["fixed_regression_count"] == 1
    assert "固定回归用例：1；接受候选：1/2" in (path.parents[2] / "report.html").read_text()
    aggregate = summarize([saved])
    assert aggregate["test_validated_rate_among_evaluated"] == {"numerator": 1, "denominator": 1, "rate": 1.0}
    assert aggregate["baseline_passed_case_regression_rate"]["rate"] == 0.0
    assert aggregate["false_rejection_rate"] is None


@pytest.mark.parametrize("budget, expected_retries, expected_status", [
    (1, 1, "NO_PROGRESS"), (2, 2, "TEST_VALIDATED"),
])
def test_offline_compile_retry_budget(project, budget, expected_retries, expected_status):
    directory, config = project
    source = directory / "source/main.c"
    original = source.read_bytes()
    config["repair"]["max_compile_retries"] = budget

    def replace(old, new):
        return {"op": "replace", "file": "main.c", "old": old, "new": new}

    entry = {"patches": [replace("i <= n", "i < n + @")], "compile_retries": [
        [replace("i < n + @", "i < n + #")], [replace("i < n + #", "i < n")],
    ]}
    (directory / "replay.json").write_text(json.dumps([entry]))
    result = controller.run(config, directory / "evaluation.json", progress=lambda _: None)
    assert result["status"] == expected_status, result["reason"]
    assert len(result["attempts"]) == 1
    assert result["metrics"]["compile_retries"] == expected_retries
    root = Path(result["run_dir"])
    builds = root / "attempts/0001/compile"
    assert not (builds / "0000/source").exists()
    assert json.loads((builds / "0000/normal/build.json").read_text())["ok"] is False
    diagnostics = json.loads((builds / "0000/compile_errors.json").read_text())
    assert diagnostics["normal"] and all(row["file"] == "main.c" for row in diagnostics["normal"])
    if budget == 2:
        assert not (builds / f"{expected_retries:04d}/compile_errors.json").exists()
    assert (builds / f"{expected_retries:04d}/normal/build.json").is_file()
    assert source.read_bytes() == original
    if budget == 1:
        assert (root / "best/source/main.c").read_bytes() == original
    else:
        assert "i < n" in (root / "best/source/main.c").read_text()


@pytest.mark.parametrize("endpoint, retries, calls_limit, expected_calls, expected_status", [
    (True, 1, 3, 3, "TEST_VALIDATED"),
    (True, 1, 2, 2, "NO_PROGRESS"),
    (True, 0, 3, 2, "NO_PROGRESS"),
    (False, 1, 3, 2, "NO_PROGRESS"),
])
def test_llm_compile_feedback_and_history(project, monkeypatch, endpoint, retries, calls_limit,
                                          expected_calls, expected_status):
    import llm

    directory, config = project
    original = (directory / "source/main.c").read_bytes()
    monkeypatch.setenv("LLM_API_KEY", "mock-key")
    if endpoint:
        monkeypatch.setenv("LLM_BASE_URL", "http://model.invalid/v1")
    else:
        monkeypatch.delenv("LLM_BASE_URL", raising=False)
    monkeypatch.setattr(llm.urllib.request, "urlopen", lambda *a, **k: pytest.fail("network is forbidden"))
    config["repair"].update(proposer="llm", max_attempts=2, max_compile_retries=retries,
                            max_llm_calls=calls_limit, max_total_tokens=100000)
    requests = []

    def chat(self, prompt, user, max_tokens):
        evidence = json.loads(user)
        requests.append((prompt, evidence, max_tokens))
        if prompt == llm.RUNTIME_COMPILE_PROMPT:
            old, new = "i < n + @", "i < n"
        elif len(requests) == 1:
            return {"patches": []}
        else:
            old, new = "i <= n", "i < n + @"
        return {"patches": [{"op": "replace", "file": "main.c", "old": old, "new": new}]}

    monkeypatch.setattr(llm.LLMProposer, "_chat_json", chat)
    result = controller.run(config, directory / "evaluation.json", progress=lambda _: None)
    assert result["status"] == expected_status, result["reason"]
    assert result["llm_requests"] == len(requests) == expected_calls
    assert all("heldout_five" not in json.dumps(e) for _, e, _ in requests)
    second = requests[1][1]
    if endpoint:
        assert second["previous_attempts"][0]["attempt_id"] == 1
    else:
        assert "previous_attempts" not in second
    assert (directory / "source/main.c").read_bytes() == original
    if expected_calls == 3:
        prompt, evidence, _ = requests[2]
        assert prompt == llm.RUNTIME_COMPILE_PROMPT
        root = Path(result["run_dir"])
        saved = root / "attempts/0002/compile/0000/compile_errors.json"
        assert evidence["compile_errors"] == json.loads(saved.read_text())
        assert evidence["compile_errors"]["normal"][0]["file"] == "main.c"
        assert "i < n + @" in evidence["patch_diff"]
        assert "i < n + @" in evidence["sources"]["main.c"]["text"]
        assert evidence["previous_attempts"] == second["previous_attempts"]
    assert result["metrics"]["compile_retries"] == (1 if expected_calls == 3 else 0)


def test_extended_feedback_uses_explicit_endpoint_without_redirects(monkeypatch):
    import io
    from urllib.error import HTTPError

    import llm

    monkeypatch.setenv("LLM_BASE_URL", "https://model.invalid/v1/")
    monkeypatch.setenv("LLM_API_KEY", "mock-key")
    monkeypatch.setattr(llm, "_CACHE_ENABLED", False)
    monkeypatch.setattr(llm.urllib.request, "urlopen", lambda *a, **k: pytest.fail("network is forbidden"))
    requests = []

    def build_opener(handler):
        def open_request(request, timeout):
            requests.append(request)
            assert handler().redirect_request(request, None, 302, "Found", {}, "https://other.invalid/") is None
            raise HTTPError(request.full_url, 302, "Found", {}, io.BytesIO())

        return type("MockOpener", (), {"open": staticmethod(open_request)})()

    monkeypatch.setattr(llm.urllib.request, "build_opener", build_opener)
    proposer = llm.LLMProposer()
    evidence = {"previous_attempts": [], "compile_errors": {"normal": []}, "patch_diff": "example"}
    with pytest.raises(HTTPError, match="302"):
        proposer.propose_runtime_compile_fix(evidence, max_tokens=123)
    assert len(requests) == 1
    assert requests[0].full_url == "https://model.invalid/v1/chat/completions"
    body = json.loads(requests[0].data)
    assert body["max_tokens"] == 123
    assert json.loads(body["messages"][1]["content"]) == evidence
    monkeypatch.delenv("LLM_API_KEY")
    with pytest.raises(RuntimeError, match="explicit"):
        proposer.propose_runtime_compile_fix(evidence)
    assert len(requests) == 1


def test_metrics_empty_denominator_is_not_zero_percent():
    aggregate = summarize([])
    assert aggregate["baseline_dual_compile_rate"] == {"numerator": 0, "denominator": 0, "rate": None}
    assert aggregate["repair_pass_independent_fail_rate"]["rate"] is None


def test_batch_metrics_cli_deduplicates_paths_and_renders_markdown(tmp_path, capsys):
    run = tmp_path / "runs" / "one" / "results.json"
    run.parent.mkdir(parents=True)
    run.write_text(json.dumps({"status": "NO_PROGRESS", "llm_requests": 0, "metrics": {
        "baseline_compiled": True, "repair_cases": {"passed": 0, "total": 1},
        "independent_cases": None, "regressed_cases": 0, "baseline_passed_cases_compared": 0,
        "attempts": 2, "compile_retries": 1, "elapsed_seconds": 0.5,
    }}))
    metrics_main([str(tmp_path), str(run)])
    summary = json.loads(capsys.readouterr().out)
    assert summary["runs"] == 1
    assert summary["total_attempts"] == 2
    assert summary["total_compile_retries"] == 1
    assert summary["average_elapsed_seconds"] == 0.5
    assert summary["repair_pass_independent_fail_rate"]["rate"] is None
    metrics_main(["--markdown", str(run)])
    markdown = capsys.readouterr().out
    assert "| 初始双构建通过率 | 100.00%（1/1） |" in markdown
    assert "| 误拒绝率 | 不可计算（无真值标注） |" in markdown


@pytest.mark.parametrize("finish", [False, True])
def test_functional_exploration_preserves_best_and_can_continue(project, finish):
    directory, config = project
    reference = directory / "reference.c"
    reference.write_text('#include <stdio.h>\nint main(void) { puts("ok"); }\n')
    subprocess.run(["gcc", str(reference), "-o", str(directory / "reference")], check=True)
    source = directory / "source/main.c"
    initial = ('#include <stdio.h>\nint main(void) {\n#ifdef __SANITIZE_ADDRESS__\n'
               'puts("bad");\n#else\nputs("ok");\n#endif\n}\n')
    source.write_text(initial)
    flipped = initial.replace('puts("bad");\n#else\nputs("ok");', 'puts("ok");\n#else\nputs("bad");')
    fixed = flipped.replace('puts("bad");', 'puts("ok");')

    def patch(old, new):
        return [{"op": "replace", "file": "main.c", "old": old, "new": new}]

    (directory / "replay.json").write_text(json.dumps([patch(initial, flipped)] + ([patch(flipped, fixed)] if finish else [])))
    config["repair"]["allow_functional_exploration"] = True
    result = controller.run(config, directory / "evaluation.json", progress=lambda _: None)
    root = Path(result["run_dir"])
    assert result["attempts"][0]["explored"] is True
    assert result["attempts"][0]["accepted"] is False
    assert (root / "best/source/main.c").read_text() == (fixed if finish else initial)
    assert source.read_text() == initial
    assert result["status"] == ("TEST_VALIDATED" if finish else "NO_PROGRESS")
    if finish:
        assert result["attempts"][1]["base_artifact"] == "attempts/0001"


def test_ordered_output_differences():
    assert output_file_difference(["entry", "branch", "exit"], {"entry": 1, "branch": 2, "exit": 3},
                                  {"entry": 1, "branch": 4, "exit": 5}) == {
        "last_matching_file": "entry", "first_different_file": "branch", "expected": 2, "observed": 4}



def test_checkpoint_diff_stays_local_and_tracks_first_difference(project):
    directory, config = project
    reference = directory / "reference.c"
    correct = ("#include <stdio.h>\n"
               'int main(void) { FILE *a = fopen("entry", "w"); if (!a) return 1; fputs("ready", a); fclose(a); '
               'FILE *b = fopen("branch", "w"); if (!b) return 1; fputs("negative", b); fclose(b); return 0; }\n')
    reference.write_text(correct)
    subprocess.run(["gcc", str(reference), "-o", str(directory / "reference")], check=True)
    (directory / "source/main.c").write_text(correct.replace('"negative"', '"nonnegative"'))
    repair = Path(config["tests"]["repair_manifest"])
    repair.write_text(json.dumps({"schema_version": 1, "cases": [
        {"id": "checkpoints", "args": ["trace"], "output_files": ["entry", "branch"]},
    ]}))
    (directory / "replay.json").write_text(json.dumps([[{
        "op": "replace", "file": "main.c", "old": '\"nonnegative\"', "new": '\"negative\"',
    }]]))
    result = controller.run(config, directory / "evaluation.json", progress=lambda _: None)
    assert result["status"] == "TEST_VALIDATED", result["reason"]
    evidence = json.loads((Path(result["run_dir"]) / "attempts/0001/evidence.json").read_text())
    diff = evidence["ordered_output_differences"]["checkpoints"]["normal"]
    assert (diff["last_matching_file"], diff["first_different_file"]) == ("entry", "branch")
