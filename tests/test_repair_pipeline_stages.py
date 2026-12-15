"""Offline pipeline gate, command and summary tests."""
import json
from pathlib import Path
import sys

import pytest

import repair_pipeline as rp


@pytest.fixture
def pipeline(tmp_path, monkeypatch):
    binary = tmp_path / "sample.bin"
    binary.write_bytes(b"ELF")
    decomp = tmp_path / "decomp"
    decomp.mkdir()
    build = tmp_path / "build"
    build.mkdir()
    argv = ["repair_pipeline.py", str(binary), str(decomp), "--build-dir", str(build),
            "--skip-jumptables", "--skip-signatures", "--skip-types", "--skip-rules",
            "--skip-static", "--skip-link-repair", "--skip-llm-link-repair", "--no-prototype-fix"]
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(rp, "resolve_ghidra_dir", lambda _: None)
    monkeypatch.setattr(rp, "compile_build", lambda _: (True, []))
    return argv, build


@pytest.mark.parametrize("failure", [None, "compile", "proto_check", "link_stage", "dynamic_repair"])
def test_gate_order_and_short_circuit(pipeline, monkeypatch, tmp_path, failure):
    argv, build = pipeline
    summary = tmp_path / "nested" / "summary.json"
    argv += ["--run-link-stage", "--link-out-exe", "check.exe", "--link-libs", "m,z",
             "--dynamic-config", "run.yaml", "--dynamic-eval-manifest", "eval.json",
             "--summary-report", str(summary)]
    commands = {}

    def step(name, cmd):
        script = Path(cmd[1]).stem
        commands[script] = cmd
        return 2 if failure == script else 0

    monkeypatch.setattr(rp, "run_step", step)
    if failure == "compile":
        error = dict(kind="error", file="a.c", line=1, message="bad")
        monkeypatch.setattr(rp, "compile_build", lambda _: (False, [error, {"kind": "warning"}]))
    assert rp.main() == int(failure is not None)
    data = json.loads(summary.read_text(encoding="utf-8"))
    final = data["final"]
    assert final["overall_ok"] == (failure is None)
    assert final["compile_error_count"] == int(failure == "compile")
    assert all(row["elapsed_seconds"] >= 0 for row in data["stages"])
    if failure in ("compile", "proto_check"):
        assert list(commands) == ["proto_check"]
        assert final["link_ok"] is final["dynamic_ok"] is None
        assert [s["status"] for s in data["stages"][-2:]] == ["skipped", "skipped"]
        return
    link = commands["link_stage"]
    assert "--no-llm-link-repair" in link and "--allow-stubs" not in link
    assert link[link.index("--libs") + 1] == "m,z"
    assert link[link.index("--out-exe") + 1] == "check.exe"
    assert final["link_ok"] == (failure != "link_stage")
    if failure == "link_stage":
        assert "dynamic_repair" not in commands
        assert final["dynamic_ok"] is None
        return
    assert list(commands) == ["proto_check", "link_stage", "dynamic_repair"]
    dynamic = commands["dynamic_repair"]
    assert dynamic[dynamic.index("--result-file") + 1] == str(build / "dynamic_result.json")
    assert dynamic[dynamic.index("--evaluation-manifest") + 1] == str(Path("eval.json").resolve())
    assert final["dynamic_ok"] == (failure is None)


def test_default_summary_without_optional_commands(pipeline, monkeypatch):
    argv, build = pipeline
    argv.append("--no-proto-gate")
    monkeypatch.setattr(rp, "run_step", lambda *_: pytest.fail("unexpected stage"))
    assert rp.main() == 0
    data = json.loads((build / "pipeline_summary.json").read_text(encoding="utf-8"))
    assert data["final"]["overall_ok"]
    assert data["final"]["link_ok"] is data["final"]["dynamic_ok"] is None


def test_early_generation_failure_is_recorded_and_can_be_retried(pipeline, monkeypatch):
    argv, build = pipeline
    build.rmdir()
    monkeypatch.setattr(rp, "run_step", lambda name, cmd: 7)
    for _ in range(2):
        assert rp.main() == 7
        data = json.loads((build / "pipeline_summary.json").read_text(encoding="utf-8"))
        assert not data["final"]["overall_ok"]
        assert data["stages"][0]["returncode"] == 7


def test_dynamic_without_link_and_disabled_proto_gate(pipeline, monkeypatch):
    argv, build = pipeline
    argv += ["--no-proto-gate", "--dynamic-config", "run.yaml"]
    calls = []
    def step(name, cmd):
        calls.append(Path(cmd[1]).stem)
        return 0
    monkeypatch.setattr(rp, "run_step", step)
    assert rp.main() == 0
    assert calls == ["dynamic_repair"]


def test_summary_cannot_replace_binary(pipeline):
    argv, build = pipeline
    argv += ["--summary-report", argv[1]]
    assert rp.main() != 0
    assert Path(argv[1]).read_bytes() == b"ELF"


def test_static_build_as_runtime_source_keeps_result_outside_source(pipeline, tmp_path, monkeypatch):
    import dynamic_repair
    import dynamic.controller

    argv, build = pipeline
    config = tmp_path / "dynamic.yaml"
    config.write_text("schema_version: 1\ntarget:\n  source_dir: build\n")
    argv += ["--no-proto-gate", "--dynamic-config", str(config)]
    monkeypatch.setattr(dynamic.controller, "run", lambda *a, **kw: {"status": "TEST_VALIDATED"})

    def invoke_cli(name, cmd):
        assert Path(cmd[1]).stem == "dynamic_repair"
        return dynamic_repair.main(cmd[2:])

    monkeypatch.setattr(rp, "run_step", invoke_cli)
    assert rp.main() == 0
    summary = json.loads((build / "pipeline_summary.json").read_text())
    result = Path(summary["final"]["dynamic_result_file"])
    assert result == tmp_path / "build.dynamic_result.json"
    assert json.loads(result.read_text())["status"] == "TEST_VALIDATED"
    assert not (build / "dynamic_result.json").exists()


@pytest.mark.parametrize("case", ["disabled", "dynamic_failure", "missing", "stale", "invalid", "ok", "failed", "sibling"])
def test_semantic_stage(pipeline, tmp_path, monkeypatch, case):
    argv, build = pipeline
    config = tmp_path / "dyn.yaml"
    if case == "sibling":
        config.write_text("schema_version: 1\ntarget:\n  source_dir: build\n")
    argv += ["--no-proto-gate", "--dynamic-config", str(config)]
    if case != "disabled":
        argv += ["--run-semantic-refine", "--semantic-mode", "replay", "--semantic-operations", "add_comments",
                 "--semantic-replay-file", "names.json", "--semantic-eval-manifest", "eval.json",
                 "--model", "test", "--base-url", "https://example.invalid/v1"]
    if case == "stale":
        (build / "dynamic_result.json").write_text(json.dumps(dict(run_dir=str(tmp_path))))
    calls = []

    def step(name, cmd):
        script = Path(cmd[1]).stem
        calls.append(script)
        if script == "dynamic_repair":
            if case not in ("missing", "stale"):
                data = [] if case == "invalid" else dict(run_dir=str(tmp_path))
                Path(cmd[cmd.index("--result-file")+1]).write_text(json.dumps(data))
            return int(case == "dynamic_failure")
        assert script == "semantic_refine"
        for key, value in [("--dynamic-run", tmp_path), ("--model", "test"), ("--operations", "add_comments"),
                           ("--base-url", "https://example.invalid/v1"), ("--mode", "replay"),
                           ("--replay-file", Path("names.json").resolve()), ("--result-file", build / "semantic_result.json"),
                           ("--evaluation-manifest", Path("eval.json").resolve())]:
            assert cmd[cmd.index(key)+1] == str(value)
        return int(case == "failed")

    monkeypatch.setattr(rp, "run_step", step)
    success = case in ("ok", "disabled", "sibling")
    assert rp.main() == int(not success)
    report = json.loads((build / "pipeline_summary.json").read_text())
    assert report["final"]["overall_ok"] is success
    skipped = case in ("disabled", "dynamic_failure")
    assert report["final"]["semantic_ok"] is (None if skipped else success)
    assert (report["stages"][-1]["status"] == "skipped") == skipped
    assert ("semantic_refine" in calls) == (case in ("ok", "failed", "sibling"))


def test_semantic_requires_dynamic_and_protects_result(pipeline):
    argv, build = pipeline
    argv.append("--run-semantic-refine")
    with pytest.raises(SystemExit):
        rp.main()
    argv += ["--dynamic-config", "cfg.yaml", "--semantic-mode", "replay"]
    with pytest.raises(SystemExit):
        rp.main()
    dst = build / "semantic_result.json"
    dst.write_text("original")
    argv += ["--semantic-replay-file", "names.json", "--summary-report", str(dst)]
    assert rp.main() == 1
    assert dst.read_text() == "original"


def test_dynamic_to_comment_cli_handoff(pipeline, tmp_path):
    """Exercise both real child CLIs, including compilation and independent tests."""
    import platform
    import shutil
    import subprocess

    if sys.platform != "linux" or platform.machine() not in ("x86_64", "amd64") or not shutil.which("gcc"):
        pytest.skip("requires Linux x86-64 and GCC")
    argv, build = pipeline
    demo = tmp_path / "demo"
    shutil.copytree(Path(__file__).parent / "dynamic_cases", demo)
    subprocess.run(["gcc", "-O1", str(demo / "reference.c"), "-o", str(demo / "reference")], check=True)
    replay = demo / "comments.json"
    replay.write_text(json.dumps({"main": {"summary": "输出末尾元素", "line_comments": []}}))
    argv += ["--no-proto-gate", "--dynamic-config", str(demo / "config.yaml"),
             "--run-semantic-refine", "--semantic-mode", "replay", "--semantic-operations", "add_comments",
             "--semantic-replay-file", str(replay), "--semantic-eval-manifest", str(demo / "evaluation.json")]
    assert rp.main() == 0
    final = json.loads((build / "pipeline_summary.json").read_text())["final"]
    assert final["overall_ok"] and final["dynamic_ok"] and final["semantic_ok"]
    result = json.loads(Path(final["semantic_result_file"]).read_text())
    assert result["status"] == "SEMANTIC_VALIDATED"
    assert result["metrics"]["active_commented_functions_count"] == 1
    run = Path(result["run_dir"])
    assert run.parent == build / "semantic_runs"
    assert "/* 输出末尾元素 */" in (run / "best/source/main.c").read_text()
