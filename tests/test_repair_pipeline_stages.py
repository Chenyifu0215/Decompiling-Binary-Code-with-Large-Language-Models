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
