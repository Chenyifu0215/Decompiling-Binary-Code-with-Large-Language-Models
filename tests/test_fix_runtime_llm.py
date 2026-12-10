"""Tests for the independent runtime-semantic LLM repair stage."""

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLUGIN_DIR = HERE.parent / "plugins"
sys.path.insert(0, str(PLUGIN_DIR))

import fix_runtime_llm as frl


def test_first_runtime_failure_prefers_crash_then_output_mismatch():
    report = {"cases": [
        {"name": "mismatch", "status": "FAIL", "rc_rebuilt": 0},
        {"name": "crash", "status": "FAIL", "rc_rebuilt": 139},
    ]}
    assert frl._first_runtime_failure(report)["name"] == "crash"
    report["cases"].reverse()
    assert frl._first_runtime_failure(report)["name"] == "crash"


def test_validate_rejects_duplicate_project_prototype(tmp_path):
    source = tmp_path / "FUN_00101b00.c"
    source.write_text("void FUN_00101b00(void) {}\n", encoding="utf-8")
    evidence = {"crash": {"symbols": ["FUN_00101b00"]},
                "sources": [{"file": "FUN_00101b00.c"}]}
    actions = [{"symbol": "FUN_00101b00", "kind": "source_patch",
                "patches": [{"op": "replace",
                             "file": "FUN_00101b00.c",
                             "old": "void FUN_00101b00(void) {}",
                             "new": "void *FUN_00105210(size_t);\n"
                                    "void FUN_00101b00(void) {}"}]}]
    valid, errors = frl.validate_actions(actions, evidence, tmp_path)
    assert valid == []
    assert errors == ["FUN_00101b00: invalid source_patch"]


def test_validate_allows_exact_source_deletion(tmp_path):
    source = tmp_path / "FUN_00101b00.c"
    source.write_text("before\nremove_me\nafter\n", encoding="utf-8")
    evidence = {"crash": {"symbols": ["FUN_00101b00"]},
                "sources": [{"file": "FUN_00101b00.c"}]}
    actions = [{"symbol": "FUN_00101b00", "kind": "source_patch",
                "patches": [{"op": "replace", "file": "FUN_00101b00.c",
                             "old": "remove_me\n", "new": ""}]}]
    valid, errors = frl.validate_actions(actions, evidence, tmp_path)
    assert errors == []
    assert valid == actions


def test_build_evidence_accepts_source_backed_crash_symbols(tmp_path):
    (tmp_path / "user_function.c").write_text(
        "void user_function(void) {}\n", encoding="utf-8")
    evidence = frl.build_evidence(
        {}, {"name": "crash", "rc_rebuilt": 139},
        "Program received signal SIGSEGV in user_function", tmp_path)
    assert evidence["crash"]["symbols"] == ["user_function"]
    assert evidence["sources"][0]["file"] == "user_function.c"


def test_build_evidence_uses_entry_symbol_and_existing_prototypes(tmp_path):
    (tmp_path / "strict_link.json").write_text(json.dumps({
        "entry_main": "FUN_00101b00"}), encoding="utf-8")
    (tmp_path / "function_prototypes.h").write_text(
        "extern undefined8 FUN_00105210(size_t);\n", encoding="utf-8")
    (tmp_path / "FUN_00101b00.c").write_text(
        "void FUN_00101b00(void) { FUN_00105210(1); }\n",
        encoding="utf-8")
    case = {"name": "mismatch", "rc_rebuilt": 0,
            "stdout_original": "1\n", "stdout_rebuilt": "0\n"}
    evidence = frl.build_evidence({}, case, "No crash; output mismatch.",
                                  tmp_path)
    assert evidence["crash"]["symbols"] == ["FUN_00101b00"]
    assert evidence["existing_prototypes"] == [
        "extern undefined8 FUN_00105210(size_t);"]
    assert evidence["sources"][0]["file"] == "FUN_00101b00.c"
