"""Tests for pipeline stage-failure continuation policy."""

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLUGIN_DIR = HERE.parent / "plugins"
sys.path.insert(0, str(PLUGIN_DIR))

import repair_pipeline as rp


def _write(path, status):
    path.write_text(json.dumps({"status": status}), encoding="utf-8")


def test_signature_stage_continues_only_for_explicit_safe_states(tmp_path):
    journal = tmp_path / "signature.json"
    _write(journal, "rolled_back")
    assert rp._signature_stage_safe_to_continue(journal, 1) == (True, "rolled_back")
    _write(journal, "kept")
    assert rp._signature_stage_safe_to_continue(journal, 0) == (True, "kept")
    _write(journal, "partially_rolled_back")
    assert rp._signature_stage_safe_to_continue(journal, 0) == (
        False, "partially_rolled_back")
    assert rp._signature_stage_safe_to_continue(tmp_path / "missing.json", 1) == (
        False, "unknown")


def test_type_stage_continues_only_for_explicit_safe_states(tmp_path):
    report = tmp_path / "type.json"
    _write(report, "rolled-back")
    assert rp._type_stage_safe_to_continue(report, 1) == (True, "rolled-back")
    _write(report, "no-changes")
    assert rp._type_stage_safe_to_continue(report, 0) == (True, "no-changes")
    _write(report, "partially-rolled-back")
    assert rp._type_stage_safe_to_continue(report, 1) == (
        False, "partially-rolled-back")
    assert rp._type_stage_safe_to_continue(tmp_path / "missing.json", 1) == (
        False, "unknown")
