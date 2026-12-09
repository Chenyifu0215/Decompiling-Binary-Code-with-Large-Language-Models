"""Tests for type-repair patch target validation."""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLUGIN_DIR = HERE.parent / "plugins"
sys.path.insert(0, str(PLUGIN_DIR))

import fix_types_llm as ftl


def test_normalize_patch_files_allows_safe_cross_file_source(tmp_path):
    (tmp_path / "reported.c").write_text("reported\n", encoding="utf-8")
    (tmp_path / "shared.h").write_text("shared\n", encoding="utf-8")
    patches = [
        {"file": "reported.c", "old": "a", "new": "b"},
        {"file": "shared.h", "old": "c", "new": "d"},
    ]
    normalized, cross_files, errors = ftl._normalize_patch_files(
        patches, tmp_path, "reported.c")
    assert errors == []
    assert normalized == patches
    assert cross_files == ["shared.h"]


def test_normalize_patch_files_rejects_escape_and_missing_targets(tmp_path):
    (tmp_path / "reported.c").write_text("reported\n", encoding="utf-8")
    patches = [
        {"file": "../outside.c", "old": "a", "new": "b"},
        {"file": "missing.c", "old": "a", "new": "b"},
    ]
    normalized, cross_files, errors = ftl._normalize_patch_files(
        patches, tmp_path, "reported.c")
    assert normalized == []
    assert cross_files == []
    assert len(errors) == 2
