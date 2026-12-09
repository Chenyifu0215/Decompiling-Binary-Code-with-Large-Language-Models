"""Tests for configurable LLM source context windows."""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLUGIN_DIR = HERE.parent / "plugins"
sys.path.insert(0, str(PLUGIN_DIR))

from llm import LLMProposer


def test_build_context_uses_configured_radius(tmp_path):
    lines = ["line_%03d" % index for index in range(1, 201)]
    (tmp_path / "f.c").write_text("\n".join(lines) + "\n", encoding="utf-8")
    proposer = LLMProposer(api_key="test", context_lines=5)

    context = proposer._build_context(
        [{"file": "f.c", "line": 100, "col": 1,
          "kind": "error", "message": "boom"}], tmp_path)

    assert "line_096" in context
    assert "line_100" in context
    assert "line_105" in context
    assert "line_095" not in context
    assert "line_106" not in context


def test_build_context_default_radius_is_thirty(tmp_path):
    lines = ["line_%03d" % index for index in range(1, 201)]
    (tmp_path / "f.c").write_text("\n".join(lines) + "\n", encoding="utf-8")
    proposer = LLMProposer(api_key="test")

    context = proposer._build_context(
        [{"file": "f.c", "line": 100, "col": 1,
          "kind": "error", "message": "boom"}], tmp_path)

    assert "line_071" in context
    assert "line_130" in context
    assert "line_070" not in context
    assert "line_131" not in context
