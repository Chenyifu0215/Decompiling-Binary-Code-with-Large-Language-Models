"""Tests for deterministic fallback rules used by static repair."""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLUGIN_DIR = HERE.parent / "plugins"
sys.path.insert(0, str(PLUGIN_DIR))

from llm import FallbackProposer
from patch import apply_patch_list


def _apply(tmp_path, source, message):
    (tmp_path / "f.c").write_text(source, encoding="utf-8")
    patches = FallbackProposer().propose(
        [{"file": "f.c", "line": 3, "message": message}], tmp_path)
    applied, errors = apply_patch_list(tmp_path, patches)
    assert applied == len(patches)
    assert errors == []
    return (tmp_path / "f.c").read_text(encoding="utf-8")


def test_array_assignment_fallback_uses_memcpy(tmp_path):
    updated = _apply(
        tmp_path,
        "void f(void)\n{\n  auVar1 = auVar2;\n}\n",
        "assignment to expression with array type",
    )
    assert "memcpy((char *)auVar1, (char *)auVar2, sizeof(auVar1));" in updated


def test_switch_fallback_casts_controlling_expression(tmp_path):
    updated = _apply(
        tmp_path,
        "void f(double x)\n{\n  switch (x) {\n  }\n}\n",
        "switch quantity not an integer",
    )
    assert "switch ((long)(x))" in updated


def test_bit_complement_fallback_casts_operand(tmp_path):
    updated = _apply(
        tmp_path,
        "unsigned long f(char *p)\n{\n  return ~p;\n}\n",
        "wrong type argument to bit-complement",
    )
    assert "~(unsigned long)(p)" in updated


def test_slice_member_fallback_rewrites_offset(tmp_path):
    updated = _apply(
        tmp_path,
        "void f(void)\n{\n  auVar1._1_10_ = value;\n}\n",
        "request for member ‘_1_10_’ in something not a structure or union",
    )
    assert "*(undefined10 *)((char *)auVar1 + 1) = value;" in updated
