"""Tests for ABI-oriented signature repairs."""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLUGIN_DIR = HERE.parent / "plugins"
sys.path.insert(0, str(PLUGIN_DIR))

import signature_abi as abi


def test_plan_tail_wrapper_forwards_registers_and_supplies_constant():
    target_types = ["unsigned int", "char *", "unsigned long", "unsigned int *", "int"]
    plan = abi.plan_tail_wrapper(target_types, {"R8": -1})
    assert plan["params"] == [
        "unsigned int param_1", "char *param_2",
        "unsigned long param_3", "unsigned int *param_4",
    ]
    assert plan["call_args"] == ["param_1", "param_2", "param_3", "param_4", "-1"]


def test_plan_tail_wrapper_handles_register_rotation():
    target_types = ["unsigned int", "char *", "unsigned long", "unsigned int *", "int"]
    moves = {"RDI": 0, "RSI": "RDI", "RDX": "RSI", "RCX": "RDX", "R8": -1}
    plan = abi.plan_tail_wrapper(target_types, moves)
    assert plan["params"] == [
        "unsigned int param_1", "char *param_2", "unsigned long param_3"]
    assert plan["call_args"] == ["0", "param_1", "param_2", "param_3", "-1"]


def test_plan_tail_wrapper_rejects_unsupported_source_register():
    assert abi.plan_tail_wrapper(["int", "int"], {"RDI": "RAX"}) is None


def test_rewrite_zero_arg_noreturn_calls_preserves_comments_and_strings():
    text = (
        "void f(void) { FUN_00105460(param_1, param_2, uVar7); }\n"
        "// FUN_00105460(keep, this)\n"
        "const char *s = \"FUN_00105460(keep, this)\";\n"
        "other(1, 2);\n"
    )
    updated, changed = abi.rewrite_zero_arg_noreturn_calls(
        text, {"FUN_00105460"})
    assert changed == 1
    assert "FUN_00105460();" in updated
    assert "// FUN_00105460(keep, this)" in updated
    assert "\"FUN_00105460(keep, this)\"" in updated
    assert "other(1, 2);" in updated


def test_normalize_noreturn_calls_only_touches_changed_files(tmp_path):
    (tmp_path / "a.c").write_text("void f(void) { noreturn_fn(1, 2); }\n", encoding="utf-8")
    (tmp_path / "b.c").write_text("void g(void) { noreturn_fn(); }\n", encoding="utf-8")
    stats = abi.normalize_noreturn_calls(tmp_path, {"noreturn_fn"})
    assert stats == {"files": 1, "calls": 1}
    assert "noreturn_fn();" in (tmp_path / "a.c").read_text(encoding="utf-8")
