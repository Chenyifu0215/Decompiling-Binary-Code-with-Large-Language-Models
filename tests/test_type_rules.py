"""Tests for deterministic common decompiled-C type repairs."""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLUGIN_DIR = HERE.parent / "plugins"
sys.path.insert(0, str(PLUGIN_DIR))

import fix_type_rules as rules


def test_retag_double_pointer_local_from_scalar_assignment():
    text = (
        "void f(double *p)\n"
        "{\n"
        "  double *value;\n"
        "  value = *p;\n"
        "  return;\n"
        "}\n"
    )

    updated, changed = rules.retag_double_local(
        text, 4, "incompatible types when assigning to type ‘double *’ from type ‘double’")

    assert changed is True
    assert "double value;" in updated
    assert "double *value;" not in updated


def test_retag_double_pointer_local_from_pointer_to_scalar_assignment():
    text = (
        "void f(double *p)\n"
        "{\n"
        "  double *value;\n"
        "  p[0] = value;\n"
        "}\n"
    )

    updated, changed = rules.retag_double_local(
        text, 4, "incompatible types when assigning to type ‘double’ from type ‘double *’")

    assert changed is True
    assert "double value;" in updated


def test_slice_member_access_becomes_byte_offset():
    text = "void f(void)\n{\n  auVar1._1_10_ = value;\n}\n"

    updated, changed = rules.slice_member_to_offset(
        text, 3, "request for member ‘_1_10_’ in something not a structure or union")

    assert changed is True
    assert "*(undefined10 *)((char *)auVar1 + 1) = value;" in updated


def test_scalar_subscript_widens_local_declaration():
    text = (
        "void f(void)\n"
        "{\n"
        "  int value;\n"
        "  value[2] = 3;\n"
        "}\n"
    )

    updated, changed = rules.widen_scalar_subscript(
        text, 4, "subscripted value is neither array nor pointer nor vector")

    assert changed is True
    assert "int *value;" in updated
    assert "value[2] = 3;" in updated


def test_array_assignment_becomes_memcpy():
    text = "void f(void)\n{\n  auVar1 = auVar2;\n}\n"

    updated, changed = rules.array_assignment_to_memcpy(
        text, 3, "assignment to expression with array type")

    assert changed is True
    assert "memcpy((char *)auVar1, (char *)auVar2, sizeof(auVar1));" in updated


def test_switch_expression_is_cast_to_long():
    text = "void f(double x)\n{\n  switch (x) {\n  }\n}\n"

    updated, changed = rules.switch_to_integer(
        text, 3, "switch quantity not an integer")

    assert changed is True
    assert "switch ((long)(x))" in updated


def test_bit_complement_operand_is_cast_to_ulong():
    text = "unsigned long f(char *p)\n{\n  return ~p;\n}\n"

    updated, changed = rules.bit_complement_to_ulong(
        text, 3, "wrong type argument to bit-complement")

    assert changed is True
    assert "~(unsigned long)(p)" in updated


def test_unrelated_error_is_untouched():
    text = "void f(void)\n{\n  missing_name();\n}\n"

    updated, rule = rules.apply_rule(
        text, {"line": 3, "message": "‘missing_name’ undeclared"})

    assert updated == text
    assert rule == ""
