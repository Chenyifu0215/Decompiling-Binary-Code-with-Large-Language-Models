"""test_jumptables.py - fix_jumptables 的纯函数单元测试（不启动 Ghidra）。"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN_DIR = os.path.join(os.path.dirname(HERE), "plugins")
sys.path.insert(0, PLUGIN_DIR)

import fix_jumptables as fj


def test_parse_function_header():
    text = (
        "// Function: FUN_0010b5b0\n"
        "// Address:  0010b5b0\n"
        "// Type:     undefined FUN_0010b5b0(void)\n"
        "// ============================================================\n"
        "code...\n"
    )
    assert fj.parse_function_header(text) == ("FUN_0010b5b0", "0010b5b0")


def test_find_switch_addresses_dedup():
    text = (
        "/* WARNING: Could not recover jumptable at 0x0013f233. Too many branches */\n"
        "x = 1;\n"
        "/* WARNING: Could not recover jumptable at 0x0013f233. Too many branches */\n"
        "/* WARNING: Could not recover jumptable at 0x0013ff91. Too many branches */\n"
    )
    assert fj.find_switch_addresses(text) == [0x13F233, 0x13FF91]


def test_find_switch_addresses_none():
    assert fj.find_switch_addresses("int f(void) { return 0; }") == []


def test_recover_cases_ignores_legacy_case_limit():
    words = list(range(5000))
    cases = fj.recover_cases(words, 0, lambda _a: True, "rel32", max_cases=4096)
    assert cases == words


def test_recover_cases_rel32_stops_at_bad_target():
    # base=0x1000；第 0 项指向 0x1010，第 1 项指向 0x1020，第 2 项越界
    words = [0x10, 0x20, 0x7FFFFFFF, 0x30]
    exec_set = {0x1010, 0x1020, 0x1010}
    cases = fj.recover_cases(words, 0x1000, lambda a: a in exec_set, "rel32")
    assert cases == [0x1010, 0x1020]


def test_recover_cases_abs64():
    words = [0x401000, 0x401010, 0x999999]
    exec_set = {0x401000, 0x401010}
    cases = fj.recover_cases(words, 0, lambda a: a in exec_set, "abs64")
    assert cases == [0x401000, 0x401010]


def test_recover_cases_abs32():
    words = [-1, 0x401000]
    cases = fj.recover_cases(words, 0, lambda a: a == 0xFFFFFFFF, "abs32")
    assert cases == [0xFFFFFFFF]


def test_is_plausible_switch():
    assert fj.is_plausible_switch([1, 2])
    assert not fj.is_plausible_switch([1])
    assert not fj.is_plausible_switch([1, 1, 1])   # 全指向同一处：尾调用


def test_parse_bound():
    assert fj.parse_bound("CMP EAX,0x14", "JA") == 0x15
    assert fj.parse_bound("CMP EAX,0x14", "JB") == 0x14
    assert fj.parse_bound("CMP EAX,0x14", "JZ") is None
    assert fj.parse_bound("CMP R15,RAX", "JA") is None
    assert fj.parse_bound("MOV EAX,0x14", "JA") is None


def test_fix_pointer_switch_casts_pointer():
    text = "undefined1 *puVar4;\nswitch(puVar4) { case 0: break; }"
    out = fj.fix_pointer_switch(text)
    assert "switch ((unsigned long)puVar4)" in out


def test_fix_pointer_switch_keeps_integer():
    text = "int iVar;\nswitch(iVar) { case 0: break; }"
    assert fj.fix_pointer_switch(text) == text


def test_fix_pointer_switch_keeps_cast_expression():
    text = "undefined1 *puVar4;\nswitch((int)puVar4) { case 0: break; }"
    assert fj.fix_pointer_switch(text) == text


def test_replace_body_keeps_header():
    old = (
        "// Function: f\n"
        "// Address:  00100000\n"
        "// Type:     int f(void)\n"
        "// ============================================================\n"
        "old body\n"
    )
    new = fj.replace_body(old, "int f(void)\n{\n  return 1;\n}")
    assert new.startswith("// Function: f\n// Address:  00100000\n")
    assert "old body" not in new
    assert new.rstrip().endswith("}")
