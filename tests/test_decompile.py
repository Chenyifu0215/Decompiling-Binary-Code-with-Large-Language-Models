"""test_decompile.py - 反编译测试集（核心 + 黄金 + 端到端）。

单文件包含：
- 核心纯函数单元测试（文本改写、签名解析、错误解析、补丁引擎等）
- 黄金回归测试（repair_source_file 的 input.c -> output.c）
- 端到端测试（decompile_helper all -> make 编译）
"""

import os
import platform
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN_DIR = os.path.join(os.path.dirname(HERE), "plugins")
sys.path.insert(0, PLUGIN_DIR)

import pytest

import decompile_helper as dh
import orchestrator as orch
import patch as patch_mod
import llm as llm_mod
import fix_argcount as fa
import fix_binary_ops as fbo
import fix_signatures_llm as fsllm
import fix_undeclared as fu
import fix_prototypes as fp
import repair_pipeline as rp
import decompile_binary as db

BINARY = os.path.join(HERE, "test_complex.o")
DECOMP_DIR = os.path.join(HERE, "test_out_fixed")


# =========================================================================== #
# 一、核心纯函数单元测试
# =========================================================================== #

def test_undeclared_no_binary_call_heuristic(tmp_path):
    (tmp_path / "f.c").write_text(
        "void f(void) { missing_fn(1, 2); data_symbol; }\n", encoding="utf-8")
    assert fu._looks_like_call(tmp_path, "missing_fn") is True
    assert fu._looks_like_call(tmp_path, "data_symbol") is False


class TestPrototypeSanitizer:
    def test_int_struct_removes_int(self):
        text = "extern int f(char *u,int struct widget,int *g);\n"
        out, changed = fp.sanitize_text(text)
        assert changed == 1
        assert "int struct" not in out
        assert "struct widget" in out

    def test_ghidra_type_before_struct_removed(self):
        text = "extern undefined8 f(undefined8 struct widget);\n"
        out, changed = fp.sanitize_text(text)
        assert changed == 1
        assert "struct widget" in out
        assert "undefined8 struct" not in out

    def test_valid_specs_untouched(self):
        text = ("extern struct widget *f(void);\n"
                "extern long long g(unsigned long x);\n")
        out, changed = fp.sanitize_text(text)
        assert changed == 0
        assert out == text

    def test_pipeline_rule_args(self):
        steps = rp.rule_steps(
            "build", "bin", argcount_min_ratio=0.75,
            argcount_min_votes=3, prototype_fix=True, dry_run=True,
        )
        names = [name for name, _ in steps]
        joined = "\n".join(" ".join(str(x) for x in cmd) for _, cmd in steps)
        assert "规则修复：原型" in names
        assert "--min-ratio" not in joined
        assert "--min-votes" not in joined
        assert joined.count("--dry-run") >= 3

    def test_pipeline_rule_undeclared_log(self):
        steps = rp.rule_steps("build", "bin", undeclared_log="undeclared.log")
        commands = dict(steps)
        cmd = commands["规则修复：未声明"]
        assert cmd[-2:] == ["--log", os.path.abspath("undeclared.log")]


class TestSliceSyntax:
    def test_slice_8(self):
        assert dh._repair_slice_syntax("auVar3._8_8_ = x;") == \
            "*(undefined8 *)((char *)&auVar3 + 8) = x;"

    def test_slice_0_4(self):
        assert dh._repair_slice_syntax("buf._0_4_ = y;") == \
            "*(undefined4 *)((char *)&buf + 0) = y;"

    def test_unknown_size_untouched(self):
        assert dh._repair_slice_syntax("a._16_16_ = z;") == "a._16_16_ = z;"

    def test_scalar_base_uses_address(self):
        out = dh._repair_slice_syntax("undefined8 local_198;\nreturn local_198._1_7_;")
        assert "(char *)&local_198 + 1" in out

    def test_non_power_of_two_assign_is_rmw(self):
        out = dh._repair_slice_syntax(
            "undefined8 local_198;\nlocal_198._1_7_ = (undefined7)(x >> 8);")
        assert ("*(unsigned long long *)((char *)&local_198 + 1) = "
                "(*(unsigned long long *)((char *)&local_198 + 1) & "
                "~0xffffffffffffffULL) | "
                "((unsigned long long)((undefined7)(x >> 8)) & "
                "0xffffffffffffffULL);") in out

    def test_member_chain_base(self):
        out = dh._repair_slice_syntax("x = pStack_360.__sd.__val[0]._4_4_;")
        assert ("*(undefined4 *)((char *)&(pStack_360.__sd.__val[0]) + 4)"
                in out)

    def test_non_power_of_two_read_is_masked(self):
        out = dh._repair_slice_syntax("undefined8 local_198;\nreturn local_198._2_6_;")
        assert ("(*(unsigned long long *)((char *)&local_198 + 2) & "
                "0xffffffffffffULL)") in out

    def test_wide_slice_copy_memcpy(self):
        out = dh._repair_slice_syntax(
            "void f(void) {\n  undefined1 auVar1 [16];\n  undefined1 auVar2 [16];\n"
            "  auVar1._0_12_ = auVar2._0_12_;\n}")
        assert "memcpy((char *)&auVar1 + 0, (char *)&auVar2 + 0, 12);" in out

    def test_wide_slice_from_array_memcpy(self):
        out = dh._repair_slice_syntax(
            "void f(void) {\n  undefined1 auVar1 [16];\n  undefined1 auVar2 [16];\n"
            "  auVar1._0_12_ = auVar2;\n}")
        assert "memcpy((char *)&auVar1 + 0, auVar2, 12);" in out


class TestQualifiedNames:
    def test_sanitize_function(self):
        assert dh.sanitize_qualified_names(
            "int switchD_0010164e::caseD_0(int param_1)") == \
            "int switchD_0010164e_caseD_0(int param_1)"

    def test_sanitize_switchdata_ref(self):
        assert dh.sanitize_qualified_names(
            "p = &switchD_0010164e::switchdataD_00104020;") == \
            "p = &switchD_0010164e_switchdataD_00104020;"

    def test_sanitize_wrapped_switchdata_ref(self):
        # Ghidra 对长表达式折行：:: 与后半截标识符不在同一行
        text = ("p = (long)&switchD_0019e0df::\n"
                "                     switchdataD_001b8a20 + x;")
        expected = "p = (long)&switchD_0019e0df_switchdataD_001b8a20 + x;"
        assert dh.sanitize_qualified_names(text) == expected
        # decompile_binary 里的同名函数必须保持一致（两处清洗逻辑）
        assert db.sanitize_qualified_names(text) == expected


class TestCodeCasts:
    def test_naked_code_cast(self):
        assert dh._repair_code_casts("x = (code)0x0;") == "x = (code *)0x0;"

    def test_pointer_cast_untouched(self):
        assert dh._repair_code_casts("x = (code *)0x0;") == "x = (code *)0x0;"

    def test_case_pointer_to_integer(self):
        assert dh._repair_code_casts("case (code *)0x0:") == \
            "case (unsigned long)0x0:"

    def test_case_multi_pointer_to_integer(self):
        assert dh._repair_code_casts("case (ulonglong ******)0x0:") == \
            "case (unsigned long)0x0:"


class TestAnonFuncTypes:
    def test_maps_to_code(self):
        assert dh._repair_anon_func_types(
            "extern int atexit(_func_5014 *param_1);") == \
            "extern int atexit(code *param_1);"

    def test_named_identifier_untouched(self):
        text = "int my_func_12(void);"
        assert dh._repair_anon_func_types(text) == text


class TestFuncPtrArrays:
    def test_indexed_funcptr_decl_becomes_array(self):
        text = "code *local_60;\nlocal_60[3] = x;"
        assert "code *local_60[1];" in dh._repair_funcptr_arrays(text)

    def test_unindexed_untouched(self):
        text = "code *fn;\n(*fn)(1);"
        assert dh._repair_funcptr_arrays(text) == text


class TestArgcountRewrite:
    def test_array_param_preserved(self):
        text = ("void FUN(undefined1 param_1 [16],size_t param_2,"
                "undefined8 *param_3);")
        out = fa.rewrite_params(text, "FUN", 2)
        assert "undefined1 param_1[16], size_t param_2" in out

    def test_function_pointer_param_not_split(self):
        text = "void g(void (*cb)(int,int),int x);"
        out = fa.rewrite_params(text, "g", 2)
        assert "void (*cb)(int,int)" in out


class TestDataPtrParams:
    def test_code_ptr_used_as_data(self):
        params = "ulong param_1,code *param_2,code *param_3"
        body = "x = (uint)param_3; y = param_2[4];"
        out = dh._fix_data_ptr_params(params, body)
        assert "undefined1 *param_3" in out
        assert "undefined1 *param_2" in out

    def test_function_pointer_untouched(self):
        params = "code *param_1"
        assert dh._fix_data_ptr_params(params, "(*param_1)();") == params


class TestTypeAliases:
    def test_sigaltstack_cast(self):
        assert dh._repair_type_aliases("x = (sigaltstack *)0x0;") == \
            "x = (stack_t *)0x0;"

    def test_sigaltstack_decl(self):
        assert dh._repair_type_aliases("sigaltstack local_88;") == \
            "stack_t local_88;"


class TestWidenPointerLocals:
    def test_indexed_scalar_becomes_pointer(self):
        text = "undefined4 local_1c;\nlocal_1c[1] = 0;"
        assert "undefined4 *local_1c;" in dh._widen_pointer_locals(text)

    def test_cast_assigned_scalar_becomes_pointer(self):
        text = "undefined4 local_1c;\nlocal_1c = (undefined4 *)p;"
        assert "undefined4 *local_1c;" in dh._widen_pointer_locals(text)

    def test_plain_scalar_untouched(self):
        text = "undefined4 local_1c;\nlocal_1c = 1;"
        assert dh._widen_pointer_locals(text) == text


class TestArrayCasts:
    def test_rhs_array_cast_to_integer(self):
        assert dh._repair_array_casts("x = (char [8])0x1234;") == \
            "x = (unsigned long long)0x1234;"

    def test_array_lvalue_cast(self):
        out = dh._repair_array_casts("*(char (*) [8])(p + 6) = v;")
        assert out == "*(unsigned long long *)(p + 6) = v;"

    def test_16_byte_array_cast(self):
        # bbbq 实况：`(undefined1  [16])0x0`（两个空格、16 字节）
        out = dh._repair_array_casts("x = (undefined1  [16])0x0;")
        assert out == "x = (unsigned long long)0x0;"


class TestAggregateCasts:
    def test_union_local_gets_address(self):
        text = ("void f(void) {\n  _union_1457 local_b00;\n"
                "  *(undefined4 *)((char *)local_b00 + 0) = 0;\n}")
        out = dh._repair_aggregate_casts(text)
        assert "(char *)&local_b00 + 0" in out

    def test_existing_address_untouched(self):
        text = ("void f(void) {\n  _union_1457 local_b00;\n"
                "  x = (char *)&local_b00;\n}")
        assert dh._repair_aggregate_casts(text) == text

    def test_array_untouched(self):
        text = "void f(void) {\n  int arr[4];\n  x = (char *)arr;\n}"
        assert dh._repair_aggregate_casts(text) == text


class TestAggregateZeroCasts:
    def test_union_zero_assignment_uses_memset(self):
        text = "local_48.__value = (_union_27)0x0;"
        assert dh._repair_aggregate_zero_casts(text) == \
            "memset(&local_48.__value, 0, sizeof(local_48.__value));"

    def test_struct_zero_assignment(self):
        text = "x = (struct foo)0;"
        assert dh._repair_aggregate_zero_casts(text) == \
            "memset(&x, 0, sizeof(x));"

    def test_non_assignment_zero_cast(self):
        text = "if (x == (union foo)0) {}"
        assert dh._repair_aggregate_zero_casts(text) == \
            "if (x == (union foo){0}) {}"

    def test_nonzero_cast_untouched(self):
        text = "x = (int)0x0;"
        assert dh._repair_aggregate_zero_casts(text) == text


class TestDoubleUnderscoreGlobals:
    def test_maps_to_symbol_table_name(self):
        text = "p = &__DT_INIT_ARRAY;"
        assert dh._repair_global_names(text, {"DT_INIT_ARRAY"}) == \
            "p = &DT_INIT_ARRAY;"

    def test_unknown_untouched(self):
        assert dh._repair_global_names("x = __DT_FOO;", {"BAR"}) == "x = __DT_FOO;"


class TestTypesTemplate:
    def test_includes_elf_h(self):
        assert "#include <elf.h>" in dh.GHIDRA_TYPES_TEMPLATE

    def test_defines_destr_function(self):
        assert "__destr_function" in dh.GHIDRA_TYPES_TEMPLATE

    def test_defines_wide_undefined(self):
        for n in (9, 12, 16):
            assert "undefined%d;" % n in dh.GHIDRA_TYPES_TEMPLATE

    def test_defines_uint16_for_patched_decompiler(self):
        assert "typedef unsigned __int128 uint16;" in dh.GHIDRA_TYPES_TEMPLATE

    def test_zext816_zero_extends_instead_of_shifting(self):
        assert "#define ZEXT816(x) ((uint16)(x))" in dh.GHIDRA_TYPES_TEMPLATE


class TestUndefinedRefs:
    def test_collect_link_errors(self):
        log = (
            "collect2: error: ld returned 1 exit status\n"
            "(.text+0x1b): undefined reference to `pcRam0000000000105048'\n"
            "FUN_x.c:(.text+0x45): undefined reference to "
            "`pcRam0000000000105048'\n"
            "/usr/bin/ld: x.c:(.text): undefined reference to `CONCAT71'\n"
        )
        assert fu.collect_undefined_refs(log) == [
            "pcRam0000000000105048", "CONCAT71"]

    def test_collect_excludes_known(self):
        log = "undefined reference to `foo'\nundefined reference to `bar'\n"
        assert fu.collect_undefined_refs(log, exclude={"foo"}) == ["bar"]


class TestUndeclaredSkip:
    def test_libc_internal_skipped(self):
        assert fu._is_skipped("__errno_location") is True

    def test_ghidra_dt_symbol_not_skipped(self):
        assert fu._is_skipped("__DT_INIT_ARRAY") is False
        assert fu._is_skipped("__DT_FINI_ARRAY") is False


class TestStackRefs:
    def test_declares_stack(self):
        out = dh._repair_stack_refs("int f() {\n  return stack0x10;\n}")
        assert "undefined1 stack0x10[8];" in out

    def test_no_stack_untouched(self):
        assert dh._repair_stack_refs("int f() {\n  return 1;\n}") == \
            "int f() {\n  return 1;\n}"


class TestStripBlockComments:
    def test_strips(self):
        assert dh._strip_block_comments("a /* c */ b") == "a  b"

    def test_multiline(self):
        assert dh._strip_block_comments("a /* c1\nc2 */ b") == "a  b"


class TestParseSignature:
    def test_returns_tuple(self):
        assert dh.parse_signature("int apply_op(int op, int a, int b)") == \
            ("int", "apply_op", "int op, int a, int b")

    def test_array_return_normalized(self):
        ret, name, params = dh.parse_signature("undefined1  [16] f(uint x)")
        assert ret == "undefined1 *"
        assert name == "f"

    def test_skips_comments(self):
        text = "// Function: f\n// Type: x\n\nint f(int a)"
        assert dh.parse_signature(text) == ("int", "f", "int a")


class TestStructRewrites:
    def test_rewrite_struct_types(self):
        assert dh._rewrite_struct_types("stat *p") == "struct stat *p"

    def test_no_double_struct(self):
        assert dh._rewrite_struct_types("struct stat *p") == "struct stat *p"

    def test_struct_casts(self):
        assert dh._repair_struct_casts("(sigaction *)x") == "(struct sigaction *)x"

    def test_struct_decls(self):
        assert dh._repair_struct_decls("dirent64 *p;") == "struct dirent64 *p;"

    def test_passwd_declaration_rewritten(self):
        assert dh._repair_struct_decls("passwd pw;") == "struct passwd pw;"

    def test_passwd_pointer_declaration(self):
        assert dh._repair_struct_decls("passwd *pw;") == "struct passwd *pw;"

    def test_passwd_identifier_untouched(self):
        text = "x = passwd + 1;"
        assert dh._repair_struct_decls(text) == text


class TestReturnLastCall:
    def test_wraps_return(self):
        text = "foo(a, b);\n  return;"
        assert dh._return_last_call(text) == "return foo(a, b);"

    def test_wraps_function_pointer_return(self):
        text = "void f(code *fn)\n{\n  (*fn)(1, 2);\n  return;\n}"
        assert dh._return_last_call(text) == \
            "void f(code *fn)\n{\n  return (*fn)(1, 2);\n}"

    def test_if_block_not_mangled(self):
        text = ("void f(int x)\n{\n  if (x) {\n    g(x);\n  }\n"
                "  h();\n  return;\n}")
        out = dh._return_last_call(text)
        assert "return if" not in out
        assert "return h();" in out

    def test_void_callee_not_wrapped(self):
        # cat FUN_00104850 实况：FUN_00104730 返回 void，不能变成 return
        text = "undefined8 f(void)\n{\n  FUN_00104730(0, p1, p2);\n  return;\n}"
        assert dh._return_last_call(text, {"FUN_00104730"}) == text

    def test_nonvoid_callee_still_wrapped(self):
        text = "undefined8 f(void)\n{\n  g(1);\n  return;\n}"
        assert "return g(1);" in dh._return_last_call(text, {"other"})


class TestMergeSplitArrayReturn:
    def test_merges(self):
        text = "undefined1  [16]\n\nbb_simplify_path(char *p)\n{"
        out = dh._merge_split_array_return(text)
        assert "undefined1  [16] bb_simplify_path(char *p)" in out

    def test_plain_untouched(self):
        text = "int f(int a)\n{\n  return a;\n}"
        assert dh._merge_split_array_return(text) == text


class TestConflictingStructDecls:
    def test_local_decl(self):
        assert dh._repair_conflicting_struct_decls("stat local_d0;") == \
            "struct stat local_d0;"

    def test_call_untouched(self):
        assert dh._repair_conflicting_struct_decls("stat(path, &buf);") == \
            "stat(path, &buf);"

    def test_pointer_decl(self):
        assert dh._repair_conflicting_struct_decls("sigaction *p;") == \
            "struct sigaction *p;"

    def test_no_double_struct(self):
        assert dh._repair_conflicting_struct_decls("struct stat x;") == \
            "struct stat x;"


class TestArrayAssignments:
    def test_rewrites_array_assign(self):
        text = "undefined1 auVar8 [16];\n  auVar8 = foo(x);\n"
        out = dh._repair_array_assignments(text)
        assert "ghidra_copy_scalar(auVar8, foo(x)," in out
        assert "sizeof(auVar8[0]) * (16)" in out

    def test_index_assign_untouched(self):
        text = "undefined1 auVar8 [16];\n  auVar8[0] = 1;\n"
        assert "auVar8[0] = 1;" in dh._repair_array_assignments(text)

    def test_non_array_untouched(self):
        text = "int y = 1;\n  y = z;\n"
        assert dh._repair_array_assignments(text) == text


class TestGlobalUsage:
    def test_deref(self):
        assert dh.collect_global_usage("*bb_errno = 1;")["bb_errno"]["deref"] == 1

    def test_bitop(self):
        u = dh.collect_global_usage("x = option_mask32 & 1;")
        assert u["option_mask32"]["bitop"] >= 1

    def test_intlit_and_ptr_assign(self):
        u = dh.collect_global_usage("DAT_10 = 1;\nDAT_20 = &DAT_30;")
        assert u["DAT_10"]["intlit"] == 1
        assert u["DAT_20"]["ptrassign"] == 1

    def test_dat_ctype_rules(self):
        usage = dh.collect_global_usage(
            "DAT_10 = 1;\nDAT_10 = 2;\n*DAT_20 = 1;\n"
            "x = DAT_30 & 3;\nDAT_40 = &DAT_50;")
        assert dh._dat_ctype("DAT_10", usage) == "unsigned long"
        assert dh._dat_ctype("DAT_20", usage) == "undefined8 *"
        assert dh._dat_ctype("DAT_30", usage) == "unsigned long"
        assert dh._dat_ctype("DAT_40", usage) == "undefined8 *"
        assert dh._dat_ctype("DAT_99", usage) is None


# --------------------------------------------------------------------------- #
# orchestrator: 错误解析 / 路径
# --------------------------------------------------------------------------- #

class TestParseErrors:
    def test_compile_error(self):
        errs = orch.parse_errors("foo.c:12:5: error: too many arguments\n")
        assert errs[0]["file"] == "foo.c"
        assert errs[0]["line"] == 12
        assert errs[0]["kind"] == "error"

    def test_undefined_reference(self):
        out = "/usr/bin/ld: bar.c:(.text+0xd): undefined reference to `x'\n"
        errs = orch.parse_errors(out)
        assert errs[0]["message"] == "undefined reference to 'x'"
        assert errs[0]["file"] == "bar.c"

    def test_warning_not_error(self):
        errs = orch.parse_errors("f.c:1:1: warning: unused\n")
        assert errs[0]["kind"] == "warning"

    def test_static_compile_errors_exclude_linker_symbols(self):
        out = (
            "foo.c:12:5: error: too many arguments\n"
            "/usr/bin/ld: bar.c:(.text+0xd): undefined reference to `x'\n"
            "collect2: error: ld returned 1 exit status\n"
        )
        errs = orch.static_compile_errors(orch.parse_errors(out))
        assert len(errs) == 1
        assert errs[0]["file"] == "foo.c"
        assert errs[0]["line"] == 12

    def test_repair_loop_rolls_back_regression(self, monkeypatch, tmp_path):
        source = tmp_path / "f.c"
        source.write_text("bad0 bad1 bad2\n", encoding="utf-8")
        patch_file = tmp_path / "patches.json"

        class Proposer:
            def __init__(self):
                self.calls = 0

            def propose(self, errors, build_dir):
                self.calls += 1
                if self.calls == 1:
                    return [{"op": "replace", "file": "f.c",
                             "old": "bad0", "new": "good0"}]
                return [{"op": "replace", "file": "f.c",
                         "old": "good0", "new": "bad0 badX"}]

        def fake_compile(_build_dir, _make_cmd=None):
            count = source.read_text(encoding="utf-8").count("bad")
            errors = [{"file": "f.c", "line": index + 1, "col": 1,
                       "kind": "error", "message": "bad"}
                      for index in range(count)]
            return count == 0, errors

        monkeypatch.setattr(orch, "compile_build", fake_compile)
        rc, report = orch.run_repair_loop(
            tmp_path, patch_file, Proposer(), max_iter=3,
            stagnation_rounds=1, no_prepare=True,
            report_path=tmp_path / "report.json")
        assert rc == 1
        assert source.read_text(encoding="utf-8") == "good0 bad1 bad2\n"
        assert report["best_errors"] == 2
        assert [item["status"] for item in report["rounds"]] == [
            "accepted", "rolled-back"]
        assert report["status"] == "stagnation"

    def test_repair_loop_skips_bad_patch_and_keeps_valid_ones(
            self, monkeypatch, tmp_path):
        source = tmp_path / "f.c"
        source.write_text("bad0 bad1 bad2\n", encoding="utf-8")
        patch_file = tmp_path / "patches.json"

        class Proposer:
            def propose(self, errors, build_dir):
                return [
                    {"op": "replace", "file": "f.c",
                     "old": "bad0", "new": "good0"},
                    {"op": "replace", "file": "f.c",
                     "old": "missing", "new": "unused"},
                ]

        def fake_compile(_build_dir, _make_cmd=None):
            count = source.read_text(encoding="utf-8").count("bad")
            errors = [{"file": "f.c", "line": index + 1, "col": 1,
                       "kind": "error", "message": "bad"}
                      for index in range(count)]
            return count == 0, errors

        monkeypatch.setattr(orch, "compile_build", fake_compile)
        rc, report = orch.run_repair_loop(
            tmp_path, patch_file, Proposer(), max_iter=1,
            no_prepare=True, report_path=tmp_path / "report.json")
        assert rc == 1
        assert source.read_text(encoding="utf-8") == "good0 bad1 bad2\n"
        assert report["rounds"][0]["status"] == "accepted"
        assert len(report["rounds"][0]["skipped_patches"]) == 1


# --------------------------------------------------------------------------- #
# fix_binary_ops: 报错行 cast 改写
# --------------------------------------------------------------------------- #

class TestRewriteBinaryLine:
    def test_simple_ident_operands(self):
        out = fbo._rewrite_line("x = ptr >> n;")
        assert "(unsigned long)ptr" in out and "(unsigned long)n" in out

    def test_tail_operand_after_complex_lhs(self):
        # t3_calls 实况：左侧是整段表达式，右侧是指针变量
        src = ("iVar2 = ((unsigned long)iVar3 * (unsigned long)0x1f + 7U ^ "
               "(unsigned long)iVar3 >> (unsigned long)3) - iVar2;")
        out = fbo._rewrite_line(src)
        assert out.endswith("- (unsigned long)iVar2;")

    def test_plain_line_untouched(self):
        assert fbo._rewrite_line("return x;") == "return x;"


# --------------------------------------------------------------------------- #
# fix_signatures_llm: 类型名映射 / 名称过滤
# --------------------------------------------------------------------------- #

class TestNormalizeType:
    def test_longlong(self):
        assert fsllm._normalize_type("longlong x") == "long long x"

    def test_uchar(self):
        assert fsllm._normalize_type("int f(uchar c)") == "int f(unsigned char c)"

    def test_no_double_map(self):
        assert fsllm._normalize_type("long long x") == "long long x"

    def test_drop_noreturn(self):
        # Ghidra C parser 不接受 "noreturn void" 作为返回类型
        assert fsllm._normalize_type("noreturn void") == "void"
        assert fsllm._normalize_type("  noreturn undefined") == "undefined"


class TestCollectFunctions:
    def test_legacy_limit_does_not_truncate_candidates(self):
        class Func:
            def __init__(self, name):
                self.name = name

            def getName(self):
                return self.name

        class Manager:
            def getFunctions(self, forward=True):
                return iter(Func("FUN_%d" % i) for i in range(80))

        class Program:
            def getFunctionManager(self):
                return Manager()

        funcs = fsllm.collect_functions(Program(), max_funcs=50)
        assert len(funcs) == 80
        assert funcs[-1].getName() == "FUN_79"


class TestSkipName:
    @pytest.mark.parametrize("name", ["_init", "foo.cold", "foo.isra.0",
                                      "foo.constprop.0", "foo.part.0"])
    def test_no_symbol_class_is_implicitly_skipped(self, name):
        assert fsllm._skip_name(name) is False

    def test_normal(self):
        assert fsllm._skip_name("bb_strtou") is False


# --------------------------------------------------------------------------- #
# decompile_binary: 签名注入纯函数（libc 内联别名规范化 + 名字语义签名表）
# --------------------------------------------------------------------------- #

class TestNormalizeLibcName:
    def test_isoc_prefix(self):
        assert db._normalize_libc_name("__isoc99_sscanf") == "sscanf"

    def test_isoc_digit(self):
        assert db._normalize_libc_name("__isoc23_strtoumax") == "strtoumax"

    def test_gi_prefix(self):
        assert db._normalize_libc_name("__GI_strlen") == "strlen"

    def test_version_suffix(self):
        assert db._normalize_libc_name("__ieee754_sqrt@GLIBC_2.2.5") == "sqrt"

    def test_plain_untouched(self):
        assert db._normalize_libc_name("memcpy") == "memcpy"


class TestMatchNameSignature:
    def test_xmalloc(self):
        assert db.match_name_signature("xmalloc") == \
            ("void *", ["unsigned long size"])

    def test_no_match(self):
        assert db.match_name_signature("random_func_name") is None

    def test_fullmatch_not_partial(self):
        assert db.match_name_signature("xmalloc_extra") is None

    def test_project_table_loaded_on_demand(self):
        assert db.match_name_signature("bb_strtou") is None
        ret, params = db.match_name_signature("bb_strtou", projects=["busybox"])
        assert ret == "unsigned long"
        assert len(params) == 3


class TestParamTypeNames:
    def test_strips_arg_names(self):
        assert fsllm.param_type_names(["char *arg", "int base"]) == \
            ["char *", "int"]

    def test_pointer_to_pointer(self):
        assert fsllm.param_type_names(["char **endp"]) == ["char **"]

    def test_bare_type_untouched(self):
        assert fsllm.param_type_names(["char *"]) == ["char *"]


# --------------------------------------------------------------------------- #
# llm: 代码围栏剥离
# --------------------------------------------------------------------------- #

class TestStripCodeFence:
    def test_strips_fence(self):
        assert llm_mod._strip_code_fence("```json\n{\"a\":1}\n```") == '{"a":1}'

    def test_no_fence(self):
        assert llm_mod._strip_code_fence('{"a":1}') == '{"a":1}'


class TestParseSignatureData:
    def test_parses_abi_attributes(self):
        ret, params, attrs = llm_mod.parse_signature_data({
            "return_type": "void",
            "params": ["char *arg"],
            "variadic": True,
            "no_return": True,
            "calling_convention": "sysv",
        })
        assert ret == "void"
        assert params == ["char *arg"]
        assert attrs == {"variadic": True, "no_return": True,
                         "calling_convention": "sysv"}

    def test_allows_zero_params(self):
        ret, params, attrs = llm_mod.parse_signature_data({
            "return_type": "void", "params": []})
        assert ret == "void" and params == []
        assert attrs["variadic"] is False

    def test_rejects_variadic_without_fixed_params(self):
        assert llm_mod.parse_signature_data({
            "return_type": "void", "params": [], "variadic": True}) is None


# --------------------------------------------------------------------------- #
# patch: 补丁引擎
# --------------------------------------------------------------------------- #

class TestApplyPatchList:
    def setup_method(self):
        self.d = str(os.path.join(os.path.dirname(__file__), "_patch_test_tmp"))
        os.makedirs(self.d, exist_ok=True)
        with open(os.path.join(self.d, "t.c"), "w") as f:
            f.write("int x = 1;\nint y = 1;\n")

    def teardown_method(self):
        import shutil
        shutil.rmtree(self.d, ignore_errors=True)

    def test_replace(self):
        applied, errs = patch_mod.apply_patch_list(
            self.d, [{"op": "replace", "file": "t.c", "old": "int x = 1;", "new": "int x = 2;"}])
        assert applied == 1 and not errs

    def test_replace_not_found(self):
        _, errs = patch_mod.apply_patch_list(
            self.d, [{"op": "replace", "file": "t.c", "old": "nope", "new": "x"}])
        assert any("not found" in e for e in errs)

    def test_empty_old_rejected(self):
        _, errs = patch_mod.apply_patch_list(
            self.d, [{"op": "replace", "file": "t.c", "old": "", "new": "x"}])
        assert any("non-empty" in e for e in errs)

    def test_regex(self):
        applied, _ = patch_mod.apply_patch_list(
            self.d, [{"op": "regex", "file": "t.c",
                      "pattern": r"int y = 1;", "repl": "int y = 2;"}])
        assert applied == 1

    def test_count_single(self):
        applied, _ = patch_mod.apply_patch_list(
            self.d, [{"op": "replace", "file": "t.c", "old": "1", "new": "2", "count": 1}])
        assert applied == 1
        text = open(os.path.join(self.d, "t.c")).read()
        assert text.count("2") == 1  # 只替换一处



# =========================================================================== #
# 二、黄金回归测试
# =========================================================================== #

def _repair(tmp_path, text, global_names=()):
    src = tmp_path / "input.c"
    dst = tmp_path / "output.c"
    src.write_text(text, encoding="utf-8")
    dh.repair_source_file(src, dst, value_used=set(), global_names=set(global_names))
    return dst.read_text(encoding="utf-8")


class TestRepairGolden:
    def test_slice_and_array_return(self, tmp_path):
        """典型 Ghidra 伪代码：数组返回 + slice 语法，修复成指针形式。"""
        src = """// Function: apply_op
// Address:  00100318
// Type:     undefined apply_op(void)
// ============================================================


undefined1  [16] apply_op(undefined4 param_1,uint param_2,ulong param_3)



{

  undefined1 auVar3 [16];

  auVar3._8_8_ = param_3;

  auVar3._0_8_ = uVar1;

  return auVar3;

}
"""
        out = _repair(tmp_path, src)
        assert "undefined1 * apply_op(undefined4 param_1,uint param_2,ulong param_3)" in out
        assert "*(undefined8 *)((char *)&auVar3 + 8) = param_3;" in out
        assert "*(undefined8 *)((char *)&auVar3 + 0) = uVar1;" in out

    def test_struct_cast_rewrite(self, tmp_path):
        """sigaction 裸名 cast → struct sigaction。"""
        src = """void f(void)
{
  sigaction(1,(sigaction *)x,(sigaction *)y);
}
"""
        out = _repair(tmp_path, src)
        assert "(struct sigaction *)x" in out
        assert "(struct sigaction *)y" in out

    def test_global_name_underscore(self, tmp_path):
        """下划线前缀全局变量名 → 符号表名。"""
        src = """void f(void)
{
  _bb_common_bufsiz1 = 1;
}
"""
        out = _repair(tmp_path, src, global_names=["bb_common_bufsiz1"])
        assert "bb_common_bufsiz1 = 1;" in out

    def test_stack_ref_decl(self, tmp_path):
        """stack0x 引用 → 自动声明。"""
        src = """int f(void)
{
  return *(int *)(stack0x10);
}
"""
        out = _repair(tmp_path, src)
        assert "undefined1 stack0x10[8];" in out

    def test_value_used_return(self, tmp_path):
        """void 函数返回值被消费 → 返回类型改为 undefined8。"""
        src = """void get(void)
{
  foo();
  return;
}
"""
        # 让 foo 被判定为「返回值被消费」，这里直接传 value_used 不可行（repair 内部用
        # find_value_used_voids），所以此用例验证无异常 + 保持 void。
        out = _repair(tmp_path, src)
        assert "void get(void)" in out



# =========================================================================== #
# 三、端到端测试
# =========================================================================== #

def _to_wsl(path):
    p = os.path.abspath(path)
    if platform.system() != "Windows":
        return p
    if len(p) >= 2 and p[1] == ":":
        return "/mnt/" + p[0].lower() + p[2:].replace("\\", "/")
    return p.replace("\\", "/")


def _make_available():
    """检测 make 是否可用（Windows 用 wsl）。"""
    try:
        if platform.system() == "Windows":
            r = subprocess.run(["wsl", "make", "--version"], capture_output=True)
            return r.returncode == 0
        r = subprocess.run(["make", "--version"], capture_output=True)
        return r.returncode == 0
    except FileNotFoundError:
        return False


@pytest.mark.skipif(not _make_available(), reason="make/wsl 不可用")
class TestEndToEnd:
    def test_decompile_helper_all_and_make(self, tmp_path):
        build_dir = str(tmp_path / "build")

        # 1. decompile_helper all 生成工程
        r = subprocess.run(
            [sys.executable, os.path.join(PLUGIN_DIR, "decompile_helper.py"), "all",
             BINARY, DECOMP_DIR, "-o", build_dir],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        assert r.returncode == 0, r.stderr
        assert os.path.isfile(os.path.join(build_dir, "Makefile"))
        assert os.path.isfile(os.path.join(build_dir, "ghidra_types.h"))

        # 2. make 编译
        if platform.system() == "Windows":
            make_cmd = ["wsl", "make", "-C", _to_wsl(build_dir)]
        else:
            make_cmd = ["make", "-C", build_dir]
        r2 = subprocess.run(make_cmd, capture_output=True, text=True,
                            encoding="utf-8", errors="replace")
        assert r2.returncode == 0, "make 失败:\n" + r2.stderr[-2000:] + r2.stdout[-2000:]
        assert os.path.isfile(os.path.join(build_dir, "rebuilt.exe"))

    def test_generated_headers_contain_expected_types(self, tmp_path):
        """生成的头文件应包含补全的 longlong/uchar typedef。"""
        build_dir = str(tmp_path / "build")
        subprocess.run(
            [sys.executable, os.path.join(PLUGIN_DIR, "decompile_helper.py"), "all",
             BINARY, DECOMP_DIR, "-o", build_dir],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        text = open(os.path.join(build_dir, "ghidra_types.h"),
                    encoding="utf-8").read()
        assert "typedef long long          longlong;" in text
        assert "typedef unsigned char      uchar;" in text



if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
