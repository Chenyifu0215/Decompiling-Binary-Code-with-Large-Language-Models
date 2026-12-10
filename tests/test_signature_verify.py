"""Regression tests for signature verification baseline handling."""

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
PLUGIN_DIR = HERE.parent / "plugins"
sys.path.insert(0, str(PLUGIN_DIR))

import fix_signatures_llm as fsllm


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_restore_build_baseline_keeps_changed_sources_and_filters_conflicts(tmp_path):
    backup_dir = tmp_path / "backup"
    build_dir = tmp_path / "build"
    _write(backup_dir / "foo.c", "/* foo baseline */\n")
    _write(backup_dir / "bar.c", "/* bar baseline */\n")
    _write(backup_dir / "Makefile", "SRCS = foo.c bar.c\n")
    _write(
        backup_dir / "function_prototypes.h",
        "extern int foo(int);\n"
        "extern int bar(int, int);\n"
        "extern int fallback();\n",
    )
    backup = {
        "backup_dir": str(backup_dir),
        "files": ["foo.c", "bar.c", "Makefile", "function_prototypes.h"],
    }

    _write(build_dir / "foo.c", "/* foo regenerated with new signature */\n")
    _write(build_dir / "bar.c", "/* bar regenerated */\n")
    _write(build_dir / "conflict.c", "/* conflict recreated by helper */\n")
    _write(build_dir / "Makefile", "SRCS = foo.c bar.c conflict.c\n")
    _write(
        build_dir / "function_prototypes.h",
        "extern int foo(int, int);\n"
        "extern int bar(int);\n"
        "extern int conflict(int);\n",
    )

    stats = fsllm.restore_build_baseline(build_dir, backup, {"foo"})

    assert stats == {"restored_files": 2, "removed_files": 1,
                     "updated_prototypes": 1}
    assert "new signature" in (build_dir / "foo.c").read_text(encoding="utf-8")
    assert (build_dir / "bar.c").read_text(encoding="utf-8") == "/* bar baseline */\n"
    assert not (build_dir / "conflict.c").exists()
    assert (build_dir / "Makefile").read_text(encoding="utf-8") == "SRCS = foo.c bar.c\n"
    prototypes = (build_dir / "function_prototypes.h").read_text(encoding="utf-8")
    assert "foo(int, int)" in prototypes
    assert "bar(int, int)" in prototypes
    assert "fallback()" in prototypes
    assert "conflict" not in prototypes


def test_restore_build_baseline_without_backup_is_noop(tmp_path):
    build_dir = tmp_path / "build"
    _write(build_dir / "foo.c", "/* keep */\n")

    stats = fsllm.restore_build_baseline(
        build_dir, {"backup_dir": str(tmp_path / "missing"), "files": []}, {"foo"})

    assert stats == {"restored_files": 0, "removed_files": 0,
                     "updated_prototypes": 0}
    assert (build_dir / "foo.c").read_text(encoding="utf-8") == "/* keep */\n"


def test_prescreen_errors_uses_single_incremental_make(monkeypatch):
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    names, count = fsllm.prescreen_errors("build")

    assert names == set()
    assert count == 0
    assert len(calls) == 1
    assert "clean" not in calls[0]


def test_prescreen_collects_signature_and_abi_errors(monkeypatch):
    errors = [
        {"file": "a.c", "line": 1,
         "message": "too few arguments to function ‘FUN_A’"},
        {"file": "b.c", "line": 2,
         "message": "conflicting types for ‘FUN_B’"},
        {"file": "c.c", "line": 3,
         "message": "declaration differs for 'FUN_C'"},
        {"file": "d.c", "line": 4,
         "message": "called object is not a function or function pointer: ‘FUN_D’"},
        {"file": "e.c", "line": 5,
         "message": "invalid operands to binary *"},
    ]
    monkeypatch.setattr(fsllm, "_compile_error_details", lambda _build: errors)
    names, returned = fsllm.prescreen_error_details("build")
    assert names == {"FUN_A", "FUN_B", "FUN_C", "FUN_D"}
    assert returned == errors


def test_attribute_validation_errors_uses_files_messages_and_callers():
    errors = [
        {"file": "FUN_A.c", "line": 1, "message": "invalid operands"},
        {"file": "caller.c", "line": 2, "message": "invalid operands"},
        {"file": "FUN_B.c", "line": 3,
         "message": "too many arguments to function ‘FUN_A’"},
        {"file": "other.c", "line": 4, "message": "invalid operands"},
    ]
    bad, unattributed = fsllm._attribute_validation_errors(
        errors, {"FUN_A", "FUN_B"}, {"FUN_A.c", "FUN_B.c"},
        {"caller.c": {"FUN_A"}})
    assert bad == {"FUN_A", "FUN_B"}
    assert unattributed == [errors[-1]]


def test_partial_rollback_plan_requires_attributable_non_total_regression():
    errors = [{"file": "FUN_A.c", "line": 1, "message": "invalid operands"}]
    bad, kept, unattributed, can_partial = fsllm._plan_partial_rollback(
        errors, {"FUN_A", "FUN_B"}, {"FUN_A.c", "FUN_B.c"},
        journal_available=True)
    assert (bad, kept, unattributed, can_partial) == (
        {"FUN_A"}, {"FUN_B"}, [], True)

    bad, kept, unattributed, can_partial = fsllm._plan_partial_rollback(
        [{"file": "other.c", "line": 1, "message": "invalid operands"}],
        {"FUN_A", "FUN_B"}, {"FUN_A.c", "FUN_B.c"},
        journal_available=True)
    assert bad == set() and kept == set() and can_partial is False
    assert len(unattributed) == 1

    bad, kept, unattributed, can_partial = fsllm._plan_partial_rollback(
        errors + [{"file": "FUN_B.c", "line": 2, "message": "invalid operands"}],
        {"FUN_A", "FUN_B"}, {"FUN_A.c", "FUN_B.c"},
        journal_available=True)
    assert bad == {"FUN_A", "FUN_B"} and can_partial is False


def test_compile_error_count_uses_single_incremental_make(monkeypatch):
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    assert fsllm._compile_error_count("build") == 0
    assert len(calls) == 1
    assert "clean" not in calls[0]


def test_signature_validation_keeps_new_arity_errors():
    errors = [
        {"message": "too many arguments to function ‘FUN_changed’"},
        {"message": "too few arguments to function ‘FUN_other’"},
        {"message": "invalid operands to binary *"},
    ]

    filtered = fsllm._signature_validation_errors(errors, {"FUN_changed"})

    assert filtered == errors


def test_new_validation_errors_compares_signatures_not_counts():
    baseline = [
        {"file": "a.c", "line": 10, "message": "too few arguments to function ‘FUN_old’"},
        {"file": "b.c", "line": 20, "message": "invalid operands to binary *"},
    ]
    baseline_signatures = {fsllm._error_signature(error) for error in baseline}
    after = [
        {"file": "a.c", "line": 99, "message": "too few arguments to function ‘FUN_old’"},
        {"file": "b.c", "line": 20, "message": "invalid operands to binary *"},
        {"file": "c.c", "line": 30, "message": "too many arguments to function ‘FUN_changed’"},
        {"file": "d.c", "line": 40, "message": "too few arguments to function ‘FUN_noreturn’"},
        {"file": "FUN_changed.c", "line": 50,
         "message": "too many arguments to function ‘FUN_other’"},
    ]

    new_errors = fsllm._new_validation_errors(
        after, baseline_signatures, {"FUN_changed", "FUN_noreturn"},
        {"FUN_changed.c"})

    assert new_errors == [after[2], after[3], after[4]]
