"""Tests for the independent LLM linker-error repair stage."""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLUGIN_DIR = HERE.parent / "plugins"
sys.path.insert(0, str(PLUGIN_DIR))

import fix_link_llm as fll


def _evidence():
    return {
        "symbols": [
            {"name": "DATA_X", "bytes_hex": "01020304"},
            {"name": "FUNC_X"},
        ],
        "existing_symbols": ["real_target", "strncpy"],
    }


def test_validate_data_action_requires_exact_elf_bytes():
    actions = [{
        "symbol": "DATA_X", "kind": "data", "ctype": "unsigned char",
        "size": 4, "initializer_hex": "01020304", "source": "elf-bytes",
    }]
    valid, errors = fll.validate_actions(actions, _evidence())
    assert valid == actions
    assert errors == []

    actions[0]["initializer_hex"] = "01020305"
    valid, errors = fll.validate_actions(actions, _evidence())
    assert valid == []
    assert "does not match ELF bytes" in errors[0]


def test_validate_rejects_empty_function_stub():
    actions = [{
        "symbol": "FUNC_X", "kind": "intrinsic",
        "code": "int FUNC_X(int x) { return 0; }",
    }]
    valid, errors = fll.validate_actions(actions, _evidence())
    assert valid == []
    assert "empty stubs are forbidden" in errors[0]


def test_validate_rejects_macro_only_intrinsic():
    actions = [{
        "symbol": "FUNC_X", "kind": "intrinsic",
        "code": "#define FUNC_X(x) ((long long)(x))",
    }]
    valid, errors = fll.validate_actions(actions, _evidence())
    assert valid == []
    assert "missing external function definition" in errors[0]


def test_validate_accepts_semantic_wrapper():
    actions = [{
        "symbol": "FUNC_X", "kind": "wrapper",
        "code": "int FUNC_X(int x) { return real_target(x); }",
    }]
    valid, errors = fll.validate_actions(actions, _evidence())
    assert valid == actions
    assert errors == []


def test_validate_externalizes_static_inline_intrinsic():
    actions = [{
        "symbol": "FUNC_X", "kind": "intrinsic",
        "code": "static inline int FUNC_X(int x) { return x + 1; }",
    }]
    valid, errors = fll.validate_actions(actions, _evidence())
    assert errors == []
    assert valid[0]["code"].startswith("int FUNC_X")
    assert "static inline" not in valid[0]["code"]


def test_apply_actions_merges_previous_generated_symbols(tmp_path):
    (tmp_path / "Makefile").write_text("SRCS = raw.c\n", encoding="utf-8")
    (tmp_path / fll.ACTIONS_FILE).write_text(
        '[{"symbol":"OLD","kind":"alias","target":"real_target"}]',
        encoding="utf-8")
    fll.apply_actions(tmp_path, [{
        "symbol": "FUNC_X", "kind": "wrapper",
        "code": "int FUNC_X(int x) { return real_target(x); }",
    }])
    rendered = (tmp_path / fll.GENERATED_SOURCE).read_text(encoding="utf-8")
    assert "OLD" in rendered
    assert "FUNC_X" in rendered


def test_validate_alias_target_must_exist():
    actions = [{"symbol": "FUNC_X", "kind": "alias", "target": "missing"}]
    valid, errors = fll.validate_actions(actions, _evidence())
    assert valid == []
    assert "not an existing symbol" in errors[0]


def test_render_generated_source_contains_data_and_wrapper():
    actions = [
        {"symbol": "DATA_X", "kind": "data", "ctype": "unsigned char",
         "size": 4, "initializer_hex": "01020304"},
        {"symbol": "FUNC_X", "kind": "wrapper",
         "code": "int FUNC_X(int x) { return real_target(x); }"},
    ]
    rendered = fll.render_generated_source(actions)
    assert "unsigned char DATA_X[4] = {0x01, 0x02, 0x03, 0x04};" in rendered
    assert "int FUNC_X(int x)" in rendered


def test_repair_stage_collects_all_unresolved_symbols(monkeypatch, tmp_path):
    output = "\n".join(
        "undefined reference to `SYM_%d'" % i for i in range(25))
    monkeypatch.setattr(fll.lr, "run_make", lambda _build: (1, output))
    captured = {}

    def fake_evidence(_binary, _build, _decomp, symbols, *_args):
        captured["symbols"] = symbols
        return {"symbols": [{"name": name} for name in symbols],
                "existing_symbols": []}

    class UnavailableProposer:
        def __init__(self, **_kwargs):
            pass

        def _available(self):
            return False

    monkeypatch.setattr(fll, "build_evidence", fake_evidence)
    monkeypatch.setattr(fll, "LLMProposer", UnavailableProposer)
    report = fll.repair_link_llm(
        tmp_path / "binary", tmp_path / "build", max_symbols=20)
    assert set(captured["symbols"]) == {"SYM_%d" % i for i in range(25)}
    assert report["status"] == "skipped-no-api-key"


def test_repair_stage_skips_when_c_compile_errors_exist(monkeypatch, tmp_path):
    monkeypatch.setattr(fll.lr, "run_make", lambda _build: (
        1, "raw.c:1:1: error: broken\n"))
    report = fll.repair_link_llm(
        tmp_path / "binary", tmp_path / "build",
        report_path=tmp_path / "report.json")
    assert report["status"] == "skipped-compile-errors"
    assert report["before_compile_errors"] == 1
