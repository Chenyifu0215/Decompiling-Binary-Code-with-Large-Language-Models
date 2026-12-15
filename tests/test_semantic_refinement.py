import json
import shutil
import subprocess
import platform
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins"))
sys.path.insert(0, str(ROOT / "scripts"))
from demo_dynamic import prepare
from semantic_refine import parse_args
from semantic import controller
from semantic.config import load_upstream_dynamic_run
from semantic import analyzer, operator


def test_struct_field_and_string_comment_not_renamed():
    """同名结构体字段、注释、字符串字面量不得被局部变量改名误伤。"""
    src = (
        b'struct Node { int local_c; };\n'
        b'int f(struct Node *p) {\n'
        b'    int local_c;\n'
        b'    /* local_c in comment */\n'
        b'    const char *s = "local_c";\n'
        b'    local_c = p->local_c + 1;\n'
        b'    return local_c + (s[0] != 0);\n'
        b'}\n'
    )
    backend = analyzer.FallbackCAnalyzer()
    func = backend.analyze_file(src, "node.c")[0]
    plan = {"function": "f", "operation": "rename_local", "source_hash": func.source_sha256, "allowed": list(func.symbols)}
    res = operator.apply_local_renames(
        src, func, plan,
        [{"symbol": "v1", "name": "node_count", "evidence": "读取 p->local_c 并加一后返回。"}],
    )
    text = res.new_source_bytes.decode("utf-8")
    assert "struct Node { int local_c; };" in text
    assert "/* local_c in comment */" in text
    assert 'const char *s = "local_c";' in text
    assert "node_count = p->local_c + 1;" in text
    assert "return node_count + (s[0] != 0);" in text
    assert res.alpha_equivalent is True


def test_shadowed_and_macro_colliding_locals_skipped():
    """同名遮蔽或与 #define 宏同名的局部变量应被保守跳过。"""
    src = (
        b"#define local_10 42\n"
        b"int g(int param_1) {\n"
        b"    int local_10;\n"
        b"    int local_20;\n"
        b"    {\n"
        b"        int local_20;\n"
        b"        local_20 = 1;\n"
        b"    }\n"
        b"    local_20 = param_1;\n"
        b"    return local_20;\n"
        b"}\n"
    )
    backend = analyzer.FallbackCAnalyzer()
    func = backend.analyze_file(src, "shadow.c")[0]
    assert "local_10" in func.skipped_symbols
    assert "local_20" in func.skipped_symbols
    assert func.symbols == {}


def test_alpha_equivalence_rejects_stealth_logic_change():
    """即使符号名改得合法，若有人偷偷改了运算符或常量，Alpha-等价校验必须判 False。"""
    before = b"int h(int a) {\n    int local_c;\n    local_c = a + 1;\n    return local_c;\n}\n"
    tampered = b"int h(int a) {\n    int total;\n    total = a + 2;\n    return total;\n}\n"
    ok = operator.check_alpha_equivalence(
        before, tampered, (0, len(before)), (0, len(tampered)), {b"total": b"local_c"}
    )
    assert ok is False


def test_operator_rejects_invalid_advice_cases():
    """验证命名冲突、未授权形参、版本过期、附带非法字段、回退为占位名均被拒绝。"""
    src = b"int k(int param_1) {\n    int local_1;\n    int local_2;\n    local_1 = param_1;\n    local_2 = local_1;\n    return local_2;\n}\n"
    backend = analyzer.FallbackCAnalyzer()
    func = backend.analyze_file(src, "k.c")[0]
    plan = {"function": "k", "operation": "rename_local", "source_hash": func.source_sha256, "allowed": list(func.symbols)}

    bad_cases = [
        # 两个符号映射到同一个新名
        [{"symbol": "v1", "name": "val", "evidence": "e1"}, {"symbol": "v2", "name": "val", "evidence": "e2"}],
        # 未授权形参
        [{"symbol": "param_1", "name": "input_val", "evidence": "e"}],
        # 附带额外字段
        [{"symbol": "v1", "name": "val", "evidence": "e", "code": "return 0;"}],
        # 建议名是 C 关键字
        [{"symbol": "v1", "name": "return", "evidence": "e"}],
        # 建议名仍是 Ghidra 占位符
        [{"symbol": "v1", "name": "local_99", "evidence": "e"}],
    ]
    for advice in bad_cases:
        with pytest.raises(ValueError):
            operator.apply_local_renames(src, func, plan, advice)

    # 源码版本过期
    with pytest.raises(ValueError):
        operator.apply_local_renames(
            src + b" ", func, plan, [{"symbol": "v1", "name": "cur", "evidence": "e"}]
        )


def test_bytes_and_scope():
    source = 'int first(void){return 1;} int f(void){/*中文*/int local_1=2;\r\nreturn local_1;}\r\n'.encode()
    func = analyzer.FallbackCAnalyzer().analyze_file(source, "f.c")[1]
    assert source[func.func_span.start:].startswith(b"int f")
    assert all(source[s.start:s.end] == b"local_1" for s in func.symbols["v1"].ref_spans)
    for change in (b'/* x */', b'"new"', b'// ...'):
        assert not operator.check_alpha_equivalence(source, source + change,
                                                        (0, len(source)), (0, len(source+change)), {})
    for body in ("int x=0;for(int x=0;x<2;x++){}", "use(x);int x=1;", "static int x=0;"):
        src = f"int f(void){{{body}return x;}}".encode()
        assert not analyzer.FallbackCAnalyzer().analyze_file(src, "f.c")[0].symbols


def test_advisor_contract(monkeypatch):
    import llm
    from semantic.advisor import LLMAdvisor, BudgetExhausted

    monkeypatch.setenv("LLM_API_KEY", "mock-key")
    plan = {"function": "f", "file": "/secret", "operation": "rename_local", "allowed": ["v1"],
            "symbols": [{"symbol": "v1", "current_name": "x", "occurrences": 2}]}
    config = {"repair": {"max_completion_tokens": 120, "max_llm_calls": 1, "max_total_tokens": 4000}}
    advisor = LLMAdvisor(config, {"llm_requests": 0, "reserved_tokens": 0})
    item = {"symbol": "v1", "name": "total", "evidence": "返回值"}
    def request(open_request, req, *args):
        assert all(key not in req.data for key in (b"secret", b"mock-key", b"heldout"))
        assert json.loads(req.data)["max_tokens"] == 120
        return json.dumps({"usage": {"prompt_tokens": 15}, "choices": [{"message": {
            "content": json.dumps({"suggestions": [item]})}}]}).encode()
    monkeypatch.setattr(llm, "_urlopen_with_retry", request)
    monkeypatch.setattr(llm, "_cache_load", lambda key: None)
    monkeypatch.setattr(llm, "_cache_store", lambda *args: None)
    assert advisor.suggest(plan, b'int f(){/*heldout*/int x=1;return x;}', 0) == [item]
    assert advisor.usage()["prompt_tokens"] == 15
    with pytest.raises(BudgetExhausted):
        advisor.suggest(plan, b"", 1)
    model = advisor.proposer
    for response in (None, {}, {"suggestions": [item], "extra": True},
                     {"suggestions": [item, item]}, {"suggestions": [dict(item, symbol="v2")]},
                     {"suggestions": [dict(item, evidence=" ")]}, {"suggestions": [dict(item, code="")] }):
        monkeypatch.setattr(model, "_chat_json", lambda *args, **kw: response)
        with pytest.raises(llm.SemanticModelError):
            model.propose_semantic_renames(dict(plan, source=""))
    monkeypatch.setattr(model, "_chat_json", lambda *args, **kw: {"suggestions": []})
    assert model.propose_semantic_renames(dict(plan, source="")) == []



@pytest.fixture
def project(tmp_path):
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "amd64") or not shutil.which("gcc"):
        pytest.skip("requires Linux x86-64 and GCC")
    base = tmp_path / "demo"
    config = prepare(base)
    shutil.copyfile(base / "reference.c", base / "source/main.c")
    replay = base / "names.json"
    replay.write_text(json.dumps({"main": [{"symbol": "v1", "name": "count", "evidence": "<script>"}]}))
    return base, ["--config", str(config), "--mode", "replay", "--replay-file", str(replay),
                  "--evaluation-manifest", str(base / "evaluation.json"), "--output", str(tmp_path / "out")]


def test_cli_replay(project):
    base, argv = project
    path = base / "result.json"
    cmd = [sys.executable, str(ROOT / "plugins/semantic_refine.py"), *argv, "--result-file", str(path)]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    result = json.loads(path.read_text())
    root = Path(result["run_dir"])
    assert json.loads((root / "results.json").read_text()) == result
    assert result["status"] == "SEMANTIC_VALIDATED"
    assert result["metrics"]["accepted_attempts"] == 1, result["attempts"]
    assert "int count =" in (root / "best/source/main.c").read_text()
    assert (base / "source/main.c").read_bytes() == (base / "reference.c").read_bytes()
    assert json.loads((root / "accepted_renames.jsonl").read_text())["old_name"] == "n"
    assert "&lt;script&gt;" in (root / "report.html").read_text()
    checks = json.loads((root / "attempts/0001/checks.json").read_text())
    assert checks["proto"]["status"] == "skipped" and checks["alpha_equivalent"]
    assert set(checks["builds"]) == {"normal", "instrumented"}
    assert (root / "attempts/0001/patch.diff").stat().st_size


def test_handoff_and_failed_baseline(project):
    from dynamic.config import load_config
    from dynamic.controller import run
    base, argv = project
    shutil.copyfile(ROOT / "tests/dynamic_cases/source/main.c", base / "source/main.c")
    blocked = controller.run(parse_args(argv))
    assert blocked["status"] == "NEEDS_REPAIR" and not blocked["attempts"]
    dynamic = run(load_config(argv[1]), base / "evaluation.json", progress=lambda x: None)
    root = Path(dynamic["run_dir"])
    assert dynamic["status"] == "TEST_VALIDATED", dynamic["reason"]
    args = parse_args(["--dynamic-run", str(root), *argv[2:]])
    result = controller.run(args)
    assert result["status"] == "SEMANTIC_VALIDATED", result["reason"]
    assert result["metrics"]["accepted_attempts"] == 1
    for name in ("best/source/main.c", "inputs/repair.json", "inputs/reference"):
        path = root / name
        data = path.read_bytes()
        path.write_bytes(data + b" ")
        with pytest.raises(ValueError, match="SHA-256"):
            load_upstream_dynamic_run(root)
        path.write_bytes(data)


def test_eval_reverts(project):
    base, argv = project
    source = base / "source/main.c"
    source.write_text(source.read_text().replace("return 0;", "return n == 5;"))
    result = controller.run(parse_args(argv))
    assert result["status"] == "EVAL_REGRESSED"
    assert result["metrics"]["eval_regressed_reverts"] == result["metrics"]["accepted_attempts"] == 1
    assert (Path(result["run_dir"]) / "best/source/main.c").read_bytes() == source.read_bytes()


def test_protect_inputs(project):
    base, argv = project
    for flag, path in [("--result-file", p) for p in ("config.yaml", "source/x", "names.json", "evaluation.json")] + [
            ("--output", "source/out")]:
        with pytest.raises(ValueError):
            controller.run(parse_args([*argv, flag, str(base / path)]))


@pytest.mark.parametrize("case", ["changed", "overlap", "tamper", "cancel"])
def test_fail_closed(project, monkeypatch, case):
    base, argv = project
    evaluation = base / "evaluation.json"
    original = controller.apply_local_renames
    if case == "overlap":
        evaluation.write_text((base / "repair.json").read_text().replace("two", "duplicate"))

    def inject(*args):
        result = original(*args)
        if case == "changed":
            evaluation.write_text("{}")
        elif case == "tamper":
            result.new_source_bytes = result.new_source_bytes.replace(b"return 0;", b"return 1;")
        elif case == "cancel":
            raise KeyboardInterrupt
        return result

    monkeypatch.setitem(controller.OPERATIONS, "rename_local", (inject, controller.verify_local_edit))
    result = controller.run(parse_args(argv))
    root = Path(result["run_dir"])
    assert (root / "best/source/main.c").read_bytes() == (base / "source/main.c").read_bytes()
    if case == "tamper":
        assert result["attempts"][0]["reason"] == "alpha_equivalence_failed"
        assert not (root / "attempts/0001/source").exists()
    elif case == "cancel":
        assert result["status"] == "CANCELLED"
    else:
        assert result["status"] == "UNVERIFIED" and "evaluation" in result["reason"]


def test_multi_round_reanalysis(project):
    base, argv = project
    source = base / "source/main.c"
    source.write_bytes(b"int extra(void){int local_c=4;return local_c;}\n" + source.read_bytes())
    (base / "names.json").write_text(json.dumps([
        [{"symbol": "v1", "name": "default_value", "evidence": "constant"}],
        [{"symbol": "v1", "name": "count", "evidence": "size"}]]))
    result = controller.run(parse_args(argv))
    assert result["metrics"]["accepted_attempts"] == 2, result["attempts"]
    root = Path(result["run_dir"])
    assert (root / "best/source/main.c").read_text().count("default_value") == 2
    assert "int count " in (root / "best/source/main.c").read_text()
    assert json.loads((root / "attempts/0002/plan.json").read_text())["source_hash"] == controller.digest(
        root / "attempts/0001/source/main.c")


def test_model_error_and_skip(project, monkeypatch):
    import llm
    base, argv = project
    monkeypatch.setenv("LLM_API_KEY", "mock-key")
    def fail(*args, **kwargs):
        raise TimeoutError
    monkeypatch.setattr(llm.LLMProposer, "_chat_json", fail)
    args = parse_args([*argv[:2], "--mode", "llm", *argv[6:]])
    result = controller.run(args)
    assert result["status"] == "MODEL_ERROR" and result["metrics"]["model_error_attempts"] == 1
    monkeypatch.setattr(llm.LLMProposer, "_chat_json", lambda *a, **kw: {"suggestions": []})
    skipped = controller.run(args)
    assert skipped["metrics"]["skipped_attempts"] == 1 and skipped["metrics"]["model_error_attempts"] == 0


def test_large_edit_and_prototypes(tmp_path):
    from semantic.verify import stage_verified_file_candidate, check_proto_non_regression
    base = tmp_path / "source"
    base.mkdir()
    (base / "function_prototypes.h").write_text("extern int sum(int a, int b);\n")
    (base / "main.c").write_text("/*" + "a"*40000 + "*/\nint f(void){return sum(1,2);}\n")
    candidate, diff = stage_verified_file_candidate(base, tmp_path / "round", controller.inventory(base),
                                                    "main.c", (base / "main.c").read_bytes().replace(b"1,2", b"1"))
    assert diff and check_proto_non_regression(base, candidate)["status"] == "failed"


def test_decl_and_macro_ambiguity(tmp_path):
    from semantic.referee import select
    backend = analyzer.FallbackCAnalyzer()
    for src in (b"int f(){int x; {T *x=0;}return x;}",
                b"#define VALUE x\nint f(){int x=1;return VALUE;}",
                b"int f(){int x=1;goto x;x:return x;}"):
        assert not backend.analyze_file(src, "f.c")[0].symbols
    (tmp_path / "m.h").write_text("#define local_1 1\n")
    (tmp_path / "f.c").write_text("int f(){int local_1=0;return local_1;}")
    assert select(tmp_path, ["f.c"], backend, set()) is None


def test_reverse_mapping_alone_cannot_authorize_field_changes():
    src = b"int f(struct Node *p){int x=0;return x+p->x;}"
    func = analyzer.FallbackCAnalyzer().analyze_file(src, "n.c")[0]
    advice = [{"symbol": "v1", "name": "total", "evidence": "sum"}]
    both = src.replace(b"x", b"total")
    assert operator.check_alpha_equivalence(src, both, (0, len(src)), (0, len(both)), {b"total": b"x"})
    assert not controller.verify_local_edit(src, both, func, advice)
    assert controller.verify_local_edit(src, both.replace(b"->total", b"->x"), func, advice)
