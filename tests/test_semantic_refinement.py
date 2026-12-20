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
    assert result["metrics"]["active_renamed_symbols_count"] == 1
    assert result["metrics"]["reverted_to_baseline"] is False
    assert json.loads((root / "accepted_renames.jsonl").read_text())["active_in_best"] is True
    assert json.loads((root / "manifest.json").read_text())["model"] is None
    assert (root / "attempts/0001/normal/program").is_file()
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
    root = Path(result["run_dir"])
    metrics = json.loads((root / "results.json").read_text())["metrics"]
    assert metrics["renamed_symbols_count"] == 1
    assert metrics["active_renamed_symbols_count"] == 0
    assert metrics["reverted_to_baseline"] is True
    assert json.loads((root / "accepted_renames.jsonl").read_text())["active_in_best"] is False
    assert "已回退" in (root / "report.html").read_text()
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


def test_advisor_keeps_literals_and_bounds_context(monkeypatch):
    from semantic.advisor import LLMAdvisor, prepare_llm_function_source

    raw = br'''int f(){/* private */printf("count=%d\n", x); // private
    fopen("http://host/*path*/", "rb"); return strcmp(s, "\"--help");}'''
    advisor = LLMAdvisor({"repair": {"max_completion_tokens": 800}}, {})
    monkeypatch.setattr("semantic.advisor.reserve_proposal", lambda *args: True)
    seen = {}
    monkeypatch.setattr(advisor.proposer, "propose_semantic_renames",
                        lambda context, limit: seen.update(context) or [])
    plan = dict(function="f", operation="rename_local", allowed=["v1"], symbols=[])
    advisor.suggest(plan, raw, 0)
    assert "private" not in seen["source"]
    for fragment in (r'"count=%d\n"', '"http://host/*path*/"', '"rb"', r'"\"--help"'):
        assert fragment in seen["source"]
    commented = b"int/*" + b"x"*20000 + b"*/x; //hidden\\\r\nhidden\r\nreturn x;"
    assert prepare_llm_function_source(commented).strip() == "int x;  \r\nreturn x;"
    long = ('int f(){"' + '中' * 16001 + '";return 0;}').encode()
    for limit in (100, 16000):
        text = prepare_llm_function_source(long, limit)
        assert len(text) <= limit and "truncated" in text
        assert text.startswith("int f()") and text.endswith("return 0;}")


def test_header_macro_parameters_do_not_block_renames(tmp_path):
    from semantic.referee import select

    header = b"/*\n#define fake 0\n*/\n#define CONCAT(a, count) \\\n ((a)+(count))\n#define combine(x) CONCAT(x,1)\n"
    assert analyzer.mask_noncode_bytes(header)[1] == {"CONCAT", "combine"}
    (tmp_path / "types.h").write_bytes(header)
    path = tmp_path / "f.c"
    path.write_bytes(b"int f(){int count=2;return combine(count);}")
    func, _ = select(tmp_path, ["f.c"], analyzer.FallbackCAnalyzer(), set())
    assert func.symbols["v1"].name == "count"
    path.write_bytes(b"int f(){int local_c=2;return combine(local_c);}")
    func, plan = select(tmp_path, ["f.c"], analyzer.FallbackCAnalyzer(), set())
    advice = dict(symbol="v1", name="count", evidence="number")
    assert b"combine(count)" in operator.apply_local_renames(path.read_bytes(), func, plan, [advice]).new_source_bytes
    with pytest.raises(ValueError, match="macro_collision"):
        operator.apply_local_renames(path.read_bytes(), func, plan, [dict(advice, name="combine")])


@pytest.mark.parametrize("newline", [b"\n", b"\r\n"])
def test_splicing_is_local_to_function(newline):
    src = (b"#define INC(x) \\\n ((x)+1)\nint ok(){int local_1c=0;return INC(local_1c);}\n"
           b"int skip(){int y=1;return y\\\n+1;}\n").replace(b"\n", newline)
    ok, skip = analyzer.FallbackCAnalyzer().analyze_file(src, "a.c")
    assert ok.symbols["v1"].name == "local_1c"
    assert not skip.symbols and "y" in skip.skipped_symbols


@pytest.mark.parametrize("statement", [b'__asm__("nop");', b"\n  #define FLAG 1\n"])
def test_rename_guard_stays_within_function(statement):
    raw = (b'int first(){int x=1; puts("asm"); return x;}\n'
           b'int middle(){int y=2;' + statement + b'return y;}\n'
           b'int last(){int z=3; return z;}\n')
    first, middle, last = analyzer.FallbackCAnalyzer().analyze_file(raw, "a.c")
    assert first.symbols["v1"].name == "x"
    assert not middle.symbols
    assert middle.skipped_symbols["y"] == "unsupported_preprocessing_or_assembly"
    assert last.symbols["v1"].name == "z"


def test_compile_args_and_priority(tmp_path):
    from semantic.referee import select

    seen = []

    class Recording(analyzer.FallbackCAnalyzer):
        def analyze_file(self, source_bytes, file_path, compile_args=None):
            seen.append(compile_args)
            return super().analyze_file(source_bytes, file_path, compile_args)

    (tmp_path / "a.c").write_text("int z(){int local_1=1;return local_1;}\n"
                                  "int b(){int local_2=2;return local_2;}\n"
                                  "int c(){int local_3=1, n=2;return local_3+n;}")
    build = {"force_include": ["ghidra_types.h", "compat.h"]}
    f, _ = select(tmp_path, ["a.c"], Recording(), set(), build_config=build)
    assert seen == [["-std=gnu11", "-I", str(tmp_path), "-include", str(tmp_path / "ghidra_types.h"),
                     "-include", str(tmp_path / "compat.h")]]
    assert f.name == "c"
    assert select(tmp_path, ["a.c"], Recording(), {("a.c", "c")})[0].name == "b"


def test_used_macro_dependencies_stay_local(tmp_path):
    from semantic.referee import select

    (tmp_path / "x.h").write_text("#define VALUE x\n#define NEXT VALUE\n")
    (tmp_path / "a.c").write_text("int f(){int x=1;return NEXT;} int g(){int x=0;return x;}")
    f, _ = select(tmp_path, ["a.c"], analyzer.FallbackCAnalyzer(), set())
    assert f.name == "g" and "x" not in f.macros
    assert select(tmp_path, ["a.c"], analyzer.FallbackCAnalyzer(), {("a.c", "g")}) is None


@pytest.mark.parametrize("keep", [False, True])
def test_rejected_artifacts_policy(project, keep, monkeypatch):
    import dynamic.oracle

    base, argv = project
    source = base / "source/main.c"
    # Keep real dual builds and force a mismatch only in candidate evaluation.
    evaluate = dynamic.oracle.evaluate

    def mismatch(builds, cases, expected, config):
        rows = evaluate(builds, cases, expected, config)
        row = rows[cases[0]["id"]]
        row["normal"]["matches_reference"] = False
        row["passed"] = False
        return rows

    monkeypatch.setattr(dynamic.oracle, "evaluate", mismatch)
    result = controller.run(parse_args(argv + (["--keep-rejected-candidates"] if keep else [])))
    root = Path(result["run_dir"])
    attempt = root / "attempts/0001"
    assert result["attempts"][0]["status"] == "REJECTED"
    assert json.loads((attempt / "checks.json").read_text())["verdict"] == "REGRESSION"
    for name in ("plan.json", "advice.json", "decision.json", "patch.diff"):
        assert (attempt / name).stat().st_size > 0
    for profile in ("normal", "instrumented"):
        assert json.loads((attempt / profile / "build.json").read_text())["ok"]
        assert (attempt / profile / "program").exists() is keep
        assert (root / "best" / profile / "program").is_file()
    assert (attempt / "source").exists() is keep
    assert (root / "best/source/main.c").read_bytes() == source.read_bytes()


@pytest.mark.parametrize("keep", [False, True])
def test_delegate_model_options(monkeypatch, keep):
    import semantic_refine as cli

    argv = ["--config", "a.yaml", "--mode", "llm", "--model", "test-model",
            "--base-url", "https://example.invalid/v1"]
    flag = "--keep-rejected-candidates"
    args = parse_args(argv + ([flag] if keep else []))
    monkeypatch.setattr(cli, "wsl_path", lambda path, distro: "/wsl/" + path)
    monkeypatch.setattr(cli.subprocess, "call", lambda command: command)
    command = cli.delegate(args)
    assert command.count(flag) == int(keep)
    assert "False" not in command and "True" not in command
    assert command[command.index("--model") + 1] == "test-model"
    assert command[command.index("--base-url") + 1] == "https://example.invalid/v1"


@pytest.mark.parametrize("override", [False, True])
def test_manifest_matches_model_request(project, monkeypatch, override):
    import llm

    _, argv = project
    monkeypatch.setenv("LLM_MODEL", "env-model")
    monkeypatch.setenv("LLM_BASE_URL", "https://env.invalid/v1")
    seen = []
    def capture(self, context, max_tokens):
        seen.append((self.model, self.base_url))
        return []
    monkeypatch.setattr(llm.LLMProposer, "propose_semantic_renames", capture)
    args = [*argv[:2], "--mode", "llm", *argv[6:]]
    if override:
        args.extend(["--model", "cli-model", "--base-url", "https://cli.invalid/v1"])
    result = controller.run(parse_args(args))
    manifest = json.loads((Path(result["run_dir"]) / "manifest.json").read_text())
    prefix = "cli" if override else "env"
    assert seen == [(prefix + "-model", f"https://{prefix}.invalid/v1")]
    assert manifest["model"] == seen[0][0]


@pytest.mark.parametrize("error,status", [(TimeoutError, "TIMEOUT"), (KeyboardInterrupt, "CANCELLED")])
def test_interrupted_evaluation_deactivates_renames(project, monkeypatch, error, status):
    base, argv = project

    def interrupt(*args):
        raise error()

    monkeypatch.setattr(controller, "evaluate_frozen", interrupt)
    result = controller.run(parse_args(argv))
    root = Path(result["run_dir"])
    assert result["status"] == status
    assert result["metrics"]["renamed_symbols_count"] == 1
    assert result["metrics"]["active_renamed_symbols_count"] == 0
    assert result["metrics"]["reverted_to_baseline"] is True
    assert json.loads((root / "accepted_renames.jsonl").read_text())["active_in_best"] is False
    assert (root / "best/source/main.c").read_bytes() == (base / "source/main.c").read_bytes()
    assert (root / "attempts/0001/instrumented/program").is_file()


def test_comment_bytes_and_authorization():
    from semantic.verify import verify_comment_edit

    raw = b'#define N 1\r\n  int f(){\r\n    puts("x");\r\n    return N;\r\n  }\r\nint g(){return 2;}\r\n'
    f = analyzer.FallbackCAnalyzer().analyze_file(raw, "f.c")[0]
    plan = dict(operation="add_comments", file="f.c", function="f", line_count=4, source_hash=f.source_sha256)
    advice = {"summary": "输出", "line_comments": [{"line": 2, "comment": "打印"}]}
    out = operator.apply_function_comments(raw, f, plan, advice).new_source_bytes
    assert "  /* 输出 */\r\n  int f(){\r\n    /* 打印 */\r\n    puts".encode() in out
    assert verify_comment_edit(raw, out, f, advice)
    for old, new in [(b'"x"', b'"y"'), (b"return N", b"return 0"), (b"N 1", b"N 2"),
                     (b"return 2", b"return 3"), ("打印".encode(), b"other")]:
        assert not verify_comment_edit(raw, out.replace(old, new), f, advice)
    for text in ("*/", "/*", "//", "x\n", "\rx", "x\\ ", "\0", "x"*201):
        with pytest.raises(ValueError):
            operator.apply_function_comments(raw, f, plan, dict(advice, summary=text))
    for line in (0, 5, True, 1.0):
        with pytest.raises(ValueError):
            operator.apply_function_comments(raw, f, plan, dict(advice, line_comments=[dict(line=line, comment="x")]))


@pytest.mark.parametrize("case", ["normal", "line", "asan_line", "revert", "empty"])
def test_comment_replay(project, case):
    base, argv = project
    src = base / "source/main.c"
    if case == "line":
        src.write_text(src.read_text() + "\nint line_no(void){return __LINE__;}\n")
    elif case == "asan_line":
        src.write_text(src.read_text() + "\n#ifdef __SANITIZE_ADDRESS__\nint z(void){return __LINE__;}\n#endif\n")
    elif case == "revert":
        src.write_text(src.read_text().replace("return 0;", "return n == 5;"))
    advice = dict(summary="读取元素个数", line_comments=[dict(line=2, comment="解析参数")])
    if case == "empty":
        advice = dict(summary="", line_comments=[])
    (base / "names.json").write_text(json.dumps({"main": advice}))
    result = controller.run(parse_args(argv + ["--operations", "add_comments"]))
    root = Path(result["run_dir"])
    best = (root / "best/source/main.c").read_text()
    metrics = result["metrics"]
    assert result["status"] == ("EVAL_REGRESSED" if case == "revert" else "SEMANTIC_VALIDATED"), result
    assert metrics["renamed_symbols_count"] == 0
    assert metrics["commented_functions_count"] == int(case in ("normal", "revert"))
    assert metrics["active_commented_functions_count"] == int(case == "normal")
    assert not (root / "accepted_renames.jsonl").exists()
    records = [json.loads(line) for line in (root / "accepted_comments.jsonl").read_text().splitlines()]
    if case in ("normal", "revert"):
        assert [(item["line"], item["comment"]) for item in records] == [(0, "读取元素个数"), (2, "解析参数")]
        assert all(item["file"] == "main.c" and item["function"] == "main" and item["attempt"] == "0001"
                   and item["active_in_best"] is (case == "normal") for item in records)
    else:
        assert not records
    if case == "normal":
        assert "/* 读取元素个数 */\nint main" in best and "    /* 解析参数 */\n    int n" in best
    else:
        assert best == src.read_text()
    if case in ("line", "asan_line"):
        main = next(row for row in result["attempts"] if row["function"] == "main")
        assert main["status"] == "REJECTED" and main["reason"] == "preprocessed code changed"
        checks = json.loads((root / "attempts" / main["attempt"] / "checks.json").read_text())
        assert checks["preprocessing"]["normal"]["unchanged"] is (case == "asan_line")
        assert not checks["preprocessing"]["instrumented"]["unchanged"]
    if case == "empty":
        assert result["attempts"][0]["status"] == "SKIPPED"


def test_comment_model_contract(monkeypatch):
    import llm
    from semantic.advisor import LLMAdvisor
    monkeypatch.setenv("LLM_API_KEY", "mock")
    advisor = LLMAdvisor({"repair": {"max_completion_tokens": 800}}, {})
    monkeypatch.setattr("semantic.advisor.reserve_proposal", lambda *a: True)
    good = dict(summary="返回常量", line_comments=[dict(line=4, comment="返回")])
    plan = dict(function="f", operation="add_comments", file="hidden", line_count=5)
    def fake(prompt, payload, max_tokens):
        assert prompt == llm.SEMANTIC_COMMENT_PROMPT
        assert "hidden" not in payload and "4: return 1;" in json.loads(payload)["source"]
        return response
    monkeypatch.setattr(advisor.proposer, "_chat_json", fake)
    src = b"int f(){\n/* hidden\n hidden */\nreturn 1;\n}"
    response = good
    assert advisor.suggest(plan, src, 0) == good
    for response in (None, dict(good, code="bad"), dict(good, summary="*/"), dict(good, summary="return 0;"),
                     dict(good, line_comments=good["line_comments"] * 2), dict(good, summary="/tmp/file.c"),
                     dict(good, line_comments=[dict(line=6, comment="x")])):
        with pytest.raises(llm.SemanticModelError):
            advisor.suggest(plan, src, 0)


def test_comment_without_locals_and_unsafe_positions(tmp_path):
    from semantic.referee import select

    src = b"int f(){\n/* first\n second */\nreturn \\\n1;\n}\n"
    (tmp_path / "a.c").write_bytes(src)
    f, plan = select(tmp_path, ["a.c"], analyzer.FallbackCAnalyzer(), set(), operation="add_comments")
    assert not f.symbols and plan["line_count"] == 6
    for number in (3, 5):
        advice = dict(summary="", line_comments=[dict(line=number, comment="note")])
        with pytest.raises(ValueError):
            operator.apply_function_comments(src, f, plan, advice)


@pytest.mark.parametrize("definition,call", [
    ("#define STR(x) #x", "STR(local_1)"),
    ("#define STR(x) #x", "STR \n (nested((local_1)))"),
    ("#define CAT(a,b) a ## b", "CAT(prefix_,local_1)"),
    ("#define CAT(a,b) a ## b", "CAT(local_1,_suffix)"),
    ("#define STR(x) # x\n#define SHOW(y) STR(y)", "SHOW((local_1 + 1))"),
])
def test_macro_sensitive_arguments_are_not_renameable(definition, call):
    raw = (definition + "\nint f(){int local_1=2;int local_2=3;use(" + call + ");return local_2;}").encode()
    func = analyzer.FallbackCAnalyzer().analyze_file(raw, "f.c")[0]
    assert [v.name for v in func.symbols.values()] == ["local_2"]
    assert "local_1" in func.skipped_symbols


def test_header_macro_sensitivity_crosses_wrappers(tmp_path):
    from semantic.referee import select

    (tmp_path / "m.h").write_bytes(b"#define JOIN(a,b) \\\r\n a ## b\r\n")
    (tmp_path / "f.c").write_text('#define FIELD(x) JOIN(key_, x)\n'
                                  'int f(){int n=1;return FIELD(n);}\n'
                                  'int g(){int n=1;return n;}\n')
    func, _ = select(tmp_path, ["f.c"], analyzer.FallbackCAnalyzer(), set())
    assert func.name == "g"
    assert select(tmp_path, ["f.c"], analyzer.FallbackCAnalyzer(), {("f.c", "g")}) is None


@pytest.mark.parametrize("header,statement", [
    ("#include <assert.h>", "assert(n > 0);"),
    ("#define JOIN(x,y) x ## y\nint count = 9;", "if (JOIN(co,unt) == 0) return 5;"),
    ("#define JOIN(x,y) x ## y\nint num = 9;", "if (JOIN(nu,m) == 0) return 5;"),
])
def test_preprocessor_rejects_hidden_name_changes(project, header, statement):
    base, argv = project
    source = base / "source/main.c"
    text = source.read_text().replace("    return 0;", "    " + statement + "\n    return 0;")
    if "int num" in header:
        import re
        text = re.sub(r"(?<!\\)\bn\b", "num", text)
    (source.parent / "helpers.h").write_text(header + "\n")
    source.write_text('#include "helpers.h"\n' + text)
    result = controller.run(parse_args(argv))
    root = Path(result["run_dir"])
    assert result["attempts"][0]["reason"] == "preprocessed code changed"
    assert (root / "best/source/main.c").read_bytes() == source.read_bytes()
    assert not (root / "attempts/0001/normal/program").exists()


def test_comment_slashes_and_path_boundaries():
    for text in ("Handle I/O error", "Check read/write mode", "Return true/false (1/0)",
                 "Parse argc/argv", "UTF-8/ASCII"):
        assert operator.validate_comment_text(text) == text
    for text in ("return 0;", "/tmp/file.c", r"C:\a\b.c", "C:/a", r"dir\file.c",
                 "a/b/c.c", "./a.c", "../x.c", "~/x", "open (/tmp)", "dir/file.c", "a//b"):
        with pytest.raises(ValueError):
            operator.validate_comment_text(text)


@pytest.mark.parametrize("evaluated", [True, False])
def test_semantic_run_chaining(project, evaluated):
    base, argv = project
    first = controller.run(parse_args(argv if evaluated else argv[:6] + argv[8:]))
    assert first["status"] == ("SEMANTIC_VALIDATED" if evaluated else "DEV_VALIDATED")
    upstream = Path(first["run_dir"])
    original = (upstream / "best/source/main.c").read_bytes()
    assert b"int count =" in original
    (base / "names.json").write_text(json.dumps({"main": dict(summary="Handle I/O", line_comments=[])}))
    args = parse_args(["--dynamic-run", str(upstream), *argv[2:], "--operations", "add_comments"])
    second = controller.run(args)
    assert second["status"] == "SEMANTIC_VALIDATED", second["reason"]
    root = Path(second["run_dir"])
    final = (root / "best/source/main.c").read_bytes()
    assert b"/* Handle I/O */" in final and b"int count =" in final
    assert (upstream / "best/source/main.c").read_bytes() == original
    assert json.loads((root / "manifest.json").read_text())["upstream_run_id"] == upstream.name
    (upstream / "best/source/main.c").write_bytes(original + b" ")
    with pytest.raises(ValueError, match="SHA-256"):
        controller.run(args)


def test_fixed_width_and_file_bindings():
    types = ["uint32_t", "int64_t", "FILE *", "ptrdiff_t", "int8_t", "uint8_t",
             "int16_t", "uint16_t", "int32_t", "uint64_t"]
    raw = ("void f(){" + "".join(f"{t} local_{i}; use(local_{i});" for i, t in enumerate(types)) + "}").encode()
    f = analyzer.FallbackCAnalyzer().analyze_file(raw, "f.c")[0]
    assert [s.name for s in f.symbols.values()] == [f"local_{i}" for i in range(len(types))]
    for binding in f.symbols.values():
        assert [raw[r.start:r.end] for r in binding.ref_spans] == [binding.name.encode()] * 2


def test_numbered_source_keeps_long_last_line():
    from semantic.advisor import numbered_source

    for prefix in (b"int f(){", b"int f(){\n"):
        result = numbered_source(prefix + b" " * 500 + b"return 123;}", 100)
        assert len(result) <= 100 and result.startswith("1: int f()")
        assert "truncated" in result and result.endswith("return 123;}")


def test_clang_file_diagnostics(monkeypatch):
    from types import SimpleNamespace

    error = SimpleNamespace(severity=3, Error=3, spelling="missing header")
    index = SimpleNamespace(parse=lambda *a, **kw: SimpleNamespace(diagnostics=[error]))
    cindex = SimpleNamespace(Index=SimpleNamespace(create=lambda: index), CursorKind=object(),
                             TranslationUnitLoadError=RuntimeError)
    monkeypatch.setitem(sys.modules, "clang", SimpleNamespace(cindex=cindex))
    src = b"int f(){int x=1;return x;}"
    strict = analyzer.make_analyzer("clang")
    f = strict.analyze_file(src, "a.c")[0]
    assert not f.symbols and f.skipped_symbols["x"] == "clang_parse_error:missing header"
    auto = analyzer.make_analyzer("auto")
    assert auto.analyze_file(src, "b.c")[0].symbols["v1"].name == "x"
    assert auto.parse_errors["b.c"] == "clang_parse_error:missing header"

    # Only the failed translation unit falls back. A clean AST still has to agree.
    index.parse = lambda *a, **kw: SimpleNamespace(
        diagnostics=[], cursor=SimpleNamespace(walk_preorder=lambda: iter(())))
    assert auto.analyze_file(src, "c.c")[0].skipped_symbols["x"] == "clang_binding_unconfirmed"
    assert "c.c" not in auto.parse_errors


def test_comments_skip_header_scan(tmp_path, monkeypatch):
    from semantic import referee

    (tmp_path / "unused.h").write_text("#define F(x) #x\n")
    (tmp_path / "f.c").write_text("int f(){return 1;}")
    monkeypatch.setattr(referee, "mask_noncode_bytes", lambda *a, **kw: pytest.fail("header scan"))
    func, _ = referee.select(tmp_path, ["f.c"], analyzer.FallbackCAnalyzer(), set(), operation="add_comments")
    assert func.name == "f"


def test_preprocess_cache_reuses_only_unchanged_baseline(monkeypatch):
    from semantic import verify
    from dynamic import runner

    calls = []

    def fake(argv, directory, timeout, limit):
        calls.append((directory, argv[1]))
        return dict(state="exited", exit_code=0, stdout=runner.encode(b"int f(){}"))
    monkeypatch.setattr(runner, "run_process", fake)
    config = {"build": {"sources": ["f.c"], "timeout_seconds": 3}}
    builds = {p: {"argv": ["gcc", p, "./f.c"]} for p in ("normal", "instrumented")}
    cache = {}
    for value in (1, 1, 2):
        raw = f"int f(){{return {value};}}".encode()
        f = analyzer.FallbackCAnalyzer().analyze_file(raw, "f.c")[0]
        verify.check_preprocessed("before", "candidate", f, config, builds, baseline_cache=cache)
    for profile in builds:
        assert calls.count(("before", profile)) == 2
        assert calls.count(("candidate", profile)) == 3


def test_comment_log_without_attempts(tmp_path):
    from semantic.report import finish

    result = dict(operation="add_comments", attempts=[], status="DEV_VALIDATED", reason="")
    finish(tmp_path, result, 0, {})
    assert (tmp_path / "accepted_comments.jsonl").read_bytes() == b""
    assert not (tmp_path / "accepted_renames.jsonl").exists()


def test_comment_choice_is_ordered_and_skips_later_lexical_reads(tmp_path, monkeypatch):
    from semantic.referee import select

    (tmp_path / "a.c").write_text("int done(){return 0;}")
    (tmp_path / "b.c").write_text("int z(){return 0;}\nint a(){return 1;}")
    (tmp_path / "c.c").write_text("int first(){return 2;}")
    read = Path.read_bytes
    visited = []

    def record(path):
        visited.append(path.name)
        return read(path)

    monkeypatch.setattr(Path, "read_bytes", record)
    func, plan = select(tmp_path, ["c.c", "b.c", "a.c"], analyzer.FallbackCAnalyzer(),
                        {("a.c", "done")}, operation="add_comments")
    assert (func.file_path, plan["function"]) == ("b.c", "a")
    assert visited == ["a.c", "b.c"]


def test_rename_interleaved_references_in_original_coordinates():
    from semantic.verify import verify_local_edit

    src = (b"int f(){int local_1=0,local_2=1;\n" + b"local_1+=local_2++;\n"*300
           + b"return local_1;}\nint g(){return 5;}\n")
    func = analyzer.FallbackCAnalyzer().analyze_file(src, "a.c")[0]
    plan = dict(function="f", operation="rename_local", source_hash=func.source_sha256,
                allowed=["v1", "v2"])
    advice = [dict(symbol="v2", name="idx", evidence="increment"),
              dict(symbol="v1", name="accumulated_total", evidence="sum")]
    edited = operator.apply_local_renames(src, func, plan, advice)
    assert edited.new_source_bytes == src.replace(b"local_1", b"accumulated_total").replace(b"local_2", b"idx")
    assert verify_local_edit(src, edited.new_source_bytes, func, advice)
    assert [r["occurrences"] for r in edited.applied_renames] == [301, 302]


def test_rename_verification_rejects_prefix_and_suffix_tampering():
    from semantic.verify import verify_local_edit

    src = b"int prev(){return 1;}\nint f(){int x=2;return x;}\nint next(){return 3;}"
    func = analyzer.FallbackCAnalyzer().analyze_file(src, "a.c")[1]
    advice = [dict(symbol="v1", name="value", evidence="return")]
    edited = src.replace(b"int x=2;return x;", b"int value=2;return value;")
    assert verify_local_edit(src, edited, func, advice)
    for original in (b"1", b"2", b"3"):
        for changed in (b"9", b"19", b""):
            assert not verify_local_edit(src, edited.replace(original, changed), func, advice)


def test_comment_summary_and_first_line_share_offset():
    from semantic.verify import verify_comment_edit

    raw = b"  int f(){ return 1; }\r\n"
    f = analyzer.FallbackCAnalyzer().analyze_file(raw, "f.c")[0]
    plan = dict(operation="add_comments", function="f", source_hash=f.source_sha256)
    advice = dict(summary="summary", line_comments=[dict(line=1, comment="first")])
    result = operator.apply_function_comments(raw, f, plan, advice)
    expected = b"  /* summary */\r\n  /* first */\r\n" + raw
    assert result.new_source_bytes == expected
    assert [item["line"] for item in result.applied_comments] == [0, 1]
    assert verify_comment_edit(raw, expected, f, advice)
    assert not verify_comment_edit(raw, expected.replace(b"first", b"other"), f, advice)


@pytest.mark.parametrize("newline", [b"\n", b"\r", b"\r\n"])
def test_line_comment_continuation_preserves_offsets(newline):
    raw = b"// note\\" + newline + b"int hidden;" + newline + b"int visible; // eof"
    masked, _ = analyzer.mask_noncode_bytes(raw)
    assert masked == b" " * 8 + newline + b" " * 11 + newline + b"int visible;" + b" " * 7
    assert analyzer.strip_comments(raw) == b" " + newline + b"int visible;  "


def test_declarator_offsets_and_unfinished_initializers():
    extract = analyzer.FallbackCAnalyzer._extract_decl_vars
    stmt = b"  const struct Node *head = pick(a, b), *next = nodes[i, j]"
    found = extract(stmt)
    assert [name for name, _, _ in found] == ["head", "next"]
    for name, start, end in found:
        assert stmt[start:end] == name.encode("ascii")
    assert not extract(b"int x = call(1")
    assert not extract(b"int y = values[index")


def test_array_parameters_and_tagged_local_references():
    raw = (b"int f(int values[8], char names[][4], struct Node *node) {\n"
           b"    const struct Node *next = node->next;\n"
           b"    return next->values[0];\n}")
    func = analyzer.FallbackCAnalyzer().analyze_file(raw, "f.c")[0]
    assert func.params == {"values", "names", "node"}
    refs = func.symbols["v1"].ref_spans
    assert [ref.start for ref in refs] == [raw.index(b"next"), raw.rindex(b"next")]


def test_sparse_comment_offsets_with_mixed_newlines():
    raw = b"int f(){\r\n    int x=1;\n    x++;\r\n    return x;\n}"
    func = analyzer.FallbackCAnalyzer().analyze_file(raw, "f.c")[0]
    advice = dict(summary="summary", line_comments=[
        dict(line=4, comment="return value"), dict(line=1, comment="first"),
        dict(line=2, comment="initial value")])
    edits = operator.comment_insertions(raw, func, advice)
    assert [pos for pos, _, _ in edits] == [0, 0, raw.index(b"    int"), raw.index(b"    return")]


def test_expanded_rename_compares_both_sides_of_function():
    from semantic.verify import _expanded_rename_matches

    before = b"int a;\nint f(){int local_1=0;return local_1;}\nint b;"
    after = before.replace(b"local_1", b"sum")
    renames = [dict(old_name="local_1", new_name="sum")]
    assert _expanded_rename_matches(before, after, "f", renames)
    for changed in (after[1:], after[:-1], after.replace(b"a;", b"x;"),
                    after.replace(b"b;", b"c;"), after.replace(b"return sum", b"return local_1")):
        assert not _expanded_rename_matches(before, changed, "f", renames)


def test_rename_selection_keeps_header_context_local_to_each_file(tmp_path):
    from semantic.referee import select

    (tmp_path / "defs.h").write_bytes(b"#define SHOW(x) #x\n")
    (tmp_path / "a.c").write_bytes(b"int empty(){return 0;}\n")
    (tmp_path / "b.c").write_bytes(b"#define PRINT(x) SHOW(x)\nint b(){int x=1;PRINT(x);return x;}\n")
    (tmp_path / "c.c").write_bytes(b"int c(){int x=1;PRINT(x);return x;}\n")
    func, plan = select(tmp_path, ["a.c", "b.c", "c.c"], analyzer.FallbackCAnalyzer(), set())
    assert func.name == "c"
    assert plan["allowed"] == ["v1"]


def test_comment_line_count_handles_partial_crlf_and_mixed_endings():
    raw = b"a\r\nb\rc\n\nd\r\n"
    for start in range(len(raw) + 1):
        for end in range(start, len(raw) + 1):
            span = analyzer.ByteSpan(start, end)
            assert analyzer._line_count(raw, span) == len(raw[start:end].splitlines())


def test_numbered_source_preserves_tail_numbers_after_skipping_middle():
    from semantic.advisor import numbered_source

    raw = b"first\r\n" + b"\n" * 500 + b"/* hidden\ntext */\nlast"
    result = numbered_source(raw, 100)
    assert len(result) <= 100
    assert result.startswith("1: first\n2: ")
    assert "... truncated ..." in result
    assert result.endswith("503: \n504: last")


def test_sensitive_macro_cycle_and_shared_dependency():
    deps = {"A": {"B", "STR"}, "B": {"A"}, "C": {"A", "B"}, "D": {"unused"}}
    assert analyzer.sensitive_wrappers({"STR"}, deps) == {"STR", "A", "B", "C"}


@pytest.mark.parametrize("newline", [b"\n", b"\r\n", b"\r"])
def test_last_directive_keeps_all_continuations(newline):
    lines = [b"#define BASE 1", b"#define ADD(x) \\", b"  ((x) + \\", b"   BASE)"]
    prefix = newline.join(lines) + newline
    code = b"int f(){return ADD(2);}"
    dependencies = {}
    masked, names = analyzer.mask_noncode_bytes(prefix + code, dependencies=dependencies)
    assert names == {"BASE", "ADD"}
    assert dependencies == {"ADD": {"BASE"}}
    assert masked == b"".join(b" " * len(line) + newline for line in lines) + code
