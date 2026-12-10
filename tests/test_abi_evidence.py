"""Tests for error-driven ABI evidence expansion."""

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLUGIN_DIR = HERE.parent / "plugins"
sys.path.insert(0, str(PLUGIN_DIR))

import abi_evidence
import orchestrator as orch
from llm import LLMProposer


def test_tracks_sysv_call_arguments_from_register_dataflow():
    before = [
        {"text": "MOVZX ECX,byte ptr [RSI]"},
        {"text": "MOV RSI,qword ptr [RSI + 0x8]"},
        {"text": "MOVZX EDI,CL"},
    ]
    arguments = abi_evidence._track_call_arguments(
        before, ["param_1", "param_2"])
    assert "param_2" in arguments["RDI"]
    assert "load64(param_2 + 0x8)" in arguments["RSI"]


def test_entry_register_usage_detects_unused_parameter_slots():
    instructions = [
        {"text": "MOV RSI, RDI"},
        {"text": "MOV RAX, RSI"},
        {"text": "RET"},
    ]
    usage = abi_evidence._entry_register_usage(instructions)
    assert usage["RDI"] == "used"
    assert usage["RSI"] == "unused"
    assert usage["RDX"] == "unused"


def test_entry_register_usage_detects_overwritten_before_read():
    usage = abi_evidence._entry_register_usage([
        {"text": "MOV RDI, RSI"},
        {"text": "XOR EDX, EDX"},
        {"text": "RET"},
    ])
    assert usage["RDI"] == "unused"
    assert usage["RSI"] == "used"
    assert usage["RDX"] == "unused"


def test_parameter_evidence_marks_uniform_unread_register_as_unused():
    ghidra = {"entry_register_usage": {
        "RDI": "used", "RSI": "unused", "RDX": "unused"}}
    xrefs = [
        {"type": "CALL", "call_arguments": {
            "RDI": "param_1", "RSI": "param_2", "RDX": "unknown"}},
        {"type": "CALL", "call_arguments": {
            "RDI": "param_1", "RSI": "param_2", "RDX": "unknown"}},
    ]
    evidence = abi_evidence._parameter_evidence(ghidra, xrefs)
    assert evidence["uniformly_set_registers"]["RSI"] == "param_2"
    assert evidence["unused_parameters"] == [{
        "register": "RSI", "call_argument": "param_2",
        "reason": "uniformly-set-but-not-read-at-entry"}]


def test_entry_parameter_names_are_generic():
    source = "char * FUN_1(char *param_1,char *param_2) { return param_1; }"
    assert abi_evidence._entry_parameter_names(source) == ["param_1", "param_2"]


def test_needs_abi_evidence_classifies_signature_conflicts():
    assert abi_evidence.needs_abi_evidence([
        {"file": "thunk_FUN_1.c", "line": 7,
         "message": "conflicting types for ‘thunk_FUN_1’"}])
    assert abi_evidence.needs_abi_evidence([
        {"file": "f.c", "line": 3,
         "message": "too many arguments to function ‘FUN_1’"}])
    assert not abi_evidence.needs_abi_evidence([
        {"file": "f.c", "line": 3, "message": "‘x’ undeclared"}])


def test_select_abi_errors_deduplicates_files_without_truncating():
    errors = [
        {"file": "a.c", "line": 1, "message": "too few arguments"},
        {"file": "a.c", "line": 2, "message": "too many arguments"},
        {"file": "b.c", "line": 1, "message": "conflicting types"},
        {"file": "c.c", "line": 1, "message": "undeclared"},
    ]
    selected = abi_evidence.select_abi_errors(errors)
    assert selected == [errors[0], errors[2]]


def test_select_abi_errors_processes_more_than_legacy_file_limit():
    errors = [
        {"file": "f%02d.c" % i, "line": 1,
         "message": "too many arguments to function ‘FUN_%d’" % i}
        for i in range(40)
    ]
    assert abi_evidence.select_abi_errors(errors) == errors
    assert abi_evidence.select_abi_errors(errors, max_files=1) == errors


def test_build_evidence_without_project_includes_source_and_prototype(tmp_path):
    binary = tmp_path / "sample"
    binary.write_bytes(b"")
    build = tmp_path / "build"
    build.mkdir()
    (build / "thunk_FUN_1.c").write_text(
        "// Address:  0013c420\n"
        "void thunk_FUN_1(long param_1, void *param_2) {}\n",
        encoding="utf-8")
    (build / "function_prototypes.h").write_text(
        "extern void thunk_FUN_1(void);\n", encoding="utf-8")
    evidence = abi_evidence.build_abi_evidence(
        binary, build,
        [{"file": "thunk_FUN_1.c", "line": 2,
          "message": "conflicting types"}],
        project_dir=tmp_path / "missing", project_name="missing")
    assert evidence["project_available"] is False
    item = evidence["errors"][0]
    assert item["function"]["address"] == 0x13C420
    assert "extern void thunk_FUN_1(void);" == item["function"]["prototype"]
    assert "param_2" in item["function"]["source"]


def test_validate_abi_patches_closes_one_group_and_defers_others():
    evidence = {
        "errors": [{
            "error": {"file": "thunk_FUN_1.c"},
            "function": {"name": "thunk_FUN_1"},
            "call_site_groups": [
                {"id": "g1", "files": ["caller_a.c"],
                 "xref_addresses": ["0x1000"]},
                {"id": "g2", "files": ["caller_b.c", "caller_c.c"],
                 "xref_addresses": ["0x2000", "0x2001"]},
            ],
        }],
    }
    patches = [
        {"file": "thunk_FUN_1.c"},
        {"file": "function_prototypes.h"},
        {"file": "caller_a.c"},
    ]
    assert abi_evidence.validate_abi_patches(patches, evidence) == []

    patches.append({"file": "caller_b.c"})
    errors = abi_evidence.validate_abi_patches(patches, evidence)
    assert errors == [
        "incomplete call-site group g2 for thunk_FUN_1: missing caller_c.c"]

    patches.append({"file": "caller_c.c"})
    assert abi_evidence.validate_abi_patches(patches, evidence) == []


def test_validate_abi_patches_rejects_synthetic_zero_padding():
    evidence = {
        "errors": [{
            "error": {"file": "FUN_A.c"},
            "function": {"name": "FUN_A"},
            "parameter_evidence": {"unused_parameters": [{
                "register": "RSI", "call_argument": "param_2"}]},
            "call_site_groups": [
                {"id": "g1", "files": ["caller.c"], "xref_addresses": ["0x1"]},
            ],
        }],
    }
    patches = [
        {"file": "FUN_A.c"},
        {"file": "function_prototypes.h"},
        {"file": "caller.c", "op": "replace",
         "old": "FUN_A(param_1);", "new": "FUN_A(param_1, 0);"},
    ]
    assert "synthetic zero padding is forbidden" in \
        abi_evidence.validate_abi_patches(patches, evidence)[0]
    patches[-1]["new"] = "FUN_A(param_1, param_2);"
    assert abi_evidence.validate_abi_patches(patches, evidence) == []


def test_compact_evidence_preserves_entry_instructions_and_source_tail():
    evidence = {
        "errors": [{
            "error": {"file": "FUN_A.c"},
            "function": {"name": "FUN_A",
                         "source": "HEAD\n" + ("x\n" * 20000) + "TAIL"},
            "ghidra": {"instructions": [
                {"address": hex(i), "text": "MOV RDI, RSI"}
                for i in range(400)]},
        }],
    }
    compact = abi_evidence.compact_abi_evidence(evidence)
    item = compact["errors"][0]
    assert len(item["ghidra"]["entry_instructions"]) == 64
    assert len(item["ghidra"]["instructions"]) == 300
    assert item["function"]["source"].startswith("HEAD")
    assert item["function"]["source"].endswith("TAIL")


def test_iter_abi_request_groups_splits_symbols_and_call_site_groups():
    evidence = {
        "kind": "abi-evidence",
        "errors": [{
            "error": {"file": "thunk_FUN_1.c"},
            "function": {"name": "thunk_FUN_1"},
            "xrefs": [
                {"address": "0x1000", "file": "caller_a.c", "type": "CALL"},
                {"address": "0x2000", "file": "caller_b.c", "type": "CALL"},
            ],
            "call_site_groups": [
                {"id": "g1", "files": ["caller_a.c"],
                 "xref_addresses": ["0x1000"]},
                {"id": "g2", "files": ["caller_b.c"],
                 "xref_addresses": ["0x2000"]},
            ],
        }],
    }
    groups = list(abi_evidence.iter_abi_request_groups(evidence))
    assert len(groups) == 2
    assert groups[0]["required_call_site_files"] == ["caller_a.c"]
    assert groups[0]["errors"][0]["xrefs"][0]["address"] == "0x1000"
    assert groups[1]["required_call_site_files"] == ["caller_b.c"]
    assert groups[1]["request_group"]["symbol"] == "thunk_FUN_1"


def test_llm_proposer_batches_signature_inference(monkeypatch):
    proposer = LLMProposer(api_key="test")
    monkeypatch.setattr(proposer, "_chat_json", lambda _system, _user: {
        "signatures": [{
            "name": "FUN_A", "return_type": "void", "params": ["char *arg"],
            "variadic": False, "no_return": False,
            "calling_convention": "unknown"}]})
    result = proposer.infer_signatures_batch([
        {"name": "FUN_A", "current_sig": "void FUN_A()",
         "c_code": "void FUN_A() {}", "asm": "RET", "xrefs": ""}])
    assert result["FUN_A"][0:2] == ("void", ["char *arg"])


def test_llm_proposer_batches_type_inference(monkeypatch):
    proposer = LLMProposer(api_key="test")
    monkeypatch.setattr(proposer, "_chat_json", lambda _system, _user: {
        "functions": [{"name": "FUN_A", "patches": [
            {"op": "replace", "file": "FUN_A.c", "old": "a", "new": "b"}]}]})
    result = proposer.infer_type_fixes_batch([
        {"name": "FUN_A", "file": "FUN_A.c", "c_code": "a",
         "asm": "", "xrefs": "", "errors": []}])
    assert result["FUN_A"][0]["new"] == "b"


def test_llm_proposer_has_independent_abi_entry(monkeypatch):
    proposer = LLMProposer(api_key="test")
    monkeypatch.setattr(proposer, "_chat_json", lambda _system, _user: {
        "patches": [{"op": "replace", "file": "f.c", "old": "a", "new": "b"}]
    })
    assert proposer.propose_abi_repairs({"kind": "abi-evidence"})[0]["new"] == "b"


def test_llm_proposer_batches_large_abi_evidence(monkeypatch):
    proposer = LLMProposer(api_key="test")
    sizes = []

    def fake_chat(_system, user):
        sizes.append(len(user.encode("utf-8")))
        items = json.loads(user)["errors"]
        return {"patches": [
            {"op": "replace", "file": item["error"]["file"],
             "old": "a", "new": "b"}
            for item in items
        ]}

    monkeypatch.setattr(proposer, "_chat_json", fake_chat)
    evidence = {
        "kind": "abi-evidence",
        "errors": [
            {"error": {"file": "f%d.c" % index},
             "function": {"name": "f%d" % index, "source": "x" * 20000}}
            for index in range(20)
        ],
    }
    patches = proposer.propose_abi_repairs(evidence)
    assert len(patches) == 20
    assert len(sizes) > 1
    assert max(sizes) <= 120000


def test_llm_proposer_keeps_prebatched_groups_in_one_request(monkeypatch):
    proposer = LLMProposer(api_key="test")
    calls = []

    def fake_chat(_system, user):
        calls.append(json.loads(user))
        return {"patches": []}

    monkeypatch.setattr(proposer, "_chat_json", fake_chat)
    evidence = {
        "kind": "abi-evidence",
        "request_groups": [{"id": "g%d" % i, "symbol": "f%d" % i}
                           for i in range(6)],
        "errors": [
            {"error": {"file": "f%d.c" % i},
             "function": {"name": "f%d" % i, "source": "x" * 20000}}
            for i in range(6)
        ],
    }
    proposer.propose_abi_repairs(evidence)
    assert len(calls) == 1
    assert len(calls[0]["errors"]) == 6


def test_orchestrator_applies_closed_group_and_defers_incomplete_group(
        monkeypatch, tmp_path):
    for filename in ("thunk_FUN_1.c", "thunk_FUN_2.c",
                     "function_prototypes.h", "caller_a.c", "caller_b.c"):
        (tmp_path / filename).write_text("bad\n", encoding="utf-8")

    evidence = {
        "kind": "abi-evidence",
        "errors": [
            {
                "error": {"file": "thunk_FUN_1.c"},
                "function": {"name": "thunk_FUN_1"},
                "call_site_groups": [
                    {"id": "g1", "files": ["caller_a.c"],
                     "xref_addresses": ["0x1000"]},
                ],
            },
            {
                "error": {"file": "thunk_FUN_2.c"},
                "function": {"name": "thunk_FUN_2"},
                "call_site_groups": [
                    {"id": "g2", "files": ["caller_b.c"],
                     "xref_addresses": ["0x2000"]},
                ],
            },
        ],
    }

    class Proposer:
        def propose(self, _errors, _build_dir):
            raise AssertionError("local proposer must not be used")

        def propose_abi_repairs(self, batch_evidence):
            files = ["thunk_FUN_1.c", "function_prototypes.h"]
            if any(group.get("id") == "g1"
                   for group in batch_evidence.get("request_groups", [])):
                files.append("caller_a.c")
            return [{"op": "replace", "file": filename,
                     "old": "bad", "new": "good"} for filename in files]

    def fake_compile(_build_dir, _make_cmd=None):
        ok = "good" in (tmp_path / "caller_a.c").read_text(encoding="utf-8")
        errors = [] if ok else [{
            "file": "thunk_FUN_1.c", "line": 1, "col": 1,
            "kind": "error", "message": "conflicting types"}]
        return ok, errors

    monkeypatch.setattr(orch, "compile_build", fake_compile)
    rc, report = orch.run_repair_loop(
        tmp_path, tmp_path / "patches.json", Proposer(),
        max_iter=1, no_prepare=True, abi_evidence_fn=lambda _errors: evidence)
    assert rc == 0
    groups = report["rounds"][0]["abi_groups"]
    assert [group["status"] for group in groups] == ["closed", "no-patches"]
    assert "good" in (tmp_path / "caller_a.c").read_text(encoding="utf-8")
    assert "bad" in (tmp_path / "caller_b.c").read_text(encoding="utf-8")


def test_orchestrator_wave_keeps_unprocessed_groups_in_backlog(
        monkeypatch, tmp_path):
    evidence = {
        "kind": "abi-evidence",
        "errors": [{
            "error": {"file": "FUN_%d.c" % i, "line": 1,
                      "message": "conflicting types for 'FUN_%d'" % i},
            "function": {"name": "FUN_%d" % i},
            "call_site_groups": [{"id": "g%d" % i,
                                  "files": ["caller_%d.c" % i],
                                  "xref_addresses": []}],
        } for i in range(3)],
    }

    class Proposer:
        def propose(self, _errors, _build_dir):
            raise AssertionError("local proposer must not be used")

        def propose_abi_repairs(self, _batch_evidence):
            return []

    def fake_compile(_build_dir, _make_cmd=None):
        return False, [
            {"file": "FUN_%d.c" % i, "line": 1, "col": 1, "kind": "error",
             "message": "conflicting types for 'FUN_%d'" % i}
            for i in range(3)]

    monkeypatch.setattr(orch, "compile_build", fake_compile)
    _rc, report = orch.run_repair_loop(
        tmp_path, tmp_path / "patches.json", Proposer(), max_iter=1,
        no_prepare=True, abi_evidence_fn=lambda _errors: evidence,
        state_file=tmp_path / "wave.json", wave_size=1)
    assert report["wave"]["pending"] == 2
    assert len(report["rounds"][0]["abi_groups"]) == 1


def test_orchestrator_batches_multiple_abi_groups(monkeypatch, tmp_path):
    evidence = {
        "kind": "abi-evidence",
        "errors": [
            {"error": {"file": "FUN_A.c", "line": 1,
                       "message": "conflicting types for 'FUN_A'"},
             "function": {"name": "FUN_A"},
             "call_site_groups": [{"id": "g1", "files": ["caller_a.c"],
                                   "xref_addresses": []}]},
            {"error": {"file": "FUN_B.c", "line": 1,
                       "message": "conflicting types for 'FUN_B'"},
             "function": {"name": "FUN_B"},
             "call_site_groups": [{"id": "g2", "files": ["caller_b.c"],
                                   "xref_addresses": []}]},
        ],
    }
    class Proposer:
        def __init__(self):
            self.batch_sizes = []

        def propose(self, _errors, _build_dir):
            raise AssertionError("local proposer must not be used")

        def propose_abi_repairs(self, batch_evidence):
            self.batch_sizes.append(len(batch_evidence.get("errors") or []))
            return []

    def fake_compile(_build_dir, _make_cmd=None):
        return False, [
            {"file": "FUN_A.c", "line": 1, "col": 1, "kind": "error",
             "message": "conflicting types for 'FUN_A'"},
            {"file": "FUN_B.c", "line": 1, "col": 1, "kind": "error",
             "message": "conflicting types for 'FUN_B'"},
        ]

    monkeypatch.setattr(orch, "compile_build", fake_compile)
    proposer = Proposer()
    _rc, report = orch.run_repair_loop(
        tmp_path, tmp_path / "patches.json", proposer, max_iter=1,
        no_prepare=True, abi_evidence_fn=lambda _errors: evidence,
        abi_workers=2)
    assert proposer.batch_sizes == [2]
    assert report["status"] == "no-patches"
    assert [item["status"] for item in report["rounds"][0]["abi_groups"]] == [
        "no-patches", "no-patches"]


def test_orchestrator_routes_abi_errors_to_expanded_evidence(monkeypatch, tmp_path):
    source = tmp_path / "thunk_FUN_1.c"
    source.write_text("bad\n", encoding="utf-8")
    (tmp_path / "function_prototypes.h").write_text("bad\n", encoding="utf-8")
    evidence = {
        "kind": "abi-evidence",
        "errors": [{
            "error": {"file": "thunk_FUN_1.c", "line": 1,
                      "message": "conflicting types for 'thunk_FUN_1'"},
            "function": {"name": "thunk_FUN_1"},
            "call_site_groups": [{"id": "g1", "files": [],
                                  "xref_addresses": []}],
        }],
    }

    class Proposer:
        def __init__(self):
            self.abi_called = False

        def propose(self, _errors, _build_dir):
            raise AssertionError("local proposer must not be used")

        def propose_abi_repairs(self, evidence):
            self.abi_called = True
            assert evidence["kind"] == "abi-evidence"
            return [
                {"op": "replace", "file": "thunk_FUN_1.c",
                 "old": "bad", "new": "good"},
                {"op": "replace", "file": "function_prototypes.h",
                 "old": "bad", "new": "good"},
            ]

    def fake_compile(_build_dir, _make_cmd=None):
        count = source.read_text(encoding="utf-8").count("bad")
        errors = [{"file": "thunk_FUN_1.c", "line": 1, "col": 1,
                   "kind": "error", "message": "conflicting types"}
                  for _ in range(count)]
        return count == 0, errors

    monkeypatch.setattr(orch, "compile_build", fake_compile)
    proposer = Proposer()
    rc, report = orch.run_repair_loop(
        tmp_path, tmp_path / "patches.json", proposer,
        max_iter=2, no_prepare=True,
        abi_evidence_fn=lambda _errors: evidence)
    assert rc == 0
    assert proposer.abi_called
    assert report["rounds"][0]["repair_mode"] == "abi-evidence"
