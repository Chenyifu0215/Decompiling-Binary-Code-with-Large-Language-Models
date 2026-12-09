"""Tests for fix_signatures affected-function closure and journal metadata."""

import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
PLUGIN_DIR = HERE.parent / "plugins"
sys.path.insert(0, str(PLUGIN_DIR))

import fix_signatures as fs


class FakeRefType:
    def __init__(self, name):
        self.name = name

    def __str__(self):
        return self.name


class FakeRef:
    def __init__(self, from_address, ref_type):
        self.from_address = from_address
        self.ref_type = ref_type

    def getFromAddress(self):
        return self.from_address

    def getReferenceType(self):
        return self.ref_type


class FakeFunc:
    def __init__(self, name, address, called=(), thunked=None):
        self.name = name
        self.address = address
        self.called = list(called)
        self.thunked = thunked

    def getName(self):
        return self.name

    def getEntryPoint(self):
        return self.address

    def getCalledFunctions(self):
        return self.called

    def isThunk(self):
        return self.thunked is not None

    def getThunkedFunc(self):
        return self.thunked


class FakeFunctionManager:
    def __init__(self, functions):
        self.functions = {func.getName(): func for func in functions}

    def getFunctions(self, forward=True):
        return iter(self.functions.values())

    def getFunctionAt(self, address):
        return next((func for func in self.functions.values()
                     if func.getEntryPoint() == address), None)

    def getFunctionContaining(self, address):
        return next((func for func in self.functions.values()
                     if func.getEntryPoint() == address), None)


class FakeReferenceManager:
    def __init__(self, refs):
        self.refs = refs

    def getReferencesTo(self, address):
        return self.refs.get(address, [])


class FakeProgram:
    def __init__(self, functions, refs):
        self.fm = FakeFunctionManager(functions)
        self.rm = FakeReferenceManager(refs)

    def getFunctionManager(self):
        return self.fm

    def getReferenceManager(self):
        return self.rm


@pytest.fixture
def closure_program(monkeypatch):
    callee = FakeFunc("callee", "0x3000")
    target = FakeFunc("target", "0x1000", called=[callee])
    direct = FakeFunc("direct", "0x2000")
    transitive = FakeFunc("transitive", "0x2100")
    pointer_user = FakeFunc("pointer_user", "0x2200")
    unrelated = FakeFunc("unrelated", "0x4000")
    thunk = FakeFunc("thunk", "0x1100", thunked=target)
    functions = [callee, target, direct, transitive, pointer_user, unrelated, thunk]
    refs = {
        "0x1000": [
            FakeRef("0x2000", FakeRefType("CALL")),
            FakeRef("0x2200", FakeRefType("DATA")),
            FakeRef("0x9999", FakeRefType("DATA")),
        ],
        "0x2000": [FakeRef("0x2100", FakeRefType("CALL"))],
    }
    program = FakeProgram(functions, refs)
    monkeypatch.setattr(fs, "find_function", lambda _program, name: program.fm.functions.get(name))
    return program


def test_callers_scope_is_transitive_and_reports_unresolved(closure_program):
    details = fs.collect_affected_details(
        closure_program, ["target"], include_callers=True,
        include_callees=False, transitive=True, include_thunks=True)
    assert set(details["names"]) == {
        "target", "direct", "transitive", "pointer_user", "thunk"}
    assert details["unresolved_references"] == [{
        "function": "target", "from": "0x9999", "type": "DATA"}]


def test_related_scope_adds_direct_callees(closure_program):
    details = fs.collect_affected_details(
        closure_program, ["target"], include_callers=True,
        include_callees=True, transitive=True, include_thunks=True)
    assert "callee" in details["names"]
    assert "unrelated" not in details["names"]


def test_changed_scope_does_not_expand(closure_program):
    details = fs.collect_affected_details(
        closure_program, ["target"], include_callers=False,
        include_callees=False, transitive=False, include_thunks=False)
    assert details["names"] == ["target"]


def test_nontransitive_callers_stop_at_direct_references(closure_program):
    details = fs.collect_affected_details(
        closure_program, ["target"], include_callers=True,
        include_callees=False, transitive=False, include_thunks=False)
    assert set(details["names"]) == {"target", "direct", "pointer_user"}
    assert "transitive" not in details["names"]


class FakeSignature:
    def __init__(self, prototype):
        self.prototype = prototype

    def getPrototypeString(self):
        return self.prototype


class FakeJournalFunc:
    def __init__(self, name="target", address="0x1000"):
        self.name = name
        self.address = address

    def getName(self):
        return self.name

    def getEntryPoint(self):
        return self.address

    def getSignature(self):
        return FakeSignature("int %s(int a)" % self.name)

    def getCallingConventionName(self):
        return "cdecl"

    def hasVarArgs(self):
        return False

    def hasNoReturn(self):
        return False


def test_signature_with_attrs_appends_ellipsis():
    spec = {"signature": "void f(char *a, char *b)", "variadic": True}
    assert fs.signature_with_attrs(spec) == "void f(char *a, char *b, ...)"


def test_signature_with_attrs_keeps_existing_ellipsis():
    spec = {"signature": "void f(char *a, ...)", "variadic": True}
    assert fs.signature_with_attrs(spec) == "void f(char *a, ...)"


def test_restore_signature_journal_can_restore_only_selected_names(monkeypatch):
    restored = []

    class FakeProgram:
        def startTransaction(self, _name):
            return "tx"

        def endTransaction(self, _tx, commit):
            assert commit is True

    monkeypatch.setattr(
        fs, "apply_signature_state",
        lambda _program, state: restored.append(state["name"]))
    journal = {"changes": [
        {"requested_name": "A", "before": {"name": "A"}},
        {"requested_name": "B", "before": {"name": "B"}},
    ]}
    fs.restore_signature_journal(FakeProgram(), journal, names={"A"})
    assert restored == ["A"]


def test_create_signature_journal_persists_before_state(tmp_path, monkeypatch):
    func = FakeJournalFunc()
    monkeypatch.setattr(fs, "find_function", lambda _program, _name: func)
    journal_path = tmp_path / "journal.json"
    specs = [{"name": "target", "signature": "int target(int a, int b)"}]
    journal = fs.create_signature_journal(
        object(), specs, journal_path,
        affected={"names": ["target"], "scope": "related"},
        decomp_backup={"backup_dir": str(tmp_path), "files": ["target.c"],
                       "missing": []},
    )
    assert journal["status"] == "prepared"
    assert journal["changes"][0]["before"]["prototype"] == "int target(int a)"
    assert journal["changes"][0]["after"] is None
    assert json.loads(journal_path.read_text(encoding="utf-8"))["status"] == "prepared"
