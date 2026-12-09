"""Tests for shared multi-metric repair acceptance."""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLUGIN_DIR = HERE.parent / "plugins"
sys.path.insert(0, str(PLUGIN_DIR))

import repair_metrics as rm


def _stats(errors, missing, expected, signatures=()):
    return {
        "errors": errors,
        "missing_object_count": missing,
        "objects_expected": expected,
        "compiled_object_count": expected - missing,
        "error_signatures": list(signatures),
    }


def test_accepts_error_decrease_without_object_regression():
    before = _stats(5, 2, 10, ["old"])
    after = _stats(3, 2, 10, ["old", "new"])
    accepted, reason, _details = rm.acceptance_decision(before, after)
    assert accepted is True
    assert reason == "errors-decreased"


def test_accepts_equal_errors_when_missing_objects_decrease():
    before = _stats(3, 2, 10, ["same"])
    after = _stats(3, 1, 10, ["same"])
    accepted, reason, _details = rm.acceptance_decision(before, after)
    assert accepted is True
    assert reason == "missing-objects-decreased"


def test_rejects_equal_errors_with_new_signatures_and_no_object_gain():
    before = _stats(3, 2, 10, ["old"])
    after = _stats(3, 2, 10, ["old", "new"])
    accepted, reason, _details = rm.acceptance_decision(before, after)
    assert accepted is False
    assert reason == "new-error-signatures-without-object-gain"


def test_rejects_missing_object_or_compiled_object_regression():
    before = _stats(3, 1, 10, ["same"])
    after = _stats(2, 2, 10, ["same"])
    accepted, reason, _details = rm.acceptance_decision(before, after)
    assert accepted is False
    assert reason == "missing-objects-increased"

    before = _stats(3, 1, 10, ["same"])
    after = _stats(2, 1, 9, ["same"])
    accepted, reason, _details = rm.acceptance_decision(before, after)
    assert accepted is False
    assert reason == "compiled-objects-decreased"
