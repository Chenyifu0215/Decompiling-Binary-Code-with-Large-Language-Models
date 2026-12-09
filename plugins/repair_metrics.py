"""Shared multi-metric acceptance rules for repair transactions."""

import re
from pathlib import Path


def parse_makefile_objects(build_dir):
    makefile = Path(build_dir) / "Makefile"
    if not makefile.is_file():
        return []
    try:
        text = makefile.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    text = text.replace("\\\n", " ")
    sources = []
    explicit_objects = []
    for line in text.splitlines():
        match = re.match(r"^\s*SRCS\s*(?::=|\+=|\?=|=)\s*(.*)$", line)
        if match:
            sources.extend(match.group(1).split())
            continue
        match = re.match(r"^\s*OBJS\s*(?::=|\+=|\?=|=)\s*(.*)$", line)
        if match and "$(" not in match.group(1):
            explicit_objects.extend(match.group(1).split())
    if sources:
        return [Path(name).stem + ".o" for name in sources
                if name.endswith(".c") or name.endswith(".cc")]
    return explicit_objects


def list_missing_objects(build_dir):
    expected = parse_makefile_objects(build_dir)
    if not expected:
        return [], []
    present = {path.name for path in Path(build_dir).glob("*.o")}
    return expected, [name for name in expected if name not in present]


def object_stats(build_dir):
    expected, missing = list_missing_objects(build_dir)
    return {
        "objects_expected": len(expected),
        "missing_object_count": len(missing),
        "compiled_object_count": len(expected) - len(missing),
        "missing_objects": missing,
    }


def error_signature(error):
    filename = Path(str(error.get("file", "").replace("\\", "/"))).name
    return "%s: %s" % (filename, str(error.get("message", "")).strip())


def new_error_signatures(before, after):
    baseline = set(before.get("error_signatures") or [])
    return [signature for signature in (after.get("error_signatures") or [])
            if signature not in baseline]


def acceptance_decision(before, after):
    """Return ``(accepted, reason, details)`` using the agreed metrics."""
    before_errors = int(before.get("errors") or 0)
    after_errors = int(after.get("errors") or 0)
    before_missing = int(before.get("missing_object_count") or 0)
    after_missing = int(after.get("missing_object_count") or 0)
    before_compiled = int(before.get(
        "compiled_object_count",
        max(0, int(before.get("objects_expected") or 0) - before_missing)))
    after_compiled = int(after.get(
        "compiled_object_count",
        max(0, int(after.get("objects_expected") or 0) - after_missing)))
    new_signatures = new_error_signatures(before, after)
    details = {
        "before_errors": before_errors,
        "after_errors": after_errors,
        "before_missing_objects": before_missing,
        "after_missing_objects": after_missing,
        "before_compiled_objects": before_compiled,
        "after_compiled_objects": after_compiled,
        "new_error_signatures": new_signatures,
    }
    if after_errors > before_errors:
        return False, "errors-increased", details
    if after_missing > before_missing:
        return False, "missing-objects-increased", details
    if after_compiled < before_compiled:
        return False, "compiled-objects-decreased", details
    if after_errors < before_errors:
        return True, "errors-decreased", details
    if after_missing < before_missing:
        return True, "missing-objects-decreased", details
    if not new_signatures:
        return True, "stable-error-set", details
    return False, "new-error-signatures-without-object-gain", details
