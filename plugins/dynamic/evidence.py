"""Only repair cases and candidate sources enter proposal context."""
from .diagnostics import parse_locations
from .runner import decode


def preview(value):
    """Bound test/oracle context too, and make omissions explicit to the model."""
    if isinstance(value, str) and len(value) > 2000:
        return {"preview": value[:2000], "truncated": True, "original_chars": len(value)}
    if isinstance(value, list):
        values = [preview(item) for item in value[:32]]
        return values if len(value) <= 32 else {"preview": values, "truncated": True}
    if isinstance(value, dict):
        values = {key: preview(item) for key, item in list(value.items())[:32]}
        return values if len(value) <= 32 else {"preview": values, "truncated": True}
    return value


def output_preview(encoded, limit=2000):
    raw = decode(encoded)
    text = raw[:limit].decode("utf-8", "replace")
    if len(raw) <= limit and all(c.isprintable() or c in "\r\n\t" for c in text) and text.encode() == raw:
        return text
    return {"preview": text, "truncated": len(raw) > limit, "original_bytes": len(raw),
            "hex_preview": raw[:64].hex()}


def first_difference(a, b):
    return next((i for i, (left, right) in enumerate(zip(a, b)) if left != right), min(len(a), len(b)))


def source_context(source, inventory, locations):
    snippets = {}
    remaining = 20000
    priorities = {}
    for location in locations:
        priorities.setdefault(location["file"], []).append(location["line"])
    for name in sorted(inventory, key=lambda n: (n not in priorities, not n.endswith(".c"), n)):
        if not remaining:
            break
        lines = (source / name).read_text(encoding="utf-8", errors="replace").splitlines()
        centers = [i for i in priorities.get(name, []) if i <= len(lines)][:4]
        selected = sorted({i for center in centers for i in range(max(1, center - 40), min(len(lines), center + 40) + 1)})
        if centers:
            # Cap individual lines so a long generated line cannot hide the focus line.
            snippet = "\n".join(f"{i}: {lines[i - 1][:240]}" for i in selected)
            if len(snippet) > remaining:
                snippet = "\n".join(f"{i}: {lines[i - 1][:240]}" for i in sorted(set(centers))) + "\n" + snippet
        else:
            snippet = "\n".join(f"{i}: {line}" for i, line in enumerate(lines, 1))
        snippets[name] = {"text": snippet[:remaining], "truncated": bool(centers) or len(snippet) > remaining}
        remaining -= min(remaining, len(snippet))
    return snippets


def output_file_difference(names, expected, observed):
    """Locate the first differing declared output in the author's chosen order."""
    previous = None
    for name in names:
        before, after = expected.get(name), observed.get(name)
        if before != after:
            return {"last_matching_file": previous, "first_different_file": name,
                    "expected": before, "observed": after}
        previous = name
    return None


def make_compile_evidence(source, inventory, errors, diff, history):
    locations = [row for profile in errors.values() for row in profile]
    return {"compile_errors": errors, "patch_diff": diff[:1500],
            "previous_attempts": history[-3:], "allowed_files": sorted(inventory),
            "sources": source_context(source, inventory, locations)}


def make_evidence(source, inventory, cases, expected, results, history=None):
    failed = {cid: row for cid, row in results.items() if not row["passed"]}
    evidence = {"failures": {}, "allowed_files": sorted(inventory), "previous_attempts": (history or [])[-3:]}
    case_map = {c["id"]: c for c in cases}
    locations = []
    for cid, row in list(failed.items())[:8]:
        reference = expected[cid]
        observed = {}
        for profile in ("normal", "instrumented"):
            data = row[profile]["result"]
            frames = parse_locations(decode(data["stderr"]).decode("utf-8", "replace"), inventory, source)
            locations.extend(frames)
            a, b = decode(reference["stdout"]), decode(data["stdout"])
            observed[profile] = {"issues": row[profile]["issues"], "stdout": output_preview(data["stdout"]),
                                 "stderr": output_preview(data["stderr"], 6000), "exit_code": data["exit_code"],
                                 "locations": frames[:8], "stdout_diff": None if a == b else {
                                     "first_different_byte": first_difference(a, b),
                                     "expected_bytes": len(a), "observed_bytes": len(b)}}
        readable = preview({key: val for key, val in reference.items() if key not in ("stdout", "stderr")})
        readable.update({key: output_preview(reference[key]) for key in ("stdout", "stderr") if key in reference})
        evidence["failures"][cid] = {"input": preview(case_map[cid]), "expected": readable, "observed": observed}
    evidence["sources"] = source_context(source, inventory, locations)
    return evidence
