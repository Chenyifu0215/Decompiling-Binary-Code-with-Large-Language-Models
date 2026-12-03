"""Monotone gate over case/profile predicates, not unstable sanitizer log counts."""


def failures(results):
    failed = set()
    for cid, row in results.items():
        for profile in ("normal", "instrumented"):
            current = row[profile]
            if not current["matches_reference"]:
                failed.add((cid, profile, "behavior"))
            for issue in current["issues"]:
                failed.add((cid, profile, issue))
    return failed


def score(results):
    failed = failures(results)
    return (sum(row["passed"] for row in results.values()),
            -sum(category != "behavior" for _, _, category in failed),
            -sum(category == "behavior" for _, _, category in failed))


def allow_functional_exploration(previous, candidate, protected):
    """Permit bounded offline tradeoffs only among already failing outputs."""
    if set(previous) != set(candidate) or not all(candidate[cid]["passed"] for cid in protected):
        return False
    before, after = failures(previous), failures(candidate)
    if before == after or any(category != "behavior" for _, _, category in before | after):
        return False
    exposed = after - before
    return bool(before - after) and all(not previous[cid]["passed"] for cid, _, _ in exposed)


def accept_candidate(previous, candidate):
    if set(previous) != set(candidate):
        return False, "case set changed"
    before, after = failures(previous), failures(candidate)
    if after - before:
        return False, "regression: " + repr(sorted(after - before))
    if after == before:
        return False, "no strict improvement"
    return True, "strict improvement without regression"
