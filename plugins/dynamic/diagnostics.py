"""Diagnostic categories, without conflating exit success and behavior agreement."""
import re

from .runner import decode


_GCC_ERROR = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+)(?::(?P<col>\d+))?:\s*"
    r"(?P<kind>fatal error|error):\s*(?P<message>.+)$"
)


def parse_compile_errors(text, inventory, source=None, limit=12):
    """Return bounded GCC errors that map to the candidate's source snapshot."""
    rows = []
    for line in text.splitlines():
        match = _GCC_ERROR.match(line)
        if match is None:
            continue
        locations = parse_locations(line, inventory, source)
        if not locations:
            continue
        rows.append({"file": locations[0]["file"], "line": int(match["line"]),
                     "col": int(match["col"] or 0), "kind": match["kind"],
                     "message": match["message"].strip()[:200]})
        if len(rows) >= limit:
            break
    return rows


def diagnose(result, instrumented=True):
    text = decode(result["stderr"]).decode("utf-8", "replace")
    issues = []
    if result["state"] != "exited":
        issues.append(result["state"])
    if result["exit_code"] is not None and result["exit_code"] < 0:
        issues.append("signal:" + str(-result["exit_code"]))
    if not instrumented:
        return sorted(set(issues))
    matches = re.findall(r"(?:ERROR|SUMMARY): (?:AddressSanitizer|LeakSanitizer):\s*([^\s:]+)", text)
    issues.extend("sanitizer:" + m for m in matches)
    if re.search(r"(?m)^.*?:\d+(?::\d+)?: runtime error:", text):
        issues.append("sanitizer:undefined-behavior")
    if "AddressSanitizer:DEADLYSIGNAL" in text:
        issues.append("sanitizer:deadly-signal")
    if (re.search(r"(?:Address|Leak|UndefinedBehavior)Sanitizer:|(?m:^==\d+==.*Sanitizer)", text)
            and not any(s.startswith("sanitizer:") for s in issues)):
        issues.append("sanitizer:runtime-error")
    return sorted(set(issues))


def parse_locations(text, inventory=(), source=None):
    """Parse diagnostic locations, resolving only unambiguous snapshot paths."""
    names = set(inventory)
    seen = set()
    locations = []
    frame = re.compile(r"^\s*#\d+\s+0x[0-9a-fA-F]+\s+in\s+(\S+)\s+(.+?):(\d+)(?::\d+)?(?:\s|$)")
    diagnostic = re.compile(r"^(.+?):(\d+)(?::\d+)?:\s*(?:runtime error|(?:fatal )?error|warning):")
    for line in text.splitlines():
        match = frame.match(line)
        if match:
            function, path, number = match.groups()
            kind = "stack"
        else:
            match = diagnostic.match(line)
            if not match:
                continue
            path, number = match.groups()
            function, kind = None, "diagnostic"
        path = path.removeprefix("./")
        if source is not None:
            prefix = str(source).rstrip("/") + "/"
            if path.startswith(prefix):
                path = path[len(prefix):]
        if path not in names:
            matches = [name for name in names if "/" in name and path.endswith("/" + name)]
            if "/" not in path:
                matches = [name for name in names if name.rsplit("/", 1)[-1] == path]
            if len(matches) != 1:
                continue
            path = matches[0]
        key = path, int(number)
        if key not in seen and key[1] > 0:
            seen.add(key)
            locations.append({"file": path, "line": key[1], "function": function, "kind": kind})
    return locations


def behavior(result, compare_stderr=False):
    keys = ["state", "exit_code", "stdout", "output_files"]
    if compare_stderr:
        keys.append("stderr")
    return {k: result[k] for k in keys}
