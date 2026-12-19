from dataclasses import dataclass
import hashlib
from itertools import islice
import re
from typing import Dict, List, Optional, Tuple

from .analyzer import C_KEYWORDS, GHIDRA_PLACEHOLDER_RE, FunctionAnalysis, mask_noncode_bytes

VALID_LOCAL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,47}$")


@dataclass
class RenameResult:
    new_source_bytes: bytes
    applied_renames: List[Dict[str, object]]  # 符号级审计日志
    alpha_equivalent: bool


def validate_candidate_name(name: str, occupied: set[str], macros: set[str]) -> Optional[str]:
    if not isinstance(name, str) or not VALID_LOCAL_NAME_RE.fullmatch(name):
        return f"invalid_identifier_style:{name!r}"
    if name.startswith("__") or (name.startswith("_") and len(name) > 1 and name[1].isupper()):
        return f"reserved_c_identifier:{name}"
    if name in C_KEYWORDS:
        return f"c_keyword_collision:{name}"
    if GHIDRA_PLACEHOLDER_RE.match(name):
        return f"placeholder_name_rejected:{name}"
    if name in macros:
        return f"macro_collision:{name}"
    if name in occupied:
        return f"scope_name_collision:{name}"
    return None


def check_alpha_equivalence(
    before_bytes: bytes,
    after_bytes: bytes,
    before_func_span: Tuple[int, int],
    after_func_span: Tuple[int, int],
    reverse_map: Dict[bytes, bytes],
) -> bool:
    """将候选函数中新名称反向映射回旧名称，验证 Token 序列与原函数 100% 一致。

    同时验证函数外部字节完全未被改动。
    """
    b_start, b_end = before_func_span
    a_start, a_end = after_func_span
    if not (0 <= b_start <= b_end <= len(before_bytes) and 0 <= a_start <= a_end <= len(after_bytes)):
        return False
    # 1. 函数外部字节必须逐字节相同
    if b_start != a_start or len(before_bytes) - b_end != len(after_bytes) - a_end:
        return False
    if b_start and not after_bytes.startswith(memoryview(before_bytes)[:b_start]):
        return False
    if b_end < len(before_bytes) and not after_bytes.endswith(memoryview(before_bytes)[b_end:]):
        return False

    # 2. 函数内部词法 Token 反向归一化后必须完全一致
    candidate = after_bytes[a_start:a_end]
    masked, _ = mask_noncode_bytes(candidate)
    restored = bytearray()
    cursor = 0
    for token in re.finditer(rb"\b[A-Za-z_]\w*\b", masked):
        replacement = reverse_map.get(token[0])
        if replacement is None:
            continue
        restored.extend(candidate[cursor:token.start()])
        restored.extend(replacement)
        cursor = token.end()
    restored.extend(candidate[cursor:])
    return restored == before_bytes[b_start:b_end]


def apply_local_renames(
    source_bytes: bytes,
    analysis: FunctionAnalysis,
    plan: Dict[str, object],
    suggestions: List[Dict[str, str]],
) -> RenameResult:
    """确定性执行局部变量改名，并在返回前强制通过 Alpha-等价自检。"""
    current_sha = hashlib.sha256(source_bytes).hexdigest()
    if current_sha != analysis.source_sha256 or current_sha != plan.get("source_hash"):
        raise ValueError("source_hash_mismatch: snapshot changed since planning")
    if plan.get("file", analysis.file_path) != analysis.file_path or plan.get("operation") != "rename_local" or plan.get("function") != analysis.name:
        raise ValueError("plan_mismatch: operation or function does not match analysis")

    allowed = set(plan.get("allowed") or [])
    if not allowed.issubset(set(analysis.symbols)):
        raise ValueError("plan_contains_unbound_symbol")

    # File-wide identifiers are shared by all functions. Keep them read-only.
    occupied = set(analysis.params)
    edits: List[Tuple[int, int, bytes]] = []
    seen_symbols: set[str] = set()
    reverse_map: Dict[bytes, bytes] = {}
    audit_log: List[Dict[str, object]] = []

    for item in suggestions:
        if not isinstance(item, dict) or set(item) != {"symbol", "name", "evidence"}:
            raise ValueError("advice_schema_violation: unexpected or missing keys")
        sym_id = item["symbol"]
        new_name = item["name"]
        evidence = item["evidence"]
        if not isinstance(sym_id, str) or sym_id not in allowed or sym_id in seen_symbols:
            raise ValueError(f"unauthorized_or_duplicate_symbol:{sym_id}")
        if not isinstance(evidence, str) or not evidence.strip():
            raise ValueError(f"empty_evidence:{sym_id}")
        binding = analysis.symbols[sym_id]
        if new_name == binding.name:
            raise ValueError(f"noop_rename:{sym_id}")
        err = validate_candidate_name(new_name, occupied, analysis.macros)
        if err:
            raise ValueError(err)

        if new_name in analysis.visible_identifiers:
            raise ValueError(f"scope_name_collision:{new_name}")
        seen_symbols.add(sym_id)
        occupied.add(new_name)
        old_b = binding.name.encode("ascii")
        new_b = new_name.encode("ascii")
        reverse_map[new_b] = old_b

        for span in binding.ref_spans:
            if source_bytes[span.start : span.end] != old_b:
                raise ValueError(f"binding_offset_invalid:{sym_id}@{span.start}")
            edits.append((span.start, span.end, new_b))

        audit_log.append({
            "symbol": sym_id,
            "old_name": binding.name,
            "new_name": new_name,
            "occurrences": len(binding.ref_spans),
            "evidence": evidence.strip(),
        })

    if not edits:
        raise ValueError("no_effective_edits")

    # All offsets refer to the original: copy unchanged runs once instead of
    # shifting the full file suffix for every variable-length replacement.
    edits.sort()
    buf = bytearray()
    cursor = 0
    for start, end, repl in edits:
        if start < cursor:
            raise ValueError("overlapping_rename_spans")
        buf.extend(source_bytes[cursor:start])
        buf.extend(repl)
        cursor = end
    buf.extend(memoryview(source_bytes)[cursor:])
    new_bytes = bytes(buf)
    delta_total = len(new_bytes) - len(source_bytes)
    after_span = (analysis.func_span.start, analysis.func_span.end + delta_total)
    alpha_ok = check_alpha_equivalence(
        source_bytes,
        new_bytes,
        (analysis.func_span.start, analysis.func_span.end),
        after_span,
        reverse_map,
    )
    if not alpha_ok:
        raise ValueError("alpha_equivalence_failed: unintended structural change detected")

    return RenameResult(
        new_source_bytes=new_bytes,
        applied_renames=audit_log,
        alpha_equivalent=True,
    )


@dataclass
class CommentEditResult:
    new_source_bytes: bytes
    applied_comments: list


# Single word pairs (I/O, read/write) are common in technical prose.
_COMMENT_PATH = re.compile(
    r"\\$|[\w.]\\[\w.]|[A-Za-z]:[/\\]|(?:~|\.{1,2})[/\\]|(?<![\w.-])[/\\]\S"
    r"|(?:[\w.-]+/){2,}[\w.-]+|[\w.-]+/[\w.-]+\.[A-Za-z0-9]+"
)


def validate_comment_text(text):
    if not isinstance(text, str) or not text.strip() or len(text) > 200 or not text.isprintable():
        raise ValueError("expected 1-200 printable characters")
    text = text.strip()
    if (any(token in text for token in ("/*", "*/", "//", "\x60\x60\x60", "diff --git", "@@", "??/"))
            or re.search(r"[;{}]|^#", text) or _COMMENT_PATH.search(text)):
        raise ValueError("unsafe comment or non-prose content")
    return text


def validate_comment_advice(advice, line_count):
    if not isinstance(advice, dict) or set(advice) != {"summary", "line_comments"}:
        raise ValueError("expected summary and line_comments only")
    summary = advice["summary"]
    if summary != "":
        summary = validate_comment_text(summary)
    items = advice["line_comments"]
    if not isinstance(items, list) or len(items) > 8:
        raise ValueError("expected at most eight line comments")
    comments = {}
    for item in items:
        if not isinstance(item, dict) or set(item) != {"line", "comment"}:
            raise ValueError("expected line and comment only")
        number = item["line"]
        if type(number) is not int or not 1 <= number <= line_count or number in comments:
            raise ValueError("duplicate or invalid line number")
        comments[number] = validate_comment_text(item["comment"])
    return {"summary": summary, "line_comments": [dict(line=k, comment=v) for k, v in sorted(comments.items())]}


def comment_insertions(original, func, advice):
    """Return only complete, stand-alone block comments at original byte offsets."""
    from .analyzer import _noncode_spans, _prev_nonspace_bytes

    start, end = func.func_span.start, func.func_span.end
    first = original.rfind(b"\n", 0, start) + 1
    if original[first:start].strip(b" \t"):
        raise ValueError("function does not begin on its own line")
    lines = original[first:end].splitlines(keepends=True)
    advice = validate_comment_advice(advice, len(lines))
    records = list(advice["line_comments"])
    if advice["summary"]:
        records.insert(0, dict(line=0, comment=advice["summary"]))
    if not records:
        raise ValueError("empty comment edit")
    # Records are sorted. Keep only requested offsets, including a possible
    # shared offset for the summary and the first line.
    lengths = map(len, lines)
    targets = []
    pos, previous = first, 0
    for item in records:
        index = max(0, item["line"] - 1)
        pos += sum(islice(lengths, index - previous))
        targets.append(pos)
        previous = index

    positions = iter(targets)
    pos = next(positions)
    for left, right, _ in _noncode_spans(original, stop=targets[-1] + 1):
        while pos is not None and pos <= left:
            pos = next(positions, None)
        if pos is None:
            break
        if pos < right:
            raise ValueError("insertion inside literal or comment")
    newline = b"\r\n" if b"\r\n" in original else b"\n"
    edits = []
    for item, pos in zip(records, targets):
        line = lines[max(0, item["line"] - 1)]
        if (not line.strip() or line.lstrip().startswith(b"#")
                or _prev_nonspace_bytes(original, pos) == b"\\"):
            raise ValueError("unsafe insertion at directive, blank or continued line")
        indent = re.match(rb"[ \t]*", line)[0]
        block = indent + b"/* " + item["comment"].encode("utf-8") + b" */" + newline
        edits.append((pos, block, item))
    return edits


def apply_function_comments(source_bytes, func, plan, advice):
    if hashlib.sha256(source_bytes).hexdigest() != func.source_sha256 or plan.get("source_hash") != func.source_sha256:
        raise ValueError("source_hash_mismatch")
    if (plan.get("operation") != "add_comments" or plan.get("function") != func.name
            or plan.get("file", func.file_path) != func.file_path):
        raise ValueError("comment plan mismatch")
    line_count = len(source_bytes[func.func_span.start:func.func_span.end].splitlines())
    if plan.get("line_count", line_count) != line_count:
        raise ValueError("comment plan line count mismatch")
    edits = comment_insertions(source_bytes, func, advice)
    # Keep the summary before a line-one comment at the same byte offset.
    source = memoryview(source_bytes)
    parts = []
    cursor = 0
    for pos, block, _ in edits:
        parts.extend((source[cursor:pos], block))
        cursor = pos
    parts.append(source[cursor:])
    return CommentEditResult(b"".join(parts), [item for _, _, item in edits])
