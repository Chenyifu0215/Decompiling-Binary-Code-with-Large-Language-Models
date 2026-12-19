"""Advisors return data only. No access to evaluation cases or file writes."""
from itertools import chain
import json

from dynamic.controller import reserve_proposal
from llm import LLMProposer, SEMANTIC_COMMENT_PROMPT, SEMANTIC_RENAME_PROMPT
from .analyzer import strip_comments, _may_have_comments, _noncode_spans, _MASK_TABLE


DEFAULT_MAX_SOURCE_CHARS = 16000


def prepare_llm_function_source(source_bytes: bytes, max_chars: int = DEFAULT_MAX_SOURCE_CHARS) -> str:
    """Keep literal evidence and omit comments; count the marker in the limit."""
    text = strip_comments(source_bytes).decode("utf-8", errors="replace")
    if len(text) <= max_chars:
        return text
    marker = "\n/* ... truncated for context budget ... */\n"
    available = max_chars - len(marker)
    if available < 2:
        return marker[:max(0, max_chars)]
    head = max(1, available * 3 // 4)
    return text[:head] + marker + text[-(available - head):]


def numbered_source(source, limit):
    # Keep physical line numbers stable across multi-line comments and truncation.
    raw = source
    if _may_have_comments(source):
        raw = bytearray(source)
        for start, end, literal in _noncode_spans(source):
            if not literal:
                raw[start:end] = source[start:end].translate(_MASK_TABLE)
    lines = raw.splitlines()
    # Even an empty numbered line takes at least four characters including
    # its newline. Lines beyond both windows cannot survive truncation.
    window = max(1, limit // 4 + 1)
    if len(lines) > 2 * window:
        rows = chain(enumerate(lines[:window], 1),
                     enumerate(lines[-window:], len(lines) - window + 1))
    else:
        rows = enumerate(lines, 1)
    del lines
    numbered = "\n".join(
        f"{n}: {line.decode('utf-8', 'replace').rstrip()}"
        for n, line in rows
    )
    if len(numbered) <= limit:
        return numbered
    marker = "\n... truncated ...\n"
    room = limit - len(marker)
    if room < 2:
        return marker[:max(0, limit)]
    head = room * 3 // 4
    tail = numbered[-(room - head):]
    if "\n" in tail:
        tail = tail.partition("\n")[2]
    return numbered[:head] + marker + tail


class BudgetExhausted(RuntimeError):
    pass


class ReplayAdvisor:
    def __init__(self, path):
        self.data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(self.data, (list, dict)):
            raise ValueError("expected a function mapping or array of rounds")
        if isinstance(self.data, list) and self.data and isinstance(self.data[0], dict) and "symbol" in self.data[0]:
            self.data = [self.data]

    def usage(self):
        return {}

    def suggest(self, plan, source, index):
        comments = plan["operation"] == "add_comments"
        empty = {"summary": "", "line_comments": []} if comments else []
        if isinstance(self.data, list):
            row = self.data[index] if index < len(self.data) else empty
        elif comments and set(self.data) == {"summary", "line_comments"}:
            row = self.data if index == 0 else empty
        else:
            row = self.data.get(plan["file"] + ":" + plan["function"], self.data.get(plan["function"], empty))
        if comments:
            if not isinstance(row, dict) or not row:
                raise ValueError("expected comment advice object")
            return row
        if isinstance(row, dict) and set(row) == {"suggestions"}:
            row = row["suggestions"]
        if not isinstance(row, list):
            raise ValueError("expected a list of suggestions")
        return row


class LLMAdvisor:
    def __init__(self, config, result, model=None, base_url=None):
        self.proposer = LLMProposer(model=model, base_url=base_url)
        self.config = config
        self.result = result

    def usage(self):
        return self.proposer.usage()

    def suggest(self, plan, source, index):
        limit = self.config["repair"].get("max_source_chars", DEFAULT_MAX_SOURCE_CHARS)
        if plan["operation"] == "add_comments":
            context = {k: plan[k] for k in ("function", "operation", "line_count")}
            context["source"] = numbered_source(source, limit)
            prompt = SEMANTIC_COMMENT_PROMPT
            propose = self.proposer.propose_semantic_comments
        else:
            context = {k: plan[k] for k in ("function", "operation", "allowed", "symbols")}
            context["source"] = prepare_llm_function_source(source, limit)
            prompt = SEMANTIC_RENAME_PROMPT
            propose = self.proposer.propose_semantic_renames
        if not reserve_proposal(self.config, self.proposer, self.result, prompt, context):
            raise BudgetExhausted("request or token budget exhausted")
        return propose(context, self.config["repair"]["max_completion_tokens"])
