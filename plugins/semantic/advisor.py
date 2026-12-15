"""Advisors return data only. No access to evaluation cases or file writes."""
import json

from dynamic.controller import reserve_proposal
from llm import LLMProposer, SEMANTIC_RENAME_PROMPT
from .analyzer import mask_noncode_bytes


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
        if isinstance(self.data, list):
            row = self.data[index] if index < len(self.data) else []
        else:
            row = self.data.get(plan["file"] + ":" + plan["function"], self.data.get(plan["function"], []))
        if isinstance(row, dict) and set(row) == {"suggestions"}:
            row = row["suggestions"]
        if not isinstance(row, list):
            raise ValueError("expected a list of suggestions")
        return row


class LLMAdvisor:
    def __init__(self, config, result):
        self.proposer = LLMProposer()
        self.config = config
        self.result = result

    def usage(self):
        return self.proposer.usage()

    def suggest(self, plan, source, index):
        context = {k: plan[k] for k in ("function", "operation", "allowed", "symbols")}
        context["source"] = mask_noncode_bytes(source)[0].decode("utf-8", "replace")
        if not reserve_proposal(self.config, self.proposer, self.result, SEMANTIC_RENAME_PROMPT, context):
            raise BudgetExhausted("request or token budget exhausted")
        return self.proposer.propose_semantic_renames(context, self.config["repair"]["max_completion_tokens"])
