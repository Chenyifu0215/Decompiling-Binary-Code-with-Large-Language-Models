"""Persistent wave queue, evidence cache and soft LLM request budget."""

import hashlib
import json
import os
import threading
from pathlib import Path


def evidence_hash(payload):
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class WaveStore:
    """JSON-backed candidate backlog shared by sequential repair stages."""

    def __init__(self, path, request_budget=None):
        self.path = Path(path)
        self.lock = threading.RLock()
        self.data = self._load()
        if request_budget is not None:
            self.data["request_budget"] = int(request_budget)
        self.save()

    def _load(self):
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raw = {}
        if not isinstance(raw, dict):
            raw = {}
        raw.setdefault("version", 1)
        raw.setdefault("candidates", {})
        raw.setdefault("cache", {})
        raw.setdefault("requests_used", 0)
        raw.setdefault("request_budget", None)
        raw.setdefault("history", [])
        return raw

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(self.path.name + ".tmp")
        temporary.write_text(
            json.dumps(self.data, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8")
        os.replace(temporary, self.path)

    @staticmethod
    def key(kind, candidate_id):
        return "%s:%s" % (kind, candidate_id)

    def register(self, kind, candidate_id, evidence=None, impact=0,
                 metadata=None):
        key = self.key(kind, candidate_id)
        digest = evidence_hash(evidence) if evidence is not None else None
        with self.lock:
            candidate = self.data["candidates"].get(key)
            if candidate is None:
                candidate = {
                    "kind": kind,
                    "id": candidate_id,
                    "status": "pending",
                    "attempts": 0,
                    "impact": int(impact or 0),
                    "evidence_hash": digest,
                    "metadata": metadata or {},
                }
                self.data["candidates"][key] = candidate
            else:
                if digest and candidate.get("evidence_hash") != digest:
                    candidate["status"] = "pending"
                    candidate["attempts"] = 0
                    candidate.pop("last_error", None)
                elif candidate.get("status") == "deferred":
                    candidate["status"] = "pending"
                candidate["evidence_hash"] = digest or candidate.get("evidence_hash")
                candidate["impact"] = max(int(impact or 0),
                                          int(candidate.get("impact") or 0))
                if metadata:
                    candidate["metadata"] = dict(candidate.get("metadata") or {})
                    candidate["metadata"].update(metadata)
            self.save()
            return key

    def pending(self, kind=None, limit=None):
        with self.lock:
            values = [candidate for candidate in self.data["candidates"].values()
                      if candidate.get("status") == "pending"
                      and (kind is None or candidate.get("kind") == kind)]
            values.sort(key=lambda item: (
                -int(item.get("impact") or 0),
                str(item.get("kind") or ""),
                str(item.get("id") or ""),
            ))
            if limit is not None:
                values = values[:max(0, int(limit))]
            return [dict(item) for item in values]

    def next_wave(self, kind, limit):
        return self.pending(kind=kind, limit=limit)

    def set_status(self, key, status, error=None, result=None):
        with self.lock:
            candidate = self.data["candidates"].get(key)
            if candidate is None:
                return False
            candidate["status"] = status
            candidate["attempts"] = int(candidate.get("attempts") or 0) + 1
            if error is not None:
                candidate["last_error"] = str(error)
            else:
                candidate.pop("last_error", None)
            if result is not None:
                candidate["result"] = result
            self.save()
            return True

    def get_cached(self, digest):
        if not digest:
            return None
        with self.lock:
            return self.data["cache"].get(digest)

    def put_cache(self, digest, result):
        if not digest:
            return
        with self.lock:
            self.data["cache"][digest] = result
            self.save()

    def consume_request(self):
        with self.lock:
            budget = self.data.get("request_budget")
            if budget is not None and int(self.data.get("requests_used") or 0) >= int(budget):
                return False
            self.data["requests_used"] = int(self.data.get("requests_used") or 0) + 1
            self.save()
            return True

    def budget_exhausted(self):
        with self.lock:
            budget = self.data.get("request_budget")
            return (budget is not None
                    and int(self.data.get("requests_used") or 0) >= int(budget))

    def add_history(self, entry):
        with self.lock:
            self.data["history"].append(entry)
            self.save()

    def summary(self):
        with self.lock:
            counts = {}
            for candidate in self.data["candidates"].values():
                status = str(candidate.get("status", "unknown"))
                counts[status] = counts.get(status, 0) + 1
            return {
                "candidates": len(self.data["candidates"]),
                "statuses": counts,
                "pending": counts.get("pending", 0),
                "cache_entries": len(self.data["cache"]),
                "requests_used": int(self.data.get("requests_used") or 0),
                "request_budget": self.data.get("request_budget"),
                "budget_exhausted": self.budget_exhausted(),
            }
