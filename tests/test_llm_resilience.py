"""Offline resilience tests for plugins/llm.py (retry, atomic cache, thread-safe stats, logging)."""

from email.message import Message
from io import BytesIO
import concurrent.futures
import json
import logging
import urllib.error

import pytest

import llm


@pytest.fixture(autouse=True)
def isolated_settings(monkeypatch):
    monkeypatch.setattr(llm, "_CACHE_ENABLED", False)
    monkeypatch.delenv("LLM_MAX_RETRIES", raising=False)
    monkeypatch.delenv("LLM_RETRY_BASE_DELAY", raising=False)


def _ok_body(content_obj, prompt_tokens=10, completion_tokens=5):
    return json.dumps({
        "choices": [{"message": {"content": json.dumps(content_obj)}}],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        },
    }).encode("utf-8")


def _http_error(code, headers=None):
    hdrs = Message()
    for k, v in (headers or {}).items():
        hdrs[k] = str(v)
    return urllib.error.HTTPError(
        url="https://example.invalid/v1/chat/completions",
        code=code,
        msg=f"HTTP {code}",
        hdrs=hdrs,
        fp=BytesIO(b"{}"),
    )


def test_retries_on_429_respecting_retry_after_and_succeeds(monkeypatch, tmp_path):
    monkeypatch.setattr(llm, "_CACHE_DIR", tmp_path)
    monkeypatch.setattr(llm, "_CACHE_ENABLED", False)
    sleeps = []
    monkeypatch.setattr(llm.time, "sleep", lambda s: sleeps.append(s))

    attempts = {"n": 0}

    def fake_urlopen(req, timeout=None):
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise _http_error(429, headers={"Retry-After": "0.25"})
        return BytesIO(_ok_body({"patches": []}))

    monkeypatch.setattr(llm.urllib.request, "urlopen", fake_urlopen)
    proposer = llm.LLMProposer(api_key="test-key", base_url="https://example.invalid/v1")
    data = proposer._chat_json("sys", "usr")
    assert data == {"patches": []}
    assert attempts["n"] == 2
    assert sleeps == [pytest.approx(0.25)]


def test_fast_fails_on_non_retryable_4xx(monkeypatch, tmp_path):
    monkeypatch.setattr(llm, "_CACHE_DIR", tmp_path)
    monkeypatch.setattr(llm, "_CACHE_ENABLED", False)
    sleeps = []
    monkeypatch.setattr(llm.time, "sleep", lambda s: sleeps.append(s))

    attempts = {"n": 0}

    def fake_urlopen(req, timeout=None):
        attempts["n"] += 1
        raise _http_error(401)

    monkeypatch.setattr(llm.urllib.request, "urlopen", fake_urlopen)
    proposer = llm.LLMProposer(api_key="bad-key", base_url="https://example.invalid/v1")
    with pytest.raises(urllib.error.HTTPError) as exc_info:
        proposer._chat_json("sys", "usr")
    assert exc_info.value.code == 401
    assert attempts["n"] == 1
    assert sleeps == []


def test_retries_on_503_and_recovers(monkeypatch, tmp_path):
    monkeypatch.setattr(llm, "_CACHE_DIR", tmp_path)
    monkeypatch.setattr(llm, "_CACHE_ENABLED", False)
    monkeypatch.setattr(llm.time, "sleep", lambda _s: None)

    attempts = {"n": 0}

    def fake_urlopen(req, timeout=None):
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise _http_error(503)
        return BytesIO(_ok_body({"patches": [{"op": "replace", "file": "a.c", "old": "x", "new": "y"}]}))

    monkeypatch.setattr(llm.urllib.request, "urlopen", fake_urlopen)
    proposer = llm.LLMProposer(api_key="test-key", base_url="https://example.invalid/v1")
    data = proposer._chat_json("sys", "usr")
    assert len(data["patches"]) == 1
    assert attempts["n"] == 3


def test_concurrent_stats_and_atomic_cache_integrity(monkeypatch, tmp_path):
    monkeypatch.setattr(llm, "_CACHE_DIR", tmp_path)
    monkeypatch.setattr(llm, "_CACHE_ENABLED", True)

    def fake_urlopen(req, timeout=None):
        return BytesIO(_ok_body({"patches": []}, prompt_tokens=11, completion_tokens=7))

    monkeypatch.setattr(llm.urllib.request, "urlopen", fake_urlopen)
    proposer = llm.LLMProposer(api_key="test-key", base_url="https://example.invalid/v1")

    def worker(i):
        # 故意混用重复与不同 user prompt，同时压测缓存并发写与统计累加
        return proposer._chat_json("sys", f"usr-{i % 4}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(24)))

    assert all(r == {"patches": []} for r in results)
    usage = proposer.usage()
    assert usage["calls"] + usage["cache_hits"] == 24
    assert usage["prompt_tokens"] == usage["calls"] * 11
    assert usage["completion_tokens"] == usage["calls"] * 7
    # 确认缓存目录下没有残留 .tmp 文件，且所有缓存 JSON 均完整可解析
    tmp_leftovers = list(tmp_path.rglob("*.tmp"))
    assert tmp_leftovers == []
    json_files = list(tmp_path.rglob("*.json"))
    assert len(json_files) == 4
    for jf in json_files:
        assert json.loads(jf.read_text(encoding="utf-8")) == {"patches": []}


def test_infer_batch_logs_warning_instead_of_silent_swallow(monkeypatch, caplog):
    proposer = llm.LLMProposer(api_key="test-key", base_url="https://example.invalid/v1")
    monkeypatch.setattr(proposer, "_chat_json", lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("boom")))

    with caplog.at_level(logging.WARNING, logger="llm"):
        assert proposer.infer_signatures_batch([{"name": "f1"}]) == {}
        assert proposer.infer_type_fixes_batch([{"name": "f1", "errors": []}]) == {}
        assert proposer.infer_signature_ex("f", "", "", "", "") is None
        assert proposer.infer_type_fixes("f", "", "", "", []) is None
    for method in ("infer_signature_ex", "infer_signatures_batch", "infer_type_fixes_batch", "infer_type_fixes"):
        assert f"LLM {method} failed: boom" in caplog.text


@pytest.mark.parametrize("error", [
    urllib.error.URLError("offline"), TimeoutError(), ConnectionResetError(),
])
def test_retry_uses_remaining_budget(monkeypatch, error):
    from types import SimpleNamespace

    now = [0.0]
    timeouts = []

    def advance(seconds):
        now[0] += seconds

    def reply(req, timeout):
        timeouts.append(timeout)
        if len(timeouts) == 1:
            advance(0.01)
            raise error
        return BytesIO(_ok_body({"patches": []}))

    monkeypatch.setattr(llm, "time", SimpleNamespace(monotonic=lambda: now[0], sleep=advance))
    monkeypatch.setenv("LLM_RETRY_BASE_DELAY", "0.01")
    monkeypatch.setattr(llm.random, "uniform", lambda *_: 0)
    monkeypatch.setattr(llm.urllib.request, "urlopen", reply)
    proposer = llm.LLMProposer(api_key="test", timeout=0.05)
    assert proposer._chat_json("sys", "usr") == {"patches": []}
    assert timeouts == pytest.approx([0.05, 0.03])


@pytest.mark.parametrize("retries,wait", [("0", "0"), ("2", "60")])
def test_no_retry_when_disabled_or_delay_exceeds_budget(monkeypatch, retries, wait):
    monkeypatch.setenv("LLM_MAX_RETRIES", retries)
    monkeypatch.setattr(llm.time, "sleep", lambda _: pytest.fail("unexpected wait"))
    calls = []

    def reply(req, timeout):
        calls.append(timeout)
        raise _http_error(429, {"Retry-After": wait})

    monkeypatch.setattr(llm.urllib.request, "urlopen", reply)
    with pytest.raises(urllib.error.HTTPError):
        llm.LLMProposer(api_key="test", timeout=40)._chat_json("sys", "usr")
    assert len(calls) == 1


@pytest.mark.parametrize("limit,tokens", [(2, 10000), (5, 2200)])
def test_runtime_retries_consume_call_and_token_reservations(monkeypatch, limit, tokens):
    from dynamic.controller import reserve_proposal

    config = {"repair": {"max_completion_tokens": 10, "max_llm_calls": limit,
                         "max_total_tokens": tokens}}
    result = {"llm_requests": 0, "reserved_tokens": 0}
    proposer = llm.LLMProposer(api_key="test")
    assert reserve_proposal(config, proposer, result, "sys", {})
    first = result["reserved_tokens"]
    calls = []

    def reply(req, timeout):
        calls.append(timeout)
        raise _http_error(503)

    monkeypatch.setenv("LLM_RETRY_BASE_DELAY", "0")
    monkeypatch.setattr(llm.urllib.request, "urlopen", reply)
    with pytest.raises(urllib.error.HTTPError):
        proposer._chat_json("sys", "{}")
    assert len(calls) == result["llm_requests"] == 2
    assert result["reserved_tokens"] == 2 * first
