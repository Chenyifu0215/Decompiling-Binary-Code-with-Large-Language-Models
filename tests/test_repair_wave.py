"""Tests for persistent repair waves, cache and request budget."""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLUGIN_DIR = HERE.parent / "plugins"
sys.path.insert(0, str(PLUGIN_DIR))

import repair_wave as rw
import repair_pipeline as rp


def test_register_and_wave_selection_preserve_backlog(tmp_path):
    path = tmp_path / "state.json"
    store = rw.WaveStore(path)
    store.register("signature", "low", {"sig": "a"}, impact=1)
    store.register("signature", "high", {"sig": "b"}, impact=10)
    store.register("type", "other", {"sig": "c"}, impact=5)
    wave = store.next_wave("signature", 1)
    assert [item["id"] for item in wave] == ["high"]
    assert store.summary()["pending"] == 3
    store.set_status("signature:high", "closed")
    assert [item["id"] for item in store.next_wave("signature", 10)] == ["low"]


def test_changed_evidence_resets_candidate(tmp_path):
    store = rw.WaveStore(tmp_path / "state.json")
    key = store.register("type", "f.c", {"source": "old"})
    store.set_status(key, "closed")
    store.register("type", "f.c", {"source": "new"})
    assert store.data["candidates"][key]["status"] == "pending"
    assert store.data["candidates"][key]["attempts"] == 0


def test_pipeline_expands_wave_only_after_measurable_improvement():
    before = {"errors": 10, "missing_object_count": 5,
              "compiled_object_count": 10, "error_signatures": []}
    after = {"errors": 8, "missing_object_count": 5,
             "compiled_object_count": 10, "error_signatures": []}
    assert rp._wave_should_continue({"pending": 2}, before, after) is True
    assert rp._wave_should_continue({"pending": 0}, before, after) is False
    assert rp._wave_should_continue(
        {"pending": 2, "budget_exhausted": True}, before, after) is False
    assert rp._wave_should_continue(
        {"pending": 2, "verification_status": "partially-rolled-back"},
        before, after) is False
    assert rp._wave_should_continue({"pending": 2}, before, before) is False


def test_cache_and_budget_survive_reload(tmp_path):
    path = tmp_path / "state.json"
    store = rw.WaveStore(path, request_budget=1)
    store.put_cache("digest", {"patches": []})
    assert store.consume_request() is True
    assert store.consume_request() is False
    reloaded = rw.WaveStore(path)
    assert reloaded.get_cached("digest") == {"patches": []}
    assert reloaded.summary()["requests_used"] == 1
    assert reloaded.summary()["budget_exhausted"] is True
