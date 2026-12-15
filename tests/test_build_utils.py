"""Unit tests for shared build/WSL/atomic-JSON helpers and module re-exports."""

import json
import pytest

import build_utils
import diff_harness
import fix_runtime_llm
import link_stage
import orchestrator
import sig_txn


def test_to_wsl_windows_and_posix():
    assert build_utils.to_wsl(r"C:\Users\demo\proj", is_windows=True) == "/mnt/c/Users/demo/proj"
    assert build_utils.to_wsl("D:/work/bin", is_windows=True) == "/mnt/d/work/bin"
    assert build_utils.to_wsl("/tmp/example", is_windows=False).endswith("/tmp/example")


def test_default_make_cmd_cross_platform():
    linux_cmd = build_utils.default_make_cmd("/tmp/build", keep_going=True, parallel=True, is_windows=False)
    assert linux_cmd == ["make", "-C", "/tmp/build", "-k", "-j"]

    win_cmd = build_utils.default_make_cmd(r"C:\proj\build", jobs=4, is_windows=True)
    assert win_cmd == ["wsl", "make", "-C", "/mnt/c/proj/build", "-k", "-j4"]


def test_write_json_atomic_creates_parents_and_leaves_no_tmp(tmp_path):
    target = tmp_path / "nested" / "dir" / "report.json"
    build_utils.write_json_atomic(target, {"status": "ok", "count": 3})
    assert target.is_file()
    assert json.loads(target.read_text(encoding="utf-8")) == {"status": "ok", "count": 3}
    assert list(target.parent.glob("*.tmp")) == []


def test_existing_module_reexports_remain_compatible(tmp_path):
    # 验证各业务模块保留原有导出名，不破坏外部脚本或既有单测的导入契约
    assert callable(orchestrator.to_wsl)
    assert callable(sig_txn.to_wsl)
    assert callable(link_stage.to_wsl)
    assert callable(diff_harness.to_wsl)

    r1 = tmp_path / "orch.json"
    orchestrator._write_report(r1, {"stage": "orch"})
    assert json.loads(r1.read_text(encoding="utf-8"))["stage"] == "orch"

    r2 = tmp_path / "sig.json"
    sig_txn.write_report({"stage": "sig"}, r2)
    assert json.loads(r2.read_text(encoding="utf-8"))["stage"] == "sig"

    r3 = tmp_path / "link.json"
    link_stage._write_report(r3, {"stage": "link"})
    assert json.loads(r3.read_text(encoding="utf-8"))["stage"] == "link"

    r4 = tmp_path / "rt.json"
    fix_runtime_llm._write_report(r4, {"stage": "rt"})
    assert json.loads(r4.read_text(encoding="utf-8"))["stage"] == "rt"


def test_failed_replace_keeps_previous_report_and_removes_temp(tmp_path, monkeypatch):
    target = tmp_path / "report.json"
    target.write_text('{"previous": true}', encoding="utf-8")

    def fail(*args):
        raise OSError("disk failure")

    monkeypatch.setattr(build_utils.os, "replace", fail)
    with pytest.raises(OSError, match="disk failure"):
        sig_txn.write_report({"new": True}, target)
    assert json.loads(target.read_text(encoding="utf-8")) == {"previous": True}
    assert list(tmp_path.iterdir()) == [target]
