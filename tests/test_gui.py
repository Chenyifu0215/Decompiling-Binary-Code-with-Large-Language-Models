#!/usr/bin/env python3
"""test_gui.py - 单文件 GUI 测试与启动器。

用法：
    python -m pytest tests/test_gui.py -q   # 跑 GUI 单元测试
    python tests/test_gui.py                # 离屏自检
    python tests/test_gui.py --launch       # 打开真实 GUI
    python tests/test_gui.py --launch --binary tests/test_complex.o
    python tests/test_gui.py --preview gui.png
"""

import argparse
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "plugins"))

_LAUNCH = "--launch" in sys.argv
if not _LAUNCH:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication

import decompile_gui as gui


def _app():
    return QApplication.instance() or QApplication([])


def _new_window():
    _app()
    return gui.MainWindow()


def _fake_inputs(tmp_path):
    binary = tmp_path / "fake.exe"
    binary.write_bytes(b"MZ")
    work = tmp_path / "fake_work"
    work.mkdir()
    build = work / "fake_build"
    build.mkdir()
    decomp = work / "fake_decomp"
    decomp.mkdir()
    return binary, work, build


def _capture_commands(window):
    captured = []

    def fake_start(kind, cmd):
        captured.append((kind, [str(x) for x in cmd]))

    window._start_task = fake_start
    return captured


def test_gui_constructs():
    w = _new_window()
    assert w.btn_decompile.text() == "反编译"
    assert w.btn_repair_all.text() == "一键修复"
    assert w.btn_advanced.text() == "高级修复"
    assert w.act_typefix.text() == "类型修复"
    assert w.act_rules.text() == "规则修复链"
    assert w.act_jt.text() == "跳转表重建"
    assert w.file_workers_spin.value() == 0
    assert w.decomp_workers_spin.value() == 0
    assert w.llm_workers_spin.value() == 4
    assert w.reuse_cb.isChecked()
    assert w.prescreen_cb.isChecked()
    assert w.verify_cb.isChecked()
    w.close()


def test_decompile_command_has_parallel_and_reuse(tmp_path):
    binary, work, _ = _fake_inputs(tmp_path)
    w = _new_window()
    w.binary_paths = [binary]
    w.work_dir = str(work)
    w.file_workers_spin.setValue(2)
    w.decomp_workers_spin.setValue(4)
    w.reuse_cb.setChecked(True)
    captured = _capture_commands(w)

    w.on_decompile()

    kind, cmd = captured[0]
    assert kind == "decompile"
    assert cmd[cmd.index("--parallel") + 1] == "2"
    assert cmd[cmd.index("--decompiler-workers") + 1] == "4"
    assert "--reuse-project" in cmd
    w.close()


def test_jumptables_command_targets_decomp_dir(tmp_path):
    binary, work, _ = _fake_inputs(tmp_path)
    w = _new_window()
    w.binary_paths = [binary]
    w.work_dir = str(work)
    w.ghidra_dir = tmp_path  # 非 None 即通过 _require_ghidra
    captured = _capture_commands(w)

    w.on_jumptables()

    kind, cmd = captured[0]
    assert kind == "jumptables"
    assert cmd[0].endswith("python.exe") or "python" in cmd[0].lower()
    assert cmd[1].endswith("fix_jumptables.py")
    assert cmd[2] == str(binary)
    assert cmd[3] == str(work / "fake_decomp")
    assert "--ghidra-dir" in cmd
    w.close()


def test_sigfix_command_has_llm_workers_and_prescreen(tmp_path):
    binary, work, build = _fake_inputs(tmp_path)
    w = _new_window()
    w.binary_paths = [binary]
    w.work_dir = str(work)
    w.sigfix_spin.setValue(7)
    w.llm_workers_spin.setValue(6)
    w.decomp_workers_spin.setValue(3)
    w.prescreen_cb.setChecked(True)
    w.reuse_cb.setChecked(False)
    captured = _capture_commands(w)

    w.on_sigfix()

    kind, cmd = captured[0]
    assert kind == "sigfix"
    assert cmd[cmd.index("--max-functions") + 1] == "7"
    assert cmd[cmd.index("--llm-workers") + 1] == "6"
    assert cmd[cmd.index("--decompiler-workers") + 1] == "3"
    assert "--prescreen" in cmd
    assert cmd[cmd.index("--build-dir") + 1] == str(build)
    assert "--verify" in cmd
    assert "--no-reuse" in cmd
    w.close()


def test_typefix_command_has_verify(tmp_path):
    binary, work, build = _fake_inputs(tmp_path)
    w = _new_window()
    w.binary_paths = [binary]
    w.work_dir = str(work)
    w.typefix_spin.setValue(9)
    w.llm_workers_spin.setValue(5)
    w.verify_cb.setChecked(True)
    captured = _capture_commands(w)

    w.on_typefix()

    kind, cmd = captured[0]
    assert kind == "typefix"
    assert cmd[cmd.index("--max-functions") + 1] == "9"
    assert cmd[cmd.index("--llm-workers") + 1] == "5"
    assert cmd[cmd.index("--build-dir") + 1] == str(build)
    assert "--verify" in cmd
    w.close()


def test_repair_all_command_passes_pipeline_options(tmp_path):
    binary, work, build = _fake_inputs(tmp_path)
    w = _new_window()
    w.binary_paths = [binary]
    w.work_dir = str(work)
    w.sigfix_spin.setValue(7)
    w.typefix_spin.setValue(9)
    w.llm_workers_spin.setValue(5)
    w.decomp_workers_spin.setValue(3)
    w.proposer_box.setCurrentText("llm")
    w.map_path = str(tmp_path / "test.map")
    captured = _capture_commands(w)

    w.on_repair_all()

    kind, cmd = captured[0]
    assert kind == "repair_all"
    assert cmd[cmd.index("--max-signatures") + 1] == "7"
    assert cmd[cmd.index("--max-types") + 1] == "9"
    assert cmd[cmd.index("--llm-workers") + 1] == "5"
    assert cmd[cmd.index("--decompiler-workers") + 1] == "3"
    assert cmd[cmd.index("--proposer") + 1] == "llm"
    assert cmd[cmd.index("--build-dir") + 1] == str(build)
    assert cmd[cmd.index("--map") + 1] == str(tmp_path / "test.map")
    assert "--ghidra-dir" in cmd
    w.close()


def test_advanced_static_repair_preserves_build(tmp_path):
    binary, work, build = _fake_inputs(tmp_path)
    w = _new_window()
    w.binary_paths = [binary]
    w.work_dir = str(work)
    captured = _capture_commands(w)

    w.on_repair()

    kind, cmd = captured[0]
    assert kind == "repair"
    assert "--no-prepare" in cmd
    assert cmd[cmd.index("-o") + 1] == str(build)
    w.close()


def test_rules_command_skips_llm_stages(tmp_path):
    binary, work, build = _fake_inputs(tmp_path)
    w = _new_window()
    w.binary_paths = [binary]
    w.work_dir = str(work)
    captured = _capture_commands(w)

    w.on_rules()

    kind, cmd = captured[0]
    assert kind == "rules"
    assert "--skip-signatures" in cmd
    assert "--skip-types" in cmd
    assert "--skip-static" in cmd
    assert cmd[cmd.index("--build-dir") + 1] == str(build)
    w.close()


def _self_check():
    w = _new_window()
    print("GUI 自检通过")
    print("按钮:", ", ".join(
        b.text() for b in (w.btn_decompile, w.btn_build, w.btn_repair_all,
                           w.btn_advanced)
    ))
    print("高级修复:", ", ".join(
        a.text() for a in (w.act_jt, w.act_repair, w.act_sigfix,
                           w.act_typefix, w.act_rules)
    ))
    print("反编译并行:", w.decomp_workers_spin.value(),
          "LLM 并行:", w.llm_workers_spin.value(),
          "复用分析:", w.reuse_cb.isChecked())
    w.close()


def main():
    ap = argparse.ArgumentParser(description="GUI 测试与启动器")
    ap.add_argument("--launch", action="store_true", help="打开真实 GUI")
    ap.add_argument("--binary", default=str(HERE / "test_complex.o"),
                    help="启动时预加载的二进制")
    ap.add_argument("--work-dir", default=None, help="覆盖工作目录")
    ap.add_argument("--preview", default=None, help="离屏截图输出路径")
    args = ap.parse_args()

    if not args.launch and not args.preview:
        _self_check()
        return

    app = QApplication([])
    w = gui.MainWindow()
    binary = Path(args.binary)
    if binary.exists():
        w.set_input(str(binary))
    if args.work_dir:
        Path(args.work_dir).mkdir(parents=True, exist_ok=True)
        w.work_dir = args.work_dir
    w.show()
    app.processEvents()
    if args.preview:
        w.grab().save(args.preview)
        print("preview:", args.preview)
        w.close()
        return
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
