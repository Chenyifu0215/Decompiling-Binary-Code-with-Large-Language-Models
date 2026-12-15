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
    assert w.act_manual_sig.text() == "手工签名回灌"
    assert w.act_rules.text() == "规则修复链"
    assert w.act_jt.text() == "跳转表重建"
    assert w.act_helper_types.text() == "ghidra_types.h"
    assert w.act_helper_proto.text() == "function_prototypes.h"
    assert w.act_helper_data.text() == "data_defs.c"
    assert w.act_helper_globals.text() == "globals.h"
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
    w.llm_workers_spin.setValue(6)
    w.decomp_workers_spin.setValue(3)
    w.prescreen_cb.setChecked(True)
    w.reuse_cb.setChecked(False)
    captured = _capture_commands(w)

    w.on_sigfix()

    kind, cmd = captured[0]
    assert kind == "sigfix"
    assert "--max-functions" not in cmd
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
    w.llm_workers_spin.setValue(5)
    w.verify_cb.setChecked(True)
    captured = _capture_commands(w)

    w.on_typefix()

    kind, cmd = captured[0]
    assert kind == "typefix"
    assert "--max-functions" not in cmd
    assert cmd[cmd.index("--llm-workers") + 1] == "5"
    assert cmd[cmd.index("--build-dir") + 1] == str(build)
    assert "--verify" in cmd
    w.close()


def test_repair_all_command_passes_pipeline_options(tmp_path):
    binary, work, build = _fake_inputs(tmp_path)
    w = _new_window()
    w.binary_paths = [binary]
    w.work_dir = str(work)
    w.llm_workers_spin.setValue(5)
    w.decomp_workers_spin.setValue(3)
    w.proposer_box.setCurrentText("llm")
    w.map_path = str(tmp_path / "test.map")
    captured = _capture_commands(w)

    w.on_repair_all()

    kind, cmd = captured[0]
    assert kind == "repair_all"
    assert "--max-signatures" not in cmd
    assert "--max-types" not in cmd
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


def test_advanced_settings_are_passed_to_commands(tmp_path, monkeypatch):
    binary, work, build = _fake_inputs(tmp_path)
    w = _new_window()
    w.binary_paths = [binary]
    w.work_dir = str(work)
    w.ghidra_dir = tmp_path
    w.settings.update({
        "decomp_timeout": 30,
        "decomp_lang": "x86:LE:64:default",
        "decomp_meta": True,
        "decomp_extra": "--verbose",
        "pipe_sigs": "sigs.json",
        "pipe_sig_dump": "foo bar",
        "argcount_min_ratio": 0.75,
        "argcount_min_votes": 3,
        "static_rules_file": "rules.json",
        "static_max_iter": 4,
        "jt_max_cases": 9,
        "jt_min_cases": 2,
        "jt_timeout": 7,
        "jt_dry_run": True,
        "sig_functions": "foo bar",
        "sig_no_sort": True,
        "type_no_analyze": True,
        "project_dir": str(tmp_path),
        "project_name": "proj",
        "llm_model": "model-a",
        "llm_slow_model": "model-b",
        "llm_base_url": "https://example.invalid",
    })
    captured = _capture_commands(w)

    w.on_decompile()
    kind, cmd = captured[-1]
    assert cmd[cmd.index("--timeout") + 1] == "30"
    assert cmd[cmd.index("--lang") + 1] == "x86:LE:64:default"
    assert "--meta" in cmd
    assert "--verbose" in cmd

    w.on_repair_all()
    kind, cmd = captured[-1]
    assert cmd[cmd.index("--sigs") + 1] == "sigs.json"
    assert cmd[cmd.index("--sig-dump") + 1:cmd.index("--sig-dump") + 3] == [
        "foo", "bar"]
    assert "--argcount-min-ratio" not in cmd
    assert "--argcount-min-votes" not in cmd
    assert cmd[cmd.index("--static-rules-file") + 1] == "rules.json"
    assert cmd[cmd.index("--static-max-iter") + 1] == "4"
    assert cmd[cmd.index("--project-dir") + 1] == str(tmp_path)
    assert cmd[cmd.index("--project-name") + 1] == "proj"
    assert cmd[cmd.index("--functions") + 1:cmd.index("--functions") + 3] == [
        "foo", "bar"]
    assert cmd[cmd.index("--model") + 1] == "model-a"
    assert cmd[cmd.index("--slow-model") + 1] == "model-b"
    assert cmd[cmd.index("--base-url") + 1] == "https://example.invalid"
    assert "--jt-max-cases" not in cmd
    assert cmd[cmd.index("--jt-timeout") + 1] == "7"
    assert "--jt-dry-run" in cmd

    w.on_jumptables()
    kind, cmd = captured[-1]
    assert "--max-cases" not in cmd
    assert cmd[cmd.index("--min-cases") + 1] == "2"
    assert cmd[cmd.index("--timeout") + 1] == "7"
    assert cmd[cmd.index("--project-dir") + 1] == str(tmp_path)
    assert "--dry-run" in cmd

    w.on_sigfix()
    kind, cmd = captured[-1]
    assert cmd[cmd.index("--functions") + 1:cmd.index("--functions") + 3] == [
        "foo", "bar"]
    assert "--no-sort" in cmd

    w.on_typefix()
    kind, cmd = captured[-1]
    assert "--no-analyze" in cmd
    w.close()


def test_custom_output_dir_maps_to_minus_o(tmp_path):
    binary, work, _ = _fake_inputs(tmp_path)
    w = _new_window()
    w.settings["decomp_output_dir"] = str(tmp_path / "custom_out")
    w.add_paths([binary])
    w.ghidra_dir = tmp_path
    captured = _capture_commands(w)

    w.on_decompile()

    kind, cmd = captured[0]
    assert cmd[cmd.index("-o") + 1] == str((tmp_path / "custom_out").resolve())
    w.close()


def test_manual_signature_command(tmp_path):
    binary, work, _ = _fake_inputs(tmp_path)
    w = _new_window()
    w.binary_paths = [binary]
    w.work_dir = str(work)
    w.ghidra_dir = tmp_path
    w.settings["pipe_sigs"] = "sigs.json"
    w.settings["pipe_sig_dump"] = "foo bar"
    w.settings["sig_no_analyze"] = True
    captured = _capture_commands(w)

    w.on_manual_sig()

    kind, cmd = captured[0]
    assert kind == "manual_sig"
    assert cmd[1].endswith("fix_signatures.py")
    assert cmd[cmd.index("--signatures") + 1] == "sigs.json"
    assert cmd[cmd.index("-o") + 1] == str(work / "fake_decomp")
    assert cmd[cmd.index("--dump") + 1:cmd.index("--dump") + 3] == [
        "foo", "bar"]
    assert "--no-analyze" in cmd
    assert "--ghidra-dir" in cmd
    w.close()


def test_helper_subcommands_match_cli(tmp_path):
    binary, work, build = _fake_inputs(tmp_path)
    w = _new_window()
    w.binary_paths = [binary]
    w.work_dir = str(work)
    captured = _capture_commands(w)

    cases = {
        "types": ["types", "-o", str(build / "ghidra_types.h")],
        "prototypes": ["prototypes", str(work / "fake_decomp"),
                       "-o", str(build / "function_prototypes.h")],
        "extract": ["extract", str(binary), str(work / "fake_decomp"),
                    "-o", str(build / "data_defs.c")],
        "globals": ["globals", str(binary), str(work / "fake_decomp"),
                    "-o", str(build / "globals.h")],
    }
    for sub, expected in cases.items():
        w.on_helper(sub)
        kind, cmd = captured[-1]
        assert kind == "helper_" + sub
        assert cmd[1].endswith("decompile_helper.py")
        assert cmd[2:] == expected
    w.close()


def test_tree_preview_skips_binary_and_bounds_large_text(tmp_path):
    from types import SimpleNamespace

    w = _new_window()
    try:
        w.fs_model = SimpleNamespace(filePath=str)
        w.proxy_model = SimpleNamespace(mapToSource=lambda index: index)
        source = tmp_path / "large.c"
        source.write_bytes(b"// line\n" * 65536 + b"hidden tail")
        w.on_tree_clicked(source)
        assert w.code_label.text() == str(source)
        assert "已截断" in w.code_view.toPlainText()
        assert "hidden tail" not in w.code_view.toPlainText()
        binary = tmp_path / "program"
        binary.write_bytes(b"ELF\x00payload")
        w.on_tree_clicked(binary)
        assert "二进制文件" in w.code_view.toPlainText()
    finally:
        w.close()


def test_strict_link_gate_is_opt_in(tmp_path, monkeypatch):
    monkeypatch.setattr(gui, "SETTINGS_PATH", tmp_path / "settings.json")
    binary, work, _ = _fake_inputs(tmp_path)
    w = _new_window()
    dialog = gui.AdvancedDialog(w.settings, w)
    try:
        w.binary_paths = [binary]
        w.work_dir = str(work)
        captured = _capture_commands(w)
        assert dialog.values()["pipe_run_link_stage"] is False
        w.on_repair_all()
        assert "--run-link-stage" not in captured[-1][1]
        dialog._widgets["pipe_run_link_stage"][1].setChecked(True)
        gui.save_gui_settings(dialog.values())
        w.settings = gui.load_gui_settings()
        w.on_repair_all()
        assert captured[-1][1].count("--run-link-stage") == 1
    finally:
        dialog.close()
        w.close()


def test_advanced_dialog_values(tmp_path, monkeypatch):
    _app()
    monkeypatch.setattr(gui, "save_gui_settings", lambda settings: None)
    dlg = gui.AdvancedDialog({
        "decomp_timeout": 12,
        "argcount_min_ratio": 0.75,
        "pipe_skip_types": True,
        "jt_dry_run": True,
    })
    values = dlg.values()
    assert values["decomp_timeout"] == 12
    assert values["argcount_min_ratio"] == 0.75
    assert values["pipe_skip_types"] is True
    assert values["jt_dry_run"] is True
    dlg.close()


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
