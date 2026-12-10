#!/usr/bin/env python3
"""decompile_gui.py - 拖拽式反编译 GUI（PySide6）

拖入二进制文件即可反编译，输出目录以文件树排列、点击即可查看代码。
支持：并行反编译 → 复用已分析项目 → 生成可编译工程 →
一键修复（签名 → 重建 → 类型 → 静态 → 编译），以及高级修复菜单。

界面：四个可拉伸、可隐藏的界块（输入 / 文件树 / 代码 / 日志），
支持暗色/亮色主题与自定义背景色。

用法：
    python decompile_gui.py
"""

import json
import logging
import os
import shlex
import signal
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from PySide6.QtCore import Qt, QThread, Signal, QObject, QDir, QUrl, QSortFilterProxyModel
from PySide6.QtGui import (
    QDragEnterEvent, QDropEvent, QSyntaxHighlighter, QTextCharFormat,
    QColor, QFont, QFontDatabase, QAction, QDesktopServices,
)
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QTreeView, QPlainTextEdit, QLabel, QPushButton, QComboBox, QFileDialog,
    QMessageBox, QFileSystemModel, QDockWidget, QColorDialog, QDialog,
    QListWidget, QListWidgetItem, QAbstractItemView, QToolButton, QSpinBox,
    QCheckBox, QMenu, QTabWidget, QFormLayout, QLineEdit, QDialogButtonBox,
)

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from decompile_binary import detect_binary_type, find_ghidra_install


# --------------------------------------------------------------------------- #
# C 语法高亮
# --------------------------------------------------------------------------- #
C_KEYWORDS = {
    "auto", "break", "case", "char", "const", "continue", "default", "do",
    "double", "else", "enum", "extern", "float", "for", "goto", "if", "inline",
    "int", "long", "register", "restrict", "return", "short", "signed",
    "sizeof", "static", "struct", "switch", "typedef", "union", "unsigned",
    "void", "volatile", "while",
}
C_TYPES = {
    "undefined", "undefined1", "undefined2", "undefined3", "undefined4",
    "undefined5", "undefined6", "undefined7", "undefined8", "byte", "word",
    "uint", "ulong", "ulonglong", "qword", "dword", "ushort", "sbyte",
    "size_t", "ssize_t", "code", "bool", "FILE",
}

SETTINGS_PATH = SCRIPT_DIR.parent / "ignore" / "local" / "gui_settings.json"

DEFAULT_SETTINGS = {
    "ghidra_dir": "",
    "project_dir": "",
    "project_name": "",
    "ghidra_sig_projects": "",
    "llm_model": "",
    "llm_slow_model": "",
    "llm_base_url": "",
    "llm_api_key": "",
    "decomp_output_dir": "",
    "decomp_timeout": 0,
    "decomp_max_memory": "",
    "decomp_lang": "",
    "decomp_compiler": "",
    "decomp_functions": "",
    "decomp_output_file": "",
    "decomp_resume": "",
    "decomp_config": "",
    "decomp_log_file": "",
    "decomp_extra": "",
    "decomp_no_analyze": False,
    "decomp_overwrite": False,
    "decomp_recursive": False,
    "decomp_follow_symlinks": False,
    "decomp_skip_non_binary": False,
    "decomp_meta": False,
    "decomp_list_functions": False,
    "decomp_dry_run": False,
    "decomp_single_file": False,
    "decomp_mirror": False,
    "sig_functions": "",
    "sig_extra": "",
    "sig_no_sort": False,
    "sig_no_analyze": False,
    "sig_verify": True,
    "sig_wave_size": 40,
    "sig_batch_size": 4,
    "type_no_analyze": False,
    "type_wave_size": 40,
    "type_batch_size": 4,
    "type_extra": "",
    "static_rules_file": "",
    "static_patches": "",
    "static_make_cmd": "",
    "static_max_iter": 10,
    "abi_wave_size": 40,
    "request_budget": 0,
    "repair_state_file": "",
    "cost_saving": False,
    "static_extra": "",
    "argcount_min_votes": 1,
    "argcount_min_ratio": 0.0,
    "prototype_fix": True,
    "rule_dry_run": False,
    "undeclared_log": "",
    "jt_max_functions": 0,
    "jt_max_cases": 0,
    "jt_min_cases": 0,
    "jt_timeout": 0,
    "jt_report": "",
    "jt_dry_run": False,
    "jt_extra": "",
    "pipe_sigs": "",
    "pipe_sig_dump": "",
    "pipe_skip_signatures": False,
    "pipe_skip_types": False,
    "pipe_skip_rules": False,
    "pipe_skip_static": False,
    "pipe_skip_jumptables": False,
    "pipe_no_prescreen": False,
    "pipe_no_verify_types": False,
    "pipe_extra": "",
}


def load_gui_settings():
    data = dict(DEFAULT_SETTINGS)
    try:
        raw = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return data
    if isinstance(raw, dict):
        for key in data:
            if key in raw:
                data[key] = raw[key]
    return data


def save_gui_settings(settings):
    SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
    SETTINGS_PATH.write_text(
        json.dumps(settings, ensure_ascii=False, indent=2), encoding="utf-8"
    )


class AdvancedDialog(QDialog):
    """把所有 CLI 选项集中到 GUI，避免一键修复只能跑默认配方。"""

    def __init__(self, settings, parent=None):
        super().__init__(parent)
        self.setWindowTitle("高级设置")
        self.resize(820, 680)
        self.settings = dict(DEFAULT_SETTINGS)
        self.settings.update(settings or {})
        self._widgets = {}

        tabs = QTabWidget()
        tabs.addTab(self._tab_common(), "通用")
        tabs.addTab(self._tab_decompile(), "反编译")
        tabs.addTab(self._tab_signature(), "签名修复")
        tabs.addTab(self._tab_type(), "类型修复")
        tabs.addTab(self._tab_static(), "静态修复")
        tabs.addTab(self._tab_rules(), "规则 / 一键修复")
        tabs.addTab(self._tab_jumptables(), "跳转表")
        buttons = QDialogButtonBox(
            QDialogButtonBox.Ok | QDialogButtonBox.Cancel
        )
        buttons.button(QDialogButtonBox.Ok).setText("保存")
        buttons.button(QDialogButtonBox.Cancel).setText("取消")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)

        layout = QVBoxLayout(self)
        layout.addWidget(tabs)
        layout.addWidget(buttons)

    def _page(self):
        page = QWidget()
        form = QFormLayout(page)
        return page, form

    def _line(self, form, key, label, placeholder="", password=False):
        w = QLineEdit(str(self.settings.get(key, "")))
        w.setPlaceholderText(placeholder)
        if password:
            w.setEchoMode(QLineEdit.Password)
        form.addRow(label, w)
        self._widgets[key] = ("line", w)
        return w

    def _spin(self, form, key, label, minimum=0, maximum=1000000):
        w = QSpinBox()
        w.setRange(minimum, maximum)
        w.setValue(int(self.settings.get(key, minimum) or 0))
        form.addRow(label, w)
        self._widgets[key] = ("spin", w)
        return w

    def _dspin(self, form, key, label, minimum=0.0, maximum=1.0):
        from PySide6.QtWidgets import QDoubleSpinBox
        w = QDoubleSpinBox()
        w.setRange(minimum, maximum)
        w.setDecimals(2)
        w.setSingleStep(0.05)
        w.setValue(float(self.settings.get(key, minimum) or 0.0))
        form.addRow(label, w)
        self._widgets[key] = ("dspin", w)
        return w

    def _check(self, form, key, label):
        w = QCheckBox(label)
        w.setChecked(bool(self.settings.get(key, False)))
        form.addRow(w)
        self._widgets[key] = ("check", w)
        return w

    def _text(self, form, key, label, placeholder=""):
        w = QPlainTextEdit(str(self.settings.get(key, "")))
        w.setPlaceholderText(placeholder)
        w.setMaximumHeight(72)
        form.addRow(label, w)
        self._widgets[key] = ("text", w)
        return w

    def _tab_common(self):
        page, form = self._page()
        self._line(form, "ghidra_dir", "Ghidra 目录",
                   "留空自动探测；或设置 GHIDRA_INSTALL_DIR")
        self._line(form, "project_dir", "Ghidra 项目目录",
                   "留空使用脚本默认目录")
        self._line(form, "project_name", "Ghidra 项目名",
                   "留空由二进制名派生")
        self._line(form, "ghidra_sig_projects", "GHIDRA_SIG_PROJECTS",
                   "填写 decompile_binary.py 中已注册的项目名；传给所有修复子进程")
        self._line(form, "llm_model", "LLM 模型", "例如 deepseek-chat")
        self._line(form, "llm_slow_model", "LLM 慢模型",
                   "例如 deepseek-v4-pro；失败函数重试时使用")
        self._line(form, "llm_base_url", "LLM Base URL",
                   "留空使用脚本默认/环境变量")
        self._line(form, "llm_api_key", "LLM API Key",
                   "写入 LLM_API_KEY 环境变量，不打印到日志", password=True)
        return page

    def _tab_decompile(self):
        page, form = self._page()
        self._line(form, "decomp_output_dir", "输出根目录（-o）",
                   "留空使用二进制旁的 <stem>_work；填写后直接作为 -o")
        self._spin(form, "decomp_timeout", "单文件超时（秒，0=不限）")
        self._line(form, "decomp_max_memory", "JVM 最大内存", "例如 4G")
        self._line(form, "decomp_lang", "Ghidra Language ID",
                   "例如 x86:LE:64:default")
        self._line(form, "decomp_compiler", "Ghidra CompilerSpec", "例如 gcc")
        self._line(form, "decomp_functions", "只反编译函数",
                   "空格分隔的地址/函数名")
        self._line(form, "decomp_output_file", "单文件输出路径",
                   "配合 --single-file 使用")
        self._line(form, "decomp_resume", "断点状态文件")
        self._line(form, "decomp_config", "配置文件（JSON/YAML）")
        self._line(form, "decomp_log_file", "日志文件")
        self._check(form, "decomp_no_analyze", "跳过 Ghidra 自动分析")
        self._check(form, "decomp_overwrite", "覆盖已有输出")
        self._check(form, "decomp_recursive", "递归扫描目录")
        self._check(form, "decomp_follow_symlinks", "跟随符号链接")
        self._check(form, "decomp_skip_non_binary", "跳过非二进制扩展名")
        self._check(form, "decomp_meta", "导出 metadata JSON")
        self._check(form, "decomp_list_functions", "只列出函数")
        self._check(form, "decomp_dry_run", "dry-run（只列文件）")
        self._check(form, "decomp_single_file", "所有函数写入单文件")
        self._check(form, "decomp_mirror", "镜像输入目录结构")
        self._text(form, "decomp_extra", "额外参数",
                   "直接追加到 decompile_binary.py，例如 --parallel -1 -v")
        return page

    def _tab_signature(self):
        page, form = self._page()
        self._line(form, "sig_functions", "只修复这些函数",
                   "空格分隔；留空处理全部候选函数")
        self._check(form, "sig_no_sort", "不按调用频率排序")
        self._check(form, "sig_no_analyze", "跳过 Ghidra 自动分析")
        self._check(form, "sig_verify", "修复后编译验证")
        self._spin(form, "sig_wave_size", "签名波次候选数", 1, 100000)
        self._spin(form, "sig_batch_size", "签名每请求函数数", 1, 64)
        self._text(form, "sig_extra", "额外参数",
                   "例如 --model deepseek-chat --slow-model ...")
        return page

    def _tab_type(self):
        page, form = self._page()
        self._check(form, "type_no_analyze", "跳过 Ghidra 自动分析")
        self._spin(form, "type_wave_size", "类型波次文件数", 1, 100000)
        self._spin(form, "type_batch_size", "类型每请求文件数", 1, 64)
        self._text(form, "type_extra", "额外参数",
                   "例如 --model deepseek-chat")
        return page

    def _tab_static(self):
        page, form = self._page()
        self._line(form, "static_rules_file", "自定义规则 JSON")
        self._line(form, "static_patches", "补丁状态文件",
                   "默认 <build>/patches.json")
        self._line(form, "static_make_cmd", "自定义 make 命令",
                   "例如 make -C build -k -j4")
        self._spin(form, "static_max_iter", "最大迭代次数", 1, 100000)
        self._spin(form, "abi_wave_size", "ABI 波次根因组数", 1, 100000)
        self._spin(form, "request_budget", "LLM 请求软预算（0=不限）", 0, 100000)
        self._line(form, "repair_state_file", "波次状态文件",
                   "留空使用 <build>/.repair_wave/state.json")
        self._text(form, "static_extra", "额外参数",
                   "例如 --model deepseek-v4-pro --patches ...")
        return page

    def _tab_rules(self):
        page, form = self._page()
        form.addRow(QLabel("<b>规则链</b>"))
        self._check(form, "prototype_fix", "修复非法原型（如 int struct X）")
        self._line(form, "undeclared_log", "未声明符号日志",
                   "留空自动查找 build 日志")
        self._check(form, "rule_dry_run", "规则链 dry-run（只报告不修改）")

        form.addRow(QLabel("<b>一键修复</b>"))
        self._check(form, "cost_saving", "省钱模式（规则优先、波次扩展、软预算）")
        self._line(form, "pipe_sigs", "手工签名 JSON", "sigs.json")
        self._line(form, "pipe_sig_dump", "手工签名后 dump 函数",
                   "空格分隔；留空不 dump")
        self._check(form, "pipe_skip_signatures", "跳过 LLM 签名")
        self._check(form, "pipe_skip_types", "跳过 LLM 类型")
        self._check(form, "pipe_skip_rules", "跳过规则链")
        self._check(form, "pipe_skip_static", "跳过静态修复")
        self._check(form, "pipe_skip_jumptables", "跳过跳转表重建")
        self._check(form, "pipe_no_prescreen", "强制关闭签名预筛")
        self._check(form, "pipe_no_verify_types", "强制关闭类型编译验证")
        self._text(form, "pipe_extra", "额外参数",
                   "例如 --sigs ... --no-prototype-fix")
        return page

    def _tab_jumptables(self):
        page, form = self._page()
        self._spin(form, "jt_min_cases", "最小 case 数（0=默认）")
        self._spin(form, "jt_timeout", "单函数超时（秒，0=默认）")
        self._line(form, "jt_report", "报告 JSON 路径", "留空自动临时文件")
        self._check(form, "jt_dry_run", "dry-run（不写回）")
        self._text(form, "jt_extra", "额外参数",
                   "例如 --min-cases 2 --timeout 180 -v")
        return page

    def values(self):
        out = dict(self.settings)
        for key, (kind, w) in self._widgets.items():
            if kind in ("line", "text"):
                out[key] = (
                    w.text().strip() if kind == "line"
                    else w.toPlainText().strip()
                )
            elif kind == "spin":
                out[key] = w.value()
            elif kind == "dspin":
                out[key] = w.value()
            elif kind == "check":
                out[key] = w.isChecked()
        return out


class CHighlighter(QSyntaxHighlighter):
    def __init__(self, doc):
        super().__init__(doc)
        import re
        self._re = re
        mono = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)

        def fmt(color, bold=False, italic=False):
            f = QTextCharFormat()
            f.setForeground(QColor(color))
            f.setFontFamilies([mono.family()])
            if bold:
                f.setFontWeight(QFont.Bold)
            if italic:
                f.setFontItalic(True)
            return f

        self._fmt = {
            "keyword": fmt("#c586c0", bold=True),
            "type": fmt("#4ec9b0"),
            "string": fmt("#ce9178"),
            "comment": fmt("#6a9955", italic=True),
            "number": fmt("#b5cea8"),
            "preproc": fmt("#9b9b9b", bold=True),
        }

    def highlightBlock(self, text):
        re = self._re
        for m in re.finditer(r"//[^\n]*|/\*.*?\*/", text, re.DOTALL):
            self.setFormat(m.start(), m.end() - m.start(), self._fmt["comment"])
        for m in re.finditer(r'"(\\.|[^"\\])*"|\'(\\.|[^\'\\])*\'', text):
            self.setFormat(m.start(), m.end() - m.start(), self._fmt["string"])
        for m in re.finditer(r"^\s*#\s*\w+", text):
            self.setFormat(m.start(), m.end() - m.start(), self._fmt["preproc"])
        for m in re.finditer(r"\b(0[xX][0-9a-fA-F]+|\d+[uUlL]*)\b", text):
            self.setFormat(m.start(), m.end() - m.start(), self._fmt["number"])
        for m in re.finditer(r"\b[A-Za-z_]\w*\b", text):
            w = m.group(0)
            if w in C_KEYWORDS:
                self.setFormat(m.start(), m.end() - m.start(), self._fmt["keyword"])
            elif w in C_TYPES:
                self.setFormat(m.start(), m.end() - m.start(), self._fmt["type"])


# --------------------------------------------------------------------------- #
# 后台任务线程
# --------------------------------------------------------------------------- #
class TaskThread(QThread):
    log = Signal(str)
    done = Signal(str, bool, str)

    def __init__(self, kind, cmd, parent=None, env=None):
        super().__init__(parent)
        self.kind = kind
        self.cmd = cmd
        self.env = env
        self._proc = None
        self._buf = []
        self._cancel_requested = threading.Event()

    def cancel(self):
        self._cancel_requested.set()
        if self._proc is not None and self._proc.poll() is None:
            try:
                if os.name != "nt":
                    # The dynamic controller handles TERM and cleans its child groups.
                    if self.kind == "dynamic":
                        self._proc.terminate()
                    else:
                        os.killpg(self._proc.pid, signal.SIGTERM)
                    return
                # 杀整个进程树（python -> wsl -> make -> gcc）
                subprocess.run(
                    ["taskkill", "/pid", str(self._proc.pid), "/T", "/F"],
                    capture_output=True,
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
                )
            except Exception:
                try:
                    self._proc.terminate()
                except Exception:
                    pass

    def run(self):
        self.log.emit("$ " + " ".join(self.cmd))
        if self._cancel_requested.is_set():
            self.done.emit(self.kind, False, "启动前已取消")
            return
        try:
            proc = subprocess.Popen(
                self.cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                cwd=str(SCRIPT_DIR),
                env=self.env,
                start_new_session=os.name != "nt",
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
            )
        except Exception as e:
            self.done.emit(self.kind, False, "启动失败: %s" % e)
            return
        self._proc = proc
        if self._cancel_requested.is_set():
            self.cancel()
        import time
        self._buf = []
        last_flush = time.time()
        try:
            for line in proc.stdout:
                self._buf.append(line.rstrip("\n"))
                now = time.time()
                if len(self._buf) >= 50 or (self._buf and now - last_flush >= 0.2):
                    self.log.emit("\n".join(self._buf))
                    self._buf = []
                    last_flush = now
        except Exception:
            pass
        if self._buf:
            self.log.emit("\n".join(self._buf))
            self._buf = []
        proc.wait()
        ok = proc.returncode == 0
        self.done.emit(self.kind, ok, "exit code %d" % proc.returncode)


# --------------------------------------------------------------------------- #
# 文件树过滤：隐藏编译中间产物（.o 等）
# --------------------------------------------------------------------------- #
class HideObjProxyModel(QSortFilterProxyModel):
    def filterAcceptsRow(self, row, parent):
        idx = self.sourceModel().index(row, 0, parent)
        p = self.sourceModel().filePath(idx)
        if p.lower().endswith(".o"):
            return False
        return True


# --------------------------------------------------------------------------- #
# 目录二进制选择弹窗
# --------------------------------------------------------------------------- #
class BinaryPickDialog(QDialog):
    def __init__(self, binaries, parent=None):
        super().__init__(parent)
        self.setWindowTitle("选择要反编译的二进制")
        self.resize(620, 420)
        self.selected = []

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("目录中识别到 %d 个二进制文件：" % len(binaries)))
        self.list = QListWidget()
        self.list.setSelectionMode(QAbstractItemView.ExtendedSelection)
        for b in binaries:
            t = detect_binary_type(b) or "?"
            item = QListWidgetItem("%s  (%s)" % (b.name, t))
            item.setData(Qt.UserRole, str(b))
            self.list.addItem(item)
        layout.addWidget(self.list)

        btn_row = QHBoxLayout()
        btn_all = QPushButton("全部")
        btn_ok = QPushButton("反编译选中")
        btn_cancel = QPushButton("取消")
        btn_all.clicked.connect(self._pick_all)
        btn_ok.clicked.connect(self._pick_selected)
        btn_cancel.clicked.connect(self.reject)
        btn_row.addWidget(btn_all)
        btn_row.addWidget(btn_ok)
        btn_row.addWidget(btn_cancel)
        layout.addLayout(btn_row)

    def _pick_all(self):
        self.list.selectAll()
        self._pick_selected()

    def _pick_selected(self):
        self.selected = [
            self.list.item(i).data(Qt.UserRole)
            for i in range(self.list.count())
            if self.list.item(i).isSelected()
        ]
        self.accept()


# --------------------------------------------------------------------------- #
# 文件列表条目（带移除按钮）
# --------------------------------------------------------------------------- #
class FileItemWidget(QWidget):
    def __init__(self, path, on_remove, parent=None):
        super().__init__(parent)
        p = Path(path)
        t = detect_binary_type(p) or "?"
        self.path = str(p)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(8, 3, 8, 3)
        layout.setSpacing(8)
        label = QLabel("%s  (%s)" % (p.name, t))
        label.setToolTip(str(p))
        layout.addWidget(label)
        layout.addStretch(1)
        btn = QToolButton()
        btn.setText("✕")
        btn.setAutoRaise(True)
        btn.setToolTip("移除该文件")
        btn.clicked.connect(lambda: on_remove(self))
        layout.addWidget(btn)


# --------------------------------------------------------------------------- #
# 主窗口
# --------------------------------------------------------------------------- #
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("反编译器 · 拖入二进制即可")
        self.resize(1360, 860)
        self.setAcceptDrops(True)

        self.binary_paths = []
        self.map_path = None
        self.work_dir = None
        self.worker = None
        self._close_pending = False
        self._dark = True
        self._bg_color = QColor("#1e1e1e")
        self.settings = load_gui_settings()
        self.ghidra_dir = (
            self.settings.get("ghidra_dir") or find_ghidra_install()
        )

        self._create_central()
        self._create_docks()
        if self.ghidra_dir:
            self.append_log("Ghidra: %s" % self.ghidra_dir)
        else:
            self.append_log("未找到 Ghidra。请设置 GHIDRA_INSTALL_DIR 或放到 C:/ghidra/ghidra*")
        self._create_menus()
        self._load_test_sets()
        self._apply_theme()

    # ---------------- 中央占位 ----------------
    def _create_central(self):
        self.central = QWidget()
        self.setCentralWidget(self.central)

    # ---------------- 四个界块 ----------------
    def _create_docks(self):
        # 1. 输入块（顶）
        self.input_dock = QDockWidget("输入", self)
        input_widget = QWidget()
        iv = QVBoxLayout(input_widget)
        iv.setContentsMargins(8, 8, 8, 8)

        self.drop_label = QLabel("把二进制文件拖到这里")
        self.drop_label.setAlignment(Qt.AlignCenter)
        self.drop_label.setMinimumHeight(64)
        self.drop_label.setStyleSheet(
            "QLabel { border: 2px dashed #666; border-radius: 8px; "
            "color: #888; font-size: 14px; }"
        )
        iv.addWidget(self.drop_label)

        self.file_list = QListWidget()
        self.file_list.setMaximumHeight(140)
        self.file_list.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        iv.addWidget(self.file_list)

        info_row = QHBoxLayout()
        self.binary_label = QLabel("未选择文件")
        self.binary_label.setStyleSheet("font-weight: bold;")
        info_row.addWidget(self.binary_label)
        info_row.addStretch(1)
        self.map_label = QLabel("map: 未指定")
        self.map_label.setStyleSheet("color: #888;")
        info_row.addWidget(self.map_label)
        iv.addLayout(info_row)

        btn_row = QHBoxLayout()
        self.btn_open = QPushButton("选择文件")
        self.btn_dir = QPushButton("选择目录")
        self.btn_map = QPushButton("选择 map")
        self.btn_decompile = QPushButton("反编译")
        self.btn_build = QPushButton("生成可编译工程")
        self.btn_repair_all = QPushButton("一键修复")
        self.btn_repair_all.setToolTip(
            "跳转表 -> 生成工程 -> 冲突 -> 手工签名(可选) -> LLM 签名 -> 重建 "
            "-> 冲突/未声明/参数数/位运算 -> LLM 类型 -> 静态修复 -> 编译"
        )
        self.btn_advanced = QToolButton()
        self.btn_advanced.setText("高级修复")
        self.btn_advanced.setPopupMode(QToolButton.InstantPopup)
        self.advanced_menu = QMenu(self)
        self.act_jt = self.advanced_menu.addAction("跳转表重建")
        self.act_repair = self.advanced_menu.addAction("静态修复")
        self.act_sigfix = self.advanced_menu.addAction("签名修复")
        self.act_typefix = self.advanced_menu.addAction("类型修复")
        self.act_manual_sig = self.advanced_menu.addAction("手工签名回灌")
        self.act_rules = self.advanced_menu.addAction("规则修复链")
        self.advanced_menu.addSeparator()
        helper_menu = self.advanced_menu.addMenu("生成辅助文件")
        self.act_helper_types = helper_menu.addAction("ghidra_types.h")
        self.act_helper_proto = helper_menu.addAction("function_prototypes.h")
        self.act_helper_data = helper_menu.addAction("data_defs.c")
        self.act_helper_globals = helper_menu.addAction("globals.h")
        self.btn_advanced.setMenu(self.advanced_menu)
        self.btn_dynamic = QPushButton("动态修复（配置文件）")
        self.btn_dynamic_report = QPushButton("打开动态报告")
        self.btn_dynamic_report.setEnabled(False)
        self._dynamic_report = None
        self._dynamic_result_file = None
        self.btn_cancel = QPushButton("取消")
        self.btn_open_dir = QPushButton("打开输出目录")
        self.btn_clear = QPushButton("清除")
        self.proposer_box = QComboBox()
        self.proposer_box.addItems(["fallback", "llm"])
        self.proposer_box.setToolTip("静态修复的补丁生成器")
        self.file_workers_spin = QSpinBox()
        self.file_workers_spin.setRange(0, 32)
        self.file_workers_spin.setValue(0)
        self.file_workers_spin.setToolTip(
            "多文件批量反编译时的文件级并行数；0=顺序"
        )
        self.decomp_workers_spin = QSpinBox()
        self.decomp_workers_spin.setRange(0, 32)
        self.decomp_workers_spin.setValue(0)
        self.decomp_workers_spin.setSpecialValueText("自动")
        self.decomp_workers_spin.setToolTip(
            "单二进制内函数级并行反编译线程数；0=自动（最多 4），1=顺序"
        )
        self.llm_workers_spin = QSpinBox()
        self.llm_workers_spin.setRange(1, 16)
        self.llm_workers_spin.setValue(4)
        self.llm_workers_spin.setToolTip("LLM 修复的并发请求数")
        self.reuse_cb = QCheckBox("复用已分析")
        self.reuse_cb.setChecked(True)
        self.reuse_cb.setToolTip("复用同 MD5 的已分析 Ghidra 项目，跳过重复分析")
        self.prescreen_cb = QCheckBox("签名预筛")
        self.prescreen_cb.setChecked(True)
        self.prescreen_cb.setToolTip("只对编译报签名/ABI 相关错误的函数做签名修复")
        self.verify_cb = QCheckBox("类型修复编译验证")
        self.verify_cb.setChecked(True)
        self.verify_cb.setToolTip("类型修复后用 make -k 验证，错误增加则回退")

        self.btn_decompile.setEnabled(False)
        self.btn_build.setEnabled(False)
        self.btn_repair_all.setEnabled(False)
        self.btn_advanced.setEnabled(False)
        self.act_jt.setEnabled(False)
        self.act_repair.setEnabled(False)
        self.act_sigfix.setEnabled(False)
        self.act_typefix.setEnabled(False)
        self.act_manual_sig.setEnabled(False)
        self.act_rules.setEnabled(False)
        self.act_helper_types.setEnabled(False)
        self.act_helper_proto.setEnabled(False)
        self.act_helper_data.setEnabled(False)
        self.act_helper_globals.setEnabled(False)
        self.btn_cancel.setEnabled(False)

        for b in (self.btn_open, self.btn_dir, self.btn_map, self.btn_decompile,
                  self.btn_build, self.btn_repair_all, self.btn_advanced,
                  self.btn_cancel, self.btn_open_dir, self.btn_clear):
            btn_row.addWidget(b)
        btn_row.addWidget(QLabel(" proposer:"))
        btn_row.addWidget(self.proposer_box)
        btn_row.addStretch(1)
        iv.addLayout(btn_row)

        opt_row = QHBoxLayout()
        opt_row.addWidget(QLabel("文件并行:"))
        opt_row.addWidget(self.file_workers_spin)
        opt_row.addWidget(QLabel("函数并行:"))
        opt_row.addWidget(self.decomp_workers_spin)
        opt_row.addWidget(QLabel("LLM 并行:"))
        opt_row.addWidget(self.llm_workers_spin)
        opt_row.addWidget(self.reuse_cb)
        opt_row.addWidget(self.prescreen_cb)
        opt_row.addWidget(self.verify_cb)
        opt_row.addStretch(1)
        iv.addLayout(opt_row)

        testset_row = QHBoxLayout()
        self.testset_box = QComboBox()
        self.testset_box.setMinimumWidth(320)
        self.btn_load_testset = QPushButton("加载测试集")
        self.btn_load_testset.setToolTip(
            "从 ignore/local/gui_test_sets.json 加载本地大型测试语料"
        )
        self.btn_settings = QPushButton("高级设置")
        self.btn_settings.setToolTip(
            "映射 CLI 全部能力：项目签名表、sigs.json、阈值、模型、"
            "额外参数、跳转表/静态修复参数"
        )
        testset_row.addWidget(QLabel("测试集:"))
        testset_row.addWidget(self.testset_box, 1)
        testset_row.addWidget(self.btn_load_testset)
        testset_row.addWidget(self.btn_settings)
        testset_row.addStretch(1)
        iv.addLayout(testset_row)

        runtime_row = QHBoxLayout()
        runtime_row.addWidget(self.btn_dynamic)
        runtime_row.addWidget(self.btn_dynamic_report)
        runtime_row.addWidget(QLabel("选择 YAML 配置；独立测试可选；状态和报告见日志"))
        runtime_row.addStretch(1)
        iv.addLayout(runtime_row)
        self.btn_dynamic.clicked.connect(self.on_dynamic)
        self.btn_dynamic_report.clicked.connect(self.on_dynamic_report)

        self.btn_open.clicked.connect(self.on_open_file)
        self.btn_dir.clicked.connect(self.on_choose_dir)
        self.btn_map.clicked.connect(self.on_open_map)
        self.btn_clear.clicked.connect(self.clear_input)
        self.btn_decompile.clicked.connect(self.on_decompile)
        self.btn_build.clicked.connect(self.on_build)
        self.btn_repair_all.clicked.connect(self.on_repair_all)
        self.act_jt.triggered.connect(self.on_jumptables)
        self.act_repair.triggered.connect(self.on_repair)
        self.act_sigfix.triggered.connect(self.on_sigfix)
        self.act_typefix.triggered.connect(self.on_typefix)
        self.act_manual_sig.triggered.connect(self.on_manual_sig)
        self.act_rules.triggered.connect(self.on_rules)
        self.act_helper_types.triggered.connect(
            lambda: self.on_helper("types"))
        self.act_helper_proto.triggered.connect(
            lambda: self.on_helper("prototypes"))
        self.act_helper_data.triggered.connect(
            lambda: self.on_helper("extract"))
        self.act_helper_globals.triggered.connect(
            lambda: self.on_helper("globals"))
        self.btn_load_testset.clicked.connect(self.on_load_testset)
        self.btn_settings.clicked.connect(self.on_settings)
        self.btn_cancel.clicked.connect(self.on_cancel)
        self.btn_open_dir.clicked.connect(self.on_open_dir)

        self.input_dock.setWidget(input_widget)
        self.addDockWidget(Qt.TopDockWidgetArea, self.input_dock)

        # 2. 文件树块（左）
        self.tree_dock = QDockWidget("文件树", self)
        tree_widget = QWidget()
        tv = QVBoxLayout(tree_widget)
        tv.setContentsMargins(0, 0, 0, 0)
        self.tree = QTreeView()
        self.tree.setAnimated(False)
        self.tree.setIndentation(14)
        tv.addWidget(self.tree)
        self.tree_dock.setWidget(tree_widget)
        self.addDockWidget(Qt.LeftDockWidgetArea, self.tree_dock)

        # 3. 代码块（右）
        self.code_dock = QDockWidget("代码", self)
        code_widget = QWidget()
        cv = QVBoxLayout(code_widget)
        cv.setContentsMargins(0, 0, 0, 0)
        self.code_label = QLabel("（点击左侧文件查看代码）")
        cv.addWidget(self.code_label)
        self.code_view = QPlainTextEdit()
        self.code_view.setReadOnly(True)
        mono = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
        mono.setPointSize(11)
        self.code_view.setFont(mono)
        self.highlighter = CHighlighter(self.code_view.document())
        cv.addWidget(self.code_view)
        self.code_dock.setWidget(code_widget)
        self.addDockWidget(Qt.RightDockWidgetArea, self.code_dock)

        # 4. 日志块（底）
        self.log_dock = QDockWidget("日志", self)
        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumBlockCount(10000)
        self.log_view.setFont(mono)
        self.log_dock.setWidget(self.log_view)
        self.addDockWidget(Qt.BottomDockWidgetArea, self.log_dock)

        # 均允许移动 + 关闭（隐藏）
        for d in (self.input_dock, self.tree_dock, self.code_dock, self.log_dock):
            d.setFeatures(QDockWidget.DockWidgetMovable |
                          QDockWidget.DockWidgetClosable)

        self.fs_model = QFileSystemModel()
        self.fs_model.setReadOnly(True)
        self.proxy_model = HideObjProxyModel()
        self.proxy_model.setSourceModel(self.fs_model)
        self.tree.setModel(self.proxy_model)
        # 初始根设为一个空目录，避免默认显示当前工作目录（含 .o 等杂项）
        self._empty_dir = tempfile.mkdtemp(prefix="decomp_gui_empty_")
        self.tree.setRootIndex(
            self.proxy_model.mapFromSource(self.fs_model.index(self._empty_dir))
        )
        self.tree.clicked.connect(self.on_tree_clicked)

    # ---------------- 菜单 ----------------
    def _create_menus(self):
        mb = self.menuBar()

        view_menu = mb.addMenu("视图")
        view_menu.addAction(self.input_dock.toggleViewAction())
        view_menu.addAction(self.tree_dock.toggleViewAction())
        view_menu.addAction(self.code_dock.toggleViewAction())
        view_menu.addAction(self.log_dock.toggleViewAction())
        view_menu.addSeparator()
        view_menu.addAction("全部显示", self._show_all_docks)

        settings_menu = mb.addMenu("设置")
        settings_menu.addAction("背景颜色...", self._choose_bg_color)
        settings_menu.addAction("恢复默认背景", self._reset_bg_color)
        settings_menu.addSeparator()
        self.dark_action = QAction("暗色主题", self, checkable=True, checked=True)
        self.light_action = QAction("亮色主题", self, checkable=True, checked=False)
        self.dark_action.triggered.connect(lambda: self._set_theme(True))
        self.light_action.triggered.connect(lambda: self._set_theme(False))
        settings_menu.addAction(self.dark_action)
        settings_menu.addAction(self.light_action)

    def _show_all_docks(self):
        for d in (self.input_dock, self.tree_dock, self.code_dock, self.log_dock):
            d.show()

    # ---------------- 主题 / 背景色 ----------------
    def _apply_theme(self):
        bg = self._bg_color.name()
        if self._dark:
            fg = "#d4d4d4"
            panel = "#252526"
            border = "#3c3c3c"
            btn_bg = "#3c3c3c"
            btn_hover = "#505050"
            edit_bg = "#1e1e1e"
            header = "#333333"
        else:
            fg = "#1f1f1f"
            panel = "#f3f3f3"
            border = "#cccccc"
            btn_bg = "#e1e1e1"
            btn_hover = "#d0d0d0"
            edit_bg = "#ffffff"
            header = "#e8e8e8"
        qss = """
        QMainWindow, QWidget { background-color: %(bg)s; color: %(fg)s; }
        QDockWidget { font-weight: bold; }
        QDockWidget::title {
            background: %(header)s; padding: 5px 8px; border: 1px solid %(border)s;
        }
        QTreeView, QPlainTextEdit, QComboBox {
            background-color: %(edit_bg)s; color: %(fg)s;
            border: 1px solid %(border)s;
        }
        QTreeView::item:selected { background: #0e639c; color: white; }
        QPushButton {
            background-color: %(btn_bg)s; color: %(fg)s;
            border: 1px solid %(border)s; border-radius: 4px; padding: 4px 12px;
        }
        QPushButton:hover { background-color: %(btn_hover)s; }
        QPushButton:disabled { color: #777; }
        QLabel { background: transparent; }
        QMenuBar { background: %(header)s; }
        QMenuBar::item:selected { background: %(btn_hover)s; }
        QMenu { background: %(panel)s; color: %(fg)s; border: 1px solid %(border)s; }
        QMenu::item:selected { background: %(btn_hover)s; }
        """ % {
            "bg": bg, "fg": fg, "panel": panel, "border": border,
            "btn_bg": btn_bg, "btn_hover": btn_hover,
            "edit_bg": edit_bg, "header": header,
        }
        self.setStyleSheet(qss)

    def _set_theme(self, dark):
        self._dark = dark
        self.dark_action.setChecked(dark)
        self.light_action.setChecked(not dark)
        self._apply_theme()

    def _choose_bg_color(self):
        c = QColorDialog.getColor(self._bg_color, self, "选择背景颜色")
        if c.isValid():
            self._bg_color = c
            self._apply_theme()

    def _reset_bg_color(self):
        self._bg_color = QColor("#1e1e1e" if self._dark else "#ffffff")
        self._apply_theme()

    # ---------------- 拖拽 ----------------
    def dragEnterEvent(self, event: QDragEnterEvent):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event: QDropEvent):
        for url in event.mimeData().urls():
            p = url.toLocalFile()
            if p:
                self.set_input(p)
                return

    # ---------------- 文件选择 ----------------
    def on_open_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "选择二进制文件")
        if path:
            self.set_input(path)

    def on_choose_dir(self):
        path = QFileDialog.getExistingDirectory(self, "选择目录（自动扫描其中的二进制）")
        if path:
            self.set_input(path)

    def clear_input(self):
        self.file_list.clear()
        self.map_path = None
        self.map_label.setText("map: 未指定")
        self._sync_paths()
        self.append_log("已清除选择")

    def on_open_map(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "选择链接 map 文件", filter="Map files (*.map);;All files (*)"
        )
        if path:
            self.map_path = path
            self.map_label.setText("map: " + Path(path).name)

    def on_open_dir(self):
        if self.work_dir and Path(self.work_dir).exists():
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.work_dir)))
        else:
            QMessageBox.information(self, "提示", "还没有输出目录")

    def _scan_binaries(self, dir_path):
        results = []
        for p in sorted(Path(dir_path).iterdir()):
            if p.is_file() and detect_binary_type(p):
                results.append(p)
        return results

    def set_input(self, path):
        p = Path(path)
        if p.is_dir():
            binaries = self._scan_binaries(p)
            if not binaries:
                QMessageBox.information(self, "提示", "目录中未识别到二进制文件")
                return
            dlg = BinaryPickDialog(binaries, self)
            if dlg.exec() != QDialog.Accepted or not dlg.selected:
                return
            self.add_paths(dlg.selected)
        elif p.is_file():
            if detect_binary_type(p) is None:
                QMessageBox.warning(self, "提示", "不是可识别的二进制文件：\n%s" % path)
                return
            self.add_paths([p])
        else:
            QMessageBox.warning(self, "提示", "路径不存在：\n%s" % path)

    def add_paths(self, paths):
        existing = {
            self.file_list.itemWidget(self.file_list.item(i)).path
            for i in range(self.file_list.count())
        }
        added = 0
        for p in paths:
            p = str(Path(p))
            if p in existing:
                continue
            existing.add(p)
            item = QListWidgetItem()
            w = FileItemWidget(p, self._remove_file)
            item.setSizeHint(w.sizeHint())
            self.file_list.addItem(item)
            self.file_list.setItemWidget(item, w)
            added += 1
        self._sync_paths()
        if added:
            self.append_log("已添加 %d 个文件" % added)

    def _remove_file(self, widget):
        for i in range(self.file_list.count()):
            item = self.file_list.item(i)
            if self.file_list.itemWidget(item) is widget:
                self.file_list.takeItem(i)
                break
        self._sync_paths()

    def _sync_paths(self):
        self.binary_paths = []
        for i in range(self.file_list.count()):
            w = self.file_list.itemWidget(self.file_list.item(i))
            self.binary_paths.append(Path(w.path))

        n = len(self.binary_paths)
        configured_root = str(self.settings.get("decomp_output_dir") or "").strip()
        if n == 0:
            self.binary_label.setText("未选择文件")
            self.work_dir = None
        elif n == 1:
            bp = self.binary_paths[0]
            self.work_dir = (
                str(Path(configured_root).resolve()) if configured_root
                else str(bp.parent / (bp.stem + "_work"))
            )
            self.binary_label.setText(str(bp))
        else:
            if configured_root:
                self.work_dir = str(Path(configured_root).resolve())
            else:
                first = self.binary_paths[0]
                self.work_dir = str(first.parent / "batch_work")
            self.binary_label.setText("%d 个二进制文件" % n)

        self.btn_decompile.setEnabled(n > 0)
        self.btn_build.setEnabled(n == 1)
        self.btn_repair_all.setEnabled(n == 1)
        self.btn_advanced.setEnabled(n == 1)
        self.act_jt.setEnabled(n == 1)
        self.act_repair.setEnabled(n == 1)
        self.act_sigfix.setEnabled(n == 1)
        self.act_typefix.setEnabled(n == 1 and self.build_dir is not None
                                    and Path(self.build_dir).exists())
        self.act_manual_sig.setEnabled(n == 1)
        self.act_rules.setEnabled(n == 1)
        for act in (self.act_helper_types, self.act_helper_proto,
                    self.act_helper_data, self.act_helper_globals):
            act.setEnabled(n == 1)
        if self.work_dir:
            Path(self.work_dir).mkdir(parents=True, exist_ok=True)

    # ---------------- 本地测试集清单 ----------------
    def _manifest_path(self):
        return SCRIPT_DIR.parent / "ignore" / "local" / "gui_test_sets.json"

    def _load_test_sets(self):
        self._test_sets = {}
        manifest = self._manifest_path()
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except Exception as e:
            self.testset_box.addItem("未找到 gui_test_sets.json")
            self.testset_box.setEnabled(False)
            self.btn_load_testset.setEnabled(False)
            self.append_log("测试集清单不可用: %s" % e)
            return

        base = Path(data.get("base") or SCRIPT_DIR.parent)
        for item in data.get("sets", []):
            name = item.get("name")
            rel = item.get("path")
            if not name or not rel:
                continue
            resolved = (base / rel).resolve()
            map_path = (base / item["map"]).resolve() if item.get("map") else None
            self._test_sets[name] = dict(item, _resolved=resolved, _map=map_path)
            label = "%s  [%s, %s]" % (
                name, item.get("kind", "?"), item.get("count", "?")
            )
            self.testset_box.addItem(label, name)
        if self._test_sets:
            self.append_log("已加载 %d 个测试集条目: %s"
                            % (len(self._test_sets), manifest))

    def on_load_testset(self):
        name = self.testset_box.currentData()
        item = self._test_sets.get(name) if isinstance(name, str) else None
        if not item:
            return
        path = item.get("_resolved")
        if path is None or not Path(path).exists():
            QMessageBox.warning(self, "测试集", "路径不存在:\n%s" % path)
            return

        kind = item.get("kind")
        if kind == "dataset":
            QMessageBox.information(
                self, "测试集",
                "%s\n%s\n\n这是评测数据集，GUI 不能直接反编译。" % (name, path),
            )
            return

        if kind == "directory":
            if not Path(path).is_dir():
                QMessageBox.warning(self, "测试集", "不是目录:\n%s" % path)
                return
            binaries = self._scan_binaries(path)
            if not binaries:
                QMessageBox.information(self, "测试集", "目录中未识别到二进制:\n%s" % path)
                return
            self.add_paths(binaries)
            self.append_log("已加载测试集 %s: %d 个二进制" % (name, len(binaries)))
            return

        if not Path(path).is_file() or detect_binary_type(path) is None:
            QMessageBox.warning(self, "测试集", "不是可识别的二进制:\n%s" % path)
            return
        self.add_paths([path])
        map_path = item.get("_map")
        if map_path and Path(map_path).exists():
            self.map_path = str(map_path)
            self.map_label.setText("map: " + Path(map_path).name)
        self.append_log("已加载测试集: %s" % name)

    # ---------------- 任务 ----------------
    @property
    def decomp_dir(self):
        if len(self.binary_paths) != 1:
            return None
        stem = self.binary_paths[0].stem
        return str(Path(self.work_dir) / (stem + "_decomp"))

    @property
    def build_dir(self):
        if len(self.binary_paths) != 1:
            return None
        stem = self.binary_paths[0].stem
        return str(Path(self.work_dir) / (stem + "_build"))

    def _task_env(self):
        env = dict(os.environ)
        env["PYTHONUNBUFFERED"] = "1"
        mapping = {
            "ghidra_sig_projects": "GHIDRA_SIG_PROJECTS",
            "llm_model": "LLM_MODEL",
            "llm_base_url": "LLM_BASE_URL",
            "llm_api_key": "LLM_API_KEY",
        }
        for key, env_key in mapping.items():
            value = self.settings.get(key)
            if value:
                env[env_key] = str(value)
        return env

    def _opt(self, cmd, key, flag):
        value = self.settings.get(key)
        if value not in (None, "", 0, False):
            cmd.extend([flag, str(value)])

    def _flag(self, cmd, key, flag):
        if self.settings.get(key):
            cmd.append(flag)

    def _extra(self, cmd, key):
        text = str(self.settings.get(key) or "").strip()
        if not text:
            return
        try:
            cmd.extend(shlex.split(text, posix=True))
        except ValueError as e:
            self.append_log("[高级设置] %s 参数解析失败: %s" % (key, e))

    def _project_args(self, cmd):
        self._opt(cmd, "project_dir", "--project-dir")
        self._opt(cmd, "project_name", "--project-name")

    def _llm_args(self, cmd, slow=True):
        self._opt(cmd, "llm_model", "--model")
        if slow:
            self._opt(cmd, "llm_slow_model", "--slow-model")
        self._opt(cmd, "llm_base_url", "--base-url")

    def on_settings(self):
        dlg = AdvancedDialog(self.settings, self)
        if dlg.exec() != QDialog.Accepted:
            return
        self.settings = dlg.values()
        save_gui_settings(self.settings)
        configured = self.settings.get("ghidra_dir")
        self.ghidra_dir = configured or find_ghidra_install()
        if self.binary_paths:
            self._sync_paths()
        self.append_log("高级设置已保存: %s" % SETTINGS_PATH)
        if self.ghidra_dir:
            self.append_log("Ghidra: %s" % self.ghidra_dir)

    def _start_task(self, kind, cmd):
        if self.worker is not None and self.worker.isRunning():
            QMessageBox.warning(self, "提示", "已有任务在运行")
            return
        self.worker = TaskThread(kind, cmd, env=self._task_env())
        self.worker.log.connect(self.append_log)
        self.worker.done.connect(self.on_task_done)
        self._set_busy(True)
        self.worker.start()

    def _set_busy(self, busy):
        self.file_list.setEnabled(not busy)
        self.setAcceptDrops(not busy)
        for b in (self.btn_decompile, self.btn_build, self.btn_repair_all,
                  self.btn_advanced, self.btn_open, self.btn_dir,
                  self.btn_map, self.btn_load_testset, self.btn_settings,
                  self.btn_dynamic, self.btn_clear):
            b.setEnabled(not busy)
        for w in (self.file_workers_spin, self.decomp_workers_spin,
                  self.llm_workers_spin, self.reuse_cb,
                  self.prescreen_cb, self.verify_cb, self.proposer_box,
                  self.testset_box):
            w.setEnabled(not busy)
        self.btn_cancel.setEnabled(busy)
        if not busy:
            self._sync_paths()

    def on_dynamic(self):
        config, _ = QFileDialog.getOpenFileName(self, "选择动态修复配置", filter="YAML (*.yaml *.yml)")
        if not config:
            return
        self._dynamic_report = None
        self.btn_dynamic_report.setEnabled(False)
        evaluation, _ = QFileDialog.getOpenFileName(
            self, "可选：选择独立评估清单（取消则只运行修复测试）", filter="JSON (*.json)")
        self._dynamic_result_file = str(Path(self._empty_dir) / "dynamic-result.json")
        Path(self._dynamic_result_file).unlink(missing_ok=True)
        cmd = [sys.executable, str(SCRIPT_DIR / "dynamic_repair.py"), "--config", config,
               "--result-file", self._dynamic_result_file]
        if evaluation:
            cmd += ["--evaluation-manifest", evaluation]
        if os.name == "nt" and os.environ.get("DYNAMIC_WSL_PYTHON"):
            cmd += ["--wsl-python", os.environ["DYNAMIC_WSL_PYTHON"]]
        if os.name == "nt" and os.environ.get("DYNAMIC_WSL_DISTRIBUTION"):
            cmd += ["--wsl-distribution", os.environ["DYNAMIC_WSL_DISTRIBUTION"]]
        self._start_task("dynamic", cmd)

    def on_dynamic_report(self):
        if self._dynamic_report:
            QDesktopServices.openUrl(QUrl.fromLocalFile(self._dynamic_report))

    def _ghidra_args(self):
        return ["--ghidra-dir", str(self.ghidra_dir)] if self.ghidra_dir else []

    def _require_ghidra(self):
        if self.ghidra_dir:
            return True
        QMessageBox.warning(
            self, "提示",
            "未找到 Ghidra。\n请设置 GHIDRA_INSTALL_DIR，"
            "或把 Ghidra 放到 C:/ghidra/ghidra* 下。",
        )
        return False

    def on_decompile(self):
        if not self._require_ghidra():
            return
        if self.settings.get("decomp_single_file") and not self.settings.get(
            "decomp_output_file"
        ):
            QMessageBox.warning(
                self, "提示", "勾选了单文件输出，请先在高级设置里填写输出路径"
            )
            return
        cmd = [sys.executable, str(SCRIPT_DIR / "decompile_binary.py")]
        cmd += [str(p) for p in self.binary_paths]
        cmd += [
            "-o", self.work_dir,
            "--decompiler-workers", str(self.decomp_workers_spin.value()),
        ]
        if self.file_workers_spin.value() > 0:
            cmd += ["--parallel", str(self.file_workers_spin.value())]
        functions = str(self.settings.get("decomp_functions") or "").split()
        if functions:
            cmd += ["-f"] + functions
        self._opt(cmd, "decomp_timeout", "--timeout")
        self._opt(cmd, "decomp_max_memory", "--max-memory")
        self._opt(cmd, "decomp_lang", "--lang")
        self._opt(cmd, "decomp_compiler", "--compiler")
        self._opt(cmd, "decomp_output_file", "-O")
        self._opt(cmd, "decomp_resume", "--resume")
        self._opt(cmd, "decomp_config", "--config")
        self._opt(cmd, "decomp_log_file", "--log-file")
        self._flag(cmd, "decomp_no_analyze", "--no-analyze")
        self._flag(cmd, "decomp_overwrite", "--overwrite")
        self._flag(cmd, "decomp_recursive", "--recursive")
        self._flag(cmd, "decomp_follow_symlinks", "--follow-symlinks")
        self._flag(cmd, "decomp_skip_non_binary", "--skip-non-binary")
        self._flag(cmd, "decomp_meta", "--meta")
        self._flag(cmd, "decomp_list_functions", "--list-functions")
        self._flag(cmd, "decomp_dry_run", "--dry-run")
        self._flag(cmd, "decomp_single_file", "--single-file")
        self._flag(cmd, "decomp_mirror", "--mirror")
        self._project_args(cmd)
        self._extra(cmd, "decomp_extra")
        cmd += ["--reuse-project" if self.reuse_cb.isChecked()
                else "--no-reuse-project"]
        cmd += self._ghidra_args()
        self._start_task("decompile", cmd)

    def on_build(self):
        cmd = [
            sys.executable, str(SCRIPT_DIR / "decompile_helper.py"), "all",
            str(self.binary_paths[0]), self.decomp_dir, "-o", self.build_dir,
        ]
        if self.map_path:
            cmd += ["--map", self.map_path]
        self._start_task("build", cmd)

    def on_helper(self, subcommand):
        if len(self.binary_paths) != 1 or not self.build_dir:
            QMessageBox.warning(self, "提示", "请先选择一个二进制文件")
            return
        build = Path(self.build_dir)
        build.mkdir(parents=True, exist_ok=True)
        base = [sys.executable, str(SCRIPT_DIR / "decompile_helper.py"),
                subcommand]
        if subcommand == "types":
            cmd = base + ["-o", str(build / "ghidra_types.h")]
        else:
            if not self.decomp_dir or not Path(self.decomp_dir).exists():
                QMessageBox.warning(self, "提示", "请先反编译")
                return
            outputs = {
                "prototypes": "function_prototypes.h",
                "extract": "data_defs.c",
                "globals": "globals.h",
            }
            out = build / outputs[subcommand]
            if subcommand == "prototypes":
                cmd = base + [self.decomp_dir, "-o", str(out)]
            else:
                cmd = base + [str(self.binary_paths[0]), self.decomp_dir,
                              "-o", str(out)]
        self._start_task("helper_" + subcommand, cmd)

    def on_repair_all(self):
        if len(self.binary_paths) != 1 or not self.decomp_dir:
            QMessageBox.warning(self, "提示", "请先选择一个二进制文件")
            return
        if not Path(self.decomp_dir).exists():
            QMessageBox.warning(self, "提示", "请先反编译")
            return
        if not self.ghidra_dir:
            self.append_log(
                "未找到 Ghidra：一键修复将跳过跳转表重建、签名修复和类型修复"
            )

        cmd = [
            sys.executable, str(SCRIPT_DIR / "repair_pipeline.py"),
            str(self.binary_paths[0]), self.decomp_dir,
            "--build-dir", self.build_dir,
            "--proposer", self.proposer_box.currentText(),
            "--llm-workers", str(self.llm_workers_spin.value()),
            "--decompiler-workers", str(self.decomp_workers_spin.value()),
            "--static-max-iter", str(self.settings.get("static_max_iter", 10)),
            "--signature-wave-size", str(self.settings.get("sig_wave_size", 40)),
            "--type-wave-size", str(self.settings.get("type_wave_size", 40)),
            "--abi-wave-size", str(self.settings.get("abi_wave_size", 40)),
        ]
        self._opt(cmd, "repair_state_file", "--state-file")
        if int(self.settings.get("request_budget") or 0) > 0:
            cmd += ["--request-budget", str(self.settings["request_budget"])]
        self._flag(cmd, "cost_saving", "--cost-saving")
        if self.map_path:
            cmd += ["--map", self.map_path]
        if self.ghidra_dir:
            cmd += ["--ghidra-dir", str(self.ghidra_dir)]
        if not self.prescreen_cb.isChecked() or self.settings.get(
            "pipe_no_prescreen"
        ):
            cmd.append("--no-prescreen")
        if not self.verify_cb.isChecked() or self.settings.get(
            "pipe_no_verify_types"
        ):
            cmd.append("--no-verify-types")
        if not self.reuse_cb.isChecked():
            cmd.append("--no-reuse")
        self._opt(cmd, "pipe_sigs", "--sigs")
        dump = str(self.settings.get("pipe_sig_dump") or "").split()
        if dump:
            cmd += ["--sig-dump"] + dump
        self._opt(cmd, "static_rules_file", "--static-rules-file")
        self._opt(cmd, "static_patches", "--static-patches")
        self._opt(cmd, "static_make_cmd", "--static-make-cmd")
        self._opt(cmd, "undeclared_log", "--undeclared-log")
        self._opt(cmd, "jt_min_cases", "--jt-min-cases")
        self._opt(cmd, "jt_timeout", "--jt-timeout")
        self._opt(cmd, "jt_report", "--jt-report")
        self._flag(cmd, "jt_dry_run", "--jt-dry-run")
        self._project_args(cmd)
        functions = str(self.settings.get("sig_functions") or "").split()
        if functions:
            cmd += ["--functions"] + functions
        self._flag(cmd, "sig_no_sort", "--sig-no-sort")
        self._flag(cmd, "sig_no_analyze", "--sig-no-analyze")
        self._flag(cmd, "type_no_analyze", "--type-no-analyze")
        self._llm_args(cmd)
        self._flag(cmd, "rule_dry_run", "--rule-dry-run")
        if not self.settings.get("prototype_fix", True):
            cmd.append("--no-prototype-fix")
        self._flag(cmd, "pipe_skip_signatures", "--skip-signatures")
        self._flag(cmd, "pipe_skip_types", "--skip-types")
        self._flag(cmd, "pipe_skip_rules", "--skip-rules")
        self._flag(cmd, "pipe_skip_static", "--skip-static")
        self._flag(cmd, "pipe_skip_jumptables", "--skip-jumptables")
        self._extra(cmd, "pipe_extra")
        self._start_task("repair_all", cmd)

    def on_repair(self):
        cmd = [
            sys.executable, str(SCRIPT_DIR / "orchestrator.py"),
            str(self.binary_paths[0]), self.decomp_dir, "-o", self.build_dir,
            "--proposer", self.proposer_box.currentText(),
            "--max-iter", str(self.settings.get("static_max_iter", 10)),
            "--wave-size", str(self.settings.get("abi_wave_size", 40)),
        ]
        self._opt(cmd, "repair_state_file", "--state-file")
        if int(self.settings.get("request_budget") or 0) > 0:
            cmd += ["--request-budget", str(self.settings["request_budget"])]
        if self.map_path:
            cmd += ["--map", self.map_path]
        self._opt(cmd, "static_rules_file", "--rules-file")
        self._opt(cmd, "static_patches", "--patches")
        self._opt(cmd, "static_make_cmd", "--make-cmd")
        self._llm_args(cmd, slow=False)
        self._extra(cmd, "static_extra")
        if self.build_dir and Path(self.build_dir).exists():
            cmd.append("--no-prepare")
        self._start_task("repair", cmd)

    def on_manual_sig(self):
        if not self._require_ghidra():
            return
        if len(self.binary_paths) != 1 or not self.decomp_dir:
            QMessageBox.warning(self, "提示", "请先选择一个二进制文件")
            return
        sigs = str(self.settings.get("pipe_sigs") or "").strip()
        if not sigs:
            sigs, _ = QFileDialog.getOpenFileName(
                self, "选择手工签名 JSON", str(SCRIPT_DIR.parent),
                "JSON (*.json);;所有文件 (*)",
            )
            if not sigs:
                return
            self.settings["pipe_sigs"] = sigs
            save_gui_settings(self.settings)
        cmd = [
            sys.executable, str(SCRIPT_DIR / "fix_signatures.py"),
            str(self.binary_paths[0]),
            "--signatures", sigs,
            "-o", self.decomp_dir,
        ]
        self._flag(cmd, "sig_no_analyze", "--no-analyze")
        dump = str(self.settings.get("pipe_sig_dump") or "").split()
        if dump:
            cmd += ["--dump"] + dump
        cmd += self._ghidra_args()
        self._start_task("manual_sig", cmd)

    def on_rules(self):
        if len(self.binary_paths) != 1 or not self.decomp_dir:
            QMessageBox.warning(self, "提示", "请先选择一个二进制文件")
            return
        if not Path(self.decomp_dir).exists():
            QMessageBox.warning(self, "提示", "请先反编译")
            return
        cmd = [
            sys.executable, str(SCRIPT_DIR / "repair_pipeline.py"),
            str(self.binary_paths[0]), self.decomp_dir,
            "--build-dir", self.build_dir,
            "--skip-signatures", "--skip-types", "--skip-static",
            "--skip-jumptables",
        ]
        if self.map_path:
            cmd += ["--map", self.map_path]
        self._opt(cmd, "undeclared_log", "--undeclared-log")
        self._flag(cmd, "rule_dry_run", "--rule-dry-run")
        if not self.settings.get("prototype_fix", True):
            cmd.append("--no-prototype-fix")
        self._extra(cmd, "pipe_extra")
        self._start_task("rules", cmd)

    def on_jumptables(self):
        if len(self.binary_paths) != 1 or not self.decomp_dir:
            QMessageBox.warning(self, "提示", "请先选择一个二进制文件")
            return
        if not Path(self.decomp_dir).exists():
            QMessageBox.warning(self, "提示", "请先反编译")
            return
        if not self._require_ghidra():
            return
        cmd = [
            sys.executable, str(SCRIPT_DIR / "fix_jumptables.py"),
            str(self.binary_paths[0]), self.decomp_dir,
        ]
        if not self.reuse_cb.isChecked():
            cmd.append("--no-reuse")
        self._opt(cmd, "jt_min_cases", "--min-cases")
        self._opt(cmd, "jt_timeout", "--timeout")
        self._opt(cmd, "jt_report", "--report")
        self._flag(cmd, "jt_dry_run", "--dry-run")
        self._project_args(cmd)
        self._extra(cmd, "jt_extra")
        cmd += self._ghidra_args()
        self._start_task("jumptables", cmd)

    def on_sigfix(self):
        if not self._require_ghidra():
            return
        cmd = [
            sys.executable, str(SCRIPT_DIR / "fix_signatures_llm.py"),
            str(self.binary_paths[0]),
            "--llm-workers", str(self.llm_workers_spin.value()),
            "--decompiler-workers", str(self.decomp_workers_spin.value()),
            "--wave-size", str(self.settings.get("sig_wave_size", 40)),
            "--batch-size", str(self.settings.get("sig_batch_size", 4)),
            "-o", self.decomp_dir,
        ]
        self._opt(cmd, "repair_state_file", "--state-file")
        if int(self.settings.get("request_budget") or 0) > 0:
            cmd += ["--request-budget", str(self.settings["request_budget"])]
        functions = str(self.settings.get("sig_functions") or "").split()
        if functions:
            cmd += ["--functions"] + functions
        build_exists = bool(self.build_dir and Path(self.build_dir).exists())
        if self.prescreen_cb.isChecked() and build_exists:
            cmd.append("--prescreen")
        if build_exists:
            cmd += ["--build-dir", self.build_dir]
            if self.settings.get("sig_verify", True):
                cmd.append("--verify")
            if self.map_path:
                cmd += ["--map", self.map_path]
        self._flag(cmd, "sig_no_sort", "--no-sort")
        self._flag(cmd, "sig_no_analyze", "--no-analyze")
        self._project_args(cmd)
        self._llm_args(cmd)
        self._extra(cmd, "sig_extra")
        if not self.reuse_cb.isChecked():
            cmd += ["--no-reuse"]
        cmd += self._ghidra_args()
        self._start_task("sigfix", cmd)

    def on_typefix(self):
        if not self.binary_paths or not self.build_dir:
            QMessageBox.warning(self, "提示", "请先选择一个二进制文件")
            return
        if not Path(self.build_dir).exists():
            QMessageBox.warning(self, "提示", "请先生成可编译工程")
            return
        if not self._require_ghidra():
            return
        cmd = [
            sys.executable, str(SCRIPT_DIR / "fix_types_llm.py"),
            str(self.binary_paths[0]), self.decomp_dir,
            "--build-dir", self.build_dir,
            "--llm-workers", str(self.llm_workers_spin.value()),
            "--wave-size", str(self.settings.get("type_wave_size", 40)),
            "--batch-size", str(self.settings.get("type_batch_size", 4)),
        ]
        self._opt(cmd, "repair_state_file", "--state-file")
        if int(self.settings.get("request_budget") or 0) > 0:
            cmd += ["--request-budget", str(self.settings["request_budget"])]
        if self.verify_cb.isChecked():
            cmd += ["--verify"]
        self._flag(cmd, "type_no_analyze", "--no-analyze")
        self._project_args(cmd)
        self._llm_args(cmd)
        self._extra(cmd, "type_extra")
        if not self.reuse_cb.isChecked():
            cmd += ["--no-reuse"]
        cmd += self._ghidra_args()
        self._start_task("typefix", cmd)

    def on_cancel(self):
        if self.worker is not None:
            self.worker.cancel()

    def on_task_done(self, kind, ok, message):
        self._set_busy(False)
        status = "成功" if ok else "失败"
        self.append_log("[%s] %s (%s)" % (kind, status, message))
        if kind == "dynamic" and self._dynamic_result_file and Path(self._dynamic_result_file).exists():
            try:
                data = json.loads(Path(self._dynamic_result_file).read_text(encoding="utf-8"))
                run_dir = data["run_dir"]
                if os.name == "nt":
                    command = ["wsl.exe"]
                    if os.environ.get("DYNAMIC_WSL_DISTRIBUTION"):
                        command += ["--distribution", os.environ["DYNAMIC_WSL_DISTRIBUTION"]]
                    run_dir = subprocess.check_output(command + ["--exec", "wslpath", "-w", run_dir],
                                                      text=True, encoding="utf-8", timeout=10).strip()
                report = Path(run_dir) / "report.html"
                self.append_log("动态结果：%s — %s" % (data["status"], data["reason"]))
                self._dynamic_report = str(report) if report.is_file() else None
                self.btn_dynamic_report.setEnabled(self._dynamic_report is not None)
                self._refresh_tree(run_dir, str(Path(run_dir) / "results.json"))
            except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as exc:
                self._dynamic_report = None
                self.btn_dynamic_report.setEnabled(False)
                self.append_log("无法加载动态结果：" + str(exc))
        if kind == "decompile":
            self._refresh_tree(self.decomp_dir or self.work_dir)
            if ok:
                self.append_log("反编译完成，左侧可查看函数代码")
        elif kind == "jumptables":
            self._refresh_tree(self.decomp_dir or self.work_dir)
            if ok:
                self.append_log("跳转表重建完成：修复的函数已变成真正的 switch")
        elif kind == "sigfix":
            self._refresh_tree(self.decomp_dir or self.work_dir)
            if ok:
                self.append_log("签名修复完成，已重新反编译")
        elif kind == "build":
            self._refresh_tree(self.build_dir)
            if ok:
                self.act_typefix.setEnabled(True)
                self.append_log("工程已生成，可继续类型修复或签名修复")
        elif kind == "typefix":
            self._refresh_tree(self.build_dir)
            if ok:
                self.append_log("类型修复完成")
        elif kind == "repair_all":
            self._refresh_tree(self.build_dir)
            if ok:
                self.act_typefix.setEnabled(True)
                self.append_log("一键修复完成")
        elif kind == "rules":
            self._refresh_tree(self.build_dir)
            if ok:
                self.append_log("规则修复链完成")
        elif kind == "repair":
            highlight = None
            if self.build_dir:
                pj = str(Path(self.build_dir) / "patches.json")
                if Path(pj).exists():
                    highlight = pj
            self._refresh_tree(self.build_dir, highlight)

    def _refresh_tree(self, target=None, highlight=None):
        if not target or not Path(target).exists():
            if self.work_dir and Path(self.work_dir).exists():
                target = self.work_dir
            else:
                return
        self.fs_model.setRootPath(target)
        self.tree.setRootIndex(
            self.proxy_model.mapFromSource(self.fs_model.index(target))
        )
        for i in range(1, 4):
            self.tree.resizeColumnToContents(i)
        if highlight and Path(highlight).exists():
            sidx = self.fs_model.index(str(highlight))
            if sidx.isValid():
                idx = self.proxy_model.mapFromSource(sidx)
                self.tree.setCurrentIndex(idx)
                self.tree.scrollTo(idx)

    def on_tree_clicked(self, index):
        path = self.fs_model.filePath(self.proxy_model.mapToSource(index))
        p = Path(path)
        if not p.is_file():
            return
        self.code_label.setText(path)
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            text = "（无法读取文件：%s）" % e
        self.code_view.setPlainText(text)

    # ---------------- 日志 ----------------
    def append_log(self, msg):
        self.log_view.appendPlainText(msg)

    def closeEvent(self, event):
        if self.worker is not None and self.worker.isRunning():
            self.worker.cancel()
            if not self.worker.wait(2000):
                if not self._close_pending:
                    self._close_pending = True
                    self.worker.finished.connect(self.close)
                self.append_log("正在清理后台任务，完成后关闭窗口")
                event.ignore()
                return
        if getattr(self, "_empty_dir", None) and Path(self._empty_dir).exists():
            shutil.rmtree(self._empty_dir, ignore_errors=True)
        event.accept()


def main():
    app = QApplication(sys.argv)
    win = MainWindow()
    win.show()
    win.raise_()
    win.activateWindow()
    screen = app.primaryScreen()
    if screen is not None:
        geo = screen.availableGeometry()
        win.move(geo.center() - win.rect().center())
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
