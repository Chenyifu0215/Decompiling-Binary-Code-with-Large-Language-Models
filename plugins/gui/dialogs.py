"""Advanced settings and binary selection dialogs."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView, QCheckBox, QDialog, QDialogButtonBox, QFormLayout,
    QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem, QPlainTextEdit,
    QPushButton, QSpinBox, QTabWidget, QVBoxLayout, QWidget,
)

from decompile_binary import detect_binary_type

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
    "pipe_run_link_stage": False,
    "pipe_extra": "",
}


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
        self._check(form, "pipe_run_link_stage", "最终编译后执行严格链接门禁")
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
