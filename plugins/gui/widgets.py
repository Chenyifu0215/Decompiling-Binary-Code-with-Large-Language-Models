"""Syntax highlighting, tree filtering and file list items."""
from pathlib import Path

from PySide6.QtCore import QSortFilterProxyModel
from PySide6.QtGui import QColor, QFont, QFontDatabase, QSyntaxHighlighter, QTextCharFormat
from PySide6.QtWidgets import QHBoxLayout, QLabel, QToolButton, QWidget

from decompile_binary import detect_binary_type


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
