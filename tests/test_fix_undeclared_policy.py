"""Policy tests for undeclared-symbol recovery."""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLUGIN_DIR = HERE.parent / "plugins"
sys.path.insert(0, str(PLUGIN_DIR))

import fix_undeclared as fu


def test_unknown_symbols_are_not_guessed_but_data_like_symbols_are(
        tmp_path, monkeypatch):
    build = tmp_path / "build"
    build.mkdir()
    (build / "function_prototypes.h").write_text("", encoding="utf-8")
    log = tmp_path / "compile.log"
    log.write_text(
        "a.c:1:1: error: 'unknown_fn' undeclared (first use in this function)\n"
        "a.c:2:1: error: 'DAT_00100000' undeclared (first use in this function)\n"
        "a.c:3:1: error: 'PTR_DAT_00100000' undeclared (first use in this function)\n",
        encoding="utf-8")
    monkeypatch.setattr(sys, "argv", [
        "fix_undeclared.py", str(build), "--no-binary", "--log", str(log)])
    fu.main()
    text = (build / "function_prototypes.h").read_text(encoding="utf-8")
    assert "unknown_fn" not in text
    assert "extern unsigned char DAT_00100000[];" in text
    assert "extern undefined8 *PTR_DAT_00100000;" in text
