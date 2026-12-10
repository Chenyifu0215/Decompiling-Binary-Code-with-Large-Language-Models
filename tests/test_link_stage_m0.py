"""M0 link-gate fallbacks: declared data, missing functions, intrinsics."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "plugins"))

import link_stage as ls  # noqa: E402


def test_parse_declared_objects(tmp_path):
    (tmp_path / "function_prototypes.h").write_text(
        "extern void FUN_1(void);\n"
        "extern undefined8 *PTR_DAT_1;\n"
        "extern undefined8 Version;\n"
        "extern char name_buf[16];\n",
        encoding="utf-8",
    )
    (tmp_path / "globals.h").write_text(
        "extern undefined8 DAT_2;\n", encoding="utf-8"
    )
    names = ls.parse_declared_objects(tmp_path)
    assert names == {"PTR_DAT_1", "Version", "name_buf", "DAT_2"}


def test_classify_unresolved():
    declared = {"Version", "__DT_INIT_ARRAY"}
    assert ls.classify_unresolved("Version", declared) == "decl_data"
    assert ls.classify_unresolved("__DT_INIT_ARRAY", declared) == "decl_data"
    assert ls.classify_unresolved("pcRam00000000001040a8", declared) == "ram_data"
    assert ls.classify_unresolved("FUN_0011ddd0", declared) == "missing_func"
    assert ls.classify_unresolved("CONCAT16", declared) == "intrinsic"
    assert ls.classify_unresolved("SBORROW4", declared) == "intrinsic"
    assert ls.classify_unresolved("some_random_symbol", declared) is None


def test_render_asm_data_stubs():
    text = ls.render_asm_data_stubs(["PTR_DAT_1"])
    assert ".weak PTR_DAT_1" in text
    assert ".size PTR_DAT_1, 64" in text
    assert ".zero 64" in text


def test_render_asm_function_stubs():
    text = ls.render_asm_function_stubs(["CONCAT16"])
    assert ".weak CONCAT16" in text
    assert "xor %eax, %eax" in text
    assert "ret" in text


def test_write_asm_stubs_roundtrip(tmp_path):
    ls.write_asm_stubs(tmp_path, {"PTR_DAT_1"}, {"FUN_1"}, {"CONCAT16"})
    assert ls.read_asm_names(tmp_path / "decl_data_stubs.S") == {"PTR_DAT_1"}
    assert ls.read_asm_names(tmp_path / "missing_funcs.S") == {"FUN_1"}
    assert ls.read_asm_names(tmp_path / "unknown_intrinsics.S") == {"CONCAT16"}
    # empty sets remove stale files so a rerun does not keep old trampolines
    ls.write_asm_stubs(tmp_path, set(), set(), set())
    assert not (tmp_path / "decl_data_stubs.S").exists()
    assert not (tmp_path / "missing_funcs.S").exists()
    assert not (tmp_path / "unknown_intrinsics.S").exists()


def test_asm_data_and_function_do_not_overlap():
    # __DT_INIT_ARRAY is a declared object, _DT_INIT is a function
    declared = {"__DT_INIT_ARRAY"}
    assert ls.classify_unresolved("__DT_INIT_ARRAY", declared) == "decl_data"
    assert ls.classify_unresolved("_DT_INIT", declared) == "missing_func"


# --------------------------------------------------------------------------- #
# readelf -d NEEDED -> -l
# --------------------------------------------------------------------------- #

def test_parse_needed_libs():
    text = (
        " 0x0000000000000001 (NEEDED)  Shared library: [libreadline.so.7]\n"
        " 0x0000000000000001 (NEEDED)  Shared library: [libdl.so.2]\n"
        " 0x0000000000000001 (NEEDED)  Shared library: [libc.so.6]\n"
        " 0x0000000000000001 (NEEDED)  Shared library: [libreadline.so.7]\n"
    )
    assert ls.parse_needed_libs(text) == [
        "libreadline.so.7", "libdl.so.2", "libc.so.6"]


def test_soname_to_link_mapping():
    assert ls._soname_to_link("libreadline.so.7") == "readline"
    assert ls._soname_to_link("libncursesw.so.6") == "ncursesw"
    assert ls._soname_to_link("libstdc++.so.6") == "stdc++"
    assert ls._soname_to_link("libc.so.6") is None
    assert ls._soname_to_link("ld-linux-x86-64.so.2") is None
    assert ls._soname_to_link("libm.so.6") is None


def test_needed_libs_to_flags_dedup():
    needed = ["libreadline.so.7", "libreadline.so.7", "libhistory.so.7"]
    assert ls.needed_libs_to_flags(needed) == ["readline", "history"]


def _fake_elf(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 16)


def test_guess_binary_project_layout(tmp_path):
    build = tmp_path / "bash_build2"
    build.mkdir()
    _fake_elf(tmp_path / "bash")
    assert ls.guess_binary(build) == (tmp_path / "bash").resolve()


def test_guess_binary_github_layout(tmp_path):
    build = tmp_path / "github" / "_runs" / "eza" / "build"
    build.mkdir(parents=True)
    _fake_elf(tmp_path / "github" / "target" / "eza")
    assert ls.guess_binary(build) == (
        tmp_path / "github" / "target" / "eza").resolve()


# --------------------------------------------------------------------------- #
# LAB_* address mapping
# --------------------------------------------------------------------------- #

def test_parse_lab_address():
    assert ls.parse_lab_address("LAB_00123450") == 0x123450
    assert ls.parse_lab_address("LAB_0039fabd_4") == 0x39FABD
    assert ls.parse_lab_address("FUN_00123450") is None


def test_parse_decomp_functions(tmp_path):
    (tmp_path / "FUN_00123450.c").write_text(
        "// Function: FUN_00123450\n// Address:  00123450\n"
        "void FUN_00123450(void) {}\n",
        encoding="utf-8",
    )
    mapping = ls.parse_decomp_functions(tmp_path)
    assert mapping == {0x123450: "FUN_00123450"}


def test_resolve_lab_labels():
    labels = ["LAB_00123450", "LAB_0039fabd_4"]
    aliases, unresolved = ls.resolve_lab_labels(
        labels, {0x123450: "FUN_00123450"})
    assert aliases == [("LAB_00123450", 0x123450, "FUN_00123450")]
    assert unresolved == [("LAB_0039fabd_4", 0x39FABD)]


def test_write_label_aliases(tmp_path):
    ls.write_label_aliases(tmp_path, [("LAB_00123450", 0x123450, "FUN_00123450")])
    text = (tmp_path / "label_aliases.S").read_text(encoding="utf-8")
    assert ".weak LAB_00123450" in text
    assert "jmp FUN_00123450" in text
    assert ls.read_label_aliases(tmp_path) == [
        ("LAB_00123450", "FUN_00123450")]
