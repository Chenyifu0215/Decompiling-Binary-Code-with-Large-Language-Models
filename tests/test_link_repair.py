"""Tests for strict link-time symbol and data recovery."""

import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLUGIN_DIR = HERE.parent / "plugins"
sys.path.insert(0, str(PLUGIN_DIR))

import link_repair as lr


def _fake_binary():
    data = bytes(range(256))

    def va_to_offset(va):
        return va - 0x1000 if 0x1000 <= va < 0x1100 else None

    def va_to_section(va):
        if 0x1000 <= va < 0x1100:
            return {"type": 1, "flags": 2, "addr": 0x1000, "size": 0x100}
        return None

    return {
        "data": data,
        "pointer_size": 8,
        "endian": "<",
        "va_to_offset": va_to_offset,
        "va_to_section": va_to_section,
        "object_meta": {
            "obj": {"file_offset": 0, "size": 4, "section_type": 1,
                    "section_flags": 1, "address": 0x1000},
        },
        "func_meta": {},
        "func_syms": set(),
        "imported": set(),
    }


def test_parse_address_common_ghidra_names():
    assert lr.parse_address("DAT_001020d0") == 0x1020D0
    assert lr.parse_address("PTR_DAT_00308028") == 0x308028
    assert lr.parse_address("PTR_s_number_nonblank_00307a80") == 0x307A80
    assert lr.parse_address("pcRam0000000000105048") == 0x105048
    assert lr.parse_address("switchD_a_switchdataD_00104020") == 0x104020


def test_infer_required_data_size_from_guard_and_modulo():
    text = (
        "if (0xb < i) return;\n"
        "p = &DAT_001040a0 + i * 4;\n"
        "q = &DAT_00105040 + (x % 6) * 8;\n"
    )
    assert lr.infer_required_data_size("DAT_001040a0", text, 8) == 48
    assert lr.infer_required_data_size("DAT_00105040", text, 8) == 48


def test_infer_switch_table_size_from_loop():
    text = (
        "do { f = (&switchD_a_switchdataD_00104020)[i]; i++; }"
        "while (i != 0xc);\n"
    )
    assert lr.infer_switch_table_size(
        "switchD_a_switchdataD_00104020", text, 8) == 96


def test_recover_named_object_uses_real_bytes():
    binary = _fake_binary()
    entry, reason = lr.recover_symbol(binary, "obj", "")
    assert reason == ""
    assert entry["size"] == 4
    assert entry["raw"] == b"\x00\x01\x02\x03"
    assert entry["source"] == "elf-symbol"


def test_recover_address_symbol_uses_size_provider():
    binary = _fake_binary()
    entry, reason = lr.recover_symbol(
        binary, "DAT_00101010", "", {0x101010},
        size_provider=lambda _address: 8)
    assert reason == ""
    assert entry["size"] == 8
    assert entry["raw"] == bytes(range(0x10, 0x18))


def test_render_recovered_data_emits_pointer_relocation():
    binary = _fake_binary()
    entry = {
        "name": "table",
        "address": 0x101000,
        "size": 8,
        "raw": b"\x50\x12\x00\x00\x00\x00\x00\x00",
        "writable": False,
        "source": "elf-address",
        "file_offset": 0,
    }
    rendered = lr.render_recovered_c(
        [entry], binary, {0x101250: "FUN_00101250"})
    assert ".quad FUN_00101250+0" in rendered
    assert ".byte 0x50" not in rendered


def test_dynamic_init_targets_use_elf_array_and_ghidra_names():
    binary = _fake_binary()
    binary["data"] = bytearray(binary["data"])
    struct.pack_into("<Q", binary["data"], 0x80, 0x1020)
    binary["dynamic"] = {lr.DT_INIT: 0x1000, lr.DT_INIT_ARRAY: 0x1080,
                         lr.DT_INIT_ARRAYSZ: 8}
    function_map = {0x101000: "_DT_INIT", 0x101020: "_INIT_0"}
    assert lr._dynamic_init_targets(binary, function_map) == [
        (0x1000, "_DT_INIT"), (0x1020, "_INIT_0")]


def test_recover_dynamic_init_functions_decompiles_real_bodies():
    binary = _fake_binary()
    binary["data"] = bytearray(binary["data"])
    struct.pack_into("<Q", binary["data"], 0x80, 0x1020)
    binary["dynamic"] = {lr.DT_INIT: 0x1000, lr.DT_INIT_ARRAY: 0x1080,
                         lr.DT_INIT_ARRAYSZ: 8}
    function_map = {0x101000: "_DT_INIT", 0x101020: "_INIT_0"}

    def provider(_address):
        return None

    def decompile(address):
        if address == 0x101000:
            return "void _DT_INIT(void) { __gmon_start__(); }"
        return "void _INIT_0(void) { FUN_00102780(); }"

    provider.decompile_function = decompile
    recovered = lr.recover_dynamic_init_functions(binary, function_map, provider)
    assert set(recovered) == {"_DT_INIT", "_INIT_0"}
    assert "if (__gmon_start__) __gmon_start__();" in recovered["_DT_INIT"]["code"]
    assert "FUN_00102780();" in recovered["_INIT_0"]["code"]


def test_dynamic_fini_array_uses_real_symbol_name():
    binary = _fake_binary()
    binary["data"] = bytearray(binary["data"])
    struct.pack_into("<Q", binary["data"], 0x88, 0x1030)
    binary["dynamic"] = {lr.DT_FINI_ARRAY: 0x1088,
                         lr.DT_FINI_ARRAYSZ: 8}
    function_map = {0x101030: "_FINI_0"}
    assert lr._dynamic_init_targets(binary, function_map) == [
        (0x1030, "_FINI_0")]


def test_pointer_target_expansion_emits_real_data_and_relocation():
    binary = _fake_binary()
    binary["data"] = bytearray(binary["data"])
    binary["data"][0x10:0x12] = b"A\x00"
    raw = struct.pack("<Q", 0x1010)
    entry = {"name": "PTR_X", "address": 0x1020, "size": 8,
             "raw": raw, "writable": True, "source": "elf-address",
             "file_offset": 0x20}
    function_map = {}
    expanded = lr._expand_pointer_targets([entry], binary, function_map)
    assert len(expanded) == 1
    assert expanded[0]["name"] == "DAT_00001010"
    assert expanded[0]["raw"] == b"A\x00"
    assert function_map[0x1010] == "DAT_00001010"
    rendered = lr.render_recovered_c([entry], binary, function_map)
    assert ".quad DAT_00001010+0" in rendered
    assert ".byte 0x10" not in rendered


def test_repair_existing_data_defs_handles_multiple_replacements(tmp_path):
    binary = _fake_binary()
    defs = tmp_path / "data_defs.c"
    defs.write_text(
        "const unsigned char DAT_00101010[16] = {0};\n"
        "const unsigned char DAT_00101020[16] = {0};\n",
        encoding="utf-8")
    (tmp_path / "globals.h").write_text(
        "extern const unsigned char DAT_00101010[16];\n"
        "extern const unsigned char DAT_00101020[16];\n",
        encoding="utf-8")
    usage = (
        "if (0xb < i) {}\n"
        "a = &DAT_00101010 + i * 4;\n"
        "b = &DAT_00101020 + (x % 6) * 8;\n"
    )

    repaired = lr.repair_existing_data_defs(tmp_path, binary, usage)

    assert {item["name"] for item in repaired} == {
        "DAT_00101010", "DAT_00101020"}
    text = defs.read_text(encoding="utf-8")
    assert "DAT_00101010[48]" in text
    assert "DAT_00101020[48]" in text
    assert "0xunsigned" not in text
