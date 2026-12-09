#!/usr/bin/env python3
"""Strict link-time symbol and data recovery from the original ELF.

Only real bytes from the input binary are emitted.  Missing functions,
intrinsics and symbols without sufficient size/address evidence remain
unresolved; this module never creates zero-data or function stubs.
"""

import argparse
import hashlib
import json
import platform
import re
import shlex
import struct
import subprocess
import sys
from functools import lru_cache
from pathlib import Path

import decompile_helper as dh
from orchestrator import to_wsl

SHT_NOBITS = 8
SHF_WRITE = 1
SHF_EXECINSTR = 4
SOURCE_NAME = "link_recovered_data.c"
INTRINSIC_SOURCE_NAME = "link_recovered_intrinsics.c"
INIT_SOURCE_NAME = "link_recovered_init.c"
SUPPORTED_INTRINSICS = ("SUB168", "ZEXT816", "SUB164")
DT_NULL = 0
DT_INIT = 12
DT_FINI = 13
DT_INIT_ARRAY = 25
DT_FINI_ARRAY = 26
DT_INIT_ARRAYSZ = 27
DT_FINI_ARRAYSZ = 28


def parse_address(name):
    """Extract an address from common Ghidra data symbol names."""
    patterns = (
        r"(?:DAT|UNK|unk)_?([0-9a-fA-F]{6,16})",
        r"PTR_DAT_([0-9a-fA-F]{6,16})",
        r"PTR_[A-Za-z0-9_]*?([0-9a-fA-F]{6,16})$",
        r"[A-Za-z]*Ram([0-9a-fA-F]{6,16})",
        r"switchD_.*_switchdataD_([0-9a-fA-F]{6,16})",
        r"^s_[A-Za-z0-9_]+_([0-9a-fA-F]{6,16})$",
    )
    for pattern in patterns:
        match = re.search(pattern, name)
        if match:
            return int(match.group(1), 16)
    return None


@lru_cache(maxsize=2)
def _usage_size_index(text, pointer_size):
    sizes = {}

    def offer(name, size):
        sizes[name] = max(int(size), sizes.get(name, 0))

    for match in re.finditer(r"\b([A-Za-z_]\w*)\._(\d+)_(\d+)_", text):
        offer(match.group(1), int(match.group(2)) + int(match.group(3)))
    for match in re.finditer(
            r"\(\s*char\s*\*\s*\)\s*([A-Za-z_]\w*)\s*\+\s*(0x[0-9a-fA-F]+|\d+)",
            text):
        offer(match.group(1), int(match.group(2), 0) + 1)
    for match in re.finditer(
            r"\b([A-Za-z_]\w*)\s*\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]",
            text):
        offer(match.group(1), int(match.group(2), 0) + 1)
    for match in re.finditer(r"\b([A-Za-z_]\w*)\s*=\s*&", text):
        offer(match.group(1), pointer_size)
    for match in re.finditer(r"\*\s*([A-Za-z_]\w*)\b", text):
        offer(match.group(1), pointer_size)
    return sizes


def infer_size_from_usage(name, text, pointer_size):
    """Infer a conservative minimum object size from real source usage."""
    size = _usage_size_index(text, pointer_size).get(name)
    if size:
        return size
    if name.startswith("PTR_") or "_PTR_" in name:
        return pointer_size
    return None


def infer_switch_table_size(name, text, pointer_size):
    """Infer a jump-table array size from an indexed loop bound."""
    for match in re.finditer(
            r"&\s*" + re.escape(name) + r"\s*\)\s*\[\s*([A-Za-z_]\w*)\s*\]",
            text):
        index_name = match.group(1)
        for pattern in (
                r"while\s*\(\s*" + re.escape(index_name)
                + r"\s*!=\s*(0x[0-9a-fA-F]+|\d+)\s*\)",
                r"while\s*\(\s*" + re.escape(index_name)
                + r"\s*<\s*(0x[0-9a-fA-F]+|\d+)\s*\)"):
            bound = re.search(pattern, text)
            if bound:
                return int(bound.group(1), 0) * pointer_size
    return None


@lru_cache(maxsize=2)
def _required_data_size_index(text, pointer_size):
    sizes = {}
    bounds = {}
    for guard in re.finditer(
            r"if\s*\(\s*(0x[0-9a-fA-F]+|\d+)\s*<\s*([A-Za-z_]\w*)\s*\)",
            text):
        index_name = guard.group(2)
        bounds[index_name] = max(
            int(guard.group(1), 0), bounds.get(index_name, -1))

    def offer(name, size):
        sizes[name] = max(int(size), sizes.get(name, 0))

    for match in re.finditer(
            r"&\s*([A-Za-z_]\w*)\s*\+[^;]*?\b([A-Za-z_]\w*)\b\s*\*\s*"
            r"(0x[0-9a-fA-F]+|\d+)",
            text):
        name, index_name, multiplier = match.groups()
        if index_name in bounds:
            offer(name, (bounds[index_name] + 1) * int(multiplier, 0))
    for match in re.finditer(
            r"&\s*([A-Za-z_]\w*)\s*\+[^;]*?\b[A-Za-z_]\w*\s*%\s*"
            r"(0x[0-9a-fA-F]+|\d+)\s*\)\s*\*\s*(0x[0-9a-fA-F]+|\d+)",
            text):
        offer(match.group(1), int(match.group(2), 0) * int(match.group(3), 0))
    for match in re.finditer(
            r"\b([A-Za-z_]\w*)\s*\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]",
            text):
        offer(match.group(1), int(match.group(2), 0) + 1)
    return sizes


def infer_required_data_size(name, text, pointer_size):
    """Infer array size from a guarded index expression such as
    ``if (0xb < i) ... &DAT_x + i * 4``.
    """
    return _required_data_size_index(text, pointer_size).get(name)


def repair_existing_data_defs(build_dir, binary, usage_text):
    """Grow undersized DAT_* definitions using real ELF bytes or real BSS."""
    build_dir = Path(build_dir)
    defs_path = build_dir / "data_defs.c"
    globals_path = build_dir / "globals.h"
    if not defs_path.is_file():
        return []
    text = defs_path.read_text(encoding="utf-8", errors="replace")
    globals_text = globals_path.read_text(
        encoding="utf-8", errors="replace") if globals_path.is_file() else ""
    repaired = []
    pointer_size = binary.get("pointer_size", 8)
    for match in reversed(list(re.finditer(
            r"(?m)^\s*(?:const\s+)?unsigned\s+char\s+"
            r"((?:DAT_)[0-9a-fA-F]+)\s*\[\s*(\d+)\s*\]"
            r"\s*(?:=\s*\{0\})?\s*;",
            text))):
        name = match.group(1)
        current_size = int(match.group(2))
        required = infer_required_data_size(name, usage_text, pointer_size)
        if not required or required <= current_size:
            continue
        address = int(name.split("_", 1)[1], 16)
        candidates = [address]
        if address >= 0x100000:
            candidates.append(address - 0x100000)
        raw = None
        section = None
        for candidate in candidates:
            section = binary.get("va_to_section", lambda _va: None)(candidate)
            offset = binary["va_to_offset"](candidate)
            if offset is not None:
                raw = dh.read_raw(binary, offset, required)
                if raw is not None:
                    break
        if section is not None and section.get("type") == SHT_NOBITS:
            replacement = "unsigned char %s[%d];" % (name, required)
            source = "elf-bss"
        elif raw is not None:
            body = ", ".join("0x%02x" % byte for byte in raw)
            replacement = "unsigned char %s[%d] = {%s};" % (
                name, required, body)
            source = "elf-bytes"
        else:
            continue
        text = text[:match.start()] + replacement + text[match.end():]
        globals_text = re.sub(
            r"extern\s+(?:const\s+)?unsigned\s+char\s+" + re.escape(name)
            + r"\s*\[[^\]]+\];",
            "extern unsigned char %s[%d];" % (name, required),
            globals_text)
        repaired.append({"name": name, "old_size": current_size,
                         "new_size": required, "source": source})
    if repaired:
        defs_path.write_text(text, encoding="utf-8")
        if globals_path.is_file():
            globals_path.write_text(globals_text, encoding="utf-8")
    return repaired


def _usage_text(build_dir, decomp_dir):
    parts = []
    for root in (build_dir, decomp_dir):
        if root and Path(root).is_dir():
            for path in Path(root).glob("*.c"):
                if path.name == "data_defs.c":
                    continue
                try:
                    parts.append(path.read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    pass
    return "\n".join(parts)


def infer_size_from_neighbors(address, known_addresses, pointer_size):
    """Infer scalar size only when the next data label is 1/2/4/8/16 bytes away."""
    if address is None:
        return None
    greater = sorted(value for value in known_addresses if value > address)
    if not greater:
        return None
    delta = greater[0] - address
    return delta if delta in (1, 2, 4, 8, 16) else None


def recover_symbol(binary, name, usage_text, known_addresses=None,
                   size_provider=None):
    """Return a real data entry for ``name`` or ``(None, reason)``."""
    pointer_size = binary.get("pointer_size", 8)
    meta = binary.get("object_meta", {}).get(name)
    if meta is None and name in binary.get("norm_syms", {}):
        meta = binary.get("object_meta", {}).get(name)
    if meta is not None:
        size = int(meta.get("size") or 0)
        if size <= 0:
            size = infer_size_from_usage(name, usage_text, pointer_size) or 0
        if size <= 0 and size_provider is not None:
            size = int(size_provider(meta.get("address")) or 0)
        if size <= 0:
            return None, "object-size-unknown"
        offset = meta.get("file_offset")
        section_type = meta.get("section_type")
        if section_type == SHT_NOBITS:
            raw = None
        else:
            raw = dh.read_raw(binary, offset, size)
            if raw is None:
                return None, "object-bytes-unmapped"
        return {
            "name": name,
            "address": meta.get("address"),
            "size": size,
            "raw": raw,
            "writable": bool(int(meta.get("section_flags") or 0) & SHF_WRITE),
            "source": "elf-symbol",
            "file_offset": offset,
        }, ""

    address = parse_address(name)
    if address is None and size_provider is not None:
        symbol_info = getattr(size_provider, "symbol_map", {}).get(name)
        if symbol_info is not None:
            if "Function" in str(symbol_info.get("type", "")):
                return None, "missing-function-definition"
            address = symbol_info.get("address")
    if address is None:
        return None, "not-an-elf-object-or-address-symbol"
    size = infer_size_from_usage(name, usage_text, pointer_size)
    if not size and name.startswith("switchD_"):
        size = infer_switch_table_size(name, usage_text, pointer_size)
    if not size:
        size = infer_size_from_neighbors(
            address, known_addresses or set(), pointer_size)
    if not size and size_provider is not None:
        size = int(size_provider(address) or 0)
    if not size:
        return None, "address-symbol-size-unknown"
    candidate_addresses = [address]
    if address >= 0x100000:
        candidate_addresses.append(address - 0x100000)
    for candidate in candidate_addresses:
        section = binary.get("va_to_section", lambda _va: None)(candidate)
        if section is not None and section.get("type") == SHT_NOBITS:
            return {
                "name": name,
                "address": address,
                "size": size,
                "raw": None,
                "writable": bool(int(section.get("flags") or 0) & SHF_WRITE),
                "source": "elf-address-bss",
                "file_offset": None,
            }, ""
        offset = binary["va_to_offset"](candidate)
        if offset is None:
            continue
        raw = dh.read_raw(binary, offset, size)
        if raw is None:
            continue
        writable = (bool(int(section.get("flags") or 0) & SHF_WRITE)
                    if section is not None else
                    name.startswith(("_DAT_", "uRam", "iRam", "pcRam")))
        return {
            "name": name,
            "address": address,
            "size": size,
            "raw": raw,
            "writable": writable,
            "source": "elf-address",
            "file_offset": offset,
        }, ""
    return None, "address-not-file-backed"


def _decomp_function_map(decomp_dir):
    result = {}
    if not decomp_dir:
        return result
    for path in Path(decomp_dir).glob("*.c"):
        text = path.read_text(encoding="utf-8", errors="replace")
        text = dh.sanitize_qualified_names(text)
        name_match = re.search(r"(?m)^// Function:\s*([A-Za-z_]\w*)", text)
        addr_match = re.search(r"(?m)^// Address:\s*([0-9a-fA-F]+)", text)
        definition = re.search(
            r"(?m)^\s*[A-Za-z_][\w\s\*\[\]]*?\b([A-Za-z_]\w*)\s*"
            r"\([^;{}]*\)\s*\{", text)
        if addr_match and (definition or name_match):
            result[int(addr_match.group(1), 16)] = (
                definition.group(1) if definition else name_match.group(1))
    return result


def _dynamic_init_targets(binary, function_map):
    """Return ELF init/fini function addresses mapped to real symbol names."""
    dynamic = binary.get("dynamic") or {}
    targets = []
    for tag, fallback in ((DT_INIT, "_DT_INIT"), (DT_FINI, "_DT_FINI")):
        address = dynamic.get(tag)
        if address:
            targets.append((int(address), fallback))
    pointer_size = int(binary.get("pointer_size") or 8)
    endian = binary.get("endian", "<")
    fmt = endian + ("Q" if pointer_size == 8 else "I")
    raw_data = binary.get("data") or b""
    for array_tag, size_tag, prefix in (
            (DT_INIT_ARRAY, DT_INIT_ARRAYSZ, "_INIT_"),
            (DT_FINI_ARRAY, DT_FINI_ARRAYSZ, "_FINI_")):
        array_address = dynamic.get(array_tag)
        array_size = int(dynamic.get(size_tag) or 0)
        if not array_address or not array_size:
            continue
        offset = binary.get("va_to_offset", lambda _va: None)(array_address)
        if offset is None and array_address >= 0x100000:
            offset = binary.get("va_to_offset", lambda _va: None)(
                array_address - 0x100000)
        if offset is None:
            continue
        for index, pos in enumerate(range(offset, offset + array_size,
                                           pointer_size)):
            if pos + pointer_size > len(raw_data):
                break
            value = struct.unpack_from(fmt, raw_data, pos)[0]
            name = function_map.get(value + 0x100000)
            if name is None:
                name = function_map.get(value)
            targets.append((int(value), name or (prefix + str(index))))
    return targets


def recover_dynamic_init_functions(binary, function_map, size_provider=None):
    """Recover real init functions from PT_DYNAMIC and Ghidra decompilation."""
    decompile = getattr(size_provider, "decompile_function", None)
    if decompile is None:
        return {}
    result = {}
    for address, fallback_name in _dynamic_init_targets(binary, function_map):
        ghidra_address = address + 0x100000 if address < 0x100000 else address
        name = function_map.get(ghidra_address) or fallback_name
        code = decompile(ghidra_address)
        if not code:
            continue
        code = code.replace("\r\n", "\n").replace("\r", "\n")
        if "__gmon_start__" in code:
            code = re.sub(r"\b__gmon_start__\s*\(\s*\)\s*;",
                          "if (__gmon_start__) __gmon_start__();", code)
            if not re.search(r"\bextern\s+void\s+__gmon_start__\b", code):
                code = ("extern void __gmon_start__(void) "
                        "__attribute__((weak));\n" + code)
        result[name] = {
            "name": name,
            "address": ghidra_address,
            "code": code.strip() + "\n",
            "source": "elf-dynamic-ghidra",
        }
    return result


def render_init_functions(entries):
    lines = [
        "/* Auto-generated by plugins/link_repair.py.",
        " * Real init functions recovered from ELF PT_DYNAMIC and Ghidra.",
        " * No empty or synthetic function stubs are generated. */",
        "",
    ]
    for entry in entries:
        lines.append(entry["code"].rstrip())
        lines.append("")
    return "\n".join(lines) + "\n"


def append_init_functions(build_dir, entries):
    build_dir = Path(build_dir)
    path = build_dir / INIT_SOURCE_NAME
    existing = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
    known = set(re.findall(r"(?m)^// Function:\s*([A-Za-z_]\w*)", existing))
    fresh = [entry for entry in entries if entry["name"] not in known]
    if not fresh:
        return False
    path.write_text(existing + render_init_functions(fresh), encoding="utf-8")
    return True


def _symbol_targets(binary, function_map=None):
    targets = []
    for name, meta in (binary.get("func_meta") or {}).items():
        targets.append((int(meta.get("address") or 0),
                        int(meta.get("size") or 0), name))
    for name, meta in (binary.get("object_meta") or {}).items():
        targets.append((int(meta.get("address") or 0),
                        int(meta.get("size") or 0), name))
    for address, name in (function_map or {}).items():
        targets.append((address, 0, name))
        if address >= 0x100000:
            targets.append((address - 0x100000, 0, name))
    return targets


def _expand_pointer_targets(entries, binary, function_map):
    """Create real data symbols for file-backed pointers emitted as raw bytes."""
    pointer_size = int(binary.get("pointer_size") or 8)
    endian = binary.get("endian", "<")
    fmt = endian + ("Q" if pointer_size == 8 else "I")
    known = {address for address, _size, _name in _symbol_targets(
        binary, function_map)}
    known_names = {entry["name"] for entry in entries}
    expanded = []
    for entry in entries:
        raw = entry.get("raw")
        if not raw:
            continue
        for offset in range(0, len(raw) - pointer_size + 1, pointer_size):
            value = struct.unpack_from(fmt, raw, offset)[0]
            if value in known:
                continue
            section = binary.get("va_to_section", lambda _va: None)(value)
            if section is None or int(section.get("flags") or 0) & SHF_EXECINSTR:
                continue
            file_offset = binary.get("va_to_offset", lambda _va: None)(value)
            if file_offset is None:
                continue
            name = "DAT_%08x" % value
            if name in known_names:
                function_map[value] = name
                known.add(value)
                continue
            size = 1
            raw_data = binary.get("data") or b""
            for end in range(value, min(value + 256,
                                        value + len(raw_data) - file_offset)):
                byte = raw_data[file_offset + end - value]
                if byte == 0:
                    size = end - value + 1
                    break
            target_raw = dh.read_raw(binary, file_offset, size)
            if target_raw is None:
                continue
            expanded.append({
                "name": name,
                "address": value,
                "size": size,
                "raw": target_raw,
                "writable": bool(int(section.get("flags") or 0) & SHF_WRITE),
                "source": "elf-pointer-target",
                "file_offset": file_offset,
            })
            function_map[value] = name
            known.add(value)
            known_names.add(name)
    return expanded


def _raw_lines(raw, binary, function_map=None):
    if raw is None:
        return []
    pointer_size = int(binary.get("pointer_size") or 8)
    endian = binary.get("endian", "<")
    targets = _symbol_targets(binary, function_map)
    lines = []
    offset = 0
    while offset < len(raw):
        remaining = len(raw) - offset
        if remaining >= pointer_size:
            value = struct.unpack_from(endian + ("Q" if pointer_size == 8 else "I"),
                                       raw, offset)[0]
            target = None
            for address, size, name in targets:
                if value == address or (size and address <= value < address + size):
                    target = (name, value - address)
                    break
            if target is not None:
                directive = ".quad" if pointer_size == 8 else ".long"
                lines.append("    " + json.dumps(
                    "%s %s+%d\n" % (directive, target[0], target[1])))
                offset += pointer_size
                continue
        chunk = raw[offset:offset + min(16, remaining)]
        lines.append("    " + json.dumps(
            ".byte " + ",".join("0x%02x" % byte for byte in chunk) + "\n"))
        offset += len(chunk)
    return lines


def render_recovered_c(entries, binary=None, function_map=None):
    lines = [
        "/* Auto-generated by plugins/link_repair.py.",
        " * Strict recovery: every byte comes from the original ELF.",
        " * No zero-data or function stubs are generated here. */",
        "",
    ]
    for entry in entries:
        name = entry["name"]
        size = int(entry["size"])
        if entry["raw"] is None:
            section = ".bss"
        elif entry["writable"]:
            section = ".data"
        else:
            section = ".rodata"
        lines.append("__asm__(")
        lines.append("  " + json.dumps(".section %s\n" % section))
        lines.append("  " + json.dumps(".globl %s\n" % name))
        lines.append("  " + json.dumps(".type %s, @object\n" % name))
        lines.append("  " + json.dumps(".balign 16\n"))
        lines.append("  " + json.dumps("%s:\n" % name))
        if entry["raw"] is None:
            lines.append("  " + json.dumps(".zero %d\n" % size))
        else:
            lines.extend(_raw_lines(entry["raw"], binary or {}, function_map))
        lines.append("  " + json.dumps(".size %s, %d\n" % (name, size)))
        lines.append(");")
        lines.append("")
    lines.append('__asm__(".section .note.GNU-stack,\\"\\",@progbits\\n");')
    return "\n".join(lines) + "\n"


def read_recovered_names(path):
    path = Path(path)
    if not path.is_file():
        return set()
    return set(re.findall(r"\.globl\s+([A-Za-z_]\w*)", path.read_text(
        encoding="utf-8", errors="replace")))


def append_recovered(build_dir, entries, binary=None, function_map=None):
    build_dir = Path(build_dir)
    path = build_dir / SOURCE_NAME
    existing = read_recovered_names(path)
    fresh = [entry for entry in entries if entry["name"] not in existing]
    if not fresh:
        return False
    old = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
    path.write_text(old + render_recovered_c(fresh, binary, function_map),
                    encoding="utf-8")
    return True


def add_source_to_makefile(build_dir, source_name=SOURCE_NAME):
    build_dir = Path(build_dir)
    path = build_dir / "Makefile"
    text = path.read_text(encoding="utf-8", errors="replace")
    match = re.search(r"(?m)^SRCS\s*=\s*(.+)$", text)
    if not match:
        raise RuntimeError("Makefile has no simple SRCS assignment")
    if source_name in match.group(1).split():
        return False
    new_line = "SRCS = %s %s" % (match.group(1).strip(), source_name)
    path.write_text(text[:match.start()] + new_line + text[match.end():],
                    encoding="utf-8")
    return True


def render_intrinsics(names):
    lines = [
        "/* Auto-generated by plugins/link_repair.py.",
        " * Strong ABI-level implementations for known Ghidra intrinsics.",
        " * Existing decompiled objects pass the low/high 64-bit halves in",
        " * RDI/RDX and the byte offset in ESI. */",
        "",
    ]
    if "SUB168" in names:
        lines += [
            "__asm__(",
            "  \".globl SUB168\\n\"",
            "  \".type SUB168, @function\\n\"",
            "  \"SUB168:\\n\"",
            "  \"  test %esi,%esi\\n\"",
            "  \"  jne 1f\\n\"",
            "  \"  mov %rdi,%rax\\n\"",
            "  \"  ret\\n\"",
            "  \"1:\\n\"",
            "  \"  mov %rdx,%rax\\n\"",
            "  \"  ret\\n\"",
            "  \".size SUB168,.-SUB168\\n\"",
            ");",
            "",
        ]
    if "ZEXT816" in names:
        lines += [
            "__asm__(",
            "  \".globl ZEXT816\\n\"",
            "  \".type ZEXT816, @function\\n\"",
            "  \"ZEXT816:\\n\"",
            "  \"  mov %rdi,%rax\\n\"",
            "  \"  xor %edx,%edx\\n\"",
            "  \"  ret\\n\"",
            "  \".size ZEXT816,.-ZEXT816\\n\"",
            ");",
            "",
        ]
    if "SUB164" in names:
        lines += [
            "__asm__(",
            "  \".globl SUB164\\n\"",
            "  \".type SUB164, @function\\n\"",
            "  \"SUB164:\\n\"",
            "  \"  test %esi,%esi\\n\"",
            "  \"  jne 1f\\n\"",
            "  \"  mov %edi,%eax\\n\"",
            "  \"  ret\\n\"",
            "  \"1:\\n\"",
            "  \"  mov %edx,%eax\\n\"",
            "  \"  ret\\n\"",
            "  \".size SUB164,.-SUB164\\n\"",
            ");",
            "",
        ]
    return "\n".join(lines) + "\n"


def append_intrinsics(build_dir, names):
    build_dir = Path(build_dir)
    path = build_dir / INTRINSIC_SOURCE_NAME
    existing = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
    fresh = [name for name in names if name not in existing]
    if not fresh:
        return False
    path.write_text(existing + render_intrinsics(fresh), encoding="utf-8")
    return True


def run_make(build_dir):
    if platform.system() == "Windows":
        command = ["wsl", "-e", "bash", "-lc",
                   "make -C %s -k -j4" % shlex.quote(to_wsl(build_dir))]
    else:
        command = ["make", "-C", str(build_dir), "-k", "-j4"]
    proc = subprocess.run(command, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True,
                          encoding="utf-8", errors="replace")
    return proc.returncode, proc.stdout or ""


def parse_undefined(output):
    return set(re.findall(
        r"undefined reference to\s+[`'‘’\"]([^`'‘’\"]+)[`'‘’\"]", output))


def open_ghidra_size_provider(binary_path, ghidra_dir=None,
                              project_dir=None, project_name=None):
    """Open an existing Ghidra project and return ``(provider, cleanup)``."""
    import decompile_binary as db

    binary_path = Path(binary_path)
    project_dir = Path(project_dir or binary_path.parent)
    project_name = project_name or (binary_path.name + "_ghidra_decomp")
    project_path = project_dir / (project_name + ".rep")
    if not project_path.is_dir():
        return None, None
    ghidra_dir = ghidra_dir or db.find_ghidra_install()
    if not ghidra_dir:
        return None, None
    db.start_ghidra(str(ghidra_dir), verbose=False)
    project, program, primary = db.load_binary(
        str(binary_path), project_dir=str(project_dir),
        project_name=project_name, reuse=True)
    from ghidra.app.decompiler import DecompInterface, DecompileOptions
    decompiler = DecompInterface()
    decompiler.setOptions(DecompileOptions())
    decompiler.openProgram(program)

    symbol_map = {}
    for symbol in program.getSymbolTable().getAllSymbols(True):
        name = symbol.getName()
        if name:
            symbol_map[name] = {
                "address": int(symbol.getAddress().getOffset()),
                "type": str(symbol.getSymbolType()),
            }

    def provider(address):
        if address is None:
            return None
        try:
            addr = program.getAddressFactory().getAddress(hex(int(address)))
            data = program.getListing().getDataAt(addr)
            return int(data.getLength()) if data is not None else None
        except Exception:
            return None

    def decompile_function(address):
        try:
            addr = program.getAddressFactory().getAddress(hex(int(address)))
            func = program.getFunctionManager().getFunctionAt(addr)
            if func is None:
                return None
            result = decompiler.decompileFunction(func, 60, None)
            if result is None or not result.decompileCompleted():
                return None
            return dh.sanitize_qualified_names(
                result.getDecompiledFunction().getC())
        except Exception:
            return None

    provider.symbol_map = symbol_map
    provider.decompile_function = decompile_function

    def cleanup():
        try:
            decompiler.dispose()
        finally:
            try:
                primary.close()
            finally:
                project.close()

    return provider, cleanup


def repair_link_data(binary_path, build_dir, decomp_dir=None, max_rounds=10,
                     report_path=None, ghidra_dir=None, project_dir=None,
                     project_name=None, use_ghidra=True):
    binary_path = Path(binary_path)
    build_dir = Path(build_dir)
    binary = dh.parse_elf(binary_path)
    if binary is None:
        report = {"ok": False, "error": "unsupported or stripped ELF without symbol table"}
        if report_path:
            Path(report_path).write_text(json.dumps(report, indent=2) + "\n",
                                         encoding="utf-8")
        return report

    size_provider = None
    cleanup = None
    if use_ghidra:
        try:
            size_provider, cleanup = open_ghidra_size_provider(
                binary_path, ghidra_dir, project_dir, project_name)
        except Exception:
            size_provider, cleanup = None, None

    makefile_path = build_dir / "Makefile"
    makefile_text = (makefile_path.read_text(encoding="utf-8", errors="replace")
                     if makefile_path.is_file() else "")
    for generated_name in (SOURCE_NAME, INTRINSIC_SOURCE_NAME, INIT_SOURCE_NAME):
        generated_path = build_dir / generated_name
        if generated_name in makefile_text and not generated_path.exists():
            generated_path.write_text(
                "/* Empty translation unit pending strict ELF recovery. */\n",
                encoding="utf-8")
    usage_text = _usage_text(build_dir, decomp_dir)
    function_map = _decomp_function_map(decomp_dir)
    for definition_file in ("data_defs.c", "globals.h"):
        path = build_dir / definition_file
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for name in re.findall(r"\b(?:DAT|UNK)_[0-9a-fA-F]{6,16}\b", text):
            address = parse_address(name)
            if address is not None:
                function_map.setdefault(address, name)
    repaired_existing = repair_existing_data_defs(
        build_dir, binary, usage_text)
    recovered = {}
    written_intrinsics = set()
    dynamic_init = recover_dynamic_init_functions(
        binary, function_map, size_provider=size_provider)
    recovered_init = {}
    unresolved = {}
    rounds = 0
    makefile_changed = False
    final_rc = 1
    for round_no in range(max_rounds):
        rounds = round_no + 1
        final_rc, output = run_make(build_dir)
        if final_rc == 0:
            break
        undefined = parse_undefined(output)
        if not undefined:
            break
        known_addresses = {
            address for address in (parse_address(name) for name in undefined)
            if address is not None
        }
        new_entries = []
        new_intrinsics = set()
        new_init = []
        for name in sorted(undefined):
            if name in recovered or name in binary.get("imported", set()):
                continue
            if name in dynamic_init:
                if name not in recovered_init:
                    new_init.append(dynamic_init[name])
                continue
            if name in SUPPORTED_INTRINSICS:
                if name not in written_intrinsics:
                    new_intrinsics.add(name)
                continue
            if name in binary.get("func_syms", set()):
                unresolved[name] = "missing-function-definition"
                continue
            entry, reason = recover_symbol(
                binary, name, usage_text, known_addresses,
                size_provider=size_provider)
            if entry is None:
                unresolved[name] = reason
                continue
            new_entries.append(entry)
        new_entries.extend(_expand_pointer_targets(
            new_entries, binary, function_map))
        if not new_entries and not new_intrinsics and not new_init:
            break
        if new_init:
            append_init_functions(build_dir, new_init)
            for entry in new_init:
                recovered_init[entry["name"]] = entry
            makefile_changed = add_source_to_makefile(
                build_dir, INIT_SOURCE_NAME) or makefile_changed
        if new_intrinsics:
            append_intrinsics(build_dir, new_intrinsics)
            written_intrinsics.update(new_intrinsics)
            makefile_changed = add_source_to_makefile(
                build_dir, INTRINSIC_SOURCE_NAME) or makefile_changed
        for entry in new_entries:
            raw = entry["raw"]
            entry["sha256"] = hashlib.sha256(raw).hexdigest() if raw is not None else ""
            recovered[entry["name"]] = entry
        append_recovered(build_dir, new_entries, binary, function_map)
        makefile_changed = add_source_to_makefile(build_dir) or makefile_changed

    if final_rc != 0:
        final_rc, output = run_make(build_dir)
        for name in sorted(parse_undefined(output)):
            unresolved.setdefault(name, "still-unresolved")
    if cleanup is not None:
        cleanup()
    serial_recovered = []
    for name in sorted(recovered):
        item = dict(recovered[name])
        raw = item.pop("raw", None)
        item["raw_hex"] = raw.hex() if raw is not None else None
        serial_recovered.append(item)
    report = {
        "ok": final_rc == 0,
        "binary": str(binary_path),
        "build_dir": str(build_dir),
        "source_file": str(build_dir / SOURCE_NAME),
        "makefile_changed": makefile_changed,
        "rounds": rounds,
        "recovered": serial_recovered,
        "repaired_existing": repaired_existing,
        "intrinsics": sorted(written_intrinsics),
        "init_functions": [recovered_init[name] for name in sorted(recovered_init)],
        "unresolved": unresolved,
    }
    if report_path:
        Path(report_path).write_text(json.dumps(report, indent=2) + "\n",
                                     encoding="utf-8")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("build_dir")
    parser.add_argument("--decomp-dir", default=None)
    parser.add_argument("--report", default=None)
    parser.add_argument("--max-rounds", type=int, default=10)
    parser.add_argument("--ghidra-dir", default=None)
    parser.add_argument("--project-dir", default=None)
    parser.add_argument("--project-name", default=None)
    parser.add_argument("--no-ghidra", action="store_true")
    args = parser.parse_args(argv)
    report = repair_link_data(
        args.binary, args.build_dir, args.decomp_dir, args.max_rounds,
        args.report, ghidra_dir=args.ghidra_dir,
        project_dir=args.project_dir, project_name=args.project_name,
        use_ghidra=not args.no_ghidra)
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    sys.exit(main())
