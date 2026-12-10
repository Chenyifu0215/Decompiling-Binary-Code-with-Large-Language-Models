#!/usr/bin/env python3
"""Error-driven ABI evidence expansion for compile-time signature conflicts."""

import json
import re
import sys
from pathlib import Path

import decompile_binary as db

ABI_ERROR_PATTERNS = (
    "conflicting types",
    "too many arguments",
    "too few arguments",
    "incompatible types",
    "declaration differs",
    "thunk_",
)


def is_abi_error(error):
    message = str(error.get("message", "")).lower()
    filename = str(error.get("file", "")).lower()
    return "thunk_" in filename or any(
        pattern in message for pattern in ABI_ERROR_PATTERNS)


def needs_abi_evidence(errors):
    return any(is_abi_error(error) for error in errors)


def select_abi_errors(errors, max_files=None):
    """Return one ABI error per source file without truncating the repair set."""
    selected = []
    seen = set()
    for error in errors:
        if not is_abi_error(error):
            continue
        filename = str(error.get("file", ""))
        if filename in seen:
            continue
        seen.add(filename)
        selected.append(error)
    return selected


def _source_address(text):
    match = re.search(r"(?m)^// Address:\s*([0-9a-fA-F]+)", text)
    return int(match.group(1), 16) if match else None


def _prototype_line(build_dir, symbol):
    path = Path(build_dir) / "function_prototypes.h"
    if not path.is_file():
        return ""
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if re.search(r"\b" + re.escape(symbol) + r"\s*\(", line):
            return line.strip()
    return ""


def _source_excerpt(text, symbol, context=10):
    lines = text.splitlines()
    selected = set()
    for index, line in enumerate(lines):
        if symbol in line:
            selected.update(range(max(0, index - context),
                                  min(len(lines), index + context + 1)))
    if not selected:
        return "\n".join(lines[:80])
    return "\n".join(lines[index] for index in sorted(selected))


_ARG_REGISTERS = ("RDI", "RSI", "RDX", "RCX", "R8", "R9")
_REGISTER_ALIASES = {
    "RAX": ("RAX", 64), "EAX": ("RAX", 32), "AX": ("RAX", 16), "AL": ("RAX", 8),
    "RBX": ("RBX", 64), "EBX": ("RBX", 32), "BX": ("RBX", 16), "BL": ("RBX", 8),
    "RCX": ("RCX", 64), "ECX": ("RCX", 32), "CX": ("RCX", 16), "CL": ("RCX", 8),
    "RDX": ("RDX", 64), "EDX": ("RDX", 32), "DX": ("RDX", 16), "DL": ("RDX", 8),
    "RSI": ("RSI", 64), "ESI": ("RSI", 32), "SI": ("RSI", 16), "SIL": ("RSI", 8),
    "RDI": ("RDI", 64), "EDI": ("RDI", 32), "DI": ("RDI", 16), "DIL": ("RDI", 8),
    "RBP": ("RBP", 64), "EBP": ("RBP", 32), "BP": ("RBP", 16), "BPL": ("RBP", 8),
    "RSP": ("RSP", 64), "ESP": ("RSP", 32), "SP": ("RSP", 16), "SPL": ("RSP", 8),
    "R8": ("R8", 64), "R8D": ("R8", 32), "R8W": ("R8", 16), "R8B": ("R8", 8),
    "R9": ("R9", 64), "R9D": ("R9", 32), "R9W": ("R9", 16), "R9B": ("R9", 8),
    "R10": ("R10", 64), "R10D": ("R10", 32), "R10W": ("R10", 16), "R10B": ("R10", 8),
    "R11": ("R11", 64), "R11D": ("R11", 32), "R11W": ("R11", 16), "R11B": ("R11", 8),
    "R12": ("R12", 64), "R12D": ("R12", 32), "R12W": ("R12", 16), "R12B": ("R12", 8),
    "R13": ("R13", 64), "R13D": ("R13", 32), "R13W": ("R13", 16), "R13B": ("R13", 8),
    "R14": ("R14", 64), "R14D": ("R14", 32), "R14W": ("R14", 16), "R14B": ("R14", 8),
    "R15": ("R15", 64), "R15D": ("R15", 32), "R15W": ("R15", 16), "R15B": ("R15", 8),
}


def _entry_parameter_names(source):
    match = re.search(
        r"([A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*\{", source, re.DOTALL)
    if not match:
        return []
    params = []
    for item in match.group(2).split(","):
        item = item.strip()
        if not item or item == "void":
            continue
        name = re.search(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*$", item)
        if name:
            params.append(name.group(1))
    return params


def _memory_expression(operand, state):
    match = re.search(
        r"(byte|word|dword|qword)\s+ptr\s*\[([^\]]+)\]", operand, re.IGNORECASE)
    if not match:
        return "unknown_memory"
    width = {"byte": 8, "word": 16, "dword": 32, "qword": 64}[
        match.group(1).lower()]
    inside = match.group(2).replace(" ", "")
    mem = re.fullmatch(r"([A-Za-z0-9]+)(?:([+-])(0x[0-9a-fA-F]+|\d+))?", inside)
    if not mem:
        return "unknown_memory"
    base = _REGISTER_ALIASES.get(mem.group(1).upper(), (mem.group(1), 64))[0]
    expression = state.get(base, base)
    if mem.group(2):
        expression += " %s %s" % (mem.group(2), mem.group(3))
    return "load%d(%s)" % (width, expression)


def _operand_expression(operand, state):
    operand = operand.strip()
    upper = operand.upper()
    if upper in _REGISTER_ALIASES:
        register, width = _REGISTER_ALIASES[upper]
        expression = state.get(register, register)
        if width == 32:
            return "zext32(%s)" % expression
        if width == 16:
            return "low16(%s)" % expression
        if width == 8:
            return "low8(%s)" % expression
        return expression
    if re.fullmatch(r"-?(?:0x[0-9a-fA-F]+|\d+)", operand):
        return operand
    if "PTR [" in upper:
        return _memory_expression(operand, state)
    return "unknown"


def _write_register(destination, expression):
    upper = destination.upper()
    if upper not in _REGISTER_ALIASES:
        return None
    register, width = _REGISTER_ALIASES[upper]
    if width == 32:
        expression = "zext32(%s)" % expression
    elif width == 16:
        expression = "low16(%s)" % expression
    elif width == 8:
        expression = "low8(%s)" % expression
    return register, expression


def _track_call_arguments(before, entry_params):
    state = {register: "unknown" for register in _ARG_REGISTERS}
    for index, register in enumerate(_ARG_REGISTERS):
        if index < len(entry_params):
            state[register] = entry_params[index]
    for item in before:
        text = item.get("text", "").strip()
        if not text:
            continue
        xor = re.match(r"XOR\s+([A-Za-z0-9]+)\s*,\s*([A-Za-z0-9]+)$", text, re.IGNORECASE)
        if xor and xor.group(1).upper() == xor.group(2).upper():
            written = _write_register(xor.group(1), "0")
            if written:
                state[written[0]] = written[1]
            continue
        movzx = re.match(r"MOVZX\s+([A-Za-z0-9]+)\s*,\s*(.+)$", text, re.IGNORECASE)
        if movzx:
            expression = _operand_expression(movzx.group(2), state)
            written = _write_register(movzx.group(1), expression)
            if written:
                state[written[0]] = written[1]
            continue
        lea = re.match(r"LEA\s+([A-Za-z0-9]+)\s*,\s*(\[.+\])$", text, re.IGNORECASE)
        if lea:
            inside = lea.group(2)[1:-1].replace(" ", "")
            mem = re.fullmatch(r"([A-Za-z0-9]+)(?:([+-])(0x[0-9a-fA-F]+|\d+))?", inside)
            expression = "unknown"
            if mem:
                base = _REGISTER_ALIASES.get(mem.group(1).upper(), (mem.group(1), 64))[0]
                expression = state.get(base, base)
                if mem.group(2):
                    expression += " %s %s" % (mem.group(2), mem.group(3))
            written = _write_register(lea.group(1), expression)
            if written:
                state[written[0]] = written[1]
            continue
        mov = re.match(r"MOV\s+([A-Za-z0-9]+)\s*,\s*(.+)$", text, re.IGNORECASE)
        if mov:
            expression = _operand_expression(mov.group(2), state)
            written = _write_register(mov.group(1), expression)
            if written:
                state[written[0]] = written[1]
    return {register: state.get(register, "unknown")
            for register in _ARG_REGISTERS}


_REGISTER_TOKEN_RE = re.compile(
    r"\b(?:RDI|EDI|DI|DIL|RSI|ESI|SI|SIL|RDX|EDX|DX|DL|"
    r"RCX|ECX|CX|CL|R8|R8D|R8W|R8B|R9|R9D|R9W|R9B)\b",
    re.IGNORECASE,
)


def _registers_in(text):
    return {
        _REGISTER_ALIASES[match.group(0).upper()][0]
        for match in _REGISTER_TOKEN_RE.finditer(text)
    }


def _split_operands(text):
    operands = []
    depth = 0
    current = []
    for char in text:
        if char in "[(":
            depth += 1
        elif char in "])":
            depth = max(0, depth - 1)
        if char == "," and depth == 0:
            operands.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    if current:
        operands.append("".join(current).strip())
    return operands


def _register_effects(text):
    """Return (reads, writes) for the argument registers in one instruction."""
    parts = text.strip().split(None, 1)
    if not parts:
        return set(), set()
    mnemonic = parts[0].upper()
    operands = _split_operands(parts[1]) if len(parts) > 1 else []
    reads = set()
    writes = set()

    def destination_registers(operand):
        if "[" in operand or "PTR" in operand.upper():
            return set()
        return _registers_in(operand)

    if mnemonic in {"MOV", "MOVZX", "MOVSX", "MOVSXD", "LEA"}:
        if len(operands) >= 2:
            destination, source = operands[0], operands[1]
            reads.update(_registers_in(source))
            if "[" in destination or "PTR" in destination.upper():
                reads.update(_registers_in(destination))
            else:
                writes.update(destination_registers(destination))
        return reads, writes

    if mnemonic == "XOR" and len(operands) == 2:
        destination, source = operands
        if destination.replace(" ", "").upper() == source.replace(" ", "").upper():
            writes.update(destination_registers(destination))
        else:
            reads.update(_registers_in(destination))
            reads.update(_registers_in(source))
            writes.update(destination_registers(destination))
        return reads, writes

    if mnemonic in {"ADD", "SUB", "AND", "OR", "ADC", "SBB"}:
        reads.update(_registers_in(" ".join(operands)))
        if operands:
            writes.update(destination_registers(operands[0]))
        return reads, writes

    if mnemonic in {"CMP", "TEST"}:
        reads.update(_registers_in(" ".join(operands)))
        return reads, writes

    if mnemonic in {"INC", "DEC", "NEG", "NOT"}:
        if operands:
            reads.update(_registers_in(operands[0]))
            writes.update(destination_registers(operands[0]))
        return reads, writes

    if mnemonic == "POP":
        if operands:
            writes.update(destination_registers(operands[0]))
        return reads, writes

    if mnemonic in {"PUSH", "JMP", "CALL"}:
        reads.update(_registers_in(" ".join(operands)))
        return reads, writes

    # Unknown instructions are conservative: any visible argument register is
    # treated as read rather than silently classifying a real parameter as unused.
    reads.update(_registers_in(" ".join(operands)))
    return reads, writes


def _entry_register_usage(instructions):
    """Classify SysV argument registers as used/unused before first overwrite."""
    usage = {register: "unknown" for register in _ARG_REGISTERS}
    for instruction in instructions:
        reads, writes = _register_effects(str(instruction.get("text", "")))
        for register in _ARG_REGISTERS:
            if usage[register] != "unknown":
                continue
            if register in reads:
                usage[register] = "used"
            elif register in writes:
                usage[register] = "unused"
    if instructions:
        for register in _ARG_REGISTERS:
            if usage[register] == "unknown":
                usage[register] = "unused"
    return usage


def _parameter_evidence(ghidra, xrefs):
    usage = (ghidra or {}).get("entry_register_usage", {})
    call_xrefs = [xref for xref in xrefs
                  if "CALL" in str(xref.get("type", "")).upper()]
    uniformly_set = {}
    for register in _ARG_REGISTERS:
        values = [str((xref.get("call_arguments") or {}).get(register, "unknown"))
                  for xref in call_xrefs]
        if values and all(value not in ("", "unknown") for value in values):
            if len(set(values)) == 1:
                uniformly_set[register] = values[0]
    unused = [
        {"register": register, "call_argument": expression,
         "reason": "uniformly-set-but-not-read-at-entry"}
        for register, expression in uniformly_set.items()
        if usage.get(register) == "unused"
    ]
    return {
        "entry_register_usage": usage,
        "uniformly_set_registers": uniformly_set,
        "unused_parameters": unused,
        "call_site_count": len(call_xrefs),
    }


def _call_site_groups(xrefs):
    groups = {}
    for xref in xrefs:
        if "CALL" not in str(xref.get("type", "")).upper():
            continue
        filename = str(xref.get("file", ""))
        arguments = xref.get("call_arguments") or {}
        key = (filename, json.dumps(arguments, ensure_ascii=False, sort_keys=True))
        group = groups.setdefault(key, {
            "id": "",
            "files": [],
            "xref_addresses": [],
            "call_arguments": arguments,
        })
        if filename and filename not in group["files"]:
            group["files"].append(filename)
        address = str(xref.get("address", ""))
        if address and address not in group["xref_addresses"]:
            group["xref_addresses"].append(address)
    result = []
    for index, group in enumerate(groups.values(), 1):
        group["id"] = "call_site_group_%d" % index
        group["files"].sort()
        result.append(group)
    return result


def _function_evidence(program, address):
    listing = program.getListing()
    function = program.getFunctionManager().getFunctionAt(address)
    if function is None:
        return {}
    instructions = []
    for instruction in listing.getInstructions(function.getBody(), True):
        instructions.append({
            "address": hex(instruction.getAddress().getOffset()),
            "text": instruction.toString(),
        })
    result = {
        "name": function.getName(),
        "address": hex(function.getEntryPoint().getOffset()),
        "signature": str(function.getSignature()),
        "calling_convention": function.getCallingConventionName(),
        "return_type": str(function.getReturn().getDataType()),
        "parameters": [
            {"name": param.getName(), "type": str(param.getDataType()),
             "length": param.getLength()}
            for param in function.getParameters()
        ],
        "instructions": instructions,
        "entry_register_usage": _entry_register_usage(instructions),
    }
    if len(instructions) == 1:
        match = re.search(r"JMP\s+(0x[0-9a-fA-F]+)",
                          instructions[0]["text"], re.IGNORECASE)
        if match:
            target_address = program.getAddressFactory().getAddress(match.group(1))
            target = program.getFunctionManager().getFunctionAt(target_address)
            if target is not None:
                result["thunk_target"] = _function_evidence(
                    program, target_address)
                result["entry_register_usage"] = result["thunk_target"].get(
                    "entry_register_usage", result["entry_register_usage"])
    return result


def _xref_evidence(program, build_dir, address, symbol):
    listing = program.getListing()
    references = program.getReferenceManager().getReferencesTo(address)
    result = []
    for reference in references:
        from_address = reference.getFromAddress()
        before = []
        instruction = listing.getInstructionBefore(from_address)
        for _ in range(24):
            if instruction is None:
                break
            before.append({
                "address": hex(instruction.getAddress().getOffset()),
                "text": instruction.toString(),
            })
            instruction = listing.getInstructionBefore(instruction.getAddress())
        before.reverse()
        containing = program.getFunctionManager().getFunctionContaining(from_address)
        source = ""
        if containing is not None:
            path = Path(build_dir) / (containing.getName() + ".c")
            if path.is_file():
                source = _source_excerpt(
                    path.read_text(encoding="utf-8", errors="replace"),
                    symbol, context=8)
        entry_params = _entry_parameter_names(source)
        result.append({
            "address": hex(from_address.getOffset()),
            "type": str(reference.getReferenceType()),
            "file": (containing.getName() + ".c") if containing is not None else "",
            "entry_parameters": entry_params,
            "call_arguments": _track_call_arguments(before, entry_params),
            "before": before,
            "source": source,
        })
    return result


def build_abi_evidence(binary, build_dir, errors, ghidra_dir=None,
                       project_dir=None, project_name=None):
    build_dir = Path(build_dir)
    binary = Path(binary)
    project_dir = Path(project_dir or binary.parent)
    project_name = project_name or (binary.name + "_ghidra_decomp")
    project_path = project_dir / (project_name + ".rep")
    evidence = {
        "kind": "abi-evidence",
        "project_available": project_path.is_dir(),
        "errors": [],
    }
    if not project_path.is_dir():
        for error in errors:
            filename = str(error.get("file", ""))
            symbol = Path(filename).stem
            path = build_dir / filename
            source = path.read_text(encoding="utf-8", errors="replace") \
                if path.is_file() else ""
            evidence["errors"].append({
                "error": error,
                "function": {
                    "name": symbol,
                    "address": _source_address(source),
                    "prototype": _prototype_line(build_dir, symbol),
                    "source": source,
                },
            })
        return evidence

    ghidra_dir = ghidra_dir or db.find_ghidra_install()
    if not ghidra_dir:
        return evidence
    db.start_ghidra(str(ghidra_dir), verbose=False)
    project, program, primary = db.load_binary(
        str(binary), project_dir=str(project_dir),
        project_name=project_name, reuse=True)
    try:
        for error in errors:
            filename = str(error.get("file", ""))
            symbol = Path(filename).stem
            path = build_dir / filename
            source = path.read_text(encoding="utf-8", errors="replace") \
                if path.is_file() else ""
            address = _source_address(source)
            item = {
                "error": error,
                "function": {
                    "name": symbol,
                    "address": address,
                    "prototype": _prototype_line(build_dir, symbol),
                    "source": source,
                },
            }
            if address is not None:
                ghidra_address = program.getAddressFactory().getAddress(
                    hex(address))
                item["ghidra"] = _function_evidence(program, ghidra_address)
                item["xrefs"] = _xref_evidence(
                    program, build_dir, ghidra_address, symbol)
                item["parameter_evidence"] = _parameter_evidence(
                    item.get("ghidra"), item.get("xrefs", []))
                item["call_site_groups"] = _call_site_groups(
                    item.get("xrefs", []))
            evidence["errors"].append(item)
    finally:
        primary.close()
        project.close()
    required = set()
    for item in evidence["errors"]:
        symbol = item.get("function", {}).get("name", "")
        for xref in item.get("xrefs", []):
            source = str(xref.get("source", ""))
            ref_type = str(xref.get("type", ""))
            filename = str(xref.get("file", ""))
            if filename and (symbol + "(" in source or "CALL" in ref_type.upper()):
                required.add(filename)
    evidence["required_call_site_files"] = sorted(required)
    return evidence


def _truncate_middle(text, limit):
    if len(text) <= limit:
        return text
    head = max(1, limit // 5)
    tail = limit - head
    return (text[:head] + "\n/* ... truncated ... */\n" + text[-tail:])


def compact_abi_evidence(evidence, max_source_chars=12000,
                         max_instructions=300, max_xrefs=8):
    """Bound LLM payload size while retaining ABI-relevant evidence."""
    compact = {key: value for key, value in evidence.items() if key != "errors"}
    compact["errors"] = []
    for item in evidence.get("errors", []):
        copied = dict(item)
        function = dict(item.get("function") or {})
        source = str(function.get("source") or "")
        source = _truncate_middle(source, max_source_chars)
        function["source"] = source
        copied["function"] = function

        ghidra = item.get("ghidra")
        if isinstance(ghidra, dict):
            ghidra = dict(ghidra)
            instructions = ghidra.get("instructions") or []
            ghidra["entry_instructions"] = instructions[:64]
            if len(instructions) > max_instructions:
                head = max_instructions // 2
                tail = max_instructions - head
                ghidra["instructions"] = (
                    instructions[:head] + instructions[-tail:])
            copied["ghidra"] = ghidra

        xrefs = []
        xref_items = item.get("xrefs") or []
        if not evidence.get("request_group") or max_xrefs < 8:
            xref_items = xref_items[:max_xrefs]
        for xref in xref_items:
            xref = dict(xref)
            source = str(xref.get("source") or "")
            if len(source) > max_source_chars:
                source = source[:max_source_chars] + "\n/* ... truncated ... */"
            xref["source"] = source
            xrefs.append(xref)
        if xrefs:
            copied["xrefs"] = xrefs
        compact["errors"].append(copied)
    return compact


def iter_abi_request_groups(evidence):
    """Yield one symbol/call-site group per independently closable request."""
    items = evidence.get("errors") or []
    if not items:
        yield evidence
        return
    for item in items:
        groups = item.get("call_site_groups") or [{
            "id": "no-call-sites",
            "files": [],
            "xref_addresses": [],
            "call_arguments": {},
        }]
        for group in groups:
            grouped_item = dict(item)
            allowed = set(group.get("xref_addresses") or [])
            if "xrefs" in item:
                grouped_item["xrefs"] = [
                    xref for xref in item.get("xrefs", [])
                    if str(xref.get("address", "")) in allowed
                ]
            grouped = {key: value for key, value in evidence.items()
                       if key != "errors"}
            grouped["errors"] = [grouped_item]
            grouped["required_call_site_files"] = list(group.get("files") or [])
            grouped["request_group"] = dict(group)
            grouped["request_group"]["symbol"] = item.get(
                "function", {}).get("name", "")
            yield grouped


def _call_argument_lists(text, symbol):
    pattern = re.compile(r"\b" + re.escape(symbol) + r"\s*\(")
    result = []
    for match in pattern.finditer(text):
        opening = match.end() - 1
        depth = 0
        quote = None
        closing = None
        for index in range(opening, len(text)):
            char = text[index]
            if quote:
                if char == "\\":
                    continue
                if char == quote:
                    quote = None
                continue
            if char in "\"'":
                quote = char
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    closing = index
                    break
        if closing is None:
            continue
        body = text[opening + 1:closing].strip()
        result.append([] if body in ("", "void") else _split_operands(body))
    return result


def _rejects_synthetic_zero_padding(patches, evidence):
    for item in evidence.get("errors", []):
        symbol = str(item.get("function", {}).get("name", ""))
        if not symbol:
            continue
        unused = (item.get("parameter_evidence") or {}).get(
            "unused_parameters", [])
        nonzero_unused = [entry for entry in unused
                          if str(entry.get("call_argument", "")).strip() != "0"]
        if not nonzero_unused:
            continue
        for patch in patches:
            if not isinstance(patch, dict) or patch.get("op") != "replace":
                continue
            old_calls = _call_argument_lists(str(patch.get("old", "")), symbol)
            new_calls = _call_argument_lists(str(patch.get("new", "")), symbol)
            for old_args, new_args in zip(old_calls, new_calls):
                added = new_args[len(old_args):]
                if added and all(argument.strip() == "0" for argument in added):
                    return True
    return False


def make_abi_request_batch(evidence, group_evidence_items, max_groups=6):
    """Combine up to ``max_groups`` independently closable groups into one request."""
    items = list(group_evidence_items)[:max_groups]
    batch = {key: value for key, value in evidence.items() if key != "errors"}
    batch["errors"] = []
    batch["request_groups"] = []
    for group_evidence in items:
        item = dict((group_evidence.get("errors") or [{}])[0])
        group = dict(group_evidence.get("request_group") or {})
        item["call_site_groups"] = [group]
        batch["errors"].append(item)
        batch["request_groups"].append(group)
    return batch


def iter_abi_request_batches(evidence, max_groups=6):
    """Yield bounded multi-group ABI request batches."""
    groups = list(iter_abi_request_groups(evidence))
    if not groups:
        yield evidence, []
        return
    for start in range(0, len(groups), max_groups):
        chunk = groups[start:start + max_groups]
        yield make_abi_request_batch(evidence, chunk, max_groups), chunk


def validate_abi_patches(patches, evidence):
    """Validate closure per touched symbol/call-site group, not all xrefs."""
    errors = []
    patched_files = {str(patch.get("file", "")) for patch in patches
                     if isinstance(patch, dict)}
    for item in evidence.get("errors", []):
        symbol = str(item.get("function", {}).get("name", ""))
        definition_file = str(item.get("error", {}).get("file", ""))
        groups = item.get("call_site_groups")
        group_files = [set(group.get("files") or []) for group in (groups or [])
                       if group.get("files")]
        touched = (definition_file in patched_files
                   or any(files & patched_files for files in group_files))
        if not touched:
            continue
        if definition_file and definition_file not in patched_files:
            errors.append("missing definition file: %s" % definition_file)
        if "function_prototypes.h" not in patched_files:
            errors.append("missing function_prototypes.h")
        if groups is None:
            for filename in evidence.get("required_call_site_files", []):
                if filename not in patched_files:
                    errors.append("missing call-site file: %s" % filename)
            continue
        complete_groups = 0
        for group in groups or []:
            files = set(group.get("files") or [])
            if not files:
                continue
            hit = files & patched_files
            if hit and not files <= patched_files:
                missing = ", ".join(sorted(files - patched_files))
                errors.append(
                    "incomplete call-site group %s for %s: missing %s"
                    % (group.get("id", ""), symbol, missing))
            elif files <= patched_files:
                complete_groups += 1
        if group_files and complete_groups == 0:
            errors.append("no complete call-site group for symbol: %s" % symbol)
    if _rejects_synthetic_zero_padding(patches, evidence):
        errors.append("synthetic zero padding is forbidden; recover arguments "
                      "from binary evidence")
    return list(dict.fromkeys(errors))
