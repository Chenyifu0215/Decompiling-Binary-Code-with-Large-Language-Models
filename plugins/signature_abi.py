#!/usr/bin/env python3
"""ABI-oriented signature repairs: tail wrappers and noreturn call sites."""

from __future__ import annotations

import re
from pathlib import Path

_X64_REGS = ("RDI", "RSI", "RDX", "RCX", "R8", "R9")
_REG_ALIASES = {
    "EDI": "RDI", "ESI": "RSI", "EDX": "RDX", "ECX": "RCX",
    "R8D": "R8", "R9D": "R9",
}
_MOVE_RE = re.compile(r"^(MOV|XOR)\s+([A-Za-z0-9]+)\s*,\s*(.+?)\s*$", re.I)
_INT_RE = re.compile(r"^[+-]?(?:0x[0-9a-fA-F]+|\d+)$")


def canonical_reg(name):
    name = name.upper()
    return _REG_ALIASES.get(name, name)


def plan_tail_wrapper(target_types, moves):
    """Plan a wrapper signature from target parameter types and register moves.

    ``moves`` maps canonical destination registers to either a canonical source
    register or an integer constant.  Registers not present in ``moves`` are
    forwarded unchanged.  Returns a dict with ``params`` and ``call_args`` or
    ``None`` when the wrapper uses unsupported machinery.
    """
    if not target_types or len(target_types) > len(_X64_REGS):
        return None
    sources = []
    for index, reg in enumerate(_X64_REGS[:len(target_types)]):
        if reg not in moves:
            sources.append(("reg", index))
            continue
        source = moves[reg]
        if isinstance(source, int):
            sources.append(("const", source))
        elif source in _X64_REGS:
            sources.append(("reg", _X64_REGS.index(source)))
        else:
            return None

    used = sorted({source for kind, source in sources if kind == "reg"})
    if any(source >= len(target_types) for source in used):
        return None
    param_for_source = {source: index + 1 for index, source in enumerate(used)}
    params = []
    for source in used:
        type_name = target_types[source].rstrip()
        separator = "" if type_name.endswith(("*", "&")) else " "
        params.append("%s%sparam_%d" % (
            type_name, separator, param_for_source[source]))
    call_args = []
    for kind, source in sources:
        if kind == "const":
            call_args.append(str(source))
        else:
            call_args.append("param_%d" % param_for_source[source])
    return {"params": params, "call_args": call_args,
            "source_registers": used}


def _noncode_spans(text):
    spans = []
    index = 0
    while index < len(text):
        if text.startswith("//", index):
            end = text.find("\n", index)
            end = len(text) if end < 0 else end
            spans.append((index, end))
            index = end
        elif text.startswith("/*", index):
            end = text.find("*/", index + 2)
            end = len(text) if end < 0 else end + 2
            spans.append((index, end))
            index = end
        elif text[index] in "\"'":
            quote = text[index]
            end = index + 1
            while end < len(text):
                if text[end] == "\\":
                    end += 2
                elif text[end] == quote:
                    end += 1
                    break
                else:
                    end += 1
            spans.append((index, min(end, len(text))))
            index = end
        else:
            index += 1
    return spans


def _inside(spans, pos):
    return any(start <= pos < end for start, end in spans)


def _matching_paren(text, opening):
    depth = 0
    for index in range(opening, len(text)):
        if text[index] == "(":
            depth += 1
        elif text[index] == ")":
            depth -= 1
            if depth == 0:
                return index
    return None


def rewrite_zero_arg_noreturn_calls(text, names):
    """Remove arguments from direct calls to known zero-arg noreturn functions."""
    if not names:
        return text, 0
    spans = _noncode_spans(text)
    pattern = re.compile(r"\b(" + "|".join(re.escape(n) for n in sorted(names)) + r")\s*\(")
    output = []
    cursor = 0
    changed = 0
    for match in pattern.finditer(text):
        if _inside(spans, match.start()):
            continue
        line_start = text.rfind("\n", 0, match.start()) + 1
        prefix = text[line_start:match.start()]
        if re.match(r"^\s*(?:extern\s+)?[A-Za-z_][\w \*]*$", prefix):
            continue
        opening = match.end() - 1
        closing = _matching_paren(text, opening)
        if closing is None:
            continue
        if text[opening + 1:closing].strip():
            output.append(text[cursor:match.start()])
            output.append(match.group(1) + "()")
            cursor = closing + 1
            changed += 1
    output.append(text[cursor:])
    return "".join(output), changed


def _count_call_args(body):
    body = body.strip()
    if not body or body == "void":
        return 0
    depth = 0
    commas = 0
    for char in body:
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        elif char == "," and depth == 0:
            commas += 1
    return commas + 1


def _iter_calls(text):
    spans = _noncode_spans(text)
    pattern = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
    for match in pattern.finditer(text):
        if _inside(spans, match.start()):
            continue
        line_start = text.rfind("\n", 0, match.start()) + 1
        prefix = text[line_start:match.start()]
        if re.match(r"^\s*(?:extern\s+)?[A-Za-z_][\w \*]*$", prefix):
            continue
        opening = match.end() - 1
        closing = _matching_paren(text, opening)
        if closing is None:
            continue
        yield match.group(1), opening + 1, closing, text[opening + 1:closing]


def restore_regressed_caller_files(build_dir, backup_dir, changed_names):
    """Restore whole caller files when their own signature did not change."""
    import subprocess
    from orchestrator import parse_errors, to_wsl

    build_dir = Path(build_dir)
    backup_dir = Path(backup_dir or "")
    if not backup_dir.is_dir():
        return {"files": 0, "calls": 0}
    proc = subprocess.run(
        ["wsl", "make", "-C", to_wsl(build_dir), "-k", "-j"]
        if __import__("platform").system() == "Windows"
        else ["make", "-C", str(build_dir), "-k", "-j"],
        capture_output=True, text=True, encoding="utf-8", errors="replace")
    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    errors = [e for e in parse_errors(output) if e.get("kind") == "error"]
    changed = set(changed_names)
    files = []
    calls = 0
    for error in errors:
        message = error.get("message", "")
        if "too few arguments" not in message and "too many arguments" not in message:
            continue
        name = error.get("file", "")
        if not name or name in changed or name in files:
            continue
        source = backup_dir / name
        target = build_dir / name
        if source.is_file() and target.is_file():
            target.write_bytes(source.read_bytes())
            files.append(name)
            calls += 1
    return {"files": len(files), "calls": calls, "restored": files}


def normalize_noreturn_calls(build_dir, names):
    """Rewrite zero-arg noreturn calls in build/*.c; return statistics."""
    build_dir = Path(build_dir)
    files = 0
    calls = 0
    for path in sorted(build_dir.glob("*.c")):
        text = path.read_text(encoding="utf-8", errors="replace")
        updated, changed = rewrite_zero_arg_noreturn_calls(text, names)
        if changed:
            path.write_text(updated, encoding="utf-8")
            files += 1
            calls += changed
    return {"files": files, "calls": calls}


def iter_body_instructions(func, listing):
    iterator = listing.getInstructions(func.getEntryPoint(), True)
    while iterator.hasNext():
        instruction = iterator.next()
        if not func.getBody().contains(instruction.getAddress()):
            break
        yield instruction


def find_tail_jump_wrapper(func, program, listing):
    """Return (target, instructions) for a simple tail-jump wrapper."""
    instructions = [insn for insn in iter_body_instructions(func, listing)
                    if insn.getMnemonicString().upper() not in ("NOP", "ENDBR64")]
    if not instructions:
        return None
    last = instructions[-1]
    mnemonic = last.getMnemonicString().upper()
    if mnemonic != "JMP":
        return None
    fm = program.getFunctionManager()
    for ref in last.getReferencesFrom():
        if not (ref.getReferenceType().isJump() or ref.getReferenceType().isCall()):
            continue
        target = fm.getFunctionAt(ref.getToAddress())
        if target is not None and target != func:
            return target, instructions
    return None


def extract_wrapper_moves(instructions):
    """Extract supported register moves from a tail wrapper."""
    moves = {}
    for instruction in instructions[:-1]:
        match = _MOVE_RE.match(str(instruction))
        if not match:
            return None
        mnemonic, dest, source = match.groups()
        dest = canonical_reg(dest)
        if dest not in _X64_REGS:
            return None
        if mnemonic.upper() == "XOR":
            if canonical_reg(source) != dest:
                return None
            moves[dest] = 0
            continue
        if _INT_RE.match(source):
            moves[dest] = int(source, 0)
        else:
            source = canonical_reg(source)
            if source not in _X64_REGS:
                return None
            moves[dest] = source
    return moves


def discover_tail_wrapper_targets(program, target_names, listing):
    """Find tail wrappers before target signatures are known."""
    wrappers = []
    for func in program.getFunctionManager().getFunctions(True):
        found = find_tail_jump_wrapper(func, program, listing)
        if found is None:
            continue
        target, instructions = found
        if target.getName() not in target_names:
            continue
        moves = extract_wrapper_moves(instructions)
        if moves is None:
            continue
        wrappers.append({"wrapper": func, "target": target,
                         "instructions": instructions, "moves": moves})
    return wrappers


def discover_tail_wrappers(program, target_names, listing):
    """Find tail wrappers targeting the supplied function names."""
    wrappers = []
    for func in program.getFunctionManager().getFunctions(True):
        found = find_tail_jump_wrapper(func, program, listing)
        if found is None:
            continue
        target, instructions = found
        if target.getName() not in target_names:
            continue
        moves = extract_wrapper_moves(instructions)
        if moves is None:
            continue
        target_types = [str(param.getDataType()) for param in target.getParameters()]
        plan = plan_tail_wrapper(target_types, moves)
        if plan is None:
            continue
        wrappers.append({
            "wrapper": func,
            "target": target,
            "return_type": str(target.getReturnType()),
            "params": plan["params"],
            "call_args": plan["call_args"],
            "moves": moves,
        })
    return wrappers


def zero_arg_noreturn_names(program):
    """Names of functions that are both noreturn and zero-argument."""
    names = []
    for func in program.getFunctionManager().getFunctions(True):
        try:
            if func.hasNoReturn() and len(func.getParameters()) == 0:
                names.append(func.getName())
        except Exception:
            continue
    return names
