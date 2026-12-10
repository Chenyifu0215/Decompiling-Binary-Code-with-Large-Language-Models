#!/usr/bin/env python3
"""link_stage.py - M0 link gate for the static-decompile rebuild.

This script is the second half of M0: it takes a ``build_dir`` produced by
``decompile_helper.py`` (Makefile + ``*.c``/``*.o`` + ghidra headers), asks
``stubgen.py`` for weak stubs for sources that failed to compile, compiles the
stub translation units, and then links a ``rebuilt_stub.exe`` with
``-Wl,--no-undefined``.  When the first link fails, a small, bounded set of
linker-level repairs is attempted:

* ``main`` missing            -> generate ``stubgen/harness_main.c``
* real entry in the decompiled ``entry.c`` -> ``stubgen/harness_main.S``, a
  tail jump to the reconstructed main (M1; see :func:`write_entry_harness`)
* ``*Ram<hex>`` / ``switchD_..._switchdataD_...`` -> weak zero-filled data stubs
* ``SUB168`` / ``ZEXT816`` / ``SUB164`` -> weak compat implementations

M2 data overrides: ``<build_dir>/stubgen/data_overrides.json`` may contain
``{"defined": ["SYM", ...]}`` naming symbols that hand-written/recovered
sources (``stubgen/recovered*.S`` or ``.c``) define.  Those names are removed
from every generated stub file and excluded from all runtime fallbacks, so the
recovered definition is the only one; a missing or malformed file means "no
overrides".  The names are reported in ``data_overrides``.

Anything else is *not* guessed: it is reported in ``link_report.json`` and the
process exits with code 2.  The script never edits the Makefile, the generated
sources, or ``repair_pipeline.py``; all new artifacts live under
``<build_dir>/stubgen/`` plus the requested exe/report/map files.

Usage::

    python plugins/link_stage.py <build_dir> [--out-exe rebuilt_stub.exe]
                                             [--report link_report.json]

Relative ``--out-exe`` / ``--report`` paths are resolved inside ``build_dir``.
The report JSON contains the TEAM_PACKET 3.2 fields plus an
``unresolved_detail`` list of ``{name, count}`` entries.

M1 real entry: when the decompiled ``entry.c`` shows
``__libc_start_main(FUN_x, ...)``, ``main`` is a one-instruction assembly
tail jump to ``FUN_x`` (``stubgen/harness_main.S``) instead of the synthetic
``int main(void){return 0;}``, so the reconstructed program runs its real
entry with the original ``argc``/``argv``/``envp``.  ``entry_main`` and
``entry_source`` in the report record what was used (``""`` when synthetic).
``--no-real-entry`` forces the synthetic main (stress sets).

Exit codes: 0 = linked, 2 = unresolved symbols, 1 = other error.

The ``LINK_STAGE_STUBGEN`` environment variable is an internal test hook that
overrides the sibling ``stubgen.py`` path; the normal CLI contract does not
need it.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shlex
import subprocess
import sys
from collections import Counter
from pathlib import Path

# --------------------------------------------------------------------------- #
# Path / toolchain helpers
# --------------------------------------------------------------------------- #

IS_WINDOWS = platform.system() == "Windows"

try:  # the project's canonical Windows -> WSL path translation
    from orchestrator import to_wsl
except Exception:  # pragma: no cover - defensive standalone fallback

    def to_wsl(path):  # type: ignore[misc]
        p = str(Path(path).resolve())
        if platform.system() != "Windows":
            return p
        if len(p) >= 2 and p[1] == ":":
            return "/mnt/" + p[0].lower() + p[2:].replace("\\", "/")
        return p.replace("\\", "/")


STUBGEN_PATH = Path(__file__).resolve().with_name("stubgen.py")

#: Shared-library SONAMEs that the host compiler already links or that are
#: not linkable through -l (glibc/loader/runtime).
_SKIP_SONAMES = {
    "libc.so", "libm.so", "libgcc_s.so", "libdl.so", "libpthread.so",
    "librt.so", "libresolv.so", "ld-linux-x86-64.so", "ld-linux.so",
    "linux-vdso.so", "libnsl.so", "libutil.so",
}

DATA_DEFS = "data_defs.c"
DEFAULT_EXE = "rebuilt_stub.exe"
DEFAULT_REPORT = "link_report.json"
STUB_DIR_NAME = "stubgen"
STUB_MANIFEST = "stub_manifest.json"
#: Optional hand-maintained list of symbols owned by recovered sources (M2).
DATA_OVERRIDES_JSON = "data_overrides.json"

#: Synthetic entry point used when the build has no main() of its own.
HARNESS_MAIN_C = "harness_main.c"
#: Real-entry harness (M1): a ``main`` that tail-jumps to the reconstructed
#: main found in the decompiled ``entry.c``.
HARNESS_MAIN_S = "harness_main.S"
SYNTHETIC_MAIN = "int main(void){return 0;}\n"

#: Link attempts before giving up (initial link + repairs).
MAX_LINK_ATTEMPTS = 6

#: CFLAGS prefix mandated by the build Makefile for stub translation units.
BASE_CFLAGS = ["-w"]
INCLUDE_HEADERS = [
    "ghidra_types.h",
    "compat.h",
    "function_prototypes.h",
    "globals.h",
]

#: Intrinsic symbols we know how to provide with a weak compat implementation.
SUPPORTED_INTRINSICS = ("SUB168", "ZEXT816", "SUB164")

# --------------------------------------------------------------------------- #
# Regexes
# --------------------------------------------------------------------------- #

_MAKE_SRCS_RE = re.compile(
    r"^(?:override\s+|export\s+)?SRCS\s*(::=|:=|\+=|\?=|=)\s*(.*)$"
)

_UNDEF_RE = re.compile(
    "undefined reference to\\s+"
    "[`'\u2018\u2019\u201c\u201d]([^`'\u2018\u2019\u201c\u201d]+)"
    "[`'\u2018\u2019\u201c\u201d]"
)
_UNDEF_ALT_RE = re.compile(r"undefined symbol:\s*([A-Za-z_.$][\w.$@]*)")

#: Ghidra global names recovered as <prefix>Ram<hex address>.
_DATA_RAM_RE = re.compile(r"^[A-Za-z_]?[a-z]?[A-Za-z]*Ram[0-9a-fA-F]+$")
#: Ghidra switch jump-table symbol.
_SWITCHDATA_RE = re.compile(r"^switchD_.*_switchdataD_.*$")
#: Ghidra data-name heuristics even when the header omitted the declaration.
_DATA_HEURISTIC_RE = re.compile(
    r"^(?:PTR_|_PTR_|DAT_|_DAT_|s_|_s_|UNK_|unk_|_local_|local_|UINT_|INT_|FLOAT_|DOUBLE_)[A-Za-z0-9_]*$"
)

_DATA_STUB_DECL_RE = re.compile(
    r"^unsigned long long\s+(\w+)\s*(?:\[64\])?\s*(?:__attribute__)?",
    re.M,
)
_INTRINSIC_MARKER_RE = re.compile(r"/\*\s*M0_INTRINSIC:\s*(\w+)\s*\*/")
_NM_DEFINED_RE = re.compile(r"^[0-9a-fA-F]+$")

#: Real decompiled functions that never made it into SRCS (skipped stubs, etc.).
_MISSING_FUNC_RE = re.compile(r"^(?:thunk_)?FUN_[0-9a-fA-F]+$")
#: Ghidra pseudo-instruction helpers emitted as if they were C calls.
_INTRINSIC_NAME_RE = re.compile(
    r"^(?:ABS|CARRY\d*|SBORROW\d+|SCARRY\d+|CONCAT\d+|SUB\d+|ZEXT\d+|SEXT\d+|TRUNC\d+|LOCK|UNLOCK|"
    r"builtin_[A-Za-z_]\w*|pack[a-z]+|padd[a-z]*|psub[a-z]*|pmul[a-z]*|"
    r"pand[a-z]*|por[a-z]*|pxor[a-z]*|psll[a-z]*|psrl[a-z]*|psra[a-z]*|"
    r"pshuf[a-z]*|punpck[a-z]*|movd[a-z]*|movq[a-z]*|movmsk[a-z]*|cpuid[a-zA-Z0-9_]*|"
    r"vp[a-z0-9_]+|vmov[a-z0-9_]+|vperm[a-z0-9_]+|vinsert[a-z0-9_]+|"
    r"vextract[a-z0-9_]+|vbroadcast[a-z0-9_]+|vzeroupper|"
    r"swi|invalidInstructionException|__DT_[A-Za-z_]\w*|_DT_[A-Za-z_]\w*)$"
)
_ASM_WEAK_NAME_RE = re.compile(r"^\.weak\s+([A-Za-z_]\w*)\s*$", re.M)

#: glibc entry thunk in the decompiled ``entry.c``:
#: ``__libc_start_main(FUN_00101b00, param_2, ...)`` -> the real main.
_ENTRY_MAIN_RE = re.compile(r"__libc_start_main\s*\(\s*([A-Za-z_]\w*)")

#: Lexical ``main(`` probe used to decide whether the build brings its own
#: main() (mirrors stubgen.py's heuristic; false positives merely defer the
#: synthetic harness to the linker-repair step, which is safe).
_MAIN_LEXICAL_RE = re.compile(r"\bmain\s*\(")


class LinkStageError(RuntimeError):
    """Fatal, non-unresolved failure (bad input, stubgen/compile error, ...)."""


# --------------------------------------------------------------------------- #
# Pure helpers: Makefile parsing
# --------------------------------------------------------------------------- #


def _strip_make_comment(line: str) -> str:
    """Drop a trailing Makefile comment, honouring a backslash-escaped '#'."""
    m = re.search(r"(?<!\\)#", line)
    if m:
        return line[: m.start()]
    return line


def _logical_make_lines(text: str):
    """Yield Makefile logical lines (backslash continuations joined)."""
    pending = ""
    for raw in text.splitlines():
        line = raw.rstrip("\r\n")
        if pending:
            line = pending + " " + line.strip()
            pending = ""
        line = _strip_make_comment(line).rstrip()
        if not line:
            continue
        if line.endswith("\\"):
            pending = line[:-1].rstrip()
            continue
        yield line
    if pending:
        yield pending


def parse_makefile_srcs(text: str) -> list[str]:
    """Return the ``SRCS`` file list from Makefile text, in order.

    Supports ``=``, ``:=``, ``::=``, ``+=`` and ``?=``; later plain assignments
    replace earlier ones, ``+=`` appends.  ``data_defs.c`` is *not* filtered
    here (see :func:`is_data_defs`); callers strip it where appropriate.
    """
    srcs: list[str] = []
    seen: set[str] = set()
    found = False

    def add(words):
        for word in words:
            if word and word not in seen:
                seen.add(word)
                srcs.append(word)

    for line in _logical_make_lines(text):
        m = _MAKE_SRCS_RE.match(line)
        if not m:
            continue
        op, value = m.group(1), m.group(2).strip()
        try:
            words = shlex.split(value, posix=True)
        except ValueError:
            words = value.split()
        if op == "+=":
            add(words)
        elif op == "?=":
            if not found:
                add(words)
        else:  # "=", ":=", "::=" -- replacement
            srcs = []
            seen = set()
            add(words)
        found = True

    if not found:
        raise ValueError("Makefile has no SRCS assignment")
    return srcs


def is_data_defs(src: str) -> bool:
    """True for the data-definitions translation unit (never stubbed)."""
    return Path(src).name == DATA_DEFS


def source_object_path(build_dir: Path, src: str) -> Path:
    """Map a SRCS entry to the object file the Makefile would build."""
    p = Path(src)
    obj = p.with_suffix(".o")
    return obj if obj.is_absolute() else build_dir / obj


def collect_objects(build_dir: Path, srcs: list[str]):
    """Split SRCS into existing objects and sources whose object is missing.

    ``data_defs.c`` is excluded from ``missing``: it is a data file handled by
    decompile_helper, not a function stub candidate.  An existing
    ``data_defs.o`` is still linked when present.
    """
    objects: list[Path] = []
    missing: list[str] = []
    for src in srcs:
        obj = source_object_path(build_dir, src)
        if obj.is_file():
            objects.append(obj)
        elif not is_data_defs(src):
            missing.append(src)
    return objects, missing


# --------------------------------------------------------------------------- #
# Pure helpers: linker diagnostics
# --------------------------------------------------------------------------- #


def parse_linker_undefined(text: str) -> Counter:
    """Count ``undefined reference to `X'`` (and lld ``undefined symbol: X``)."""
    counts: Counter = Counter()
    for line in text.splitlines():
        hit = False
        for match in _UNDEF_RE.finditer(line):
            counts[match.group(1)] += 1
            hit = True
        if not hit:
            match = _UNDEF_ALT_RE.search(line)
            if match:
                counts[match.group(1)] += 1
    return counts


def _parse_nm_symbols(text: str) -> tuple[Counter, set[str]]:
    """Split ``nm`` output into undefined-symbol counts and defined names."""
    undefined: Counter = Counter()
    defined: set[str] = set()
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        if len(parts) >= 2 and parts[0] in ("U", "w"):
            undefined[parts[1]] += 1
        elif len(parts) >= 3 and _NM_DEFINED_RE.match(parts[0]):
            defined.add(parts[-1])
    return undefined, defined


def parse_nm_output(text: str) -> Counter:
    """Best-effort fallback: undefined symbols from ``nm`` output.

    Defined symbols are subtracted because ``nm`` on a set of objects lists
    cross-object references that the linker would happily resolve.
    """
    undefined, defined = _parse_nm_symbols(text)
    for name in defined:
        undefined.pop(name, None)
    return undefined


def is_data_stub_name(name: str) -> bool:
    """True for Ghidra Ram*/switchdata data symbols we can safely zero-stub."""
    return bool(_DATA_RAM_RE.match(name) or _SWITCHDATA_RE.match(name))


def is_supported_intrinsic(name: str) -> bool:
    return name in SUPPORTED_INTRINSICS


# --------------------------------------------------------------------------- #
# Generated stub sources
# --------------------------------------------------------------------------- #


def _write_if_changed(path: Path, text: str) -> bool:
    """Write ``text`` unless ``path`` already has identical content."""
    if path.is_file():
        try:
            old = path.read_text(encoding="utf-8")
        except OSError:
            old = None
        if old == text:
            return False
    path.write_text(text, encoding="utf-8", newline="\n")
    return True


def render_data_stubs(names) -> str:
    """C source with weak, zero-filled data-symbol definitions.

    ``function_prototypes.h`` declares these as ``extern undefined8 NAME;``,
    so the definition must be a scalar of the same type; an array would be a
    conflicting type.  This only guarantees linkability: a switch table read
    at runtime still needs a real, correctly sized definition (M1).
    """
    lines = [
        "/* Auto-generated by plugins/link_stage.py (M0 link gate).",
        " * Weak zero-filled definitions for Ghidra data symbols whose original",
        " * definitions were lost.  A strong definition, if any, still wins. */",
        "",
    ]
    for name in sorted(names):
        lines.append(
            "unsigned long long %s __attribute__((weak)) = 0;" % name
        )
    return "\n".join(lines) + "\n"


def read_data_stub_names(stub_dir: Path) -> set[str]:
    path = stub_dir / "data_stubs.c"
    if not path.is_file():
        return set()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return set()
    return set(_DATA_STUB_DECL_RE.findall(text))


def read_data_overrides(stub_dir) -> set[str]:
    """Read ``<stub_dir>/data_overrides.json`` (``{"defined": [...]}``).

    These symbols are defined by recovered sources (``stubgen/recovered*.S``
    or ``.c``), so the automatic stub rules must not define them again.  A
    missing file, unreadable file or malformed JSON means "no overrides": the
    file is an optional, hand-maintained input and must never break a link.
    """
    path = Path(stub_dir) / DATA_OVERRIDES_JSON
    if not path.is_file():
        return set()
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return set()
    if not isinstance(data, dict):
        return set()
    defined = data.get("defined")
    if not isinstance(defined, list):
        return set()
    return {
        name.strip()
        for name in defined
        if isinstance(name, str) and name.strip()
    }


def render_compat_header(intrinsics) -> str:
    """Header with weak compat definitions + source-level generic macros.

    Only intrinsics in :data:`SUPPORTED_INTRINSICS` are emitted.  The weak
    function definitions satisfy the linker for objects already compiled with
    an implicit declaration; the macros let a *recompiled* translation unit
    pass 128-bit values, 64-bit values and pointers/arrays through ``SUB168``.
    """
    have = set(intrinsics) & set(SUPPORTED_INTRINSICS)
    lines = [
        "/* Auto-generated by plugins/link_stage.py (M0 link gate).",
        " *",
        " * Weak compat implementations for Ghidra/compiler intrinsic symbols.",
        " * Symbol mangling cannot express argument types, so the weak functions",
        " * below are the link-time ABI (integer register arguments).  The",
        " * generic macros at the end are for source-level/rebuild use.",
        " */",
        "#ifndef M0_COMPAT_H",
        "#define M0_COMPAT_H",
        "",
        "#include <string.h>",
        "",
    ]
    for name in sorted(have):
        lines.append("/* M0_INTRINSIC: %s */" % name)
    lines += [
        "",
        "static inline unsigned long long _m0_sub168_bytes(",
        "    const unsigned char *base, int off)",
        "{",
        "    unsigned long long r = 0;",
        "    if (base != 0 && off >= 0 && off <= 8)",
        "        memcpy(&r, base + off, 8);",
        "    return r;",
        "}",
        "",
        "static inline unsigned long long _m0_sub168_u64(",
        "    unsigned long long v, int off)",
        "{",
        "    unsigned char b[16];",
        "    memset(b, 0, sizeof(b));",
        "    memcpy(b, &v, 8);",
        "    return _m0_sub168_bytes(b, off);",
        "}",
        "",
        "static inline unsigned long long _m0_sub168_u128(__int128 v, int off)",
        "{",
        "    unsigned char b[16];",
        "    memcpy(b, &v, sizeof(b));",
        "    return _m0_sub168_bytes(b, off);",
        "}",
        "",
        "static inline unsigned long long _m0_sub168_ptr(const void *p, int off)",
        "{",
        "    return _m0_sub168_bytes((const unsigned char *)p, off);",
        "}",
        "",
        "static inline unsigned int _m0_sub164_bytes(",
        "    const unsigned char *base, int off)",
        "{",
        "    unsigned int r = 0;",
        "    if (base != 0 && off >= 0 && off <= 12)",
        "        memcpy(&r, base + off, 4);",
        "    return r;",
        "}",
        "",
        "static inline unsigned int _m0_sub164_u64(",
        "    unsigned long long v, int off)",
        "{",
        "    unsigned char b[16];",
        "    memset(b, 0, sizeof(b));",
        "    memcpy(b, &v, 8);",
        "    return _m0_sub164_bytes(b, off);",
        "}",
        "",
        "static inline unsigned int _m0_sub164_ptr(const void *p, int off)",
        "{",
        "    return _m0_sub164_bytes((const unsigned char *)p, off);",
        "}",
        "",
    ]
    if "SUB168" in have:
        lines += [
            "/* Weak link-time definition: caller used an implicit int prototype,",
            " * arguments arrive in the normal integer registers. */",
            "__attribute__((weak)) unsigned long long SUB168(",
            "    unsigned long long v, int off)",
            "{",
            "    return _m0_sub168_u64(v, off);",
            "}",
            "",
        ]
    if "ZEXT816" in have:
        lines += [
            "__attribute__((weak)) unsigned __int128 ZEXT816(",
            "    unsigned long long v)",
            "{",
            "    return (unsigned __int128)v;",
            "}",
            "",
        ]
    if "SUB164" in have:
        lines += [
            "__attribute__((weak)) unsigned int SUB164(",
            "    unsigned long long v, int off)",
            "{",
            "    return _m0_sub164_u64(v, off);",
            "}",
            "",
        ]
    if "SUB168" in have:
        lines += [
            "#ifndef M0_COMPAT_NO_MACROS",
            "/* Accept __int128, ordinary integer and pointer/array arguments. */",
            "#define SUB168(x, off) \\",
            "    _Generic((x), \\",
            "        __int128: _m0_sub168_u128, \\",
            "        unsigned __int128: _m0_sub168_u128, \\",
            "        _Bool: _m0_sub168_u64, \\",
            "        char: _m0_sub168_u64, \\",
            "        signed char: _m0_sub168_u64, \\",
            "        unsigned char: _m0_sub168_u64, \\",
            "        short: _m0_sub168_u64, \\",
            "        unsigned short: _m0_sub168_u64, \\",
            "        int: _m0_sub168_u64, \\",
            "        unsigned int: _m0_sub168_u64, \\",
            "        long: _m0_sub168_u64, \\",
            "        unsigned long: _m0_sub168_u64, \\",
            "        long long: _m0_sub168_u64, \\",
            "        unsigned long long: _m0_sub168_u64, \\",
            "        default: _m0_sub168_ptr)((x), (off))",
            "#endif",
            "",
        ]
    if "ZEXT816" in have:
        lines += [
            "#ifndef M0_COMPAT_NO_MACROS",
            "#define ZEXT816(x) ((unsigned __int128)(unsigned long long)(x))",
            "#endif",
            "",
        ]
    lines += ["#endif /* M0_COMPAT_H */"]
    return "\n".join(lines) + "\n"


def render_compat_source() -> str:
    return (
        "/* Auto-generated by plugins/link_stage.py (M0 link gate). */\n"
        '#include "compat_m0.h"\n'
        "\n"
        "/* The weak definitions above are emitted by the header on purpose:\n"
        " * keeping them in one place makes it obvious what is (and is not)\n"
        " * being asserted about the original ABI. */\n"
    )


def write_data_stubs(stub_dir: Path, names) -> Path:
    stub_dir.mkdir(parents=True, exist_ok=True)
    path = stub_dir / "data_stubs.c"
    _write_if_changed(path, render_data_stubs(names))
    return path


def write_compat(stub_dir: Path, intrinsics) -> Path:
    stub_dir.mkdir(parents=True, exist_ok=True)
    hdr = stub_dir / "compat_m0.h"
    _write_if_changed(hdr, render_compat_header(intrinsics))
    src = stub_dir / "compat_m0.c"
    _write_if_changed(src, render_compat_source())
    return src


def read_intrinsic_names(stub_dir: Path) -> set[str]:
    path = stub_dir / "compat_m0.h"
    if not path.is_file():
        return set()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return set()
    return set(_INTRINSIC_MARKER_RE.findall(text)) & set(SUPPORTED_INTRINSICS)


# --------------------------------------------------------------------------- #
# Assembly fallbacks: declared data objects, missing functions, intrinsics
# --------------------------------------------------------------------------- #


def parse_declared_objects(build_dir: Path) -> set[str]:
    """Names declared as non-function ``extern`` objects in build headers."""
    names: set[str] = set()
    for fname in ("function_prototypes.h", "globals.h"):
        path = Path(build_dir) / fname
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in re.finditer(r"(?m)^\s*extern\s+([^;]+);", text):
            decl = " ".join(m.group(1).split())
            if "(" in decl:  # function or function-pointer declaration
                continue
            nm = re.search(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*$", decl)
            if nm:
                names.add(nm.group(1))
    return names


def parse_prototype_functions(build_dir: Path) -> set[str]:
    """Function names declared in ``function_prototypes.h``."""
    path = Path(build_dir) / "function_prototypes.h"
    if not path.is_file():
        return set()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return set()
    names: set[str] = set()
    for m in re.finditer(r"(?m)^\s*extern\s+([^;]+);", text):
        decl = " ".join(m.group(1).split())
        if "(" not in decl:
            continue
        nm = re.search(r"([A-Za-z_]\w*)\s*\(", decl)
        if nm:
            names.add(nm.group(1))
    return names


def classify_unresolved(name: str, declared_objects) -> str | None:
    """Classify an unresolved symbol for the M0 link gate.

    Returns ``decl_data``, ``ram_data``, ``missing_func``, ``intrinsic`` or
    ``None`` (leave it unresolved rather than guessing).
    """
    if name in declared_objects:
        return "decl_data"
    if is_data_stub_name(name):
        return "ram_data"
    if _MISSING_FUNC_RE.match(name) or name.startswith("_DT_"):
        return "missing_func"
    if _INTRINSIC_NAME_RE.match(name):
        return "intrinsic"
    return None


def render_asm_data_stubs(names) -> str:
    """ELF assembly: weak 64-byte zero objects for declared data symbols."""
    lines = [
        "/* Auto-generated by plugins/link_stage.py (M0 link gate).",
        " * Weak zero-filled ELF objects for declared data symbols whose",
        " * definitions were lost.  Linkability only, not runtime semantics. */",
        ".section .bss",
    ]
    for name in sorted(names):
        lines += [
            "",
            ".weak %s" % name,
            ".type %s, @object" % name,
            ".size %s, 64" % name,
            "%s:" % name,
            "    .zero 64",
        ]
    return "\n".join(lines) + "\n"


def render_asm_function_stubs(names) -> str:
    """ELF assembly: weak ABI-neutral trampolines returning 0 in RAX."""
    lines = [
        "/* Auto-generated by plugins/link_stage.py (M0 link gate).",
        " * Weak trampolines for missing functions/intrinsics.  They preserve",
        " * the call ABI (arguments are ignored) and return 0; linkability only. */",
        ".text",
    ]
    for name in sorted(names):
        lines += [
            "",
            ".weak %s" % name,
            ".type %s, @function" % name,
            "%s:" % name,
            "    xor %eax, %eax",
            "    ret",
            ".size %s, .-%s" % (name, name),
        ]
    return "\n".join(lines) + "\n"


def read_asm_names(path: Path) -> set[str]:
    if not path.is_file():
        return set()
    try:
        return set(_ASM_WEAK_NAME_RE.findall(path.read_text(encoding="utf-8")))
    except OSError:
        return set()


def write_asm_stubs(stub_dir: Path, declared=None, functions=None,
                    intrinsics=None) -> list[Path]:
    """Write the three assembly fallback files; empty sets remove stale files."""
    stub_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for fname, names, renderer in (
        ("decl_data_stubs.S", declared, render_asm_data_stubs),
        ("missing_funcs.S", functions, render_asm_function_stubs),
        ("unknown_intrinsics.S", intrinsics, render_asm_function_stubs),
    ):
        path = stub_dir / fname
        if not names:
            try:
                path.unlink()
            except OSError:
                pass
            continue
        _write_if_changed(path, renderer(names))
        written.append(path)
    return written


# --------------------------------------------------------------------------- #
# stub_manifest.json (read-only contract with stubgen.py)
# --------------------------------------------------------------------------- #


def _manifest_entries(data):
    if isinstance(data, list):
        return [e for e in data if isinstance(e, dict)]
    if isinstance(data, dict):
        for key in ("stubs", "entries", "functions", "symbols"):
            value = data.get(key)
            if isinstance(value, list):
                return [e for e in value if isinstance(e, dict)]
        values = [v for v in data.values() if isinstance(v, dict)]
        if values:
            return values
        if "status" in data:
            return [data]
    return []


def count_manifest_stubs(stub_dir: Path) -> int:
    """Number of ``status == "stub"`` entries in stubgen's manifest (0 if none)."""
    path = stub_dir / STUB_MANIFEST
    if not path.is_file():
        return 0
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return 0
    return sum(
        1 for entry in _manifest_entries(data) if entry.get("status") == "stub"
    )


# --------------------------------------------------------------------------- #
# External command helpers
# --------------------------------------------------------------------------- #


def tool_path(path) -> str:
    """Absolute host path translated for the compiler toolchain."""
    return to_wsl(str(Path(path).resolve()))


def gcc_command(args) -> list[str]:
    """Build a gcc command line (through WSL on Windows)."""
    prefix = ["wsl", "-e", "gcc"] if IS_WINDOWS else ["gcc"]
    return prefix + [str(a) for a in args]


def nm_command(args) -> list[str]:
    prefix = ["wsl", "-e", "nm"] if IS_WINDOWS else ["nm"]
    return prefix + [str(a) for a in args]


def run_command(cmd) -> tuple[int, str]:
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return proc.returncode, proc.stdout or ""


def _tail(text: str, limit: int = 4000) -> str:
    if len(text) <= limit:
        return text
    return "...(truncated)...\n" + text[-limit:]


# --------------------------------------------------------------------------- #
# Needed shared libraries (readelf -d) and original-binary discovery
# --------------------------------------------------------------------------- #

_NEEDED_RE = re.compile(
    r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]"
)


def parse_needed_libs(readelf_text: str) -> list[str]:
    """Extract SONAMEs from ``readelf -d`` output, preserving order."""
    seen = set()
    out = []
    for m in _NEEDED_RE.finditer(readelf_text):
        name = m.group(1).strip()
        if name and name not in seen:
            seen.add(name)
            out.append(name)
    return out


def _soname_to_link(soname: str) -> str | None:
    base = Path(soname).name
    if base in _SKIP_SONAMES:
        return None
    if base.startswith("ld-linux") or base.startswith("linux-vdso"):
        return None
    if base.startswith("lib"):
        base = base[3:]
    base = re.sub(r"\.so(?:\..*)?$", "", base)
    if not base or base in {
        "c", "m", "gcc_s", "dl", "pthread", "rt", "resolv", "nsl", "util"
    }:
        return None
    return base


def needed_libs_to_flags(needed) -> list[str]:
    """Map SONAMEs to unique ``-l`` names (without the ``-l`` prefix)."""
    flags = []
    seen = set()
    for soname in needed:
        lib = _soname_to_link(soname)
        if lib and lib not in seen:
            seen.add(lib)
            flags.append(lib)
    return flags


def detect_needed_libs(binary: Path) -> tuple[list[str], list[str], str]:
    """Return (``-l`` names, raw SONAMEs, error) for *binary* via readelf."""
    if IS_WINDOWS:
        cmd = ["wsl", "-e", "readelf", "-d", tool_path(binary)]
    else:
        cmd = ["readelf", "-d", str(binary)]
    rc, output = run_command(cmd)
    if rc != 0:
        return [], [], _tail(output, 500)
    needed = parse_needed_libs(output)
    return needed_libs_to_flags(needed), needed, ""


def _is_elf(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def guess_binary(build_dir: Path) -> Path | None:
    """Best-effort original-binary lookup for a build directory.

    Handles the project's layouts:
      <dir>/<name>_build          -> <dir>/<name>
      <runs>/<name>/build         -> <runs>/../target/<name>
    """
    build_dir = Path(build_dir).resolve()
    name = build_dir.name
    m = re.match(r"^(.*?)_build(?:_final\d+|\d+)?$", name)
    stem = m.group(1) if m else name
    candidates = [build_dir.parent / stem]
    if name == "build":
        candidates.append(build_dir.parent.parent / "target" / build_dir.parent.name)
        candidates.append(
            build_dir.parent.parent.parent / "target" / build_dir.parent.name
        )
    for cand in candidates:
        if cand.is_file() and _is_elf(cand):
            return cand.resolve()
    return None


# --------------------------------------------------------------------------- #
# Ghidra LAB_* resolution
# --------------------------------------------------------------------------- #

_LAB_RE = re.compile(r"^LAB_([0-9a-fA-F]+)(?:_\d+)?$")


def parse_lab_address(name: str) -> int | None:
    m = _LAB_RE.match(name)
    return int(m.group(1), 16) if m else None


def parse_decomp_functions(decomp_dir: Path) -> dict[int, str]:
    """Map function entry address -> function name from decompiled .c headers."""
    mapping: dict[int, str] = {}
    decomp_dir = Path(decomp_dir)
    if not decomp_dir.is_dir():
        return mapping
    for path in decomp_dir.glob("*.c"):
        try:
            head = path.read_text(encoding="utf-8", errors="replace")[:800]
        except OSError:
            continue
        addr = re.search(r"//\s*Address:\s*([0-9a-fA-F]+)", head)
        fn = re.search(r"//\s*Function:\s*([A-Za-z_]\w*)", head)
        if addr and fn:
            try:
                mapping[int(addr.group(1), 16)] = fn.group(1)
            except ValueError:
                continue
    return mapping


def find_decomp_dir(build_dir: Path) -> Path | None:
    """Best-effort decompiled-source directory for a build directory."""
    build_dir = Path(build_dir).resolve()
    candidates = [
        build_dir.parent / (build_dir.parent.name + "_decomp"),
        build_dir.parent.parent / "decomp" / (build_dir.parent.name + "_decomp"),
    ]
    for cand in candidates:
        if cand.is_dir():
            return cand.resolve()
    return None


# --------------------------------------------------------------------------- #
# M1 real-entry harness
# --------------------------------------------------------------------------- #


def parse_entry_main(decomp_dir) -> tuple[str, str] | None:
    """Find the reconstructed main() in a decompiled source directory.

    ``<decomp_dir>/entry.c`` is read first (that is where Ghidra puts the
    ``processEntry entry`` thunk), then any other ``*.c`` in sorted order as a
    fallback.  The thunk calls
    ``__libc_start_main(FUN_00101b00, param_2, ...)``, so its first argument is
    the address glibc would call as ``main``.

    Returns ``(function_name, file_name)`` or ``None``.  ``file_name`` is the
    basename actually searched, e.g. ``"entry.c"``.
    """
    if not decomp_dir:
        return None
    decomp_dir = Path(decomp_dir)
    if not decomp_dir.is_dir():
        return None
    entry = decomp_dir / "entry.c"
    candidates = []
    if entry.is_file():
        candidates.append(entry)
    candidates.extend(
        path
        for path in sorted(decomp_dir.glob("*.c"))
        if path.name != entry.name
    )
    for path in candidates:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        match = _ENTRY_MAIN_RE.search(text)
        if match:
            return match.group(1), path.name
    return None


def render_entry_harness_asm(entry_main: str) -> str:
    """Assembly ``main`` that tail-jumps to the reconstructed *entry_main*.

    A jump (not a C call) is required: ``function_prototypes.h`` may declare
    the entry function with a different/``(void)`` signature, and the caller
    ABI must stay untouched.  ``jmp`` keeps ``argc``/``argv``/``envp`` in the
    registers ``__libc_start_main`` set up and returns the function's value to
    libc, so the reconstructed main runs as the original program's main.
    """
    return (
        "/* Auto-generated by plugins/link_stage.py (M1 real-entry harness).\n"
        " * main() tail-jumps to the reconstructed entry function.  A jump\n"
        " * (not a C prototype call) preserves argc/argv/envp registers and\n"
        " * the return ABI, so a (void) prototype in function_prototypes.h\n"
        " * cannot conflict with it. */\n"
        ".text\n"
        ".globl main\n"
        ".type main, @function\n"
        "main:\n"
        "    jmp %s\n"
        ".size main, .-main\n" % entry_main
    )


def has_main_harness(stub_dir) -> bool:
    """True when a ``main`` harness (real-entry .S or synthetic .c) is present."""
    stub_dir = Path(stub_dir)
    return (
        (stub_dir / HARNESS_MAIN_C).is_file()
        or (stub_dir / HARNESS_MAIN_S).is_file()
    )


def write_entry_harness(stub_dir, decomp_dir=None, synthesize: bool = True):
    """Write the entry harness into *stub_dir* before stub sources are compiled.

    * real entry found -> ``harness_main.S`` (``jmp FUN_x``) and remove
      ``harness_main.c`` so the two mains can never collide;
    * no entry -> keep ``harness_main.c`` (stubgen may have written it) and,
      when *synthesize* is true, create ``int main(void){return 0;}``;
      when *synthesize* is false (the build brings its own main) only a stale
      ``harness_main.S`` is removed.

    Returns ``{"entry_main", "entry_source", "harness"}`` on success, else
    ``False``.
    """
    stub_dir = Path(stub_dir)
    stub_dir.mkdir(parents=True, exist_ok=True)
    asm_path = stub_dir / HARNESS_MAIN_S
    c_path = stub_dir / HARNESS_MAIN_C

    parsed = parse_entry_main(decomp_dir)
    if parsed is not None:
        entry_main, entry_source = parsed
        _write_if_changed(asm_path, render_entry_harness_asm(entry_main))
        try:
            c_path.unlink()
        except OSError:
            pass
        return {
            "entry_main": entry_main,
            "entry_source": entry_source,
            "harness": asm_path.name,
        }

    # No real entry: drop a stale real-entry harness, then fall back to the
    # synthetic main (only when the build does not define main() itself).
    try:
        asm_path.unlink()
    except OSError:
        pass
    if not synthesize:
        return False
    if not c_path.is_file():
        _write_if_changed(c_path, SYNTHETIC_MAIN)
    return False


def build_defines_main(build_dir, srcs, prototype_funcs=()) -> bool:
    """True when the build itself already defines ``main``.

    Mirrors stubgen.py's heuristic (a ``main`` prototype in
    ``function_prototypes.h`` or a lexical ``main(`` in any SRCS ``.c``) so the
    synthetic harness is not added next to a real main (that cannot link).
    """
    if "main" in prototype_funcs:
        return True
    build_dir = Path(build_dir)
    for src in srcs:
        if is_data_defs(src):
            continue
        path = Path(src)
        if not path.is_absolute():
            path = build_dir / path
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if _MAIN_LEXICAL_RE.search(text):
            return True
    return False


def resolve_lab_labels(labels, addr_map):
    """Split LAB_* names into (aliases, unresolved).

    aliases: list of (label, address, function_name) where the address is a
    real function entry.  unresolved: list of (label, address) for internal
    labels that cannot be represented as a C symbol.
    """
    aliases = []
    unresolved = []
    for label in sorted(labels):
        addr = parse_lab_address(label)
        if addr is None:
            continue
        fn = addr_map.get(addr)
        if fn:
            aliases.append((label, addr, fn))
        else:
            unresolved.append((label, addr))
    return aliases, unresolved


def write_label_aliases(stub_dir: Path, aliases) -> Path | None:
    """Emit weak jump trampolines ``LAB_xxx -> FUN_yyy`` for real functions.

    A plain ``.set`` to an external symbol does not survive assembly (the
    alias is dropped), so each label gets a one-instruction jump to the real
    function entry.  Arguments and the return value pass through unchanged.
    """
    stub_dir.mkdir(parents=True, exist_ok=True)
    path = stub_dir / "label_aliases.S"
    if not aliases:
        try:
            path.unlink()
        except OSError:
            pass
        return None
    lines = [
        "/* Auto-generated by plugins/link_stage.py.",
        " * Map Ghidra LAB_* names to the real function entry they denote.",
        " * Weak jmp trampoline: arguments/return pass through unchanged. */",
        ".text",
    ]
    for label, _addr, fn in sorted(aliases):
        lines += [
            "",
            ".weak %s" % label,
            ".type %s, @function" % label,
            "%s:" % label,
            "    jmp %s" % fn,
            ".size %s, .-%s" % (label, label),
        ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return path


def read_label_aliases(stub_dir: Path):
    path = stub_dir / "label_aliases.S"
    if not path.is_file():
        return []
    out = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    for m in re.finditer(
            r"\.weak\s+(LAB_\w+)\s*\n\.type\s+\1,\s*@function\s*\n\1:\s*\n\s*jmp\s+(\w+)",
            text):
        out.append((m.group(1), m.group(2)))
    return out


def resolve_stubgen_path() -> Path:
    override = os.environ.get("LINK_STAGE_STUBGEN")
    if override:
        return Path(override)
    return STUBGEN_PATH


def run_stubgen(build_dir: Path, stubgen: Path) -> tuple[int, str]:
    """Invoke stubgen.py's CLI only (never import its internals)."""
    cmd = [sys.executable, str(stubgen), str(build_dir)]
    # Run from the plugin directory (or the override's directory), matching
    # `python plugins/link_stage.py`; stubgen.py imports its siblings via
    # sys.path[0] either way.
    cwd = stubgen.parent if stubgen.parent.is_dir() else Path.cwd()
    print("[link_stage] running stubgen: %s" % " ".join(cmd))
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return proc.returncode, proc.stdout or ""


# --------------------------------------------------------------------------- #
# Compile / link
# --------------------------------------------------------------------------- #


def build_cflags(build_dir: Path) -> list[str]:
    """CFLAGS equivalent to the build Makefile, but with absolute includes."""
    flags = list(BASE_CFLAGS)
    for header in INCLUDE_HEADERS:
        if (build_dir / header).is_file():
            flags += ["-include", header]
    flags.append("-I" + tool_path(build_dir))
    return flags


def compile_stub_sources(build_dir: Path, stub_dir: Path) -> list[Path]:
    """Compile every ``stubgen/*.c`` and ``*.S`` to its sibling ``.o``."""
    objs: list[Path] = []
    cflags = build_cflags(build_dir)
    sources = sorted(stub_dir.glob("*.c")) + sorted(stub_dir.glob("*.S"))
    for src in sources:
        obj = src.with_suffix(".o")
        extra = cflags if src.suffix == ".c" else []
        cmd = gcc_command(
            ["-c", tool_path(src), "-o", tool_path(obj)] + extra
        )
        rc, output = run_command(cmd)
        if rc != 0:
            raise LinkStageError(
                "failed to compile %s (exit %d):\n%s"
                % (src.name, rc, _tail(output))
            )
        objs.append(obj)
    return objs


def compile_harness(build_dir: Path, stub_dir: Path) -> list[Path]:
    """Compile only the entry harness (strict mode: no stubs allowed)."""
    objs: list[Path] = []
    cflags = build_cflags(build_dir)
    for name in ("harness_main.S", "harness_main.c"):
        src = stub_dir / name
        if not src.is_file():
            continue
        obj = src.with_suffix(".o")
        extra = cflags if src.suffix == ".c" else []
        cmd = gcc_command(["-c", tool_path(src), "-o", tool_path(obj)] + extra)
        rc, output = run_command(cmd)
        if rc != 0:
            raise LinkStageError(
                "failed to compile %s (exit %d):\n%s"
                % (src.name, rc, _tail(output))
            )
        objs.append(obj)
    return objs


def run_link(
    build_dir: Path,
    exe_path: Path,
    objects,
    stub_objects,
    libs=(),
) -> tuple[int, str]:
    """Run the M0 link command; return (exit code, combined output).

    The object list is written to a GCC response file: a 400+ object command
    line exceeds the Windows CreateProcess limit (bbbq).  GCC response files
    are expanded inside WSL, so only the short ``@link.args`` path crosses the
    Windows/WSL boundary.

    ``--gc-sections`` is deliberately NOT used: with a synthetic main() and no
    real entry point it would garbage-collect every original function, so the
    link would "succeed" without resolving any of their symbols.  Connectivity
    checking needs every object retained.
    """
    args = ["-o", tool_path(exe_path)]
    args += [tool_path(o) for o in objects]
    args += [tool_path(o) for o in stub_objects]
    args += [
        "-Wl,--no-undefined",
        "-Wl,-Map=" + tool_path(build_dir / "link.map"),
        "-lm",
    ]
    args += ["-l" + lib for lib in libs]
    response = build_dir / "link.args"
    _write_response_file(response, args)
    gcc = "gcc"
    if IS_WINDOWS:
        cmd = ["wsl", "-e", gcc, "@" + tool_path(response)]
    else:
        cmd = [gcc, "@" + str(response)]
    return run_command(cmd)


def _write_response_file(path: Path, args) -> None:
    """Write one argument per line for GCC's ``@file`` expansion."""
    lines = []
    for arg in args:
        text = str(arg)
        if any(ch.isspace() for ch in text) or '"' in text:
            text = '"' + text.replace('"', '\\"') + '"'
        lines.append(text)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def nm_undefined(objects) -> Counter:
    """Fallback undefined-symbol collection with ``nm`` (linker output absent)."""
    objects = list(objects)
    if not objects:
        return Counter()
    undefined: Counter = Counter()
    defined: set[str] = set()
    # Chunk to stay comfortably below the Windows command-line limit.
    for start in range(0, len(objects), 100):
        chunk = objects[start : start + 100]
        rc, output = run_command(nm_command([tool_path(o) for o in chunk]))
        if rc != 0:
            continue
        chunk_undef, chunk_def = _parse_nm_symbols(output)
        undefined.update(chunk_undef)
        defined |= chunk_def
    for name in defined:
        undefined.pop(name, None)
    return undefined


# --------------------------------------------------------------------------- #
# Report / main flow
# --------------------------------------------------------------------------- #


def _resolve_output(build_dir: Path, value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else build_dir / path


def _base_report(exe_path: Path) -> dict:
    return {
        "link_ok": False,
        "exe": str(exe_path),
        "exe_size": 0,
        "stub_count": 0,
        "failed_count": 0,
        "main_added": False,
        "entry_main": "",
        "entry_source": "",
        "binary": "",
        "link_kind": "unknown",
        "pie": False,
        "interp": "",
        "copy_relocations": [],
        "needed_libs": [],
        "libs": [],
        "libs_source": "none",
        "decomp_dir": "",
        "label_aliases": [],
        "unresolved_labels": [],
        "label_error": "",
        "data_overrides": [],
        "data_stubs": [],
        "intrinsic_stubs": [],
        "declared_data_stubs": [],
        "function_stubs": [],
        "unknown_intrinsic_stubs": [],
        "unresolved": [],
        "unresolved_detail": [],
    }


def _write_report(report_path: Path, report: dict) -> None:
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def link_build(
    build_dir,
    out_exe: str = DEFAULT_EXE,
    report_path: str = DEFAULT_REPORT,
    libs=(),
    binary=None,
    auto_libs: bool = True,
    decomp_dir=None,
    no_real_entry: bool = False,
    allow_stubs: bool = False,
    allow_synthetic_main: bool = False,
    llm_link_repair: bool = True,
    link_llm_model: str | None = None,
    link_llm_max_symbols: int = 0,
) -> dict:
    """Run the link gate and return the report dict (also written to disk).

    ``allow_stubs=False`` is the strict evaluation mode: a build with a
    missing object fails immediately (exit 4), no weak/zero/trampoline
    fallback is generated, and no synthetic main is added.
    """
    build_dir = Path(build_dir).resolve()
    exe_path = _resolve_output(build_dir, out_exe)
    report_file = _resolve_output(build_dir, report_path)
    report = _base_report(exe_path)
    mode = "smoke" if allow_stubs else "strict"
    report["mode"] = mode
    report["allow_stubs"] = bool(allow_stubs)

    explicit_libs = list(libs)
    binary_path = Path(binary).resolve() if binary else None
    if binary_path is None and auto_libs:
        binary_path = guess_binary(build_dir)
    auto_lib_list = []
    needed = []
    libs_error = ""
    elf_meta = None
    if binary_path is not None:
        try:
            from decompile_helper import parse_elf
            elf_meta = parse_elf(binary_path)
        except Exception:
            elf_meta = None
    if elf_meta is not None:
        report["link_kind"] = elf_meta.get("link_kind", "unknown")
        report["pie"] = bool(elf_meta.get("pie"))
        report["interp"] = elf_meta.get("interp", "")
        report["copy_relocations"] = sorted(elf_meta.get("copy_relocations") or [])
    if auto_libs and binary_path is not None:
        if elf_meta is not None and elf_meta.get("link_kind") == "dynamic":
            needed = list(elf_meta.get("needed_libs") or [])
            auto_lib_list = needed_libs_to_flags(needed)
        else:
            auto_lib_list, needed, libs_error = detect_needed_libs(binary_path)
    merged = []
    for lib in explicit_libs + auto_lib_list:
        if lib and lib not in merged:
            merged.append(lib)
    libs = merged
    report["binary"] = str(binary_path) if binary_path else ""
    report["needed_libs"] = list(needed)
    report["libs"] = list(libs)
    report["libs_source"] = (
        "explicit+auto" if explicit_libs and auto_lib_list
        else "auto" if auto_lib_list
        else "explicit" if explicit_libs
        else "none"
    )
    if libs_error:
        report["libs_error"] = libs_error

    decomp = Path(decomp_dir).resolve() if decomp_dir else find_decomp_dir(build_dir)
    report["decomp_dir"] = str(decomp) if decomp else ""
    addr_map = parse_decomp_functions(decomp) if decomp else {}

    try:
        makefile = build_dir / "Makefile"
        if not makefile.is_file():
            raise LinkStageError("no Makefile in %s" % build_dir)

        srcs = parse_makefile_srcs(
            makefile.read_text(encoding="utf-8", errors="replace")
        )
        objects, missing = collect_objects(build_dir, srcs)
        report["failed_count"] = len(missing)

        stub_dir = build_dir / STUB_DIR_NAME
        stub_dir.mkdir(parents=True, exist_ok=True)

        # M2: symbols owned by recovered sources must never be auto-stubbed.
        # Strict mode does not consume unverified recovered data either.
        overrides = read_data_overrides(stub_dir) if allow_stubs else set()
        report["data_overrides"] = sorted(overrides)

        if missing and not allow_stubs:
            report["link_error"] = (
                "%d source(s) failed to compile and stubs are disabled; "
                "refusing to link a partial program" % len(missing)
            )
            report["unresolved"] = list(missing)
            _write_report(report_file, report)
            return report

        if not allow_stubs and binary_path is not None:
            from link_repair import repair_link_data
            recovery = repair_link_data(
                binary_path, build_dir, decomp,
                report_path=build_dir / "link_repair.json")
            report["data_recovery"] = recovery
            if recovery.get("makefile_changed"):
                srcs = parse_makefile_srcs(
                    makefile.read_text(encoding="utf-8", errors="replace"))
                objects, missing = collect_objects(build_dir, srcs)
                report["failed_count"] = len(missing)
                if missing:
                    report["link_error"] = (
                        "%d recovered source(s) failed to compile" % len(missing))
                    report["unresolved"] = list(missing)
                    _write_report(report_file, report)
                    return report

            if llm_link_repair:
                from fix_link_llm import repair_link_llm
                llm_recovery = repair_link_llm(
                    binary_path, build_dir, decomp, model=link_llm_model,
                    max_symbols=link_llm_max_symbols,
                    report_path=build_dir / "link_llm_report.json")
                report["llm_link_recovery"] = llm_recovery
                if llm_recovery.get("status") in ("kept", "already-linked"):
                    srcs = parse_makefile_srcs(
                        makefile.read_text(encoding="utf-8", errors="replace"))
                    objects, missing = collect_objects(build_dir, srcs)
                    report["failed_count"] = len(missing)
                    if missing:
                        report["link_error"] = (
                            "%d LLM link repair source(s) failed to compile"
                            % len(missing))
                        report["unresolved"] = list(missing)
                        _write_report(report_file, report)
                        return report

        if missing:
            stubgen = resolve_stubgen_path()
            if not stubgen.is_file():
                raise LinkStageError(
                    "stubgen.py not found at %s but %d source(s) have no .o: %s"
                    % (stubgen, len(missing), ", ".join(missing))
                )
            rc, output = run_stubgen(build_dir, stubgen)
            if rc != 0:
                raise LinkStageError(
                    "stubgen failed (exit %d):\n%s" % (rc, _tail(output))
                )

        # Rewrite existing generated summaries BEFORE compiling them, so a
        # changed renderer (e.g. the scalar data-stub fix) is applied on
        # reruns, not only when a new symbol appears.  Overridden symbols are
        # dropped here so a stale auto-stub cannot duplicate (or override)
        # the recovered definition; a file that becomes empty is still
        # rewritten/deleted, never left behind with an override in it.
        raw_data_names = read_data_stub_names(stub_dir) if allow_stubs else set()
        data_names = raw_data_names - overrides
        raw_intrinsic_names = (
            read_intrinsic_names(stub_dir) if allow_stubs else set()
        )
        intrinsic_names = raw_intrinsic_names - overrides
        if data_names or raw_data_names:
            write_data_stubs(stub_dir, data_names)
        if intrinsic_names or raw_intrinsic_names:
            write_compat(stub_dir, intrinsic_names)

        declared_objects = parse_declared_objects(build_dir)
        prototype_funcs = parse_prototype_functions(build_dir)
        raw_decl_names = (
            read_asm_names(stub_dir / "decl_data_stubs.S")
            if allow_stubs else set()
        )
        raw_func_names = (
            read_asm_names(stub_dir / "missing_funcs.S")
            if allow_stubs else set()
        )
        raw_intr_asm_names = (
            read_asm_names(stub_dir / "unknown_intrinsics.S")
            if allow_stubs else set()
        )
        decl_names = raw_decl_names - overrides
        func_names = raw_func_names - overrides
        intr_asm_names = raw_intr_asm_names - overrides
        if raw_decl_names or raw_func_names or raw_intr_asm_names:
            write_asm_stubs(
                stub_dir, decl_names, func_names, intr_asm_names)

        # M1 real entry: must be settled BEFORE the stub sources are compiled
        # so harness_main.S (or the synthetic harness_main.c) is part of this
        # link.  A build that already defines main() never gets a synthetic
        # one (that would be a duplicate definition).
        entry = None if no_real_entry else parse_entry_main(decomp)
        if entry is not None:
            entry_info = write_entry_harness(stub_dir, decomp)
        else:
            synthesize = allow_synthetic_main and not build_defines_main(
                build_dir, srcs, prototype_funcs
            )
            entry_info = write_entry_harness(
                stub_dir, None, synthesize=synthesize
            )
            if not synthesize:
                # Strict link may not borrow a stale synthetic main from a
                # previous smoke run.
                for stale in ("harness_main.c", "harness_main.S"):
                    try:
                        (stub_dir / stale).unlink()
                    except OSError:
                        pass
        if entry_info:
            report["entry_main"] = entry_info["entry_main"]
            report["entry_source"] = entry_info["entry_source"]

        stub_objects = (
            compile_stub_sources(build_dir, stub_dir)
            if allow_stubs
            else compile_harness(build_dir, stub_dir)
        )
        report["stub_count"] = count_manifest_stubs(stub_dir)
        main_added = has_main_harness(stub_dir)

        unresolved: Counter = Counter()
        link_ok = False
        last_undefined: Counter = Counter()
        alias_triples = []
        for lbl, fn in read_label_aliases(stub_dir):
            addr = parse_lab_address(lbl)
            if addr is not None:
                alias_triples.append((lbl, addr, fn))
        unresolved_labels: list[tuple[str, int]] = []
        label_error = ""

        # Never report a stale artifact from an earlier run as this run's exe.
        try:
            exe_path.unlink()
        except OSError:
            pass

        for _attempt in range(MAX_LINK_ATTEMPTS):
            rc, output = run_link(
                build_dir, exe_path, objects, stub_objects, libs=libs)
            if rc == 0:
                link_ok = True
                unresolved = Counter()
                break

            undefined = parse_linker_undefined(output)
            if not undefined:
                undefined = nm_undefined(list(objects) + list(stub_objects))
            if not undefined:
                raise LinkStageError(
                    "link failed without parseable undefined symbols:\n%s"
                    % _tail(output)
                )
            last_undefined = undefined

            if not allow_stubs:
                # Strict mode: no data/function/intrinsic/LAB fallback.
                unresolved = undefined
                break

            acted = False

            # 0) LAB_* are Ghidra code labels, never functions.  Resolve a
            #    label to a real function entry when the decomp headers map
            #    the address; otherwise report it and refuse to stub it.
            lab_names = {
                name for name in undefined
                if parse_lab_address(name) is not None
            }
            if lab_names:
                aliases, unresolved_labs = resolve_lab_labels(
                    lab_names, addr_map)
                known = {a[0] for a in alias_triples}
                new_aliases = [a for a in aliases if a[0] not in known]
                if new_aliases:
                    alias_triples.extend(new_aliases)
                    write_label_aliases(stub_dir, alias_triples)
                    acted = True
                if unresolved_labs:
                    unresolved_labels = list(unresolved_labs)
                    label_error = (
                        "%d LAB_* symbol(s) are internal Ghidra labels, not "
                        "function entries; refusing to stub them"
                        % len(unresolved_labs)
                    )

            # 1) main missing -> explicit harness entry point.
            harness = stub_dir / HARNESS_MAIN_C
            if "main" in undefined and not has_main_harness(stub_dir):
                _write_if_changed(harness, SYNTHETIC_MAIN)
                main_added = True
                acted = True

            # 2) Ghidra data symbols -> weak zero-filled arrays.
            new_data = {
                name
                for name in undefined
                if is_data_stub_name(name)
                and name not in data_names
                and name not in overrides
            }
            if new_data:
                data_names |= new_data
                write_data_stubs(stub_dir, data_names)
                acted = True

            # 3) Known intrinsics -> weak compat definitions.
            new_intrinsics = {
                name
                for name in undefined
                if is_supported_intrinsic(name)
                and name not in intrinsic_names
                and name not in overrides
            }
            if new_intrinsics:
                intrinsic_names |= new_intrinsics
                write_compat(stub_dir, intrinsic_names)
                acted = True

            # 4) Declared data objects -> weak ELF zero objects.
            new_decl = {
                name
                for name in undefined
                if (name in declared_objects or _DATA_HEURISTIC_RE.match(name))
                and name not in decl_names
                and name not in overrides
            }
            if new_decl:
                decl_names |= new_decl
                write_asm_stubs(stub_dir, decl_names, func_names, intr_asm_names)
                acted = True

            # 5) Real functions absent from SRCS (skipped stubs) -> trampolines.
            new_func = {
                name
                for name in undefined
                if (_MISSING_FUNC_RE.match(name) or name.startswith("_DT_"))
                and name not in func_names
                and name not in overrides
            }
            if new_func:
                func_names |= new_func
                write_asm_stubs(stub_dir, decl_names, func_names, intr_asm_names)
                acted = True

            # 6) Ghidra pseudo-instruction helpers -> trampolines.
            new_intr = {
                name
                for name in undefined
                if _INTRINSIC_NAME_RE.match(name)
                and name not in decl_names
                and name not in func_names
                and name not in intr_asm_names
                and name not in overrides
            }
            if new_intr:
                intr_asm_names |= new_intr
                write_asm_stubs(stub_dir, decl_names, func_names, intr_asm_names)
                acted = True

            # 7) Any other unresolved function that has a prototype (e.g. a
            #    stubgen-skipped aggregate return) -> trampoline.
            new_proto_func = {
                name
                for name in undefined
                if name in prototype_funcs
                and name != "main"
                and name not in func_names
                and name not in overrides
            }
            if new_proto_func:
                func_names |= new_proto_func
                write_asm_stubs(stub_dir, decl_names, func_names, intr_asm_names)
                acted = True

            if not acted:
                unresolved = undefined
                break

            # New sources: rebuild all stub objects (small, deterministic).
            stub_objects = compile_stub_sources(build_dir, stub_dir)

        else:
            # Exhausted attempts while still making "progress"; report what we
            # can see rather than looping forever.
            unresolved = last_undefined

        report["link_ok"] = link_ok
        report["main_added"] = bool(main_added)
        report["data_stubs"] = sorted(data_names)
        report["intrinsic_stubs"] = sorted(intrinsic_names)
        report["declared_data_stubs"] = sorted(decl_names)
        report["function_stubs"] = sorted(func_names)
        report["unknown_intrinsic_stubs"] = sorted(intr_asm_names)
        report["label_aliases"] = [
            {"label": lbl, "address": hex(addr), "target": fn}
            for lbl, addr, fn in sorted(alias_triples)
        ]
        report["unresolved_labels"] = [
            {"label": lbl, "address": hex(addr)}
            for lbl, addr in sorted(unresolved_labels)
        ]
        report["label_error"] = label_error
        report["total_stubs"] = (
            len(report["data_stubs"]) + len(report["intrinsic_stubs"])
            + len(report["declared_data_stubs"]) + len(report["function_stubs"])
            + len(report["unknown_intrinsic_stubs"]) + report["stub_count"]
        )
        report["unresolved"] = sorted(unresolved)
        report["unresolved_detail"] = [
            {"name": name, "count": int(unresolved[name])}
            for name in sorted(unresolved)
        ]
        if exe_path.is_file():
            report["exe_size"] = exe_path.stat().st_size

        _write_report(report_file, report)
        return report

    except LinkStageError as exc:
        print("[link_stage] ERROR: %s" % exc, file=sys.stderr)
        stub_dir = build_dir / STUB_DIR_NAME
        report["stub_count"] = count_manifest_stubs(stub_dir)
        report["main_added"] = has_main_harness(stub_dir)
        report["data_overrides"] = sorted(read_data_overrides(stub_dir))
        report["data_stubs"] = sorted(read_data_stub_names(stub_dir))
        report["intrinsic_stubs"] = sorted(read_intrinsic_names(stub_dir))
        report["declared_data_stubs"] = sorted(
            read_asm_names(stub_dir / "decl_data_stubs.S"))
        report["function_stubs"] = sorted(
            read_asm_names(stub_dir / "missing_funcs.S"))
        report["unknown_intrinsic_stubs"] = sorted(
            read_asm_names(stub_dir / "unknown_intrinsics.S"))
        report["unresolved"] = []
        report["unresolved_detail"] = []
        if exe_path.is_file():
            report["exe_size"] = exe_path.stat().st_size
        _write_report(report_file, report)
        return report


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="M0 link gate: stub compile failures, link rebuilt_stub.exe."
    )
    ap.add_argument("build_dir", help="build directory containing Makefile")
    ap.add_argument(
        "--out-exe",
        default=DEFAULT_EXE,
        help="output executable (relative paths are inside build_dir; "
        "default: %(default)s)",
    )
    ap.add_argument(
        "--report",
        default=DEFAULT_REPORT,
        help="report JSON path (relative to build_dir; default: %(default)s)",
    )
    ap.add_argument(
        "--libs",
        default="",
        help="extra system libraries, comma/space separated (e.g. readline,history)",
    )
    ap.add_argument(
        "--binary",
        default=None,
        help="original ELF (default: auto-discover next to the build dir)",
    )
    ap.add_argument(
        "--no-auto-libs",
        action="store_true",
        help="do not derive -l flags from the original binary's readelf -d NEEDED",
    )
    ap.add_argument(
        "--decomp-dir",
        default=None,
        help="decompiled .c directory for LAB_* address mapping and the "
        "M1 real entry point (default: auto)",
    )
    ap.add_argument(
        "--no-real-entry",
        action="store_true",
        help="always use the synthetic int main(void){return 0;} harness "
        "instead of jumping to the reconstructed main (stress sets)",
    )
    ap.add_argument(
        "--allow-stubs",
        action="store_true",
        help="smoke mode: allow weak/zero/trampoline stubs "
        "(never a correctness pass)",
    )
    ap.add_argument(
        "--allow-synthetic-main",
        action="store_true",
        help="smoke mode: allow int main(void){return 0;} when no real entry",
    )
    ap.add_argument(
        "--no-llm-link-repair",
        action="store_true",
        help="disable the independent LLM linker-error repair stage",
    )
    ap.add_argument(
        "--link-llm-model",
        default=None,
        help="model id for LLM linker-error repair",
    )
    ap.add_argument(
        "--link-llm-max-symbols",
        type=int,
        default=0,
        help="deprecated; accepted for compatibility and ignored",
    )
    args = ap.parse_args(argv)
    libs = [x for x in re.split(r"[\s,]+", args.libs) if x]

    report = link_build(
        args.build_dir, args.out_exe, args.report,
        libs=libs,
        binary=args.binary,
        auto_libs=not args.no_auto_libs,
        decomp_dir=args.decomp_dir,
        no_real_entry=args.no_real_entry,
        allow_stubs=args.allow_stubs,
        allow_synthetic_main=(
            args.allow_synthetic_main or args.no_real_entry
        ),
        llm_link_repair=not args.no_llm_link_repair,
        link_llm_model=args.link_llm_model,
        link_llm_max_symbols=args.link_llm_max_symbols,
    )

    if report.get("link_error"):
        print(
            "[link_stage] STRICT FAILURE: %s" % report["link_error"],
            file=sys.stderr,
        )
        return 4

    if report.get("label_error"):
        print(
            "[link_stage] LABEL ERROR: %s" % report["label_error"],
            file=sys.stderr,
        )
        for item in report.get("unresolved_labels", [])[:20]:
            print(
                "  %s (%s) is not a function entry"
                % (item["label"], item["address"]),
                file=sys.stderr,
            )
        return 3

    if report["link_ok"]:
        print(
            "[link_stage] OK: %s (%d bytes), stub_count=%d, failed_count=%d"
            % (
                report["exe"],
                report["exe_size"],
                report["stub_count"],
                report["failed_count"],
            )
        )
        if report.get("entry_main"):
            print(
                "[link_stage] real entry: %s (%s)"
                % (report["entry_main"], report["entry_source"])
            )
        return 0

    if report["unresolved"]:
        print(
            "[link_stage] UNRESOLVED (%d):" % len(report["unresolved"]),
            file=sys.stderr,
        )
        for item in report["unresolved_detail"]:
            print(
                "  %s (x%d)" % (item["name"], item["count"]),
                file=sys.stderr,
            )
        return 2

    print("[link_stage] link failed (see errors above)", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
