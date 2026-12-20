from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import re
from typing import Dict, List, Optional, Protocol, Set, Tuple

# C11 / GNU 常见关键字与 Ghidra 内建类型词：既不可作为新变量名，也不是局部变量引用目标。
C_KEYWORDS: Set[str] = frozenset(
    """
    auto break case char const continue default do double else enum extern
    float for goto if inline int long register restrict return short signed
    sizeof static struct switch typedef union unsigned void volatile while
    _Alignas _Alignof _Atomic _Bool _Complex _Generic _Imaginary _Noreturn
    _Static_assert _Thread_local constexpr true false nullptr alignas alignof static_assert thread_local typeof_unqual asm __asm__ __typeof__ typeof __attribute__
    bool byte uchar uint ulong ushort ulonglong longlong
    undefined undefined1 undefined2 undefined4 undefined8 undefined16
    code size_t ssize_t ptrdiff_t intptr_t uintptr_t FILE NULL
    int8_t uint8_t int16_t uint16_t int32_t uint32_t int64_t uint64_t
    """.split()
)

# Ghidra 反编译常见的无意义局部占位符模式（用于 Referee 优先级打分，而非硬编码白名单）。
GHIDRA_PLACEHOLDER_RE = re.compile(
    r"^(?:local_[0-9a-fA-F]+|[a-z]{1,3}Var\d+|auStack_[0-9a-fA-F]+|"
    r"acStack_[0-9a-fA-F]+|abStack_[0-9a-fA-F]+|aiStack_[0-9a-fA-F]+|"
    r"unaff_[A-Za-z0-9_]+|extraout_[A-Za-z0-9_]+|in_[A-Za-z0-9_]+)$"
)

_DECL_EXCLUDED = re.compile(rb"\b(?:static|extern|typedef)\b")
_DECL_PREFIX = re.compile(rb"[\w\s*]+")
_DECL_DELIMITER = re.compile(rb"[\[\](),]")
_DECLARATOR = re.compile(rb"[\s*]*([A-Za-z_]\w*)\s*(?:\[[^]]*\]\s*)*")
_PARAM_ARRAY = re.compile(r"\[[^\]]*\]")
_PARAM_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*$")
_STATEMENT_END = re.compile(rb"[{};]")
_LINE_SPLICE = re.compile(rb"\\\r?\n")
_LOCAL_DIRECTIVE = re.compile(rb"(?m)^\s*#")
_ASM_OR_NON_ASCII = re.compile(rb"\b(?:asm|__asm__|__asm)\b|[^\x00-\x7f]")
_IDENT_BYTES = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
_IDENT_RE = re.compile(rb"[A-Za-z_][A-Za-z0-9_]*")
_TAG_WORDS = (b"struct", b"union", b"enum")
_DECL_START_WORDS = frozenset(
    b"""
    const volatile register auto static signed unsigned short long
    char int float double void _Bool bool byte uchar uint ulong ushort
    ulonglong longlong size_t ssize_t ptrdiff_t intptr_t uintptr_t
    int8_t uint8_t int16_t uint16_t int32_t uint32_t int64_t uint64_t FILE
    undefined undefined1 undefined2 undefined4 undefined8 undefined16
    struct union enum
    """.split()
)


@dataclass(frozen=True)
class ByteSpan:
    start: int
    end: int


def _line_count(source: bytes, span: ByteSpan) -> int:
    """Count physical lines as bytes.splitlines() does, without copying the span."""
    start, end, _ = slice(span.start, span.end).indices(len(source))
    if start >= end:
        return 0
    count = source.count(b"\n", start, end)
    cr = source.count(b"\r", start, end)
    if cr:
        count += cr - source.count(b"\r\n", start, end)
    return count + (source[end - 1] not in b"\r\n")


@dataclass
class LocalSymbolBinding:
    symbol_id: str                 # 仅在当前快照+函数内有效的稳定 ID，如 "v1"
    name: str                      # 原始变量名，如 "local_1c"
    decl_span: ByteSpan            # 声明位置（UTF-8 字节偏移）
    ref_spans: List[ByteSpan]      # 所有绑定引用位置（含声明，按升序排列）
    is_placeholder: bool           # 是否命中 Ghidra 占位命名模式
    ambiguous_reason: Optional[str] = None


@dataclass
class FunctionAnalysis:
    name: str
    file_path: str
    source_sha256: str
    func_span: ByteSpan            # 函数完整源码在文件中的字节区间
    params: Set[str]               # 形参名集合（M1 禁止改名）
    visible_identifiers: Set[str]  # 去注释/字符串后函数内及文件级可见标识符（防冲突）
    macros: Set[str]               # 文件内 #define 宏名（防冲突）
    symbols: Dict[str, LocalSymbolBinding] = field(default_factory=dict)
    skipped_symbols: Dict[str, str] = field(default_factory=dict)  # name -> reason


class SymbolAnalyzer(Protocol):
    """可插拔前端接口：ClangAnalyzer 与 FallbackCAnalyzer 实现同一契约。"""

    backend_name: str

    def analyze_file(
        self,
        source_bytes: bytes,
        file_path: str,
        compile_args: Optional[List[str]] = None,
    ) -> List[FunctionAnalysis]:
        ...


# Preserve physical line breaks and byte offsets when masking comments/literals.
_MASK_TABLE = bytes(c if c in (10, 13) else 32 for c in range(256))
_LINE_END = re.compile(rb"[\r\n]")
_NONCODE_START = re.compile(rb"""//|/\*|["']""")


def _noncode_spans(raw: bytes, *, stop=None):
    """Yield (start, end, is_literal) so comment delimiters inside strings stay intact."""
    i = 0
    # Bound only the search for new spans. A span crossing stop must stay intact.
    endpos = len(raw) if stop is None else stop
    while match := _NONCODE_START.search(raw, i, endpos):
        start, i = match.span()
        if match[0] == b"//":
            while newline := _LINE_END.search(raw, i):
                i = newline.start()
                if raw[i - 1] != 92:
                    break
                i += 2 if raw.startswith(b"\r\n", i) else 1
            else:
                i = len(raw)
            yield start, i, False
        elif match[0] == b"/*":
            end = raw.find(b"*/", i)
            i = len(raw) if end < 0 else end + 2
            yield start, i, False
        else:
            while i < len(raw):
                cur = raw[i]
                i += 1
                if cur == 92:
                    i = min(i + 1, len(raw))
                elif cur == raw[start]:
                    break
            yield start, i, True


def _may_have_comments(raw: bytes) -> bool:
    return b"//" in raw or b"/*" in raw


def strip_comments(raw: bytes) -> bytes:
    """Compact comments for the model without joining adjacent tokens."""
    if not _may_have_comments(raw):
        return raw
    out = bytearray()
    pos = 0
    for start, end, literal in _noncode_spans(raw):
        if not literal:
            out.extend(raw[pos:start])
            out.extend(b" ")
            pos = end
    out.extend(raw[pos:])
    return bytes(out)


_DEFINE = re.compile(rb"[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)(?:\(([^)]*)\))?(.*)")


def mask_noncode_bytes(raw: bytes, *, dependencies=None, sensitive=None) -> Tuple[bytes, Set[str]]:
    """Mask non-code at fixed byte offsets. Only actual macro names enter macros."""
    out = None
    for start, end, _ in _noncode_spans(raw):
        if out is None:
            out = bytearray(raw)
        out[start:end] = raw[start:end].translate(_MASK_TABLE)
    last_hash = (out if out is not None else raw).rfind(b"#")
    if last_hash < 0:
        return (bytes(out) if out is not None else raw), set()
    if out is None:
        out = bytearray(raw)
    macros = set()
    pos = 0
    directive = bytearray()
    for line in bytes(out).splitlines(keepends=True):
        end = pos + len(line)
        if directive or line.lstrip().startswith(b"#"):
            body = line.rstrip(b"\r\n")
            out[pos:pos + len(body)] = b" " * len(body)
            if raw[pos:end].rstrip(b"\r\n").rstrip(b" \t").endswith(b"\\"):
                directive.extend(body.rstrip(b" \t")[:-1])
            else:
                directive.extend(body)
                match = _DEFINE.match(directive)
                if match:
                    name = match[1].decode()
                    macros.add(name)
                    if sensitive is not None and (b"#" in match[3] or b"%:" in match[3]):
                        sensitive.add(name)
                    if dependencies is not None:
                        params = set(_IDENT_RE.findall(match[2] or b""))
                        free = set(_IDENT_RE.findall(match[3])) - params
                        if free:
                            dependencies.setdefault(name, set()).update(t.decode() for t in free)
                # Only skip the remaining code after the last directive is complete.
                if end > last_hash:
                    break
                directive.clear()
        pos = end
    return bytes(out), macros


def sensitive_wrappers(sensitive, dependencies):
    """Propagate stringification/pasting through aliases and forwarding macros."""
    wrappers = set(sensitive)
    if not wrappers:
        return wrappers
    pending = list(sensitive)
    callers = {}
    for macro, refs in dependencies.items():
        for ref in refs:
            callers.setdefault(ref, []).append(macro)
    while pending:
        for caller in callers.get(pending.pop(), ()):
            if caller not in wrappers:
                pending.append(caller)
                wrappers.add(caller)
    return wrappers


_MACRO_TOKEN = re.compile(rb"[A-Za-z_]\w*(?:\s*\()?|[()]")


def _macro_arguments(masked, span, sensitive):
    """Conservatively protect identifiers in the entire argument list, including nested expressions."""
    if not sensitive:
        return
    depth = 0
    for match in _MACRO_TOKEN.finditer(masked, span.start, span.end):
        token = match[0]
        if token[-1] == 40:  # opening parenthesis
            name = token[:-1].rstrip().decode()
            if depth:
                if name:
                    yield name
                depth += 1
            elif name in sensitive:
                depth = 1
        elif depth:
            if token == b")":
                depth -= 1
            else:
                yield token.decode()


def protect_macro_references(func, masked, dependencies, sensitive):
    """Only expansions used in this function can capture a local or its new name."""
    if not dependencies and not sensitive:
        return
    span = func.func_span
    captured = set(_macro_arguments(masked, span, sensitive))
    if dependencies:
        pending = {m[0].decode() for m in _IDENT_RE.finditer(masked, span.start, span.end)}
        while pending:
            name = pending.pop()
            for ref in dependencies.get(name, ()):
                if ref not in captured:
                    captured.add(ref)
                    pending.add(ref)
    if not captured:
        return
    func.visible_identifiers = func.visible_identifiers | captured
    for key, symbol in list(func.symbols.items()):
        if symbol.name in captured:
            func.skipped_symbols[symbol.name] = "macro_expansion_reference"
            del func.symbols[key]


def _prev_nonspace_bytes(masked: bytes, idx: int) -> bytes:
    j = idx - 1
    while j >= 0 and masked[j] in (32, 9, 10, 13):
        j -= 1
    if j < 0:
        return b""
    if masked[j] == 62 and j and masked[j - 1] == 45:  # ->
        return b"->"
    return masked[j : j + 1]


def _next_nonspace_byte(masked: bytes, idx: int) -> bytes:
    n = len(masked)
    j = idx
    while j < n and masked[j] in (32, 9, 10, 13):
        j += 1
    return masked[j : j + 1] if j < n else b""


class FallbackCAnalyzer:
    """零外部依赖的确定性 C 局部符号分析器（适用于无 libclang 环境与单元测试）。

    安全保守原则：
    - 仅提取顶层函数定义内的局部变量声明；
    - 遇到嵌套块同名遮蔽、与形参同名、与文件内宏同名时，标记到 skipped_symbols 并跳过；
    - 自动排除 `.field` / `->field` 成员访问、函数调用名 `foo(`、`goto label` / `label:`。
    """

    backend_name = "fallback_lexical_scope"

    def analyze_file(
        self,
        source_bytes: bytes,
        file_path: str,
        compile_args: Optional[List[str]] = None,
    ) -> List[FunctionAnalysis]:
        if b"{" not in source_bytes or b"}" not in source_bytes:
            return []
        dependencies = {}
        sensitive = set()
        masked, macros = mask_noncode_bytes(source_bytes, dependencies=dependencies, sensitive=sensitive)
        functions = self._find_functions(masked)
        if not functions:
            return []
        source_sha = hashlib.sha256(source_bytes).hexdigest()
        sensitive = sensitive_wrappers(sensitive, dependencies)
        file_idents = {m.group(0).decode("ascii") for m in _IDENT_RE.finditer(masked)}
        results: List[FunctionAnalysis] = []

        for func_name, header_start, param_bytes, body_start, body_end in functions:
            params = self._parse_param_names(param_bytes)
            analysis = self._analyze_function(
                func_name=func_name,
                file_path=file_path,
                source_sha=source_sha,
                masked=masked,
                header_start=header_start,
                body_start=body_start,
                body_end=body_end,
                params=params,
                file_idents=file_idents,
                macros=macros,
            )
            # Line splicing, local directives and inline assembly defeat lexical binding.
            if analysis.symbols and (
                _LINE_SPLICE.search(source_bytes, body_start, body_end)
                or _LOCAL_DIRECTIVE.search(source_bytes, body_start, body_end)
                or _ASM_OR_NON_ASCII.search(masked, body_start, body_end)
            ):
                for binding in analysis.symbols.values():
                    analysis.skipped_symbols[binding.name] = "unsupported_preprocessing_or_assembly"
                analysis.symbols.clear()
            protect_macro_references(analysis, masked, dependencies, sensitive)
            results.append(analysis)
        return results

    def _find_functions(self, masked: bytes) -> List[Tuple[str, int, bytes, int, int]]:
        """查找顶层函数定义，返回 (name, header_start, param_bytes, body_open_idx, body_close_idx)。"""
        out: List[Tuple[str, int, bytes, int, int]] = []
        depth = 0
        for brace in re.finditer(rb"[{}]", masked):
            if brace[0] == b"{":
                if depth == 0:
                    body_start = brace.start()
                depth += 1
                continue
            if not depth:
                continue
            depth -= 1
            if depth:
                continue

            # Only a complete top-level block can be a function definition.
            param_end = body_start - 1
            while param_end >= 0 and masked[param_end] in b" \t\r\n":
                param_end -= 1
            if param_end < 0 or masked[param_end] != 41:
                continue
            level = 1
            opening = param_end
            while opening and level:
                opening -= 1
                if masked[opening] == 41:
                    level += 1
                elif masked[opening] == 40:
                    level -= 1
            if level:
                continue

            # Only inspect the identifier next to '(', never rescan earlier functions.
            name_end = opening
            while name_end and masked[name_end - 1] in b" \t\r\n":
                name_end -= 1
            name_start = name_end
            while name_start and masked[name_start - 1] in _IDENT_BYTES:
                name_start -= 1
            match = _IDENT_RE.search(masked, name_start, name_end)
            if not match:
                continue
            name = match[0].decode("ascii")
            if name in C_KEYWORDS:
                continue
            header = masked.rfind(b"}", 0, match.start()) + 1
            header = max(header, masked.rfind(b";", header, match.start()) + 1)
            while masked[header] in b" \t\r\n":
                header += 1
            out.append((name, header, masked[opening + 1:param_end], body_start, brace.end()))
        return out

    @staticmethod
    def _parse_param_names(param_bytes: bytes) -> Set[str]:
        text = param_bytes.decode("ascii", errors="ignore").strip()
        if not text or text == "void":
            return set()
        params: Set[str] = set()
        for chunk in text.split(","):
            part = chunk.strip()
            if not part or part == "...":
                continue
            # 取最后一个非数组下标的标识符作为形参名
            if "[" in part:
                part = _PARAM_ARRAY.sub("", part).strip()
            m = _PARAM_NAME.search(part)
            if m and m[0] not in C_KEYWORDS:
                params.add(m[0])
        return params

    def _analyze_function(
        self,
        *,
        func_name: str,
        file_path: str,
        source_sha: str,
        masked: bytes,
        header_start: int,
        body_start: int,
        body_end: int,
        params: Set[str],
        file_idents: Set[str],
        macros: Set[str],
    ) -> FunctionAnalysis:
        body = masked[body_start:body_end]
        # 按语句扫描顶层与嵌套块的局部声明；同时检测同名遮蔽
        decl_counts: Dict[str, int] = {}
        first_decl_span: Dict[str, ByteSpan] = {}
        nested_decls: Set[str] = set()

        # 简易语句切分：追踪花括号深度
        depth = 0
        stmt_start = 1  # 跳过函数体开头的 '{'
        for delimiter in _STATEMENT_END.finditer(body, 1, len(body) - 1):
            idx = delimiter.start()
            ch = body[idx]
            if ch == 123:  # '{'
                depth += 1
                stmt_start = idx + 1
            elif ch == 125:  # '}'
                depth = max(0, depth - 1)
                stmt_start = idx + 1
            elif ch == 59:  # ';'
                stmt = body[stmt_start:idx]
                for var_name, rel_start, rel_end in self._extract_decl_vars(stmt):
                    abs_start = body_start + stmt_start + rel_start
                    abs_end = body_start + stmt_start + rel_end
                    decl_counts[var_name] = decl_counts.get(var_name, 0) + 1
                    first_decl_span.setdefault(var_name, ByteSpan(abs_start, abs_end))
                    if depth > 0:
                        nested_decls.add(var_name)
                stmt_start = idx + 1

        skipped: Dict[str, str] = {}
        eligible_names: List[str] = []
        for name, count in decl_counts.items():
            if count > 1:
                skipped[name] = "shadowed_or_multiple_declarations"
            elif name in nested_decls:
                skipped[name] = "nested_block_declaration_requires_ast_backend"
            elif name in params:
                skipped[name] = "shadows_parameter"
            elif name in macros:
                skipped[name] = "collides_with_macro"
            else:
                eligible_names.append(name)

        analysis = FunctionAnalysis(
            name=func_name,
            file_path=file_path,
            source_sha256=source_sha,
            func_span=ByteSpan(header_start, body_end),
            params=params,
            visible_identifiers=file_idents,
            macros=macros,
            skipped_symbols=skipped,
        )

        if not eligible_names:
            return analysis

        # A typedef-based pointer declaration in a nested block can shadow a local.
        ambiguous = {m.start(1) for m in re.finditer(
            rb"(?:[;{}(])\s*(?!return\b)\w+(?:\s+\w+)*\s*\*+\s*([a-zA-Z_]\w*)\s*(?=[,;=\[])", body)}
        # 收集函数体内的全部安全绑定引用位置
        refs: Dict[str, List[ByteSpan]] = {name: [] for name in eligible_names}
        for m in _IDENT_RE.finditer(body):
            ident = m.group(0).decode("ascii")
            if ident not in refs:
                continue
            abs_start = body_start + m.start()
            abs_end = body_start + m.end()
            prev_tok = _prev_nonspace_bytes(masked, abs_start)
            next_tok = _next_nonspace_byte(masked, abs_end)
            # 排除结构体成员访问 .x / ->x、标签 x:
            if prev_tok in (b".", b"->"):
                continue
            if abs_start < first_decl_span[ident].start:
                skipped[ident] = "use_before_declaration"
                continue
            if abs_start != first_decl_span[ident].start:
                # Scan backwards only over the immediate token, even for huge functions.
                j = m.start()
                while j and body[j - 1] in b" \t\r\n\v\f":
                    j -= 1
                k = j
                while k and body[k - 1] in _IDENT_BYTES:
                    k -= 1
                if m.start() in ambiguous or (k < j and body[k:j] not in (b"return", b"case")):
                    skipped[ident] = "possible_shadow_or_label"
                    continue
            if next_tok == b":" and prev_tok != b"?":
                skipped[ident] = "ambiguous_label"
                continue
            # 排除直接函数调用名 foo(
            if next_tok == b"(":
                skipped[ident] = "ambiguous_call_identifier"
                continue
            refs[ident].append(ByteSpan(abs_start, abs_end))

        for name in eligible_names:
            if name in skipped:
                continue
            spans = refs[name]  # finditer already visits offsets in ascending order.
            if not spans:
                skipped[name] = "no_bound_references"
                continue
            sym_id = f"v{len(analysis.symbols) + 1}"
            analysis.symbols[sym_id] = LocalSymbolBinding(
                symbol_id=sym_id,
                name=name,
                decl_span=first_decl_span[name],
                ref_spans=spans,
                is_placeholder=bool(GHIDRA_PLACEHOLDER_RE.match(name)),
            )

        return analysis

    @staticmethod
    def _extract_decl_vars(stmt: bytes) -> List[Tuple[str, int, int]]:
        """从单条 C 语句中识别简单局部变量声明，如 `undefined4 local_1c;` 或 `int a = 0, *b;`。"""
        stripped = stmt.lstrip(b" \t\r\n")
        if not stripped:
            return []
        first_m = _IDENT_RE.match(stripped)
        if not first_m:
            return []
        first_word = first_m[0]
        if first_word not in _DECL_START_WORDS:
            return []
        # 排除控制流关键字或函数调用语句
        if _DECL_EXCLUDED.search(stripped):
            return []

        lead_offset = len(stmt) - len(stripped)
        # 跳过前导类型修饰符与 struct/union/enum 标签名
        words = _IDENT_RE.finditer(stripped, first_m.end())
        if first_word in _TAG_WORDS:
            next(words, None)
        for word in words:
            name = word[0]
            if name in _TAG_WORDS:
                next(words, None)
            elif name not in _DECL_START_WORDS:
                decl_region_start = word.start()
                break
        else:
            return []

        # 剩余部分按顶层逗号拆分成声明器（忽略初始化表达式与括号内部）
        if not _DECL_PREFIX.fullmatch(stripped, 0, decl_region_start):
            return []
        tail = stripped[decl_region_start:]
        found: List[Tuple[str, int, int]] = []
        for start, end in _declarator_ranges(tail):
            eq = tail.find(b"=", start, end)
            lhs = tail[start:end if eq < 0 else eq]
            if b"(" in lhs:
                continue
            match = _DECLARATOR.fullmatch(lhs)
            if not match:
                continue
            name = match[1].decode("ascii")
            if name not in C_KEYWORDS:
                base = lead_offset + decl_region_start + start
                found.append((name, base + match.start(1), base + match.end(1)))
        return found


def _declarator_ranges(tail: bytes):
    """Split on top-level commas, ignoring calls and array dimensions."""
    start = parens = brackets = 0
    for token in _DECL_DELIMITER.finditer(tail):
        ch = token[0]
        if ch == b"(":
            parens += 1
        elif ch == b")":
            parens = max(0, parens - 1)
        elif ch == b"[":
            brackets += 1
        elif ch == b"]":
            brackets = max(0, brackets - 1)
        elif not parens and not brackets:
            yield start, token.start()
            start = token.end()
    if not parens and not brackets:
        yield start, len(tail)


class ClangASTAnalyzer(FallbackCAnalyzer):
    """Optionally require agreement between lexical spans and Clang bindings."""

    backend_name = "clang_ast"

    def __init__(self, *, fallback_on_error: bool = False):
        from clang import cindex

        try:
            self.index = cindex.Index.create()
        except cindex.LibclangError as exc:
            raise ImportError("libclang unavailable") from exc
        self.kind = cindex.CursorKind
        self.fallback_on_error = fallback_on_error
        self.parse_errors = {}
        self._load_error = getattr(cindex, "TranslationUnitLoadError", ())

    def analyze_file(self, source_bytes, file_path, compile_args=None):
        functions = super().analyze_file(source_bytes, file_path)
        try:
            unit = self.index.parse(file_path, args=["-x", "c", *(compile_args or [])],
                                    unsaved_files=[(file_path, source_bytes)])
            error = next((d for d in unit.diagnostics if d.severity >= d.Error), None)
        except self._load_error as exc:
            error = exc
        if error is not None:
            message = str(getattr(error, "spelling", error)).splitlines()
            reason = "clang_parse_error:" + (message[0][:160] if message else "unknown")
            self.parse_errors[file_path] = reason
            if not self.fallback_on_error:
                for func in functions:
                    for symbol in func.symbols.values():
                        func.skipped_symbols[symbol.name] = reason
                    func.symbols.clear()
            return functions
        offsets = {}
        for cursor in unit.cursor.walk_preorder():
            if str(cursor.location.file) != file_path:
                continue
            if cursor.kind == self.kind.VAR_DECL:
                offsets[cursor.location.offset] = {cursor.location.offset}
            elif cursor.kind == self.kind.DECL_REF_EXPR and cursor.referenced:
                key = cursor.referenced.location.offset
                if key in offsets:
                    offsets[key].add(cursor.location.offset)
        for func in functions:
            for key, symbol in list(func.symbols.items()):
                if offsets.get(symbol.decl_span.start) != {s.start for s in symbol.ref_spans}:
                    func.skipped_symbols[symbol.name] = "clang_binding_unconfirmed"
                    del func.symbols[key]
        return functions


def make_analyzer(name):
    if name in ("clang", "auto"):
        try:
            return ClangASTAnalyzer(fallback_on_error=(name == "auto"))
        except (ImportError, OSError):
            pass
    return FallbackCAnalyzer()
