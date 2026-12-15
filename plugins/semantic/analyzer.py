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
    """.split()
)

# Ghidra 反编译常见的无意义局部占位符模式（用于 Referee 优先级打分，而非硬编码白名单）。
GHIDRA_PLACEHOLDER_RE = re.compile(
    r"^(?:local_[0-9a-fA-F]+|[a-z]{1,3}Var\d+|auStack_[0-9a-fA-F]+|"
    r"acStack_[0-9a-fA-F]+|abStack_[0-9a-fA-F]+|aiStack_[0-9a-fA-F]+|"
    r"unaff_[A-Za-z0-9_]+|extraout_[A-Za-z0-9_]+|in_[A-Za-z0-9_]+)$"
)

_IDENT_RE = re.compile(rb"[A-Za-z_][A-Za-z0-9_]*")
_DECL_START_WORDS = frozenset(
    """
    const volatile register auto static signed unsigned short long
    char int float double void _Bool bool byte uchar uint ulong ushort
    ulonglong longlong size_t ssize_t intptr_t uintptr_t
    undefined undefined1 undefined2 undefined4 undefined8 undefined16
    struct union enum
    """.split()
)


@dataclass(frozen=True)
class ByteSpan:
    start: int
    end: int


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


def _noncode_spans(raw: bytes):
    """Yield (start, end, is_literal) so comment delimiters inside strings stay intact."""
    i = 0
    while i < len(raw):
        start = i
        if raw.startswith(b"//", i):
            i += 2
            while i < len(raw):
                if raw[i] in (10, 13):
                    if raw[i - 1] != 92:
                        break
                    if raw.startswith(b"\r\n", i):
                        i += 1
                i += 1
            yield start, i, False
        elif raw.startswith(b"/*", i):
            end = raw.find(b"*/", i + 2)
            i = len(raw) if end < 0 else end + 2
            yield start, i, False
        elif raw[i] in (34, 39):
            i += 1
            while i < len(raw):
                cur = raw[i]
                i += 1
                if cur == 92:
                    i = min(i + 1, len(raw))
                elif cur == raw[start]:
                    break
            yield start, i, True
        else:
            i += 1


def strip_comments(raw: bytes) -> bytes:
    """Compact comments for the model without joining adjacent tokens."""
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
    out = bytearray(raw)
    for start, end, _ in _noncode_spans(raw):
        out[start:end] = re.sub(rb"[^\r\n]", b" ", raw[start:end])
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
                directive.clear()
        pos = end
    return bytes(out), macros


def sensitive_wrappers(sensitive, dependencies):
    """Propagate stringification/pasting through aliases and forwarding macros."""
    wrappers = set(sensitive)
    pending = list(sensitive)
    callers = {}
    for macro, refs in dependencies.items():
        for ref in refs:
            callers.setdefault(ref, set()).add(macro)
    while pending:
        for caller in callers.get(pending.pop(), ()):
            if caller not in wrappers:
                pending.append(caller)
                wrappers.add(caller)
    return wrappers


def _macro_arguments(masked, span, sensitive):
    """Conservatively protect identifiers in the entire argument list, including nested expressions."""
    if not sensitive:
        return
    depth = 0
    for match in re.finditer(rb"[A-Za-z_]\w*\s*\(|[A-Za-z_]\w*|[()]", masked[span.start:span.end]):
        token = match[0]
        if token.endswith(b"("):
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
    pending = {m[0].decode() for m in _IDENT_RE.finditer(masked, span.start, span.end)}
    captured = set(_macro_arguments(masked, span, sensitive))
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
    if j >= 1 and masked[j - 1 : j + 1] == b"->":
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
        source_sha = hashlib.sha256(source_bytes).hexdigest()
        dependencies = {}
        sensitive = set()
        masked, macros = mask_noncode_bytes(source_bytes, dependencies=dependencies, sensitive=sensitive)
        sensitive = sensitive_wrappers(sensitive, dependencies)
        file_idents = {m.group(0).decode("ascii") for m in _IDENT_RE.finditer(masked)}
        results: List[FunctionAnalysis] = []

        for func_name, header_start, param_bytes, body_start, body_end in self._find_functions(masked):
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
            raw_body = source_bytes[body_start:body_end]
            if (re.search(rb"\\\r?\n", raw_body) or re.search(rb"(?m)^\s*#", raw_body)
                    or re.search(rb"\b(?:asm|__asm__|__asm)\b|[^\x00-\x7f]", masked[body_start:body_end])):
                for binding in analysis.symbols.values():
                    analysis.skipped_symbols[binding.name] = "unsupported_preprocessing_or_assembly"
                analysis.symbols.clear()
            protect_macro_references(analysis, masked, dependencies, sensitive)
            results.append(analysis)
        return results

    def _find_functions(self, masked: bytes) -> List[Tuple[str, int, bytes, int, int]]:
        """查找顶层函数定义，返回 (name, header_start, param_bytes, body_open_idx, body_close_idx)。"""
        out: List[Tuple[str, int, bytes, int, int]] = []
        n = len(masked)
        depth = 0
        i = 0
        while i < n:
            ch = masked[i]
            if ch == 123:  # '{'
                if depth == 0:
                    # 向前寻找最近的 ')' 及其匹配的 '('
                    j = i - 1
                    while j >= 0 and masked[j] in (32, 9, 10, 13):
                        j -= 1
                    if j >= 0 and masked[j] == 41:  # ')'
                        p_depth = 1
                        k = j - 1
                        while k >= 0 and p_depth > 0:
                            if masked[k] == 41:
                                p_depth += 1
                            elif masked[k] == 40:
                                p_depth -= 1
                            k -= 1
                        open_paren = k + 1
                        if p_depth == 0:
                            # 查找 '(' 前的函数名
                            before = masked[:open_paren].rstrip(b" \t\r\n")
                            m = re.search(rb"([A-Za-z_][A-Za-z0-9_]*)$", before)
                            if m:
                                fname = m.group(1).decode("ascii")
                                if fname not in C_KEYWORDS:
                                    # 找匹配的 '}'
                                    b_depth = 1
                                    end = i + 1
                                    while end < n and b_depth > 0:
                                        if masked[end] == 123:
                                            b_depth += 1
                                        elif masked[end] == 125:
                                            b_depth -= 1
                                        end += 1
                                    if b_depth == 0:
                                        # 向前定位声明行首
                                        line_start = max(masked.rfind(c, 0, m.start()) for c in (b";", b"}")) + 1
                                        while masked[line_start] in b" \t\r\n":
                                            line_start += 1
                                        out.append((fname, line_start, masked[open_paren + 1 : j], i, end))
                                        i = end
                                        continue
                depth += 1
            elif ch == 125:  # '}'
                depth = max(0, depth - 1)
            i += 1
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
            part = re.sub(r"\[[^\]]*\]", "", part).strip()
            m = re.search(r"([A-Za-z_][A-Za-z0-9_]*)$", part)
            if m and m.group(1) not in C_KEYWORDS:
                params.add(m.group(1))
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
        # A typedef-based pointer declaration in a nested block can shadow a local.
        ambiguous = {m.start(1) for m in re.finditer(
            rb"(?:[;{}(])\s*(?!return\b)\w+(?:\s+\w+)*\s*\*+\s*([a-zA-Z_]\w*)\s*(?=[,;=\[])", body)}
        # 按语句扫描顶层与嵌套块的局部声明；同时检测同名遮蔽
        decl_counts: Dict[str, int] = {}
        first_decl_span: Dict[str, ByteSpan] = {}
        nested_decls: Set[str] = set()

        # 简易语句切分：追踪花括号深度
        depth = 0
        stmt_start = 1  # 跳过函数体开头的 '{'
        for idx in range(1, len(body) - 1):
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
                while j and body[j - 1:j].isspace():
                    j -= 1
                k = j
                while k and (body[k - 1:k].isalnum() or body[k - 1] == 95):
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

        symbols: Dict[str, LocalSymbolBinding] = {}
        counter = 1
        for name in eligible_names:
            if name in skipped:
                continue
            spans = sorted(refs[name], key=lambda s: s.start)
            if not spans:
                skipped[name] = "no_bound_references"
                continue
            sym_id = f"v{counter}"
            counter += 1
            symbols[sym_id] = LocalSymbolBinding(
                symbol_id=sym_id,
                name=name,
                decl_span=first_decl_span[name],
                ref_spans=spans,
                is_placeholder=bool(GHIDRA_PLACEHOLDER_RE.match(name)),
            )

        return FunctionAnalysis(
            name=func_name,
            file_path=file_path,
            source_sha256=source_sha,
            func_span=ByteSpan(header_start, body_end),
            params=params,
            visible_identifiers=file_idents,
            macros=macros,
            symbols=symbols,
            skipped_symbols=skipped,
        )

    @staticmethod
    def _extract_decl_vars(stmt: bytes) -> List[Tuple[str, int, int]]:
        """从单条 C 语句中识别简单局部变量声明，如 `undefined4 local_1c;` 或 `int a = 0, *b;`。"""
        stripped = stmt.lstrip(b" \t\r\n")
        if not stripped:
            return []
        first_m = _IDENT_RE.match(stripped)
        if not first_m:
            return []
        first_word = first_m.group(0).decode("ascii")
        if first_word not in _DECL_START_WORDS:
            return []
        # 排除控制流关键字或函数调用语句
        if re.search(rb"\b(static|extern|typedef)\b", stripped):
            return []

        lead_offset = len(stmt) - len(stripped)
        # 跳过前导类型修饰符与 struct/union/enum 标签名
        pos = 0
        words = list(_IDENT_RE.finditer(stripped))
        if len(words) < 2:
            return []
        idx = 0
        while idx < len(words):
            w = words[idx].group(0).decode("ascii")
            if w in ("struct", "union", "enum"):
                idx += 2  # 跳过 struct Foo
                continue
            if w in _DECL_START_WORDS:
                idx += 1
                continue
            break
        if idx >= len(words):
            return []

        # 剩余部分按顶层逗号拆分成声明器（忽略初始化表达式与括号内部）
        decl_region_start = words[idx].start()
        if not re.fullmatch(rb"[\w\s*]+", stripped[:decl_region_start]):
            return []
        tail = stripped[decl_region_start:]
        found: List[Tuple[str, int, int]] = []
        p_depth = b_depth = 0
        part_start = 0
        for i in range(len(tail) + 1):
            ch = tail[i] if i < len(tail) else 44  # 末尾视作逗号
            if ch == 40:
                p_depth += 1
            elif ch == 41:
                p_depth = max(0, p_depth - 1)
            elif ch == 91:
                b_depth += 1
            elif ch == 93:
                b_depth = max(0, b_depth - 1)
            elif ch == 44 and p_depth == 0 and b_depth == 0:
                chunk = tail[part_start:i]
                # 截取 '=' 之前的声明符部分
                eq_pos = chunk.find(b"=")
                lhs = chunk if eq_pos == -1 else chunk[:eq_pos]
                # 忽略函数指针声明等复杂声明符（包含 '('）
                if b"(" not in lhs:
                    m_var = _IDENT_RE.search(lhs)
                    if m_var and re.fullmatch(rb"[\s*]*[A-Za-z_]\w*\s*(?:\[[^]]*\]\s*)*", lhs):
                        vname = m_var.group(0).decode("ascii")
                        if vname not in C_KEYWORDS:
                            rel_s = lead_offset + decl_region_start + part_start + m_var.start()
                            rel_e = lead_offset + decl_region_start + part_start + m_var.end()
                            found.append((vname, rel_s, rel_e))
                part_start = i + 1
        return found


class ClangASTAnalyzer(FallbackCAnalyzer):
    """Optionally require agreement between lexical spans and Clang bindings."""

    backend_name = "clang_ast"

    def __init__(self):
        from clang import cindex

        try:
            self.index = cindex.Index.create()
        except cindex.LibclangError as exc:
            raise ImportError("libclang unavailable") from exc
        self.kind = cindex.CursorKind

    def analyze_file(self, source_bytes, file_path, compile_args=None):
        functions = super().analyze_file(source_bytes, file_path)
        unit = self.index.parse(file_path, args=["-x", "c", *(compile_args or [])],
                                unsaved_files=[(file_path, source_bytes)])
        offsets = {}
        if not any(d.severity >= d.Error for d in unit.diagnostics):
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
            return ClangASTAnalyzer()
        except (ImportError, OSError):
            pass
    return FallbackCAnalyzer()
