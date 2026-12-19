"""Plan one operation against the exact version currently in best/source."""
from .analyzer import FallbackCAnalyzer, mask_noncode_bytes, protect_macro_references, sensitive_wrappers


def build_analyzer_args(source, build_config=None):
    args = ["-std=gnu11", "-I", str(source)]
    for header in (build_config or {}).get("force_include") or []:
        args.extend(["-include", str(source / header)])
    return args


def _file_macro_context(raw, header_dependencies, header_sensitive):
    dependencies = {name: refs.copy() for name, refs in header_dependencies.items()}
    sensitive = header_sensitive.copy()
    masked, _ = mask_noncode_bytes(raw, dependencies=dependencies, sensitive=sensitive)
    return masked, dependencies, sensitive_wrappers(sensitive, dependencies)


def select(source, files, analyzer, processed, build_config=None, operation="rename_local"):
    compile_args = build_analyzer_args(source, build_config)
    is_rename = operation == "rename_local"
    header_dependencies = {}
    header_sensitive = set()
    macros = set()
    if is_rename:
        for path in sorted(source.rglob("*.h")):
            _, names = mask_noncode_bytes(path.read_bytes(), dependencies=header_dependencies,
                                          sensitive=header_sensitive)
            macros.update(names)
    best = None
    best_key = None
    for path in sorted(set(files)):
        raw = (source / path).read_bytes()
        macro_context = None
        for func in analyzer.analyze_file(raw, path, compile_args):
            if (path, func.name) in processed:
                continue
            if operation == "add_comments":
                key = (func.file_path, func.name)
                if best_key is None or key < best_key:
                    span = func.func_span
                    lines = len(raw[span.start:span.end].splitlines())
                    best, best_key = func, key
                continue
            if not func.symbols:
                continue
            if header_dependencies or header_sensitive:
                # Merge header and file macros only for files with rename candidates.
                if macro_context is None:
                    macro_context = _file_macro_context(raw, header_dependencies, header_sensitive)
                protect_macro_references(func, *macro_context)
            for key, symbol in list(func.symbols.items()):
                if symbol.name in macros:
                    func.skipped_symbols[symbol.name] = "header_macro"
                    del func.symbols[key]
            if func.symbols:
                key = (-sum(s.is_placeholder for s in func.symbols.values()),
                       -len(func.symbols), func.file_path, func.name)
                if best_key is None or key < best_key:
                    best, best_key = func, key
        # Paths are sorted. For comments, later files cannot win. Clang still
        # visits every file to collect its per-file diagnostics.
        if not is_rename and best is not None and type(analyzer) is FallbackCAnalyzer:
            break
    if best is None:
        return None
    func = best
    if operation == "add_comments":
        return func, dict(file=func.file_path, function=func.name, source_hash=func.source_sha256,
                          operation=operation, line_count=lines)
    func.macros.update(macros)
    plan = {"file": func.file_path, "function": func.name, "operation": "rename_local",
            "source_hash": func.source_sha256, "allowed": list(func.symbols),
            "symbols": [{"symbol": key, "current_name": s.name, "occurrences": len(s.ref_spans)}
                        for key, s in func.symbols.items()],
            "skipped_symbols": func.skipped_symbols}
    return func, plan
