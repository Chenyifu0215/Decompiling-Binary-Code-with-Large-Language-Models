"""Plan one operation against the exact version currently in best/source."""
from .analyzer import mask_noncode_bytes, protect_macro_references, sensitive_wrappers


def build_analyzer_args(source, build_config=None):
    args = ["-std=gnu11", "-I", str(source)]
    for header in (build_config or {}).get("force_include") or []:
        args.extend(["-include", str(source / header)])
    return args


def select(source, files, analyzer, processed, build_config=None, operation="rename_local"):
    compile_args = build_analyzer_args(source, build_config)
    header_dependencies = {}
    header_sensitive = set()
    macros = set()
    for path in sorted(source.rglob("*.h")):
        _, names = mask_noncode_bytes(path.read_bytes(), dependencies=header_dependencies,
                                      sensitive=header_sensitive)
        macros.update(names)
    choices = []
    for path in sorted(set(files)):
        raw = (source / path).read_bytes()
        if header_dependencies or header_sensitive:
            dependencies = {name: refs.copy() for name, refs in header_dependencies.items()}
            sensitive = header_sensitive.copy()
            masked, _ = mask_noncode_bytes(raw, dependencies=dependencies, sensitive=sensitive)
            sensitive = sensitive_wrappers(sensitive, dependencies)
        for func in analyzer.analyze_file(raw, path, compile_args):
            if (path, func.name) in processed:
                continue
            if operation == "add_comments":
                span = func.func_span
                lines = len(raw[span.start:span.end].splitlines())
                choices.append((func, lines))
                continue
            if header_dependencies or header_sensitive:
                protect_macro_references(func, masked, dependencies, sensitive)
            func.macros.update(macros)
            for key, symbol in list(func.symbols.items()):
                if symbol.name in macros:
                    func.skipped_symbols[symbol.name] = "header_macro"
                    del func.symbols[key]
            if func.symbols:
                choices.append(func)
    if not choices:
        return None
    if operation == "add_comments":
        func, lines = min(choices, key=lambda item: (item[0].file_path, item[0].name))
        return func, dict(file=func.file_path, function=func.name, source_hash=func.source_sha256,
                          operation=operation, line_count=lines)
    func = min(choices, key=lambda f: (-sum(s.is_placeholder for s in f.symbols.values()),
                                       -len(f.symbols), f.file_path, f.name))
    plan = {"file": func.file_path, "function": func.name, "operation": "rename_local",
            "source_hash": func.source_sha256, "allowed": list(func.symbols),
            "symbols": [{"symbol": key, "current_name": s.name, "occurrences": len(s.ref_spans)}
                        for key, s in func.symbols.items()],
            "skipped_symbols": func.skipped_symbols}
    return func, plan
