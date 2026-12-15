"""Plan one operation against the exact version currently in best/source."""
from .analyzer import mask_noncode_bytes


def select(source, files, analyzer, processed):
    macros = set()
    for path in sorted(source.rglob("*.h")):
        macros.update(mask_noncode_bytes(path.read_bytes())[1])
    choices = []
    for path in sorted(set(files)):
        for func in analyzer.analyze_file((source / path).read_bytes(), path, ["-I", str(source)]):
            if (path, func.name) in processed:
                continue
            func.macros.update(macros)
            for key, symbol in list(func.symbols.items()):
                if symbol.name in macros:
                    func.skipped_symbols[symbol.name] = "header_macro"
                    del func.symbols[key]
            if func.symbols:
                choices.append(func)
    if not choices:
        return None
    func = max(choices, key=lambda f: sum(s.is_placeholder for s in f.symbols.values()))
    plan = {"file": func.file_path, "function": func.name, "operation": "rename_local",
            "source_hash": func.source_sha256, "allowed": list(func.symbols),
            "symbols": [{"symbol": key, "current_name": s.name, "occurrences": len(s.ref_spans)}
                        for key, s in func.symbols.items()],
            "skipped_symbols": func.skipped_symbols}
    return func, plan
