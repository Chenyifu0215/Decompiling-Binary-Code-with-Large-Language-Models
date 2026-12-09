#!/usr/bin/env python3
"""llm.py - Patch proposers for the static-repair loop.

Two implementations, same interface `propose(errors, build_dir) -> list[patches]`:

    FallbackProposer  -- deterministic rule library (no network / no key).
                        The "safety net" that always works, and the baseline
                        for the loop to be tested end-to-end without an LLM.

    LLMProposer       -- calls an OpenAI-compatible chat/completions endpoint
                        (works for OpenAI, DeepSeek, local Ollama/vLLM, ...).
                        Configured via env vars; see `make_proposer`.

The rule library grows over time: every fix that an LLM keeps re-proposing can
be distilled into a FallbackProposer rule so it no longer costs a model call.
"""

import json
import logging
import os
import re
import urllib.request
from pathlib import Path

from patch import load_patches

LOG = logging.getLogger("llm")


# --------------------------------------------------------------------------- #
# Fallback rule library
# --------------------------------------------------------------------------- #
#
# Each rule: {"match": <regex on the compiler error message>,
#             "patches": [ <patch dicts> ]}
# A patch dict may omit "file"; it is filled in from the error's file field.

DEFAULT_RULES = [
    {
        "name": "slice-syntax",
        "match": r"request for member",
        "patches": [
            {
                "op": "regex",
                "pattern": r"(\b[A-Za-z_]\w*)\._(\d+)_(\d+)_",
                "repl": r"*(undefined\3 *)((char *)\1 + \2)",
                "count": 0,
            },
        ],
    },
    {
        "name": "array-assignment-to-memcpy",
        "match": r"assignment to expression with array type",
        "patches": [
            {
                "op": "regex",
                "pattern": (
                    r"(?m)^(\s*)([A-Za-z_]\w*(?:\[[^\]]+\])?)\s*=\s*"
                    r"([A-Za-z_]\w*(?:\[[^\]]+\])?)\s*;\s*$"
                ),
                "repl": r"\1memcpy((char *)\2, (char *)\3, sizeof(\2));",
                "count": 0,
            },
        ],
    },
    {
        "name": "switch-controlling-expression-to-integer",
        "match": r"switch quantity not an integer",
        "patches": [
            {
                "op": "regex",
                "pattern": r"\bswitch\s*\(([^)]+)\)",
                "repl": r"switch ((long)(\1))",
                "count": 0,
            },
        ],
    },
    {
        "name": "bit-complement-to-ulong",
        "match": r"wrong type argument to bit-complement",
        "patches": [
            {
                "op": "regex",
                "pattern": r"~\s*([A-Za-z_]\w*)",
                "repl": r"~(unsigned long)(\1)",
                "count": 0,
            },
        ],
    },
    # Add more rules here as new failure modes are catalogued. Each rule that
    # an LLM keeps proposing can be distilled into this library to avoid a
    # model round-trip next time.
]


class FallbackProposer:
    def __init__(self, rules=None):
        self.rules = rules if rules is not None else DEFAULT_RULES

    def propose(self, errors, build_dir):
        patches = []
        seen = set()
        for err in errors:
            msg = err.get("message", "")
            for rule in self.rules:
                if not re.search(rule["match"], msg):
                    continue
                for p in rule["patches"]:
                    p = dict(p)
                    p.setdefault("file", err.get("file"))
                    key = json.dumps(p, sort_keys=True)
                    if key in seen:
                        continue
                    seen.add(key)
                    patches.append(p)
                break
        return patches


# --------------------------------------------------------------------------- #
# LLM proposer (OpenAI-compatible chat/completions)
# --------------------------------------------------------------------------- #

SYSTEM_PROMPT = """You repair decompiled C code so it compiles with gcc.
Given a list of compiler errors and the relevant source files, propose the
minimal set of patches that fixes those errors.

Reply ONLY with a JSON object of this exact shape:
{"patches": [
  {"op": "replace", "file": "apply_op.c", "old": "exact old text", "new": "replacement"},
  {"op": "regex", "file": "apply_op.c", "pattern": "regex", "repl": "replacement", "count": 0}
]}

Rules:
- "replace" replaces an exact substring; "regex" uses Python re.subn.
- "count" defaults to 0 (replace all); use 1 for a single occurrence.
- Only emit patches for the errors shown. Do not rename functions or refactor.
- If no change is needed, return {"patches": []}.
- Common Ghidra decompilation errors and how to fix them:
  - "assignment to expression with array type": a variable was decompiled as a
    byte array but assigned like a scalar. Either index the array (`buf[0]=x`)
    or change the declaration to a pointer/scalar.
  - "invalid type argument of unary '*'" with "long int"/"undefined8": the value
    is a pointer decompiled as an integer. Cast it to a pointer type before
    dereferencing, e.g. `*(char **)x` instead of `*x`.
  - "invalid operands to binary &" with "unsigned char *": the value is a pointer
    used with bitwise &; cast it to an integer, e.g. `(unsigned long)x & y`.
  - "unknown type name 'X'": replace X with a known type (byte, uint, ulong,
    ulonglong, char, int, long, short, size_t, ...).
"""


SIGNATURE_PROMPT = """You are a reverse engineer specialized in x86-64 disassembly
and function signature recovery. Given a function's disassembly, decompiled
pseudocode and cross-references (call sites), infer its exact C signature.

x86-64 calling convention: the first 6 integer args are RDI, RSI, RDX, RCX, R8, R9.
The instructions right before each call site show the actual arguments passed
(e.g. "PUSH 0xa; POP RDX" means the 3rd argument is 10, i.e. a numeric base).

Reply ONLY with a JSON object of this exact shape:
{"return_type": "unsigned int", "params": ["char *arg", "char **endptr", "int base"], "variadic": false, "no_return": false, "calling_convention": "unknown"}

Rules:
- Set `variadic` to true only when the function reads stack/register varargs (va_list, stack0x..., or a NULL-terminated argument list).
- Set `no_return` to true only when the function never returns (abort/exit/_exit or an infinite loop).
- `calling_convention` should be one of: unknown, cdecl, stdcall, fastcall, thiscall, vectorcall, sysv, win64.
- Do NOT put "..." in `params`; use the `variadic` boolean instead.
- Do NOT use the `const` keyword (Ghidra's parser does not support it).
- Do NOT use glibc/glibc-internal typedef names (e.g. __sighandler_t, sighandler_t,
  __off_t, __pid_t, __time_t). For function-pointer parameters, degrade them to
  `void *` (Ghidra's parser cannot resolve those typedefs or function-pointer types).
- Infer parameter count and types from the register usage and call sites.
- TYPE PROPAGATION: if the function calls library functions whose signatures are
  listed below (under "callee anchors"), propagate their parameter types back:
  e.g. if it calls `strlen(x)` and strlen's signature is `size_t strlen(char *)`,
  then `x` is `char *`; if `x` is itself a parameter, that parameter is `char *`.
  Use this to sharpen your inferred parameter types.
- If you cannot infer, still output your best guess.
"""


SIGNATURE_BATCH_PROMPT = """You recover multiple x86-64 function signatures in one request.
Each input item contains name, current signature, pseudocode, assembly, call sites and
optional callee anchors. Infer each independently using the same ABI rules as the
single-function signature task.

Reply ONLY with JSON:
{"signatures": [
  {"name": "FUN_x", "return_type": "void", "params": ["char *arg"],
   "variadic": false, "no_return": false, "calling_convention": "unknown"}
]}

Rules:
- Return one entry per input function, using the exact input name.
- Use RDI/RSI/RDX/RCX/R8/R9 and call-site evidence for parameter count/type.
- Do not put "..." in params; use variadic.
- Do not use const or unresolved libc-internal typedefs.
- If evidence is insufficient, return the best conservative signature.
"""


TYPE_FIX_BATCH_PROMPT = """You repair type errors in multiple decompiled functions.
Each input item contains name, pseudocode, assembly, call sites and compiler errors.
Return exact source patches per function using the same rules as the single-function
type task.

Reply ONLY with JSON:
{"functions": [
  {"name": "FUN_x", "patches": [
    {"op": "replace", "file": "FUN_x.c", "old": "exact old text", "new": "replacement"}
  ]}
]}

Rules:
- Return one entry per input function; patches may be empty when unresolved.
- Patch file must be the source file named by the corresponding compiler errors.
- Do not use function-pointer casts, empty stubs or synthetic constants.
- All old text must match the provided pseudocode exactly.
"""


TYPE_FIX_PROMPT = """You are a reverse engineer. Given a decompiled function's
pseudocode, assembly, call sites and compiler errors, generate patches that fix
type errors INSIDE the function body (Ghidra decompiled a struct as a byte array,
a pointer as a long integer, etc.).

Reply ONLY with a JSON object of this exact shape:
{"patches": [{"op": "replace", "file": "xxx.c", "old": "exact old text", "new": "replacement"}]}

Rules:
- "replace" replaces an exact substring (must match the pseudocode exactly, including indentation).
- Fix type errors only:
  - "assignment to expression with array type": a variable was declared as an array
    but assigned like a scalar; change the declaration to a pointer/scalar.
  - "invalid type argument of unary '*'": a value is a pointer decompiled as an
    integer; change the declaration to a pointer, or cast at the dereference.
  - "invalid operands to binary &" / "|" / "<<": a pointer used with bitwise ops;
    cast it to an integer, e.g. `(unsigned long)x & y`.
  - "request for member": a struct was decompiled as a byte array; change the
    declaration to a pointer and use indexed/offset access.
- Do NOT rename functions or change signatures.
- If you cannot fix, return {"patches": []}.
"""


LINK_REPAIR_PROMPT = """You repair linker errors in a decompiled C project.
You are given JSON evidence for unresolved symbols: ELF/Ghidra metadata, raw
bytes when available, source references, and existing project symbols.

Reply ONLY with a JSON object of this exact shape:
{"actions": [
  {"symbol": "X", "kind": "data", "ctype": "unsigned char",
   "size": 16, "initializer_hex": "001122", "source": "elf-bytes"},
  {"symbol": "X", "kind": "intrinsic", "code": "..."},
  {"symbol": "X", "kind": "wrapper", "code": "..."},
  {"symbol": "X", "kind": "alias", "target": "existing_symbol"},
  {"symbol": "X", "kind": "source_patch",
   "patches": [{"op": "replace", "file": "x.c", "old": "...", "new": "..."}]},
  {"symbol": "X", "kind": "unresolved", "reason": "..."}
]}

Rules:
- Never invent data bytes. A data action is allowed only when the evidence for
  that symbol contains bytes_hex; initializer_hex must exactly match those bytes
  and size must equal their length.
- Never emit an empty function stub, a return-only-zero function, or a synthetic
  main. Missing real functions must remain unresolved unless a real alias or
  semantic wrapper is justified.
- wrapper must forward to a real libc or existing project function.
- intrinsic and wrapper must be external function definitions, not macros or
  static inline-only definitions.
- alias target must appear in evidence.existing_symbols.
- source_patch is only for correcting a bad reference; do not use it to hide a
  missing function or data definition.
- If evidence is insufficient, return kind=unresolved.
"""


RUNTIME_REPAIR_PROMPT = """You repair runtime semantic errors in a decompiled C project.
You are given JSON evidence containing either a crash signal, program counter,
backtrace and disassembly, or a failing black-box output mismatch, together
with the relevant decompiled source.

Reply ONLY with a JSON object of this exact shape:
{"actions": [
  {"symbol": "FUN_00101b00", "kind": "source_patch",
   "patches": [{"op": "replace", "file": "FUN_00101b00.c",
                "old": "exact old text", "new": "replacement"}]},
  {"symbol": "FUN_00101b00", "kind": "unresolved", "reason": "..."}
]}

Rules:
- Only source_patch and unresolved are allowed.
- Use the crash evidence and real assembly semantics. Do not guess.
- Do not add empty functions, return-only-zero/NULL fixes, synthetic main,
  stub implementations, or code that merely suppresses the crashing check.
- Do not add prototypes for project functions: function_prototypes.h already
  declares them. Use the existing declaration and assign call results to the
  appropriate local or extraout variable when needed.
- For output mismatches, focus on option/state handling and output formatting.
- Preserve function signatures and unrelated control flow.
- For x86-64 TLS/FS-base errors, __builtin_thread_pointer() is acceptable only
  when the disassembly proves the code reads through the FS segment base.
- Patches must use exact source text from the evidence.
- If the evidence is insufficient, return unresolved.
"""


ABI_REPAIR_PROMPT = """You repair ABI and function-signature conflicts in decompiled C.
You are given JSON evidence with compiler errors, current source and prototype,
Ghidra function metadata, entry instructions, thunk targets and call-site
register/assembly evidence.

Reply ONLY with a JSON object of this exact shape:
{"patches": [
  {"op": "replace", "file": "xxx.c", "old": "exact old text", "new": "replacement"},
  {"op": "replace", "file": "function_prototypes.h", "old": "exact old text", "new": "replacement"}
]}

Rules:
- Each request may cover multiple symbol/call-site groups. Close every touched
  group atomically: update its definition, function_prototypes.h and every file
  in that group's required_call_site_files. Do not leave a touched group
  half-patched; untouched groups may be deferred.
- Use the assembly evidence to determine parameter count, width, order and return type.
- If the function is a thunk, use the target function's ABI.
- xrefs[].call_arguments is the normalized pre-call register state. Use it as
  the authoritative argument mapping instead of re-deriving it from raw assembly.
- parameter_evidence.unused_parameters lists registers uniformly set by call
  sites but not read at the callee entry. These are unused parameters, not
  absent parameters: keep their ABI slots and recover the real argument
  expression from the binary/call-site evidence.
- Never pad missing call arguments with 0 or another synthetic constant. If the
  real argument cannot be recovered from evidence, return {"patches": []}.
- x86-64 integer arguments use RDI, RSI, RDX, RCX, R8, R9; DIL means an 8-bit argument.
- Do not guess when evidence is insufficient.
- Do not use function-pointer casts to hide a signature mismatch.
- Do not change unrelated functions.
- All old text must match the provided source exactly.
"""


_FENCE_RE = re.compile(r"^\s*```[^\n]*\n?(.*?)\n?```\s*$", re.DOTALL)


def _strip_code_fence(text):
    m = _FENCE_RE.match(text)
    return m.group(1).strip() if m else text


def parse_signature_data(data):
    """Validate an LLM signature response, including ABI attributes."""
    if not isinstance(data, dict):
        return None
    ret = str(data.get("return_type", "")).strip()
    params = data.get("params")
    if not ret or not isinstance(params, list):
        return None
    params = [str(p).strip() for p in params if str(p).strip()]
    variadic = bool(data.get("variadic", False))
    if variadic and not params:
        return None
    calling_convention = str(data.get("calling_convention") or "unknown").strip()
    allowed = {"unknown", "cdecl", "stdcall", "fastcall", "thiscall",
               "vectorcall", "sysv", "win64"}
    if calling_convention not in allowed:
        calling_convention = "unknown"
    return ret, params, {
        "variadic": variadic,
        "no_return": bool(data.get("no_return", False)),
        "calling_convention": calling_convention,
    }


class LLMProposer:
    def __init__(self, base_url=None, api_key=None, model=None, timeout=120,
                 context_lines=30):
        self.base_url = (
            base_url or os.environ.get("LLM_BASE_URL", "https://api.deepseek.com/v1")
        ).rstrip("/")
        self.api_key = api_key or os.environ.get("LLM_API_KEY", "")
        self.model = model or os.environ.get("LLM_MODEL", "deepseek-chat")
        self.timeout = timeout
        self.context_lines = max(1, int(context_lines))

    def _available(self):
        return bool(self.api_key)

    def _chat_json(self, system, user):
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": 0,
            "response_format": {"type": "json_object"},
        }
        req = urllib.request.Request(
            self.base_url + "/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + self.api_key,
            },
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        raw = (body.get("choices") or [{}])[0].get("message", {}).get("content") or ""
        text = _strip_code_fence(raw)
        try:
            return json.loads(text)
        except json.JSONDecodeError as e:
            raise RuntimeError("LLM returned non-JSON content: %r" % raw) from e

    def propose(self, errors, build_dir):
        if not self._available():
            raise RuntimeError(
                "LLMProposer needs LLM_API_KEY (and optionally LLM_BASE_URL / LLM_MODEL). "
                "Use --proposer fallback instead."
            )
        context = self._build_context(errors, build_dir)
        data = self._chat_json(SYSTEM_PROMPT, context)
        patches = data.get("patches", [])
        if not isinstance(patches, list):
            raise RuntimeError("LLM returned malformed patches: %r" % data)
        return patches

    def propose_link_repairs(self, evidence):
        """Return linker-repair actions for a structured evidence package."""
        if not self._available():
            raise RuntimeError("LLMProposer needs LLM_API_KEY")
        data = self._chat_json(LINK_REPAIR_PROMPT, json.dumps(
            evidence, ensure_ascii=False))
        actions = data.get("actions", [])
        if not isinstance(actions, list):
            raise RuntimeError("LLM returned malformed link actions: %r" % data)
        return actions

    def propose_runtime_repairs(self, evidence):
        """Return runtime source-patch actions for structured crash evidence."""
        if not self._available():
            raise RuntimeError("LLMProposer needs LLM_API_KEY")
        data = self._chat_json(RUNTIME_REPAIR_PROMPT, json.dumps(
            evidence, ensure_ascii=False))
        actions = data.get("actions", [])
        if not isinstance(actions, list):
            raise RuntimeError("LLM returned malformed runtime actions: %r" % data)
        return actions

    def propose_abi_repairs(self, evidence):
        """Return patches closed per symbol/call-site group."""
        if not self._available():
            raise RuntimeError("LLMProposer needs LLM_API_KEY")
        import abi_evidence

        requests = ([evidence] if (evidence.get("request_group")
                                  or evidence.get("request_groups"))
                    else list(abi_evidence.iter_abi_request_groups(evidence)))
        combined = []
        seen = set()
        total_items = 0
        total_batches = 0
        for request in requests:
            multi_group = len(request.get("errors") or []) > 1
            compact = abi_evidence.compact_abi_evidence(
                request,
                max_source_chars=4000 if multi_group else 12000,
                max_instructions=120 if multi_group else 300,
                max_xrefs=4 if multi_group else 8,
            )
            items = compact.get("errors") or []
            total_items += len(items)
            base = {key: value for key, value in compact.items()
                    if key != "errors"}
            payload_limit = 240000 if request.get("request_groups") else 120000
            if not items:
                batches = [compact]
            else:
                batches = []
                current = []
                for item in items:
                    candidate = current + [item]
                    payload = json.dumps(
                        dict(base, errors=candidate),
                        ensure_ascii=False).encode("utf-8")
                    if current and (len(candidate) > 6 or len(payload) > payload_limit):
                        batches.append(dict(base, errors=current))
                        current = [item]
                    else:
                        current = candidate
                    if len(current) == 1:
                        single = dict(base, errors=current)
                        if len(json.dumps(
                                single, ensure_ascii=False).encode("utf-8")) > payload_limit:
                            current = abi_evidence.compact_abi_evidence(
                                single, max_source_chars=4000,
                                max_instructions=120, max_xrefs=4)["errors"]
                if current:
                    batches.append(dict(base, errors=current))

            total_batches += len(batches)
            for batch in batches:
                data = self._chat_json(
                    ABI_REPAIR_PROMPT, json.dumps(batch, ensure_ascii=False))
                patches = data.get("patches", [])
                if not isinstance(patches, list):
                    raise RuntimeError(
                        "LLM returned malformed ABI patches: %r" % data)
                for patch in patches:
                    fingerprint = json.dumps(
                        patch, ensure_ascii=False, sort_keys=True)
                    if fingerprint not in seen:
                        seen.add(fingerprint)
                        combined.append(patch)
        LOG.info("ABI evidence: %d error(s), %d request batch(es)",
                 total_items, total_batches)
        return combined

    def infer_signature_ex(self, func_name, current_sig, c_code, asm, xrefs, callee_ctx=None):
        """Infer a signature plus ABI attributes; return (ret, params, attrs)."""
        if not self._available():
            return None
        parts = [
            "函数名: %s" % func_name,
            "当前 Ghidra 推断签名: %s" % current_sig,
            "",
            "伪代码:",
            c_code,
            "",
            "汇编:",
            asm,
            "",
            "调用点(交叉引用):",
            xrefs,
        ]
        if callee_ctx:
            parts += [
                "",
                "本函数调用的已知签名函数(可据此做类型传播):",
                callee_ctx,
            ]
        prompt = "\n".join(parts)
        try:
            data = self._chat_json(SIGNATURE_PROMPT, prompt)
        except Exception:
            return None
        return parse_signature_data(data)

    def infer_signatures_batch(self, items):
        """Infer several signatures in one request; return {name: parsed_tuple}."""
        if not self._available():
            return {}
        functions = []
        for item in items:
            functions.append({
                "name": item.get("name"),
                "current_signature": str(item.get("current_sig", ""))[:1000],
                "pseudocode": str(item.get("c_code", ""))[:5000],
                "assembly": str(item.get("asm", ""))[:2500],
                "call_sites": str(item.get("xrefs", ""))[:2500],
                "callee_anchors": str(item.get("callee_ctx") or "")[:1500],
            })
        try:
            data = self._chat_json(
                SIGNATURE_BATCH_PROMPT,
                json.dumps({"functions": functions}, ensure_ascii=False))
        except Exception:
            return {}
        result = {}
        for entry in data.get("signatures", []) or []:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name", ""))
            parsed = parse_signature_data(entry)
            if name and parsed is not None:
                result[name] = parsed
        return result

    def infer_signature(self, func_name, current_sig, c_code, asm, xrefs, callee_ctx=None):
        """Backward-compatible wrapper returning only (ret, params)."""
        result = self.infer_signature_ex(
            func_name, current_sig, c_code, asm, xrefs, callee_ctx=callee_ctx)
        if result is None:
            return None
        return result[0], result[1]

    def infer_type_fixes_batch(self, items):
        """Infer patches for several functions in one request."""
        if not self._available():
            return {}
        functions = []
        for item in items:
            errors = [{"file": error.get("file"),
                       "line": error.get("line"),
                       "message": error.get("message")}
                      for error in item.get("errors", [])]
            functions.append({
                "name": item.get("name"),
                "file": item.get("file"),
                "pseudocode": str(item.get("c_code", ""))[:5000],
                "assembly": str(item.get("asm", ""))[:2500],
                "call_sites": str(item.get("xrefs", ""))[:2500],
                "compiler_errors": errors[:30],
            })
        try:
            data = self._chat_json(
                TYPE_FIX_BATCH_PROMPT,
                json.dumps({"functions": functions}, ensure_ascii=False))
        except Exception:
            return {}
        result = {}
        for entry in data.get("functions", []) or []:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name", ""))
            patches = entry.get("patches")
            if name and isinstance(patches, list):
                result[name] = patches
        return result

    def infer_type_fixes(self, func_name, c_code, asm, xrefs, errors):
        """从证据推断函数体内部类型修复补丁；返回 patches 列表或 None。"""
        if not self._available():
            return None
        err_lines = "\n".join("  %s:%s: %s" % (e.get("file"), e.get("line"), e.get("message"))
                              for e in errors)
        prompt = (
            "函数名: %s\n\n伪代码:\n%s\n\n汇编:\n%s\n\n调用点:\n%s\n\n编译错误:\n%s"
        ) % (func_name, c_code, asm, xrefs, err_lines)
        try:
            data = self._chat_json(TYPE_FIX_PROMPT, prompt)
        except Exception:
            return None
        patches = data.get("patches", [])
        if not isinstance(patches, list) or not patches:
            return None
        return patches

    def _build_context(self, errors, build_dir):
        files = {}
        for err in errors:
            fname = err.get("file")
            if not fname or fname in files:
                continue
            path = Path(build_dir) / fname
            if path.is_file():
                files[fname] = path.read_text(encoding="utf-8", errors="replace").splitlines()

        parts = ["Compiler errors:"]
        for err in errors:
            parts.append("  %(file)s:%(line)s:%(col)s %(kind)s: %(message)s" % err)

        # 对每个报错，给报错行附近的前后 context_lines 行上下文（>> 标记报错行）
        for err in errors:
            fname = err.get("file")
            lines = files.get(fname)
            if not lines:
                continue
            ln = err.get("line", 0)
            start = max(0, ln - self.context_lines)
            end = min(len(lines), ln + self.context_lines)
            parts.append("\n===== %s (lines %d-%d) =====" % (fname, start + 1, end))
            for i in range(start, end):
                marker = ">>" if i == ln - 1 else "  "
                parts.append("%s %4d | %s" % (marker, i + 1, lines[i]))

        return "\n".join(parts)


def make_proposer(name, **kwargs):
    if name == "fallback":
        rules = kwargs.get("rules")
        rf = kwargs.get("rules_file")
        if isinstance(rf, str):
            if not Path(rf).is_file():
                raise FileNotFoundError("fallback rules file not found: %s" % rf)
            rules = load_patches(rf)
        return FallbackProposer(rules=rules)
    if name == "llm":
        return LLMProposer(
            base_url=kwargs.get("base_url"),
            api_key=kwargs.get("api_key"),
            model=kwargs.get("model"),
        )
    raise ValueError("unknown proposer: %r (use 'fallback' or 'llm')" % name)
