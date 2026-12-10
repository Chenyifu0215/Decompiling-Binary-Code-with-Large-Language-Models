#!/usr/bin/env python3
"""diff_harness.py - differential harness for original vs rebuilt binaries (M1).

The harness runs a JSON corpus of black-box cases against two executables and
classifies each case as ``PASS`` / ``FAIL`` / ``INCOMPLETE``:

* ``PASS``       - exit code, stdout and stderr are identical, no stub was hit;
* ``FAIL``       - any of rc/stdout/stderr differs, or a run timed out / failed
                   to start;
* ``INCOMPLETE`` - outputs are identical but the rebuilt binary hit at least
                   one weak stub (the ``STUB_LOG`` file is non-empty).

A case has the fields ``name`` / ``argv`` / ``stdin`` / ``env`` / ``files``.
Every case gets a fresh sandbox with ``work/`` as the working directory and
``home/`` as ``HOME``; the corpus ``files`` mapping is written (relative paths
only) before each side runs, so the original and the rebuilt binary see an
identical initial state.  The rebuilt binary additionally gets
``STUB_LOG=<work>/stub.log``.

Usage::

    python plugins/diff_harness.py --original BIN --rebuilt EXE \\
        --corpus JSON --out DIR [--timeout 10]

``--out`` receives ``diff_report.json``.  On Windows both executables are WSL
ELF binaries and are executed through ``wsl`` (Windows paths are translated
with :func:`orchestrator.to_wsl`); on Linux they are executed directly.  The
process environment is rebuilt from scratch with ``LC_ALL=C``, ``LANG=C``,
``PATH`` and ``HOME``, then the case ``env`` overrides are applied.

Exit codes: 0 = no FAIL, 1 = at least one FAIL, 2 = argument / fatal error.
"""

from __future__ import annotations

import argparse
import datetime
import json
import platform
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

# --------------------------------------------------------------------------- #
# Constants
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


DEFAULT_TIMEOUT = 10.0
REPORT_NAME = "diff_report.json"
STUB_LOG_NAME = "stub.log"

#: Deterministic base PATH for both sides (WSL's default may depend on host).
BASE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

#: Maximum number of characters of each captured stream kept in the report.
MAX_REPORT_TEXT = 4096

STATUS_PASS = "PASS"
STATUS_FAIL = "FAIL"
STATUS_INCOMPLETE = "INCOMPLETE"
STATUSES = (STATUS_PASS, STATUS_FAIL, STATUS_INCOMPLETE)

#: WSL launcher used on Windows; ``--cd`` gives the same cwd as ``cwd=`` would
#: on Linux and avoids relying on wsl.exe's Windows-cwd translation.
_WSL_ENV = "/usr/bin/env"


class HarnessError(Exception):
    """Fatal harness error (bad corpus, unwritable output directory, ...)."""


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #


@dataclass
class RunResult:
    """Outcome of one executable invocation."""

    rc: int | None
    stdout: bytes = b""
    stderr: bytes = b""
    timed_out: bool = False
    start_error: str = ""

    @property
    def failed(self) -> bool:
        """True when the process did not produce a usable exit status."""
        return self.rc is None or self.timed_out or bool(self.start_error)


def decode(data: bytes) -> str:
    """Decode captured bytes for the JSON report (never raises)."""
    return (data or b"").decode("utf-8", errors="replace")


def truncate_text(text: str, limit: int = MAX_REPORT_TEXT) -> tuple[str, bool]:
    """Return ``(possibly_truncated_text, was_truncated)``."""
    if limit < 0:
        raise ValueError("limit must be >= 0")
    if len(text) <= limit:
        return text, False
    dropped = len(text) - limit
    return text[:limit] + "\n... [truncated %d chars]" % dropped, True


def read_stub_log(path) -> list[str]:
    """Read a ``STUB_LOG`` file as a list of non-empty, stripped lines.

    A missing, empty or unreadable file yields an empty list.  ``stub_hit()``
    appends one stub name per line (see ``plugins/stubgen.py``).
    """
    p = Path(path)
    if not p.is_file():
        return []
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return [line.strip() for line in text.splitlines() if line.strip()]


def count_stub_hits(path) -> int:
    """Number of stubs recorded in ``path`` (0 when the file is absent)."""
    return len(read_stub_log(path))


def normalize_output(data: bytes, original, rebuilt) -> bytes:
    """Normalize the program path/name that the tool prints in usage text.

    Original and rebuilt inevitably have different paths (and often different
    basenames), so ``cat --help`` would otherwise never match.  Replace full
    paths and a leading basename with ``<PROG>``; do not rewrite occurrences
    inside ordinary output.
    """
    if not data:
        return data
    paths = {str(original), str(rebuilt)}
    for path in paths:
        data = data.replace(path.encode("utf-8", "replace"), b"<PROG>")
    for path in paths:
        name = Path(path).name
        if not name:
            continue
        data = re.sub(
            rb"(?m)^" + re.escape(name.encode("utf-8", "replace")) + rb"(?=[ (\t])",
            b"<PROG>",
            data,
        )
    return data


def judge_status(
    rc_original: int | None,
    rc_rebuilt: int | None,
    stdout_equal: bool,
    stderr_equal: bool,
    stub_hits: int,
    require_original_success: bool = False,
) -> str:
    """Classify one case.

    Any difference in rc/stdout/stderr is a FAIL.  Identical outputs with at
    least one logged stub hit are INCOMPLETE, otherwise PASS.  ``None`` rc means
    the run timed out or could not be started, which is always a FAIL.
    """
    if rc_original is None or rc_rebuilt is None:
        return STATUS_FAIL
    if require_original_success and rc_original != 0:
        # The original binary is the oracle; a crash/nonzero exit cannot be
        # used to declare the rebuilt program correct.
        return STATUS_FAIL
    if rc_original != rc_rebuilt or not stdout_equal or not stderr_equal:
        return STATUS_FAIL
    if stub_hits > 0:
        return STATUS_INCOMPLETE
    return STATUS_PASS


def make_environment(home_dir, case_env=None, stub_log=None) -> dict[str, str]:
    """Build the complete child environment.

    The base is ``LC_ALL=C``, ``LANG=C``, a fixed ``PATH`` and ``HOME`` (the
    case's private home directory).  ``case_env`` overrides the base, and
    ``stub_log`` - when given - always wins so the harness can find the log.
    Values are converted to Linux form on Windows because they are passed to
    the WSL process through ``env -i``.
    """
    home = to_wsl(home_dir) if IS_WINDOWS else str(home_dir)
    env = {
        "LC_ALL": "C",
        "LANG": "C",
        "PATH": BASE_PATH,
        "HOME": home,
    }
    for key, value in (case_env or {}).items():
        env[str(key)] = str(value)
    if stub_log is not None:
        env["STUB_LOG"] = (
            to_wsl(stub_log) if IS_WINDOWS else str(stub_log)
        )
    return env


def summarize(cases) -> dict:
    """Count case statuses; the returned dict is the report ``summary``."""
    counts = {STATUS_PASS: 0, STATUS_FAIL: 0, STATUS_INCOMPLETE: 0}
    for case in cases:
        status = case.get("status")
        if status not in counts:
            raise ValueError("unknown case status: %r" % (status,))
        counts[status] += 1
    return {
        "total": len(cases),
        "pass": counts[STATUS_PASS],
        "fail": counts[STATUS_FAIL],
        "incomplete": counts[STATUS_INCOMPLETE],
    }


def build_report(cases) -> dict:
    """Assemble the minimal report structure ``{summary, cases}``."""
    cases = list(cases)
    return {"summary": summarize(cases), "cases": cases}


def load_corpus(path) -> list[dict]:
    """Load and validate a corpus JSON file.

    The root must be a list of objects.  Missing optional fields get sensible
    defaults, but wrong types are fatal so a silent typo cannot turn into a
    green run.  ``stdin`` is stored as a string and encoded at run time.
    """
    p = Path(path)
    try:
        raw = p.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise HarnessError("cannot read corpus %s: %s" % (p, exc)) from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HarnessError("invalid corpus JSON %s: %s" % (p, exc)) from exc
    if not isinstance(data, list):
        raise HarnessError("corpus must be a JSON list, got %s"
                           % type(data).__name__)

    cases = []
    for index, item in enumerate(data):
        where = "corpus case #%d" % index
        if not isinstance(item, dict):
            raise HarnessError("%s must be an object" % where)
        name = item.get("name", "case-%03d" % index)
        if not isinstance(name, str) or not name.strip():
            name = "case-%03d" % index
        argv = item.get("argv", [])
        if argv is None:
            argv = []
        if not isinstance(argv, list) or not all(
            isinstance(arg, str) for arg in argv
        ):
            raise HarnessError("%s: argv must be a list of strings" % where)
        stdin = item.get("stdin", "")
        if stdin is None:
            stdin = ""
        if not isinstance(stdin, str):
            raise HarnessError("%s: stdin must be a string" % where)
        env = item.get("env", {})
        if env is None:
            env = {}
        if not isinstance(env, dict):
            raise HarnessError("%s: env must be an object" % where)
        files = item.get("files", {})
        if files is None:
            files = {}
        if not isinstance(files, dict):
            raise HarnessError("%s: files must be an object" % where)
        for rel, content in files.items():
            if not isinstance(rel, str) or not isinstance(content, str):
                raise HarnessError(
                    "%s: files must map relative path strings to text" % where
                )
        cases.append(
            {
                "name": name,
                "argv": list(argv),
                "stdin": stdin,
                "env": dict(env),
                "files": dict(files),
            }
        )
    return cases


# --------------------------------------------------------------------------- #
# Sandbox / invocation
# --------------------------------------------------------------------------- #


def _safe_relative_path(root: Path, rel: str) -> Path:
    """Resolve ``rel`` under ``root``, rejecting absolute and escaping paths."""
    if not isinstance(rel, str) or not rel.strip():
        raise ValueError("file path must be a non-empty string")
    # Accept Windows-style separators in corpora that may be authored on either
    # side; a literal backslash in a Linux filename is not a useful corpus key.
    candidate = Path(rel.replace("\\", "/"))
    if candidate.is_absolute() or candidate.drive:
        raise ValueError("file path must be relative: %s" % rel)
    root = root.resolve()
    target = (root / candidate).resolve()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise ValueError("file path escapes workdir: %s" % rel) from exc
    return target


def write_case_files(workdir: Path, files: dict) -> None:
    """Write the corpus ``files`` mapping into ``workdir`` (UTF-8 bytes)."""
    for rel, content in files.items():
        target = _safe_relative_path(workdir, rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content.encode("utf-8"))


def reset_sandbox(case_dir: Path, files: dict) -> tuple[Path, Path]:
    """Recreate ``work/`` and ``home/`` and write the case files.

    The same directory names are used for both sides, so programs that embed
    the cwd or ``HOME`` in their output still compare equal.
    """
    workdir = case_dir / "work"
    home = case_dir / "home"
    for directory in (workdir, home):
        if directory.exists():
            shutil.rmtree(directory)
        directory.mkdir(parents=True)
    write_case_files(workdir, files)
    return workdir, home


def _slug(name: str, index: int) -> str:
    """Stable, filesystem-safe workdir name."""
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("_.")
    if not slug:
        slug = "case"
    return "%03d_%s" % (index, slug[:60])


def binary_path_for_run(binary) -> str:
    """Return the path handed to the child process.

    On Windows the arguments are usually Windows paths to WSL ELF files and are
    converted to ``/mnt/<drive>/...``.  A POSIX-absolute path that does not
    exist as a Windows path (``/bin/echo`` in tests) is treated as an already
    valid WSL path and passed through unchanged.
    """
    raw = str(binary)
    if not IS_WINDOWS:
        p = Path(raw)
        try:
            return str(p.resolve()) if p.exists() else raw
        except OSError:
            return raw
    p = Path(raw)
    if raw.startswith("/") and not p.exists():
        return raw
    try:
        resolved = p.resolve()
    except OSError:
        resolved = p
    return to_wsl(resolved)


def build_invocation(binary, argv, workdir: Path, env: dict):
    """Return ``(command, cwd, child_env)`` for one run.

    On Windows this is ``wsl --cd <workdir> --exec /usr/bin/env -i ...`` so the
    child sees exactly ``env``; the Windows process keeps its own environment.
    On Linux the child gets ``env`` and ``cwd=workdir`` directly.
    """
    target = binary_path_for_run(binary)
    argv = [str(arg) for arg in argv]
    if IS_WINDOWS:
        command = [
            "wsl",
            "--cd",
            to_wsl(workdir),
            "--exec",
            _WSL_ENV,
            "-i",
        ]
        command.extend("%s=%s" % item for item in env.items())
        command.append(target)
        command.extend(argv)
        return command, None, None
    return [target] + argv, str(workdir), dict(env)


def run_command(
    binary,
    argv,
    workdir: Path,
    env: dict,
    timeout: float,
    stdin_bytes: bytes = b"",
) -> RunResult:
    """Run one executable and capture rc/stdout/stderr with a timeout."""
    command, cwd, child_env = build_invocation(binary, argv, workdir, env)
    try:
        proc = subprocess.run(
            command,
            cwd=cwd,
            env=child_env,
            input=stdin_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or b""
        stderr = exc.stderr or b""
        if isinstance(stdout, str):
            stdout = stdout.encode("utf-8", errors="replace")
        if isinstance(stderr, str):
            stderr = stderr.encode("utf-8", errors="replace")
        return RunResult(
            rc=None,
            stdout=stdout,
            stderr=stderr,
            timed_out=True,
        )
    except OSError as exc:
        return RunResult(rc=None, start_error=str(exc))
    return RunResult(
        rc=proc.returncode,
        stdout=proc.stdout or b"",
        stderr=proc.stderr or b"",
    )


# --------------------------------------------------------------------------- #
# Case execution and reporting
# --------------------------------------------------------------------------- #


def _failure_reason(
    original: RunResult,
    rebuilt: RunResult,
    stdout_equal: bool,
    stderr_equal: bool,
    timeout: float,
) -> str:
    """Human-readable explanation for a FAIL case."""
    parts = []
    if original.timed_out:
        parts.append("original timed out after %gs" % timeout)
    if rebuilt.timed_out:
        parts.append("rebuilt timed out after %gs" % timeout)
    if original.start_error:
        parts.append("original failed to start: %s" % original.start_error)
    if rebuilt.start_error:
        parts.append("rebuilt failed to start: %s" % rebuilt.start_error)
    if (
        original.rc is not None
        and rebuilt.rc is not None
        and original.rc != rebuilt.rc
    ):
        parts.append(
            "exit code differs: original=%d rebuilt=%d"
            % (original.rc, rebuilt.rc)
        )
    if not stdout_equal:
        parts.append(
            "stdout differs: original=%d bytes rebuilt=%d bytes"
            % (len(original.stdout), len(rebuilt.stdout))
        )
    if not stderr_equal:
        parts.append(
            "stderr differs: original=%d bytes rebuilt=%d bytes"
            % (len(original.stderr), len(rebuilt.stderr))
        )
    return "; ".join(parts) or "case failed"


def _capture_fields(prefix: str, result: RunResult) -> dict:
    """Truncated report fields for one side."""
    stdout, stdout_truncated = truncate_text(decode(result.stdout))
    stderr, stderr_truncated = truncate_text(decode(result.stderr))
    return {
        "stdout_%s" % prefix: stdout,
        "stderr_%s" % prefix: stderr,
        "stdout_%s_bytes" % prefix: len(result.stdout),
        "stderr_%s_bytes" % prefix: len(result.stderr),
        "stdout_%s_truncated" % prefix: stdout_truncated,
        "stderr_%s_truncated" % prefix: stderr_truncated,
        "timed_out_%s" % prefix: result.timed_out,
        "start_error_%s" % prefix: result.start_error,
    }


def run_case(
    case: dict,
    index: int,
    out_dir: Path,
    original,
    rebuilt,
    timeout: float,
    require_original_success: bool = True,
) -> dict:
    """Run one corpus case and return its report record."""
    name = case["name"]
    argv = list(case["argv"])
    case_dir = out_dir / "work" / _slug(name, index)
    case_dir.mkdir(parents=True, exist_ok=True)
    stdin_bytes = case["stdin"].encode("utf-8")

    record = {
        "name": name,
        "argv": argv,
        "status": STATUS_FAIL,
        "rc_original": None,
        "rc_rebuilt": None,
        "stub_hits": 0,
        "stub_hit": False,
        "stdout_equal": False,
        "stderr_equal": False,
        "reason": "",
        "stdin": case["stdin"],
        "env": case["env"],
        "files": sorted(case["files"]),
        "workdir": str(case_dir / "work"),
    }
    # Present the same capture keys even if sandbox setup fails before any run.
    record.update(_capture_fields("original", RunResult(rc=None)))
    record.update(_capture_fields("rebuilt", RunResult(rc=None)))

    try:
        # Original: fresh sandbox with the corpus files.
        workdir, home = reset_sandbox(case_dir, case["files"])
        original_env = make_environment(home, case["env"])
        original_result = run_command(
            original, argv, workdir, original_env, timeout, stdin_bytes
        )

        # Rebuilt: reset to the same initial state, then add STUB_LOG.
        workdir, home = reset_sandbox(case_dir, case["files"])
        stub_log = workdir / STUB_LOG_NAME
        rebuilt_env = make_environment(home, case["env"], stub_log)
        rebuilt_result = run_command(
            rebuilt, argv, workdir, rebuilt_env, timeout, stdin_bytes
        )
        stub_hits = count_stub_hits(stub_log)
    except (OSError, ValueError, UnicodeError) as exc:
        record["reason"] = "case setup failed: %s" % exc
        return record

    stdout_equal = normalize_output(
        original_result.stdout, original, rebuilt
    ) == normalize_output(rebuilt_result.stdout, original, rebuilt)
    stderr_equal = normalize_output(
        original_result.stderr, original, rebuilt
    ) == normalize_output(rebuilt_result.stderr, original, rebuilt)
    status = judge_status(
        original_result.rc,
        rebuilt_result.rc,
        stdout_equal,
        stderr_equal,
        stub_hits,
        require_original_success=require_original_success,
    )

    if status == STATUS_FAIL:
        reason = _failure_reason(
            original_result,
            rebuilt_result,
            stdout_equal,
            stderr_equal,
            timeout,
        )
    elif status == STATUS_INCOMPLETE:
        reason = (
            "outputs match but %d stub hit(s) were logged" % stub_hits
        )
    else:
        reason = "outputs match; no stub hits"

    record.update(
        {
            "status": status,
            "rc_original": original_result.rc,
            "rc_rebuilt": rebuilt_result.rc,
            "stub_hits": stub_hits,
            "stub_hit": stub_hits > 0,
            "stdout_equal": stdout_equal,
            "stderr_equal": stderr_equal,
            "reason": reason,
        }
    )
    record.update(_capture_fields("original", original_result))
    record.update(_capture_fields("rebuilt", rebuilt_result))
    return record


def run_harness(
    original,
    rebuilt,
    corpus,
    out_dir,
    timeout: float = DEFAULT_TIMEOUT,
    require_original_success: bool = True,
) -> dict:
    """Run the whole corpus, write ``diff_report.json`` and return the report."""
    if timeout <= 0:
        raise HarnessError("timeout must be positive")
    cases = load_corpus(corpus)
    out = Path(out_dir)
    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise HarnessError(
            "cannot create output directory %s: %s" % (out, exc)
        ) from exc
    if not out.is_dir():
        raise HarnessError("output path is not a directory: %s" % out)
    out = out.resolve()

    records = [
        run_case(
            case, index + 1, out, original, rebuilt, timeout,
            require_original_success=require_original_success,
        )
        for index, case in enumerate(cases)
    ]
    report = build_report(records)
    report.update(
        {
            "original": str(original),
            "rebuilt": str(rebuilt),
            "corpus": str(Path(corpus).resolve()),
            "timeout": timeout,
            "generated_at": datetime.datetime.now(
                datetime.timezone.utc
            ).isoformat(timespec="seconds"),
        }
    )

    report_path = out / REPORT_NAME
    try:
        report_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        raise HarnessError("cannot write %s: %s" % (report_path, exc)) from exc
    return report


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Differential harness: run an original and a rebuilt binary over a "
            "JSON corpus and classify PASS / FAIL / INCOMPLETE."
        )
    )
    parser.add_argument("--original", required=True, help="original binary/ELF")
    parser.add_argument("--rebuilt", required=True, help="rebuilt executable")
    parser.add_argument("--corpus", required=True, help="corpus JSON file")
    parser.add_argument("--out", required=True, help="output directory")
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help="per-run timeout in seconds (default: %(default)s)",
    )
    parser.add_argument(
        "--allow-original-failure",
        action="store_true",
        help="do not require the original binary to exit 0 (usage-error corpora)",
    )
    parser.add_argument(
        "--allow-incomplete",
        action="store_true",
        help="do not fail the run when cases are INCOMPLETE due to stubs",
    )
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout must be > 0")

    try:
        report = run_harness(
            args.original,
            args.rebuilt,
            args.corpus,
            args.out,
            timeout=args.timeout,
            require_original_success=not args.allow_original_failure,
        )
    except HarnessError as exc:
        print("diff_harness: fatal: %s" % exc, file=sys.stderr)
        return 2
    except (OSError, UnicodeError) as exc:
        print("diff_harness: fatal: %s" % exc, file=sys.stderr)
        return 2

    summary = report["summary"]
    print(
        "diff_harness: %d case(s) -> %d PASS, %d FAIL, %d INCOMPLETE"
        % (
            summary["total"],
            summary["pass"],
            summary["fail"],
            summary["incomplete"],
        )
    )
    for case in report["cases"]:
        if case["status"] != STATUS_PASS:
            print(
                "  %-10s %-28s %s"
                % (case["status"], case["name"], case["reason"])
            )
    print("report: %s" % (Path(args.out).resolve() / REPORT_NAME))
    if summary["fail"]:
        return 1
    if summary["incomplete"] and not args.allow_incomplete:
        print(
            "diff_harness: %d INCOMPLETE case(s); use --allow-incomplete "
            "to accept stub-backed results" % summary["incomplete"],
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
