"""Tests for plugins/diff_harness.py (M1 differential harness).

The pure tests cover the status decision, STUB_LOG reading, environment
construction, corpus parsing and report aggregation.  The end-to-end tests run
the real CLI against ``/bin/echo``, ``/bin/true``, ``/bin/sleep`` and
``/bin/cat``; on Windows those are WSL executables, so every e2e test is
skipped when neither WSL nor a POSIX userland is available.
"""

import json
import platform
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PLUGIN_DIR = ROOT / "plugins"
SCRIPT = PLUGIN_DIR / "diff_harness.py"
sys.path.insert(0, str(PLUGIN_DIR))

import diff_harness as dh  # noqa: E402


# --------------------------------------------------------------------------- #
# Environment helpers
# --------------------------------------------------------------------------- #


def _exec_available() -> bool:
    """True when /bin/echo can be executed by the harness in this session."""
    if platform.system() == "Windows":
        if shutil.which("wsl") is None:
            return False
        try:
            return subprocess.run(
                ["wsl", "--exec", "/bin/echo", "ok"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=60,
            ).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False
    return Path("/bin/echo").exists()


HAVE_EXEC = _exec_available()
needs_exec = pytest.mark.skipif(
    not HAVE_EXEC, reason="/bin/echo is not executable (no WSL on Windows)"
)

REQUIRED_CASE_KEYS = {
    "name",
    "argv",
    "status",
    "rc_original",
    "rc_rebuilt",
    "stub_hits",
    "stub_hit",
    "stdout_equal",
    "stderr_equal",
    "reason",
    "stdout_original",
    "stdout_rebuilt",
    "stderr_original",
    "stderr_rebuilt",
}


def _run_cli(tmp_path, original, rebuilt, cases, timeout=20.0, extra_args=()):
    """Run the harness CLI in a subprocess; return (CompletedProcess, out_dir)."""
    corpus = tmp_path / "corpus.json"
    corpus.write_text(json.dumps(cases), encoding="utf-8")
    return _run_cli_files(
        tmp_path, original, rebuilt, corpus, timeout, extra_args)


def _run_cli_files(tmp_path, original, rebuilt, corpus, timeout=20.0,
                   extra_args=()):
    out = tmp_path / "out"
    cmd = [
        sys.executable,
        str(SCRIPT),
        "--original",
        str(original),
        "--rebuilt",
        str(rebuilt),
        "--corpus",
        str(corpus),
        "--out",
        str(out),
        "--timeout",
        str(timeout),
    ]
    cmd.extend(extra_args)
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
    )
    return proc, out


def _load_report(out: Path) -> dict:
    path = out / "diff_report.json"
    assert path.is_file(), "missing report: %s" % path
    return json.loads(path.read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- #
# Pure: status decision
# --------------------------------------------------------------------------- #


def test_judge_status_pass():
    assert dh.judge_status(0, 0, True, True, 0) == dh.STATUS_PASS
    assert dh.judge_status(1, 1, True, True, 0) == dh.STATUS_PASS


def test_judge_status_any_difference_is_fail():
    assert dh.judge_status(1, 0, True, True, 0) == dh.STATUS_FAIL
    assert dh.judge_status(0, 1, True, True, 0) == dh.STATUS_FAIL
    assert dh.judge_status(0, 0, False, True, 0) == dh.STATUS_FAIL
    assert dh.judge_status(0, 0, True, False, 0) == dh.STATUS_FAIL
    # A timeout / failed start is represented by rc=None and is always FAIL,
    # even when both sides produced exactly the same (partial) output.
    assert dh.judge_status(None, None, True, True, 0) == dh.STATUS_FAIL
    assert dh.judge_status(None, 0, True, True, 0) == dh.STATUS_FAIL
    assert dh.judge_status(0, None, True, True, 0) == dh.STATUS_FAIL


def test_judge_status_incomplete():
    assert dh.judge_status(0, 0, True, True, 1) == dh.STATUS_INCOMPLETE
    assert dh.judge_status(7, 7, True, True, 3) == dh.STATUS_INCOMPLETE
    # Differences outrank stub hits.
    assert dh.judge_status(0, 1, True, True, 3) == dh.STATUS_FAIL


# --------------------------------------------------------------------------- #
# Pure: STUB_LOG, truncation, environment
# --------------------------------------------------------------------------- #


def test_read_stub_log_missing_and_empty(tmp_path):
    missing = tmp_path / "missing.log"
    assert dh.read_stub_log(missing) == []
    assert dh.count_stub_hits(missing) == 0

    empty = tmp_path / "empty.log"
    empty.write_bytes(b"")
    assert dh.read_stub_log(empty) == []
    assert dh.count_stub_hits(empty) == 0

    blank = tmp_path / "blank.log"
    blank.write_text("\n \n\t\n", encoding="utf-8")
    assert dh.count_stub_hits(blank) == 0


def test_read_stub_log_names(tmp_path):
    log = tmp_path / "stub.log"
    log.write_text("FUN_00101b00\n\n  FUN_001124b0  \n", encoding="utf-8")
    assert dh.read_stub_log(log) == ["FUN_00101b00", "FUN_001124b0"]
    assert dh.count_stub_hits(log) == 2


def test_read_stub_log_replaces_invalid_utf8(tmp_path):
    log = tmp_path / "stub.log"
    log.write_bytes(b"FUN_a\n\xff\xfe\n")
    lines = dh.read_stub_log(log)
    assert len(lines) == 2
    assert lines[0] == "FUN_a"


def test_truncate_text():
    text = "x" * 100
    shown, truncated = dh.truncate_text(text, limit=10)
    assert truncated is True
    assert shown.startswith("x" * 10)
    assert "truncated 90 chars" in shown

    shown, truncated = dh.truncate_text("short", limit=10)
    assert shown == "short"
    assert truncated is False


def test_make_environment_base_override_and_stub_log(tmp_path):
    home = tmp_path / "home"
    stub_log = tmp_path / "work" / "stub.log"
    env = dh.make_environment(
        home,
        {"LANG": "fr_FR.UTF-8", "EXTRA": "1", "STUB_LOG": "/tmp/ignored.log"},
        stub_log,
    )
    assert env["LC_ALL"] == "C"
    assert env["LANG"] == "fr_FR.UTF-8"
    assert env["PATH"] == dh.BASE_PATH
    assert env["EXTRA"] == "1"
    # HOME / STUB_LOG are Linux-form on Windows and absolute in both worlds.
    assert env["HOME"].replace("\\", "/").endswith("/home")
    assert env["STUB_LOG"].replace("\\", "/").endswith("/work/stub.log")
    assert env["STUB_LOG"] != "/tmp/ignored.log"


def test_make_environment_without_stub_log(tmp_path):
    env = dh.make_environment(tmp_path / "home", {"A": "b"})
    assert "STUB_LOG" not in env
    assert env["LC_ALL"] == "C"
    assert env["LANG"] == "C"


# --------------------------------------------------------------------------- #
# Pure: corpus loading and report aggregation
# --------------------------------------------------------------------------- #


def test_load_corpus_defaults(tmp_path):
    corpus = tmp_path / "corpus.json"
    corpus.write_text(
        json.dumps([{"name": "only-name"}, {"argv": ["--help"]}]),
        encoding="utf-8",
    )
    cases = dh.load_corpus(corpus)
    assert len(cases) == 2
    assert cases[0]["argv"] == []
    assert cases[0]["stdin"] == ""
    assert cases[0]["env"] == {}
    assert cases[0]["files"] == {}
    assert cases[1]["name"] == "case-001"


def test_load_corpus_rejects_bad_shapes(tmp_path):
    corrupt = tmp_path / "bad.json"
    corrupt.write_text("{not json", encoding="utf-8")
    with pytest.raises(dh.HarnessError):
        dh.load_corpus(corrupt)

    not_utf8 = tmp_path / "not-utf8.json"
    not_utf8.write_bytes(b"\xff\xfe[]")
    with pytest.raises(dh.HarnessError):
        dh.load_corpus(not_utf8)

    not_list = tmp_path / "object.json"
    not_list.write_text("{}", encoding="utf-8")
    with pytest.raises(dh.HarnessError):
        dh.load_corpus(not_list)

    bad_argv = tmp_path / "argv.json"
    bad_argv.write_text(
        json.dumps([{"name": "x", "argv": "--help"}]), encoding="utf-8"
    )
    with pytest.raises(dh.HarnessError):
        dh.load_corpus(bad_argv)

    bad_files = tmp_path / "files.json"
    bad_files.write_text(
        json.dumps([{"name": "x", "files": {"a": 1}}]), encoding="utf-8"
    )
    with pytest.raises(dh.HarnessError):
        dh.load_corpus(bad_files)


def test_summarize_and_report_structure():
    cases = [
        {"name": "a", "status": dh.STATUS_PASS},
        {"name": "b", "status": dh.STATUS_FAIL},
        {"name": "c", "status": dh.STATUS_INCOMPLETE},
        {"name": "d", "status": dh.STATUS_INCOMPLETE},
    ]
    assert dh.summarize(cases) == {
        "total": 4,
        "pass": 1,
        "fail": 1,
        "incomplete": 2,
    }
    report = dh.build_report(cases)
    assert set(report) == {"summary", "cases"}
    assert report["cases"] == cases
    assert report["summary"]["total"] == len(report["cases"])

    with pytest.raises(ValueError):
        dh.summarize([{"status": "BOGUS"}])


def test_write_case_files_rejects_escape(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    with pytest.raises(ValueError):
        dh.write_case_files(work, {"../escape.txt": "x"})
    if platform.system() == "Windows":
        with pytest.raises(ValueError):
            dh.write_case_files(work, {"C:\\abs.txt": "x"})


def test_write_case_files_nested_and_backslash_paths(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    dh.write_case_files(
        work, {"sub\\a.txt": "a", "deep/nested/b.txt": "b"}
    )
    assert (work / "sub" / "a.txt").read_text(encoding="utf-8") == "a"
    assert (work / "deep" / "nested" / "b.txt").read_text(encoding="utf-8") == "b"


def test_setup_failure_is_fail_with_capture_keys(tmp_path):
    corpus = tmp_path / "corpus.json"
    corpus.write_text(
        json.dumps([{"name": "escape", "files": {"../escape.txt": "x"}}]),
        encoding="utf-8",
    )
    report = dh.run_harness(
        "/bin/echo", "/bin/echo", corpus, tmp_path / "out"
    )
    assert report["summary"] == {
        "total": 1, "pass": 0, "fail": 1, "incomplete": 0
    }
    case = report["cases"][0]
    assert case["status"] == dh.STATUS_FAIL
    assert case["rc_original"] is None
    assert case["rc_rebuilt"] is None
    assert "setup failed" in case["reason"]
    assert REQUIRED_CASE_KEYS <= set(case)


# --------------------------------------------------------------------------- #
# End-to-end: PASS / FAIL / INCOMPLETE and report structure
# --------------------------------------------------------------------------- #


@needs_exec
def test_e2e_identical_binaries_pass(tmp_path):
    proc, out = _run_cli(
        tmp_path,
        "/bin/echo",
        "/bin/echo",
        [{"name": "echo", "argv": ["hello"], "stdin": "", "env": {},
          "files": {}}],
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    report = _load_report(out)
    assert report["summary"] == {
        "total": 1, "pass": 1, "fail": 0, "incomplete": 0
    }
    assert report["original"] == "/bin/echo"
    assert report["rebuilt"] == "/bin/echo"
    assert report["timeout"] == 20.0
    case = report["cases"][0]
    assert REQUIRED_CASE_KEYS <= set(case)
    assert case["name"] == "echo"
    assert case["argv"] == ["hello"]
    assert case["status"] == dh.STATUS_PASS
    assert case["rc_original"] == 0
    assert case["rc_rebuilt"] == 0
    assert case["stdout_equal"] is True
    assert case["stderr_equal"] is True
    assert case["stub_hits"] == 0
    assert case["stub_hit"] is False
    assert "hello" in case["stdout_original"]
    assert case["stdout_original"] == case["stdout_rebuilt"]
    assert case["stdout_original_bytes"] == case["stdout_rebuilt_bytes"]


@needs_exec
def test_e2e_different_outputs_fail(tmp_path):
    proc, out = _run_cli(
        tmp_path,
        "/bin/echo",
        "/bin/true",
        [{"name": "mismatch", "argv": ["hello"]}],
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    report = _load_report(out)
    assert report["summary"] == {
        "total": 1, "pass": 0, "fail": 1, "incomplete": 0
    }
    case = report["cases"][0]
    assert case["status"] == dh.STATUS_FAIL
    assert case["stdout_equal"] is False or case["stderr_equal"] is False
    assert "differs" in case["reason"]
    assert case["stdout_original"] != case["stdout_rebuilt"]


@needs_exec
def test_e2e_different_exit_codes_fail(tmp_path):
    proc, out = _run_cli(
        tmp_path,
        "/bin/true",
        "/bin/false",
        [{"name": "rc_mismatch", "argv": []}],
    )
    assert proc.returncode == 1
    report = _load_report(out)
    case = report["cases"][0]
    assert case["status"] == dh.STATUS_FAIL
    assert case["rc_original"] == 0
    assert case["rc_rebuilt"] == 1
    assert "exit code differs" in case["reason"]


@needs_exec
def test_e2e_nonempty_stub_log_is_incomplete(tmp_path):
    proc, out = _run_cli(
        tmp_path,
        "/bin/echo",
        "/bin/echo",
        [
            {
                "name": "stubbed",
                "argv": ["same"],
                "files": {"stub.log": "FUN_00101b00\nFUN_001124b0\n"},
            }
        ],
        extra_args=["--allow-incomplete"],
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    report = _load_report(out)
    assert report["summary"] == {
        "total": 1, "pass": 0, "fail": 0, "incomplete": 1
    }
    case = report["cases"][0]
    assert case["status"] == dh.STATUS_INCOMPLETE
    assert case["stdout_equal"] is True
    assert case["stderr_equal"] is True
    assert case["stub_hits"] == 2
    assert case["stub_hit"] is True
    assert "stub" in case["reason"]


@needs_exec
def test_e2e_real_stub_log_write_is_incomplete(tmp_path):
    """The rebuilt process itself writes STUB_LOG through WSL/direct exec."""
    script = (
        "if [ -n \"$STUB_LOG\" ]; then "
        "printf 'FUN_real\\n' >> \"$STUB_LOG\"; fi; echo ok"
    )
    proc, out = _run_cli(
        tmp_path,
        "/bin/sh",
        "/bin/sh",
        [{"name": "real_stub", "argv": ["-c", script]}],
        extra_args=["--allow-incomplete"],
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    report = _load_report(out)
    case = report["cases"][0]
    assert case["status"] == dh.STATUS_INCOMPLETE
    assert case["stdout_equal"] is True
    assert case["stderr_equal"] is True
    assert case["stub_hits"] == 1
    assert case["stub_hit"] is True
    assert case["stdout_original"] == "ok\n"


@needs_exec
def test_e2e_real_cat_stdin_and_file(tmp_path):
    proc, out = _run_cli(
        tmp_path,
        "/bin/cat",
        "/bin/cat",
        [
            {"name": "cat_stdin", "argv": [], "stdin": "hello\n"},
            {
                "name": "cat_file",
                "argv": ["sample.txt"],
                "files": {"sample.txt": "alpha\nbeta\n"},
            },
        ],
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    report = _load_report(out)
    assert report["summary"] == {
        "total": 2, "pass": 2, "fail": 0, "incomplete": 0
    }
    by_name = {case["name"]: case for case in report["cases"]}
    assert by_name["cat_stdin"]["stdout_original"] == "hello\n"
    assert by_name["cat_file"]["stdout_original"] == "alpha\nbeta\n"
    assert by_name["cat_file"]["files"] == ["sample.txt"]


@needs_exec
def test_e2e_timeout_is_fail(tmp_path):
    proc, out = _run_cli(
        tmp_path,
        "/bin/sleep",
        "/bin/sleep",
        [{"name": "slow", "argv": ["5"]}],
        timeout=0.5,
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    report = _load_report(out)
    case = report["cases"][0]
    assert case["status"] == dh.STATUS_FAIL
    assert case["timed_out_original"] is True
    assert case["timed_out_rebuilt"] is True
    assert "timed out" in case["reason"]


# --------------------------------------------------------------------------- #
# End-to-end: CLI exit code 2
# --------------------------------------------------------------------------- #


def test_cli_invalid_corpus_exits_2(tmp_path):
    corpus = tmp_path / "corpus.json"
    corpus.write_text("{broken", encoding="utf-8")
    proc, out = _run_cli_files(
        tmp_path, "/bin/echo", "/bin/echo", corpus
    )
    assert proc.returncode == 2
    assert "fatal" in proc.stderr.lower()
    assert not (out / "diff_report.json").exists()


def test_cli_zero_timeout_exits_2(tmp_path):
    corpus = tmp_path / "corpus.json"
    corpus.write_text("[]", encoding="utf-8")
    out = tmp_path / "out"
    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--original", "/bin/echo",
            "--rebuilt", "/bin/echo",
            "--corpus", str(corpus),
            "--out", str(out),
            "--timeout", "0",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    assert proc.returncode == 2
