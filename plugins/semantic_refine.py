#!/usr/bin/env python3
"""Standalone semantic readability stage for trusted local C projects."""
import argparse
import os
import signal
import subprocess
import sys

from dynamic_repair import wsl_path


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="多角色语义优化（仅可信 Linux x86-64 工程）")
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--dynamic-run")
    inputs.add_argument("--config")
    parser.add_argument("--operations", choices=["rename_local", "add_comments"], default="rename_local")
    parser.add_argument("--analyzer", choices=["auto", "fallback", "clang"], default="fallback")
    parser.add_argument("--mode", choices=["replay", "llm"], required=True)
    parser.add_argument("--model", help="LLM 模型名，优先于 LLM_MODEL")
    parser.add_argument("--base-url", help="LLM 服务地址，优先于 LLM_BASE_URL")
    parser.add_argument("--keep-rejected-candidates", action="store_true",
                        help="保留未采纳候选的源码与二进制文件，默认仅保留审计记录")
    parser.add_argument("--replay-file")
    parser.add_argument("--evaluation-manifest")
    parser.add_argument("--output", default="ignore/semantic")
    parser.add_argument("--result-file")
    parser.add_argument("--wsl-distribution")
    parser.add_argument("--wsl-python", default="python3")
    def positive(value):
        if int(value) <= 0:
            raise argparse.ArgumentTypeError("expected a positive integer")
        return int(value)
    for flag, default in [("attempts", 10), ("llm-calls", 10), ("total-tokens", 30000),
                          ("completion-tokens", 800), ("seconds", 600)]:
        parser.add_argument("--max-" + flag, type=positive, default=default)
    return parser.parse_args(argv)


def delegate(args):
    distro = args.wsl_distribution
    command = ["wsl.exe"] + (["--distribution", distro] if distro else [])
    command += ["--exec", args.wsl_python, wsl_path(__file__, distro)]
    for key, value in vars(args).items():
        if value is None or key.startswith("wsl_"):
            continue
        flag = "--" + key.replace("_", "-")
        if isinstance(value, bool):
            if value:
                command.append(flag)
            continue
        if key in ("dynamic_run", "config", "evaluation_manifest", "output", "replay_file", "result_file"):
            value = wsl_path(value, distro)
        command.extend([flag, str(value)])
    return subprocess.call(command)


def main(argv=None):
    args = parse_args(argv)

    def cancel(signum, frame):
        raise KeyboardInterrupt

    previous = signal.signal(signal.SIGTERM, cancel)
    try:
        if os.name == "nt":
            return delegate(args)
        from semantic.controller import run
        result = run(args)
        print(result["run_dir"], result["status"], result["reason"])
        return 0 if result["status"] in ("SEMANTIC_VALIDATED", "DEV_VALIDATED") else 2
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    finally:
        signal.signal(signal.SIGTERM, previous)


if __name__ == "__main__":
    raise SystemExit(main())
