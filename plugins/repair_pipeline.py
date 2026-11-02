#!/usr/bin/env python3
"""repair_pipeline.py - 一键修复流水线。

顺序：
  0. 跳转表重建（fix_jumptables，--skip-jumptables 可跳过；有修复则强制重建工程）
  1. 确保 build 工程存在（必要时运行 decompile_helper all）
  2. LLM 签名修复 -> 重建工程
  3. LLM 类型修复
  4. 规则修复链：冲突 / 未声明 / 参数数 / 位运算
  5. 静态修复（orchestrator，--no-prepare，保留前面修复）
  6. 最终 make -k 编译

任何可选步骤失败都会继续后续步骤，最终以编译结果作为退出码。
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from orchestrator import compile_build

SCRIPT_DIR = Path(__file__).resolve().parent
PYTHON = sys.executable
if Path(PYTHON).name.lower() == "pythonw.exe":
    _console = Path(PYTHON).with_name("python.exe")
    if _console.is_file():
        PYTHON = str(_console)
STEP_ENV = dict(os.environ, PYTHONUNBUFFERED="1")


def run_step(name, cmd):
    print("\n" + "=" * 70, flush=True)
    print("[一键修复] " + name, flush=True)
    print("$ " + " ".join(str(x) for x in cmd), flush=True)
    print("=" * 70, flush=True)
    proc = subprocess.run(
        [str(x) for x in cmd], cwd=str(SCRIPT_DIR), env=STEP_ENV
    )
    print("[一键修复] %s exit=%d" % (name, proc.returncode), flush=True)
    return proc.returncode


def helper_cmd(binary, decomp_dir, build_dir, map_path=None):
    cmd = [
        PYTHON, SCRIPT_DIR / "decompile_helper.py", "all",
        binary, decomp_dir, "-o", build_dir,
    ]
    if map_path:
        cmd += ["--map", map_path]
    return cmd


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("binary")
    ap.add_argument("decomp_dir")
    ap.add_argument("--build-dir", default=None)
    ap.add_argument("--map", default=None)
    ap.add_argument("--ghidra-dir", default=None)
    ap.add_argument("--proposer", choices=["fallback", "llm"], default="fallback")
    ap.add_argument("--max-signatures", type=int, default=50)
    ap.add_argument("--max-types", type=int, default=50)
    ap.add_argument("--llm-workers", type=int, default=4)
    ap.add_argument("--decompiler-workers", type=int, default=0)
    ap.add_argument("--no-prescreen", action="store_true")
    ap.add_argument("--no-verify-types", action="store_true")
    ap.add_argument("--no-reuse", action="store_true")
    ap.add_argument("--skip-signatures", action="store_true")
    ap.add_argument("--skip-types", action="store_true")
    ap.add_argument("--skip-rules", action="store_true")
    ap.add_argument("--skip-static", action="store_true")
    ap.add_argument("--skip-jumptables", action="store_true")
    args = ap.parse_args()

    binary = Path(args.binary).resolve()
    decomp_dir = Path(args.decomp_dir).resolve()
    build_dir = Path(args.build_dir).resolve() if args.build_dir else (
        decomp_dir.parent / (binary.stem + "_build")
    )
    map_path = str(Path(args.map).resolve()) if args.map else None
    ghidra_dir = str(Path(args.ghidra_dir).resolve()) if args.ghidra_dir else None

    if not binary.is_file():
        print("binary not found: %s" % binary, flush=True)
        return 1
    if not decomp_dir.is_dir():
        print("decomp dir not found: %s" % decomp_dir, flush=True)
        return 1

    force_build = False
    if not args.skip_jumptables and ghidra_dir:
        fd, report_name = tempfile.mkstemp(prefix="jumptables_", suffix=".json")
        os.close(fd)
        report = Path(report_name)
        cmd = [
            PYTHON, SCRIPT_DIR / "fix_jumptables.py", str(binary), str(decomp_dir),
            "--report", str(report), "--ghidra-dir", ghidra_dir,
        ]
        if args.no_reuse:
            cmd.append("--no-reuse")
        code = run_step("跳转表重建", cmd)
        fixed = 0
        if code == 0 and report.is_file():
            try:
                fixed = json.loads(report.read_text(encoding="utf-8")).get("fixed", 0)
            except (OSError, ValueError):
                fixed = 0
        report.unlink(missing_ok=True)
        if fixed:
            force_build = True
            print("[一键修复] 跳转表修复了 %d 个函数，将重建工程" % fixed, flush=True)
    elif args.skip_jumptables:
        print("[一键修复] 跳过跳转表重建", flush=True)
    else:
        print("[一键修复] 未找到 Ghidra，跳过跳转表重建", flush=True)

    if force_build or not build_dir.is_dir():
        if force_build and build_dir.is_dir():
            print("[一键修复] 重建工程（跳转表已更新）: %s" % build_dir, flush=True)
        code = run_step("生成可编译工程", helper_cmd(
            str(binary), str(decomp_dir), str(build_dir), map_path
        ))
        if code != 0:
            return code
    else:
        print("[一键修复] 使用现有 build: %s" % build_dir, flush=True)

    if not args.skip_signatures and ghidra_dir:
        cmd = [
            PYTHON, SCRIPT_DIR / "fix_signatures_llm.py", str(binary),
            "--build-dir", str(build_dir),
            "-o", str(decomp_dir),
            "--max-functions", str(args.max_signatures),
            "--llm-workers", str(args.llm_workers),
            "--decompiler-workers", str(args.decompiler_workers),
            "--ghidra-dir", ghidra_dir,
        ]
        if not args.no_prescreen:
            cmd.append("--prescreen")
        if args.no_reuse:
            cmd.append("--no-reuse")
        code = run_step("签名修复", cmd)
        if code != 0:
            print("[一键修复] 签名修复未成功，继续类型/静态修复", flush=True)
        code = run_step("签名后重建工程", helper_cmd(
            str(binary), str(decomp_dir), str(build_dir), map_path
        ))
        if code != 0:
            return code
    elif args.skip_signatures:
        print("[一键修复] 跳过签名修复", flush=True)
    else:
        print("[一键修复] 未找到 Ghidra，跳过签名修复", flush=True)

    if not args.skip_types and ghidra_dir:
        cmd = [
            PYTHON, SCRIPT_DIR / "fix_types_llm.py", str(binary),
            str(decomp_dir),
            "--build-dir", str(build_dir),
            "--max-functions", str(args.max_types),
            "--llm-workers", str(args.llm_workers),
            "--ghidra-dir", ghidra_dir,
        ]
        if not args.no_verify_types:
            cmd.append("--verify")
        if args.no_reuse:
            cmd.append("--no-reuse")
        code = run_step("类型修复", cmd)
        if code != 0:
            print("[一键修复] 类型修复未成功，继续静态修复", flush=True)
    elif args.skip_types:
        print("[一键修复] 跳过类型修复", flush=True)
    else:
        print("[一键修复] 未找到 Ghidra，跳过类型修复", flush=True)

    if not args.skip_rules:
        rule_steps = [
            ("规则修复：冲突", [
                PYTHON, SCRIPT_DIR / "fix_conflicts.py", str(build_dir),
            ]),
            ("规则修复：未声明", [
                PYTHON, SCRIPT_DIR / "fix_undeclared.py",
                str(binary), str(build_dir),
            ]),
            ("规则修复：参数数", [
                PYTHON, SCRIPT_DIR / "fix_argcount.py", str(build_dir),
            ]),
            ("规则修复：位运算", [
                PYTHON, SCRIPT_DIR / "fix_binary_ops.py", str(build_dir),
            ]),
        ]
        for name, cmd in rule_steps:
            run_step(name, cmd)
    else:
        print("[一键修复] 跳过规则修复链", flush=True)

    if not args.skip_static:
        cmd = [
            PYTHON, SCRIPT_DIR / "orchestrator.py",
            str(binary), str(decomp_dir),
            "-o", str(build_dir),
            "--proposer", args.proposer,
            "--no-prepare",
        ]
        if map_path:
            cmd += ["--map", map_path]
        code = run_step("静态修复", cmd)
        if code != 0:
            print("[一键修复] 静态修复未收敛，继续最终编译", flush=True)
    else:
        print("[一键修复] 跳过静态修复", flush=True)

    ok, errors = compile_build(str(build_dir))
    print("[一键修复] 最终编译: %s" % ("OK" if ok else "FAIL"), flush=True)
    if not ok:
        for e in errors:
            if e.get("kind") == "error":
                print("  %(file)s:%(line)s: %(message)s" % e, flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
