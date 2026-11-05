#!/usr/bin/env python3
"""repair_pipeline.py - 一键修复流水线（包含项目里所有修复方式）。

顺序：
  0. 跳转表重建（fix_jumptables；--skip-jumptables 可跳过；有修复则强制重建工程）
  1. 生成 build 工程（decompile_helper all）
  2. 冲突预修复（fix_conflicts，清掉系统头同名函数，保证签名/类型 --verify 的
     baseline 干净）
  3. 手工签名（fix_signatures，仅在给出 --sigs 时运行）
  4. LLM 签名修复（fix_signatures_llm --prescreen --verify）-> 重建工程
  5. LLM 类型修复（fix_types_llm --verify）
  6. 规则链：冲突 / 未声明 / 参数数 / 位运算
  7. 静态修复（orchestrator，--no-prepare，保留前面修复）
  8. 最终 make -k 编译

Ghidra 目录未显式给出时自动探测；探测不到才跳过跳转表/签名/类型。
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


def resolve_ghidra_dir(explicit):
    """显式 --ghidra-dir 优先；否则自动探测（与 decompile_binary 同一套规则）。

    一键修复里的跳转表/LLM 签名/LLM 类型都依赖 Ghidra，自动探测后不需要
    调用方再传 --ghidra-dir。
    """
    if explicit:
        return str(Path(explicit).resolve())
    if str(SCRIPT_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPT_DIR))
    try:
        import decompile_binary as db

        found = db.find_ghidra_install()
        return str(found) if found else None
    except Exception:
        return None


def rule_steps(build_dir, binary, argcount_min_ratio=0.9,
               argcount_min_votes=2, prototype_fix=True,
               dry_run=False, undeclared_log=None):
    """规则修复链：冲突 -> 未声明 -> 原型 -> 参数数 -> 位运算。"""
    steps = [
        ("规则修复：冲突", [
            PYTHON, SCRIPT_DIR / "fix_conflicts.py", str(build_dir),
        ]),
        ("规则修复：未声明", [
            PYTHON, SCRIPT_DIR / "fix_undeclared.py",
            str(binary), str(build_dir),
        ]),
    ]
    if dry_run:
        steps[0][1].append("--dry-run")
    if undeclared_log:
        steps[1][1] += ["--log", str(Path(undeclared_log).resolve())]
    if prototype_fix:
        proto = [PYTHON, SCRIPT_DIR / "fix_prototypes.py", str(build_dir)]
        if dry_run:
            proto.append("--dry-run")
        steps.append(("规则修复：原型", proto))
    argcount = [
        PYTHON, SCRIPT_DIR / "fix_argcount.py", str(build_dir),
        "--min-ratio", str(argcount_min_ratio),
        "--min-votes", str(argcount_min_votes),
    ]
    if dry_run:
        argcount.append("--dry-run")
    binary_ops = [
        PYTHON, SCRIPT_DIR / "fix_binary_ops.py", str(build_dir),
    ]
    if dry_run:
        binary_ops.append("--dry-run")
    steps += [
        ("规则修复：参数数", argcount),
        ("规则修复：位运算", binary_ops),
    ]
    return steps


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("binary")
    ap.add_argument("decomp_dir")
    ap.add_argument("--build-dir", default=None)
    ap.add_argument("--map", default=None)
    ap.add_argument("--ghidra-dir", default=None)
    ap.add_argument("--project-dir", default=None)
    ap.add_argument("--project-name", default=None)
    ap.add_argument("--proposer", choices=["fallback", "llm"], default="fallback")
    ap.add_argument("--max-signatures", type=int, default=50)
    ap.add_argument("--max-types", type=int, default=50)
    ap.add_argument("--llm-workers", type=int, default=4)
    ap.add_argument("--decompiler-workers", type=int, default=0)
    ap.add_argument("--functions", nargs="*", default=None)
    ap.add_argument("--sig-dump", nargs="*", default=None)
    ap.add_argument("--sig-no-sort", action="store_true")
    ap.add_argument("--sig-no-analyze", action="store_true")
    ap.add_argument("--type-no-analyze", action="store_true")
    ap.add_argument("--model", default=None)
    ap.add_argument("--slow-model", default=None)
    ap.add_argument("--base-url", default=None)
    ap.add_argument("--jt-max-functions", type=int, default=0)
    ap.add_argument("--jt-max-cases", type=int, default=0)
    ap.add_argument("--jt-min-cases", type=int, default=0)
    ap.add_argument("--jt-timeout", type=int, default=0)
    ap.add_argument("--jt-dry-run", action="store_true")
    ap.add_argument("--jt-report", default=None)
    ap.add_argument("--no-prescreen", action="store_true")
    ap.add_argument("--no-verify-types", action="store_true")
    ap.add_argument("--no-reuse", action="store_true")
    ap.add_argument("--skip-signatures", action="store_true")
    ap.add_argument("--skip-types", action="store_true")
    ap.add_argument("--skip-rules", action="store_true")
    ap.add_argument("--skip-static", action="store_true")
    ap.add_argument("--skip-jumptables", action="store_true")
    ap.add_argument("--sigs", default=None,
                    help="手工签名 JSON（sigs.json）；给出时在 LLM 签名前回灌")
    ap.add_argument("--argcount-min-ratio", type=float, default=0.9)
    ap.add_argument("--argcount-min-votes", type=int, default=2)
    ap.add_argument("--no-prototype-fix", action="store_true")
    ap.add_argument("--rule-dry-run", action="store_true")
    ap.add_argument("--undeclared-log", default=None)
    ap.add_argument("--static-max-iter", type=int, default=10)
    ap.add_argument("--static-rules-file", default=None)
    ap.add_argument("--static-patches", default=None)
    ap.add_argument("--static-make-cmd", default=None)
    args = ap.parse_args()

    binary = Path(args.binary).resolve()
    decomp_dir = Path(args.decomp_dir).resolve()
    build_dir = Path(args.build_dir).resolve() if args.build_dir else (
        decomp_dir.parent / (binary.stem + "_build")
    )
    map_path = str(Path(args.map).resolve()) if args.map else None
    ghidra_dir = resolve_ghidra_dir(args.ghidra_dir)
    project_args = []
    if args.project_dir:
        project_args += ["--project-dir", str(Path(args.project_dir).resolve())]
    if args.project_name:
        project_args += ["--project-name", args.project_name]
    llm_args = []
    if args.model:
        llm_args += ["--model", args.model]
    if args.slow_model:
        llm_args += ["--slow-model", args.slow_model]
    if args.base_url:
        llm_args += ["--base-url", args.base_url]
    jt_args = []
    if args.jt_max_functions:
        jt_args += ["--max-functions", str(args.jt_max_functions)]
    if args.jt_max_cases:
        jt_args += ["--max-cases", str(args.jt_max_cases)]
    if args.jt_min_cases:
        jt_args += ["--min-cases", str(args.jt_min_cases)]
    if args.jt_timeout:
        jt_args += ["--timeout", str(args.jt_timeout)]

    if not binary.is_file():
        print("binary not found: %s" % binary, flush=True)
        return 1
    if not decomp_dir.is_dir():
        print("decomp dir not found: %s" % decomp_dir, flush=True)
        return 1

    plan = []
    if not args.skip_jumptables and ghidra_dir:
        plan.append("跳转表")
    plan.append("生成工程")
    if not args.skip_rules:
        plan.append("冲突预修复")
    if args.sigs and not args.skip_signatures:
        plan.append("手工签名")
    if not args.skip_signatures and ghidra_dir:
        plan.append("LLM签名")
    if not args.no_prototype_fix:
        plan.append("原型校验")
    if not args.skip_types and ghidra_dir:
        plan.append("LLM类型")
    if not args.skip_rules:
        plan.append("规则链")
    if not args.skip_static:
        plan.append("静态修复")
    plan.append("编译")
    print("[一键修复] 修复链: " + " -> ".join(plan), flush=True)
    if ghidra_dir:
        print("[一键修复] Ghidra: %s" % ghidra_dir, flush=True)

    force_build = False
    if not args.skip_jumptables and ghidra_dir:
        own_report = not args.jt_report
        if own_report:
            fd, report_name = tempfile.mkstemp(prefix="jumptables_", suffix=".json")
            os.close(fd)
            report = Path(report_name)
        else:
            report = Path(args.jt_report).resolve()
        cmd = [
            PYTHON, SCRIPT_DIR / "fix_jumptables.py", str(binary), str(decomp_dir),
            "--report", str(report), "--ghidra-dir", ghidra_dir,
        ] + jt_args + project_args
        if args.jt_dry_run:
            cmd.append("--dry-run")
        if args.no_reuse:
            cmd.append("--no-reuse")
        code = run_step("跳转表重建", cmd)
        fixed = 0
        if code == 0 and report.is_file():
            try:
                fixed = json.loads(report.read_text(encoding="utf-8")).get("fixed", 0)
            except (OSError, ValueError):
                fixed = 0
        if own_report:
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

    # 签名/类型修复前先清掉与系统头冲突的同名函数（一个函数可放大几千条错误，
    # 会把 --prescreen / --verify 的 baseline 带偏）
    if not args.skip_rules:
        run_step("规则预修复：冲突", [
            PYTHON, SCRIPT_DIR / "fix_conflicts.py", str(build_dir),
        ])

    if args.sigs and not args.skip_signatures:
        sig_path = Path(args.sigs).resolve()
        if not sig_path.is_file():
            print("[一键修复] sigs 不存在，跳过手工签名: %s" % sig_path, flush=True)
        elif not ghidra_dir:
            print("[一键修复] 未找到 Ghidra，跳过手工签名", flush=True)
        else:
            manual_cmd = [
                PYTHON, SCRIPT_DIR / "fix_signatures.py", str(binary),
                "--signatures", str(sig_path), "-o", str(decomp_dir),
                "--ghidra-dir", ghidra_dir,
            ]
            if args.sig_no_analyze:
                manual_cmd.append("--no-analyze")
            if args.sig_dump:
                manual_cmd += ["--dump"] + args.sig_dump
            code = run_step("手工签名回灌", manual_cmd)
            if code != 0:
                print("[一键修复] 手工签名未成功，继续后续步骤", flush=True)
            code = run_step("手工签名后重建工程", helper_cmd(
                str(binary), str(decomp_dir), str(build_dir), map_path
            ))
            if code != 0:
                return code

    if not args.skip_signatures and ghidra_dir:
        cmd = [
            PYTHON, SCRIPT_DIR / "fix_signatures_llm.py", str(binary),
            "--build-dir", str(build_dir),
            "-o", str(decomp_dir),
            "--max-functions", str(args.max_signatures),
            "--llm-workers", str(args.llm_workers),
            "--decompiler-workers", str(args.decompiler_workers),
            "--ghidra-dir", ghidra_dir,
        ] + project_args + llm_args
        if args.functions:
            cmd += ["--functions"] + args.functions
        if args.sig_no_sort:
            cmd.append("--no-sort")
        if args.sig_no_analyze:
            cmd.append("--no-analyze")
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

    if not args.no_prototype_fix:
        run_step("原型校验", [
            PYTHON, SCRIPT_DIR / "fix_prototypes.py", str(build_dir),
        ])
    else:
        print("[一键修复] 跳过原型校验", flush=True)

    if not args.skip_types and ghidra_dir:
        cmd = [
            PYTHON, SCRIPT_DIR / "fix_types_llm.py", str(binary),
            str(decomp_dir),
            "--build-dir", str(build_dir),
            "--max-functions", str(args.max_types),
            "--llm-workers", str(args.llm_workers),
            "--ghidra-dir", ghidra_dir,
        ] + project_args + llm_args
        if args.type_no_analyze:
            cmd.append("--no-analyze")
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
        for name, cmd in rule_steps(
            build_dir, binary,
            argcount_min_ratio=args.argcount_min_ratio,
            argcount_min_votes=args.argcount_min_votes,
            prototype_fix=not args.no_prototype_fix,
            dry_run=args.rule_dry_run,
            undeclared_log=args.undeclared_log,
        ):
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
            "--max-iter", str(args.static_max_iter),
        ]
        if map_path:
            cmd += ["--map", map_path]
        if args.model:
            cmd += ["--model", args.model]
        if args.base_url:
            cmd += ["--base-url", args.base_url]
        if args.static_rules_file:
            cmd += ["--rules-file", str(Path(args.static_rules_file).resolve())]
        if args.static_patches:
            cmd += ["--patches", str(Path(args.static_patches).resolve())]
        if args.static_make_cmd:
            cmd += ["--make-cmd", args.static_make_cmd]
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
