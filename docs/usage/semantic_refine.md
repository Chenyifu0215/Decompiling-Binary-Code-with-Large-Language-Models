# 多角色语义优化

在仓库根目录运行。仅使用可信工程和参考程序，验证阶段会在 Linux x86-64 或 WSL2 中编译和执行程序。Windows 的 Python 入口支持 `--wsl-distribution` 和 `--wsl-python`。

## 离线跑通一次

先生成一个带有合成缺陷的临时工程。命令会创建新目录，重复演示时请换一个目录名。

```bash
./scripts/run.sh python scripts/demo_dynamic.py --output-dir ignore/naming-demo
printf '%s\n' '{"main":[{"symbol":"v1","name":"count","evidence":"来自命令行，决定分配的元素个数和循环次数"}]}' > ignore/naming-demo/names.json
./scripts/run.sh python plugins/semantic_refine.py \
  --dynamic-run ignore/naming-demo/runs/* \
  --operations rename_local --mode replay \
  --replay-file ignore/naming-demo/names.json \
  --evaluation-manifest ignore/naming-demo/evaluation.json \
  --output ignore/semantic
```

实际使用时把 `--dynamic-run` 指向一次状态为 `TEST_VALIDATED` 或 `REPAIR_TESTS_PASSED` 的运行目录。工具核对最佳源码、参考程序、开发用例的 SHA-256，沿用解析后的构建选项。也可将该参数替换为 `--config path/to/config.yaml`，直接使用动态修复配置所指向的工程。配置中的动态补丁回放不会用于改名。

## 如何选择建议来源

- `replay` 支持函数名或 `main.c:main` 映射，也可使用按尝试顺序排列的二维建议数组。先用空对象 `{}` 回放，在 `attempts/*/plan.json` 查阅授权符号。每轮重新解析当前最佳源码，符号编号只对当轮函数和源码版本有效。
- 使用 `--mode llm` 时去掉 `--replay-file`，通过环境变量配置 `LLM_API_KEY`、`LLM_BASE_URL`、`LLM_MODEL`。这会把当前函数的代码和符号信息发往指定服务。注释和字面量已遮蔽，标识符仍可能包含敏感信息。默认最多尝试 10 个函数、预留 10 次请求和 30000 个令牌，每次回复上限 800 个令牌，总时限 600 秒。预算按字节保守估算，实际用量查看 `metrics.llm_usage`。
- 默认使用保守的词法分析，跳过无法确认绑定的变量。可用 `--analyzer auto` 或 `clang` 增加 Clang AST 交叉检查，缺少 Python 绑定或本机库时回退到词法分析。实际后端记录在 `manifest.json`。

## 结果判读

运行目录中的 `best/source` 是最终交付版本，`baseline/source` 保留原始快照。查看 `report.html` 的逐轮差异、`results.json` 的状态和指标，以及 `accepted_renames.jsonl` 的变量改名依据。日志和接受数保留回退前的历史。即使验证通过，也应检查 `metrics.accepted_attempts` 是否大于零。

| 状态 | 含义 |
|---|---|
| `NEEDS_REPAIR` | 基线构建或开发用例失败，未进入改名 |
| `DEV_VALIDATED` | 两种构建通过开发集，未提供独立评估集 |
| `SEMANTIC_VALIDATED` | 开发集和独立集均通过 |
| `EVAL_REGRESSED` | 最终独立评估未通过，已恢复基线。基线在这些输入上也可能失败 |
| `UNVERIFIED`、`TIMEOUT`、`CANCELLED` | 输入、运行环境或执行中断导致验证未完成 |
| `MODEL_ERROR`、`BUDGET_EXHAUSTED` | 模型请求失败或预算用尽，未接受改名 |

每轮只允许改动授权局部变量，执行反向字节校验、可选原型检查、普通和 ASan/UBSan 双构建及开发集行为比较。独立集只在迭代结束后运行一次，禁止与开发集输入重叠。测试结论限于实际覆盖的输入，无法证明任意输入下的行为等价，也无法自动判断命名质量。

当前只开放 `rename_local`。注释生成需有独立的预处理后记号校验才可启用。GUI 和一键流水线尚未接入，外部调用可使用 `--result-file ignore/semantic_result.json`。
