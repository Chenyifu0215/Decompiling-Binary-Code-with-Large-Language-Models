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
  --output ignore/naming-demo/rename-runs
```

实际使用时把 `--dynamic-run` 指向一次已通过验证的运行目录。动态修复可接受 `TEST_VALIDATED` 和 `REPAIR_TESTS_PASSED`，语义优化可接受 `SEMANTIC_VALIDATED` 和 `DEV_VALIDATED`。每个阶段都会从上游 `best/source` 创建独立快照，重新执行基线验证。独立评估清单需在每次运行时单独指定。工具核对最佳源码、参考程序、开发用例的 SHA-256，沿用解析后的构建选项。也可将该参数替换为 `--config path/to/config.yaml`，直接使用动态修复配置所指向的工程。配置中的动态补丁回放不会用于改名。

## 如何选择建议来源

- `replay` 支持函数名或 `main.c:main` 映射，也可使用按尝试顺序排列的二维建议数组。先用空对象 `{}` 回放，在 `attempts/*/plan.json` 查阅授权符号。每轮重新解析当前最佳源码，符号编号只对当轮函数和源码版本有效。
- 使用 `--mode llm` 时去掉 `--replay-file`，通过环境变量配置 `LLM_API_KEY`、`LLM_BASE_URL`、`LLM_MODEL`。可用 `--model` 和 `--base-url` 覆盖本次运行的模型和服务地址，`manifest.json` 记录实际选用的模型名。请确认目标服务与 `LLM_API_KEY` 匹配。这会把当前函数的代码和符号信息发往指定服务。注释已遮蔽，字符串和字符字面量会保留。请先检查源码中的敏感信息，包括路径、密钥和日志文本。函数源码默认最多发送 16000 个字符，超长时保留首尾并标明截断位置。默认最多尝试 10 个函数、预留 10 次请求和 30000 个令牌，每次回复上限 800 个令牌，总时限 600 秒。预算按字节保守估算，实际用量查看 `metrics.llm_usage`。
- 默认使用保守的词法分析，跳过无法确认绑定的变量。可用 `--analyzer auto` 或 `clang` 增加 Clang AST 交叉检查，缺少 Python 绑定或本机库时回退到词法分析。实际后端记录在 `manifest.json`。Clang 可用时，`auto` 仅对解析出错的文件使用词法绑定，`clang` 跳过该文件的局部变量改名。可在 `results.json` 的 `clang_parse_errors` 中按文件查看错误摘要。

## 结果判读

运行目录中的 `best/source` 是最终交付版本，`baseline/source` 保留原始快照。查看 `report.html` 的逐轮差异、`results.json` 的状态和指标，以及对应任务的审计日志。改名写入 `accepted_renames.jsonl`，注释写入 `accepted_comments.jsonl`。日志按本次操作统计，串联时请保留各阶段的运行目录。统计最终生效的改名时请读取 `metrics.active_renamed_symbols_count` 或筛选日志中 `active_in_best` 为真的记录。`metrics.renamed_symbols_count` 保留过程中曾接受的改名数。若 `metrics.reverted_to_baseline` 为真，最终生效数为零。

默认清理未采纳轮次的源码副本和两种构建的可执行文件，保留计划、建议、差异、构建记录和决策。需要复查候选程序时添加 `--keep-rejected-candidates`。已采纳轮次的产物会保留，即使最终回退也可复查。

| 状态 | 含义 |
|---|---|
| `NEEDS_REPAIR` | 基线构建或开发用例失败，未进入优化 |
| `DEV_VALIDATED` | 两种构建通过开发集，未提供独立评估集 |
| `SEMANTIC_VALIDATED` | 开发集和独立集均通过 |
| `EVAL_REGRESSED` | 最终独立评估未通过，已恢复基线。基线在这些输入上也可能失败 |
| `UNVERIFIED`、`TIMEOUT`、`CANCELLED` | 输入、运行环境或执行中断导致验证未完成 |
| `MODEL_ERROR`、`BUDGET_EXHAUSTED` | 模型请求失败或预算用尽，未接受修改 |

改名任务只修改授权局部变量，执行反向字节校验。遇到使用 `#` 字符串化、`##` 拼接或转发到这些宏的调用时，会保守跳过实参中的变量。改名后还会对比普通和插桩两套预处理结果，只允许目标函数内的标识符按授权映射变化。若字符串发生变化、拼接出意外标识符或绑定无法确认，候选会被拒绝。两种任务均执行可选原型检查、普通和 ASan/UBSan 双构建及开发集行为比较。独立集只在迭代结束后运行一次，禁止与开发集输入重叠。测试结论限于实际覆盖的输入，无法证明任意输入下的行为等价，也无法自动判断命名和注释质量。

## 生成函数注释

每次运行选择一种操作。默认的 `rename_local` 只改名，`add_comments` 只插入独立的块注释。运行上面的离线演示后，用以下命令给改名后的代码添加注释。若目录中有多次运行，请用具体运行目录替换通配符。

```bash
printf '%s\n' '{"main":{"summary":"按参数指定的个数生成序列并打印最后一项","line_comments":[{"line":2,"comment":"未指定个数时默认取三个元素"}]}}' > ignore/naming-demo/comments.json
./scripts/run.sh python plugins/semantic_refine.py \
  --dynamic-run ignore/naming-demo/rename-runs/* --operations add_comments \
  --mode replay --replay-file ignore/naming-demo/comments.json \
  --evaluation-manifest ignore/naming-demo/evaluation.json
```

行号从函数声明首行算起，第一行为 1，包含空行和已有注释。摘要可以留空，每个函数最多 8 条行注释，每条文本最多 200 字符。两项均为空时跳过。注释写在对应行上方，保留原有缩进和换行。可使用 `I/O`、`read/write`、`true/false` 和 `0/1` 等单斜杠表达。含注释分隔符、换行、末尾反斜杠、分号、花括号、行首 `#` 或补丁标记的文本会被拒绝。路径检查会拦截 `/tmp/file.c`、`C:\a`、`../x`、`dir/file.c` 和 `a/b/c` 等常见形式。单个斜杠连接的两个普通词也可能是相对路径，仍需人工核对。请避免在宏续行、多行字符串或已有块注释内部插入注释。

工具反向移除指定插入内容后逐字节核对原文件，再按普通、插桩两套编译参数分别比较目标编译单元的预处理输出。若行号宏等导致输出变化，候选会被拒绝。查看 `attempts/*/checks.json` 了解检查结果。注释日志中 `line=0` 表示函数摘要，其他行号对应插入前的函数内行号。若发生回退，记录仍保留，`active_in_best` 置为 false。`metrics.commented_functions_count` 记录曾接受注释的函数数，`metrics.active_commented_functions_count` 记录最终保留注释的函数数。

## 一键流水线

在已有的 `repair_pipeline.py` 命令上追加以下参数。动态修复通过后，流水线从本轮动态结果中读取运行目录，并把它交给语义优化。

```bash
--dynamic-config path/to/config.yaml \
--run-semantic-refine --semantic-operations add_comments \
--semantic-mode replay --semantic-replay-file path/to/comments.json \
--semantic-eval-manifest path/to/evaluation.json
```

默认关闭该阶段。启用后若省略 `--semantic-mode`，会按 `llm` 模式向配置的模型服务发送函数源码，并继承主命令的 `--model` 和 `--base-url`。离线运行请明确指定 `replay`。语义阶段的独立评估集需要单独指定。GUI 暂无该入口。

`pipeline_summary.json` 的 `final.semantic_ok` 为 null 表示跳过，false 表示失败，true 表示通过。结果保存在构建目录下的 `semantic_result.json`。可用 `--semantic-output` 指定运行目录，默认使用构建目录下的 `semantic_runs/`。若动态结果采用同级文件交接，运行目录也移至同级的 `<构建目录名>.semantic_runs/`，避免源码扫描把历史快照当作编译输入。
