# 使用说明

这份文档说明如何启动烛龙、什么时候使用哪种提示词，以及常用启动参数的含义。它面向想要运行授权代码审计的使用者，而不是插件维护者。

## 选择启动方式

| 使用场景 | 推荐方式 |
| --- | --- |
| 你的本地 AI 编程 Agent 已加载烛龙 skill | 使用下方的短提示词。 |
| 你想先从终端准备或克隆仓库 | 使用 `scripts/zhulong_audit.sh` 脚本。 |
| 你想在多个仓库上试运行烛龙 | 使用下方的试运行提示词。 |
| 你已经有本地仓库 | 使用本地仓库专用提示词，或使用 `--repo-root` 参数。 |

## 标准 Agent 提示词

当你希望通过本地 Agent 审计一个仓库时，使用：

```text
Please use the zhulong skill to perform an end-to-end security-focused code audit on this repository:
https://github.com/owner/repo

Output language: zh-CN.
```

如果需要英文输出：

```text
Please use the zhulong skill to perform an end-to-end security-focused code audit on this repository:
https://github.com/owner/repo

Output language: en-US.
```

如果目标是已有本地仓库：

```text
Please use the zhulong skill to perform an end-to-end security-focused code audit on this local repository:
/path/to/repo

Output language: zh-CN.
```

## 输出语言

请在提示词中使用明确的语言区域取值：

| 取值 | 适用场景 |
| --- | --- |
| `zh-CN` | 生成简体中文工作区摘要、已确认漏洞报告、复现说明和交接文件。 |
| `en-US` | 生成英文工作区摘要、已确认漏洞报告、复现说明和交接文件。 |

终端启动脚本也提供同样的选择：`--output-language` 和
`--summary-language`。除非你有特殊需求，建议两者保持一致。

## 试运行提示词

当你需要评估烛龙在真实项目上的表现，且不希望为了“强行产出漏洞”而导致误报时，可以使用：

```text
Please use the zhulong skill to perform an end-to-end trial security-focused code audit on this repository:
https://github.com/owner/repo

Output language: zh-CN.
Preferences:
- 将此视为产品验证运行，而非单纯为了完成指标的漏洞挖掘。
- 不要强行确认审计发现；当 docker 证据不支持任何候选漏洞时，接受“无确认漏洞”的结果。
- 在生成的工作区文件中记录已确认漏洞、误报、未验证线索、非安全缺陷、加固建议、docker 阻塞项以及易用性问题。
- 将审计手册和清单作为起始参考。如果该仓库有特定的项目框架、数据流、污染汇聚点或部署假设，请在审计工作区中记录。
- 任务结束时，总结哪些已确认、哪些已驳回、哪些仍未验证，以及生成的证据是否足以让人工审核员接手。
```

## 常用提示词偏好

只在确实有助于当前工作流时添加偏好：

```text
Preferences:
- 如果多 Agent 运行时状态不清洁，请以单 Agent 模式继续运行。
- 优先关注 XML/解析器输入处理以及对象形态变更类的漏洞。
- 将看似合理但未经证实的漏洞保留在审计笔记中，不要将其视为已确认漏洞。
```

不要把很长的规则清单复制到每次启动的提示词里。烛龙已经把可复用的安全规则、报告规范和自动检查集成在 skill、参考文档和脚本中了。

## Codex 支持状态

Codex skill 布局说明记录在
[`CODEX_SKILL_ADAPTATION.md`](CODEX_SKILL_ADAPTATION.md)。Codex 用户级同步会
把同一份烛龙 skill 运行副本安装到 `~/.agents/skills/zhulong/`：

```bash
bash scripts/sync_to_codex_skill.sh
python3 ~/.agents/skills/zhulong/scripts/selftest_plugin.py
```

这个自检只验证安装目录布局；它不会运行 Codex、docker、PoC、网络查询、包仓库、
GitHub 调用或 LLM 调用。

在源码检出目录中，仓库根目录 `AGENTS.md` 可能会提示 Codex 使用 `$zhulong`；
已安装 skill 的行为仍由 `SKILL.md` 负责。

## DeepSeek Harness

已记录的 dsh 配置从共享 skill 目录发现烛龙。按你平时的方式启动 dsh，
然后让它对目标仓库使用已安装的 `zhulong` skill。例如：

```text
请使用已安装的 zhulong skill 审计这个本地仓库：
/path/to/repo

输出语言：zh-CN。
```

这不是 dsh 专用命令语法；当前配置需要启用 skill 发现与调用组件。如果多个配置目录中有同名
skill，先核实运行时实际加载了哪一份。已检查的无界面运行配置没有按命令或路径设置白名单，
skill 提示词不能代替工具权限控制。只在明确授权的目标和操作范围内逐步执行，并核对重要工具操作及其结果。
如果权限检查拒绝某项操作，就停止该项操作，不要换通道绕过。docker 不可用或调用被拒时，保留工作区并暂停
验证；不要改在宿主机运行 PoC。测试范围、来源检查和恢复限制见
[`DSH_SKILL_ADAPTATION.zh-CN.md`](DSH_SKILL_ADAPTATION.zh-CN.md)。

## 手动终端启动

使用 Agent 提示词是常规路径。终端启动脚本适合需要预先克隆仓库、准备环境，或者需要机器可读启动摘要的场景。

默认输出包含工作区路径、docker 与运行时状态，以及一段根据现有交接状态和
`next-actions.json` 得出的下一步。查看工具检测和工具链规划详情可加
`--verbose`；`--json` 的机器可读摘要保持不变。错误诊断仍会显示；辅助脚本失败时，
启动器会将辅助脚本写入标准输出的失败诊断转到标准错误。直接运行
`bootstrap_verification_workspace.sh --verbose` 还会显示逐文件写入和保留记录；
独立创建工作区和准备本地仓库的入口也保留失败诊断。
无法推导建议时，启动器会明确显示 `guidance unavailable` 并保留诊断，
不改变权威门禁和原有启动退出语义。
在 Claude Code 宿主模式下，`--verbose` 或 `--prompt-runtime-pid-review` 会显示 OMC
检查发现的当前会话协作进程 PID。不得将这些进程当作陈旧残留终止；PID 复核不会向进程发送信号。

从远程仓库开始：

```bash
bash scripts/zhulong_audit.sh --source https://github.com/owner/repo
```

使用 `owner/repo` 简写：

```bash
bash scripts/zhulong_audit.sh --source owner/repo
```

从已有本地仓库开始：

```bash
bash scripts/zhulong_audit.sh --repo-root /path/to/repo
```

指定分支或 Tag：

```bash
bash scripts/zhulong_audit.sh --source https://github.com/owner/repo --ref main
```

输出 JSON 格式的启动信息：

```bash
bash scripts/zhulong_audit.sh --source https://github.com/owner/repo --json
```

在终端显示可疑的多 Agent 工作进程，供人工复核：

```bash
bash scripts/zhulong_audit.sh --repo-root /path/to/repo --host claude-code --prompt-runtime-pid-review
```

*注意：此选项仅打印复核信息，不会自动清理或终止进程。*

## 启动参数

| 参数 | 使用场景 | 说明 |
| --- | --- | --- |
| `--source VALUE` | 从 URL、本地路径或 `owner/repo` 简写开始。 | 与 `--repo-root` 二选一，不能同时使用。 |
| `--repo-root DIR` | 从已有本地仓库开始。 | 与 `--source` 二选一，不能同时使用。 |
| `--host HOST` | 选择 `claude-code`、`codex`、`dsh` 或 `generic`。 | 优先于 `ZHULONG_HOST`；未指定宿主或值未知时使用 `generic`。仅 `claude-code` 执行 OMC 只读检查。 |
| `--workspace-root DIR` | 将远程仓库克隆到指定目录。 | 默认是当前目录。 |
| `--workspace-name NAME` | 指定审计工作区的名称。 | 默认格式为 `security-research-YYYYMMDD-HHMMSS`。 |
| `--output-language LANG` | 报告产物语言（zh-CN / en-US）。 | 请使用表中列出的语言代码。 |
| `--summary-language LANG` | 摘要语言（zh-CN / en-US）。 | 通常与报告语言保持一致。 |
| `--ref REF` | 指定远程分支或标签。 | 仅用于远程仓库模式。 |
| `--force` | 在安全前提下强制重建冲突文件。 | 禁止用它隐藏 docker 残留或覆盖关键证据。 |
| `--skip-plan` | 调试启动阶段，跳过工具规划。 | 普通审计过程中不建议使用。 |
| `--verbose` | 查看工具检测和工具链规划详情。 | 同时指定 `--json` 时优先输出 JSON。 |
| `--prompt-runtime-pid-review` | 终端显式提醒可疑 Agent 进程。 | 仅供只读复核，不做自动清理。 |
| `--json` | 需要机器可读的启动输出。 | 适合脚本集成或封装程序调用。 |
| `--print-skill-root` | 查看当前解析到的源码或安装 skill 根目录。 | 安全诊断选项，不会启动审计。 |
| `-h`, `--help` | 查看内置帮助。 | 打印启动脚本用法。 |

## 启动后会发生什么

烛龙会在目标仓库内创建一个带时间戳的审计工作区：

```text
<repo>/security-research-YYYYMMDD-HHMMSS/
```

该工作区会完整保存候选漏洞、误报、未验证线索、交接摘要、docker 状态、运行时状态、证据文件，以及确认存在的漏洞证据包。

### 默认源码搜索范围

目标本身是 Git 工作树时，启动会把审计工作区放在目标仓库内，并配置目标的本地搜索范围，使生成的工作区文件不会出现在该 Git 根目录默认的 `git status --short` 或 `rg --files` 结果中。烛龙只会在仓库私有的 `.git/info/exclude` 中追加当前工作区和 `.asr-latest-workspace` 的精确规则，不会修改 `.gitignore`、已跟踪源码、`HEAD` 或已有用户规则。链接工作树使用 Git 解析出的公共元数据目录；这些工作树共用公共元数据中的 `info/exclude`，使用该公共元数据的其他工作树也会应用这条规则，其中与当前工作区同名的根目录同样会被忽略。对于非 Git 目标，烛龙会在目标目录写入相同规则的本地 `.ignore`，`rg --files` 会读取该文件。位于外层 Git 仓库下的子目录按非 Git 目标处理：只考虑子目录自己的 `.ignore`，不会修改外层 Git 元数据。在这种场景中，外层仓库自己的 `git status --short` 仍可能显示新建的工作区目录、`.asr-latest-workspace` 和子目录 `.ignore`，不能承诺 Git 状态干净。

如果配置脚本无法安全配置目标本地搜索范围，创建工作区、刷新辅助脚本或启动审计会以非零状态退出；工作区可能已经部分创建，此时不能据此认为搜索范围已清理。烛龙不会删除已有工作区，也不会跟随不安全元数据强行清理。请先修正目标本地配置，再复用该工作区或运行刷新辅助脚本。

以上行为只对默认 Git 和 ripgrep 视图做了验证；外部扫描器可能采用不同的忽略规则，不能据此推断其行为。

如果 docker 不可用或验证环境不安全，烛龙会记录阻塞原因并暂停验证，**绝不会**回退到宿主机直接运行 PoC 命令。

## 高级续跑命令

大多数用户不需要直接使用这些命令；它们主要用于人工接管、续跑或调试特定的审计工作区：

```bash
bash <audit-workspace>/bin/run-initial-probes.sh --repo-root /path/to/repo
bash <audit-workspace>/bin/check-docker-gate.sh --repo-root /path/to/repo
python3 <audit-workspace>/bin/render-handoff-summary.py --workspace-dir <audit-workspace> --repo-root /path/to/repo
```

## 模板位置

短提示词模板位于：

```text
assets/references/claude-code-invocation-template.md
```

同步脚本默认不会把模板复制到插件包外部。如果需要一份方便编辑的副本，请显式指定输出路径：

```bash
bash scripts/sync_to_claude_skill.sh --prompt-template-output ./claude-code-zhulong-prompt-template.md
```
