# 回归检查

原有全量聚合入口保持不变：

```bash
python3 scripts/selftest_plugin.py
```

新的执行入口只负责选择检查组、保存结果，不改原有断言或失败行为：

```bash
python3 scripts/run_regression.py --list
python3 scripts/run_regression.py --check disposition-ids --output-dir /tmp/zhulong-single
python3 scripts/run_regression.py --keep-going --output-dir /tmp/zhulong-full
```

每次使用源码树外的新输出目录；已有目录会被拒绝。不传 `--check` 时，依次执行四组检查：
执行入口自测、处置 ID、源码路径语义、原有插件聚合自测。聚合自测仍包含原有的
临时 Claude/Codex 安装布局检查。两个额外独立检查的执行不代表旧命令原先已覆盖它们。

`--keep-going` 允许其他已选检查组在一组失败后继续，但不改变聚合自测内部首败停止的
行为。不传此参数时，后续检查组记为 `not_run`。失败、超时或执行错误都会返回非零。
`--timeout-seconds` 设置每组的时间上限，默认 5400 秒；超时只终止本次执行入口创建的
子进程组。
检查组执行期间取消运行，会终止其子进程组并记录 `interrupted`；即使传入
`--keep-going`，后续检查组也记为 `not_run`。

`summary.json` 记录平台、Python、命令及脚本摘要、实际退出码、状态、耗时，以及标准
输出和标准错误的文件名与摘要。仅有 Git HEAD 不能标识未提交内容；这里的脚本摘要
也不等于完整源码树的来源证明。日志和可复用的 Python 字节码缓存写入输出目录；
执行入口先用独立步骤预热稳定依赖，最多 30 秒；实际检查组仍禁写字节码，避免改写
夹具后读到过时的时间戳缓存。聚合自测的共享命令辅助函数保留所选缓存前缀，并维持
原有的禁写设置。准备步骤的诊断单独保存，不证明依赖可用或检查组通过。
显式隔离 Python 或覆盖环境的命令可能不继承该配置。强制终止可能留下上一组完成时
的局部汇总，即使其中的 `exit_code` 为 `0`，也不能单独证明整次完成；应结合执行入口
的进程退出状态和预期检查组覆盖情况判断。
执行入口启用 Python 无缓冲输出及 `ZHULONG_SELFTEST_PROGRESS=1`。聚合自测记录
阶段和共享辅助函数中子命令的开始、退出及耗时，嵌套自测输出会及时转发；普通 CLI
输出仍被捕获用于断言。进度日志仅供定位，不是通过证明。直接使用旧聚合入口时，
可用 `ZHULONG_SELFTEST_PROGRESS=1 PYTHONUNBUFFERED=1 python3 scripts/selftest_plugin.py`
启用同样的日志。默认 5400 秒上限不变，包含聚合中的临时安装布局检查，不是每种布局
各有一份时限。
执行入口会优先放置拒绝调用的 docker 替身，并指定不可用的 socket；自测仍可使用
自己的受控替身。这是离线测试约定，不是操作系统网络沙箱，也不是真实 docker 验收。

## CI 基线

GitHub Actions 的 `Regression Baseline` 工作流目前只支持手动触发，可选定向（`focused`）
或全量（`full`），在 Ubuntu 24.04、macOS 14 上执行。定向模式运行三个较短的独立检查组；全量模式再加
原有聚合自测。两种模式使用相同命令和结果格式，不重复实现测试逻辑。

工作流安装固定版本的测试依赖，保存日志 14 天，包括失败检查的日志。若环境准备阶段
就失败，即使没有检查汇总，也能从任务日志定位。无需仓库写权限、密钥或真实 docker
工作负载；所用 Action 固定到提交 ID。

加入 YAML 不代表云端 CI 已通过。应先取得双平台的全量耗时和失败记录，再决定 PR、
定时触发和定向/全量划分。触发云端运行需维护者授权。另见
[发布检查清单](RELEASE_CHECKLIST.md)。
