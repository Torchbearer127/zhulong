# 下一步建议协议

`next-actions.json` 是由当前已校验工作区事实派生的确定性、只建议索引。它不是
candidate、verdict、disposition、confirmed bundle、recording、finalization 或完成状态的
事实源；生成成功也不表示审计完成或漏洞成立。生成器不执行建议入口，validator 只读地
重新派生期望文档并逐字段比较。

## 固定入口与安全边界

建议入口是闭合枚举：handoff 重新生成、Recon 校验、candidate 独立核验、报告 bundle
校验、同类 seed/candidate helper、Docker 资源 review、finalization 和 `manual_review`。
入口由结构化名称和受限参数表示，绝不包含 shell、Docker 命令、重定向、管道、环境变量
赋值或自由文本命令。所有引用均为 workspace-relative POSIX 路径；绝对路径、URI、`~`、
`..`、反斜杠和 symlink escape 都会失败。

## 真值表与排序

初始 R2 工作区处于 intake/recon 运行态、尚无 Recon 或后续产物，且唯一完整性问题为
缺少目标提交来源时，可以生成初始化建议。此时 `classification` 仍为
`blocked_invalid_authority`，`tested_ref` 保持未知且未验证；`checkout_commit` 仅是通过
只读 Git 查询核对的当前检出提交，不代表范围已审核、合同已接受或审计已完成。
建议要求人工补齐 `zhulong-target.yaml` 后再准备 Recon。校验器重新派生并核对该提示，
检出提交变化会使旧索引过期。该分支只接受工作区直接所在的 Git 仓库，不能用另一个仓库
补全身份；无 Git、畸形合同、冲突或其他无效权威输入仍拒绝。

`.git` 可以是目录，也可以是正常工作树使用的 `gitdir:` 指向文件。检出身份按 Git
自身的工作树解析核对，不保证对象数据库与其他工作树物理隔离；这不会使提示成为权威来源。

合法目标合同已存在但尚无 Recon 时，早期 R2 空工作区建议准备 `recon-result.json`，
不再返回空的 `no_action`。这些建议不写合同、事件、阶段状态或交接权威，也不执行
建议入口。唯一直接启动的进程是读取初始化检出身份的受限 Git 查询。

| Code | 正向结构化条件 | 反向条件 | 优先级 |
| --- | --- | --- | --- |
| `HANDOFF_STALE` | authority 有效且 handoff 缺失/漂移 | current handoff | critical |
| `ENTRYPOINT_CHAIN_INCOMPLETE` | validated Recon 的 public entrypoints=`unknown` | 非 unknown | high |
| `ENTRYPOINT_CHAIN_INCOMPLETE`（准备合同） | 上文 R2 初始化条件全部满足，仅缺目标提交来源 | 任一初始化条件不满足 | high |
| `ENTRYPOINT_CHAIN_INCOMPLETE`（准备 Recon） | R2 intake/recon running、合法目标合同已验证、无 Recon、后续计数全零 | R1、非运行态、已有 Recon 或后续产物 | high |
| `TRUST_BOUNDARY_REVIEW_INCOMPLETE` | validated Recon 的 trust boundaries=`unknown` | 非 unknown | high |
| `VERDICT_MISSING` | validated candidate 没有配对 validated verdict | verdict 已存在 | high |
| `DOCKER_ORACLE_UNPROVEN` | 具体 verdict 是 code-level/blocked entrypoint evidence | Docker entrypoint evidence 已成立 | high |
| `REPLAY_MATERIAL_MISSING` | 具体 confirmed verdict 缺结构化 replay material | replay material 存在 | high |
| `SEVERITY_ESCALATION_PENDING` | 具体 confirmed verdict 且 journal 无 completed severity stage | completed severity stage 存在 | normal |
| `SEEDED_VARIANT_DISCOVERY_PENDING` | validated bundle count>0 且正式 variant 状态为 not executed/invalid | 零 bundle 或已完成 | normal |
| `DOCKER_CLEANUP_INCOMPLETE` | strict Docker 状态为 dirty/unclean/failed | clean/missing/unverifiable | high |
| `FINALIZATION_EVENT_MISSING` | finalization running、已配对 verdict、valid disposition、strict clean、无 finalization event | 任一门不满足 | normal |

除上述仅缺目标提交来源的初始化建议外，未知、畸形、冲突、R1 冒充 R2、validator 异常或 authority digest 漂移一律 fail closed，
不会用 Markdown、agent notes、目录名、聊天或状态字符串补推。action 按固定 priority、
code、subject kind/id、action ID 排序；同 code+subject 最多一个。
