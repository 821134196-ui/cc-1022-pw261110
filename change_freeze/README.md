# 可重放的变更冻结流程（Change Freeze Replay）

为发布系统实现的一套**事件溯源 + 虚拟时钟**的变更冻结演练：主事故开启全局冻结，
子事故可单独申请紧急变更，授权只对「准备好的那一版内容」和「限定时段」有效；
执行器在拿到授权但尚未写入（或部分写入）时失联，随后模拟事故解除与第二次冻结，
最后由收尾器凭回执完成收尾，并验证旧审批无法启动任何新版变更。

## 设计原则

| 机制 | 做法 | 解决的问题 |
| --- | --- | --- |
| 事件溯源 | 所有状态变化只追加到 `events.jsonl`，状态由纯函数 `fold` 重建 | 任意时刻可重放、可审计，状态校验和两次运行完全一致 |
| 虚拟时钟 | 时间只能显式 `advance`，不读系统墙钟 | 时间窗、租约过期的判断完全确定，可重放 |
| 内容哈希 | 申请时对操作清单做规范化 SHA-256，授权绑定该哈希 | 授权只对准备好的那版内容有效，改一个字节即 `CONTENT_HASH_MISMATCH` |
| 冻结纪元 | 每次主事故开冻结产生单调递增 `epoch`，授权记录签发时的 epoch | 第二次冻结后旧审批触发 `AUTH_FREEZE_EPOCH_MISMATCH` |
| 回执租约 | 写入前先落 `ExecutionClaimed`（含期望内容、旧值快照、租约到期时间） | 执行器失联后，收尾器只凭回执即可恢复，不重新过授权门 |
| 目标幂等键 | 每个写/删/回滚操作带独立幂等键，落目标侧 journal | 重复收尾不重复写入；正向写与回滚键后缀分离，不会互相吞掉 |

## 授权门（`freeze_flow/policy.py`，纯函数）

启动一次变更必须**同时**满足，否则拒绝并把全部违规原因写入审计事件：

1. 当前处于冻结期（`NO_ACTIVE_FREEZE`）
2. 授权的冻结纪元 == 当前纪元（`AUTH_FREEZE_EPOCH_MISMATCH`）
3. 候选内容哈希 == 授权绑定的哈希（`CONTENT_HASH_MISMATCH`）
4. 当前时刻在 `[valid_from, valid_until]` 窗内（`WINDOW_NOT_STARTED / WINDOW_EXPIRED`）
5. 授权状态为 `ISSUED`；已消费为 `CONSUMED`，翻篇为 `SUPERSEDED`（`AUTH_NOT_ISSUED`）

授权状态机：`ISSUED → CONSUMED`（领取即消费，不可二次复用）；
冻结关闭/新冻结开启时残留 ISSUED 授权 → `SUPERSEDED`；回滚收尾 → `RELEASED`（仅审计，不可复用）。

## 失联与收尾（`freeze_flow/engine.py`）

失联注入点（`freeze_flow/executor.py`）：

- `before_write:<receipt>`：授权已领、回执已落盘，目标零写入
- `after_write:<receipt>`：部分操作已落地

收尾器 `recover_receipt` 不再核验授权门（冻结可能已解除、已进入第二次冻结），
只依据回执探测目标实际状态：

- key 缺失但期望写入 → **续写**（resume），已落地部分由幂等键跳过
- 全部等于期望值 → **幂等确认**，不重复写
- key 存在但值不符（部分写/外部漂移）→ 按回执旧值**逆序回滚**（rollback），授权置 RELEASED
- 回执已是终态时重复收尾 → 只追加 `RecoveryFinalized` 审计事件，目标零新增写入

## 目录结构

```
change_freeze/
├── freeze_flow/
│   ├── clock.py       # 虚拟时钟
│   ├── events.py      # 事件类型与编解码
│   ├── store.py       # 只追加事件日志（fsync）
│   ├── hashing.py     # 规范化 JSON + 内容哈希
│   ├── model.py       # State/fold：从事件确定性重建状态
│   ├── policy.py      # 授权门纯函数（全部拒绝分支）
│   ├── target.py      # 发布目标 KV + 幂等操作日志
│   ├── executor.py    # 执行器（含失联注入钩子）
│   ├── engine.py      # 流程引擎：冻结/申请/授权/启动/收尾
│   └── replay.py      # 独立重放器（只读日志，可在新进程运行）
├── scenario/
│   └── run_incident.py  # 端到端事故剧本（15 条断言）
├── tests/
│   ├── test_policy.py    # 授权门 7 个用例
│   └── test_recovery.py  # 收尾 4 个用例（续写/回滚/幂等/跨纪元）
└── runs/                 # 运行产物（git 忽略）
```

## 运行

```bash
python3 -I tests/test_policy.py       # 授权策略测试
python3 -I tests/test_recovery.py     # 失联收尾测试
python3 -I scenario/run_incident.py   # 完整事故剧本（含断言与状态快照）
python3 -I freeze_flow/replay.py runs/incident-drill   # 独立进程重放校验
```

`-I` 为隔离模式：忽略当前目录与 `PYTHONPATH`，防止被植入的同名模块影响。

## 事故剧本覆盖的核对点

1. 写入前失联：回执 `LEASED`、授权 `CONSUMED`、目标零写入
2. 旧审批 + 改过的新版内容 → 拒绝（`CONTENT_HASH_MISMATCH`）
3. 旧审批 + 完全相同内容二次启动 → 拒绝（授权已消费）
4. 冻结解除后启动 → 拒绝（`NO_ACTIVE_FREEZE`）
5. 第二次冻结（新 epoch）后拿纪元 1 审批启动 → 拒绝（`EPOCH_MISMATCH`）
6. 失联回执在第二次冻结期内凭回执续写完成，无需新授权
7. 已完成动作的回执重复收尾 → 幂等，目标不重复写入
8. 部分写入 + 外部漂移 → 按回执旧值回滚，授权 `RELEASED`
9. 超过授权时间窗启动 → 拒绝（`WINDOW_EXPIRED`），目标未被触碰
10. 重放校验：事件日志 fold 出的状态校验和、目标清单推导值与运行态一致；
    连续两次运行校验和相同（确定性）
