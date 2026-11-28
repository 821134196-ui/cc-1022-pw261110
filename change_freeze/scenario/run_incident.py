"""端到端事故剧本（确定性、可重放）。

时间线：
  纪元1  主事故 INC-5001 开启冻结
         子事故申请紧急变更 -> 授权绑定内容版本+时间窗
         执行器 A 在「拿到授权、回执已落盘、尚未写入」时失联
         旧审批被尝试用于（a）新版内容（b）同一内容二次启动 -> 均拒绝
         执行器 B 部分写入后失联
         主事故解除（冻结关闭，未使用授权作废，失联回执保留）
  纪元2  第二次主事故开启冻结
         纪元1 的旧审批再次被拿来启动 -> 拒绝（EPOCH_MISMATCH）
         收尾器凭回执接管：续写完 / 幂等确认 / 漂移回滚 三条路径
         时间窗过期的授权启动 -> 拒绝（WINDOW_EXPIRED）
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from freeze_flow.engine import ChangeFreezeEngine  # noqa: E402
from freeze_flow.clock import VirtualClock  # noqa: E402
from freeze_flow.executor import ExecutorLostContact  # noqa: E402
from freeze_flow.hashing import content_hash  # noqa: E402
from freeze_flow.model import AuthStatus, ReceiptStatus  # noqa: E402
from freeze_flow.policy import Violation  # noqa: E402
from freeze_flow.replay import replay_state  # noqa: E402

RUN_DIR = PROJECT_ROOT / "runs" / "incident-drill"

# ---- 失联注入：token -> 剩余触发次数 ------------------------------------
crash_map: dict[str, int] = {
    "before_write:RCP-001": 1,  # 授权已领、回执已落盘、零写入时失联
    "after_write:RCP-002": 1,   # 首个操作落地后失联
    "after_write:RCP-003": 1,   # 部分写入后失联，随后制造漂移，验证回滚
}


def crash_hook(token: str) -> None:
    if crash_map.get(token, 0) > 0:
        crash_map[token] -= 1
        raise ExecutorLostContact(f"执行器失联（注入）：{token}")


checks: list[dict] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    checks.append({"name": name, "passed": bool(cond), "detail": detail})
    flag = "PASS" if cond else "FAIL"
    print(f"  [{flag}] {name}" + (f" —— {detail}" if detail else ""))


def heading(title: str) -> None:
    print(f"\n=== {title} ===")


def main() -> int:
    if RUN_DIR.exists():
        import shutil

        shutil.rmtree(RUN_DIR)
    clock = VirtualClock("2026-11-28T00:00:00Z")
    eng = ChangeFreezeEngine(RUN_DIR, clock, crash_hook=crash_hook)

    # ========== 纪元 1：主事故 INC-5001 开启冻结 ==========
    heading("纪元1 T00:00 主事故 INC-5001 开启变更冻结")
    epoch1 = eng.open_freeze(cause="INC-5001 支付链路主事故，全局冻结发布")
    print(f"  冻结纪元 epoch={epoch1}")

    # ---- 子事故申请紧急变更（内容版本 V1）----
    heading("T00:02 子事故 INC-5002 申请紧急变更（准备好的内容版本 V1）")
    ops_v1 = [
        {"op": "write", "key": "service/order/timeout_ms", "value": 3000},
        {"op": "write", "key": "service/order/circuit_breaker", "value": "half-open"},
    ]
    v1_hash = content_hash(ops_v1)
    req1 = eng.request_change(sub_incident="INC-5002", operations=ops_v1)
    print(f"  {req1['request_id']} content_hash={req1['content_hash'][:16]}…")

    heading("T00:03 签发授权 AUTH-001：限定 30 分钟时间窗")
    auth1 = eng.authorize(request_id=req1["request_id"], valid_minutes=30)
    print(f"  {auth1['authorization_id']} 有效至 {auth1['valid_until']}")

    # ---- 执行器 A：领授权、落回执，写入前失联 ----
    heading("T00:04 执行器A 启动，写入前失联（授权在手、回执已落盘、零写入）")
    r1 = eng.try_start_change(
        request_id=req1["request_id"],
        authorization_id=auth1["authorization_id"],
        candidate=ops_v1,
    )
    print(f"  receipt={r1['receipt_id']} executor_lost={r1['executor_lost']}")
    s = eng.state()
    check(
        "回执 RCP-001 处于 LEASED，授权 AUTH-001 已 CONSUMED",
        s.receipts["RCP-001"].status == ReceiptStatus.LEASED
        and s.authorizations["AUTH-001"].status == AuthStatus.CONSUMED,
    )
    check(
        "失联发生在写入前：目标中两个 key 均不存在",
        eng.target.probe("service/order/timeout_ms") is eng.target.MISSING
        and eng.target.probe("service/order/circuit_breaker") is eng.target.MISSING,
    )

    # ---- 旧审批不能启动新版内容 / 不能二次复用 ----
    heading("T00:05 攻击1：拿 AUTH-001 启动「改过的新版内容 V2」")
    ops_v2 = [
        {"op": "write", "key": "service/order/timeout_ms", "value": 3000},
        {"op": "write", "key": "service/order/circuit_breaker", "value": "closed"},
    ]
    d1 = eng.try_start_change(
        request_id=req1["request_id"],
        authorization_id="AUTH-001",
        candidate=ops_v2,
    )
    print(f"  拒绝原因：{d1['violations']}")
    check(
        "新版内容被拒：CONTENT_MISMATCH + AUTH_NOT_ISSUED",
        not d1["started"]
        and Violation.CONTENT_MISMATCH in d1["violations"]
        and Violation.AUTH_NOT_ISSUED in d1["violations"],
    )

    heading("T00:06 攻击2：拿 AUTH-001 再启动一次「完全相同的 V1」")
    d2 = eng.try_start_change(
        request_id=req1["request_id"],
        authorization_id="AUTH-001",
        candidate=ops_v1,
    )
    print(f"  拒绝原因：{d2['violations']}")
    check(
        "同内容二次启动被拒：授权已 CONSUMED（AUTH_NOT_ISSUED）",
        not d2["started"] and d2["violations"] == [Violation.AUTH_NOT_ISSUED],
    )

    # ---- 执行器 B：部分写入后失联 ----
    heading("T00:08 子事故 INC-5003 申请 V3（删除灰度开关）")
    ops_v3 = [{"op": "delete", "key": "feature/canary"}]
    eng.target._kv["feature/canary"] = {"rollout": 0.1}  # 预置一个待删除配置
    eng.target._persist_kv()
    req3 = eng.request_change(sub_incident="INC-5003", operations=ops_v3)
    auth3 = eng.authorize(request_id=req3["request_id"], valid_minutes=20)
    r3 = eng.try_start_change(
        request_id=req3["request_id"],
        authorization_id=auth3["authorization_id"],
        candidate=ops_v3,
    )
    print(f"  receipt={r3['receipt_id']} executor_lost={r3['executor_lost']}")
    check(
        "RCP-002 首个操作已落地（canary 已删除），回执仍 LEASED",
        eng.target.probe("feature/canary") is eng.target.MISSING
        and eng.state().receipts["RCP-002"].status == ReceiptStatus.LEASED,
    )

    # ========== 事故解除 ==========
    heading("T00:12 主事故解除：关闭冻结（失联回执不阻塞解除）")
    clock.advance(minutes=8)
    eng.close_freeze(epoch=epoch1)
    s = eng.state()
    check(
        "冻结已关闭，未使用授权作废（SUPERSEDED），已消费授权保持 CONSUMED",
        not s.frozen
        and s.authorizations["AUTH-001"].status == AuthStatus.CONSUMED
        and s.authorizations["AUTH-002"].status == AuthStatus.CONSUMED,
    )

    heading("T00:14 攻击3：冻结解除后再用旧审批启动")
    clock.advance(minutes=2)
    d3 = eng.try_start_change(
        request_id=req1["request_id"], authorization_id="AUTH-001", candidate=ops_v1
    )
    print(f"  拒绝原因：{d3['violations']}")
    check(
        "无冻结期启动被拒：NO_ACTIVE_FREEZE",
        not d3["started"] and Violation.NO_FREEZE in d3["violations"],
    )

    # ========== 纪元 2：第二次冻结 ==========
    heading("T00:20 第二次主事故 INC-5010 开启冻结（新 epoch）")
    clock.advance(minutes=6)
    epoch2 = eng.open_freeze(cause="INC-5010 库存数据库主事故")
    print(f"  冻结纪元 epoch={epoch2}")

    heading("T00:21 攻击4：拿纪元1的旧审批 AUTH-001 启动 V1")
    clock.advance(minutes=1)
    d4 = eng.try_start_change(
        request_id=req1["request_id"], authorization_id="AUTH-001", candidate=ops_v1
    )
    print(f"  拒绝原因：{d4['violations']}")
    check(
        "跨纪元旧审批被拒：EPOCH_MISMATCH（且授权已 CONSUMED）",
        not d4["started"]
        and Violation.EPOCH_MISMATCH in d4["violations"]
        and Violation.AUTH_NOT_ISSUED in d4["violations"],
    )

    # ========== 收尾器：凭回执进入收尾（不再过授权门） ==========
    heading("T00:25 收尾器接管 RCP-001（零写入）：续写完，期间第二次冻结仍生效")
    clock.advance(minutes=4)
    rec1 = eng.recover_receipt(receipt_id="RCP-001")
    print(f"  收尾路径：{rec1['path']}，幂等键 {len(rec1['idempotency_keys'])} 个")
    s = eng.state()
    check(
        "RCP-001 在第二次冻结期内凭回执完成（recovery-resume），无需新授权",
        rec1["path"] == "resume"
        and s.receipts["RCP-001"].status == ReceiptStatus.COMPLETED
        and eng.target.probe("service/order/timeout_ms") == 3000
        and eng.target.probe("service/order/circuit_breaker") == "half-open",
    )

    heading("T00:27 收尾器接管 RCP-002（已删完）：探测一致，幂等确认")
    clock.advance(minutes=2)
    rec2 = eng.recover_receipt(receipt_id="RCP-002")
    print(f"  收尾路径：{rec2['path']}")
    check(
        "RCP-002 幂等收尾，目标不重复写入，终态 COMPLETED",
        rec2["path"] == "resume"
        and eng.state().receipts["RCP-002"].status == ReceiptStatus.COMPLETED
        and eng.target.probe("feature/canary") is eng.target.MISSING,
    )

    # ---- 漂移回滚路径 ----
    heading("T00:30 纪元2内新申请 V4，执行器部分写入后失联，再制造外部漂移")
    clock.advance(minutes=3)
    eng.target._kv["service/payment/region"] = "cn-north-1"  # 预置旧值
    eng.target._persist_kv()
    ops_v4 = [
        {"op": "write", "key": "service/payment/region", "value": "ap-southeast-1"},
        {"op": "write", "key": "service/payment/mode", "value": "shadow"},
    ]
    req4 = eng.request_change(sub_incident="INC-5011", operations=ops_v4)
    auth4 = eng.authorize(request_id=req4["request_id"], valid_minutes=15)
    r4 = eng.try_start_change(
        request_id=req4["request_id"],
        authorization_id=auth4["authorization_id"],
        candidate=ops_v4,
    )
    print(f"  receipt={r4['receipt_id']} executor_lost={r4['executor_lost']}")
    check(
        "RCP-003 部分写入：region 已改、mode 未写",
        eng.target.probe("service/payment/region") == "ap-southeast-1"
        and eng.target.probe("service/payment/mode") is eng.target.MISSING,
    )
    # 模拟失联期间外部/人工改动，制造与回执期望不符的漂移
    eng.target._kv["service/payment/region"] = "us-east-1"
    eng.target._persist_kv()

    heading("T00:33 收尾器接管 RCP-003：探测到漂移，按回执旧值回滚")
    clock.advance(minutes=3)
    rec3 = eng.recover_receipt(receipt_id="RCP-003")
    print(f"  收尾路径：{rec3['path']}")
    s = eng.state()
    check(
        "RCP-003 回滚到旧值，状态 ROLLED_BACK，授权 RELEASED",
        rec3["path"] == "rollback"
        and s.receipts["RCP-003"].status == ReceiptStatus.ROLLED_BACK
        and s.authorizations[auth4["authorization_id"]].status == AuthStatus.RELEASED
        and eng.target.probe("service/payment/region") == "cn-north-1"
        and eng.target.probe("service/payment/mode") is eng.target.MISSING,
    )

    # ---- 时间窗过期 ----
    heading("T00:40 时间窗校验：授权 5 分钟有效，T00:46 才启动 -> 拒绝")
    clock.advance(minutes=7)
    ops_v5 = [{"op": "write", "key": "service/queue/retry", "value": 5}]
    req5 = eng.request_change(sub_incident="INC-5012", operations=ops_v5)
    auth5 = eng.authorize(request_id=req5["request_id"], valid_minutes=5)
    clock.advance(minutes=6)  # 越过 valid_until
    d5 = eng.try_start_change(
        request_id=req5["request_id"],
        authorization_id=auth5["authorization_id"],
        candidate=ops_v5,
    )
    print(f"  拒绝原因：{d5['violations']}")
    check(
        "超过授权时间窗被拒：WINDOW_EXPIRED，目标未被写入",
        not d5["started"]
        and Violation.WINDOW_EXPIRED in d5["violations"]
        and eng.target.probe("service/queue/retry") is eng.target.MISSING,
    )

    # ========== 重放校验（进程内双重 fold） ==========
    heading("重放校验：从事件日志重建状态，比对校验和与目标清单")
    state_checksum = eng.state().checksum()
    target_checksum = eng.target.manifest_checksum()
    replayed = replay_state(RUN_DIR)
    check(
        "事件日志重放出的状态校验和与运行态一致",
        replayed["state_checksum"] == state_checksum,
        f"{replayed['state_checksum'][:16]} == {state_checksum[:16]}",
    )
    check(
        "仅从终端事件推导的目标清单与目标实际 KV 一致（目标内容也可由日志重放）",
        replayed["expected_target_checksum"] == target_checksum,
    )

    report = {
        "run_dir": str(RUN_DIR),
        "state_checksum": state_checksum,
        "target_checksum": target_checksum,
        "event_count": len(eng.events()),
        "final_epoch": eng.state().current_epoch,
        "checks": checks,
        "all_passed": all(c["passed"] for c in checks),
    }
    (RUN_DIR / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )

    heading(f"断言汇总：{sum(c['passed'] for c in checks)}/{len(checks)} 通过")
    print(eng.state().explain())
    print(f"\n报告已写入：{RUN_DIR / 'report.json'}")
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
