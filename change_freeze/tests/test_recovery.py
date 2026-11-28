"""恢复路径测试：失联回执的续写、漂移回滚、重复收尾幂等。"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from freeze_flow.clock import VirtualClock  # noqa: E402
from freeze_flow.engine import ChangeFreezeEngine  # noqa: E402
from freeze_flow.executor import ExecutorLostContact  # noqa: E402
from freeze_flow.model import ReceiptStatus  # noqa: E402
from freeze_flow.replay import replay_state  # noqa: E402


def make_engine(crash_map: dict[str, int]):
    tmp = tempfile.mkdtemp(prefix="recovery-test-")

    def hook(token: str) -> None:
        if crash_map.get(token, 0) > 0:
            crash_map[token] -= 1
            raise ExecutorLostContact(token)

    return ChangeFreezeEngine(tmp, VirtualClock("2026-11-28T00:00:00Z"), hook)


def journal_keys(eng: ChangeFreezeEngine) -> list[str]:
    lines = (eng.run_dir / "target" / "target_journal.jsonl").read_text(
        "utf-8"
    ).splitlines()
    import json

    return [json.loads(line)["idempotency_key"] for line in lines if line.strip()]


def test_before_write_crash_then_resume() -> None:
    eng = make_engine({"before_write:RCP-001": 1})
    eng.open_freeze(cause="inc-1")
    ops = [
        {"op": "write", "key": "a", "value": 1},
        {"op": "write", "key": "b", "value": 2},
    ]
    req = eng.request_change(sub_incident="sub", operations=ops)
    auth = eng.authorize(request_id=req["request_id"], valid_minutes=30)
    r = eng.try_start_change(
        request_id=req["request_id"],
        authorization_id=auth["authorization_id"],
        candidate=ops,
    )
    assert r["executor_lost"] and r["receipt_id"] == "RCP-001"
    assert eng.target.probe("a") is eng.target.MISSING

    rec = eng.recover_receipt(receipt_id="RCP-001")
    assert rec["path"] == "resume"
    assert eng.target.probe("a") == 1 and eng.target.probe("b") == 2
    assert eng.state().receipts["RCP-001"].status == ReceiptStatus.COMPLETED


def test_partial_write_with_drift_rolls_back_to_old_values() -> None:
    eng = make_engine({"after_write:RCP-001": 1})
    eng.open_freeze(cause="inc-1")
    eng.target._kv["a"] = "old-a"
    eng.target._persist_kv()
    ops = [
        {"op": "write", "key": "a", "value": "new-a"},
        {"op": "write", "key": "b", "value": "new-b"},
    ]
    req = eng.request_change(sub_incident="sub", operations=ops)
    auth = eng.authorize(request_id=req["request_id"], valid_minutes=30)
    eng.try_start_change(
        request_id=req["request_id"],
        authorization_id=auth["authorization_id"],
        candidate=ops,
    )
    assert eng.target.probe("a") == "new-a"  # 第一个操作已落地
    eng.target._kv["a"] = "external-drift"    # 失联期间被外部改动
    eng.target._persist_kv()

    rec = eng.recover_receipt(receipt_id="RCP-001")
    assert rec["path"] == "rollback"
    assert eng.target.probe("a") == "old-a"  # 回到回执记录的旧值
    assert eng.target.probe("b") is eng.target.MISSING  # 未落地的不补写
    assert eng.state().receipts["RCP-001"].status == ReceiptStatus.ROLLED_BACK


def test_repeated_recovery_is_idempotent() -> None:
    eng = make_engine({"after_write:RCP-001": 1})
    eng.open_freeze(cause="inc-1")
    ops = [
        {"op": "write", "key": "a", "value": 1},
        {"op": "write", "key": "b", "value": 2},
    ]
    req = eng.request_change(sub_incident="sub", operations=ops)
    auth = eng.authorize(request_id=req["request_id"], valid_minutes=30)
    eng.try_start_change(
        request_id=req["request_id"],
        authorization_id=auth["authorization_id"],
        candidate=ops,
    )
    first = eng.recover_receipt(receipt_id="RCP-001")
    assert first["path"] == "resume"
    keys_after_first = journal_keys(eng)

    # 再收尾两次：终态回执只追加审计事件，目标侧不得新增任何写入记录
    second = eng.recover_receipt(receipt_id="RCP-001")
    third = eng.recover_receipt(receipt_id="RCP-001")
    assert second["path"] == "already-final"
    assert third["path"] == "already-final"
    assert journal_keys(eng) == keys_after_first
    assert eng.target.probe("a") == 1 and eng.target.probe("b") == 2


def test_recovery_works_under_a_later_freeze_epoch() -> None:
    """收尾不过授权门：纪元1的回执在纪元2冻结期内仍可收尾。"""
    eng = make_engine({"before_write:RCP-001": 1})
    eng.open_freeze(cause="inc-1")
    ops = [{"op": "write", "key": "a", "value": 1}]
    req = eng.request_change(sub_incident="sub", operations=ops)
    auth = eng.authorize(request_id=req["request_id"], valid_minutes=30)
    eng.try_start_change(
        request_id=req["request_id"],
        authorization_id=auth["authorization_id"],
        candidate=ops,
    )
    eng.clock.advance(minutes=10)
    eng.close_freeze(epoch=1)
    eng.open_freeze(cause="inc-2")  # 纪元2
    rec = eng.recover_receipt(receipt_id="RCP-001")
    assert rec["path"] == "resume"
    assert eng.target.probe("a") == 1

    replayed = replay_state(eng.run_dir)
    assert replayed["target_matches_event_log"]
    assert replayed["final_epoch"] == 2


def main() -> int:
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for test in tests:
        test()
        print(f"  [PASS] {test.__name__}")
    print(f"\n{len(tests)} 个恢复测试全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
