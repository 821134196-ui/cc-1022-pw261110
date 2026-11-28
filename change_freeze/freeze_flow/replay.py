"""独立重放器：只依赖事件日志重建全部状态。

可在另一个全新进程中运行（演示用 ``python -I`` 隔离模式），
不读取运行态内存，证明：

1. 状态完全由事件日志决定（事件溯源），fold 结果校验和与运行态一致；
2. 目标存储的最终内容也能仅从终端事件（完成/回滚）确定性推导，
   与目标侧实际 KV 清单一致。
"""
from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from freeze_flow.events import ET  # noqa: E402
from freeze_flow.hashing import canonical_json  # noqa: E402
from freeze_flow.model import fold  # noqa: E402
from freeze_flow.store import EventStore  # noqa: E402
from freeze_flow.target import DeploymentTarget  # noqa: E402

import hashlib  # noqa: E402


def _replay_target_kv(events) -> dict:
    """仅根据终端事件推导目标最终 KV（不看目标自身的文件）。

    回执的期望内容/旧值以 ExecutionClaimed 为准，终态事件决定胜负：
    CHANGE_COMPLETED 落实期望内容，CHANGE_ROLLED_BACK 恢复旧值。
    """
    kv: dict = {}
    claimed: dict[str, dict] = {}
    for e in events:
        if e.event_type == ET.EXECUTION_CLAIMED:
            claimed[e.payload["receipt_id"]] = e.payload
        elif e.event_type == ET.CHANGE_COMPLETED:
            rcpt = claimed[e.payload["receipt_id"]]
            for op in rcpt["intended_ops"]:
                if op["op"] == "write":
                    kv[op["key"]] = op["value"]
                elif op["op"] == "delete":
                    kv.pop(op["key"], None)
        elif e.event_type == ET.CHANGE_ROLLED_BACK:
            rcpt = claimed[e.payload["receipt_id"]]
            for op, old in zip(rcpt["intended_ops"], rcpt["old_values"]):
                if old is None:
                    kv.pop(op["key"], None)
                else:
                    kv[op["key"]] = old
    return dict(sorted(kv.items()))


def replay_state(run_dir: str | Path) -> dict:
    run_dir = Path(run_dir)
    events = EventStore(run_dir / "events.jsonl").read_all()
    state = fold(events)
    expected_kv = _replay_target_kv(events)
    target = DeploymentTarget(run_dir / "target")
    expected_target_checksum = hashlib.sha256(
        canonical_json(expected_kv).encode("utf-8")
    ).hexdigest()
    return {
        "event_count": len(events),
        "state_checksum": state.checksum(),
        "target_checksum": target.manifest_checksum(),
        "expected_target_checksum": expected_target_checksum,
        "target_matches_event_log": expected_target_checksum
        == target.manifest_checksum(),
        "final_epoch": state.current_epoch,
        "frozen": state.frozen,
    }


def main() -> int:
    run_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else (
        PROJECT_ROOT / "runs" / "incident-drill"
    )
    import json

    result = replay_state(run_dir)
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    if not result["target_matches_event_log"]:
        print("目标清单与事件日志推导结果不一致！", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
