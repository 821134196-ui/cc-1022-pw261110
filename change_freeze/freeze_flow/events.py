from __future__ import annotations

import json
from dataclasses import dataclass


class ET:
    """事件类型常量。所有状态变化只能通过下列事件表达。"""

    FREEZE_OPENED = "FreezeOpened"          # 主事故开启冻结（新 epoch）
    FREEZE_CLOSED = "FreezeClosed"          # 事故解除，冻结关闭
    CHANGE_REQUESTED = "ChangeRequested"    # 子事故申请紧急变更
    AUTHORIZATION_ISSUED = "AuthorizationIssued"    # 授权签发
    AUTHORIZATION_DENIED = "AuthorizationDenied"    # 授权/启动被拒（审计留痕）
    EXECUTION_CLAIMED = "ExecutionClaimed"  # 执行器领取租约、回执落盘
    EXECUTOR_CRASHED = "ExecutorCrashed"    # 执行器失联
    CHANGE_COMPLETED = "ChangeCompleted"    # 变更完成（正常或恢复收尾）
    CHANGE_ROLLED_BACK = "ChangeRolledBack"  # 恢复时发现漂移，按回执回滚
    RECOVERY_RESUMED = "RecoveryResumed"    # 收尾器接管失联回执
    RECOVERY_FINALIZED = "RecoveryFinalized"  # 回执已终态，幂等确认


@dataclass(frozen=True)
class Event:
    seq: int
    event_type: str
    timestamp: str
    payload: dict

    def to_line(self) -> str:
        return json.dumps(
            {
                "seq": self.seq,
                "event_type": self.event_type,
                "timestamp": self.timestamp,
                "payload": self.payload,
            },
            ensure_ascii=False,
            sort_keys=True,
        )

    @classmethod
    def from_line(cls, line: str) -> "Event":
        raw = json.loads(line)
        return cls(
            seq=raw["seq"],
            event_type=raw["event_type"],
            timestamp=raw["timestamp"],
            payload=raw["payload"],
        )
