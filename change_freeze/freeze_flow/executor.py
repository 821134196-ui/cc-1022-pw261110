from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Optional

from .target import DeploymentTarget


class ExecutorLostContact(RuntimeError):
    """执行器失联：进程在写入流程中被杀死（测试注入）。"""


@dataclass
class ExecutionOutcome:
    completed: bool
    applied_indices: list[int]
    idempotency_keys: list[str]


Hook = Optional[Callable[[str], None]]


class Executor:
    """变更执行器。

    流程：领取授权 -> 落回执租约 -> 逐操作幂等写目标。
    失联通过钩子注入：

    - ``before_write:<receipt_id>``：拿到授权、回执已落盘，但一个字节都没写
    - ``after_write:<receipt_id>``：部分操作已落地后失联
    """

    def __init__(
        self,
        target: DeploymentTarget,
        crash_hook: Hook = None,
        on_event: Optional[Callable[[str, dict], None]] = None,
    ) -> None:
        self.target = target
        self.crash_hook = crash_hook
        self.on_event = on_event

    def _crash(self, token: str) -> None:
        if self.crash_hook is not None:
            self.crash_hook(token)

    def run(
        self,
        *,
        receipt_id: str,
        operations: list[dict],
    ) -> ExecutionOutcome:
        applied: list[int] = []
        keys: list[str] = []
        for index, op in enumerate(operations):
            # 写前失联点：授权与回执都已存在，目标尚未被本执行器触碰
            self._crash(f"before_write:{receipt_id}")
            if op["op"] == "write":
                result = self.target.write(
                    receipt_id, index, op["key"], op["value"]
                )
            elif op["op"] == "delete":
                result = self.target.delete(receipt_id, index, op["key"])
            else:
                raise ValueError(f"未知操作类型: {op}")
            keys.append(result.key)
            if result.applied:
                applied.append(index)
            # 写后失联点：至少第一个操作已落地，流程未完成
            self._crash(f"after_write:{receipt_id}")
        return ExecutionOutcome(
            completed=True, applied_indices=applied, idempotency_keys=keys
        )
