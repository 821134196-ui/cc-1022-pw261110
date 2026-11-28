from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Optional

from .clock import VirtualClock
from .events import ET, Event
from .executor import Executor, ExecutorLostContact
from .hashing import content_hash
from .model import AuthStatus, ReceiptStatus, State, fold
from .policy import Violation, evaluate_authorization
from .store import EventStore
from .target import DeploymentTarget


class EngineError(RuntimeError):
    pass


class ChangeFreezeEngine:
    """变更冻结流程引擎。

    所有状态变化都经引擎追加到事件日志；引擎本身不持有可变状态，
    每次决策都从事件日志 fold 出最新状态（便于独立进程重放接管）。
    """

    LEASE_MINUTES = 5

    def __init__(
        self,
        run_dir: str | Path,
        clock: VirtualClock,
        crash_hook: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.run_dir = Path(run_dir)
        self.clock = clock
        self.store = EventStore(self.run_dir / "events.jsonl")
        self.target = DeploymentTarget(self.run_dir / "target")
        self.crash_hook = crash_hook

    # ---- 基础 ----------------------------------------------------------

    def _append(self, event_type: str, payload: dict) -> Event:
        return self.store.append(event_type, self.clock.now_iso(), payload)

    def state(self) -> State:
        return fold(self.store.read_all())

    def events(self) -> list[Event]:
        return self.store.read_all()

    # ---- 冻结生命周期 --------------------------------------------------

    def open_freeze(self, *, cause: str) -> int:
        """主事故开启冻结。每次开启产生新的冻结纪元（epoch）。"""
        s = self.state()
        if s.frozen:
            raise EngineError("当前已处于冻结期，不能重复开启")
        epoch = s.current_epoch + 1
        self._append(ET.FREEZE_OPENED, {"epoch": epoch, "cause": cause})
        return epoch

    def close_freeze(self, *, epoch: int) -> None:
        """事故解除，关闭指定冻结纪元。未使用的授权随之作废。"""
        s = self.state()
        if not s.frozen or s.current_epoch != epoch:
            raise EngineError(f"冻结纪元 {epoch} 未处于开启状态")
        open_receipts = [
            r.receipt_id
            for r in s.receipts.values()
            if r.status == ReceiptStatus.LEASED
        ]
        self._append(
            ET.FREEZE_CLOSED,
            {
                "epoch": epoch,
                "open_receipts_at_close": open_receipts,
                "note": "失联回执不阻塞事故解除，由收尾器按回执自行收尾",
            },
        )

    # ---- 子事故紧急变更申请与授权 --------------------------------------

    def request_change(
        self, *, sub_incident: str, operations: list[dict]
    ) -> dict:
        """子事故提交紧急变更申请，内容冻结为一个内容哈希版本。"""
        s = self.state()
        if not s.frozen:
            raise EngineError("非冻结期不接受紧急变更申请")
        request_id = f"REQ-{len(s.requests) + 1:03d}"
        chash = content_hash(operations)
        self._append(
            ET.CHANGE_REQUESTED,
            {
                "request_id": request_id,
                "sub_incident": sub_incident,
                "epoch": s.current_epoch,
                "operations": operations,
                "content_hash": chash,
            },
        )
        return {"request_id": request_id, "content_hash": chash}

    def authorize(
        self, *, request_id: str, valid_minutes: int
    ) -> dict:
        """对申请签发紧急授权：限定时间窗，绑定内容版本与当前冻结纪元。"""
        s = self.state()
        req = s.requests.get(request_id)
        if req is None:
            raise EngineError(f"未知申请 {request_id}")
        if not s.frozen:
            auth_id = f"AUTH-DENIED-{len(s.events) + 1:03d}"
            self._append(
                ET.AUTHORIZATION_DENIED,
                {
                    "authorization_id": auth_id,
                    "request_id": request_id,
                    "freeze_epoch": s.current_epoch,
                    "content_hash": req["content_hash"],
                    "valid_from": self.clock.now_iso(),
                    "valid_until": self.clock.iso_after(valid_minutes),
                    "violations": [Violation.NO_FREEZE],
                    "stage": "issue",
                },
            )
            return {"issued": False, "authorization_id": auth_id,
                    "violations": [Violation.NO_FREEZE]}

        auth_id = f"AUTH-{len(s.authorizations) + 1:03d}"
        self._append(
            ET.AUTHORIZATION_ISSUED,
            {
                "authorization_id": auth_id,
                "request_id": request_id,
                "freeze_epoch": s.current_epoch,
                "content_hash": req["content_hash"],
                "valid_from": self.clock.now_iso(),
                "valid_until": self.clock.iso_after(valid_minutes),
                "window_minutes": valid_minutes,
            },
        )
        return {
            "issued": True,
            "authorization_id": auth_id,
            "valid_until": self.clock.iso_after(valid_minutes),
        }

    # ---- 执行器启动（过授权门 + 回执租约） -----------------------------

    def try_start_change(
        self, *, request_id: str, authorization_id: str, candidate: list[dict]
    ) -> dict:
        """尝试用授权启动一次变更。

        授权门逐项核验：冻结状态、纪元、内容哈希、时间窗、授权状态。
        通过后立刻把回执租约落盘（写入前的事实），再调用执行器，
        这样即使执行器失联，收尾器也能凭回执恢复。
        """
        s = self.state()
        chash = content_hash(candidate)
        decision = evaluate_authorization(
            state=s,
            request_id=request_id,
            authorization_id=authorization_id,
            content_hash=chash,
            at_iso=self.clock.now_iso(),
        )
        if not decision.allowed:
            self._append(
                ET.AUTHORIZATION_DENIED,
                {
                    "authorization_id": authorization_id,
                    "request_id": request_id,
                    "freeze_epoch": s.current_epoch,
                    "content_hash": chash,
                    "candidate_operations": candidate,
                    "violations": decision.violations,
                    "stage": "start",
                },
            )
            return {"started": False, "violations": decision.violations}

        auth = s.authorizations[authorization_id]
        req = s.requests[request_id]
        receipt_id = f"RCP-{len(s.receipts) + 1:03d}"
        lease_until = self.clock.iso_after(self.LEASE_MINUTES)

        # 领取前先抓取旧值快照，写入回执，作为回滚依据
        old_values: list[Any] = []
        for op in candidate:
            seen = self.target.probe(op["key"])
            old_values.append(None if seen is DeploymentTarget.MISSING else seen)

        self._append(
            ET.EXECUTION_CLAIMED,
            {
                "receipt_id": receipt_id,
                "authorization_id": authorization_id,
                "freeze_epoch": auth.freeze_epoch,
                "request_id": request_id,
                "content_hash": chash,
                "intended_ops": candidate,
                "old_values": old_values,
                "lease_expires_at": lease_until,
            },
        )

        executor = Executor(self.target, crash_hook=self.crash_hook)
        try:
            outcome = executor.run(receipt_id=receipt_id, operations=candidate)
        except ExecutorLostContact:
            self._append(
                ET.EXECUTOR_CRASHED,
                {
                    "receipt_id": receipt_id,
                    "at": self.clock.now_iso(),
                    "lease_expires_at": lease_until,
                },
            )
            return {
                "started": True,
                "receipt_id": receipt_id,
                "executor_lost": True,
                "lease_expires_at": lease_until,
            }

        self._append(
            ET.CHANGE_COMPLETED,
            {
                "receipt_id": receipt_id,
                "authorization_id": authorization_id,
                "request_id": request_id,
                "applied_indices": outcome.applied_indices,
                "idempotency_keys": outcome.idempotency_keys,
                "path": "normal",
            },
        )
        return {
            "started": True,
            "receipt_id": receipt_id,
            "executor_lost": False,
            "idempotency_keys": outcome.idempotency_keys,
        }

    # ---- 收尾器：凭回执恢复，不再过授权门 ------------------------------

    def recover_receipt(self, *, receipt_id: str) -> dict:
        """对失联回执做收尾。

        规则（见需求：已开始的动作按自己的回执进入收尾）：

        - 收尾只依据回执记录的期望内容与旧值，不重新申请、不核验授权门，
          因此冻结已解除、甚至第二次冻结已开启，都可以继续收尾；
        - 逐 key 探测目标实际状态：
          * 已等于期望值 -> 幂等确认 / 续写完剩余操作；
          * 与期望不符（部分写或被外部改动）-> 按回执旧值回滚。
        """
        s = self.state()
        receipt = s.receipts.get(receipt_id)
        if receipt is None:
            raise EngineError(f"未知回执 {receipt_id}")
        if receipt.status != ReceiptStatus.LEASED:
            self._append(
                ET.RECOVERY_FINALIZED,
                {
                    "receipt_id": receipt_id,
                    "status": receipt.status,
                    "note": "回执已是终态，仅做幂等确认",
                },
            )
            return {"receipt_id": receipt_id, "path": "already-final",
                    "status": receipt.status}

        lease_expired = self.clock.now_iso() > receipt.lease_expires_at
        self._append(
            ET.RECOVERY_RESUMED,
            {
                "receipt_id": receipt_id,
                "authorization_id": receipt.authorization_id,
                "receipt_epoch": receipt.freeze_epoch,
                "current_epoch": s.current_epoch,
                "frozen_now": s.frozen,
                "lease_expired": lease_expired,
                "bypasses_authorization_gate": True,
            },
        )

        keys: list[str] = []
        drift = False
        for index, op in enumerate(receipt.intended_ops):
            probe = self.target.probe(op["key"])
            if op["op"] == "write":
                expected = op["value"]
                if probe is DeploymentTarget.MISSING:
                    # 期望写入但 key 尚不存在：属于「还没写」，由 resume 续写，不算漂移
                    continue
                if probe != expected:
                    drift = True  # key 存在但值不对：被部分写入或外部改动
                    break
            elif op["op"] == "delete":
                if probe is not DeploymentTarget.MISSING:
                    drift = True  # 期望删除却仍存在
                    break

        if drift:
            # 与期望不一致：按回执旧值回滚（逆序）。
            # 回滚使用独立幂等键后缀，避免与正向写的幂等键碰撞而空转。
            for index in reversed(list(range(len(receipt.intended_ops)))):
                op = receipt.intended_ops[index]
                old = receipt.old_values[index]
                if old is None:
                    result = self.target.delete(
                        receipt_id, index, op["key"], suffix="rollback-delete"
                    )
                else:
                    result = self.target.write(
                        receipt_id,
                        index,
                        op["key"],
                        old,
                        suffix="rollback-write",
                    )
                keys.append(result.key)
            self._append(
                ET.CHANGE_ROLLED_BACK,
                {
                    "receipt_id": receipt_id,
                    "authorization_id": receipt.authorization_id,
                    "request_id": receipt.request_id,
                    "idempotency_keys": list(reversed(keys)),
                    "path": "recovery-rollback",
                    "reason": "probe 发现目标与回执期望内容不一致",
                },
            )
            return {"receipt_id": receipt_id, "path": "rollback",
                    "idempotency_keys": keys}

        # 与期望一致：续写完尚未落地的操作（已落地的由幂等键自动跳过）
        for index, op in enumerate(receipt.intended_ops):
            if op["op"] == "write":
                result = self.target.write(
                    receipt_id, index, op["key"], op["value"]
                )
            else:
                result = self.target.delete(receipt_id, index, op["key"])
            keys.append(result.key)
        self._append(
            ET.CHANGE_COMPLETED,
            {
                "receipt_id": receipt_id,
                "authorization_id": receipt.authorization_id,
                "request_id": receipt.request_id,
                "idempotency_keys": keys,
                "path": "recovery-resume",
            },
        )
        return {"receipt_id": receipt_id, "path": "resume",
                "idempotency_keys": keys}
