from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from .events import ET, Event
from .hashing import canonical_json


class AuthStatus:
    ISSUED = "ISSUED"          # 已签发、未被使用
    CONSUMED = "CONSUMED"      # 已用于启动一次变更
    RELEASED = "RELEASED"      # 变更回滚，授权释放（仅审计意义，不可复用）
    SUPERSEDED = "SUPERSEDED"  # 冻结纪元已翻篇，授权作废


class ReceiptStatus:
    LEASED = "LEASED"              # 已领取租约，执行器在写或已失联
    COMPLETED = "COMPLETED"        # 目标处于期望内容，收尾完成
    ROLLED_BACK = "ROLLED_BACK"    # 已按旧值回滚，收尾完成


@dataclass
class AuthRecord:
    authorization_id: str
    freeze_epoch: int
    request_id: str
    content_hash: str
    valid_from: str
    valid_until: str
    status: str

    def snapshot(self) -> dict[str, Any]:
        return {
            "authorization_id": self.authorization_id,
            "freeze_epoch": self.freeze_epoch,
            "request_id": self.request_id,
            "content_hash": self.content_hash,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "status": self.status,
        }


@dataclass
class ReceiptRecord:
    receipt_id: str
    authorization_id: str
    freeze_epoch: int
    request_id: str
    content_hash: str
    intended_ops: list[dict]
    old_values: list[Any]
    lease_expires_at: str
    status: str
    idempotency_keys: list[str]

    def snapshot(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "authorization_id": self.authorization_id,
            "freeze_epoch": self.freeze_epoch,
            "request_id": self.request_id,
            "content_hash": self.content_hash,
            "intended_ops": self.intended_ops,
            "old_values": self.old_values,
            "lease_expires_at": self.lease_expires_at,
            "status": self.status,
            "idempotency_keys": self.idempotency_keys,
        }


@dataclass
class State:
    current_epoch: int = 0
    frozen: bool = False
    freeze_history: list[dict] = field(default_factory=list)
    requests: dict[str, dict] = field(default_factory=dict)
    authorizations: dict[str, AuthRecord] = field(default_factory=dict)
    receipts: dict[str, ReceiptRecord] = field(default_factory=dict)
    events: list[dict] = field(default_factory=list)

    def checksum(self) -> str:
        import hashlib

        payload = {
            "current_epoch": self.current_epoch,
            "frozen": self.frozen,
            "freeze_history": self.freeze_history,
            "requests": self.requests,
            "authorizations": {
                k: v.snapshot() for k, v in sorted(self.authorizations.items())
            },
            "receipts": {
                k: v.snapshot() for k, v in sorted(self.receipts.items())
            },
            "events": self.events,
        }
        return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()

    def explain(self) -> str:
        return json.dumps(
            {
                "current_epoch": self.current_epoch,
                "frozen": self.frozen,
                "freeze_history": self.freeze_history,
                "requests": self.requests,
                "authorizations": {
                    k: v.snapshot() for k, v in sorted(self.authorizations.items())
                },
                "receipts": {
                    k: v.snapshot() for k, v in sorted(self.receipts.items())
                },
            },
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )


def fold(events: list[Event]) -> State:
    """从事件日志确定性地重建状态。纯函数：同输入必然同输出。"""
    s = State()
    for e in events:
        p = e.payload
        s.events.append(
            {"seq": e.seq, "event_type": e.event_type, "payload": p}
        )
        t = e.event_type

        if t == ET.FREEZE_OPENED:
            s.current_epoch = p["epoch"]
            s.frozen = True
            s.freeze_history.append(
                {"epoch": p["epoch"], "opened_at": e.timestamp, "cause": p["cause"]}
            )
            # 新冻结纪元开启：上一纪元残留的已签发授权全部作废
            for auth in s.authorizations.values():
                if auth.status == AuthStatus.ISSUED:
                    auth.status = AuthStatus.SUPERSEDED

        elif t == ET.FREEZE_CLOSED:
            s.frozen = False
            for item in s.freeze_history:
                if item["epoch"] == p["epoch"] and "closed_at" not in item:
                    item["closed_at"] = e.timestamp
            # 冻结解除同样使未使用的授权作废
            for auth in s.authorizations.values():
                if auth.status == AuthStatus.ISSUED:
                    auth.status = AuthStatus.SUPERSEDED

        elif t == ET.CHANGE_REQUESTED:
            s.requests[p["request_id"]] = {
                "request_id": p["request_id"],
                "sub_incident": p["sub_incident"],
                "epoch": p["epoch"],
                "content_hash": p["content_hash"],
                "operations": p["operations"],
                "created_at": e.timestamp,
            }

        elif t in (ET.AUTHORIZATION_ISSUED, ET.AUTHORIZATION_DENIED):
            if t == ET.AUTHORIZATION_ISSUED:
                s.authorizations[p["authorization_id"]] = AuthRecord(
                    authorization_id=p["authorization_id"],
                    freeze_epoch=p["freeze_epoch"],
                    request_id=p["request_id"],
                    content_hash=p["content_hash"],
                    valid_from=p["valid_from"],
                    valid_until=p["valid_until"],
                    status=AuthStatus.ISSUED,
                )
            req = s.requests.get(p["request_id"])
            if req is not None:
                req.setdefault("decisions", []).append(
                    {
                        "at": e.timestamp,
                        "decision": "ISSUED" if t == ET.AUTHORIZATION_ISSUED else "DENIED",
                        "violations": p.get("violations", []),
                        "authorization_id": p.get("authorization_id"),
                    }
                )

        elif t == ET.EXECUTION_CLAIMED:
            s.authorizations[p["authorization_id"]].status = AuthStatus.CONSUMED
            s.receipts[p["receipt_id"]] = ReceiptRecord(
                receipt_id=p["receipt_id"],
                authorization_id=p["authorization_id"],
                freeze_epoch=p["freeze_epoch"],
                request_id=p["request_id"],
                content_hash=p["content_hash"],
                intended_ops=p["intended_ops"],
                old_values=p["old_values"],
                lease_expires_at=p["lease_expires_at"],
                status=ReceiptStatus.LEASED,
                idempotency_keys=[],
            )

        elif t == ET.EXECUTOR_CRASHED:
            # 状态不变（回执仍为 LEASED），仅留下失联审计轨迹
            pass

        elif t in (ET.CHANGE_COMPLETED,):
            rcpt = s.receipts[p["receipt_id"]]
            rcpt.status = ReceiptStatus.COMPLETED
            rcpt.idempotency_keys = p.get("idempotency_keys", rcpt.idempotency_keys)

        elif t == ET.CHANGE_ROLLED_BACK:
            rcpt = s.receipts[p["receipt_id"]]
            rcpt.status = ReceiptStatus.ROLLED_BACK
            rcpt.idempotency_keys = p.get("idempotency_keys", rcpt.idempotency_keys)
            s.authorizations[rcpt.authorization_id].status = AuthStatus.RELEASED

        elif t in (ET.RECOVERY_RESUMED, ET.RECOVERY_FINALIZED):
            pass  # 过程性审计事件，状态字段已由上述终态事件维护

    return s
