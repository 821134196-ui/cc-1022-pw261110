from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .hashing import canonical_json


class TargetError(RuntimeError):
    pass


@dataclass
class OpResult:
    op: dict
    applied: bool          # True = 本次真正写入；False = 幂等命中，未重复写
    key: str               # 目标侧幂等键
    before: Any            # 写入前的值
    after: Any             # 写入后的值


class DeploymentTarget:
    """模拟发布系统的配置存储。

    - 内存 KV + 只追加操作日志，重放可重建
    - 每个操作带幂等键：重复执行不会重复写入，并可据此判断实际落地情况
    - 提供 probe 供收尾器判断失联期间到底写没写
    """

    MISSING = object()

    def __init__(self, dirpath: str | Path) -> None:
        self.dir = Path(dirpath)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.kv_path = self.dir / "target_kv.json"
        self.journal_path = self.dir / "target_journal.jsonl"
        self._kv: dict[str, Any] = (
            json.loads(self.kv_path.read_text("utf-8"))
            if self.kv_path.exists()
            else {}
        )
        self._seen_keys: set[str] = set()
        if self.journal_path.exists():
            for line in self.journal_path.read_text("utf-8").splitlines():
                if line.strip():
                    self._seen_keys.add(json.loads(line)["idempotency_key"])

    def _persist_kv(self) -> None:
        self.kv_path.write_text(
            json.dumps(self._kv, ensure_ascii=False, sort_keys=True, indent=2),
            encoding="utf-8",
        )

    def _journal(self, record: dict) -> None:
        with self.journal_path.open("a", encoding="utf-8") as fh:
            fh.write(canonical_json(record) + "\n")

    def probe(self, key: str) -> Any:
        return self._kv.get(key, self.MISSING)

    def snapshot(self) -> dict[str, Any]:
        return dict(sorted(self._kv.items()))

    def manifest_checksum(self) -> str:
        return hashlib.sha256(
            canonical_json(self.snapshot()).encode("utf-8")
        ).hexdigest()

    def _idempotency_key(self, receipt_id: str, index: int, suffix: str) -> str:
        return f"{receipt_id}:{index}:{suffix}"

    def write(
        self,
        receipt_id: str,
        index: int,
        key: str,
        value: Any,
        *,
        suffix: str = "write",
    ) -> OpResult:
        idem = self._idempotency_key(receipt_id, index, suffix)
        before = self._kv.get(key, self.MISSING)
        if idem in self._seen_keys:
            # 幂等命中：确认目标已在期望态，不重复写入
            return OpResult(
                op={"op": "write", "key": key, "value": value},
                applied=False,
                key=idem,
                before=before,
                after=self._kv.get(key, self.MISSING),
            )
        before_json = None if before is self.MISSING else before
        self._kv[key] = value
        self._seen_keys.add(idem)
        self._persist_kv()
        self._journal(
            {
                "idempotency_key": idem,
                "action": "write",
                "key": key,
                "value": value,
                "before": before_json,
            }
        )
        return OpResult(
            op={"op": "write", "key": key, "value": value},
            applied=True,
            key=idem,
            before=before,
            after=value,
        )

    def delete(
        self, receipt_id: str, index: int, key: str, *, suffix: str = "delete"
    ) -> OpResult:
        idem = self._idempotency_key(receipt_id, index, suffix)
        before = self._kv.get(key, self.MISSING)
        if idem in self._seen_keys:
            return OpResult(
                op={"op": "delete", "key": key},
                applied=False,
                key=idem,
                before=before,
                after=self._kv.get(key, self.MISSING),
            )
        existed = key in self._kv
        self._kv.pop(key, None)
        self._seen_keys.add(idem)
        self._persist_kv()
        self._journal(
            {
                "idempotency_key": idem,
                "action": "rollback-delete",
                "key": key,
                "existed": existed,
            }
        )
        return OpResult(
            op={"op": "delete", "key": key},
            applied=True,
            key=idem,
            before=before,
            after=self._kv.get(key, self.MISSING),
        )
