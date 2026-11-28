from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_json(obj: Any) -> str:
    """规范化 JSON：键排序、无空白、非 ASCII 不转义，保证哈希稳定。"""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def content_hash(obj: Any) -> str:
    """对任意 JSON 原生结构计算内容哈希（SHA-256，十六进制）。"""
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()
