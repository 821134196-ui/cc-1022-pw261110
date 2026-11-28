from __future__ import annotations

from datetime import datetime, timedelta, timezone


class VirtualClock:
    """确定性虚拟时钟。

    时间只能通过 :meth:`advance` 显式推进，不读取系统墙钟，
    从而保证同一份事件日志在任何机器、任何时刻重放都得到相同结果。
    """

    def __init__(self, start_iso: str) -> None:
        dt = datetime.fromisoformat(start_iso.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        self._now: datetime = dt.astimezone(timezone.utc)

    def now(self) -> datetime:
        return self._now

    def now_iso(self) -> str:
        return self._now.strftime("%Y-%m-%dT%H:%M:%SZ")

    def advance(self, *, minutes: int = 0, seconds: int = 0) -> str:
        self._now += timedelta(minutes=minutes, seconds=seconds)
        return self.now_iso()

    def iso_after(self, minutes: int) -> str:
        return (self._now + timedelta(minutes=minutes)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
