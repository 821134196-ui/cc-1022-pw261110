from __future__ import annotations

from pathlib import Path

from .events import Event


class EventStore:
    """只追加（append-only）事件日志，单行 JSON，落盘并 fsync。"""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, event_type: str, timestamp: str, payload: dict) -> Event:
        seq = self.count() + 1
        event = Event(seq=seq, event_type=event_type, timestamp=timestamp, payload=payload)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(event.to_line() + "\n")
            fh.flush()
            import os

            os.fsync(fh.fileno())
        return event

    def read_all(self) -> list[Event]:
        if not self.path.exists():
            return []
        with self.path.open("r", encoding="utf-8") as fh:
            return [Event.from_line(line) for line in fh if line.strip()]

    def count(self) -> int:
        return len(self.read_all())
