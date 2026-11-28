"""可重放的变更冻结流程（事件溯源 + 虚拟时钟 + 确定性授权策略）。"""

from .clock import VirtualClock
from .engine import ChangeFreezeEngine
from .events import Event
from .hashing import content_hash
from .model import State, fold
from .policy import evaluate_authorization
from .store import EventStore
from .target import DeploymentTarget

__all__ = [
    "VirtualClock",
    "ChangeFreezeEngine",
    "Event",
    "content_hash",
    "State",
    "fold",
    "evaluate_authorization",
    "EventStore",
    "DeploymentTarget",
]
