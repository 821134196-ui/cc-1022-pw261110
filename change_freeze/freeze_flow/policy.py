from __future__ import annotations

from dataclasses import dataclass, field

from .model import AuthStatus


class Violation:
    NO_FREEZE = "NO_ACTIVE_FREEZE"                 # 当前不在冻结期
    EPOCH_MISMATCH = "AUTH_FREEZE_EPOCH_MISMATCH"  # 授权属于旧冻结纪元
    CONTENT_MISMATCH = "CONTENT_HASH_MISMATCH"     # 授权绑定的内容版本与本次不同
    WINDOW_NOT_STARTED = "WINDOW_NOT_STARTED"      # 未到授权起始时刻
    WINDOW_EXPIRED = "WINDOW_EXPIRED"              # 超过授权截止时刻
    AUTH_NOT_ISSUED = "AUTH_NOT_ISSUED"            # 授权状态不是可使用的 ISSUED
    REQUEST_UNKNOWN = "REQUEST_UNKNOWN"            # 请求不存在


@dataclass
class StartDecision:
    allowed: bool
    violations: list[str] = field(default_factory=list)


def evaluate_authorization(
    *,
    state,
    request_id: str,
    authorization_id: str,
    content_hash: str,
    at_iso: str,
) -> StartDecision:
    """授权门：纯函数，判断本次启动是否合法。

    授权只对「准备好的那一版内容」和「限定时段」有效，且只在签发它的
    冻结纪元内有效。任何一条不满足都拒绝，并把全部违规原因一并返回，
    用于审计（旧审批不能被拿来启动新版变更）。
    """
    violations: list[str] = []

    request = state.requests.get(request_id)
    if request is None:
        violations.append(Violation.REQUEST_UNKNOWN)

    auth = state.authorizations.get(authorization_id)
    if auth is None:
        violations.append(Violation.AUTH_NOT_ISSUED)
    else:
        if auth.status != AuthStatus.ISSUED:
            violations.append(Violation.AUTH_NOT_ISSUED)
        if not state.frozen:
            violations.append(Violation.NO_FREEZE)
        if auth.freeze_epoch != state.current_epoch:
            violations.append(Violation.EPOCH_MISMATCH)
        if auth.content_hash != content_hash:
            violations.append(Violation.CONTENT_MISMATCH)
        if at_iso < auth.valid_from:
            violations.append(Violation.WINDOW_NOT_STARTED)
        if at_iso > auth.valid_until:
            violations.append(Violation.WINDOW_EXPIRED)

    return StartDecision(allowed=not violations, violations=violations)
