"""授权策略纯函数测试：覆盖授权门的全部拒绝分支与正常路径。"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from freeze_flow.clock import VirtualClock  # noqa: E402
from freeze_flow.engine import ChangeFreezeEngine  # noqa: E402
from freeze_flow.hashing import content_hash  # noqa: E402
from freeze_flow.policy import Violation, evaluate_authorization  # noqa: E402

OPS = [{"op": "write", "key": "k1", "value": "v1"}]
OPS_OTHER = [{"op": "write", "key": "k1", "value": "v2"}]


def fresh_engine() -> ChangeFreezeEngine:
    tmp = tempfile.mkdtemp(prefix="policy-test-")
    return ChangeFreezeEngine(tmp, VirtualClock("2026-11-28T00:00:00Z"))


def _authorized(eng: ChangeFreezeEngine, minutes: int = 30):
    eng.open_freeze(cause="test-incident")
    req = eng.request_change(sub_incident="sub-1", operations=OPS)
    auth = eng.authorize(request_id=req["request_id"], valid_minutes=minutes)
    return req, auth


def test_happy_path() -> None:
    eng = fresh_engine()
    req, auth = _authorized(eng)
    decision = evaluate_authorization(
        state=eng.state(),
        request_id=req["request_id"],
        authorization_id=auth["authorization_id"],
        content_hash=content_hash(OPS),
        at_iso=eng.clock.now_iso(),
    )
    assert decision.allowed, decision.violations


def test_content_mismatch() -> None:
    eng = fresh_engine()
    req, auth = _authorized(eng)
    decision = evaluate_authorization(
        state=eng.state(),
        request_id=req["request_id"],
        authorization_id=auth["authorization_id"],
        content_hash=content_hash(OPS_OTHER),  # 不是授权时准备的那版内容
        at_iso=eng.clock.now_iso(),
    )
    assert not decision.allowed
    assert Violation.CONTENT_MISMATCH in decision.violations


def test_epoch_mismatch() -> None:
    eng = fresh_engine()
    req, auth = _authorized(eng)
    eng.close_freeze(epoch=1)
    eng.open_freeze(cause="second-incident")  # epoch 2
    decision = evaluate_authorization(
        state=eng.state(),
        request_id=req["request_id"],
        authorization_id=auth["authorization_id"],
        content_hash=content_hash(OPS),
        at_iso=eng.clock.now_iso(),
    )
    assert not decision.allowed
    assert Violation.EPOCH_MISMATCH in decision.violations
    assert Violation.NO_FREEZE not in decision.violations  # 仍在冻结，只是纪元不同


def test_no_freeze() -> None:
    eng = fresh_engine()
    req, auth = _authorized(eng)
    eng.close_freeze(epoch=1)
    decision = evaluate_authorization(
        state=eng.state(),
        request_id=req["request_id"],
        authorization_id=auth["authorization_id"],
        content_hash=content_hash(OPS),
        at_iso=eng.clock.now_iso(),
    )
    assert not decision.allowed
    assert Violation.NO_FREEZE in decision.violations


def test_window_expired_and_not_started() -> None:
    eng = fresh_engine()
    req, auth = _authorized(eng, minutes=5)
    late = eng.clock.iso_after(6)
    decision = evaluate_authorization(
        state=eng.state(),
        request_id=req["request_id"],
        authorization_id=auth["authorization_id"],
        content_hash=content_hash(OPS),
        at_iso=late,
    )
    assert Violation.WINDOW_EXPIRED in decision.violations

    early = "2026-11-27T23:59:00Z"
    decision = evaluate_authorization(
        state=eng.state(),
        request_id=req["request_id"],
        authorization_id=auth["authorization_id"],
        content_hash=content_hash(OPS),
        at_iso=early,
    )
    assert Violation.WINDOW_NOT_STARTED in decision.violations


def test_consumed_auth_rejected() -> None:
    eng = fresh_engine()
    req, auth = _authorized(eng)
    eng.try_start_change(
        request_id=req["request_id"],
        authorization_id=auth["authorization_id"],
        candidate=OPS,
    )
    decision = evaluate_authorization(
        state=eng.state(),
        request_id=req["request_id"],
        authorization_id=auth["authorization_id"],
        content_hash=content_hash(OPS),
        at_iso=eng.clock.now_iso(),
    )
    assert Violation.AUTH_NOT_ISSUED in decision.violations


def test_unknown_request_and_auth() -> None:
    eng = fresh_engine()
    eng.open_freeze(cause="test")
    decision = evaluate_authorization(
        state=eng.state(),
        request_id="REQ-999",
        authorization_id="AUTH-999",
        content_hash=content_hash(OPS),
        at_iso=eng.clock.now_iso(),
    )
    assert Violation.REQUEST_UNKNOWN in decision.violations
    assert Violation.AUTH_NOT_ISSUED in decision.violations


def main() -> int:
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for test in tests:
        test()
        print(f"  [PASS] {test.__name__}")
    print(f"\n{len(tests)} 个策略测试全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
