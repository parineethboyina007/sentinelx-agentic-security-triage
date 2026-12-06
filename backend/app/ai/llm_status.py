"""Process-wide, secret-free record of whether Claude calls actually succeeded."""
from __future__ import annotations

import threading
from datetime import datetime, timezone

_lock = threading.Lock()
_state: dict = {"last_ok_at": None, "last_error_at": None, "last_error_type": None, "ok_calls": 0, "failed_calls": 0}


def record_ok() -> None:
    with _lock:
        _state.update(last_ok_at=datetime.now(timezone.utc), ok_calls=_state["ok_calls"] + 1)


def record_error(error_type: str) -> None:
    with _lock:
        _state.update(last_error_at=datetime.now(timezone.utc), last_error_type=error_type, failed_calls=_state["failed_calls"] + 1)


def snapshot() -> dict:
    with _lock:
        return dict(_state)


def reset() -> None:  # tests
    with _lock:
        _state.update(last_ok_at=None, last_error_at=None, last_error_type=None, ok_calls=0, failed_calls=0)
