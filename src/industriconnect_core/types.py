"""Vocabulary shared by the guard and the protocol servers."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
from enum import Enum


class OperationClass(str, Enum):
    OBSERVE = "observe"  # No effect on equipment or shared state
    SESSION = "session"  # Consumes events, changes subscriptions, scans a bus
    CONTROL = "control"  # Changes a process value
    SYSTEM = "system"  # CPU state, clock, device name or address


class _Unknown(Enum):
    UNKNOWN = "unknown"

    def __repr__(self):
        return "UNKNOWN"


UNKNOWN = _Unknown.UNKNOWN
"""The value an operation will leave behind cannot be determined."""


@dataclass(frozen=True)
class Effect:
    """One value a request will leave in the equipment.

    `value` is what will be sent, decoded back from its encoded form and in
    engineering units. Floats are refused: they would fail exact comparison with
    a decimal limit, so the protocol must say which decimal it means.
    """

    target: str
    value: bool | int | Decimal | str | _Unknown = field(repr=False)
    label: str | None = None

    def __post_init__(self):
        if not isinstance(self.target, str) or not self.target:
            raise TypeError("Effect target must be a nonempty string")
        if not isinstance(self.value, (bool, int, Decimal, str, _Unknown)):
            raise TypeError(f"Effect value cannot be {type(self.value).__name__}")


class Refusal(ValueError):
    """Policy refused a call. Nothing was sent for the refused request."""

    def __init__(self, reason: str, message: str, target: str | None = None):
        super().__init__(message)
        self.reason = reason
        self.target = target

    def meta(self) -> dict:
        meta = {"code": "policy_denied", "reason": self.reason}
        if self.target is not None:
            meta["target"] = self.target
        return {**meta, "outcome": "not_sent", "request_sent": False}

    def envelope(self, meta: dict | None = None) -> dict:
        return {
            "success": False,
            "data": None,
            "error": str(self),
            "meta": {**(meta or {}), **self.meta()},
        }


class PermitError(RuntimeError):
    """A request tried to reach equipment without a valid permit: a server bug,
    or work still running after its call ended."""
