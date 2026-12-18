"""Limits on one target, and their evaluation against a value about to be sent."""

from __future__ import annotations

import struct
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from decimal import Decimal
from typing import Any, Protocol

from .types import UNKNOWN, Effect, Refusal

_FIELDS = {"target", "min", "max", "enum", "any_value"}


def _number(value, where):
    if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
        raise ValueError(f"{where} must be a number")
    # str() keeps the decimal a caller wrote; Decimal(0.1) would not.
    number = Decimal(str(value)) if isinstance(value, float) else Decimal(value)
    if not number.is_finite():
        raise ValueError(f"{where} must be finite")
    return number


def _choice(value, where):
    return value if isinstance(value, (bool, str)) else _number(value, where)


def _same(a, b):
    # True == 1 in Python, but they are different values on a device.
    return isinstance(a, bool) == isinstance(b, bool) and a == b


@dataclass(frozen=True)
class TargetRule:
    """`target` is opaque here; each protocol parses its own form."""

    where: str
    target: Mapping[str, Any]
    min: Decimal | None = None
    max: Decimal | None = None
    enum: tuple[bool | Decimal | str, ...] | None = None
    any_value: bool = False

    @classmethod
    def from_dict(cls, value, where) -> TargetRule:
        if not isinstance(value, dict) or set(value) - _FIELDS:
            raise ValueError(f"{where} must be an object containing only documented fields")
        target = value.get("target")
        if not isinstance(target, dict) or not target:
            raise ValueError(f"{where}.target must be a nonempty object")
        any_value = value.get("any_value", False)
        if type(any_value) is not bool:
            raise ValueError(f"{where}.any_value must be a boolean")
        bounds = {
            name: _number(value[name], f"{where}.{name}")
            for name in ("min", "max")
            if name in value
        }
        choices = None
        if "enum" in value:
            if not isinstance(value["enum"], list) or not value["enum"]:
                raise ValueError(f"{where}.enum must be a nonempty array")
            choices = tuple(_choice(item, f"{where}.enum") for item in value["enum"])
        limited = bool(bounds) or choices is not None
        if any_value and limited:
            raise ValueError(f"{where} cannot combine any_value with a limit")
        if not any_value and not limited:
            raise ValueError(f"{where} needs min, max, enum or any_value: true")
        if len(bounds) == 2 and bounds["min"] > bounds["max"]:
            raise ValueError(f"{where}.min is above max")
        return cls(where, target, enum=choices, any_value=any_value, **bounds)

    def through(self, convert: Callable[[Decimal], Decimal]) -> TargetRule:
        """This rule with its numbers as the target's own type stores them.

        Without it a limit of 0.1 would refuse a float32 holding 0.1, which is
        really 0.100000001490116...
        """

        def stored(number):
            if not isinstance(number, Decimal):
                return number
            try:
                result = convert(number)
            except (ArithmeticError, ValueError) as exc:
                raise ValueError(f"{self.where}: {number} does not fit the target's type") from exc
            if not result.is_finite():
                raise ValueError(f"{self.where}: {number} does not fit the target's type")
            return result

        return replace(
            self,
            min=stored(self.min),
            max=stored(self.max),
            enum=None if self.enum is None else tuple(map(stored, self.enum)),
        )

    def check(self, effect: Effect) -> None:
        """Raise Refusal unless the value is within every limit."""
        if self.any_value:
            return
        name = effect.label or effect.target

        def refuse(reason, message):
            raise Refusal(reason, f"Write refused: {name} {message}", effect.target)

        value = effect.value
        if value is UNKNOWN:
            refuse("value_unverifiable", "has limits, but the resulting value is not known")
        numeric = not isinstance(value, (bool, str))
        if numeric:
            value = Decimal(value)
            if not value.is_finite():
                refuse("value_unverifiable", "must be a finite number")
        if self.min is not None or self.max is not None:
            if not numeric:
                refuse("value_unverifiable", "must be a number")
            if self.min is not None and value < self.min:
                refuse("value_below_min", f"must be at least {self.min}")
            if self.max is not None and value > self.max:
                refuse("value_above_max", f"must be at most {self.max}")
        if self.enum is not None and not any(_same(value, item) for item in self.enum):
            refuse("value_not_in_enum", "must be one of the configured values")


def float32(number: Decimal) -> Decimal:
    """The value an IEEE 754 single actually holds, for TargetRule.through."""
    return Decimal(struct.unpack(">f", struct.pack(">f", float(number)))[0])


def float64(number: Decimal) -> Decimal:
    return Decimal(float(number))


class CompiledRules(Protocol):
    def rule_for(self, target: str) -> TargetRule | None: ...


class TargetResolver(Protocol):
    """Implemented by each MCP: turns its own target notation into canonical keys.

    Raise ValueError, naming `rule.where`, for a target that does not exist or
    that overlaps another rule on the equipment.
    """

    def compile(self, targets: Sequence[TargetRule]) -> CompiledRules: ...


class ExactTargets:
    """Compiled rules for protocols where each rule covers exact keys."""

    def __init__(self, pairs: Iterable[tuple[str, TargetRule]]):
        self._rules: dict[str, TargetRule] = {}
        for key, rule in pairs:
            if key in self._rules:
                raise ValueError(f"{rule.where} overlaps {self._rules[key].where} at {key}")
            self._rules[key] = rule

    def rule_for(self, target: str) -> TargetRule | None:
        return self._rules.get(target)
