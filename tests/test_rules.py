"""Value limits compare exactly, and refuse what they cannot verify."""

from decimal import Decimal

import pytest

from industriconnect_core import UNKNOWN, Effect, Refusal, TargetRule, float32, float64


def rule(**limits):
    return TargetRule.from_dict({"target": {"name": "x"}, **limits}, "control.targets[0]")


def reason(subject, value):
    try:
        subject.check(Effect("x", value))
    except Refusal as refusal:
        return refusal.reason
    return None


@pytest.mark.parametrize(
    ("limits", "value", "expected"),
    [
        ({"min": 0, "max": 100}, 0, None),
        ({"min": 0, "max": 100}, 100, None),
        ({"min": 0, "max": 100}, -1, "value_below_min"),
        ({"min": 0, "max": 100}, Decimal("100.01"), "value_above_max"),
        ({"min": 5}, 10**30, None),
        ({"max": 0.3}, Decimal(3) * Decimal("0.1"), None),
        ({"max": 2**53}, 2**53 + 1, "value_above_max"),
        ({"min": 0}, True, "value_unverifiable"),
        ({"min": 0}, "5", "value_unverifiable"),
        ({"min": 0}, UNKNOWN, "value_unverifiable"),
        ({"min": 0}, Decimal("NaN"), "value_unverifiable"),
        ({"min": 0}, Decimal("sNaN"), "value_unverifiable"),
        ({"min": 0}, Decimal("Infinity"), "value_unverifiable"),
        ({"enum": [0, 1]}, 1, None),
        ({"enum": [0, 1]}, Decimal("1.0"), None),
        ({"enum": [0, 1]}, True, "value_not_in_enum"),
        ({"enum": [True]}, 1, "value_not_in_enum"),
        ({"enum": [True]}, True, None),
        ({"enum": ["RUN"]}, "RUN", None),
        ({"enum": ["RUN"]}, "run", "value_not_in_enum"),
        ({"enum": ["1"]}, 1, "value_not_in_enum"),
        ({"enum": [0, 1]}, UNKNOWN, "value_unverifiable"),
        ({"enum": [0, 50], "max": 10}, 50, "value_above_max"),
        ({"any_value": True}, UNKNOWN, None),
        ({"any_value": True}, Decimal("NaN"), None),
    ],
)
def test_value_check(limits, value, expected):
    assert reason(rule(**limits), value) == expected


def test_limits_take_the_precision_of_the_target():
    sent = float32(Decimal("0.1"))
    assert reason(rule(max=0.1), sent) == "value_above_max"
    assert reason(rule(max=0.1).through(float32), sent) is None
    assert reason(rule(enum=[0.1]).through(float32), sent) is None
    assert reason(rule(max=0.1).through(float64), float64(Decimal("0.1"))) is None
    assert rule(enum=[True, "a"]).through(float32).enum == (True, "a")


@pytest.mark.parametrize("value", [1e39, Decimal("1e400")])
def test_a_limit_the_target_cannot_hold_is_a_configuration_error(value):
    with pytest.raises(ValueError, match="does not fit"):
        rule(max=value).through(float32)


@pytest.mark.parametrize("value", [0.5, None, [1], b"1"])
def test_effects_refuse_values_that_cannot_be_compared_exactly(value):
    with pytest.raises(TypeError):
        Effect("x", value)


def test_effect_values_stay_out_of_logs():
    assert "1234" not in repr(Effect("x", 1234))
