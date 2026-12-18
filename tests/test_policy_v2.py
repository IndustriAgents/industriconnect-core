"""Version 2 is strict: a mistake stops startup instead of widening access."""

from decimal import Decimal

import pytest

from industriconnect_core import Policy, load_policy

TARGET = {"name": "x"}


def document(**rule):
    return {"version": 2, "control": {"targets": [{"target": TARGET, **rule}]}}


def test_control_must_be_switched_on():
    policy = Policy.from_dict({"version": 2})
    assert policy.read_only is True
    assert policy.targets == ()
    assert Policy.from_dict({}).read_only is False
    assert Policy.from_dict({}).targets is None


@pytest.mark.parametrize(
    "value",
    [
        {"version": 1},
        {"version": 3},
        {"version": "2"},
        {"version": 2.0},
        {"version": True},
        {"version": None},
        {"version": 2, "audit_path": "a"},
        {"version": 2, "unknown": 1},
        {"version": 2, "audit": None},
        {"version": 2, "audit": {"path": ""}},
        {"version": 2, "audit": {"include_values": 1}},
        {"version": 2, "audit": {"paht": "a"}},
        {"version": 2, "control": {}},
        {"version": 2, "control": {"targets": None}},
        {"version": 2, "control": {"targets": [], "extra": 1}},
        {"version": 2, "control": {"targets": ["x"]}},
        {"version": 2, "control": {"targets": [{"min": 0}]}},
        {"version": 2, "control": {"targets": [{"target": {}, "min": 0}]}},
        {"control": {"targets": []}},
        {"audit": {"path": "a"}},
        document(),
        document(any_value=False),
        document(any_value=1),
        document(any_value=True, min=0),
        document(any_value=True, enum=[1]),
        document(min=2, max=1),
        document(min="0"),
        document(max=True),
        document(min=None),
        document(max=float("nan")),
        document(max=float("inf")),
        document(enum=[]),
        document(enum=1),
        document(enum=[None]),
        document(maximum=1),
    ],
)
def test_invalid_document_is_refused(value):
    with pytest.raises(ValueError):
        Policy.from_dict(value)


def test_error_names_the_rule():
    value = document(min=0)
    value["control"]["targets"].append({"target": TARGET})
    with pytest.raises(ValueError, match=r"control\.targets\[1\] needs"):
        Policy.from_dict(value)


def test_file_numbers_keep_their_written_value(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(
        '{"version":2,"control":{"targets":[{"target":{"a":1},"min":0.1,"max":9007199254740993}]}}'
    )
    (rule,) = load_policy(path).targets
    assert (rule.min, rule.max) == (Decimal("0.1"), Decimal(9007199254740993))


@pytest.mark.parametrize("number", ["NaN", "Infinity", "-Infinity"])
def test_file_refuses_non_finite_numbers(tmp_path, number):
    path = tmp_path / "policy.json"
    path.write_text(
        f'{{"version":2,"control":{{"targets":[{{"target":{{"a":1}},"max":{number}}}]}}}}'
    )
    with pytest.raises(ValueError, match="not a number"):
        load_policy(path)
