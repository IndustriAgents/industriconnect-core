"""Requests are bounded before any schema or device work."""

import pytest

from industriconnect_core import RequestError, validate_request

LIMITS = {"maxNestingDepth": 2, "maxContainerItems": 2, "maxTotalValues": 4}


def test_request_within_limits_is_accepted():
    validate_request({"a": [1, 2]}, 1024, LIMITS)


@pytest.mark.parametrize(
    ("value", "limit"),
    [
        ({"a": [[1]]}, "maxNestingDepth"),
        ({"a": [1, 2, 3]}, "maxContainerItems"),
        ({"a": [1, 2], "b": [3, 4]}, "maxTotalValues"),
        ({"a": "\u0000" * 200}, "max_request_bytes"),
    ],
)
def test_each_limit_is_enforced(value, limit):
    with pytest.raises(RequestError, match=limit) as caught:
        validate_request(value, 1024, LIMITS)
    assert caught.value.code == "resource_limit"


@pytest.mark.parametrize(
    "value",
    [[], {"a": float("nan")}, {"a": float("inf")}, {"a": object()}, {1: "a"}, {"a": "\ud800"}],
)
def test_non_json_arguments_are_refused(value):
    with pytest.raises(RequestError) as caught:
        validate_request(value, 1024, LIMITS)
    assert caught.value.code == "invalid_arguments"
