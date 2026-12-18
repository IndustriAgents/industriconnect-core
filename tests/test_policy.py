"""Policy documents reject anything that is not documented."""

import pytest

from industriconnect_core import Policy


@pytest.mark.parametrize(
    "value",
    [
        [],
        {"read_only": "true"},
        {"max_in_flight": True},
        {"max_in_flight": 0},
        {"max_request_bytes": 1},
        {"allowed_tools": "write"},
        {"allowed_operations": [""]},
        {"unknown": True},
        {"audit_path": ""},
        {"version": 1},
    ],
)
def test_invalid_policy_fails_closed(value):
    with pytest.raises(ValueError):
        Policy.from_dict(value)


def test_empty_allowlist_is_not_the_same_as_unrestricted():
    assert Policy.from_dict({"allowed_tools": []}).allowed_tools == ()
    assert Policy.from_dict({"allowed_tools": None}).allowed_tools is None
