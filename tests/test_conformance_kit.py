"""The kit passes a correct server and fails broken ones.

The fake server addresses text paths such as "line1/mixer.speed", has text and
boolean values and a SYSTEM operation, so nothing here is register-shaped.
"""

import pytest

from industriconnect_core import (
    Effect,
    ExactTargets,
    Guard,
    OperationClass,
    PermitError,
    Policy,
    Refusal,
)
from industriconnect_core.testing import BoundaryCase, ConformanceTests, WriteCase


class Paths:
    def compile(self, targets):
        return ExactTargets((rule.target["path"].lower(), rule) for rule in targets)


TOOLS = {
    "set_point": ("set", OperationClass.CONTROL),
    "legacy_set": ("set", OperationClass.CONTROL),
    "set_mode": ("mode", OperationClass.SYSTEM),
    "read": ("read", OperationClass.OBSERVE),
}


class FakeSession:
    def __init__(self, policy, lose_replies, defects):
        self.guard = Guard(Policy.from_dict(policy), "fake", resolver=Paths())
        self.lose_replies = lose_replies
        self.defects = defects
        self.device = []

    def send(self, permit, writes=()):
        if permit is None and "no_permit" not in self.defects:
            raise PermitError("A write needs a permit")
        if permit is not None and "reuse" not in self.defects:
            permit.use()
        self.device.append(dict(writes))

    def call(self, tool, arguments):
        operation, kind = TOOLS[tool]
        call = self.guard.admit(tool=tool, operation=operation, operation_class=kind)
        envelope = None
        try:
            envelope = self._write(call, tool, arguments)
        except Refusal as refusal:
            envelope = refusal.envelope()
        finally:
            self.guard.finish(call, envelope)
        return envelope

    def _write(self, call, tool, arguments):
        if tool == "set_mode":
            writes = {"cpu/mode": arguments["mode"]}
        else:
            writes = {key.lower(): int(value) for key, value in arguments.items()}
        effects = [Effect(key, value) for key, value in writes.items()]
        if "first_only" in self.defects:
            effects = effects[:1]
        if tool == "legacy_set" and "legacy_bypass" in self.defects:
            self.device.append(writes)
        else:
            self.send(self.guard.authorize(call, effects), writes)
        meta = {"outcome": "written", "request_sent": True}
        if self.lose_replies:
            meta = {"outcome": "unknown", "request_sent": True}
            if "guesses" in self.defects:
                meta = {"outcome": "not_sent", "request_sent": False}
        return {"success": not self.lose_replies, "data": None, "meta": meta}

    def sent(self):
        return len(self.device)

    def close(self):
        pass


SPEED = "line1/mixer.speed"


class FakeAdapter:
    def __init__(self, *defects):
        self.defects = defects

    def operations(self):
        found = {operation: kind for operation, kind in TOOLS.values()}
        if "new_operation" in self.defects:
            found["purge"] = OperationClass.CONTROL
        return found

    def write_cases(self):
        return [
            WriteCase("set", ("set_point", {SPEED: 5}), [("legacy_set", {SPEED.upper(): "5"})]),
            WriteCase("mode", ("set_mode", {"mode": "RUN"})),
        ]

    def boundary_cases(self):
        return [
            BoundaryCase(
                rule={"target": {"path": SPEED}, "min": 0, "max": 60},
                at_min=("set_point", {SPEED: 0}),
                at_max=("legacy_set", {SPEED: "60"}),
                below_min=("set_point", {SPEED: -1}),
                above_max=("legacy_set", {SPEED: "61"}),
                with_unlisted=("set_point", {SPEED: 5, "line1/pump.on": 1}),
            )
        ]

    def start(self, policy, *, lose_replies=False):
        return FakeSession(policy, lose_replies, self.defects)


class TestCorrectServer(ConformanceTests):
    adapter = FakeAdapter()


def run(check, tmp_path, *defects):
    kit = ConformanceTests()
    kit.adapter = FakeAdapter(*defects)
    method = getattr(kit, check)
    method(tmp_path) if "tmp_path" in method.__code__.co_varnames else method()


@pytest.mark.parametrize(
    ("defect", "check"),
    [
        ("new_operation", "test_every_write_operation_has_a_case"),
        ("legacy_bypass", "test_unlisted_targets_send_nothing_whatever_the_tool_is_called"),
        ("first_only", "test_limits_include_their_boundary_and_stop_the_whole_request"),
        ("guesses", "test_a_lost_reply_is_never_reported_as_not_sent"),
        ("no_permit", "test_nothing_is_sent_without_a_live_unused_permit"),
        ("reuse", "test_nothing_is_sent_without_a_live_unused_permit"),
    ],
)
def test_kit_catches(tmp_path, defect, check):
    run(check, tmp_path)
    (tmp_path / "broken").mkdir()
    with pytest.raises(AssertionError):
        run(check, tmp_path / "broken", defect)
