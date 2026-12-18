"""Conformance kit: checks an MCP server's own write path against the policy rules.

Subclass ConformanceTests in the server's pytest suite and set `adapter`:

    class TestConformance(ConformanceTests):
        adapter = MyAdapter()

Every refusal is judged by counting the requests the device received, not by
reading the error message.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from ..guard import Guard, Permit
from ..policy import Policy
from ..types import Effect, OperationClass, PermitError

ToolCall = tuple[str, dict[str, Any]]


@dataclass(frozen=True)
class WriteCase:
    """A valid write for one operation. `aliases` are other tool names or argument
    forms, such as legacy ones, that ask for the same write."""

    operation: str
    call: ToolCall
    aliases: Sequence[ToolCall] = ()


@dataclass(frozen=True)
class BoundaryCase:
    """Writes at and just outside the limits of `rule`, a policy target rule."""

    rule: Mapping[str, Any]
    at_min: ToolCall
    at_max: ToolCall
    below_min: ToolCall
    above_max: ToolCall
    with_unlisted: ToolCall  # One request: an allowed value here plus an unlisted target


class Session(Protocol):
    """A running server and its fake or mock device."""

    def call(self, tool: str, arguments: dict[str, Any]) -> Mapping[str, Any]:
        """Call a tool the way a client does and return the result envelope."""

    def sent(self) -> int:
        """Write requests the device has received so far."""

    def send(self, permit: Permit | None) -> None:
        """Pass any one write to the server's send function with this permit."""

    def close(self) -> None: ...


class Adapter(Protocol):
    def operations(self) -> Mapping[str, OperationClass]:
        """Every operation in the server's own contract, so new ones are covered."""

    def write_cases(self) -> Sequence[WriteCase]: ...

    def boundary_cases(self) -> Sequence[BoundaryCase]: ...

    def start(self, policy: dict[str, Any], *, lose_replies: bool = False) -> Session:
        """Start with writes enabled and this version 2 policy document.

        With lose_replies, the device receives writes but never answers.
        """


def _policy(*rules, audit):
    return {
        "version": 2,
        "read_only": False,
        "audit": {"path": str(audit)},
        "control": {"targets": list(rules)},
    }


def _expect(condition, message):
    # Not assert: these checks must also hold under python -O.
    if not condition:
        raise AssertionError(message)


class ConformanceTests:
    adapter: Adapter

    def _refused(self, session, call, reason=None):
        before = session.sent()
        envelope = session.call(*call)
        _expect(session.sent() == before, f"{call} reached the device")
        meta = envelope.get("meta") or {}
        _expect(
            envelope.get("success") is False and meta.get("outcome") == "not_sent",
            f"{call} was not reported as not_sent: {envelope}",
        )
        if reason is not None:
            _expect(meta.get("reason") == reason, f"{call}: {meta.get('reason')}, not {reason}")
        return meta.get("reason")

    def _written(self, session, call):
        before = session.sent()
        envelope = session.call(*call)
        _expect(envelope.get("success") is True, f"{call} was refused: {envelope}")
        _expect(session.sent() > before, f"{call} claims success but sent nothing")

    def test_every_write_operation_has_a_case(self):
        writes = {
            name
            for name, kind in self.adapter.operations().items()
            if kind in (OperationClass.CONTROL, OperationClass.SYSTEM)
        }
        covered = {case.operation for case in self.adapter.write_cases()}
        _expect(writes, "The contract declares no write operation")
        _expect(covered == writes, f"Write cases do not match: {sorted(covered ^ writes)}")

    def test_unlisted_targets_send_nothing_whatever_the_tool_is_called(self, tmp_path):
        session = self.adapter.start(_policy(audit=tmp_path / "audit.jsonl"))
        try:
            for case in self.adapter.write_cases():
                for call in (case.call, *case.aliases):
                    self._refused(session, call, "target_not_allowed")
        finally:
            session.close()

    def test_limits_include_their_boundary_and_stop_the_whole_request(self, tmp_path):
        cases = self.adapter.boundary_cases()
        _expect(cases, "At least one boundary case is needed")
        for index, case in enumerate(cases):
            session = self.adapter.start(
                _policy(dict(case.rule), audit=tmp_path / f"audit-{index}.jsonl")
            )
            try:
                self._written(session, case.at_min)
                self._written(session, case.at_max)
                self._refused(session, case.below_min, "value_below_min")
                self._refused(session, case.above_max, "value_above_max")
                self._refused(session, case.with_unlisted, "target_not_allowed")
            finally:
                session.close()

    def test_a_failed_audit_write_stops_the_send(self, tmp_path):
        case = self.adapter.boundary_cases()[0]
        session = self.adapter.start(
            _policy(dict(case.rule), audit=tmp_path / "missing" / "audit.jsonl")
        )
        try:
            self._refused(session, case.at_max, "audit_unavailable")
        finally:
            session.close()

    def test_a_lost_reply_is_never_reported_as_not_sent(self, tmp_path):
        case = self.adapter.boundary_cases()[0]
        session = self.adapter.start(
            _policy(dict(case.rule), audit=tmp_path / "audit.jsonl"), lose_replies=True
        )
        try:
            envelope = session.call(*case.at_max)
            _expect(session.sent() == 1, f"Sent {session.sent()} times, not once")
            outcome = (envelope.get("meta") or {}).get("outcome")
            _expect(outcome == "unknown", f"Outcome is {outcome}, not unknown")
        finally:
            session.close()

    def test_nothing_is_sent_without_a_live_unused_permit(self, tmp_path):
        guard = Guard(Policy(audit_path=str(tmp_path / "permits.jsonl")), "conformance")

        def permit():
            call = guard.admit(tool="kit", operation="kit", operation_class=OperationClass.CONTROL)
            return call, guard.authorize(call, [Effect("kit", 0)])

        session = self.adapter.start(_policy(audit=tmp_path / "audit.jsonl"))
        try:
            _, used = permit()
            session.send(used)
            _expect(session.sent() == 1, "A valid permit did not send exactly one request")
            cancelled_call, cancelled = permit()
            guard.finish(cancelled_call, None)
            for name, bad in [("no", None), ("a used", used), ("a cancelled", cancelled)]:
                try:
                    session.send(bad)
                except PermitError:
                    pass
                _expect(session.sent() == 1, f"A request was sent with {name} permit")
        finally:
            session.close()
