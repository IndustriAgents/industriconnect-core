"""Admission, authorization and audit ordering; no device retry decisions."""

from __future__ import annotations

import logging
import os
import threading
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from decimal import Decimal

from .audit import Audit
from .policy import Policy
from .policy_file import load_policy
from .rules import CompiledRules, TargetResolver
from .types import UNKNOWN, Effect, OperationClass, PermitError, Refusal

log = logging.getLogger(__name__)

_WRITES = (OperationClass.CONTROL, OperationClass.SYSTEM)


@dataclass(eq=False)
class Call:
    """One admitted tool call. Only the guard changes it."""

    tool: str
    operation: str
    operation_class: OperationClass
    reserved: bool
    call_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    started: float = field(default_factory=time.monotonic)
    open: bool = True
    authorized: bool = False
    sent: bool = False


class Permit:
    """Allows one request to be sent, once, while its call is running."""

    def __init__(self, guard: Guard, call: Call, effects: tuple[Effect, ...]):
        self._guard = guard
        self._call = call
        self._used = False
        self.effects = effects

    def use(self) -> None:
        """Call immediately before sending. Raises PermitError if not allowed."""
        with self._guard._lock:
            if self._used:
                raise PermitError("This permit was already used")
            if not self._call.open:
                raise PermitError("The call this permit belongs to has ended")
            self._used = True
            self._call.sent = True


class Guard:
    """One per server instance. `resolver` is required once a policy lists targets."""

    def __init__(
        self,
        policy: Policy,
        protocol: str,
        *,
        resolver: TargetResolver | None = None,
        endpoint: str | None = None,
        operator_label: str | None = None,
    ):
        self.policy = policy
        self.active = 0
        self.reserved = 0
        self.controls = 0
        self._lock = threading.Lock()
        self.rules: CompiledRules | None = None
        if policy.targets:
            if resolver is None:
                raise ValueError(f"{protocol} cannot apply control.targets")
            self.rules = resolver.compile(policy.targets)
        self.audit = Audit(
            policy.audit_path,
            protocol=protocol,
            endpoint=endpoint,
            operator_label=operator_label,
            policy_sha256=policy.sha256,
        )

    @classmethod
    def from_environment(cls, protocol, *, environment=None, **options) -> Guard:
        environment = os.environ if environment is None else environment
        filename = environment.get(protocol.upper() + "_POLICY_FILE")
        return cls(load_policy(filename) if filename else Policy(), protocol, **options)

    def startup_warnings(self) -> list[str]:
        """What to tell the operator when the server starts with writes enabled."""
        if self.policy.read_only:
            return []
        warnings = []
        if self.policy.targets is None:
            warnings.append(
                "Writes are enabled without target limits. A later release will refuse "
                "writes unless a version 2 policy lists what may be written."
            )
        if self.policy.audit_path is None:
            warnings.append("Writes are enabled without an audit file; records go to stderr.")
        return warnings

    def admit(
        self, *, tool: str, operation: str, operation_class: OperationClass, local: bool = False
    ) -> Call:
        """Decide whether a call may start. Raises Refusal."""
        policy = self.policy
        call = Call(tool, operation, operation_class, False)
        if policy.allowed_tools is not None and tool not in policy.allowed_tools:
            self._deny(call, Refusal("tool_not_allowed", "Tool denied by configured policy"))
        if policy.allowed_operations is not None and operation not in policy.allowed_operations:
            self._deny(
                call, Refusal("operation_not_allowed", "Operation denied by configured policy")
            )
        if not isinstance(operation_class, OperationClass):
            self._deny(call, Refusal("operation_not_allowed", "Operation has no declared class"))
        observe = operation_class is OperationClass.OBSERVE
        if policy.read_only and not observe:
            self._deny(call, Refusal("read_only", "Operation denied by read-only policy"))
        with self._lock:
            call.reserved = self.active >= policy.max_in_flight
            busy = call.reserved and (not local or not observe or bool(self.reserved))
            if not busy:
                self._count(call, 1)
        if busy:
            self._deny(call, Refusal("busy", "Server is busy; maximum in-flight requests reached"))
        if operation_class is OperationClass.SESSION:
            # It changes shared state but has no target to authorize later.
            try:
                self._authorized(call, None)
            except Refusal:
                self.finish(call, None)
                raise
        return call

    def authorize(self, call: Call, effects: Sequence[Effect]) -> Permit:
        """Allow one request with these effects, or raise Refusal and send nothing.

        Call it after the arguments are parsed and encoded, so that the values
        checked are the values that will be sent.
        """
        effects = tuple(effects)
        if not effects:
            raise ValueError("A write must state its effects")
        if call.operation_class not in _WRITES:
            raise PermitError(f"{call.operation} is declared {call.operation_class.value}")
        if not call.open:
            raise PermitError("The call has ended")
        if self.policy.targets is not None:
            for effect in effects:
                rule = self.rules.rule_for(effect.target) if self.rules else None
                try:
                    if rule is None:
                        name = effect.label or effect.target
                        raise Refusal(
                            "target_not_allowed",
                            f"Write refused: {name} is not listed in the policy",
                            effect.target,
                        )
                    rule.check(effect)
                except Refusal as refusal:
                    self._deny(call, refusal, effects)
        self._authorized(call, effects)
        return Permit(self, call, effects)

    def finish(self, call: Call, envelope: dict | None) -> None:
        """End a call, whatever happened to it. Its permits stop working here."""
        with self._lock:
            if not call.open:
                return
            call.open = False
            self._count(call, -1)
        if not call.authorized:
            return
        result = envelope or {}
        meta = result.get("meta") or {}
        outcome, request_sent = meta.get("outcome"), meta.get("request_sent")
        if envelope is None:
            # Cancelled or crashed. An unused permit proves nothing was sent.
            unsent = call.operation_class in _WRITES and not call.sent
            outcome, request_sent = ("not_sent", False) if unsent else ("unknown", None)
        try:
            self.audit.record(
                "result",
                **self._identity(call),
                success=result.get("success"),
                outcome=outcome,
                request_sent=request_sent,
                elapsed_ms=round((time.monotonic() - call.started) * 1000, 3),
            )
        except OSError:
            log.exception("Audit result could not be persisted for call %s", call.call_id)
            if envelope is not None:
                envelope["meta"] = {**meta, "audit_error": True}

    def _count(self, call, step):
        if call.reserved:
            self.reserved += step
        else:
            self.active += step
        self.controls += step * (call.operation_class is not OperationClass.OBSERVE)

    def _authorized(self, call, effects):
        try:
            self.audit.record("authorized", **self._identity(call), **self._targets(effects))
        except OSError as exc:
            log.exception("Audit is unavailable; call %s was refused", call.call_id)
            raise Refusal(
                "audit_unavailable", "Refused: the audit record could not be written"
            ) from exc
        call.authorized = True

    def _deny(self, call, refusal, effects=None):
        try:
            self.audit.record(
                "denied",
                **self._identity(call),
                **self._targets(effects),
                reason=refusal.reason,
            )
        except OSError:
            log.exception("Audit refusal could not be persisted for call %s", call.call_id)
        raise refusal

    @staticmethod
    def _identity(call):
        return {"call_id": call.call_id, "tool": call.tool, "operation": call.operation}

    def _targets(self, effects):
        if effects is None:
            return {"targets": None}
        fields = {"targets": [effect.target for effect in effects]}
        if self.policy.audit_values:
            fields["values"] = [_json_value(effect.value) for effect in effects]
        return fields


def _json_value(value):
    if value is UNKNOWN:
        return None
    return str(value) if isinstance(value, Decimal) else value
