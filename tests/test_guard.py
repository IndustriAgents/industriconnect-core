"""Admission, authorization, permits and audit ordering, independent of any protocol."""

import json
import logging

import pytest

from industriconnect_core import (
    UNKNOWN,
    Effect,
    ExactTargets,
    Guard,
    OperationClass,
    PermitError,
    Policy,
    Refusal,
)

OBSERVE, SESSION = OperationClass.OBSERVE, OperationClass.SESSION
CONTROL, SYSTEM = OperationClass.CONTROL, OperationClass.SYSTEM


class Names:
    def compile(self, targets):
        return ExactTargets((rule.target["name"], rule) for rule in targets)


def policy(*rules, path=None, values=False, **fields):
    return Policy.from_dict(
        {
            "version": 2,
            "read_only": False,
            "audit": {"path": path and str(path), "include_values": values},
            "control": {"targets": list(rules)},
            **fields,
        },
        sha256="abc",
    )


def guard(*rules, **options):
    return Guard(policy(*rules, **options), "demo", resolver=Names(), endpoint="plc:1")


def admit(subject, kind=CONTROL, name="write", local=False):
    return subject.admit(tool=name, operation=name, operation_class=kind, local=local)


def lines(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


VALVE = {"target": {"name": "valve"}, "min": 0, "max": 100}


def refused(reason, action, *args, **kwargs):
    with pytest.raises(Refusal) as caught:
        action(*args, **kwargs)
    assert caught.value.reason == reason
    assert caught.value.meta()["outcome"] == "not_sent"
    return caught.value


def test_instances_do_not_share_admission_or_policy():
    a = Guard(Policy(max_in_flight=1, read_only=True), "demo")
    b = Guard(Policy(max_in_flight=1), "demo")
    first = admit(a, OBSERVE)
    refused("busy", admit, a, OBSERVE)
    status = admit(a, OBSERVE, local=True)
    refused("busy", admit, a, OBSERVE, local=True)
    control = admit(b)
    refused("busy", admit, b)
    refused("busy", admit, b, local=True)
    assert b.controls == 1
    for subject, call in [(a, first), (a, status), (b, control), (b, control)]:
        subject.finish(call, None)
    assert (a.active, a.reserved, a.controls, b.active, b.controls) == (0, 0, 0, 0, 0)


@pytest.mark.parametrize(
    ("fields", "kind", "reason"),
    [
        ({"read_only": True}, CONTROL, "read_only"),
        ({"read_only": True}, SYSTEM, "read_only"),
        ({"read_only": True}, SESSION, "read_only"),
        ({"allowed_tools": []}, OBSERVE, "tool_not_allowed"),
        ({"allowed_operations": ["other"]}, OBSERVE, "operation_not_allowed"),
        ({}, None, "operation_not_allowed"),
        ({}, "control", "operation_not_allowed"),
    ],
)
def test_admission_refusals_are_audited_and_take_no_capacity(tmp_path, fields, kind, reason):
    path = tmp_path / "audit.jsonl"
    subject = guard(path=path, **fields)
    refused(reason, admit, subject, kind)
    (entry,) = lines(path)
    assert (entry["phase"], entry["reason"], entry["targets"]) == ("denied", reason, None)
    assert subject.active == subject.controls == 0


def test_write_is_recorded_before_the_permit_exists(tmp_path):
    path = tmp_path / "audit.jsonl"
    subject = guard(VALVE, path=path)
    call = admit(subject)
    assert not path.exists()
    permit = subject.authorize(call, [Effect("valve", 60)])
    (entry,) = lines(path)
    assert entry.pop("timestamp")
    assert entry == {
        "schema_version": 2,
        "phase": "authorized",
        "protocol": "demo",
        "endpoint": "plc:1",
        "operator_label": None,
        "policy_sha256": "abc",
        "call_id": call.call_id,
        "tool": "write",
        "operation": "write",
        "targets": ["valve"],
    }
    permit.use()
    meta = {"outcome": "written", "request_sent": True}
    subject.finish(call, {"success": True, "data": "secret", "meta": meta})
    result = lines(path)[1]
    assert result["phase"] == "result"
    assert {key: result[key] for key in meta} == meta
    assert "secret" not in path.read_text()


def test_values_are_recorded_only_when_asked(tmp_path):
    path = tmp_path / "audit.jsonl"
    anything = {"target": {"name": "x"}, "any_value": True}
    subject = guard(anything, path=path, values=True)
    subject.authorize(admit(subject), [Effect("x", UNKNOWN), Effect("x", 7), Effect("x", "on")])
    assert lines(path)[0]["values"] == [None, 7, "on"]


def test_one_refused_effect_refuses_the_request(tmp_path):
    path = tmp_path / "audit.jsonl"
    subject = guard(VALVE, path=path)
    call = admit(subject)
    refusal = refused(
        "target_not_allowed", subject.authorize, call, [Effect("valve", 1), Effect("pump", 1)]
    )
    assert refusal.target == "pump"
    subject.finish(call, refusal.envelope({"tool": "write"}))
    # Nothing was authorized, so there is no result to wait for.
    assert [entry["phase"] for entry in lines(path)] == ["denied"]


def test_an_empty_target_list_allows_no_write():
    subject = Guard(policy(), "demo")
    refused("target_not_allowed", subject.authorize, admit(subject), [Effect("valve", 1)])


def test_refusal_envelope_names_the_limit():
    subject = guard(VALVE)
    effect = Effect("1/holding/0", 101, label="valve")
    subject.rules = ExactTargets([("1/holding/0", subject.policy.targets[0])])
    refusal = refused("value_above_max", subject.authorize, admit(subject), [effect])
    assert refusal.envelope({"duration_ms": 1}) == {
        "success": False,
        "data": None,
        "error": "Write refused: valve must be at most 100",
        "meta": {
            "duration_ms": 1,
            "code": "policy_denied",
            "reason": "value_above_max",
            "target": "1/holding/0",
            "outcome": "not_sent",
            "request_sent": False,
        },
    }


def test_a_permit_works_once_and_only_while_its_call_runs():
    subject = guard(VALVE)
    call = admit(subject)
    used, unused = (subject.authorize(call, [Effect("valve", v)]) for v in (1, 2))
    used.use()
    with pytest.raises(PermitError, match="already used"):
        used.use()
    subject.finish(call, None)
    with pytest.raises(PermitError, match="ended"):
        unused.use()
    with pytest.raises(PermitError, match="ended"):
        subject.authorize(call, [Effect("valve", 1)])


@pytest.mark.parametrize("kind", [OBSERVE, SESSION])
def test_an_operation_not_declared_as_a_write_cannot_get_a_permit(kind):
    subject = guard(VALVE)
    with pytest.raises(PermitError, match="declared"):
        subject.authorize(admit(subject, kind), [Effect("valve", 1)])


def test_a_write_must_state_its_effects():
    subject = guard(VALVE)
    with pytest.raises(ValueError, match="effects"):
        subject.authorize(admit(subject), [])


@pytest.mark.parametrize(("sent", "outcome"), [(True, "unknown"), (False, "not_sent")])
def test_a_cancelled_write_is_unknown_only_if_its_permit_was_used(tmp_path, sent, outcome):
    path = tmp_path / "audit.jsonl"
    subject = guard(VALVE, path=path)
    call = admit(subject)
    permit = subject.authorize(call, [Effect("valve", 1)])
    if sent:
        permit.use()
    subject.finish(call, None)
    assert lines(path)[-1]["outcome"] == outcome


def test_session_operations_are_recorded_without_a_target(tmp_path):
    path = tmp_path / "audit.jsonl"
    subject = guard(path=path)
    subject.finish(admit(subject, SESSION), None)
    assert [(e["phase"], e.get("outcome")) for e in lines(path)] == [
        ("authorized", None),
        ("result", "unknown"),
    ]


def test_unwritable_audit_refuses_effects_but_not_reads(tmp_path):
    subject = guard(VALVE, path=tmp_path / "missing" / "audit")
    subject.finish(admit(subject, OBSERVE), {"success": True})
    refused("audit_unavailable", admit, subject, SESSION)
    call = admit(subject)
    refused("audit_unavailable", subject.authorize, call, [Effect("valve", 1)])
    # A refusal that cannot be recorded is still a refusal.
    refused("value_above_max", subject.authorize, call, [Effect("valve", 101)])
    subject.finish(call, None)
    assert subject.active == subject.controls == 0


def test_audit_result_failure_marks_the_result_without_changing_it(tmp_path, monkeypatch):
    subject = guard(VALVE, path=tmp_path / "audit.jsonl")
    call = admit(subject)
    subject.authorize(call, [Effect("valve", 1)]).use()

    def unavailable(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(subject.audit, "record", unavailable)
    result = {"success": True, "data": None, "error": None, "meta": {"outcome": "written"}}
    subject.finish(call, result)
    assert result["success"] is True
    assert result["meta"] == {"outcome": "written", "audit_error": True}
    assert subject.active == subject.controls == 0


def test_without_a_path_records_go_to_stderr_and_never_stdout(capsys):
    subject = guard(VALVE)
    subject.authorize(admit(subject), [Effect("valve", 1)])
    captured = capsys.readouterr()
    assert json.loads(captured.err)["phase"] == "authorized"
    assert captured.out == ""


def test_version_1_still_allows_any_target_and_warns():
    subject = Guard(Policy.from_dict({}), "demo")
    subject.authorize(admit(subject), [Effect("anything", UNKNOWN)]).use()
    assert ["target limits" in w or "audit file" in w for w in subject.startup_warnings()] == [
        True,
        True,
    ]
    assert Guard(Policy(read_only=True), "demo").startup_warnings() == []


def test_limits_without_a_resolver_stop_startup():
    with pytest.raises(ValueError, match="cannot apply"):
        Guard(policy(VALVE), "demo")


def test_overlapping_rules_stop_startup():
    with pytest.raises(ValueError, match=r"targets\[1\] overlaps control.targets\[0\] at valve"):
        guard(VALVE, VALVE)


def test_explicit_environment_is_used_instead_of_the_process_environment(tmp_path, monkeypatch):
    path = tmp_path / "policy.json"
    path.write_text('{"read_only": true}')
    monkeypatch.setenv("DEMO_POLICY_FILE", str(tmp_path / "missing.json"))
    environment = {"DEMO_POLICY_FILE": str(path)}
    loaded = Guard.from_environment("demo", environment=environment).policy
    assert loaded.read_only is True
    assert len(loaded.sha256) == 64
    assert Guard.from_environment("demo", environment={}).policy == Policy()


def test_audit_failures_are_logged(tmp_path, caplog):
    subject = guard(path=tmp_path / "missing" / "audit", allowed_tools=[])
    with caplog.at_level(logging.ERROR):
        refused("tool_not_allowed", admit, subject)
    assert "could not be persisted" in caplog.text
