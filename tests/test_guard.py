"""Admission, capacity and audit ordering, independent of any protocol."""

import json

import pytest

from industriconnect_core import Execution, Policy


def test_instances_do_not_share_admission_or_policy():
    a = Execution(Policy(max_in_flight=1, read_only=True))
    b = Execution(Policy(max_in_flight=1))
    first = a.admit("read", "read", write=False, local=False)
    with pytest.raises(ValueError, match="busy"):
        a.admit("read", "read", write=False, local=False)
    status = a.admit("status", "status", write=False, local=True)
    with pytest.raises(ValueError, match="busy"):
        a.admit("status", "status", write=False, local=True)
    control = b.admit("write", "write", write=True, local=False)
    with pytest.raises(ValueError, match="busy"):
        b.admit("write", "write", write=True, local=False)
    a.finish(first, None)
    a.finish(status, None)
    b.finish(control, None)
    assert (a.active, a.reserved, a.controls, b.active, b.controls) == (0, 0, 0, 0, 0)


@pytest.mark.parametrize(
    ("policy", "message"),
    [
        (Policy(read_only=True), "read-only"),
        (Policy(allowed_tools=()), "Tool denied"),
        (Policy(allowed_operations=("other",)), "Operation denied"),
    ],
)
def test_policy_refuses_before_audit_or_admission(tmp_path, policy, message):
    path = tmp_path / "audit.jsonl"
    execution = Execution(policy)
    execution.audit.path = str(path)
    with pytest.raises(ValueError, match=message):
        execution.admit("write", "write", write=True, local=False)
    assert not path.exists()
    assert execution.active == execution.controls == 0


def test_audit_intent_precedes_dispatch_and_never_logs_payload(tmp_path):
    path = tmp_path / "audit.jsonl"
    execution = Execution(Policy(audit_path=str(path)))
    ticket = execution.admit("write", "write", write=True, local=False)
    assert json.loads(path.read_text())["phase"] == "intent"
    execution.finish(
        ticket,
        {"success": False, "data": "secret", "meta": {"outcome": "unknown", "request_sent": True}},
    )
    entries = [json.loads(line) for line in path.read_text().splitlines()]
    assert entries[0]["call_id"] == entries[1]["call_id"]
    assert entries[1]["outcome"] == "unknown"
    assert "secret" not in path.read_text()


def test_unwritable_audit_refuses_the_write(tmp_path):
    execution = Execution(Policy(audit_path=str(tmp_path / "missing" / "audit")))
    with pytest.raises(OSError):
        execution.admit("write", "write", write=True, local=False)
    assert execution.active == execution.controls == 0


def test_audit_result_failure_marks_the_result_without_changing_it(tmp_path, monkeypatch):
    execution = Execution(Policy(audit_path=str(tmp_path / "audit.jsonl")))
    ticket = execution.admit("write", "write", write=True, local=False)

    def unavailable(*args):
        raise OSError("disk full")

    monkeypatch.setattr(execution.audit, "record", unavailable)
    result = {"success": True, "data": None, "error": None, "meta": {"outcome": "written"}}
    execution.finish(ticket, result)
    assert result["success"] is True
    assert result["meta"] == {"outcome": "written", "audit_error": True}
    assert execution.active == execution.controls == 0


def test_explicit_environment_is_used_instead_of_the_process_environment(tmp_path, monkeypatch):
    path = tmp_path / "policy.json"
    path.write_text('{"read_only": true}')
    monkeypatch.setenv("DEMO_POLICY_FILE", str(tmp_path / "missing.json"))
    policy = Execution.from_environment("demo", environment={"DEMO_POLICY_FILE": str(path)}).policy
    assert policy.read_only is True
    assert Execution.from_environment("demo", environment={}).policy == Policy()
