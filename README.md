# industriconnect-core

Policy, admission and audit code shared by the IndustriConnect MCP servers. You
do not install it yourself: each server depends on it.

It has no runtime dependencies and contains no protocol or MCP SDK code.

**Status: 0.2 pre-release.** No released server uses it yet.

## What it does

A policy lists what may be written. Anything else is refused before it is sent.

```json
{
  "version": 2,
  "read_only": false,
  "audit": { "path": "/var/log/industriconnect/modbus.jsonl" },
  "control": {
    "targets": [
      { "target": { "tag": "valve_position" }, "min": 0, "max": 100 },
      { "target": { "tag": "system_mode" }, "enum": [0, 1, 2] }
    ]
  }
}
```

- `read_only` is `true` unless the file says otherwise.
- Every target needs `min`, `max`, `enum` or an explicit `any_value: true`.
- If one value in a request is refused, the whole request is refused.
- A mistake in the file stops the server at startup.
- A file without `version` keeps its original meaning, which cannot limit targets.

| Module | Purpose |
|---|---|
| `policy`, `policy_file` | Validated policy, read from a bounded regular file |
| `rules` | Limits on one target and exact value comparison |
| `guard` | Admission, authorization, single-use permits |
| `audit` | Audit records, flushed to disk before a write is sent |
| `limits` | Request size, nesting and value limits |
| `testing` | Conformance tests each server runs against its own write path |

## Using it in a server

```python
guard = Guard.from_environment("modbus", resolver=MyTargets(), endpoint="192.0.2.10:502")

call = guard.admit(tool=tool, operation=operation, operation_class=OperationClass.CONTROL)
envelope = None
try:
    permit = guard.authorize(call, [Effect("1/holding/0", 60, label="valve_position")])
    envelope = send(request, permit)  # runs permit.use() immediately before sending
except Refusal as refusal:
    envelope = refusal.envelope()
finally:
    guard.finish(call, envelope)
```

Build effects from the encoded request, not from the tool's arguments. The send
function must refuse a write that has no permit.

## Limits of this library

- It trusts the server to describe each write correctly. The conformance tests
  check that, but only for the cases the server supplies.
- It does not know the current value of a target, so it cannot limit the size of
  a change.
- Audit files are not tamper-evident.

This is an access control, not a safety function. It does not replace PLC
interlocks or a safety system.

## Develop

```sh
uv sync
uv run ruff check && uv run ruff format --check
uv run pytest
```
