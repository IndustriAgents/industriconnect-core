# industriconnect-core

Policy, admission and audit code shared by the IndustriConnect MCP servers. You
do not install it yourself: each server depends on it.

It has no runtime dependencies and contains no protocol or MCP SDK code.

**Status: 0.1 pre-release.** This version holds behaviour the servers already
have. Limits by address and value are planned for 0.2.

| Module | Purpose |
|---|---|
| `policy` | Validated deployment policy |
| `policy_file` | Bounded reading of a policy from a regular file |
| `guard` | Admission, capacity and audit ordering |
| `audit` | Append-only audit file, flushed to disk per record |
| `limits` | Request size, nesting and value limits |

This is an access control, not a safety function. It does not replace PLC
interlocks or a safety system.

## Develop

```sh
uv sync
uv run ruff check && uv run ruff format --check
uv run pytest
```
