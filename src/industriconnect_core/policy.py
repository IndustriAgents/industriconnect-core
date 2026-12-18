"""Validated deployment policy, independent of MCP and native libraries."""

from __future__ import annotations

from dataclasses import dataclass, field

from .rules import TargetRule

_COMMON = {
    "read_only",
    "allowed_tools",
    "allowed_operations",
    "max_in_flight",
    "max_request_bytes",
}


@dataclass(frozen=True)
class Policy:
    """Version 1 is a document without `version`; it cannot limit targets.

    `targets` is None for version 1 (unrestricted) and a tuple for version 2,
    where a target that is not listed may not be written.
    """

    read_only: bool = False
    allowed_tools: tuple[str, ...] | None = None
    allowed_operations: tuple[str, ...] | None = None
    max_in_flight: int = 64
    max_request_bytes: int = 1048576
    audit_path: str | None = None
    audit_values: bool = False
    targets: tuple[TargetRule, ...] | None = None
    sha256: str | None = field(default=None, compare=False)

    @classmethod
    def from_dict(cls, value, *, sha256=None) -> Policy:
        if not isinstance(value, dict):
            raise ValueError("Policy must be an object containing only documented fields")
        data = dict(value)
        if "version" in data:
            version = data.pop("version")
            if type(version) is not int or version != 2:
                raise ValueError("Policy version must be 2, or omitted for the original format")
            extra = _version_2(data)
        else:
            extra = _version_1(data)
        if set(data) - _COMMON:
            raise ValueError("Policy must be an object containing only documented fields")
        return cls(**_common(data), **extra, sha256=sha256)


def _common(data):
    if "read_only" in data and type(data["read_only"]) is not bool:
        raise ValueError("read_only must be a boolean")
    for name, low, high in [("max_in_flight", 1, 256), ("max_request_bytes", 1024, 16777216)]:
        if name in data and (type(data[name]) is not int or not low <= data[name] <= high):
            raise ValueError(f"{name} must be an integer between {low} and {high}")
    for name in ["allowed_tools", "allowed_operations"]:
        if data.get(name) is not None:
            if not isinstance(data[name], list) or any(
                not isinstance(v, str) or not v for v in data[name]
            ):
                raise ValueError(f"{name} must be an array of nonempty strings or null")
            data[name] = tuple(data[name])
    return data


def _path(value, name):
    if value is not None and (not isinstance(value, str) or not value):
        raise ValueError(f"{name} must be a nonempty path or null")
    return value


def _version_1(data):
    return {"audit_path": _path(data.pop("audit_path", None), "audit_path")}


def _section(data, name, fields):
    section = data.pop(name)
    if not isinstance(section, dict) or set(section) - fields:
        raise ValueError(f"{name} must be an object containing only documented fields")
    return section


def _version_2(data):
    # Control must be switched on deliberately.
    data.setdefault("read_only", True)
    audit = _section(data, "audit", {"path", "include_values"}) if "audit" in data else {}
    include_values = audit.get("include_values", False)
    if type(include_values) is not bool:
        raise ValueError("audit.include_values must be a boolean")
    rules = []
    if "control" in data:
        rules = _section(data, "control", {"targets"}).get("targets")
        if not isinstance(rules, list):
            raise ValueError("control.targets must be an array")
    return {
        "audit_path": _path(audit.get("path"), "audit.path"),
        "audit_values": include_values,
        "targets": tuple(
            TargetRule.from_dict(rule, f"control.targets[{i}]") for i, rule in enumerate(rules)
        ),
    }
