"""Audit records, one JSON object per line.

With a path, each record is appended and flushed to disk before returning.
Without one, records go to stderr, because stdout is the MCP channel.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from datetime import datetime, timezone

SCHEMA_VERSION = 2


class Audit:
    """Raises OSError when a record could not be stored."""

    def __init__(self, path=None, **context):
        self.path = path
        self.context = context

    def record(self, phase, **fields):
        entry = {
            "schema_version": SCHEMA_VERSION,
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
            "phase": phase,
            **self.context,
            **fields,
        }
        line = json.dumps(entry, separators=(",", ":")) + "\n"
        if self.path is None:
            _to_stderr(line)
        else:
            _append(self.path, line.encode())


def _to_stderr(line):
    try:
        sys.stderr.write(line)
        sys.stderr.flush()
    except (AttributeError, ValueError) as exc:  # No stderr, or it is closed
        raise OSError("Audit has no path and stderr is unavailable") from exc


def _check(info):
    if not stat.S_ISREG(info.st_mode):
        raise OSError("Audit path must refer to a regular file")
    # Windows has no POSIX owner or mode bits to check.
    if hasattr(os, "geteuid"):
        if info.st_uid != os.geteuid():
            raise OSError("Audit file belongs to another account")
        if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise OSError("Audit file is writable by other accounts")


def _append(path, data):
    # A configured FIFO must not block the MCP event loop while opening.
    # Validate the opened descriptor as well, closing path-swap races.
    flags = (
        os.O_WRONLY
        | os.O_APPEND
        | os.O_CREAT
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = os.open(path, flags, 0o600)
    try:
        _check(os.fstat(fd))
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("Audit write made no progress")
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
