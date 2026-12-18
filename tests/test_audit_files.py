"""Audit configuration must refuse non-files before dispatch or stream output."""

import os
import subprocess
import sys

import pytest

from industriconnect_core import Audit


def test_device_file_is_refused_before_writing(monkeypatch):
    writes = []
    monkeypatch.setattr(os, "write", lambda fd, data: writes.append(bytes(data)) or len(data))
    with pytest.raises(OSError, match="regular file"):
        Audit(os.devnull).record("authorized")
    assert writes == []


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs require POSIX")
def test_fifo_with_reader_is_refused_without_putting_data_on_stream(tmp_path):
    path = tmp_path / "audit.pipe"
    os.mkfifo(path)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        with pytest.raises(OSError, match="regular file"):
            Audit(str(path)).record("authorized")
        assert os.read(fd, 4096) == b""
    finally:
        os.close(fd)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs require POSIX")
def test_fifo_without_reader_cannot_hang_the_server(tmp_path):
    path = tmp_path / "audit.pipe"
    os.mkfifo(path)
    code = """
import sys
from industriconnect_core import Audit
try:
    Audit(sys.argv[1]).record("authorized")
except OSError:
    pass
else:
    raise AssertionError("FIFO audit unexpectedly accepted a record")
"""
    result = subprocess.run(
        [sys.executable, "-c", code, str(path)],
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert result.returncode == 0, result.stderr


posix = pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX ownership and modes")


@posix
def test_new_file_is_private_and_records_are_appended(tmp_path):
    path = tmp_path / "audit.jsonl"
    audit = Audit(str(path), protocol="demo")
    audit.record("authorized")
    audit.record("result")
    assert path.stat().st_mode & 0o777 == 0o600
    assert len(path.read_text().splitlines()) == 2


@posix
@pytest.mark.parametrize("mode", [0o620, 0o602])
def test_file_writable_by_others_is_refused(tmp_path, mode):
    path = tmp_path / "audit.jsonl"
    path.touch()
    path.chmod(mode)
    with pytest.raises(OSError, match="writable by other"):
        Audit(str(path)).record("authorized")
    assert path.read_bytes() == b""


@posix
def test_file_of_another_account_is_refused(tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    path.touch(mode=0o600)
    monkeypatch.setattr(os, "geteuid", lambda: path.stat().st_uid + 1)
    with pytest.raises(OSError, match="another account"):
        Audit(str(path)).record("authorized")


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="O_NOFOLLOW requires POSIX")
def test_symlink_is_refused(tmp_path):
    (tmp_path / "real").touch(mode=0o600)
    (tmp_path / "link").symlink_to(tmp_path / "real")
    with pytest.raises(OSError):
        Audit(str(tmp_path / "link")).record("authorized")
