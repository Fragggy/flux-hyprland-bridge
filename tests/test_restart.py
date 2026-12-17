"""Polymath restart detection: /proc fingerprint, RestartWatch, KeepAlive wiring (mock)."""

from __future__ import annotations

import datetime as dt
import errno
import logging
import os
import socket
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from flux_hyprland_bridge.polymath.client import PolymathClient
from flux_hyprland_bridge.polymath.keepalive import KeepAlive
from flux_hyprland_bridge.polymath.restart import (
    REASON_PROCESS_CHANGED,
    REASON_RECONNECTED,
    POLYMATH_EXE,
    ProcessMatch,
    ProcProbe,
    RestartWatch,
    parse_stat,
    scan_fingerprint,
)

APP = "example-app"


def _stat_line(pid: int, comm: str, state: str, ppid: int, start: int) -> str:
    # fields 1..22: pid (comm) state ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt utime stime
    # cutime cstime priority nice num_threads itrealvalue starttime ...
    middle = " ".join(["0"] * 17)  # fields 5..21
    return f"{pid} ({comm}) {state} {ppid} {middle} {start} 0 0\n"


def _add_proc(
    root: Path, pid: int, comm: str, *, ppid: int = 1, start: int = 1000, state: str = "S",
    exe: str | None = POLYMATH_EXE,
) -> None:
    d = root / str(pid)
    d.mkdir(parents=True, exist_ok=True)
    (d / "stat").write_text(_stat_line(pid, comm, state, ppid, start))
    if exe is not None:
        (d / "exe").symlink_to(exe)  # dangling link is fine: only readlink() is used


def _drop_proc(root: Path, pid: int) -> None:
    for f in (root / str(pid)).iterdir():
        f.unlink()
    (root / str(pid)).rmdir()


# --- /proc parsing ------------------------------------------------------------------------------------------------


def test_parse_stat_counts_after_last_paren() -> None:
    assert parse_stat(_stat_line(42, "polymath", "S", 7, 123456)) == ("polymath", "S", 7, 123456)
    assert parse_stat(_stat_line(42, "we ird) (name", "R", 7, 99)) == ("we ird) (name", "R", 7, 99)
    assert parse_stat("42 (polymath) S 7") is None
    assert parse_stat("garbage") is None
    assert parse_stat(_stat_line(42, "polymath", "S", 7, 1).replace(" 1 0 0", " x 0 0")) is None


def test_scan_picks_oldest_root_process(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    _add_proc(proc, 1, "systemd", ppid=0, start=1)
    _add_proc(proc, 500, "polymath", ppid=1, start=2000)
    _add_proc(proc, 501, "polymath", ppid=500, start=1500)  # child (thread-group helper): ignored
    _add_proc(proc, 600, "other", ppid=1, start=10)
    (proc / "self").mkdir()
    assert scan_fingerprint(proc) == (500, 2000)


def test_scan_requires_exe_and_own_uid(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    _add_proc(proc, 500, "polymath", exe="/var/tmp/impostor/polymath")  # impostor binary
    _add_proc(proc, 501, "polymath", exe=None)  # exe unreadable
    _add_proc(proc, 502, "x) S 1 (polymath", exe=POLYMATH_EXE)  # comm trickery: not equal to "polymath"
    assert scan_fingerprint(proc) is None
    _add_proc(proc, 600, "polymath", start=3000)
    assert scan_fingerprint(proc) == (600, 3000)
    assert scan_fingerprint(proc, ProcessMatch(uid=os.getuid() + 1)) is None  # foreign user
    assert scan_fingerprint(proc, ProcessMatch(exe="/usr/bin/other")) is None


@pytest.mark.parametrize("err", [errno.EACCES, errno.EPERM])
def test_unreadable_exe_falls_back_to_uid_and_comm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, err: int
) -> None:
    """Sandboxed user unit: readlink(/proc/<pid>/exe) is refused → uid + comm from stat decide."""
    proc = tmp_path / "proc"
    _add_proc(proc, 500, "polymath", start=2000, exe=None)  # refused below
    _add_proc(proc, 501, "polymath", start=1000, exe="/var/tmp/impostor/polymath")  # readable + wrong → still rejected
    _add_proc(proc, 502, "other", start=10, exe=None)
    real_readlink = os.readlink

    def readlink(path: os.PathLike[str] | str) -> str:
        if str(path).endswith(("/500/exe", "/502/exe")):
            raise PermissionError(err, os.strerror(err))
        return real_readlink(path)

    monkeypatch.setattr(os, "readlink", readlink)
    assert scan_fingerprint(proc) == (500, 2000)
    assert scan_fingerprint(proc, ProcessMatch(uid=os.getuid() + 1)) is None  # uid still enforced
    assert scan_fingerprint(proc, ProcessMatch(allow_unreadable_exe=False)) is None
    assert ProcProbe(proc)() == (500, 2000)


def test_scan_ignores_zombies_and_missing(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    proc.mkdir()
    assert scan_fingerprint(proc) is None
    _add_proc(proc, 500, "polymath", state="Z")
    assert scan_fingerprint(proc) is None
    assert scan_fingerprint(tmp_path / "nonexistent") is None


def test_proc_probe_detects_new_process(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    _add_proc(proc, 500, "polymath", start=2000)
    probe = ProcProbe(proc)
    assert probe() == (500, 2000)
    assert probe() == (500, 2000)  # fast path
    _drop_proc(proc, 500)
    assert probe() is None
    _add_proc(proc, 777, "polymath", start=9000)
    assert probe() == (777, 9000)
    _drop_proc(proc, 777)
    _add_proc(proc, 777, "polymath", start=9500)  # PID reused, new start time
    assert probe() == (777, 9500)


# --- RestartWatch -------------------------------------------------------------------------------------------------


class FakeProbe:
    def __init__(self, value: tuple[int, int] | None = (500, 2000)) -> None:
        self.value = value
        self.fail = False

    def __call__(self) -> tuple[int, int] | None:
        if self.fail:
            raise PermissionError("hidepid")
        return self.value


class FakeManager:
    def __init__(self) -> None:
        self.resyncs = 0

    def resync(self) -> None:
        self.resyncs += 1


def test_first_observation_is_not_a_restart() -> None:
    watch = RestartWatch(FakeProbe())
    assert watch.observe(True) is None
    assert watch.observe(True) is None
    assert watch.pending is None


def test_fast_restart_detected_by_fingerprint(caplog: pytest.LogCaptureFixture) -> None:
    probe, manager = FakeProbe(), FakeManager()
    watch = RestartWatch(probe)
    watch.observe(True)
    probe.value = (900, 5000)  # restarted between two checks, both checks succeeded
    with caplog.at_level(logging.INFO):
        assert watch.observe(True) == REASON_PROCESS_CHANGED
    assert "reason=process-changed" in caplog.text
    assert watch.resync_if_restarted(manager) is True
    assert manager.resyncs == 1
    assert watch.resync_if_restarted(manager) is False  # consumed
    assert watch.observe(True) is None


def test_failure_then_success_is_a_restart() -> None:
    probe = FakeProbe()
    watch = RestartWatch(probe)
    watch.observe(True)
    probe.value = None  # down
    assert watch.observe(False) is None
    probe.value = (900, 5000)
    assert watch.observe(True) == REASON_RECONNECTED  # one reason, even though the fingerprint changed too
    assert watch.take() == REASON_RECONNECTED
    assert watch.take() is None


def test_start_while_polymath_down_then_up() -> None:
    probe = FakeProbe(None)
    watch = RestartWatch(probe)
    assert watch.observe(False) is None
    probe.value = (900, 5000)
    assert watch.observe(True) == REASON_RECONNECTED


def test_missing_fingerprint_keeps_last_known() -> None:
    probe = FakeProbe()
    watch = RestartWatch(probe)
    watch.observe(True)
    probe.value = None  # /proc momentarily unreadable or Polymath between processes, API still answered
    assert watch.observe(True) is None
    probe.value = (900, 5000)
    assert watch.observe(True) == REASON_PROCESS_CHANGED


def test_broken_probe_falls_back_to_transitions() -> None:
    probe = FakeProbe()
    probe.fail = True
    watch = RestartWatch(probe)
    assert watch.observe(True) is None
    assert watch.observe(False) is None
    assert watch.observe(True) == REASON_RECONNECTED


def test_without_process_probe() -> None:
    watch = RestartWatch(use_process_probe=False)
    assert watch.observe(True) is None
    assert watch.observe(False) is None
    assert watch.observe(True) == REASON_RECONNECTED


# --- KeepAlive against the mock -----------------------------------------------------------------------


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def client(mock_keys: Path, mock_polymath: Any) -> PolymathClient:
    key = mock_polymath.add_app(APP)
    return PolymathClient(APP, lambda: key, timeout=5)


def _bodies(mock: Any, path: str) -> list[dict[str, Any]]:
    return [r.body for r in mock.requests_to(path)]


def test_keepalive_reports_every_check(client: PolymathClient, write_keys: Callable[..., Path], mock_polymath: Any) -> None:
    seen: list[bool] = []
    ka = KeepAlive(client, interval=1.0, on_check=seen.append)
    ka.tick()
    ka.tick()
    write_keys(openPort=_free_port())
    ka.tick()
    write_keys(openPort=mock_polymath.port)
    ka.tick()
    assert seen == [True, True, False, True]


def test_keepalive_survives_broken_on_check(client: PolymathClient) -> None:
    def boom(connected: bool) -> None:
        raise RuntimeError("bug")

    ka = KeepAlive(client, interval=1.0, on_check=boom)
    assert ka.tick() == 1.0


