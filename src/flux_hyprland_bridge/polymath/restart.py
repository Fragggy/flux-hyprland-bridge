"""Polymath restart detection.

A Polymath restart drops every detection override that was sent before, but a fast restart (the API is back within
~4 s) between two keep-alive checks produces no request error. `RestartWatch` combines two cheap signals so the
service can re-send its full state:

1. **Connection transitions:** the keep-alive (`auth/check` every 5 s) reports every check through
   `KeepAlive(on_check=watch.observe)`; a failure → success transition means "(re)connected".
2. **Process fingerprint:** `(pid, start time)` of the root `polymath` process from `/proc/<pid>/stat` (field 22,
   clock ticks since boot; `comm` is `polymath`, verified). Only processes of the current user whose `exe` links to
   `/opt/polymath/polymath` count, so another local process named `polymath` cannot fake or mask a restart;
   where the `exe` link is unreadable (EACCES/EPERM inside a sandboxed user unit) uid + `comm` suffice.
   A changed fingerprint catches a restart that happened
   entirely between two checks. If `/proc` is not readable (e.g. `hidepid`), only signal 1 works.

The watch only reads `/proc`; it never signals or kills Polymath. It is thread-safe: `observe()` runs in the
keep-alive thread, `take()` / `resync_if_restarted()` in the service loop.
Logs carry the reason only (no content).
"""

from __future__ import annotations

import logging
import os
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

log = logging.getLogger(__name__)

PROC_ROOT = Path("/proc")
POLYMATH_PROCESS = "polymath"
POLYMATH_EXE = "/opt/polymath/polymath"

REASON_RECONNECTED = "reconnected"
REASON_PROCESS_CHANGED = "process-changed"

Fingerprint = tuple[int, int]  # (pid, start time in clock ticks since boot)
ProcessProbe = Callable[[], Fingerprint | None]

_DEAD_STATES = {"Z", "X", "x"}


class Resyncable(Protocol):
    def resync(self) -> None: ...


@dataclass(frozen=True)
class ProcessMatch:
    """Which processes count as Polymath: own UID, `comm` from the stat line, `exe` link target.

    `uid=None` means the current user (`os.getuid()` at match time). The `exe` link must match exactly whenever it
    is readable. In a sandboxed systemd *user* unit (PrivateTmp, ProtectSystem, ProtectKernelTunables,
    ProtectKernelModules or ProtectControlGroups imply a user namespace) reading it fails with EACCES; then
    `allow_unreadable_exe` accepts uid + `comm` alone. A same-uid process could ptrace us anyway, so the exe check
    only adds value against other users, which the uid check covers; a spoof costs at most one extra resync.
    """

    name: str = POLYMATH_PROCESS
    exe: str = POLYMATH_EXE
    uid: int | None = None
    allow_unreadable_exe: bool = True


DEFAULT_MATCH = ProcessMatch()


def parse_stat(text: str) -> tuple[str, str, int, int] | None:
    """(comm, state, ppid, start time) from a `/proc/<pid>/stat` line, or None if malformed.

    `comm` (field 2) is the text between the first '(' and the *last* ')' – it may contain spaces or ')' – and the
    remaining fields are counted after the last ')'.
    """
    begin, end = text.find("("), text.rfind(")")
    if begin < 0 or end < begin:
        return None
    rest = text[end + 1 :].split()
    # rest[0] = field 3 (state), rest[1] = field 4 (ppid), rest[19] = field 22 (starttime)
    if len(rest) < 20:
        return None
    try:
        return text[begin + 1 : end], rest[0], int(rest[1]), int(rest[19])
    except ValueError:
        return None


def _read_process(proc_root: Path, pid: int, match: ProcessMatch) -> tuple[int, int] | None:
    """(ppid, start time) of a live, matching process, or None (gone, foreign, other program, unreadable)."""
    entry = proc_root / str(pid)
    uid = os.getuid() if match.uid is None else match.uid
    try:
        if os.lstat(entry).st_uid != uid:
            return None
        parsed = parse_stat((entry / "stat").read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return None
    if parsed is None or parsed[0] != match.name or parsed[1] in _DEAD_STATES:
        return None
    exe: str | None = None
    try:
        exe = os.readlink(entry / "exe")
    except PermissionError:  # EACCES/EPERM: sandboxed user unit (user namespace) – uid + comm must do
        if not match.allow_unreadable_exe:
            return None
    except OSError:  # gone, kernel thread, …
        return None
    if exe is not None and exe != match.exe:
        return None
    return parsed[2], parsed[3]


def scan_fingerprint(proc_root: Path = PROC_ROOT, match: ProcessMatch = DEFAULT_MATCH) -> Fingerprint | None:
    """Fingerprint of the oldest matching root process (parent does not match itself), or None if none is found."""
    try:
        pids = [int(e.name) for e in proc_root.iterdir() if e.name.isdigit()]
    except OSError:
        return None
    procs: dict[int, tuple[int, int]] = {}
    for pid in pids:
        info = _read_process(proc_root, pid, match)
        if info is not None:
            procs[pid] = info
    roots = [(start, pid) for pid, (ppid, start) in procs.items() if ppid not in procs]
    if not roots:
        return None
    start, pid = min(roots)
    return pid, start


class ProcProbe:
    """Default process probe: re-checks the last known PID first, rescans `/proc` only if it changed."""

    def __init__(self, proc_root: Path = PROC_ROOT, match: ProcessMatch = DEFAULT_MATCH) -> None:
        self.proc_root = proc_root
        self.match = match
        self._last: Fingerprint | None = None

    def __call__(self) -> Fingerprint | None:
        if self._last is not None:
            pid, start = self._last
            info = _read_process(self.proc_root, pid, self.match)
            if info is not None and info[1] == start:
                return self._last
        self._last = scan_fingerprint(self.proc_root, self.match)
        return self._last


class RestartWatch:
    """Collects restart signals; the service loop consumes them with `resync_if_restarted(manager)`.

    The first observation never counts as a restart (the service sends its state on start anyway). A missing fingerprint
    (Polymath down, `/proc` unreadable) keeps the last known one, so old → none → new is still detected.
    """

    def __init__(self, probe: ProcessProbe | None = None, *, use_process_probe: bool = True) -> None:
        """`probe` defaults to `ProcProbe()`; `use_process_probe=False` = connection transitions only."""
        self._probe: ProcessProbe | None = (probe or ProcProbe()) if use_process_probe else None
        self._lock = threading.Lock()
        self._connected: bool | None = None
        self._fingerprint: Fingerprint | None = None
        self._pending: str | None = None

    @property
    def pending(self) -> str | None:
        with self._lock:
            return self._pending

    def observe(self, connected: bool) -> str | None:
        """Record one keep-alive result; returns the restart reason if this observation detected one."""
        fingerprint = self._read_probe()
        reason: str | None = None
        with self._lock:
            if connected and self._connected is False:
                reason = REASON_RECONNECTED
            if fingerprint is not None:
                if self._fingerprint is not None and fingerprint != self._fingerprint:
                    reason = reason or REASON_PROCESS_CHANGED
                self._fingerprint = fingerprint
            self._connected = connected
            if reason is not None:
                self._pending = reason
        if reason is not None:
            log.info("polymath restart detected: reason=%s", reason)
        return reason

    def take(self) -> str | None:
        """Return and clear the pending restart reason."""
        with self._lock:
            reason, self._pending = self._pending, None
        return reason

    def resync_if_restarted(self, manager: Resyncable) -> bool:
        """Call `manager.resync()` if a restart was detected since the last call. Errors propagate to the caller."""
        reason = self.take()
        if reason is None:
            return False
        manager.resync()
        log.info("state resynced after polymath restart: reason=%s", reason)
        return True

    def _read_probe(self) -> Fingerprint | None:
        if self._probe is None:
            return None
        try:
            return self._probe()
        except Exception as exc:  # a broken probe must not break the keep-alive
            log.debug("process probe failed: %s", type(exc).__name__)
            return None


__all__ = [
    "Fingerprint",
    "DEFAULT_MATCH",
    "POLYMATH_EXE",
    "ProcProbe",
    "ProcessMatch",
    "ProcessProbe",
    "REASON_PROCESS_CHANGED",
    "REASON_RECONNECTED",
    "RestartWatch",
    "parse_stat",
    "scan_fingerprint",
]
