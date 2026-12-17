"""Hyprland IPC (stdlib only): instance discovery, request socket (`j/clients` etc.), socket2 event stream.

Rules:
- **Window titles are never kept, sent or logged.** Event lines are split on bytes; only the window class (text before
  the first comma of `activewindow>>CLASS,TITLE`) is decoded, the rest of the line is dropped unread. JSON answers of
  the request socket are reduced to class / layout fields right after parsing.
- Classes and layouts are length- and charset-checked before anyone uses them (`valid_class`, `valid_layout`).
- Hyprland is reached through its own Unix sockets – no `hyprctl` process, no shell. The socket directory must be
  owned by the current user and not group/world-writable; the sockets must be owned by the user.
- Hyprland restarts get a new instance signature: if `$HYPRLAND_INSTANCE_SIGNATURE` points nowhere, the newest
  live instance under `$XDG_RUNTIME_DIR/hypr/` is used.
"""

from __future__ import annotations

import json
import logging
import os
import re
import socket
import stat
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

EVENTS_SOCKET = ".socket2.sock"
REQUEST_SOCKET = ".socket.sock"
MAX_REPLY_BYTES = 8 << 20  # `j/clients` with many windows stays far below
MAX_LINE_BYTES = 64 * 1024  # longer socket2 lines (huge titles) are skipped as a whole
REQUEST_TIMEOUT = 2.0
REQUESTS = frozenset({"clients", "activewindow", "devices"})  # the only request-socket commands we send

_SIGNATURE_RE = re.compile(r"[A-Za-z0-9_]{1,160}")
# Window classes seen in practice: `org.example.App`, `brave-<domain>__-Default`, `steam_app_123`, `Code`.
_CLASS_RE = re.compile(r"[A-Za-z0-9._+@:~-][A-Za-z0-9._+@:~ -]{0,127}")
_XKB_RE = re.compile(r"[A-Za-z0-9_-]{1,32}")


class HyprError(Exception):
    """Content-free Hyprland IPC failure (`reason` is a fixed text)."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


def valid_class(value: object) -> str | None:
    """The class if it is a plausible window class / process name (≤ 128 chars, safe charset), else None."""
    if isinstance(value, str) and _CLASS_RE.fullmatch(value) and value == value.strip():
        return value
    return None


def valid_layout(value: object) -> str | None:
    """`de`, `us+dvorak` style xkb identifier, else None."""
    if not isinstance(value, str):
        return None
    layout, _, variant = value.partition("+")
    if _XKB_RE.fullmatch(layout) and (not variant or _XKB_RE.fullmatch(variant)):
        return value
    return None


# --- instance discovery -------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Instance:
    directory: Path

    @property
    def events(self) -> Path:
        return self.directory / EVENTS_SOCKET

    @property
    def requests(self) -> Path:
        return self.directory / REQUEST_SOCKET


def _private_dir(path: Path, uid: int) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == uid and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)


def _own_socket(path: Path, uid: int) -> float | None:
    """mtime of a socket owned by `uid`, else None."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return st.st_mtime if stat.S_ISSOCK(st.st_mode) and st.st_uid == uid else None


def find_instance(environ: Mapping[str, str] | None = None, uid: int | None = None) -> Instance | None:
    """The running Hyprland instance of this user, or None.

    `$HYPRLAND_INSTANCE_SIGNATURE` wins if its sockets exist; otherwise (Hyprland restarted, or the variable is not
    in the systemd user environment) the instance with the newest event socket is used.
    """
    env = os.environ if environ is None else environ
    me = os.getuid() if uid is None else uid
    runtime = env.get("XDG_RUNTIME_DIR", "")
    if not runtime or not os.path.isabs(runtime):
        return None
    base = Path(runtime) / "hypr"
    if not _private_dir(Path(runtime), me) or not _private_dir(base, me):
        return None
    wanted = env.get("HYPRLAND_INSTANCE_SIGNATURE", "")
    if _SIGNATURE_RE.fullmatch(wanted):
        inst = Instance(base / wanted)
        if _private_dir(inst.directory, me) and _own_socket(inst.events, me) is not None:
            return inst
    best: tuple[float, Instance] | None = None
    try:
        names = os.listdir(base)
    except OSError:
        return None
    for name in names:
        if not _SIGNATURE_RE.fullmatch(name):
            continue
        inst = Instance(base / name)
        mtime = _own_socket(inst.events, me) if _private_dir(inst.directory, me) else None
        if mtime is not None and (best is None or mtime > best[0]):
            best = (mtime, inst)
    return best[1] if best else None


# --- request socket -----------------------------------------------------------------------------------------------


def request(instance: Instance, command: str, timeout: float = REQUEST_TIMEOUT) -> Any:
    """Send `j/<command>` to Hyprland's request socket and return the parsed JSON. Raises HyprError."""
    if command not in REQUESTS:
        raise ValueError("unsupported Hyprland request")
    chunks: list[bytes] = []
    size = 0
    problem: str | None = None
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC) as sock:
            sock.settimeout(timeout)
            sock.connect(str(instance.requests))
            sock.sendall(f"j/{command}".encode())
            while chunk := sock.recv(65536):
                size += len(chunk)
                if size > MAX_REPLY_BYTES:
                    problem = "reply too large"
                    break
                chunks.append(chunk)
    except OSError:
        problem = "request socket unavailable"
    if problem is not None:
        raise HyprError(problem)
    data: Any = None
    ok = True
    try:
        data = json.loads(b"".join(chunks))
    except ValueError:
        ok = False
    chunks.clear()
    if not ok:
        raise HyprError("invalid JSON reply")  # outside the except block: the decoder error quotes the reply
    return data


def active_class(data: Any) -> str | None:
    """Class of `j/activewindow` (titles dropped); None without a focused window or for an implausible class."""
    return valid_class(data.get("class")) if isinstance(data, dict) else None


def client_classes(data: Any) -> list[str]:
    """Valid classes of `j/clients`, in Hyprland's order, without duplicates (titles dropped)."""
    seen: dict[str, None] = {}
    if isinstance(data, list):
        for client in data:
            cls = valid_class(client.get("class")) if isinstance(client, dict) else None
            if cls is not None:
                seen.setdefault(cls, None)
    return list(seen)


def layout_from_devices(data: Any) -> str | None:
    """xkb layout of the main keyboard from `j/devices`: `layout`/`variant` split by `,` at `active_layout_index`.

    The keyboard flagged `main` wins, else the first keyboard. Result like `de` or `us+dvorak`, or None.
    """
    keyboards = data.get("keyboards") if isinstance(data, dict) else None
    if not isinstance(keyboards, list):
        return None
    boards = [k for k in keyboards if isinstance(k, dict)]
    if not boards:
        return None
    board = next((k for k in boards if k.get("main") is True), boards[0])
    layouts, variants, index = board.get("layout"), board.get("variant") or "", board.get("active_layout_index")
    if not isinstance(layouts, str) or not isinstance(variants, str):
        return None
    if not isinstance(index, int) or isinstance(index, bool) or index < 0:
        index = 0
    names = [p.strip() for p in layouts.split(",")]
    kinds = [p.strip() for p in variants.split(",")]
    if index >= len(names):
        return None
    layout = names[index]
    variant = kinds[index] if index < len(kinds) else ""
    return valid_layout(f"{layout}+{variant}" if variant else layout)


# --- socket2 events -----------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ActiveWindow:
    """Focus changed. `cls` is None for "no window" or an implausible class (then the state is queried instead)."""

    cls: str | None
    empty: bool = False


@dataclass(frozen=True)
class WindowsChanged:
    """A window opened/closed or a class changed – the process list needs a refresh."""


@dataclass(frozen=True)
class LayoutChanged:
    """Keyboard layout switched (or the config was reloaded) – the layout needs a refresh."""


@dataclass(frozen=True)
class Connected:
    """The event socket (re)connected – everything needs a refresh."""

    instance: Instance


@dataclass(frozen=True)
class Disconnected:
    """The event socket was lost (Hyprland gone or restarting)."""


Event = ActiveWindow | WindowsChanged | LayoutChanged | Connected | Disconnected

_WINDOW_EVENTS = frozenset({b"openwindow", b"closewindow"})
_LAYOUT_EVENTS = frozenset({b"activelayout"})
_ALL_EVENTS = frozenset({b"configreloaded"})


def parse_event(line: bytes) -> list[Event]:
    """Events for one socket2 line (without the newline). Titles are never decoded.

    `activewindow>>CLASS,TITLE` → ActiveWindow(CLASS) (everything after the first comma is dropped undecoded;
    `activewindow>>,` = no focused window). `openwindow` / `closewindow` → WindowsChanged; `activelayout` →
    LayoutChanged (its payload, a layout *description*, is not used – the layout code comes from `j/devices`);
    `configreloaded` → both. Every other event (`windowtitle*`, `activewindowv2`, workspace events …) → [].
    """
    name, sep, data = line.partition(b">>")
    if not sep:
        return []
    if name == b"activewindow":
        raw_class = data.split(b",", 1)[0]
        if not raw_class:
            return [ActiveWindow(None, empty=True)]
        try:
            text = raw_class.decode("utf-8")
        except UnicodeDecodeError:
            text = ""
        return [ActiveWindow(valid_class(text))]
    if name in _WINDOW_EVENTS:
        return [WindowsChanged()]
    if name in _LAYOUT_EVENTS:
        return [LayoutChanged()]
    if name in _ALL_EVENTS:
        return [WindowsChanged(), LayoutChanged()]
    return []


class LineSplitter:
    """Splits a byte stream into lines; a line longer than `limit` is dropped entirely (never decoded)."""

    def __init__(self, limit: int = MAX_LINE_BYTES) -> None:
        self.limit = limit
        self._buf = bytearray()
        self._skipping = False

    def feed(self, chunk: bytes) -> list[bytes]:
        lines: list[bytes] = []
        self._buf += chunk
        while True:
            nl = self._buf.find(b"\n")
            if nl < 0:
                if len(self._buf) > self.limit:
                    self._buf.clear()
                    self._skipping = True
                return lines
            line = bytes(self._buf[:nl])
            del self._buf[: nl + 1]
            if self._skipping:
                self._skipping = False  # tail of an over-long line
                continue
            if len(line) <= self.limit:
                lines.append(line)


Finder = Callable[[], Instance | None]


class EventReader:
    """Background thread: connects to socket2, emits parsed events, reconnects with backoff when Hyprland goes away.

    `on_event` runs in the reader thread and must be quick (the service puts events into a queue). Logs carry state
    changes only (connected / lost), never event content.
    """

    def __init__(
        self,
        on_event: Callable[[Event], None],
        *,
        finder: Finder = find_instance,
        min_delay: float = 0.5,
        max_delay: float = 10.0,
        poll: float = 1.0,
    ) -> None:
        self.on_event = on_event
        self.finder = finder
        self.min_delay = min_delay
        self.max_delay = max_delay
        self.poll = poll
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._sock: socket.socket | None = None
        self._lock = threading.Lock()

    def start(self) -> threading.Thread:
        self._stop.clear()
        self._thread = threading.Thread(target=self.run, name="hyprland-events", daemon=True)
        self._thread.start()
        return self._thread

    def stop(self, join_timeout: float | None = 5.0) -> None:
        self._stop.set()
        with self._lock:
            sock = self._sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(join_timeout)

    def run(self) -> None:
        delay = self.min_delay
        missing_logged = False
        while not self._stop.is_set():
            instance = self.finder()
            if instance is None:
                if not missing_logged:
                    log.warning("hyprland: no running instance found, waiting")
                    missing_logged = True
                self._stop.wait(delay)
                delay = min(self.max_delay, delay * 2)
                continue
            missing_logged = False
            if self._session(instance):
                delay = self.min_delay
            if not self._stop.is_set():
                self._stop.wait(delay)
                delay = min(self.max_delay, delay * 2)

    def _session(self, instance: Instance) -> bool:
        """One connection; True if it was established (resets the backoff)."""
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        try:
            sock.settimeout(self.poll)
            sock.connect(str(instance.events))
        except OSError:
            sock.close()
            log.debug("hyprland: event socket not connectable")
            return False
        with self._lock:
            self._sock = sock
        log.info("hyprland: event socket connected")
        self._emit(Connected(instance))
        splitter = LineSplitter()
        try:
            while not self._stop.is_set():
                try:
                    chunk = sock.recv(65536)
                except TimeoutError:
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                for line in splitter.feed(chunk):
                    for event in parse_event(line):
                        self._emit(event)
        finally:
            with self._lock:
                self._sock = None
            sock.close()
        if not self._stop.is_set():
            log.info("hyprland: event socket lost, reconnecting")
            self._emit(Disconnected())
        return True

    def _emit(self, event: Event) -> None:
        try:
            self.on_event(event)
        except Exception as exc:  # a broken consumer must not kill the reader
            log.error("hyprland event handler failed: %s", type(exc).__name__)


__all__ = [
    "ActiveWindow",
    "Connected",
    "Disconnected",
    "Event",
    "EventReader",
    "HyprError",
    "Instance",
    "LayoutChanged",
    "LineSplitter",
    "WindowsChanged",
    "active_class",
    "client_classes",
    "find_instance",
    "layout_from_devices",
    "parse_event",
    "request",
    "valid_class",
    "valid_layout",
]
