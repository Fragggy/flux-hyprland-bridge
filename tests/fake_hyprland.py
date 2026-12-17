"""Fake Hyprland for tests: socket2 event server + request socket (`j/clients`, `j/activewindow`, `j/devices`).

All data is synthetic. Every client carries a distinctive title (`TITLE_MARK`) so tests can assert that no title ever
reaches Polymath or the logs.
"""

from __future__ import annotations

import json
import os
import socket
import threading
import time
from pathlib import Path
from typing import Any

TITLE_MARK = "SYNTHETIC-TITLE-7f3a"
SIGNATURE = "abc123_1700000000_42"


def client(cls: str, title: str = TITLE_MARK) -> dict[str, Any]:
    return {"address": "0x55aa", "class": cls, "initialClass": cls, "title": title, "initialTitle": title, "pid": 4242}


class FakeHyprland:
    def __init__(self, runtime: Path, signature: str = SIGNATURE) -> None:
        self.directory = runtime / "hypr" / signature
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(runtime / "hypr", 0o700)
        self.clients: list[dict[str, Any]] = [client("org.example.editor"), client("org.example.term")]
        self.active: dict[str, Any] = client("org.example.editor")
        self.devices: dict[str, Any] = {
            "keyboards": [
                {"name": "virtual", "layout": "us", "variant": "", "active_layout_index": 0, "main": False},
                {"name": "main-kbd", "layout": "de,us", "variant": ",dvorak", "active_layout_index": 0, "main": True},
            ]
        }
        self.requests: list[str] = []
        self._event_conns: list[socket.socket] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._ev_server: socket.socket | None = None
        self._rq_server: socket.socket | None = None

    @property
    def events_path(self) -> Path:
        return self.directory / ".socket2.sock"

    @property
    def requests_path(self) -> Path:
        return self.directory / ".socket.sock"

    def start(self) -> FakeHyprland:
        self._stop.clear()
        self._ev_server = self._listen(self.events_path)
        self._rq_server = self._listen(self.requests_path)
        for target in (self._accept_events, self._accept_requests):
            t = threading.Thread(target=target, daemon=True)
            t.start()
            self._threads.append(t)
        return self

    def _listen(self, path: Path) -> socket.socket:
        path.unlink(missing_ok=True)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(path))
        srv.listen(8)
        srv.settimeout(0.05)
        return srv

    def _accept_events(self) -> None:
        assert self._ev_server is not None
        srv = self._ev_server
        while not self._stop.is_set():
            try:
                conn, _ = srv.accept()
            except (TimeoutError, OSError):
                continue
            with self._lock:
                self._event_conns.append(conn)

    def _accept_requests(self) -> None:
        assert self._rq_server is not None
        srv = self._rq_server
        while not self._stop.is_set():
            try:
                conn, _ = srv.accept()
            except (TimeoutError, OSError):
                continue
            with conn:
                conn.settimeout(1.0)
                try:
                    cmd = conn.recv(4096).decode()
                except OSError:
                    continue
                self.requests.append(cmd)
                answer = {"j/clients": self.clients, "j/activewindow": self.active, "j/devices": self.devices}
                payload = answer.get(cmd)
                data = b"unknown request" if payload is None else json.dumps(payload).encode()
                try:
                    conn.sendall(data)
                except OSError:
                    pass

    def wait_connected(self, count: int = 1, timeout: float = 5.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                if len(self._event_conns) >= count:
                    return
            time.sleep(0.01)
        raise TimeoutError("no event socket client")

    def emit(self, *lines: str | bytes) -> None:
        data = b"".join((ln if isinstance(ln, bytes) else ln.encode()) + b"\n" for ln in lines)
        with self._lock:
            conns = list(self._event_conns)
        for conn in conns:
            try:
                conn.sendall(data)
            except OSError:
                pass

    def stop(self) -> None:
        """Like Hyprland exiting: sockets closed and removed."""
        self._stop.set()
        for t in self._threads:
            t.join(2)
        self._threads.clear()
        with self._lock:
            for conn in self._event_conns:
                try:
                    conn.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                conn.close()
            self._event_conns.clear()
        for srv in (self._ev_server, self._rq_server):
            if srv is not None:
                srv.close()
        self.events_path.unlink(missing_ok=True)
        self.requests_path.unlink(missing_ok=True)
