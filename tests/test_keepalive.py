from __future__ import annotations

import socket
import time
from pathlib import Path
from typing import Any

import pytest

from flux_hyprland_bridge.polymath.client import Backoff, PolymathClient
from flux_hyprland_bridge.polymath.errors import Banned, Denied, NotRunning, PolymathError
from flux_hyprland_bridge.polymath.keepalive import KeepAlive

APP = "flux-hyprland-bridge"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Events:
    def __init__(self) -> None:
        self.log: list[str] = []

    def lost(self, err: PolymathError) -> None:
        self.log.append(f"lost:{type(err).__name__}")

    def regained(self) -> None:
        self.log.append("regained")


@pytest.fixture
def client(mock_keys: Path, mock_polymath: Any) -> PolymathClient:
    key = mock_polymath.add_app(APP)
    return PolymathClient(APP, lambda: key, timeout=2)


def test_transitions_and_backoff(client: PolymathClient, mock_polymath: Any, write_keys) -> None:
    ev = Events()
    ka = KeepAlive(client, interval=1.0, on_lost=ev.lost, on_regained=ev.regained,
                   backoff=Backoff(base=1.0, cap=8.0, jitter=0))
    assert ka.tick() == 1.0
    assert ka.tick() == 1.0
    assert ev.log == ["regained"]

    write_keys(openPort=_free_port())  # Polymath "gone"
    delays = [ka.tick() for _ in range(5)]
    assert delays == [1.0, 2.0, 4.0, 8.0, 8.0]
    assert ev.log == ["regained", "lost:NotRunning"]

    write_keys(openPort=mock_polymath.port)  # back – full state must be re-sent by the consumer
    assert ka.tick() == 1.0
    assert ev.log == ["regained", "lost:NotRunning", "regained"]
    assert ka.backoff.attempt == 0


def test_first_check_failing_reports_lost(write_keys, server_cert: Any) -> None:
    write_keys(openPort=_free_port())
    ev = Events()
    ka = KeepAlive(PolymathClient(APP, lambda: "k"), interval=1.0, on_lost=ev.lost, on_regained=ev.regained)
    assert ka.tick() is not None
    assert ev.log == ["lost:NotRunning"]


def test_unauthorized_is_reported_and_retried(mock_keys: Path, mock_polymath: Any) -> None:
    ev = Events()
    ka = KeepAlive(PolymathClient(APP, lambda: "wrong"), interval=1.0, on_lost=ev.lost)
    assert ka.tick() is not None
    assert ev.log == ["lost:Unauthorized"]


class _Fake403:
    app_name = APP

    def __init__(self, err: PolymathError) -> None:
        self.err, self.calls = err, 0

    def check_auth(self, timeout: float | None = None) -> None:
        self.calls += 1
        raise self.err


@pytest.mark.parametrize("err", [Denied(403), Banned(403)])
def test_403_stops_the_loop(err: PolymathError) -> None:
    fake = _Fake403(err)
    ev = Events()
    ka = KeepAlive(fake, interval=0.01, on_lost=ev.lost)  # type: ignore[arg-type]
    ka.run()  # returns by itself instead of looping
    assert fake.calls == 1 and ka.stopped_by_403
    assert ev.log == [f"lost:{type(err).__name__}"]


def test_broken_callback_does_not_kill_loop(client: PolymathClient) -> None:
    def boom() -> None:
        raise RuntimeError("callback bug")

    ka = KeepAlive(client, interval=1.0, on_regained=boom)
    assert ka.tick() == 1.0


def test_background_thread(client: PolymathClient, mock_polymath: Any) -> None:
    ka = KeepAlive(client, interval=0.05)
    ka.start()
    deadline = time.monotonic() + 3
    while len(mock_polymath.requests_to("/v1/authentication/check")) < 3 and time.monotonic() < deadline:
        time.sleep(0.02)
    ka.stop()
    assert len(mock_polymath.requests_to("/v1/authentication/check")) >= 3
    assert ka.connected is True
    for req in mock_polymath.requests_to("/v1/authentication/check"):
        assert req.headers["user-agent"] == APP


def test_invalid_interval(client: PolymathClient) -> None:
    with pytest.raises(ValueError):
        KeepAlive(client, interval=0)


def test_not_running_type() -> None:
    assert issubclass(NotRunning, PolymathError)
