from __future__ import annotations

import logging
import stat
import threading
from pathlib import Path
from typing import Any

import pytest

from flux_hyprland_bridge.polymath import registration as reg
from flux_hyprland_bridge.polymath.errors import RegistrationRequired
from flux_hyprland_bridge.polymath.keystore import KeystoreUnavailable
from flux_hyprland_bridge.polymath.registration import Outcome, Registrar

APP = "example-app"
REGISTER = "/v1/authentication/register"


class Clock:
    def __init__(self, now: float = 1_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def state(tmp_path: Path) -> Path:
    return tmp_path / "state" / "flux-hyprland-bridge"


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def registrar(mock_keys: Path, fake_keystore: Any, state: Path, clock: Clock) -> Registrar:
    return Registrar(APP, keystore=fake_keystore, state_dir=state, timeout=5, clock=clock)


# --- service mode: ensure() never opens the dialog ----------------------------------------------------------


def test_ok_when_key_valid(registrar: Registrar, mock_polymath: Any, fake_keystore: Any) -> None:
    fake_keystore.keys[APP] = mock_polymath.add_app(APP)
    assert registrar.missing_reason() is None
    assert registrar.ensure() is Outcome.OK
    assert mock_polymath.requests_to(REGISTER) == []


def test_ensure_without_key_notifies_and_raises(
    registrar: Registrar, mock_polymath: Any, no_real_helpers: list, state: Path
) -> None:
    mock_polymath.register_mode = "allow"  # even an user who would click Allow is never asked by a service
    with pytest.raises(RegistrationRequired) as info:
        registrar.ensure()
    assert info.value.reason == "no key in keyring" and not info.value.blocked
    assert mock_polymath.requests_to(REGISTER) == []
    assert no_real_helpers == [
        ("Flux Keyboard", "Polymath access missing – run in a terminal: flux-hyprland-bridge register")
    ]
    marker = state / f"registration-notified-{APP}"
    assert stat.S_IMODE(marker.stat().st_mode) == 0o600
    assert stat.S_IMODE(state.stat().st_mode) == 0o700


def test_notification_cooldown(registrar: Registrar, mock_polymath: Any, no_real_helpers: list, clock: Clock) -> None:
    for _ in range(5):  # a service loop calling ensure() repeatedly
        with pytest.raises(RegistrationRequired):
            registrar.ensure()
    assert len(no_real_helpers) == 1
    clock.now += 3599
    with pytest.raises(RegistrationRequired):
        registrar.ensure()
    assert len(no_real_helpers) == 1
    clock.now += 2
    with pytest.raises(RegistrationRequired):
        registrar.ensure()
    assert len(no_real_helpers) == 2
    assert mock_polymath.requests_to(REGISTER) == []


def test_ensure_logs_only_on_notify_or_state_change(
    registrar: Registrar,
    mock_polymath: Any,
    fake_keystore: Any,
    clock: Clock,
    state: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, logger="flux_hyprland_bridge.polymath.registration")

    def warnings() -> int:
        return sum(r.levelno == logging.WARNING and "needs registration" in r.getMessage() for r in caplog.records)

    for _ in range(10):  # polling service, nothing changes
        with pytest.raises(RegistrationRequired):
            registrar.ensure()
    assert warnings() == 1

    reg.mark_denied(APP, Outcome.DENIED, state)  # state change: denied marker appears
    for _ in range(5):
        with pytest.raises(RegistrationRequired):
            registrar.ensure()
    assert warnings() == 2

    clock.now += 3601  # cooldown over -> notification sent -> logged once
    for _ in range(5):
        with pytest.raises(RegistrationRequired):
            registrar.ensure()
    assert warnings() == 3

    reg.clear_denied(APP, state)
    fake_keystore.keys[APP] = mock_polymath.add_app(APP)  # ok again
    assert registrar.ensure() is Outcome.OK
    assert registrar.ensure() is Outcome.OK
    fake_keystore.keys.pop(APP)  # ok -> required: logged again
    with pytest.raises(RegistrationRequired):
        registrar.ensure()
    assert warnings() == 4
    assert sum("accepted again" in r.getMessage() for r in caplog.records) == 1


def test_cooldown_survives_new_registrar(
    mock_keys: Path, fake_keystore: Any, state: Path, clock: Clock, no_real_helpers: list
) -> None:
    for _ in range(3):  # e.g. service restarts by systemd
        with pytest.raises(RegistrationRequired):
            Registrar(APP, keystore=fake_keystore, state_dir=state, clock=clock).ensure()
    assert len(no_real_helpers) == 1


def test_clock_going_backwards_notifies_again(registrar: Registrar, no_real_helpers: list, clock: Clock) -> None:
    with pytest.raises(RegistrationRequired):
        registrar.ensure()
    clock.now -= 10_000
    with pytest.raises(RegistrationRequired):
        registrar.ensure()
    assert len(no_real_helpers) == 2


def test_rejected_key_raises(registrar: Registrar, mock_polymath: Any, fake_keystore: Any) -> None:
    mock_polymath.add_app(APP)
    fake_keystore.keys[APP] = "stale-synthetic-key"
    with pytest.raises(RegistrationRequired) as info:
        registrar.ensure()
    assert info.value.reason == "key rejected by Polymath"
    assert mock_polymath.requests_to(REGISTER) == []


def test_app_missing_from_keys_json(mock_keys: Path, mock_polymath: Any, fake_keystore: Any, state: Path) -> None:
    bridge = "flux-hyprland-bridge"  # not in the fixture's apiKeys
    fake_keystore.keys[bridge] = mock_polymath.add_app(bridge)
    r = Registrar(bridge, keystore=fake_keystore, state_dir=state)
    assert r.missing_reason() == "app not in Polymath's key list"


def test_keystore_unavailable_propagates(registrar: Registrar, fake_keystore: Any) -> None:
    fake_keystore.unavailable = True
    with pytest.raises(KeystoreUnavailable):
        registrar.ensure()


# --- CLI mode: register() -----------------------------------------------------------------------------------------


def test_register_stores_key(
    registrar: Registrar, mock_polymath: Any, fake_keystore: Any, no_real_helpers: list, state: Path
) -> None:
    with pytest.raises(RegistrationRequired):
        registrar.ensure()  # leaves a notified marker
    mock_polymath.register_mode = "allow"
    assert registrar.register() is Outcome.REGISTERED
    assert fake_keystore.keys[APP] == mock_polymath.api_keys[APP]
    assert no_real_helpers[-1] == ("Flux Keyboard", f"Open Polymath and allow access ({APP})")
    (req,) = mock_polymath.requests_to(REGISTER)
    assert req.headers["user-agent"] == APP and "authorization" not in req.headers
    assert not reg.is_blocked(APP, state)
    assert not (state / f"registration-notified-{APP}").exists()
    assert registrar.ensure() is Outcome.OK


def test_register_blocks_until_owner_answers(registrar: Registrar, mock_polymath: Any) -> None:
    result: dict[str, Outcome] = {}
    t = threading.Thread(target=lambda: result.setdefault("o", registrar.register()))
    t.start()
    mock_polymath.wait_for_register()
    assert t.is_alive()
    mock_polymath.answer_register(True)
    t.join(5)
    assert result["o"] is Outcome.REGISTERED


def test_denied_writes_marker_and_services_stay_quiet(
    registrar: Registrar, mock_polymath: Any, fake_keystore: Any, state: Path
) -> None:
    mock_polymath.register_mode = "deny"
    assert registrar.register() is Outcome.DENIED
    marker = state / f"registration-denied-{APP}"
    assert marker.read_text() == "denied\n"
    assert stat.S_IMODE(marker.stat().st_mode) == 0o600
    assert APP not in fake_keystore.keys
    for _ in range(3):
        with pytest.raises(RegistrationRequired) as info:
            registrar.ensure()
        assert info.value.blocked
    assert len(mock_polymath.requests_to(REGISTER)) == 1


def test_banned_writes_marker(registrar: Registrar, mock_polymath: Any, state: Path) -> None:
    mock_polymath.banned.add(APP)
    assert registrar.register() is Outcome.BANNED
    assert (state / f"registration-denied-{APP}").read_text() == "banned\n"


def test_successful_register_clears_denied_marker(registrar: Registrar, mock_polymath: Any, state: Path) -> None:
    reg.mark_denied(APP, Outcome.DENIED, state)
    mock_polymath.register_mode = "allow"
    assert registrar.register() is Outcome.REGISTERED
    assert not reg.is_blocked(APP, state)


def test_timeout_no_marker(mock_keys: Path, mock_polymath: Any, fake_keystore: Any, state: Path) -> None:
    r = Registrar(APP, keystore=fake_keystore, state_dir=state, timeout=0.3)
    assert r.register() is Outcome.TIMEOUT
    assert not reg.is_blocked(APP, state)
    mock_polymath.wait_for_register()
    mock_polymath.answer_register(False)


def test_register_logs_no_key(
    registrar: Registrar, mock_polymath: Any, fake_keystore: Any, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    mock_polymath.register_mode = "allow"
    registrar.register()
    key = fake_keystore.keys[APP]
    assert "registered" in caplog.text
    assert key not in caplog.text and "Bearer" not in caplog.text and '"message"' not in caplog.text


def test_invalid_app_name(state: Path) -> None:
    with pytest.raises(ValueError):
        reg.is_blocked("../escape", state)
