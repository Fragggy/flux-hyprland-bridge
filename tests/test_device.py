"""Keyboard USB reconnect detection (`polymath.device`) against a fake sysfs tree."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from fake_sysfs import KEYBOARD, OTHER, SECOND, FakeUsb
from flux_hyprland_bridge.polymath import device
from flux_hyprland_bridge.polymath.device import KeyboardConfig, KeyboardSettingsError, KeyboardWatch, parse_keyboard

SETTLE = 8.0
MIN_INTERVAL = 60.0


class Mono:
    def __init__(self) -> None:
        self.now = 500.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def usb(tmp_path: Path) -> FakeUsb:
    return FakeUsb(tmp_path / "sys" / "bus" / "usb" / "devices")


@pytest.fixture
def mono() -> Mono:
    return Mono()


def make_watch(usb: FakeUsb, mono: Mono, **kw: float) -> KeyboardWatch:
    return KeyboardWatch(
        KeyboardConfig().usb_devices, root=usb.root, settle=kw.get("settle", SETTLE),
        min_interval=kw.get("min_interval", MIN_INTERVAL), poll_interval=kw.get("poll_interval", 1.0), monotonic=mono,
    )


REPORTS: list[float] = []


def run(watch: KeyboardWatch, mono: Mono, seconds: float, step: float = 1.0) -> int:
    """Poll for `seconds` (one poll per `step`); returns the number of reported reconnects (times in REPORTS)."""
    reports = 0
    end = mono.now + seconds
    while mono.now < end:
        if watch.poll():
            reports += 1
            REPORTS.append(mono.now)
        mono.now += step
    return reports


# --- config -------------------------------------------------------------------------------------------------------


def test_defaults_watch_both_flux_devices() -> None:
    cfg = parse_keyboard({})
    assert cfg.usb_devices == (KEYBOARD, SECOND) and cfg.enabled and cfg.reconnect_settle == SETTLE


def test_parse_keyboard_values() -> None:
    cfg = parse_keyboard({"usb_devices": [" ABCD:0001 ", "abcd:0001", "3761:4015"], "reconnect_settle": 3})
    assert cfg.usb_devices == (OTHER, KEYBOARD) and cfg.reconnect_settle == 3.0
    off = parse_keyboard({"usb_devices": []})
    assert not off.enabled and KeyboardWatch.from_config(off) is None


@pytest.mark.parametrize(
    "table",
    [
        {"usb_devices": "3761:4015"},
        {"usb_devices": ["3761-4015"]},
        {"usb_devices": ["XXXX:XXXX"]},
        {"usb_devices": [3761]},
        {"usb_devices": ["3761:4015"] * 9},
        {"reconnect_settle": -1},
        {"reconnect_settle": True},
        {"reconnect_settle": 61},
        {"usb_path": "5-1.1"},
    ],
)
def test_parse_keyboard_rejects(table: dict[str, object]) -> None:
    with pytest.raises(KeyboardSettingsError) as info:
        parse_keyboard(table)
    assert "keyboard" in str(info.value)


# --- scan ---------------------------------------------------------------------------------------------------------


def test_scan_matches_ids_only(usb: FakeUsb) -> None:
    usb.keyboard()
    found = device.scan([KEYBOARD, SECOND], usb.root)
    assert found is not None and {name for name, _bus, _dev in found} == {"5-1.1", "5-1.4"}
    # another port: still found (matched by VID:PID, never by the path)
    usb.unplug("5-1.1")
    usb.plug("5-2.3", KEYBOARD)
    found = device.scan([KEYBOARD], usb.root)
    assert found is not None and {name for name, _bus, _dev in found} == {"5-2.3"}


def test_scan_unreadable_root(tmp_path: Path) -> None:
    assert device.scan([KEYBOARD], tmp_path / "missing") is None


# --- watch --------------------------------------------------------------------------------------------------------


def test_replug_reports_once_after_settle(usb: FakeUsb, mono: Mono, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, logger="flux_hyprland_bridge")
    usb.keyboard()
    watch = make_watch(usb, mono)
    assert run(watch, mono, 30) == 0  # baseline: never reported
    assert watch.connected is True
    usb.unplug_keyboard()
    assert run(watch, mono, 24) == 0 and watch.connected is False
    usb.keyboard()
    assert run(watch, mono, SETTLE - 1) == 0  # Polymath gets its settle time
    assert run(watch, mono, 2) == 1
    assert run(watch, mono, 300) == 0  # once per reconnect
    infos = [r.getMessage() for r in caplog.records if r.levelno >= logging.INFO]
    assert len([m for m in infos if "disconnected" in m]) == 1
    assert len([m for m in infos if "keyboard connected" in m]) == 1
    for secret in ("3761", "4015", "0104", "5-1", str(usb.root)):
        assert secret not in caplog.text  # no IDs, ports or paths in the logs


def test_fast_replug_seen_as_devnum_change(usb: FakeUsb, mono: Mono) -> None:
    usb.keyboard()
    watch = make_watch(usb, mono, poll_interval=3.0)
    assert run(watch, mono, 10) == 0
    usb.unplug_keyboard()
    usb.keyboard()  # between two polls: same names, new devnums
    assert run(watch, mono, SETTLE + 4) == 1


def test_second_device_alone_counts(usb: FakeUsb, mono: Mono) -> None:
    usb.keyboard()
    watch = make_watch(usb, mono)
    run(watch, mono, 5)
    usb.unplug("5-1.4")
    run(watch, mono, 5)
    usb.plug("5-1.4", SECOND)
    assert run(watch, mono, SETTLE + 2) == 1


def test_same_devnum_back_after_a_gap_still_counts(usb: FakeUsb, mono: Mono) -> None:
    devnum = usb.plug("5-1.1", KEYBOARD)
    watch = make_watch(usb, mono)
    run(watch, mono, 5)
    usb.unplug("5-1.1")
    run(watch, mono, 5)
    usb.plug("5-1.1", KEYBOARD, devnum=devnum)
    assert run(watch, mono, SETTLE + 2) == 1


def test_appearing_after_start_counts(usb: FakeUsb, mono: Mono) -> None:
    watch = make_watch(usb, mono)
    assert run(watch, mono, 5) == 0 and watch.connected is False
    usb.keyboard()
    assert run(watch, mono, SETTLE + 2) == 1


def test_unrelated_devices_are_ignored(usb: FakeUsb, mono: Mono) -> None:
    usb.keyboard()
    watch = make_watch(usb, mono)
    run(watch, mono, 5)
    usb.unplug("5-1")
    usb.plug("5-1", OTHER)
    usb.plug("3-2", OTHER)
    assert run(watch, mono, 60) == 0


def test_flapping_device_does_not_cause_a_resync_storm(
    usb: FakeUsb, mono: Mono, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="flux_hyprland_bridge")
    usb.keyboard()
    watch = make_watch(usb, mono)
    run(watch, mono, 5)
    caplog.clear()
    reports = 0
    for _ in range(30):  # a loose cable: gone and back every 3 s for 3 minutes
        usb.unplug_keyboard()
        reports += run(watch, mono, 3)
        usb.keyboard()
        reports += run(watch, mono, 3)
    assert reports == 0  # never stable for the settle time
    assert run(watch, mono, SETTLE + 2) == 1  # one resync once it is stable
    assert len(caplog.records) == 2  # one "disconnected" and one "connected" line for the whole episode


def test_min_interval_defers_but_never_drops(usb: FakeUsb, mono: Mono) -> None:
    usb.keyboard()
    watch = make_watch(usb, mono)
    run(watch, mono, 5)
    usb.unplug_keyboard()
    usb.keyboard()
    assert run(watch, mono, SETTLE + 2) == 1
    first = REPORTS[-1]
    usb.unplug_keyboard()
    usb.keyboard()  # a second replug shortly after the first resync
    assert run(watch, mono, first + MIN_INTERVAL - mono.now) == 0  # deferred
    assert run(watch, mono, 3) == 1  # … and reported once the interval has passed
    assert REPORTS[-1] - first == pytest.approx(MIN_INTERVAL, abs=1.0)
    assert run(watch, mono, 300) == 0


def test_unreadable_sysfs_warns_once(tmp_path: Path, mono: Mono, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="flux_hyprland_bridge")
    watch = KeyboardWatch([KEYBOARD], root=tmp_path / "missing", monotonic=mono, poll_interval=1.0)
    assert run(watch, mono, 30) == 0 and watch.connected is None
    assert len([r for r in caplog.records if r.levelno == logging.WARNING]) == 1


def test_poll_interval_limits_scans(usb: FakeUsb, mono: Mono, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[float] = []
    real = device.scan

    def counting(*args: object, **kw: object) -> object:
        calls.append(mono.now)
        return real(*args, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(device, "scan", counting)
    watch = make_watch(usb, mono, poll_interval=3.0)
    run(watch, mono, 30, step=0.5)
    assert len(calls) == 10


def test_invalid_ids_rejected() -> None:
    with pytest.raises(ValueError):
        KeyboardWatch([("3761", "40150")])

