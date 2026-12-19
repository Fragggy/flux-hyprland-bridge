"""Flux keyboard USB reconnect detection via sysfs (stdlib only, read-only).

After the keyboard is unplugged and plugged in again while Polymath keeps running, Polymath still answers API calls
with 2xx, but the keyboard can keep showing stale state (observed 2026-12-19). Polymath's API offers no connection
signal, so `KeyboardWatch` polls `/sys/bus/usb/devices/*/idVendor` / `idProduct` every few seconds and reports a
*settled reconnect*; the caller then re-sends its full state.

- Devices are matched by `VID:PID` only, never by the port path (it depends on the port used). Every matching
  device contributes `(sysfs name, busnum, devnum)` to a fingerprint – the kernel assigns a new `devnum` on every
  enumeration, so a fast replug between two polls is still seen.
- A reconnect is: a matching device reappears after disappearing, a new matching device appears, or a fingerprint
  entry changes (new `devnum`). It is reported once the fingerprint has been stable for `settle` seconds (Polymath
  needs a moment to reconnect itself; flapping restarts the timer) and at most once per `min_interval` seconds (a
  reconnect within that interval is deferred, never dropped). The first scan is the baseline and never reports.
- Logs carry state changes only – no IDs, paths or device numbers.
"""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

SYSFS_USB = Path("/sys/bus/usb/devices")
# Flux keyboard (`3761:4015`) and the second Flux USB device behind the same hub (`3761:0104`); both re-enumerate
# when the keyboard is replugged (observed 2026-12-19).
DEFAULT_DEVICES: tuple[str, ...] = ("3761:4015", "3761:0104")
DEFAULT_SETTLE = 8.0  # seconds the device set must be stable before a reconnect is reported
DEFAULT_MIN_INTERVAL = 60.0  # at most one reported reconnect per this many seconds
DEFAULT_POLL = 3.0  # seconds between sysfs scans
MAX_DEVICES = 8

KEYS = frozenset({"usb_devices", "reconnect_settle"})
_DEVICE_RE = re.compile(r"([0-9a-f]{4}):([0-9a-f]{4})")
_HEX4_RE = re.compile(r"[0-9a-f]{4}")
_NAME_RE = re.compile(r"[0-9]+-[0-9.]+")  # USB devices ("5-1.1"); interfaces ("5-1.1:1.0") and roots ("usb5") skipped

UsbId = tuple[str, str]  # (vendor, product), 4 lower-case hex digits each
Connection = tuple[str, int, int]  # (sysfs name, busnum, devnum)
Fingerprint = frozenset[Connection]


class KeyboardSettingsError(ValueError):
    """Invalid `[keyboard]` table; `str()` is a fixed text with key names only."""


@dataclass(frozen=True)
class KeyboardConfig:
    """`[keyboard]`: which USB devices mark "the keyboard is connected". An empty list turns detection off."""

    usb_devices: tuple[UsbId, ...] = tuple((d[:4], d[5:]) for d in DEFAULT_DEVICES)
    reconnect_settle: float = DEFAULT_SETTLE

    @property
    def enabled(self) -> bool:
        return bool(self.usb_devices)


def parse_keyboard(t: Mapping[str, Any], section: str = "keyboard") -> KeyboardConfig:
    """Validate a decoded `[keyboard]` table; raises KeyboardSettingsError."""
    unknown = set(t) - KEYS
    if unknown:
        raise KeyboardSettingsError(f"[{section}]: unknown key(s) " + ", ".join(sorted(unknown)))
    d = KeyboardConfig()
    devices = d.usb_devices
    if "usb_devices" in t:
        raw = t["usb_devices"]
        if not isinstance(raw, list) or len(raw) > MAX_DEVICES:
            raise KeyboardSettingsError(f"{section}.usb_devices: must be a list of at most {MAX_DEVICES} entries")
        parsed: list[UsbId] = []
        for item in raw:
            match = _DEVICE_RE.fullmatch(item.strip().lower()) if isinstance(item, str) else None
            if match is None:
                raise KeyboardSettingsError(f'{section}.usb_devices: entries must be "VID:PID" (4 hex digits each)')
            if (match[1], match[2]) not in parsed:
                parsed.append((match[1], match[2]))
        devices = tuple(parsed)
    settle = t.get("reconnect_settle", d.reconnect_settle)
    if isinstance(settle, bool) or not isinstance(settle, (int, float)) or not 0 <= settle <= 60:
        raise KeyboardSettingsError(f"{section}.reconnect_settle: must be a number of seconds, 0–60")
    return KeyboardConfig(usb_devices=devices, reconnect_settle=float(settle))


def _read_attr(path: Path, limit: int = 32) -> str | None:
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode("ascii", errors="replace").strip()
    except OSError:
        return None


def scan(devices: Sequence[UsbId], root: Path = SYSFS_USB) -> Fingerprint | None:
    """Connections of all present devices matching `devices`; None if `root` cannot be listed."""
    wanted = set(devices)
    try:
        entries = [e for e in root.iterdir() if _NAME_RE.fullmatch(e.name)]
    except OSError:
        return None
    found: set[Connection] = set()
    for entry in entries:
        vendor, product = _read_attr(entry / "idVendor"), _read_attr(entry / "idProduct")
        if vendor is None or product is None:
            continue  # gone meanwhile / unreadable
        if (vendor.lower(), product.lower()) not in wanted:
            continue
        busnum, devnum = _read_attr(entry / "busnum"), _read_attr(entry / "devnum")
        if busnum is None or devnum is None or not busnum.isdigit() or not devnum.isdigit():
            continue
        found.add((entry.name, int(busnum), int(devnum)))
    return frozenset(found)


class KeyboardWatch:
    """Poll from one loop: `poll()` returns True once per settled reconnect (see module doc). Not thread-safe."""

    def __init__(
        self,
        devices: Sequence[UsbId],
        *,
        root: Path = SYSFS_USB,
        settle: float = DEFAULT_SETTLE,
        min_interval: float = DEFAULT_MIN_INTERVAL,
        poll_interval: float = DEFAULT_POLL,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        for vendor, product in devices:
            if not (_HEX4_RE.fullmatch(vendor) and _HEX4_RE.fullmatch(product)):
                raise ValueError("USB IDs must be 4 lower-case hex digits")
        self.devices = tuple(devices)
        self.root = root
        self.settle = settle
        self.min_interval = min_interval
        self.poll_interval = poll_interval
        self._monotonic = monotonic
        self._next_poll: float | None = None
        self._baseline: Fingerprint | None = None  # state at the last report (or the first scan)
        self._seen: Fingerprint | None = None  # last scan
        self._changed_at = 0.0  # when `_seen` last changed
        self._dropped = False  # a baseline device vanished since the last report
        self._last_report: float | None = None
        self._unreadable = False
        self._logged_drop = self._logged_return = False

    @classmethod
    def from_config(cls, cfg: KeyboardConfig, **kw: Any) -> KeyboardWatch | None:
        """The watch for `cfg`, or None if detection is off (empty device list)."""
        if not cfg.enabled:
            return None
        return cls(cfg.usb_devices, settle=cfg.reconnect_settle, **kw)

    @property
    def connected(self) -> bool | None:
        """Any matching device present at the last scan (None = not scanned / sysfs unreadable)."""
        return None if self._seen is None else bool(self._seen)

    def poll(self) -> bool:
        now = self._monotonic()
        if self._next_poll is not None and now < self._next_poll:
            return self._due(now)
        self._next_poll = now + self.poll_interval
        current = scan(self.devices, self.root)
        if current is None:
            if not self._unreadable:
                self._unreadable = True
                log.warning("keyboard reconnect detection unavailable: USB device list not readable")
            return False
        if self._unreadable:
            self._unreadable = False
            log.info("keyboard reconnect detection: USB device list readable again")
        if self._baseline is None:
            self._baseline = self._seen = current
            log.info("keyboard reconnect detection on (%s)", "device present" if current else "device not present")
            return False
        if current != self._seen:
            if self._baseline - current:
                self._dropped = True
            self._seen, self._changed_at = current, now
            # one line each per episode (until the next report), not one per flap
            if not current and not self._logged_drop:
                self._logged_drop = True
                log.info("keyboard disconnected (USB)")
            elif current and self._pending() and not self._logged_return:
                self._logged_return = True
                log.info("keyboard connected (USB) – full resync after %.0f s settle time", self.settle)
        return self._due(now)

    def _pending(self) -> bool:
        """A reconnect is waiting to be reported."""
        seen = self._seen
        return bool(seen) and self._baseline is not None and (seen != self._baseline or self._dropped)

    def _due(self, now: float) -> bool:
        if not self._pending():
            return False
        if now - self._changed_at < self.settle:
            return False
        if self._last_report is not None and now - self._last_report < self.min_interval:
            return False  # deferred, not dropped
        self._baseline, self._dropped, self._last_report = self._seen, False, now
        self._logged_drop = self._logged_return = False
        log.debug("keyboard reconnect settled")
        return True


__all__ = [
    "DEFAULT_DEVICES",
    "KeyboardConfig",
    "KeyboardSettingsError",
    "KeyboardWatch",
    "SYSFS_USB",
    "parse_keyboard",
    "scan",
]
