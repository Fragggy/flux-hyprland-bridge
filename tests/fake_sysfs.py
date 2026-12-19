"""A fake `/sys/bus/usb/devices` tree under tmp_path (plain directories with the attribute files the watch reads)."""

from __future__ import annotations

import shutil
from pathlib import Path

KEYBOARD = ("3761", "4015")  # default [keyboard] usb_devices entries (public USB IDs)
SECOND = ("3761", "0104")
OTHER = ("abcd", "0001")  # synthetic, never matched


class FakeUsb:
    def __init__(self, root: Path) -> None:
        self.root = root
        root.mkdir(parents=True, exist_ok=True)
        self._next_devnum = 10
        # noise the scanner must skip: a root hub and an interface directory
        self.plug("usb5", ("1d6b", "0002"))
        (root / "5-1.1:1.0").mkdir(exist_ok=True)

    def plug(self, name: str, ids: tuple[str, str], *, busnum: int = 5, devnum: int | None = None) -> int:
        """Add (or replace) a device; returns its devnum (a new one per call unless given)."""
        if devnum is None:
            devnum = self._next_devnum
            self._next_devnum += 1
        entry = self.root / name
        entry.mkdir(exist_ok=True)
        (entry / "idVendor").write_text(ids[0] + "\n")
        (entry / "idProduct").write_text(ids[1] + "\n")
        (entry / "busnum").write_text(f"{busnum}\n")
        (entry / "devnum").write_text(f"{devnum}\n")
        return devnum

    def unplug(self, name: str) -> None:
        shutil.rmtree(self.root / name, ignore_errors=True)

    def keyboard(self) -> None:
        """Plug the keyboard and the second device behind a hub (new devnums – a fresh enumeration)."""
        self.plug("5-1", OTHER)
        self.plug("5-1.1", KEYBOARD)
        self.plug("5-1.4", SECOND)

    def unplug_keyboard(self) -> None:
        for name in ("5-1.1", "5-1.4", "5-1"):
            self.unplug(name)
