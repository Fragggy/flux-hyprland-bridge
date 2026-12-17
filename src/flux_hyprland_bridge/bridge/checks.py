"""Health check of the Hyprland side of the bridge (used by `doctor`).

Never prints class names or titles (web-app classes contain domains); the xkb layout code (`de`) is shown.
"""

from __future__ import annotations

import socket
from collections.abc import Callable
from typing import Any

from flux_hyprland_bridge.bridge import hyprland as hypr
from flux_hyprland_bridge.bridge.mapping import ClassMap, MappingError
from flux_hyprland_bridge.bridge.settings import BridgeConfig

OK, WARN, FAIL = "ok", "warn", "fail"


def hyprland_check(
    bridge: BridgeConfig | None = None,
    *,
    finder: Callable[[], hypr.Instance | None] | None = None,
    request: Callable[[hypr.Instance, str], Any] | None = None,
) -> tuple[str, str]:
    """(level, detail): instance found, event socket connectable, request socket answers, current layout, active
    window class plausible and mapped (yes/no), window/class counts, number of mapping entries."""
    settings = bridge if bridge is not None else BridgeConfig()
    find = finder if finder is not None else hypr.find_instance
    ask = request if request is not None else hypr.request
    instance = find()
    if instance is None:
        return WARN, "no Hyprland instance of this user found ($XDG_RUNTIME_DIR/hypr) – the bridge waits for one"
    events_ok = False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(2.0)
            sock.connect(str(instance.events))
            events_ok = True
    except OSError:
        events_ok = False
    events = "ok" if events_ok else "not connectable"
    try:
        devices = ask(instance, "devices")
        active = ask(instance, "activewindow")
        clients = ask(instance, "clients")
    except hypr.HyprError as err:
        return FAIL, f"event socket: {events}, request socket: {err.reason}"
    layout = hypr.layout_from_devices(devices)
    cls = hypr.active_class(active)
    classes = hypr.client_classes(clients)
    windows = len(clients) if isinstance(clients, list) else 0
    try:
        classmap = ClassMap(settings.mapping)
    except MappingError as err:
        return FAIL, f"bridge mapping invalid: {err}"
    mapped = "no focused window" if cls is None else f"mapped: {'yes' if classmap.mapped(cls) else 'no'}"
    detail = (f"event socket: {events}, layout: {layout or 'unknown'}, "
              f"active window class: {'ok' if cls else '-'} ({mapped}), {windows} windows / {len(classes)} classes, "
              f"{len(classmap.table)} mapping entries")
    return (OK if events_ok and layout else WARN), detail
