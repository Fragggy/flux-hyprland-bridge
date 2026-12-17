"""The bridge's `[bridge]` settings: dataclass + validation of the decoded TOML table (stdlib only).

Error messages name the offending key only, never a value (the mapping may contain web-app domains).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from flux_hyprland_bridge.bridge.mapping import MappingError, parse_table

KEYS = frozenset({"debounce_ms", "send_processes", "send_layout", "send_unmapped", "mapping"})


class SettingsError(ValueError):
    """Invalid `[bridge]` table; `str()` is a fixed text with key names only."""


@dataclass(frozen=True)
class BridgeConfig:
    """Hyprland → Polymath detection overrides."""

    debounce_ms: int = 150  # focus/layout changes are sent after this quiet time (rapid Alt-Tab sends one update)
    send_processes: bool = True  # `updateProcesses` with the window classes (Polymath's app picker list)
    send_layout: bool = True  # `updateInputLanguage` with the xkb layout (e.g. `de`)
    # false = the mapping is an allowlist – only mapped classes are sent (active app and process list); other
    # apps are reported as a fixed placeholder. true = every class is sent (needed for Polymath's app picker).
    send_unmapped: bool = True
    # Window class -> process name, merged over bridge/mapping.toml.
    mapping: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))


def parse_bridge(t: Mapping[str, Any], section: str = "bridge") -> BridgeConfig:
    """Validate a decoded `[bridge]` table; raises SettingsError."""
    unknown = set(t) - KEYS
    if unknown:
        raise SettingsError(f"[{section}]: unknown key(s) " + ", ".join(sorted(unknown)))
    d = BridgeConfig()
    mapping: dict[str, str] = {}
    problem: str | None = None
    if "mapping" in t:
        try:
            mapping = parse_table(t["mapping"], f"[{section}.mapping]")
        except MappingError as err:
            problem = str(err)  # fixed text, never a value
    if problem is not None:
        raise SettingsError(problem)
    debounce = t.get("debounce_ms", d.debounce_ms)
    if isinstance(debounce, bool) or not isinstance(debounce, int):
        raise SettingsError(f"{section}.debounce_ms: must be an integer")
    if not 0 <= debounce <= 2000:
        raise SettingsError(f"{section}.debounce_ms: must be 0–2000")
    flags: dict[str, bool] = {}
    for key in ("send_processes", "send_layout", "send_unmapped"):
        value = t.get(key, getattr(d, key))
        if not isinstance(value, bool):
            raise SettingsError(f"{section}.{key}: must be true or false")
        flags[key] = value
    return BridgeConfig(debounce_ms=debounce, mapping=MappingProxyType(mapping), **flags)
