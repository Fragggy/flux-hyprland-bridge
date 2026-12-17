"""Window class → process name for Polymath (defaults in `mapping.toml`, user overrides in `[bridge.mapping]`)."""

from __future__ import annotations

import tomllib
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType

from flux_hyprland_bridge.bridge.hyprland import valid_class

DEFAULTS_FILE = Path(__file__).with_name("mapping.toml")
MAX_ENTRIES = 512


class MappingError(ValueError):
    """Invalid mapping file/table; the message names the problem, never a value."""


def parse_table(table: object, where: str) -> dict[str, str]:
    """Validate a class → name table: both sides must pass `valid_class`."""
    if not isinstance(table, Mapping):
        raise MappingError(f"{where}: must be a table")
    if len(table) > MAX_ENTRIES:
        raise MappingError(f"{where}: more than {MAX_ENTRIES} entries")
    result: dict[str, str] = {}
    for key, value in table.items():
        if valid_class(key) is None or valid_class(value) is None:
            raise MappingError(f"{where}: entries must be window classes / process names (≤ 128 safe chars)")
        result[key] = value
    return result


def load_defaults(path: Path = DEFAULTS_FILE) -> dict[str, str]:
    data: dict[str, object] | None = None
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        data = None
    if data is None:
        raise MappingError(f"{path.name}: not readable TOML")
    unknown = set(data) - {"classes"}
    if unknown:
        raise MappingError(f"{path.name}: unknown section(s) " + ", ".join(sorted(unknown)))
    return parse_table(data.get("classes", {}), f"{path.name} [classes]")


class ClassMap:
    """`resolve(cls)`: user override, else default entry, else the class itself."""

    def __init__(self, overrides: Mapping[str, str] | None = None, defaults: Mapping[str, str] | None = None) -> None:
        merged = dict(load_defaults() if defaults is None else defaults)
        merged.update(overrides or {})
        self.table: Mapping[str, str] = MappingProxyType(merged)

    def resolve(self, cls: str) -> str:
        return self.table.get(cls, cls)

    def mapped(self, cls: str) -> bool:
        return cls in self.table
