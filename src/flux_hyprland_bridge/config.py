"""Configuration: ``$XDG_CONFIG_HOME/flux-hyprland-bridge/config.toml`` (default ``~/.config/…``), optional.

Only a ``[bridge]`` and a ``[keyboard]`` table are accepted (see ``config.example.toml``). The file is read through one ``O_NOFOLLOW``
file descriptor and must be a regular file of at most 1 MiB, owned by the current user and not group/world-writable.
Error messages name keys only, never values (the mapping may contain web-app domains).
"""

from __future__ import annotations

import errno
import os
import stat
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from flux_hyprland_bridge.bridge.settings import BridgeConfig, SettingsError, parse_bridge
from flux_hyprland_bridge.polymath.device import KeyboardConfig, KeyboardSettingsError, parse_keyboard

APP_DIR = "flux-hyprland-bridge"
CONFIG_NAME = "config.toml"
MAX_CONFIG_BYTES = 1 << 20

__all__ = ["BridgeConfig", "Config", "ConfigError", "KeyboardConfig", "config_path", "load", "parse"]


class ConfigError(ValueError):
    """Invalid configuration; the message names the problem, never a value."""


@dataclass(frozen=True)
class Config:
    bridge: BridgeConfig = field(default_factory=BridgeConfig)
    keyboard: KeyboardConfig = field(default_factory=KeyboardConfig)  # USB reconnect detection
    source: Path | None = None  # file the config was read from (None = defaults only)


def config_path(environ: Mapping[str, str] | None = None) -> Path:
    env = os.environ if environ is None else environ
    value = env.get("XDG_CONFIG_HOME", "")
    base = Path(value) if value and os.path.isabs(value) else Path.home() / ".config"
    return base / APP_DIR / CONFIG_NAME


def _read_private(target: Path) -> tuple[bytes | None, str]:
    """(content, problem); content None + empty problem = file missing."""
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None, ""
    except OSError as err:
        return None, "is a symlink" if err.errno == errno.ELOOP else "not readable"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "not a regular file"
        if st.st_uid != os.getuid():
            return None, "not owned by the current user"
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return None, "group/world-writable"
        chunks: list[bytes] = []
        size = 0
        while chunk := os.read(fd, 65536):
            chunks.append(chunk)
            size += len(chunk)
            if size > MAX_CONFIG_BYTES:
                return None, "too large"
        return b"".join(chunks), ""
    except OSError:
        return None, "not readable"
    finally:
        os.close(fd)


def load(path: Path | None = None, environ: Mapping[str, str] | None = None) -> Config:
    """Read and validate the config; a missing file yields the defaults."""
    target = path if path is not None else config_path(environ)
    raw, problem = _read_private(target)
    if problem:
        raise ConfigError(f"{target}: {problem}")
    if raw is None:
        return Config()
    data: dict[str, Any] | None = None
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        pass
    if data is None:
        # raised outside the except block: the decoder message could quote file content
        raise ConfigError(f"{target}: not valid UTF-8 TOML")
    cfg = parse(data)
    return Config(bridge=cfg.bridge, keyboard=cfg.keyboard, source=target)


def parse(data: Mapping[str, Any]) -> Config:
    """Validate an already decoded TOML document."""
    unknown = set(data) - {"bridge", "keyboard"}
    if unknown:
        raise ConfigError("top level: unknown key(s) " + ", ".join(sorted(unknown)))
    tables: dict[str, Mapping[str, Any]] = {}
    for name in ("bridge", "keyboard"):
        table = data.get(name, {})
        if not isinstance(table, dict):
            raise ConfigError(f"[{name}]: must be a table")
        tables[name] = table
    problem: str | None = None
    bridge: BridgeConfig | None = None
    keyboard: KeyboardConfig | None = None
    try:
        bridge = parse_bridge(tables["bridge"])
        keyboard = parse_keyboard(tables["keyboard"])
    except (SettingsError, KeyboardSettingsError) as err:
        problem = str(err)  # fixed text with key names only
    if bridge is None or keyboard is None:
        raise ConfigError(problem or "config: invalid")
    return Config(bridge=bridge, keyboard=keyboard)
