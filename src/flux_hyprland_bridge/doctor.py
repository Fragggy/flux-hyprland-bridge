"""`flux-hyprland-bridge doctor`: health checks. Output is booleans, counts, status codes and fixed reasons only –
never keys, digests, keys.json content, window classes or titles."""

from __future__ import annotations

import enum
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from flux_hyprland_bridge import config as app_config
from flux_hyprland_bridge.bridge.checks import hyprland_check
from flux_hyprland_bridge.bridge.service import APP
from flux_hyprland_bridge.polymath import config as pconfig
from flux_hyprland_bridge.polymath import registration as reg
from flux_hyprland_bridge.polymath.client import HOST, TLS_SERVER_NAME, PolymathClient
from flux_hyprland_bridge.polymath.errors import CertRejected, PolymathError, Unauthorized
from flux_hyprland_bridge.polymath.keystore import Keystore, KeystoreError, SecretToolKeystore

FORBIDDEN_FLAGS = {"apiNetworkAccess"}  # the API should stay on localhost


class Level(enum.IntEnum):
    OK = 0
    WARN = 1
    FAIL = 2


@dataclass(frozen=True)
class Check:
    name: str
    level: Level
    detail: str


def run(
    *,
    keys_path: Path | None = None,
    home: Path | None = None,
    keystore: Keystore | None = None,
    state_dir: Path | None = None,
    timeout: float = 5.0,
) -> list[Check]:
    checks: list[Check] = []
    conf: app_config.Config | None = None
    try:
        conf = app_config.load()
        checks.append(Check("config", Level.OK, f"{conf.source or 'no config file – defaults in use'}"))
    except app_config.ConfigError as err:
        checks.append(Check("config", Level.FAIL, str(err)))
    checks.extend(polymath_checks(keys_path=keys_path, home=home, keystore=keystore, state_dir=state_dir,
                                  timeout=timeout))
    checks.extend(bridge_checks(conf))
    return checks


def polymath_checks(
    *,
    keys_path: Path | None = None,
    home: Path | None = None,
    keystore: Keystore | None = None,
    state_dir: Path | None = None,
    timeout: float = 5.0,
) -> list[Check]:
    checks: list[Check] = []
    cfg: pconfig.PolymathConfig | None = None
    try:
        cfg = pconfig.load(APP, keys_path, home=home)
    except CertRejected as err:
        checks.append(Check("cert", Level.FAIL, err.reason or "rejected"))
    except PolymathError as err:
        checks.append(Check("keys.json", Level.FAIL, err.reason or type(err).__name__))
    if cfg is None:
        return checks
    checks.append(Check("keys.json", Level.OK, f"found, port {cfg.port}, cert checked"))
    if not cfg.api_active:
        checks.append(Check("api active", Level.FAIL, "the Flux API is off in Polymath's settings"))
        return checks
    forbidden = sorted(FORBIDDEN_FLAGS & set(cfg.permissions.granted()))
    if forbidden:
        checks.append(Check("permissions", Level.WARN, "network access to the API is on: " + ", ".join(forbidden)))
    probe = PolymathClient(APP, keys_path=keys_path, home=home, timeout=timeout)
    try:
        probe.ping()
    except PolymathError as err:
        checks.append(Check("api reachable", Level.FAIL, str(err)))
        return checks
    checks.append(Check("api reachable", Level.OK, f"{HOST}:{cfg.port}, TLS verified against the pinned cert as "
                                                   f"{TLS_SERVER_NAME}"))
    store = keystore if keystore is not None else SecretToolKeystore()
    try:
        has_key = store.lookup(APP) is not None  # the value itself is discarded immediately
    except KeystoreError as err:
        checks.append(Check("api key", Level.FAIL, f"keyring unavailable ({err.reason})"))
        return checks
    blocked = ", denied before" if reg.is_blocked(APP, state_dir) else ""
    if not has_key:
        checks.append(Check("api key", Level.WARN, f"not registered{blocked} – run 'flux-hyprland-bridge register'"))
        return checks
    client = PolymathClient(APP, lambda: store.lookup(APP), keys_path=keys_path, home=home, timeout=timeout)
    try:
        client.check_auth()
    except Unauthorized as err:
        checks.append(Check("api key", Level.FAIL, f"{err}{blocked} – run 'flux-hyprland-bridge register'"))
        return checks
    except PolymathError as err:
        checks.append(Check("api key", Level.FAIL, str(err)))
        return checks
    checks.append(Check("api key", Level.OK, f"in keyring, in keys.json: {'yes' if cfg.app_registered else 'no'}, "
                                             "auth/check ok"))
    return checks


def bridge_checks(cfg: object | None = None) -> list[Check]:
    bridge = cfg.bridge if isinstance(cfg, app_config.Config) else app_config.BridgeConfig()
    level, detail = hyprland_check(bridge)
    return [Check("hyprland", {"ok": Level.OK, "warn": Level.WARN}.get(level, Level.FAIL), detail)]


def exit_code(checks: Sequence[Check]) -> int:
    return 1 if any(c.level is Level.FAIL for c in checks) else 0


def render(checks: Sequence[Check]) -> str:
    labels = {Level.OK: "  OK", Level.WARN: "WARN", Level.FAIL: "FAIL"}
    lines = [f"[{labels[c.level]}] {c.name}: {c.detail}" for c in checks]
    fails = sum(c.level is Level.FAIL for c in checks)
    warns = sum(c.level is Level.WARN for c in checks)
    lines.append(f"{len(checks)} checks, {fails} failed, {warns} warnings")
    return "\n".join(lines)
