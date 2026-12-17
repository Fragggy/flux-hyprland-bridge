"""Read Polymath's `keys.json` – only the fields we are allowed to use.

`keys.json` is owned by Polymath and is sensitive (per-app digests, cert hash). This module reads it, keeps only
`apiActive`, `openPort`, `publicKeyLocation`, the permission flags and a boolean "is our app name registered", and
drops everything else. Nothing from the file is ever logged or put into an exception message.

Exceptions are raised *outside* `except` blocks so they carry no `__context__`: a JSONDecodeError keeps the
whole document in `.doc`, which must never travel with a traceback.
"""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from flux_hyprland_bridge.polymath.errors import CertRejected, ConfigInvalid, ConfigMissing

CERT_FILENAME = "cert.pem"
_MAX_KEYS_JSON_BYTES = 1 << 20  # keys.json is a few hundred bytes; refuse anything absurd
_MAX_CERT_BYTES = 64 * 1024
_PEM_MARKER = "-----BEGIN CERTIFICATE-----"

# keys.json field name -> attribute name of PermissionFlags
_PERMISSION_FIELDS: dict[str, str] = {
    "saveToKeyboard": "save_to_keyboard",
    "import": "import_files",
    "profileChange": "profile_change",
    "shortcutChange": "shortcut_change",
    "mosaicChange": "mosaic_change",
    "apiNetworkAccess": "api_network_access",
}


@dataclass(frozen=True, slots=True)
class PermissionFlags:
    """Global Polymath API permission switches. Missing flags read as False."""

    save_to_keyboard: bool = False
    import_files: bool = False
    profile_change: bool = False
    shortcut_change: bool = False
    mosaic_change: bool = False
    api_network_access: bool = False

    def granted(self) -> list[str]:
        """keys.json names of all granted flags (for `doctor`)."""
        return [name for name, attr in _PERMISSION_FIELDS.items() if getattr(self, attr)]


@dataclass(frozen=True, slots=True)
class PolymathConfig:
    api_active: bool
    port: int
    cert_path: Path  # resolved path of the checked cert (informational)
    permissions: PermissionFlags
    app_registered: bool | None  # None if no app name was asked for
    # PEM text read once from the checked, still-open file descriptor – use this, not cert_path, for TLS
    cert_pem: str = field(default="", repr=False)


def keys_json_path(environ: Mapping[str, str] | None = None) -> Path:
    """Location of keys.json, honouring `$XDG_DATA_HOME` (absolute values only, per the XDG spec)."""
    env = os.environ if environ is None else environ
    xdg = env.get("XDG_DATA_HOME", "")
    base = Path(xdg) if xdg and os.path.isabs(xdg) else Path.home() / ".local" / "share"
    return base / "flux" / "config" / "keys.json"


def load(app_name: str | None = None, path: Path | None = None, *, home: Path | None = None) -> PolymathConfig:
    """Read and validate keys.json and the cert. Raises ConfigMissing, ConfigInvalid or CertRejected."""
    path = keys_json_path() if path is None else path
    raw = _read_json(path)
    try:
        return _parse(raw, app_name, Path.home() if home is None else home)
    finally:
        raw.clear()  # do not keep digests around longer than necessary


def read_cert(location: str | os.PathLike[str], home: Path | None = None) -> tuple[Path, str]:
    """Check and read `<location>/cert.pem`. Returns (resolved path, PEM text); raises CertRejected.

    Checks: location absolute and inside $HOME after resolving symlinks; every directory from the cert up to $HOME
    owned by the current user and not group/world-writable; the file is opened once with O_NOFOLLOW and checked via
    fstat (regular file, owned by the current user) – the bytes used for TLS are the bytes that were checked.
    """
    home_resolved = (Path.home() if home is None else home).resolve()
    loc = Path(location)
    if not loc.is_absolute():
        raise CertRejected(reason="publicKeyLocation is not absolute")
    if not loc.resolve().is_relative_to(home_resolved):
        raise CertRejected(reason="publicKeyLocation outside $HOME")
    cert, problem = _resolve(loc / CERT_FILENAME)
    if cert is None:
        raise CertRejected(reason=problem)
    if not cert.is_relative_to(home_resolved):
        raise CertRejected(reason="cert file resolves outside $HOME")
    problem = _check_parent_dirs(cert.parent, home_resolved)
    if problem:
        raise CertRejected(reason=problem)
    pem, problem = _read_cert_fd(cert)
    if pem is None:
        raise CertRejected(reason=problem)
    return cert, pem


def validate_cert_path(location: str | os.PathLike[str], home: Path | None = None) -> Path:
    """Run the cert checks of `read_cert` and return the resolved path."""
    return read_cert(location, home)[0]


def _resolve(path: Path) -> tuple[Path | None, str]:
    try:
        return path.resolve(strict=True), ""
    except (FileNotFoundError, NotADirectoryError):
        return None, "cert file missing"
    except (OSError, RuntimeError):
        return None, "cert path not resolvable"


def _check_parent_dirs(directory: Path, home: Path) -> str:
    uid = os.getuid()
    current = directory
    while True:
        try:
            st = os.lstat(current)
        except OSError:
            return "cert directory not accessible"
        if not stat.S_ISDIR(st.st_mode):
            return "cert directory is not a directory"
        if st.st_uid != uid:
            return "cert directory not owned by current user"
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return "cert directory is group/world-writable"
        if current == home or current.parent == current:
            return ""
        current = current.parent


def _read_cert_fd(cert: Path) -> tuple[str | None, str]:
    try:
        fd = os.open(cert, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None, "cert file missing"
    except OSError:
        return None, "cert file not accessible"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "cert path is not a regular file"
        if st.st_uid != os.getuid():
            return None, "cert file not owned by current user"
        data = os.read(fd, _MAX_CERT_BYTES + 1)
    except OSError:
        return None, "cert file not readable"
    finally:
        os.close(fd)
    if len(data) > _MAX_CERT_BYTES:
        return None, "cert file too large"
    text = data.decode("ascii", errors="replace")
    if _PEM_MARKER not in text:
        return None, "cert file is not a PEM certificate"
    return text, ""


def _read_json(path: Path) -> dict[str, Any]:
    data: bytes | None = None
    problem: Exception | None = None
    try:
        with open(path, "rb") as fh:
            data = fh.read(_MAX_KEYS_JSON_BYTES + 1)
    except FileNotFoundError:
        problem = ConfigMissing(reason="keys.json not found")
    except OSError:
        problem = ConfigInvalid(reason="keys.json not readable")
    if problem is not None or data is None:
        raise problem or ConfigInvalid(reason="keys.json not readable")
    if len(data) > _MAX_KEYS_JSON_BYTES:
        raise ConfigInvalid(reason="keys.json too large")
    raw: Any = None
    valid = True
    try:
        raw = json.loads(data)
    except (ValueError, UnicodeDecodeError):
        valid = False
    del data
    # raised here, outside the except block, so the decode error (with the document) is not attached
    if not valid:
        raise ConfigInvalid(reason="keys.json is not valid JSON")
    if not isinstance(raw, dict):
        raise ConfigInvalid(reason="keys.json is not a JSON object")
    return raw


def _parse(raw: dict[str, Any], app_name: str | None, home: Path) -> PolymathConfig:
    api_active = raw.get("apiActive")
    if not isinstance(api_active, bool):
        raise ConfigInvalid(reason="apiActive missing or not a boolean")

    port = raw.get("openPort")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ConfigInvalid(reason="openPort missing or out of range")

    location = raw.get("publicKeyLocation")
    if not isinstance(location, str) or not location:
        raise ConfigInvalid(reason="publicKeyLocation missing")

    flags: dict[str, bool] = {}
    for name, attr in _PERMISSION_FIELDS.items():
        value = raw.get(name, False)
        if not isinstance(value, bool):
            raise ConfigInvalid(reason=f"permission flag {name} is not a boolean")
        flags[attr] = value

    registered: bool | None = None
    if app_name is not None:
        keys = raw.get("apiKeys")
        registered = isinstance(keys, dict) and app_name in keys

    cert_path, cert_pem = read_cert(location, home)
    return PolymathConfig(
        api_active=api_active,
        port=port,
        cert_path=cert_path,
        permissions=PermissionFlags(**flags),
        app_registered=registered,
        cert_pem=cert_pem,
    )
