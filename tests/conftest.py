"""Shared fixtures. Every test runs with a fake $HOME/$XDG_DATA_HOME so the real Polymath config is never read."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
TILES_APP = "example-app"


@pytest.fixture(autouse=True)
def fake_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_DATA_HOME", str(home / ".local" / "share"))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    # never reach the real Hyprland session (doctor's bridge check, bridge tests use their own fake sockets)
    runtime = tmp_path / "run"
    runtime.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
    monkeypatch.delenv("HYPRLAND_INSTANCE_SIGNATURE", raising=False)
    return home


@pytest.fixture(autouse=True)
def no_real_helpers(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
    """Never run the real secret-tool or notify-send in tests; notifications are recorded instead."""
    from flux_hyprland_bridge.polymath import keystore, registration

    def refuse(*args: Any, **kw: Any) -> Any:
        raise AssertionError("real subprocess call attempted in tests")

    monkeypatch.setattr(keystore, "_run_process", refuse)
    monkeypatch.setattr(keystore, "_which", lambda name: "/nonexistent/secret-tool")
    sent: list[tuple[str, str]] = []
    monkeypatch.setattr(registration, "send_notification", lambda title, body: sent.append((title, body)))
    return sent


class FakeKeystore:
    """In-memory keystore with the SecretToolKeystore interface."""

    def __init__(self) -> None:
        self.keys: dict[str, str] = {}
        self.unavailable = False

    def _check(self) -> None:
        if self.unavailable:
            from flux_hyprland_bridge.polymath.keystore import KeystoreUnavailable

            raise KeystoreUnavailable("keyring locked (fake)")

    def lookup(self, app_name: str) -> str | None:
        self._check()
        return self.keys.get(app_name)

    def has(self, app_name: str) -> bool:
        return self.lookup(app_name) is not None

    def store(self, app_name: str, key: str) -> None:
        self._check()
        self.keys[app_name] = key

    def clear(self, app_name: str) -> None:
        self._check()
        self.keys.pop(app_name, None)


@pytest.fixture
def fake_keystore() -> FakeKeystore:
    return FakeKeystore()


@pytest.fixture
def keys_template() -> dict[str, Any]:
    """A synthetic keys.json as a dict (fake digests)."""
    return {
        "apiActive": True, "openPort": 52323, "publicKeyLocation": "/nonexistent",
        "saveToKeyboard": False, "import": False, "profileChange": True, "shortcutChange": False,
        "mosaicChange": True, "apiNetworkAccess": False,
        "apiKeys": {TILES_APP: "0" * 64, "example-other-app": "1" * 64},
        "certHash": "2" * 64, "domain": "example.invalid",
        "rejected": {"example-denied-app": 1}, "banned": ["example-banned-app", "example-banned-app-2"],
    }


@pytest.fixture
def tls_dir(fake_home: Path) -> Path:
    return fake_home / ".local" / "share" / "com.fluxkeyboard.polymath" / "tls"


@pytest.fixture
def make_tls_cert() -> Callable[..., tuple[Path, Path]]:
    """make_tls_cert(directory, sans=(...)) – default SANs mimic the real Polymath cert."""
    from mock_polymath import make_cert

    def _make(directory: Path, **kw: Any) -> tuple[Path, Path]:
        try:
            return make_cert(directory, **kw)
        except RuntimeError:
            pytest.skip("neither openssl nor cryptography available to create a test cert")

    return _make


@pytest.fixture
def server_cert(tls_dir: Path, make_tls_cert: Callable[[Path], tuple[Path, Path]]) -> tuple[Path, Path]:
    return make_tls_cert(tls_dir)


@pytest.fixture
def write_keys(fake_home: Path, keys_template: dict[str, Any], tls_dir: Path) -> Callable[..., Path]:
    """Write a keys.json into the fake XDG data dir; keyword args override fields."""

    def _write(**overrides: Any) -> Path:
        data = dict(keys_template)
        data["publicKeyLocation"] = str(tls_dir)
        data.update(overrides)
        path = fake_home / ".local" / "share" / "flux" / "config" / "keys.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data))
        return path

    return _write


@pytest.fixture
def mock_polymath(server_cert: tuple[Path, Path]) -> Iterator[Any]:
    from mock_polymath import MockPolymath

    with MockPolymath(*server_cert) as mock:
        yield mock


@pytest.fixture
def mock_keys(mock_polymath: Any, write_keys: Callable[..., Path]) -> Path:
    """keys.json pointing at the running mock (port + cert)."""
    return write_keys(openPort=mock_polymath.port)
