"""CLI, config file and doctor of the standalone bridge (synthetic data only)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from flux_hyprland_bridge import cli, config, doctor
from flux_hyprland_bridge.bridge.service import APP


def _write_config(home: Path, text: str, mode: int = 0o600) -> Path:
    path = home / ".config" / "flux-hyprland-bridge" / "config.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    os.chmod(path, mode)
    return path


def test_config_defaults_and_file(fake_home: Path) -> None:
    assert config.load() == config.Config()
    path = _write_config(fake_home, '[bridge]\nsend_unmapped = false\n[bridge.mapping]\n"a.app" = "alpha"\n')
    cfg = config.load()
    assert cfg.source == path and cfg.bridge.send_unmapped is False and dict(cfg.bridge.mapping) == {"a.app": "alpha"}


@pytest.mark.parametrize(
    ("text", "mode", "problem"),
    [("[bridge]\nsend_layout = 1\n", 0o600, "send_layout"), ("[other]\n", 0o600, "unknown key"),
     ("not toml = = \n", 0o600, "not valid"), ("[bridge]\n", 0o666, "group/world-writable")],
)
def test_config_errors_name_keys_only(fake_home: Path, text: str, mode: int, problem: str) -> None:
    _write_config(fake_home, text, mode)
    with pytest.raises(config.ConfigError) as err:
        config.load()
    assert problem in str(err.value)


def test_config_rejects_symlink(fake_home: Path, tmp_path: Path) -> None:
    real = tmp_path / "real.toml"
    real.write_text("[bridge]\n")
    link = fake_home / ".config" / "flux-hyprland-bridge" / "config.toml"
    link.parent.mkdir(parents=True)
    link.symlink_to(real)
    with pytest.raises(config.ConfigError, match="symlink"):
        config.load()


def test_parser() -> None:
    parser = cli.build_parser()
    assert parser.parse_args(["run"]).command == "run"
    assert parser.parse_args(["register"]).app == APP
    assert parser.parse_args(["doctor"]).command == "doctor"
    with pytest.raises(SystemExit):
        parser.parse_args(["register", "other-app"])


def test_register_via_cli(mock_polymath: Any, write_keys: Any, fake_keystore: Any, monkeypatch: pytest.MonkeyPatch,
                          capsys: pytest.CaptureFixture[str]) -> None:
    write_keys(openPort=mock_polymath.port, apiKeys={APP: "0" * 64})  # Polymath lists the app after Allow
    monkeypatch.setattr(cli, "make_keystore", lambda: fake_keystore)
    mock_polymath.register_mode = "allow"
    assert cli.main(["register", "--timeout", "5"]) == 0
    assert APP in fake_keystore.keys
    out = capsys.readouterr().out
    assert fake_keystore.keys[APP] not in out
    assert cli.main(["register"]) == 0  # already registered: no second dialog
    assert len(mock_polymath.requests_to("/v1/authentication/register")) == 1


def test_doctor_against_mock(mock_keys: Path, mock_polymath: Any, fake_keystore: Any) -> None:
    checks = doctor.run(keystore=fake_keystore)
    by_name = {c.name: c for c in checks}
    assert by_name["api reachable"].level is doctor.Level.OK
    assert by_name["api key"].level is doctor.Level.WARN  # not registered yet
    assert by_name["hyprland"].level is doctor.Level.WARN  # no Hyprland in tests
    fake_keystore.keys[APP] = mock_polymath.add_app(APP)
    by_name = {c.name: c for c in doctor.run(keystore=fake_keystore)}
    assert by_name["api key"].level is doctor.Level.OK
    text = doctor.render(doctor.run(keystore=fake_keystore))
    assert fake_keystore.keys[APP] not in text
