from __future__ import annotations

import json
import os
import traceback
from pathlib import Path

import pytest

from flux_hyprland_bridge.polymath import config
from flux_hyprland_bridge.polymath.errors import CertRejected, ConfigInvalid, ConfigMissing, PolymathError

APP = "example-app"
FAKE_PEM = "-----BEGIN CERTIFICATE-----\nU1lOVEhFVElD\n-----END CERTIFICATE-----\n"  # synthetic, not parseable


@pytest.fixture
def cert_file(tls_dir: Path) -> Path:
    tls_dir.mkdir(parents=True)
    cert = tls_dir / "cert.pem"
    cert.write_text(FAKE_PEM)
    return cert


def test_path_honours_xdg_data_home(tmp_path: Path) -> None:
    assert config.keys_json_path({"XDG_DATA_HOME": str(tmp_path)}) == tmp_path / "flux/config/keys.json"


def test_path_default_and_relative_xdg_ignored(fake_home: Path) -> None:
    expected = fake_home / ".local/share/flux/config/keys.json"
    assert config.keys_json_path({}) == expected
    assert config.keys_json_path({"XDG_DATA_HOME": "relative/dir"}) == expected


def test_load_reads_only_allowed_fields(write_keys, cert_file: Path) -> None:
    write_keys()
    cfg = config.load(APP)
    assert cfg.api_active is True
    assert cfg.port == 52323
    assert cfg.cert_path == cert_file.resolve()
    assert cfg.permissions.mosaic_change is True
    assert cfg.permissions.api_network_access is False
    assert cfg.permissions.granted() == ["profileChange", "mosaicChange"]
    assert cfg.app_registered is True
    text = repr(cfg)
    for forbidden in ("FAKEDIGEST", "FAKECERTHASH", "example.invalid", "example-other-app"):
        assert forbidden not in text
    assert not hasattr(cfg, "__dict__")  # slots: no place to smuggle extra fields


def test_app_registered_flags(write_keys, cert_file: Path) -> None:
    write_keys()
    assert config.load("flux-hyprland-bridge").app_registered is False
    assert config.load().app_registered is None
    write_keys(apiKeys="garbage")
    assert config.load(APP).app_registered is False


def test_missing_file() -> None:
    with pytest.raises(ConfigMissing):
        config.load(APP)


def test_errors_share_base_class() -> None:
    assert issubclass(ConfigMissing, PolymathError)
    assert issubclass(CertRejected, ConfigInvalid)


def test_invalid_json_does_not_leak_content(write_keys, cert_file: Path) -> None:
    path = write_keys()
    path.write_text('{"apiKeys": {"x": "FAKEDIGEST-secretish"}, broken')
    with pytest.raises(ConfigInvalid) as info:
        config.load(APP)
    assert info.value.__cause__ is None and info.value.__context__ is None
    assert "FAKEDIGEST" not in str(info.value) and "FAKEDIGEST" not in repr(info.value)
    assert "FAKEDIGEST" not in "".join(traceback.format_exception(info.value))


def test_missing_file_has_no_context() -> None:
    with pytest.raises(ConfigMissing) as info:
        config.load(APP)
    assert info.value.__context__ is None and info.value.__cause__ is None


def test_not_an_object(write_keys) -> None:
    write_keys().write_text("[1, 2]")
    with pytest.raises(ConfigInvalid):
        config.load(APP)


@pytest.mark.parametrize(
    "overrides",
    [
        {"apiActive": "yes"},
        {"openPort": "52323"},
        {"openPort": 0},
        {"openPort": 70000},
        {"openPort": True},
        {"publicKeyLocation": ""},
        {"publicKeyLocation": 5},
        {"mosaicChange": "true"},
    ],
)
def test_invalid_fields(write_keys, cert_file: Path, overrides: dict) -> None:
    write_keys(**overrides)
    with pytest.raises(ConfigInvalid):
        config.load(APP)


def test_missing_required_field(write_keys, keys_template: dict, cert_file: Path) -> None:
    path = write_keys()
    data = json.loads(path.read_text())
    del data["openPort"]
    path.write_text(json.dumps(data))
    with pytest.raises(ConfigInvalid):
        config.load(APP)


def test_missing_permission_flag_reads_false(write_keys, cert_file: Path) -> None:
    path = write_keys()
    data = json.loads(path.read_text())
    del data["saveToKeyboard"]
    path.write_text(json.dumps(data))
    assert config.load(APP).permissions.save_to_keyboard is False


def test_cert_location_outside_home(write_keys, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "cert.pem").write_text(FAKE_PEM)
    write_keys(publicKeyLocation=str(outside))
    with pytest.raises(CertRejected, match="outside"):
        config.load(APP)


def test_cert_location_relative(write_keys) -> None:
    write_keys(publicKeyLocation="relative/tls")
    with pytest.raises(CertRejected):
        config.load(APP)


def test_cert_location_dotdot_escape(write_keys, fake_home: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "cert.pem").write_text(FAKE_PEM)
    write_keys(publicKeyLocation=str(fake_home / ".." / "outside"))
    with pytest.raises(CertRejected):
        config.load(APP)


def test_cert_symlink_pointing_outside_home(write_keys, tls_dir: Path, tmp_path: Path) -> None:
    target = tmp_path / "elsewhere.pem"
    target.write_text(FAKE_PEM)
    tls_dir.mkdir(parents=True)
    (tls_dir / "cert.pem").symlink_to(target)
    write_keys()
    with pytest.raises(CertRejected, match="outside"):
        config.load(APP)


def test_cert_missing(write_keys, tls_dir: Path) -> None:
    tls_dir.mkdir(parents=True)
    write_keys()
    with pytest.raises(CertRejected, match="missing"):
        config.load(APP)


def test_cert_not_regular_file(write_keys, tls_dir: Path) -> None:
    (tls_dir / "cert.pem").mkdir(parents=True)
    write_keys()
    with pytest.raises(CertRejected, match="regular"):
        config.load(APP)


def test_cert_foreign_owner(write_keys, cert_file: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    write_keys()
    other_uid = os.getuid() + 1
    monkeypatch.setattr(config.os, "getuid", lambda: other_uid)
    with pytest.raises(CertRejected, match="owned"):
        config.load(APP)


def test_explicit_path_and_home(tmp_path: Path, keys_template: dict) -> None:
    home = tmp_path / "otherhome"
    tls = home / "tls"
    tls.mkdir(parents=True)
    (tls / "cert.pem").write_text(FAKE_PEM)
    keys = tmp_path / "k.json"
    keys.write_text(json.dumps({**keys_template, "publicKeyLocation": str(tls)}))
    assert config.load(APP, keys, home=home).cert_path == (tls / "cert.pem").resolve()
    with pytest.raises(CertRejected):
        config.load(APP, keys)  # default home is the fake $HOME, tls is outside it


# --- cert read once, parent directories checked --------------------------------------------------------------


def test_cert_pem_is_read_with_config(write_keys, cert_file: Path) -> None:
    write_keys()
    cfg = config.load(APP)
    assert cfg.cert_pem == FAKE_PEM
    assert "BEGIN CERTIFICATE" not in repr(cfg)


def test_cert_not_pem(write_keys, cert_file: Path) -> None:
    cert_file.write_text("synthetic, no PEM marker\n")
    write_keys()
    with pytest.raises(CertRejected, match="PEM"):
        config.load(APP)


def test_cert_fifo_rejected_without_blocking(write_keys, tls_dir: Path) -> None:
    tls_dir.mkdir(parents=True)
    os.mkfifo(tls_dir / "cert.pem")
    write_keys()
    with pytest.raises(CertRejected, match="regular"):
        config.load(APP)


def test_cert_dir_group_writable(write_keys, cert_file: Path, tls_dir: Path) -> None:
    write_keys()
    tls_dir.chmod(0o775)
    with pytest.raises(CertRejected, match="writable"):
        config.load(APP)


def test_cert_ancestor_world_writable(write_keys, cert_file: Path, fake_home: Path) -> None:
    write_keys()
    (fake_home / ".local").chmod(0o777)
    with pytest.raises(CertRejected, match="writable"):
        config.load(APP)


def test_cert_symlink_inside_home_allowed(write_keys, tls_dir: Path, fake_home: Path) -> None:
    real = fake_home / "real-cert.pem"
    real.write_text(FAKE_PEM)
    tls_dir.mkdir(parents=True)
    (tls_dir / "cert.pem").symlink_to(real)
    write_keys()
    assert config.load(APP).cert_path == real.resolve()
