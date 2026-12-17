from __future__ import annotations

import logging
import time
import traceback
import socket
import threading
from pathlib import Path
from typing import Any

import pytest

from flux_hyprland_bridge.polymath import client as pclient
from flux_hyprland_bridge.polymath.client import Backoff, PolymathClient, backoff_delay, message
from flux_hyprland_bridge.polymath.errors import (
    ApiDisabled,
    BadRequest,
    Banned,
    CertRejected,
    ConfigMissing,
    Denied,
    NotFound,
    NotRunning,
    PolymathError,
    Timeout,
    TlsError,
    Unauthorized,
)

APP = "example-app"


@pytest.fixture
def key(mock_polymath: Any) -> str:
    return mock_polymath.add_app(APP)


@pytest.fixture
def cli(mock_keys: Path, key: str) -> PolymathClient:
    return PolymathClient(APP, lambda: key, timeout=5)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# --- happy path + headers -----------------------------------------------------------------------------------------


def test_ping_without_auth(mock_keys: Path, mock_polymath: Any) -> None:
    assert PolymathClient(APP).ping() is True
    (req,) = mock_polymath.requests
    assert req.path == "/v1/docs"
    assert "authorization" not in req.headers


def test_check_auth_sends_user_agent_and_bearer(cli: PolymathClient, mock_polymath: Any, key: str) -> None:
    cli.check_auth()
    (req,) = mock_polymath.requests_to("/v1/authentication/check")
    assert req.headers["user-agent"] == APP
    assert req.headers["authorization"] == f"Bearer {key}"


def test_connects_to_literal_loopback() -> None:
    assert pclient.HOST == "127.0.0.1"


# --- error mapping ------------------------------------------------------------------------------------------------


def test_unknown_path_not_found(cli: PolymathClient) -> None:
    with pytest.raises(NotFound):
        cli.get("/config/doesNotExist")


def test_wrong_key_unauthorized(mock_keys: Path, key: str) -> None:
    with pytest.raises(Unauthorized) as info:
        PolymathClient(APP, lambda: "wrong-key").check_auth()
    assert info.value.status == 401


def test_no_key_unauthorized_without_request(mock_keys: Path, mock_polymath: Any) -> None:
    with pytest.raises(Unauthorized):
        PolymathClient(APP, lambda: None).check_auth()
    assert mock_polymath.requests == []


def test_malformed_key_rejected_before_sending(mock_keys: Path, mock_polymath: Any) -> None:
    with pytest.raises(Unauthorized):
        PolymathClient(APP, lambda: "abc\r\nX-Injected: 1").check_auth()
    assert mock_polymath.requests == []


def test_not_running(write_keys, server_cert: Any) -> None:
    write_keys(openPort=_free_port())
    with pytest.raises(NotRunning):
        PolymathClient(APP).ping()


def test_api_disabled_sends_nothing(mock_polymath: Any, write_keys) -> None:
    write_keys(openPort=mock_polymath.port, apiActive=False)
    with pytest.raises(ApiDisabled):
        PolymathClient(APP).ping()
    assert mock_polymath.requests == []


def test_config_missing_propagates() -> None:
    with pytest.raises(ConfigMissing):
        PolymathClient(APP).ping()


def test_cert_outside_home_rejected(mock_polymath: Any, write_keys, tmp_path: Path) -> None:
    outside = tmp_path / "outside-tls"
    outside.mkdir()
    (outside / "cert.pem").write_bytes(mock_polymath.cert.read_bytes())
    write_keys(openPort=mock_polymath.port, publicKeyLocation=str(outside))
    with pytest.raises(CertRejected):
        PolymathClient(APP).ping()


def test_tls_pinning_rejects_other_cert(mock_polymath: Any, write_keys, fake_home: Path, make_tls_cert) -> None:
    other_dir = fake_home / "other-tls"
    make_tls_cert(other_dir)
    write_keys(openPort=mock_polymath.port, publicKeyLocation=str(other_dir))
    with pytest.raises(TlsError):
        PolymathClient(APP).ping()
    assert mock_polymath.requests == []


def test_unusable_cert_file(mock_polymath: Any, write_keys, fake_home: Path) -> None:
    bad = fake_home / "bad-tls"
    bad.mkdir()
    (bad / "cert.pem").write_text("-----BEGIN CERTIFICATE-----\nU1lOVEhFVElD\n-----END CERTIFICATE-----\n")
    write_keys(openPort=mock_polymath.port, publicKeyLocation=str(bad))
    with pytest.raises(TlsError):
        PolymathClient(APP).ping()


def test_timeout(mock_keys: Path, mock_polymath: Any) -> None:
    with pytest.raises(Timeout):
        PolymathClient(APP).post("/authentication/register", {}, auth=False, timeout=0.3)
    mock_polymath.wait_for_register()
    mock_polymath.answer_register(True)  # release the handler thread


def test_invalid_path_and_app_name() -> None:
    with pytest.raises(ValueError):
        PolymathClient("bad name")
    with pytest.raises(ValueError):
        PolymathClient(APP).request("GET", "https://example.invalid/x")


# --- blocking register ----------------------------------------------------------------------------------------------


def _register_in_thread(result: dict[str, Any]) -> threading.Thread:
    def run() -> None:
        try:
            result["data"] = PolymathClient(APP).post("/authentication/register", {}, auth=False, timeout=10)
        except PolymathError as err:
            result["error"] = err

    t = threading.Thread(target=run)
    t.start()
    return t


def test_register_blocks_until_allowed(mock_keys: Path, mock_polymath: Any) -> None:
    result: dict[str, Any] = {}
    t = _register_in_thread(result)
    assert mock_polymath.wait_for_register() == APP
    assert t.is_alive()  # still blocked on the dialog
    mock_polymath.answer_register(True)
    t.join(5)
    assert message(result["data"]) == mock_polymath.api_keys[APP]


def test_register_denied_is_denied_not_banned(mock_keys: Path, mock_polymath: Any) -> None:
    result: dict[str, Any] = {}
    t = _register_in_thread(result)
    mock_polymath.wait_for_register()
    mock_polymath.answer_register(False)
    t.join(5)
    err = result["error"]
    assert type(err) is Denied and err.status == 403
    assert "denied the request" not in str(err)  # no server text in the exception


def test_register_banned(mock_keys: Path, mock_polymath: Any) -> None:
    mock_polymath.banned.add(APP)
    with pytest.raises(Banned) as info:
        PolymathClient(APP).post("/authentication/register", {}, auth=False)
    assert isinstance(info.value, Denied)  # code that stops on Denied also stops on Banned


# --- logging -------------------------------------------------------------------------------------------------


def test_logs_contain_no_secrets_or_bodies(
    mock_keys: Path, mock_polymath: Any, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    result: dict[str, Any] = {}
    t = _register_in_thread(result)
    mock_polymath.wait_for_register()
    mock_polymath.answer_register(True)
    t.join(5)
    new_key = mock_polymath.api_keys[APP]
    cli = PolymathClient(APP, lambda: new_key)
    cli.check_auth()
    cli.post("/config/updateActiveProcess", {"process": "SYNTH-TITLE-MARKER"})
    with pytest.raises(BadRequest):
        cli.post("/config/updateActiveProcess", {"title": "SYNTH-TITLE-MARKER", "process": 9})
    with pytest.raises(Unauthorized):
        PolymathClient(APP, lambda: "WRONG-KEY-MARKER").check_auth()

    text = caplog.text
    assert "/authentication/check -> 200" in text
    assert "BadRequest status=400" in text
    for forbidden in (new_key, "Bearer", "SYNTH-TITLE-MARKER", "WRONG-KEY-MARKER", "type must be", "Authorized"):
        assert forbidden not in text
    for record in caplog.records:
        assert record.exc_info is None


# --- helpers ------------------------------------------------------------------------------------------------------


def test_backoff_delay_capped_exponential() -> None:
    assert [backoff_delay(i, base=1, cap=10) for i in range(6)] == [1, 2, 4, 8, 10, 10]
    assert backoff_delay(10_000, cap=60) == 60
    assert backoff_delay(2, base=1, jitter=0.5, rng=lambda: 0.0) == 2.0
    assert backoff_delay(2, base=1, jitter=0.5, rng=lambda: 1.0) == 6.0
    with pytest.raises(ValueError):
        backoff_delay(-1)


def test_backoff_state() -> None:
    b = Backoff(base=0.5, cap=2, jitter=0)
    assert [b.next() for _ in range(4)] == [0.5, 1.0, 2.0, 2.0]
    b.reset()
    assert b.next() == 0.5


# --- security follow-ups 403 guard --------------------------------------------------------------------


def _assert_clean(err: BaseException, *secrets_: str) -> None:
    assert err.__context__ is None and err.__cause__ is None
    text = "".join(traceback.format_exception(err))
    for s in secrets_:
        assert s not in text


def test_http_errors_carry_no_context(cli: PolymathClient, mock_keys: Path, key: str) -> None:
    marker = "SYNTH-" + "CONTENT"  # built at runtime so the traceback's source lines cannot contain it
    body = {"title": marker, "process": 9}
    with pytest.raises(BadRequest) as info:
        cli.post("/config/updateActiveProcess", body)
    _assert_clean(info.value, key, "Bearer", marker, "type must be")


def test_transport_errors_carry_no_context(
    mock_polymath: Any, write_keys, fake_home: Path, make_tls_cert, key: str
) -> None:
    other_dir = fake_home / "other-tls"
    make_tls_cert(other_dir)
    write_keys(openPort=mock_polymath.port, publicKeyLocation=str(other_dir))
    with pytest.raises(TlsError) as info:
        PolymathClient(APP, lambda: key).check_auth()
    _assert_clean(info.value, key, "Bearer")

    write_keys(openPort=_free_port())
    with pytest.raises(NotRunning) as info2:
        PolymathClient(APP, lambda: key).check_auth()
    _assert_clean(info2.value, key, "Bearer")


def test_overall_deadline_against_trickling_server(cli: PolymathClient, mock_polymath: Any) -> None:
    mock_polymath.trickle_delay = 0.05  # ~5 s in total, every single read well under the timeout
    start = time.monotonic()
    with pytest.raises(Timeout) as info:
        cli.get("/mock/trickle", auth=False, timeout=0.5)
    assert time.monotonic() - start < 2.0
    _assert_clean(info.value)


def test_trickle_completes_within_deadline(cli: PolymathClient, mock_polymath: Any) -> None:
    mock_polymath.trickle_delay = 0.0
    assert message(cli.get("/mock/trickle", auth=False, timeout=5)) == "x" * 100


@pytest.mark.parametrize("err", [Denied(403), Banned(403)])
def test_backoff_refuses_to_schedule_403_retry(err: PolymathError) -> None:
    b = Backoff(jitter=0)
    with pytest.raises(type(err)):
        b.next(err)
    assert b.attempt == 0
    assert not pclient.retryable(err)


def test_backoff_accepts_retryable_errors() -> None:
    b = Backoff(base=1, jitter=0)
    assert b.next(NotRunning()) == 1 and b.next(Unauthorized(401)) == 2
    assert pclient.retryable(Timeout())


# --- hostname verification: Polymath's cert has DNS SANs only (live finding) -------------------------------------


def test_mock_cert_reproduces_polymath_sans(mock_polymath: Any) -> None:
    """Guard: verifying this cert against the IP fails, as with the real Polymath cert."""
    import ssl as _ssl

    ctx = _ssl.create_default_context(cadata=mock_polymath.cert.read_text())
    with socket.create_connection(("127.0.0.1", mock_polymath.port), timeout=5) as raw:
        with pytest.raises(_ssl.SSLCertVerificationError):
            ctx.wrap_socket(raw, server_hostname="127.0.0.1")


def test_connects_to_ip_and_verifies_as_localhost(cli: PolymathClient, mock_polymath: Any) -> None:
    cli.check_auth()
    assert pclient.HOST == "127.0.0.1" and pclient.TLS_SERVER_NAME == "localhost"
    assert mock_polymath.sni_names and set(mock_polymath.sni_names) == {"localhost"}


@pytest.mark.parametrize("sans", [("IP:127.0.0.1",), ("DNS:example.invalid", "DNS:127.0.0.1")])
def test_pinned_cert_without_localhost_rejected(
    tls_dir: Path, make_tls_cert, write_keys, sans: tuple[str, ...]
) -> None:
    from mock_polymath import MockPolymath

    cert, key = make_tls_cert(tls_dir, sans=sans)
    with MockPolymath(cert, key) as mock:
        write_keys(openPort=mock.port)
        with pytest.raises(TlsError):
            PolymathClient(APP).ping()
        assert mock.requests == []
