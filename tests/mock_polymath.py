"""Mock Polymath API for tests: HTTPS on 127.0.0.1 (random port), records requests, reproduces observed Polymath quirks.

Reproduced: `GET /v1/docs` without auth; `auth/check` 401 without/with a wrong key;
`register` blocks until the test answers (allow → 200 {"message": key}, deny → 403 "User denied the request");
Linux detection overrides (`updateActiveProcess` / `updateProcesses` / `updateInputLanguage`, body shapes as in
the official helpers and accepted live 2026-12-17) are stored per app and expire `override_expiry` s after the app's
last authenticated request (real Polymath: 20 s, upstream README).
Not verified on the real API, mock-only choices: the "banned" 403 wording, the detection answers' `message` text.
All data is synthetic.
"""

from __future__ import annotations

import json
import secrets
import shutil
import ssl
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

BANNED_MESSAGE = "App is banned"  # synthetic – real wording unknown
DENIED_MESSAGE = "User denied the request"


# --- test certificates ----------------------------------------------------------------------------------------------


# Like the real Polymath cert (verified live): `localhost` and `127.0.0.1` as DNS names, no IP SAN.
POLYMATH_SANS = ("DNS:localhost", "DNS:127.0.0.1")


def make_cert(
    directory: Path, common_name: str = "flux-mock", sans: tuple[str, ...] = POLYMATH_SANS
) -> tuple[Path, Path]:
    """Create a self-signed cert as `cert.pem`/`key.pem` in `directory`; `sans` entries are `DNS:x` / `IP:x`.

    Uses the `openssl` CLI, falls back to `cryptography`. Raises RuntimeError if neither is available.
    """
    directory.mkdir(parents=True, exist_ok=True)
    cert, key = directory / "cert.pem", directory / "key.pem"
    openssl = shutil.which("openssl")
    if openssl:
        subprocess.run(
            [
                openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-days", "2", "-subj", f"/CN={common_name}",
                "-addext", "subjectAltName=" + ",".join(sans),
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,digitalSignature,keyCertSign",
                "-addext", "extendedKeyUsage=serverAuth",
                "-keyout", str(key), "-out", str(cert),
            ],
            check=True,
            capture_output=True,
        )
        key.chmod(0o600)
        return cert, key
    return _make_cert_cryptography(cert, key, common_name, sans)


def _make_cert_cryptography(
    cert: Path, key: Path, common_name: str, sans: tuple[str, ...]
) -> tuple[Path, Path]:
    try:
        import datetime
        import ipaddress

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise RuntimeError("neither openssl nor cryptography available") from exc

    pkey = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(pkey.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.IPAddress(ipaddress.ip_address(v[3:])) if v.startswith("IP:") else x509.DNSName(v[4:])
                    for v in sans
                ]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(pkey.public_key()), critical=False)
    )
    certificate = builder.sign(pkey, hashes.SHA256())
    cert.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key.write_bytes(
        pkey.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    key.chmod(0o600)
    return cert, key


# --- recorded state -------------------------------------------------------------------------------------------------


@dataclass
class RecordedRequest:
    method: str
    path: str
    headers: dict[str, str]
    body: Any


@dataclass
class _PendingRegister:
    app_name: str
    answered: threading.Event = field(default_factory=threading.Event)
    allow: bool = False


class MockPolymath:
    """Start with `start()`, stop with `stop()`; or use as a context manager."""

    def __init__(self, cert: Path, key: Path) -> None:
        self.cert, self.key = cert, key
        self.requests: list[RecordedRequest] = []
        self.sni_names: list[str | None] = []  # TLS server names sent by clients
        self.api_keys: dict[str, str] = {}  # app name -> key
        self.rejected: dict[str, int] = {}
        self.banned: set[str] = set()
        self.ban_after = 3  # denials before an app is banned
        # register: "block" = wait for answer_register(); "allow"/"deny" = answer immediately
        self.register_mode = "block"
        self.trickle_delay = 0.05  # seconds between bytes on GET /v1/mock/trickle (deadline tests)
        self.overrides: dict[str, tuple[str, Any]] = {}  # detection path -> (app, value)
        self.last_auth: dict[str, float] = {}  # app -> monotonic time of its last authenticated request
        self.override_expiry = 20.0
        self._pending: list[_PendingRegister] = []
        self._register_waiting = threading.Condition()
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # lifecycle

    @property
    def port(self) -> int:
        assert self._server is not None
        return self._server.server_address[1]

    def start(self) -> MockPolymath:
        server = _QuietServer(("127.0.0.1", 0), _make_handler(self))
        server.daemon_threads = True
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.cert, self.key)
        ctx.sni_callback = lambda sock, name, _ctx: self.sni_names.append(name)
        # handshake lazily in the handler thread, so a failing client cannot block the accept loop
        server.socket = ctx.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        self._server = server
        self._thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.02}, name="mock-polymath", daemon=True
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        with self._register_waiting:
            for pending in self._pending:
                pending.answered.set()
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)

    def __enter__(self) -> MockPolymath:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()

    # test controls

    def add_app(self, app_name: str) -> str:
        """Pre-register an app; returns its synthetic key."""
        key = secrets.token_urlsafe(32)
        self.api_keys[app_name] = key
        return key

    def wait_for_register(self, timeout: float = 5.0) -> str:
        """Block until a register request is pending; return its app name (User-Agent)."""
        with self._register_waiting:
            if not self._register_waiting.wait_for(lambda: self._pending, timeout=timeout):
                raise TimeoutError("no register request arrived")
            return self._pending[0].app_name

    def answer_register(self, allow: bool) -> None:
        """Simulate the user clicking Allow/Deny in the Polymath window."""
        with self._register_waiting:
            pending = self._pending.pop(0)
        pending.allow = allow
        pending.answered.set()

    def requests_to(self, path: str) -> list[RecordedRequest]:
        return [r for r in self.requests if r.path == path]

    # request handling (called from handler threads)

    def handle(self, method: str, path: str, headers: dict[str, str], body: Any) -> tuple[int, Any]:
        with self._lock:
            self.requests.append(RecordedRequest(method, path, headers, body))
        app = headers.get("user-agent", "")

        if method == "GET" and path == "/v1/docs":
            return 200, "Welcome to the Flux API (mock)"
        if method == "POST" and path == "/v1/authentication/register":
            return self._register(app)
        if not self._authorised(app, headers.get("authorization", "")):
            return 401, {"message": "Unauthorized"}
        with self._lock:
            self.last_auth[app] = time.monotonic()
        if method == "GET" and path == "/v1/authentication/check":
            return 200, {"message": "Authorized"}
        if method == "POST" and path in DETECTION_FIELDS:
            return self._detection(app, path, body)
        return 404, {"message": "Not found"}

    # Linux detection overrides (upstream README "Detection overrides"; body shapes from the official helpers):
    # a value is served only while the app keeps sending authenticated requests – `override_expiry` s after the
    # app's last one it is discarded (real Polymath: 20 s). Response text is synthetic.

    def _detection(self, app: str, path: str, body: Any) -> tuple[int, Any]:
        field_name, kind = DETECTION_FIELDS[path]
        value = body.get(field_name) if isinstance(body, dict) else None
        ok = isinstance(value, str) if kind is str else (
            isinstance(value, list) and all(isinstance(v, str) for v in value)
        )
        if not ok:
            return 400, {"message": f"Request body must contain a {field_name!r} key"}
        with self._lock:
            self.overrides[path] = (app, value)
        return 200, {"message": "Updated"}

    def override(self, path: str) -> Any:
        """The value Polymath would currently use from `path`, or None once it expired."""
        with self._lock:
            entry = self.overrides.get(path)
            if entry is None:
                return None
            app, value = entry
            last = self.last_auth.get(app)
        if last is None or time.monotonic() - last > self.override_expiry:
            return None
        return value

    def clear_overrides(self) -> None:
        """Like a Polymath restart: everything sent before is gone."""
        with self._lock:
            self.overrides.clear()

    def _authorised(self, app: str, authorization: str) -> bool:
        key = self.api_keys.get(app)
        return key is not None and authorization == f"Bearer {key}"

    def _register(self, app: str) -> tuple[int, Any]:
        if app in self.banned:
            return 403, {"message": BANNED_MESSAGE}
        pending = _PendingRegister(app)
        if self.register_mode in ("allow", "deny"):
            pending.allow = self.register_mode == "allow"  # user answers immediately
        else:
            with self._register_waiting:
                self._pending.append(pending)
                self._register_waiting.notify_all()
            pending.answered.wait()  # blocks like the real dialog
        if not pending.allow:
            self.rejected[app] = self.rejected.get(app, 0) + 1
            if self.rejected[app] >= self.ban_after:
                self.banned.add(app)
            return 403, {"message": DENIED_MESSAGE}
        return 200, {"message": self.add_app(app)}


DETECTION_FIELDS: dict[str, tuple[str, type]] = {
    "/v1/config/updateActiveProcess": ("process", str),
    "/v1/config/updateProcesses": ("processes", list),
    "/v1/config/updateInputLanguage": ("layout", str),
}


class _QuietServer(ThreadingHTTPServer):
    def handle_error(self, request: Any, client_address: Any) -> None:
        pass  # failed TLS handshakes are expected in the pinning tests


def _make_handler(mock: MockPolymath) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # silence stderr access log
            pass

        def _dispatch(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            body: Any = None
            if raw:
                try:
                    # json keeps "7.0" a float and "7" an int – needed for the currentValue quirk
                    body = json.loads(raw)
                except ValueError:
                    self._send(400, {"message": "invalid JSON"})
                    return
            headers = {k.lower(): v for k, v in self.headers.items()}
            if self.path == "/v1/mock/trickle":
                self._trickle()
                return
            status, payload = mock.handle(self.command, self.path, headers, body)
            self._send(status, payload)

        def _trickle(self) -> None:
            """Slow server: one body byte per `trickle_delay` – each read is fast, the whole answer is not."""
            data = b'{"message":"' + b"x" * 100 + b'"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.flush()
            try:
                for i in range(len(data)):
                    self.wfile.write(data[i : i + 1])
                    self.wfile.flush()
                    time.sleep(mock.trickle_delay)
            except OSError:
                pass
            self.close_connection = True

        def _send(self, status: int, payload: Any) -> None:
            if isinstance(payload, str):
                data, ctype = payload.encode(), "text/plain; charset=utf-8"
            else:
                data, ctype = json.dumps(payload).encode(), "application/json"
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)
            self.close_connection = True

        do_GET = do_POST = do_PUT = _dispatch

    return Handler
