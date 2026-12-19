"""HTTPS client for the local Polymath API (stdlib only).

Rules:
- connect the socket to the literal 127.0.0.1 (never resolve `localhost`), TLS verified against Polymath's pinned
  cert only, hostname check on with SNI/expected name `localhost` (the cert has DNS SANs only); keys.json + cert are re-read per request because Polymath regenerates the cert
  on expiry/IP change, and the cert bytes used are the bytes that were checked;
- `User-Agent` is the app name (Polymath's app identity), `Authorization: Bearer <key>`; a key store error while
  reading the key becomes `KeyUnavailable` (a PolymathError, nothing sent);
- one overall deadline per request (connect, handshake, send, response read), enforced by a watchdog;
- logs contain method, path, status and error type only – never bodies, headers or keys; `http.client` debug output
  stays off. One exception: a 403 on a path the caller allowlisted (`detail_paths`, never register) carries
  `err.detail`, the sanitised, length-capped `message` of the answer (`error_detail`), so callers can log why
  Polymath refused; errors are raised outside `except` blocks so no `__context__` (with headers/bodies) is attached.
"""

from __future__ import annotations

import http.client
import json
import logging
import math
import random
import re
import socket
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from flux_hyprland_bridge.polymath import config as pconfig
from flux_hyprland_bridge.polymath.errors import (
    ApiDisabled,
    BadRequest,
    Banned,
    Denied,
    KeyUnavailable,
    NotFound,
    NotRunning,
    PolymathError,
    ProtocolError,
    Timeout,
    TlsError,
    Unauthorized,
)
from flux_hyprland_bridge.polymath.keystore import KeystoreError

HOST = "127.0.0.1"  # literal loopback address for the socket, never resolved from "localhost"
# Name used for SNI + hostname verification. Polymath's cert lists `localhost` and `127.0.0.1` as *DNS* SANs and has
# no IP SAN, so verifying against the IP fails ("IP address mismatch"); `localhost` matches (verified live).
TLS_SERVER_NAME = "localhost"
API_PREFIX = "/v1"
DEFAULT_TIMEOUT = 10.0
MAX_RESPONSE_BYTES = 1 << 20

_APP_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
_KEY_RE = re.compile(r"[\x21-\x7e]{1,512}")  # printable ASCII, no whitespace (no header injection)
_PATH_RE = re.compile(r"/[A-Za-z0-9/_.\-]*")
REGISTER_PATH = "/authentication/register"
DETAIL_MAX = 80  # error_detail(): max length of a logged Polymath error message
_DETAIL_DROP_RE = re.compile(r"[^A-Za-z0-9 .,:;!?'()_\-]")
_DETAIL_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-?]{20,}")
_DETAIL_WORD_RE = re.compile(r"\w{4,}")

log = logging.getLogger(__name__)

KeyProvider = Callable[[], str | None]


def valid_app_name(name: str) -> bool:
    return bool(_APP_NAME_RE.fullmatch(name))


def valid_key(key: str | None) -> bool:
    """Plausibility check for an API key before sending or storing it (printable ASCII, no whitespace)."""
    return isinstance(key, str) and bool(_KEY_RE.fullmatch(key))


def message(data: Any) -> str | None:
    """The `message` field of a Polymath JSON answer (register key, status text), if any."""
    if isinstance(data, dict):
        msg = data.get("message")
        return msg if isinstance(msg, str) else None
    return None


def retryable(error: BaseException) -> bool:
    """False for a 403 (`Denied`, `Banned`): `Backoff` and the keep-alive never retry it (a registration 403 is never
    retried at all)."""
    return not isinstance(error, Denied)


def backoff_delay(
    attempt: int,
    *,
    base: float = 1.0,
    factor: float = 2.0,
    cap: float = 60.0,
    jitter: float = 0.0,
    rng: Callable[[], float] = random.random,
) -> float:
    """Capped exponential delay in seconds for retry `attempt` (0-based); `jitter` is a +/- fraction."""
    if attempt < 0:
        raise ValueError("attempt must be >= 0")
    delay = cap if attempt > 64 else min(cap, base * factor**attempt)
    if jitter:
        delay *= 1.0 + jitter * (2.0 * rng() - 1.0)
    return max(0.0, min(cap, delay))


@dataclass
class Backoff:
    """Stateful wrapper around `backoff_delay`: `next(err)` after a failure, `reset()` after a success.

    Guard: `next()` re-raises a 403 (`Denied`/`Banned`) instead of returning a delay – a 403 is never retried
    automatically.
    """

    base: float = 1.0
    factor: float = 2.0
    cap: float = 60.0
    jitter: float = 0.1
    attempt: int = 0

    def next(self, error: BaseException | None = None) -> float:
        if error is not None and not retryable(error):
            raise error
        delay = backoff_delay(self.attempt, base=self.base, factor=self.factor, cap=self.cap, jitter=self.jitter)
        self.attempt += 1
        return delay

    def reset(self) -> None:
        self.attempt = 0


class _DeadlineHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection whose socket is visible to the watchdog already during the TLS handshake."""

    def __init__(self, host: str, port: int, *, context: ssl.SSLContext, timeout: float) -> None:
        super().__init__(host, port, context=context, timeout=timeout)
        self._fc_context = context
        self._fc_lock = threading.Lock()
        self._fc_expired = False

    def connect(self) -> None:
        http.client.HTTPConnection.connect(self)  # TCP only
        with self._fc_lock:
            # socket goes to the literal 127.0.0.1 (self.host); the cert is checked against TLS_SERVER_NAME
            self.sock = self._fc_context.wrap_socket(
                self.sock, server_hostname=TLS_SERVER_NAME, do_handshake_on_connect=False
            )
            if self._fc_expired:
                raise TimeoutError("deadline passed")
        self.sock.do_handshake()

    def expire(self) -> None:
        """Watchdog callback: abort whatever socket operation is in progress."""
        with self._fc_lock:
            self._fc_expired = True
            sock = self.sock
            if sock is not None:
                try:
                    # plain socket shutdown on the fd (bypasses SSLSocket state); unblocks a pending recv/send
                    socket.socket.shutdown(sock, socket.SHUT_RDWR)
                except OSError:
                    pass

    @property
    def expired(self) -> bool:
        return self._fc_expired


class PolymathClient:
    """One client per app identity (here: `flux-hyprland-bridge`)."""

    def __init__(
        self,
        app_name: str,
        key_provider: KeyProvider | None = None,
        *,
        keys_path: Path | None = None,
        home: Path | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        detail_paths: frozenset[str] = frozenset(),
    ) -> None:
        if not valid_app_name(app_name):
            raise ValueError("app name must match [A-Za-z0-9._-]{1,64}")
        self.app_name = app_name
        self._key_provider = key_provider
        self._keys_path = keys_path
        self._home = home
        self.timeout = timeout
        # API paths whose 403 answers get a sanitised `detail` (error_detail) – an allowlist set by the caller;
        # the register path never does.
        self.detail_paths = detail_paths

    # --- public helpers -------------------------------------------------------------------------------------------

    def config(self) -> pconfig.PolymathConfig:
        return pconfig.load(self.app_name, self._keys_path, home=self._home)

    def ping(self, timeout: float | None = None) -> bool:
        """Health ping without auth (`GET /v1/docs`): True if Polymath answers 2xx. Raises on errors."""
        self.request("GET", "/docs", auth=False, timeout=timeout)
        return True

    def check_auth(self, timeout: float | None = None) -> None:
        """`GET /v1/authentication/check` – raises Unauthorized if the key is missing/invalid."""
        self.request("GET", "/authentication/check", timeout=timeout)

    def get(self, path: str, **kw: Any) -> Any:
        return self.request("GET", path, **kw)

    def post(self, path: str, body: Any = None, **kw: Any) -> Any:
        return self.request("POST", path, body, **kw)

    def put(self, path: str, body: Any = None, **kw: Any) -> Any:
        return self.request("PUT", path, body, **kw)

    # --- core -----------------------------------------------------------------------------------------------------

    def request(
        self,
        method: str,
        path: str,
        body: Any = None,
        *,
        auth: bool = True,
        timeout: float | None = None,
    ) -> Any:
        """Send one request; return the parsed JSON (or text) of a 2xx answer, else raise a PolymathError.

        `timeout` (default: the client's) is an overall deadline for the whole exchange.
        """
        if not _PATH_RE.fullmatch(path):
            raise ValueError("path must be an API path like /config/updateActiveProcess")
        try:
            status, data = self._request(method, path, body, auth, self.timeout if timeout is None else timeout)
        except PolymathError as err:
            log.debug("%s %s failed: %s", method, path, err)
            raise
        log.debug("%s %s -> %d", method, path, status)
        return data

    def _request(self, method: str, path: str, body: Any, auth: bool, timeout: float) -> tuple[int, Any]:
        cfg = self.config()
        if not cfg.api_active:
            raise ApiDisabled()
        ctx = _ssl_context(cfg.cert_pem)

        payload = _encode(body)
        headers = {"User-Agent": self.app_name, "Accept": "application/json", "Connection": "close"}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        if auth:
            headers["Authorization"] = "Bearer " + self._key()

        conn = _DeadlineHTTPSConnection(HOST, cfg.port, context=ctx, timeout=timeout)
        conn.set_debuglevel(0)  # never let http.client print headers
        watchdog = threading.Timer(timeout, conn.expire)
        watchdog.daemon = True
        failure: PolymathError | None = None
        raw, status, content_type = b"", 0, ""
        start = time.monotonic()
        watchdog.start()
        try:
            conn.request(method, API_PREFIX + path, body=payload, headers=headers)
            resp = conn.getresponse()
            status = resp.status
            content_type = resp.getheader("Content-Type", "") or ""
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
        except BaseException as exc:  # mapped below, outside the except block
            failure = _transport_error(exc, conn.expired)
            if failure is None:
                raise
        finally:
            watchdog.cancel()
            conn.close()
            headers.clear()
        if failure is None and conn.expired:
            failure = Timeout(reason="deadline exceeded")
        if failure is not None:
            log.debug("%s %s aborted after %.1f s", method, path, time.monotonic() - start)
            raise failure

        if len(raw) > MAX_RESPONSE_BYTES:
            raise ProtocolError(status, reason="response too large")
        if 200 <= status < 300:
            return status, _decode(raw, content_type)
        detail = path in self.detail_paths and path != REGISTER_PATH
        raise _http_error(status, raw, detail=detail, sent=body)

    def _key(self) -> str:
        key: str | None = None
        unavailable = False
        try:
            key = self._key_provider() if self._key_provider is not None else None
        except KeystoreError:
            unavailable = True
        if unavailable:  # raised outside the except block; the keystore error text is fixed anyway
            raise KeyUnavailable(reason="keyring not readable")
        if not key:
            raise Unauthorized(reason="no API key stored")
        if not valid_key(key):
            raise Unauthorized(reason="stored API key malformed")
        return key


def _transport_error(exc: BaseException, expired: bool) -> PolymathError | None:
    """Map a transport exception to a content-free PolymathError; None = not ours, re-raise."""
    if isinstance(exc, PolymathError):
        return exc
    if not isinstance(exc, (OSError, http.client.HTTPException, ValueError)):
        return None
    if expired or isinstance(exc, TimeoutError):
        return Timeout(reason="deadline exceeded" if expired else None)
    if isinstance(exc, ssl.SSLCertVerificationError):
        return TlsError(reason="certificate verification failed")
    if isinstance(exc, ssl.SSLError):
        return TlsError(reason="TLS handshake failed")
    if isinstance(exc, http.client.HTTPException):
        return ProtocolError(reason="malformed or interrupted HTTP response")
    if isinstance(exc, OSError):
        return NotRunning()
    return None  # ValueError from http.client (e.g. invalid header) – a programming error, re-raise


def _encode(body: Any) -> bytes | None:
    if body is None:
        return None
    ok = True
    try:
        return json.dumps(body, allow_nan=False, separators=(",", ":")).encode()
    except (TypeError, ValueError):
        ok = False
    if not ok:
        raise ValueError("request body is not JSON serialisable")
    return None


def _ssl_context(cert_pem: str) -> ssl.SSLContext:
    # with `cadata` given, create_default_context trusts only that cert (no system CAs)
    ctx: ssl.SSLContext | None = None
    try:
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cadata=cert_pem)
    except (ssl.SSLError, ValueError):
        ctx = None
    if ctx is None or not cert_pem:
        raise TlsError(reason="cert file unusable")
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def _decode(raw: bytes, content_type: str) -> Any:
    text = raw.decode("utf-8", errors="replace")
    if not text:
        return None
    if "json" in content_type or text[:1] in "{[\"":
        parsed: Any = None
        ok = True
        try:
            parsed = json.loads(text)
        except ValueError:
            ok = False
        if ok:
            return parsed
        if "json" in content_type:
            raise ProtocolError(reason="invalid JSON in response")
    return text


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, (list, tuple)):
        return [s for v in value for s in _strings(v)]
    return []


def error_detail(raw: bytes, sent: Any = None) -> str | None:
    """A short, sanitised form of the `message` field of an error answer, for one WARNING line.

    Only the JSON `message` string is used; characters outside ASCII letters, digits, space and `.,:;!?'()_-` become
    `?`, runs of 20+ key/ID characters become `<id>` (keys, IDs) and the result is cut to `DETAIL_MAX` chars. A
    message that contains a whole string of the request body (≥ 4 chars) or any word (≥ 4 chars) that occurs in a
    request string – it may echo display text – is replaced by `unrecognised (len N)`.
    """
    data: Any = None
    try:
        data = json.loads(raw[:MAX_RESPONSE_BYTES].decode("utf-8", errors="replace"))
    except ValueError:
        data = None
    text = message(data)
    if not text:
        return None
    folded = text.casefold()
    sent_folded = [s.casefold() for s in _strings(sent)]
    words = _DETAIL_WORD_RE.findall(folded)
    if any(len(s) >= 4 and s in folded for s in sent_folded) or any(w in s for w in words for s in sent_folded):
        return f"unrecognised (len {len(text)})"  # may echo request content – only its length is logged
    text = " ".join(_DETAIL_DROP_RE.sub("?", text).split())
    text = _DETAIL_TOKEN_RE.sub("<id>", text)
    return text if len(text) <= DETAIL_MAX else text[: DETAIL_MAX - 3] + "..."


def _http_error(status: int, raw: bytes, *, detail: bool = False, sent: Any = None) -> PolymathError:
    if status == 400:
        return BadRequest(status)
    if status == 401:
        return Unauthorized(status)
    if status == 403:
        # Polymath's exact "banned" wording is not verified yet – match loosely. Kept on purpose
        # (2026-12-18): a narrower match (word boundaries, the `message` field only) could miss an unknown real
        # wording, and a missed ban would be retried as a plain denial.
        err: PolymathError = Banned(status) if b"ban" in raw.lower() else Denied(status)
        if detail:  # allowlisted paths only; never the register answer
            err.detail = error_detail(raw, sent)
        return err
    if status == 404:
        return NotFound(status)
    return PolymathError(status)
