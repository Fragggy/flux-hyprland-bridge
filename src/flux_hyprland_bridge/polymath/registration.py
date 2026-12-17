"""Registration with Polymath: detect a missing/invalid key, tell the user, register via the CLI only.

Rules:
- Services never call `/authentication/register`. `Registrar.ensure()` only detects a missing/invalid key, sends a
  rate-limited desktop notification (cooldown marker in the state dir) and raises `RegistrationRequired`.
- Only `flux-hyprland-bridge register` (user at the keyboard) calls `Registrar.register()`, which blocks until
  the user clicks Allow/Deny in the Polymath window.
- A 403 is never retried automatically; a "denied" marker records it (shown by `doctor` and in notifications).
- The register response body and the key are never logged.
"""

from __future__ import annotations

import enum
import logging
import os
import shutil
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

from flux_hyprland_bridge import paths
from flux_hyprland_bridge.polymath.client import DEFAULT_TIMEOUT, PolymathClient, message, valid_app_name, valid_key
from flux_hyprland_bridge.polymath.errors import (
    Banned,
    Denied,
    ProtocolError,
    RegistrationRequired,
    Timeout,
    Unauthorized,
)
from flux_hyprland_bridge.polymath.keystore import Keystore, SecretToolKeystore

log = logging.getLogger(__name__)

_run_process = subprocess.run  # replaced in tests
_which = shutil.which

SERVICES = ("flux-hyprland-bridge",)
DEFAULT_REGISTER_TIMEOUT = 120.0
DEFAULT_NOTIFY_COOLDOWN = 3600.0  # services notify about a missing key at most once per hour
NOTIFY_TITLE = "Flux Keyboard"
NOTIFY_TEXT = "Open Polymath and allow access"  # shown while the CLI waits for the Allow click
NOTIFY_SERVICE_TEXT = "Polymath access missing – run in a terminal: flux-hyprland-bridge register"
_DENIED_PREFIX = "registration-denied-"
_NOTIFIED_PREFIX = "registration-notified-"

Notifier = Callable[[str, str], None]


class Outcome(enum.StrEnum):
    OK = "ok"  # key present and accepted – nothing to do
    REGISTERED = "registered"
    DENIED = "denied"  # user clicked Deny (403) – marker written, no retry
    BANNED = "banned"  # Polymath banned the app (403) – marker written, no retry
    TIMEOUT = "timeout"  # user did not answer within the timeout


# --- state markers (0700 dir, 0600 files) -------------------------------------------------------------------------


def _marker(prefix: str, app_name: str, state_dir: Path | None) -> Path:
    if not valid_app_name(app_name):
        raise ValueError("invalid app name")
    return (paths.state_dir() if state_dir is None else state_dir) / f"{prefix}{app_name}"


def _write_marker(path: Path, text: str) -> None:
    paths.ensure_private_dir(path.parent)
    paths.write_private_file(path, text)


def is_blocked(app_name: str, state_dir: Path | None = None) -> bool:
    """True if an earlier registration attempt got a 403."""
    return _marker(_DENIED_PREFIX, app_name, state_dir).is_file()


def mark_denied(app_name: str, outcome: Outcome, state_dir: Path | None = None) -> None:
    _write_marker(_marker(_DENIED_PREFIX, app_name, state_dir), f"{outcome.value}\n")


def clear_denied(app_name: str, state_dir: Path | None = None) -> None:
    _marker(_DENIED_PREFIX, app_name, state_dir).unlink(missing_ok=True)


def _notify_due(app_name: str, state_dir: Path | None, cooldown: float, now: float) -> bool:
    marker = _marker(_NOTIFIED_PREFIX, app_name, state_dir)
    try:
        last = os.stat(marker).st_mtime
    except FileNotFoundError:
        return True
    return not 0 <= now - last < cooldown


def _mark_notified(app_name: str, state_dir: Path | None, now: float) -> None:
    marker = _marker(_NOTIFIED_PREFIX, app_name, state_dir)
    _write_marker(marker, "notified\n")
    os.utime(marker, (now, now))


def clear_notified(app_name: str, state_dir: Path | None = None) -> None:
    _marker(_NOTIFIED_PREFIX, app_name, state_dir).unlink(missing_ok=True)


# --- desktop notification -----------------------------------------------------------------------------------------


def send_notification(title: str, body: str) -> None:
    """Best effort `notify-send`; failures are logged (type only) and ignored."""
    exe = _which("notify-send")
    if not exe:
        log.info("notify-send not available, no desktop notification")
        return
    failed = False
    try:
        _run_process(
            [exe, "--app-name=flux-hyprland-bridge", "--urgency=critical", title, body],
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        failed = True
    if failed:
        log.info("desktop notification failed")


# --- flow ---------------------------------------------------------------------------------------------------------


class Registrar:
    """Registration flow for one app identity. Polymath/keystore errors other than 401/403 propagate."""

    def __init__(
        self,
        app_name: str,
        *,
        keystore: Keystore | None = None,
        state_dir: Path | None = None,
        notifier: Notifier | None = None,
        timeout: float = DEFAULT_REGISTER_TIMEOUT,
        notify_cooldown: float = DEFAULT_NOTIFY_COOLDOWN,
        keys_path: Path | None = None,
        home: Path | None = None,
        client_timeout: float = DEFAULT_TIMEOUT,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not valid_app_name(app_name):
            raise ValueError("invalid app name")
        self.app_name = app_name
        self.keystore: Keystore = keystore if keystore is not None else SecretToolKeystore()
        self.state_dir = state_dir
        self.notifier: Notifier = notifier if notifier is not None else send_notification
        self.timeout = timeout
        self.notify_cooldown = notify_cooldown
        self._clock = clock
        self._last_state: tuple[str, bool] | None = None  # last (reason, blocked) seen by ensure(); None = ok/unknown
        self.client = PolymathClient(
            app_name, self._lookup, keys_path=keys_path, home=home, timeout=client_timeout
        )

    def _lookup(self) -> str | None:
        return self.keystore.lookup(self.app_name)

    def missing_reason(self) -> str | None:
        """Why a (re-)registration is needed, or None if the stored key works. Content-free reason codes."""
        if self._lookup() is None:
            return "no key in keyring"
        if self.client.config().app_registered is False:
            return "app not in Polymath's key list"
        auth_failed = False
        try:
            self.client.check_auth()
        except Unauthorized:
            auth_failed = True
        return "key rejected by Polymath" if auth_failed else None

    def ensure(self) -> Outcome:
        """For services: OK if the stored key works, else notify (rate-limited) and raise RegistrationRequired.

        Never calls `/authentication/register` – opening the Polymath dialog is reserved for the CLI.
        """
        reason = self.missing_reason()
        if reason is None:
            if self._last_state is not None:
                log.info("%s: API key accepted again", self.app_name)
            self._last_state = None
            clear_notified(self.app_name, self.state_dir)
            return Outcome.OK
        blocked = is_blocked(self.app_name, self.state_dir)
        now = self._clock()
        notified = False
        if _notify_due(self.app_name, self.state_dir, self.notify_cooldown, now):
            self.notifier(NOTIFY_TITLE, NOTIFY_SERVICE_TEXT.format(app=self.app_name))
            _mark_notified(self.app_name, self.state_dir, now)
            notified = True
        state = (reason, blocked)
        # log only on a notification or a state change – a polling service must not flood the journal
        if notified or state != self._last_state:
            log.warning(
                "%s needs registration (%s%s) – run 'flux-hyprland-bridge register' (app %s)",
                self.app_name,
                reason,
                ", denied before" if blocked else "",
                self.app_name,
            )
        self._last_state = state
        raise RegistrationRequired(reason=reason, blocked=blocked)

    def register(self) -> Outcome:
        """CLI only: open the Polymath dialog (blocks up to `timeout`), store the key. Never retries a 403."""
        self.notifier(NOTIFY_TITLE, f"{NOTIFY_TEXT} ({self.app_name})")
        log.info("%s: registration requested, waiting up to %.0f s for the user", self.app_name, self.timeout)
        data = None
        outcome: Outcome | None = None
        try:
            data = self.client.post("/authentication/register", {}, auth=False, timeout=self.timeout)
        except Banned:
            outcome = Outcome.BANNED
        except Denied:
            outcome = Outcome.DENIED
        except Timeout:
            outcome = Outcome.TIMEOUT

        if outcome in (Outcome.DENIED, Outcome.BANNED):
            mark_denied(self.app_name, outcome, self.state_dir)
            log.warning("%s: registration %s (403); not retrying automatically", self.app_name, outcome.value)
            return outcome
        if outcome is Outcome.TIMEOUT:
            log.warning("%s: no answer to the registration request in time", self.app_name)
            return outcome

        key = message(data)
        data = None
        if not valid_key(key):
            raise ProtocolError(200, reason="register answer without a usable key")
        assert key is not None
        self.keystore.store(self.app_name, key)
        del key
        clear_denied(self.app_name, self.state_dir)
        clear_notified(self.app_name, self.state_dir)
        self.client.check_auth()
        log.info("%s: registered, key stored and verified", self.app_name)
        return Outcome.REGISTERED
