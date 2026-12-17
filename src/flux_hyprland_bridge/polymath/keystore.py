"""API key storage in libsecret through the `secret-tool` CLI (no runtime deps).

Attributes: `service=<app name>`, `user=api-key`.
The key goes to `secret-tool store` on stdin, never in argv. Nothing that secret-tool prints is logged or put into
an exception – the key never leaves this module except as the return value of `lookup()`.
"""

from __future__ import annotations

import logging
import shutil
import subprocess
from typing import Protocol

log = logging.getLogger(__name__)

# indirections so tests can replace them without patching the global subprocess/shutil modules
_run_process = subprocess.run
_which = shutil.which

USER_ATTRIBUTE = "api-key"
DEFAULT_TIMEOUT = 30.0  # unlocking the keyring may show a prompt


class KeystoreError(Exception):
    """Base class; `str()` is a fixed, content-free description."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)

    def __str__(self) -> str:
        return f"{type(self).__name__} {self.reason}"


class KeystoreUnavailable(KeystoreError):
    """secret-tool missing, keyring locked, no D-Bus session, or no answer in time."""


class KeystoreFailed(KeystoreError):
    """secret-tool ran but the operation failed."""


class Keystore(Protocol):
    def lookup(self, app_name: str) -> str | None: ...

    def store(self, app_name: str, key: str) -> None: ...

    def clear(self, app_name: str) -> None: ...


class SecretToolKeystore:
    def __init__(self, timeout: float = DEFAULT_TIMEOUT, executable: str | None = None) -> None:
        self.timeout = timeout
        self._executable = executable

    def _exe(self) -> str:
        exe = self._executable or _which("secret-tool")
        if not exe:
            raise KeystoreUnavailable("secret-tool not installed (package libsecret)")
        return exe

    def _run(self, args: list[str], stdin: str | None = None) -> subprocess.CompletedProcess[str]:
        exe = self._exe()
        problem = ""
        try:
            return _run_process(
                [exe, *args],
                input=stdin,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            problem = "secret-tool timed out (keyring locked?)"
        except OSError:
            problem = "secret-tool could not be started"
        # raised outside the except block: TimeoutExpired holds the captured output (possibly the key)
        raise KeystoreUnavailable(problem)

    @staticmethod
    def _attrs(app_name: str) -> list[str]:
        return ["service", app_name, "user", USER_ATTRIBUTE]

    def lookup(self, app_name: str) -> str | None:
        """The stored key, or None if there is none. Raises KeystoreUnavailable if the keyring cannot be used."""
        result = self._run(["lookup", *self._attrs(app_name)])
        key = result.stdout.strip()
        if result.returncode == 0 and key:
            return key
        if result.returncode in (0, 1) and not result.stderr.strip():
            return None  # secret-tool exits 1 without output when nothing matches
        raise KeystoreUnavailable(f"secret-tool lookup failed (exit {result.returncode})")

    def has(self, app_name: str) -> bool:
        return self.lookup(app_name) is not None

    def store(self, app_name: str, key: str) -> None:
        if not key or "\n" in key:
            raise ValueError("refusing to store an empty or multi-line key")
        result = self._run(
            ["store", f"--label=Polymath API key ({app_name})", *self._attrs(app_name)], stdin=key
        )
        if result.returncode != 0:
            raise KeystoreFailed(f"secret-tool store failed (exit {result.returncode})")
        log.info("API key for %s stored in keyring", app_name)

    def clear(self, app_name: str) -> None:
        result = self._run(["clear", *self._attrs(app_name)])
        # exit 1 without stderr = nothing to clear
        if result.returncode not in (0, 1) or (result.returncode == 1 and result.stderr.strip()):
            raise KeystoreFailed(f"secret-tool clear failed (exit {result.returncode})")
        log.info("API key for %s cleared from keyring", app_name)
