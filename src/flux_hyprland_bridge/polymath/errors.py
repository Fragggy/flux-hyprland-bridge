"""Typed errors for the Polymath client and config reader.

Errors carry only an HTTP status code (or none) and a fixed, content-free description – never a response body,
header or key. `str(err)` is therefore safe to log.
"""

from __future__ import annotations


class PolymathError(Exception):
    """Base class. `status` is the HTTP status code if the error came from a response."""

    description = "Polymath error"
    # Short, sanitised `message` of a 403 answer (client.error_detail) for the WARNING log; never part of `str()`.
    detail: str | None = None

    def __init__(self, status: int | None = None, reason: str | None = None) -> None:
        self.status = status
        # `reason` must be a fixed, content-free string chosen by our code (never server text).
        self.reason = reason
        super().__init__(status, reason)

    def __str__(self) -> str:
        parts = [type(self).__name__]
        if self.status is not None:
            parts.append(f"status={self.status}")
        if self.reason:
            parts.append(self.reason)
        return " ".join(parts)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(status={self.status!r}, reason={self.reason!r})"


# --- config (keys.json) -----------------------------------------------------------------------------------------


class ConfigError(PolymathError):
    description = "Polymath config (keys.json) problem"


class ConfigMissing(ConfigError):
    description = "keys.json not found – Polymath not installed or never started"


class ConfigInvalid(ConfigError):
    description = "keys.json unreadable or has unexpected content"


class CertRejected(ConfigInvalid):
    description = "Polymath TLS cert path rejected (outside $HOME, missing, not a regular file or foreign user)"


# --- transport / HTTP ---------------------------------------------------------------------------------------------


class NotRunning(PolymathError):
    description = "Polymath API not reachable (not running?)"


class ApiDisabled(PolymathError):
    description = "Flux API disabled in Polymath settings (apiActive=false)"


class TlsError(PolymathError):
    description = "TLS verification against Polymath's cert failed"


class Timeout(PolymathError):
    description = "Polymath did not answer in time"


class ProtocolError(PolymathError):
    description = "unexpected response from Polymath"


class BadRequest(PolymathError):
    description = "Polymath rejected the request (400)"


class Unauthorized(PolymathError):
    description = "API key missing or invalid (401) – registration needed"


class KeyUnavailable(PolymathError):
    """The key store (libsecret) could not be read for a request – keyring locked at boot, no D-Bus session yet.
    Nothing was sent to Polymath; transient, so callers treat it like a connection problem."""

    description = "API key store not available (keyring locked?)"


class Denied(PolymathError):
    description = "request denied (403) – never retried automatically"


class Banned(Denied):
    description = "app banned in Polymath (403) – user must unban it in Polymath"


class NotFound(PolymathError):
    description = "unknown endpoint (404)"


class RegistrationRequired(PolymathError):
    """Raised by services: no usable key. Only the user fixes it (`flux-hyprland-bridge register`)."""

    description = "API key missing or rejected – user must run 'flux-hyprland-bridge register'"

    def __init__(self, reason: str | None = None, *, blocked: bool = False) -> None:
        super().__init__(None, reason)
        self.blocked = blocked  # an earlier registration attempt was denied (403)
