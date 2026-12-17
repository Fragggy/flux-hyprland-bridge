"""Keep-alive: `GET /authentication/check` every few seconds – Polymath's detection overrides expire 20 s
after the last authenticated request. Reports connection loss/recovery through callbacks; backs off while Polymath is
unreachable; stops on a 403 (never retried automatically).
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable

from flux_hyprland_bridge.polymath.client import Backoff, PolymathClient, retryable
from flux_hyprland_bridge.polymath.errors import PolymathError

log = logging.getLogger(__name__)

DEFAULT_INTERVAL = 5.0


class KeepAlive:
    """Callbacks run in the keep-alive thread and must be quick.

    `on_regained()` fires on every transition to "connected", including the first successful check – use it to send
    full state after every (re)connect. `on_lost(err)` fires on every transition to "not connected" (including a
    failing first check); `err` is a content-free PolymathError (e.g. NotRunning, Unauthorized).
    `on_check(connected)` fires after every check – wire `RestartWatch.observe` here (polymath/restart.py) to catch
    fast Polymath restarts that never show up as a failed check.
    """

    def __init__(
        self,
        client: PolymathClient,
        *,
        interval: float = DEFAULT_INTERVAL,
        on_lost: Callable[[PolymathError], None] | None = None,
        on_regained: Callable[[], None] | None = None,
        backoff: Backoff | None = None,
        timeout: float | None = None,
        on_check: Callable[[bool], object] | None = None,
    ) -> None:
        if interval <= 0:
            raise ValueError("interval must be > 0")
        self.client = client
        self.interval = interval
        self.timeout = interval if timeout is None else timeout
        self.on_lost = on_lost
        self.on_regained = on_regained
        self.on_check = on_check
        self.backoff = backoff if backoff is not None else Backoff(base=interval, cap=max(interval, 30.0))
        self.connected: bool | None = None
        self.stopped_by_403 = False
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def tick(self) -> float | None:
        """One check. Returns the delay until the next one, or None if the loop must stop (403)."""
        error: PolymathError | None = None
        try:
            self.client.check_auth(timeout=self.timeout)
        except PolymathError as err:
            error = err

        if error is None:
            if self.connected is not True:
                self.connected = True
                log.info("%s: connected to Polymath", self.client.app_name)
                self._call(self.on_regained)
            self._call(self.on_check, True)
            self.backoff.reset()
            return self.interval

        if self.connected is not False:
            self.connected = False
            log.warning("%s: Polymath connection lost: %s", self.client.app_name, error)
            self._call(self.on_lost, error)
        self._call(self.on_check, False)
        if not retryable(error):
            self.stopped_by_403 = True
            log.warning("%s: keep-alive stopped after %s (403 is never retried)", self.client.app_name, error)
            return None
        return max(self.interval, self.backoff.next(error))

    def run(self) -> None:
        """Loop until `stop()` (or a 403). Blocking; use `start()` for a background thread."""
        while not self._stop.is_set():
            delay = self.tick()
            if delay is None:
                return
            self._stop.wait(delay)

    def start(self) -> threading.Thread:
        self._stop.clear()
        self._thread = threading.Thread(target=self.run, name="polymath-keepalive", daemon=True)
        self._thread.start()
        return self._thread

    def stop(self, join_timeout: float | None = 10.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(join_timeout)

    def _call(self, callback: Callable[..., object] | None, *args: object) -> None:
        if callback is None:
            return
        try:
            callback(*args)
        except Exception as exc:  # a broken callback must not kill the keep-alive
            log.error("keep-alive callback failed: %s", type(exc).__name__)
