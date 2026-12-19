"""`flux-hyprland-bridge run`: Hyprland → Polymath foreground app, process list and input language.

Run by the systemd user unit `flux-hyprland-bridge.service` with the system python (stdlib only). Polymath cannot see the foreground window under
Hyprland (its X11 `xprop` detection returns nothing), so this service feeds its Linux detection
overrides (upstream README "Detection overrides"):

- `POST /config/updateActiveProcess {"process": <mapped window class>}` on every focus change (debounced),
- `POST /config/updateProcesses {"processes": [<mapped classes of all windows>]}` when windows open/close,
- `POST /config/updateInputLanguage {"layout": "de"}` when the xkb layout changes.

Polymath discards these values 20 s after our last authenticated request, so the keep-alive (`auth/check` every 5 s)
runs all the time. The full state is re-sent after every (re)connect, a detected Polymath restart (`RestartWatch`),
a keep-alive gap of more than `RESEND_GAP` s on the boot clock (suspend/resume – the overrides are gone then), a
keyboard USB reconnect (`polymath.device.KeyboardWatch`, sysfs – the replugged keyboard may have lost the active app;
not verified whether Polymath forwards an unchanged value again) and after the key is accepted again.

Registration: the service never registers; `Registrar.ensure()` is re-checked every
`REGISTRATION_RECHECK` s while the key is missing (notification at most hourly). A 403 is never retried: exit
`EXIT_DENIED` (listed in the unit's `RestartPreventExitStatus`). A keyring that is still locked at boot is waited
for in-process (`keystore.KeystoreWait`, up to 15 min, then `EXIT_UNAVAILABLE` = 1 and a restart by systemd).

Privacy: window titles never leave `bridge.hyprland`; class names and layouts are not
logged either (web-app classes contain domains) – logs carry state changes, counts and mapped yes/no only.
"""

from __future__ import annotations

import logging
import queue
import signal
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from types import FrameType
from typing import Any

from flux_hyprland_bridge import config as app_config
from flux_hyprland_bridge.bridge import hyprland as hypr
from flux_hyprland_bridge.bridge.mapping import ClassMap, MappingError
from flux_hyprland_bridge.polymath.client import Backoff
from flux_hyprland_bridge.polymath.device import KeyboardWatch
from flux_hyprland_bridge.polymath.errors import (
    BadRequest,
    Denied,
    KeyUnavailable,
    PolymathError,
    RegistrationRequired,
    Unauthorized,
)
from flux_hyprland_bridge.polymath.keepalive import KeepAlive
from flux_hyprland_bridge.polymath.keystore import KeystoreError, KeystoreWait
from flux_hyprland_bridge.polymath.registration import Registrar
from flux_hyprland_bridge.polymath.restart import RestartWatch

log = logging.getLogger(__name__)

APP = "flux-hyprland-bridge"
EXIT_OK = 0
EXIT_UNAVAILABLE = 1  # keyring still unreadable after keystore.KEYSTORE_WAIT s – restarted by systemd later
EXIT_CONFIG = 2
EXIT_DENIED = 3
LOOP_TICK = 5.0
REGISTRATION_RECHECK = 60.0
PROCESS_DEBOUNCE = 0.5  # windows open/close in bursts (workspace restore, app start)
RESEND_GAP = 15.0  # Polymath drops overrides 20 s after the last request – resend if a check gap came close
MAX_PROCESSES = 256
FAILURE_WARN_INTERVAL = 600.0  # an override failure is logged as WARNING at most every 10 min per endpoint
UNMAPPED_PROCESS = "flux-hyprland-bridge-other"  # active process sent for unmapped apps when send_unmapped = false

ACTIVE_PATH = "/config/updateActiveProcess"
PROCESSES_PATH = "/config/updateProcesses"
LANGUAGE_PATH = "/config/updateInputLanguage"


def boottime() -> float:
    """Seconds on CLOCK_BOOTTIME – unlike `time.monotonic()` it keeps counting during suspend."""
    return time.clock_gettime(time.CLOCK_BOOTTIME)


@dataclass(frozen=True)
class _Resend:
    reason: str


Request = Callable[[hypr.Instance, str], Any]


class BridgeService:
    def __init__(
        self,
        registrar: Registrar,
        cfg: app_config.BridgeConfig | None = None,
        *,
        classmap: ClassMap | None = None,
        finder: hypr.Finder = hypr.find_instance,
        hypr_request: Request = hypr.request,
        watch: RestartWatch | None = None,
        keyboard: KeyboardWatch | None = None,
        keepalive_interval: float = 5.0,
        monotonic: Callable[[], float] = time.monotonic,
        clock_boot: Callable[[], float] = boottime,
        reader_poll: float = 1.0,
    ) -> None:
        self.cfg = cfg if cfg is not None else app_config.BridgeConfig()
        self.registrar = registrar
        self.client = registrar.client
        self.classmap = classmap if classmap is not None else ClassMap(self.cfg.mapping)
        self.watch = watch if watch is not None else RestartWatch()
        self.keyboard = keyboard  # None = no USB reconnect detection (main() builds it from [keyboard])
        self.debounce = self.cfg.debounce_ms / 1000.0
        self._request = hypr_request
        self._monotonic = monotonic
        self._boot = clock_boot
        self.events: queue.Queue[hypr.Event | _Resend] = queue.Queue()
        self.reader = hypr.EventReader(self.events.put, finder=finder, poll=reader_poll)
        self.keepalive = KeepAlive(
            self.client, interval=keepalive_interval, on_check=self._on_check,
            on_regained=lambda: self.events.put(_Resend("connected")),
        )
        self.stop_event = threading.Event()
        self.exit_code = EXIT_OK
        self.registered = False
        self.instance: hypr.Instance | None = None
        # desired state (None = unknown) and what Polymath has acknowledged
        self.active: str | None = None
        self.processes: tuple[str, ...] | None = None
        self.layout: str | None = None
        self.sent: dict[str, Any] = {}
        self._force = False  # re-send everything at the next opportunity
        self._due: dict[str, float] = {}  # "active" / "processes" / "layout" -> monotonic due time
        self._focus_class: str | None = None  # class from the last focus event (None = query Hyprland)
        self._next_registration_check = 0.0
        self._retry_at: float | None = None
        self._backoff = Backoff(base=1.0, cap=30.0)
        self._rejected: set[str] = set()  # paths answered 400 – not retried until the next resend
        self._last_ok: float | None = None
        self._ok_lock = threading.Lock()
        self._active_mapped = False
        self._last_failure = ""
        self._warned: dict[str, float] = {}  # endpoint -> monotonic time of the last WARNING
        self.keystore_wait = KeystoreWait("bridge service")

    # --- loop ---------------------------------------------------------------------------------------------------

    def run(self) -> int:
        self.reader.start()
        self.keepalive.start()
        try:
            while not self.stop_event.is_set():
                wait = self.step()
                if self.stop_event.is_set():
                    break
                try:
                    item = self.events.get(timeout=wait)
                except queue.Empty:
                    continue
                self.handle(item)
        finally:
            self.keepalive.stop()
            self.reader.stop()
            log.info("bridge service stopped")
        return self.exit_code

    def stop(self, *_: object) -> None:
        self.stop_event.set()
        self.events.put(_Resend("stop"))  # wake the loop

    def step(self) -> float:
        """Drain queued events, do what is due; returns the seconds until the next due action (≤ LOOP_TICK)."""
        while True:
            try:
                item = self.events.get_nowait()
            except queue.Empty:
                break
            self.handle(item)
        self._check_registration()
        reason = self.watch.take()
        if reason is not None:
            self._request_resend(f"polymath restart ({reason})")
        if self.keyboard is not None and self.keyboard.poll():
            self._request_resend("keyboard reconnected")
        now = self._monotonic()
        self._refresh_due(now)
        if self.registered and not self.stop_event.is_set():
            if self._retry_at is None or now >= self._retry_at:
                self._send_changes()
        return self._next_wait()

    def handle(self, item: hypr.Event | _Resend) -> None:
        now = self._monotonic()
        if isinstance(item, _Resend):
            if item.reason != "stop":
                self._request_resend(item.reason)
        elif isinstance(item, hypr.Connected):
            self.instance = item.instance
            for part in ("active", "processes", "layout"):
                self._due[part] = now
            self._focus_class = None
        elif isinstance(item, hypr.Disconnected):
            self.instance = None
        elif isinstance(item, hypr.ActiveWindow):
            if item.empty:
                return  # no focused window: keep the last app (Polymath keeps its profile)
            self._focus_class = item.cls  # None = implausible class in the event → ask Hyprland
            self._due.setdefault("active", now + self.debounce)
        elif isinstance(item, hypr.WindowsChanged):
            self._due.setdefault("processes", now + PROCESS_DEBOUNCE)
        elif isinstance(item, hypr.LayoutChanged):
            self._due.setdefault("layout", now + self.debounce)

    # --- parts --------------------------------------------------------------------------------------------------

    def _on_check(self, ok: bool) -> None:
        """Keep-alive thread: restart detection + suspend gap (overrides expired although no check failed)."""
        self.watch.observe(ok)
        if not ok:
            return
        now = self._boot()
        with self._ok_lock:
            last, self._last_ok = self._last_ok, now
        if last is not None and now - last > RESEND_GAP:
            self.events.put(_Resend("keep-alive gap"))

    def _request_resend(self, reason: str) -> None:
        if not self._force:
            log.info("bridge: re-sending state (%s)", reason)
        self._force = True
        self._rejected.clear()
        self._retry_at = None

    def _check_registration(self) -> None:
        if self.registered:
            return
        now = self._monotonic()
        if now < self._next_registration_check:
            return
        self._next_registration_check = now + REGISTRATION_RECHECK
        problem: PolymathError | None = None
        keystore_unreadable = False
        try:
            self.registrar.ensure()  # never registers; notifies the user at most hourly
        except KeyUnavailable:
            keystore_unreadable = True
        except PolymathError as err:
            problem = err
        except KeystoreError:
            keystore_unreadable = True
        if keystore_unreadable:  # keyring locked at boot: bounded in-process wait instead of a crash loop
            next_check = self.keystore_wait.failed(now)
            if next_check is None:
                self.exit_code = EXIT_UNAVAILABLE
                self.stop_event.set()
            else:
                self._next_registration_check = next_check
            return
        self.keystore_wait.ok()
        if problem is None:
            self.registered = True
            log.info("bridge service: API key accepted")
            self._request_resend("key accepted")
        elif not isinstance(problem, RegistrationRequired):
            log.debug("registration check failed: %s", type(problem).__name__)

    def _refresh_due(self, now: float) -> None:
        """Query Hyprland for every due part (state is kept even without a key, so it is ready on registration)."""
        due = [part for part, at in self._due.items() if at <= now]
        for part in due:
            del self._due[part]
            if part == "active":
                self._refresh_active()
            elif part == "processes" and self.cfg.send_processes:
                self._refresh_processes()
            elif part == "layout" and self.cfg.send_layout:
                self._refresh_layout()

    def _query(self, command: str) -> Any:
        if self.instance is None:
            return None
        try:
            return self._request(self.instance, command)
        except hypr.HyprError as err:
            log.debug("hyprland %s query failed: %s", command, err.reason)
            return None

    def _refresh_active(self) -> None:
        cls = self._focus_class
        self._focus_class = None
        if cls is None:
            cls = hypr.active_class(self._query("activewindow"))
        if cls is not None:
            mapped = self.classmap.mapped(cls)
            self._active_mapped = mapped
            # with send_unmapped = false the mapping is an allowlist; an unmapped app is reported as a fixed
            # placeholder so the previous (mapped) app does not stay active in Polymath.
            self.active = self.classmap.resolve(cls) if mapped or self.cfg.send_unmapped else UNMAPPED_PROCESS
            log.debug("active app changed (mapped: %s)", "yes" if mapped else "no")

    def _refresh_processes(self) -> None:
        data = self._query("clients")
        if data is None:
            return
        names: dict[str, None] = {}
        for cls in hypr.client_classes(data):
            if not self.cfg.send_unmapped and not self.classmap.mapped(cls):
                continue  # allowlist mode – unmapped classes never leave the bridge
            names.setdefault(self.classmap.resolve(cls), None)
        self.processes = tuple(sorted(names))[:MAX_PROCESSES]

    def _refresh_layout(self) -> None:
        layout = hypr.layout_from_devices(self._query("devices"))
        if layout is not None:
            self.layout = layout

    def _wanted(self) -> list[tuple[str, dict[str, Any]]]:
        """(path, body) in send order: list first (Polymath's app picker), then the active app, then the layout."""
        out: list[tuple[str, dict[str, Any]]] = []
        if self.cfg.send_processes and self.processes is not None:
            out.append((PROCESSES_PATH, {"processes": list(self.processes)}))
        if self.active is not None:
            out.append((ACTIVE_PATH, {"process": self.active}))
        if self.cfg.send_layout and self.layout is not None:
            out.append((LANGUAGE_PATH, {"layout": self.layout}))
        return out

    def _send_changes(self) -> None:
        force = self._force
        wanted = self._wanted()
        if force and not wanted:
            return  # nothing known yet (Hyprland not answered) – keep the full resend pending
        all_ok = True
        results: dict[str, str] = {}
        for path, body in wanted:
            if path in self._rejected:
                results[path] = "rejected-before"
                continue
            if not force and self.sent.get(path) == body:
                continue
            outcome = self._post(path, body)
            results[path] = "ok" if outcome is True else self._last_failure
            if outcome is None:  # transport/auth problem – retry later with everything still pending
                all_ok = False
                break
            if outcome is False:
                continue
            self.sent[path] = body
            if path == ACTIVE_PATH:
                log.debug("active app sent")
            elif path == PROCESSES_PATH:
                log.debug("process list sent: %d entries", len(body["processes"]))
            else:
                log.debug("input language sent")
        if force:
            log.info("%s", self._state_line(results))
        if all_ok:
            self._force = False
            self._retry_at = None
            self._backoff.reset()

    def _state_line(self, results: dict[str, str]) -> str:
        """Result summary of a full-state resend: counts, mapped yes/no and ok/error status – never names."""
        def part(path: str, enabled: bool, known: bool) -> str:
            if not enabled:
                return "off"
            if not known:
                return "unknown"
            return results.get(path, "pending")

        procs = self.processes
        process_list = part(PROCESSES_PATH, self.cfg.send_processes, procs is not None)
        active = part(ACTIVE_PATH, True, self.active is not None)
        layout = part(LANGUAGE_PATH, self.cfg.send_layout, self.layout is not None)
        count = len(procs) if procs is not None else 0
        kind = "unmapped" if self.active == UNMAPPED_PROCESS or not self._active_mapped else "mapped"
        return (f"bridge: state sent process_list={count} {process_list}, active={kind} {active}, "
                f"layout={layout}")

    def _warn_failure(self, path: str, label: str) -> None:
        """WARNING at most once per FAILURE_WARN_INTERVAL per endpoint, DEBUG otherwise (no journal flood)."""
        now = self._monotonic()
        last = self._warned.get(path)
        level = logging.WARNING if last is None or now - last >= FAILURE_WARN_INTERVAL else logging.DEBUG
        if level == logging.WARNING:
            self._warned[path] = now
        log.log(level, "bridge: override %s failed (%s)", path.rsplit("/", 1)[-1], label)

    def _post(self, path: str, body: dict[str, Any]) -> bool | None:
        """True = accepted, False = rejected with 400 (not retried), None = retry later.

        On failure `_last_failure` holds a content-free label (error type + HTTP status)."""
        error: PolymathError | None = None
        try:
            self.client.post(path, body)
        except PolymathError as err:
            error = err
        if error is None:
            return True
        status = getattr(error, "status", None)
        self._last_failure = type(error).__name__ + (f" {status}" if status else "")
        if isinstance(error, Denied):
            log.error("bridge service: Polymath answered 403 (%s) – not retried, stopping", type(error).__name__)
            self.exit_code = EXIT_DENIED
            self.stop_event.set()
            return None
        if isinstance(error, (Unauthorized, RegistrationRequired)):
            if self.registered:
                log.warning("bridge service: API key no longer accepted")
            self.registered = False
            self._next_registration_check = 0.0
            self._force = True
            return None
        if isinstance(error, BadRequest):
            self._warn_failure(path, f"{self._last_failure}, not retried until the next resend")
            self._rejected.add(path)
            return False
        delay = self._backoff.next(error)
        self._retry_at = self._monotonic() + delay
        self._force = True
        self._warn_failure(path, f"{self._last_failure}, retry in {delay:.1f} s")
        return None

    def _next_wait(self) -> float:
        now = self._monotonic()
        times = list(self._due.values())
        if self.registered and self._retry_at is not None:
            times.append(self._retry_at)
        elif self.registered and self._force:
            times.append(now + 1.0)  # e.g. a pending resend while Hyprland has not answered yet
        if not self.registered:
            times.append(self._next_registration_check)
        wait = min([LOOP_TICK, *(t - now for t in times)])
        return max(0.0, wait)


def main() -> int:
    """Entry point for `flux-hyprland-bridge run` (logging configured by the CLI, `cli.configure_service_logging`)."""
    cfg: app_config.Config | None = None
    try:
        cfg = app_config.load()
    except app_config.ConfigError as err:
        log.error("config invalid: %s", err)
    if cfg is None:
        return EXIT_CONFIG
    classmap: ClassMap | None = None
    try:
        classmap = ClassMap(cfg.bridge.mapping)
    except MappingError as err:
        log.error("bridge mapping invalid: %s", err)
    if classmap is None:
        return EXIT_CONFIG
    service = BridgeService(
        Registrar(APP), cfg.bridge, classmap=classmap, keyboard=KeyboardWatch.from_config(cfg.keyboard)
    )

    def handle(signum: int, frame: FrameType | None) -> None:
        service.stop()

    signal.signal(signal.SIGTERM, handle)
    signal.signal(signal.SIGINT, handle)
    log.info(
        "bridge service started (process list %s, layout %s, %d mapping entries)",
        "on" if cfg.bridge.send_processes else "off", "on" if cfg.bridge.send_layout else "off",
        len(classmap.table),
    )
    return service.run()
