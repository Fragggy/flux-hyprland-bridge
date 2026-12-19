"""Hyprland bridge: event parsing, instance discovery, request socket, reader reconnect, service against the
mock Polymath (titles never forwarded or logged, debounce, resend after reconnect/restart/gap, keep-alive expiry).
All data is synthetic."""

from __future__ import annotations

import logging
import os
import shutil
import tempfile
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from fake_hyprland import SIGNATURE, TITLE_MARK, FakeHyprland, client
from fake_sysfs import FakeUsb

from flux_hyprland_bridge import cli, config, doctor
from flux_hyprland_bridge.bridge import hyprland as hypr
from flux_hyprland_bridge.bridge import service as bsvc
from flux_hyprland_bridge.bridge.mapping import ClassMap, MappingError, load_defaults, parse_table
from flux_hyprland_bridge.polymath.device import KeyboardConfig, KeyboardWatch
from flux_hyprland_bridge.polymath.errors import BadRequest, Denied
from flux_hyprland_bridge.polymath.registration import Registrar
from flux_hyprland_bridge.polymath.restart import RestartWatch

APP = "flux-hyprland-bridge"
ACTIVE = "/v1/config/updateActiveProcess"
PROCESSES = "/v1/config/updateProcesses"
LANGUAGE = "/v1/config/updateInputLanguage"
CHECK = "/v1/authentication/check"
REGISTER = "/v1/authentication/register"


# --- pure functions -----------------------------------------------------------------------------------------------


def test_parse_event_keeps_class_and_drops_title() -> None:
    (ev,) = hypr.parse_event(f"activewindow>>org.example.editor,{TITLE_MARK}, with, commas".encode())
    assert ev == hypr.ActiveWindow("org.example.editor")
    assert TITLE_MARK not in repr(ev)
    assert hypr.parse_event(b"activewindow>>,") == [hypr.ActiveWindow(None, empty=True)]
    assert hypr.parse_event(b"activewindow>>bad\x01class,t") == [hypr.ActiveWindow(None)]
    assert hypr.parse_event(b"activewindow>>\xff\xfe,t") == [hypr.ActiveWindow(None)]
    assert hypr.parse_event(b"openwindow>>55aa,1,org.example.editor," + TITLE_MARK.encode()) == [hypr.WindowsChanged()]
    assert hypr.parse_event(b"closewindow>>55aa") == [hypr.WindowsChanged()]
    assert hypr.parse_event(b"activelayout>>main-kbd,German") == [hypr.LayoutChanged()]
    assert hypr.parse_event(b"configreloaded>>") == [hypr.WindowsChanged(), hypr.LayoutChanged()]
    for ignored in (b"windowtitle>>55aa", b"windowtitlev2>>55aa," + TITLE_MARK.encode(), b"activewindowv2>>55aa",
                    b"workspace>>2", b"garbage"):
        assert hypr.parse_event(ignored) == []


def test_line_splitter_drops_overlong_lines() -> None:
    s = hypr.LineSplitter(limit=16)
    assert s.feed(b"a>>1\nb>") == [b"a>>1"]
    assert s.feed(b">2\n") == [b"b>>2"]
    assert s.feed(b"x" * 40) == []  # over the limit, no newline yet
    assert s.feed(b"tail\nc>>3\n") == [b"c>>3"]  # the tail of the long line is dropped too


@pytest.mark.parametrize(
    ("value", "ok"),
    [("org.example.App", True), ("brave-example.org__-Default", True), ("steam_app_1", True), ("Code", True),
     ("Some App", True), ("", False), (" lead", False), ("a\nb", False), ("x" * 129, False), ("a/b", False),
     ("a\"b", False), (None, False), (7, False)],
)
def test_valid_class(value: object, ok: bool) -> None:
    assert (hypr.valid_class(value) is not None) is ok


def test_layout_from_devices() -> None:
    devices: dict[str, Any] = {"keyboards": [
        {"name": "virtual", "layout": "us", "variant": "", "active_layout_index": 0, "main": False},
        {"name": "main", "layout": "de,us", "variant": ",dvorak", "active_layout_index": 1, "main": True},
    ]}
    assert hypr.layout_from_devices(devices) == "us+dvorak"
    devices["keyboards"][1]["active_layout_index"] = 0
    assert hypr.layout_from_devices(devices) == "de"
    devices["keyboards"][1]["main"] = False
    assert hypr.layout_from_devices(devices) == "us"  # no main keyboard: the first one
    assert hypr.layout_from_devices({"keyboards": [{"layout": "de", "active_layout_index": 5}]}) is None
    assert hypr.layout_from_devices({"keyboards": [{"layout": "d e;rm", "active_layout_index": 0}]}) is None
    assert hypr.layout_from_devices({"keyboards": []}) is None
    assert hypr.layout_from_devices(None) is None


def test_client_classes_and_active_class_drop_titles() -> None:
    data = [client("b.app"), client("a.app"), client("b.app"), client("bad/class"), "junk"]
    assert hypr.client_classes(data) == ["b.app", "a.app"]
    assert hypr.active_class(client("a.app")) == "a.app"
    assert hypr.active_class({}) is None


def test_mapping_defaults_and_overrides() -> None:
    assert load_defaults() == {}  # no verified defaults yet (probe 2026-12-17)
    m = ClassMap({"chat.app": "chat"}, defaults={"a.app": "alpha", "chat.app": "x"})
    assert m.resolve("chat.app") == "chat" and m.resolve("a.app") == "alpha" and m.resolve("z.app") == "z.app"
    assert m.mapped("a.app") and not m.mapped("z.app")
    with pytest.raises(MappingError) as err:
        parse_table({"ok.app": "bad/value-SECRET"}, "[t]")
    assert "SECRET" not in str(err.value)


def test_config_bridge_section() -> None:
    cfg = config.parse({"bridge": {"debounce_ms": 50, "send_layout": False, "mapping": {"chat.app": "chat"}}})
    assert cfg.bridge.debounce_ms == 50 and cfg.bridge.send_layout is False and cfg.bridge.send_processes is True
    assert dict(cfg.bridge.mapping) == {"chat.app": "chat"}
    assert config.Config().bridge.debounce_ms == 150
    with pytest.raises(config.ConfigError) as err:
        config.parse({"bridge": {"mapping": {"x": "SECRET value;"}}})
    assert "SECRET" not in str(err.value)
    with pytest.raises(config.ConfigError):
        config.parse({"bridge": {"debounce_ms": 5000}})
    with pytest.raises(config.ConfigError):
        config.parse({"bridge": {"unknown": 1}})


def test_cli_has_run_command() -> None:
    assert cli.build_parser().parse_args(["run"]).command == "run"


# --- Hyprland sockets ---------------------------------------------------------------------------------------------


@pytest.fixture
def runtime(monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """A short private runtime dir (AF_UNIX paths are limited to 108 bytes)."""
    path = Path(tempfile.mkdtemp(prefix="fch-"))
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(path))
    monkeypatch.setenv("HYPRLAND_INSTANCE_SIGNATURE", SIGNATURE)
    yield path
    shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def hyprland(runtime: Path) -> Iterator[FakeHyprland]:
    fake = FakeHyprland(runtime).start()
    yield fake
    fake.stop()


def test_find_instance(runtime: Path, hyprland: FakeHyprland, monkeypatch: pytest.MonkeyPatch) -> None:
    assert hypr.find_instance() == hypr.Instance(hyprland.directory)
    # stale signature (Hyprland restarted): newest live instance is used
    monkeypatch.setenv("HYPRLAND_INSTANCE_SIGNATURE", "gone_1_1")
    assert hypr.find_instance() == hypr.Instance(hyprland.directory)
    monkeypatch.setenv("HYPRLAND_INSTANCE_SIGNATURE", "../evil")
    assert hypr.find_instance() == hypr.Instance(hyprland.directory)
    os.chmod(hyprland.directory, 0o777)  # shared-writable instance dir is not trusted
    try:
        assert hypr.find_instance() is None
    finally:
        os.chmod(hyprland.directory, 0o700)
    assert hypr.find_instance({"XDG_RUNTIME_DIR": "relative"}) is None
    assert hypr.find_instance({}) is None


def test_request_socket(hyprland: FakeHyprland) -> None:
    inst = hypr.find_instance()
    assert inst is not None
    assert hypr.client_classes(hypr.request(inst, "clients")) == ["org.example.editor", "org.example.term"]
    assert hypr.layout_from_devices(hypr.request(inst, "devices")) == "de"
    with pytest.raises(ValueError):
        hypr.request(inst, "dispatch exec x")
    hyprland.active = "not json"  # type: ignore[assignment]
    hyprland.devices = None  # type: ignore[assignment]  -> fake answers "unknown request"
    with pytest.raises(hypr.HyprError) as err:
        hypr.request(inst, "devices")
    assert err.value.__context__ is None and err.value.reason == "invalid JSON reply"


def _wait(cond: Callable[[], bool], timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cond():
            return
        time.sleep(0.01)
    raise AssertionError("condition not met in time")


def test_event_reader_reconnects_after_hyprland_restart(runtime: Path, hyprland: FakeHyprland) -> None:
    events: list[hypr.Event] = []
    reader = hypr.EventReader(events.append, min_delay=0.05, max_delay=0.1, poll=0.05)
    reader.start()
    try:
        hyprland.wait_connected()
        hyprland.emit(f"activewindow>>org.example.term,{TITLE_MARK}", "windowtitle>>55aa")
        _wait(lambda: hypr.ActiveWindow("org.example.term") in events)
        assert isinstance(events[0], hypr.Connected)
        hyprland.stop()
        _wait(lambda: any(isinstance(e, hypr.Disconnected) for e in events))
        restarted = FakeHyprland(runtime).start()
        try:
            restarted.wait_connected()
            _wait(lambda: sum(isinstance(e, hypr.Connected) for e in events) == 2)
        finally:
            restarted.stop()
    finally:
        reader.stop()
    assert TITLE_MARK not in repr(events)


# --- service ------------------------------------------------------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.mono = 1000.0
        self.boot = 5000.0

    def monotonic(self) -> float:
        return self.mono

    def boottime(self) -> float:
        return self.boot

    def advance(self, seconds: float) -> None:
        self.mono += seconds
        self.boot += seconds


class FakeProbe:
    def __init__(self) -> None:
        self.value: tuple[int, int] | None = (100, 5000)

    def __call__(self) -> tuple[int, int] | None:
        return self.value


@pytest.fixture
def bridge_keys(mock_polymath: Any, write_keys: Callable[..., Path], fake_keystore: Any) -> Any:
    write_keys(openPort=mock_polymath.port, apiKeys={APP: "0" * 64})
    return mock_polymath


@pytest.fixture
def make_bridge(
    bridge_keys: Any, fake_keystore: Any, tmp_path: Path
) -> Callable[..., tuple[bsvc.BridgeService, Clock]]:
    def _make(cfg: config.BridgeConfig | None = None, probe: FakeProbe | None = None,
              classmap: ClassMap | None = None, real_clock: bool = False,
              keepalive: float = 5.0) -> tuple[bsvc.BridgeService, Clock]:
        clock = Clock()
        registrar = Registrar(APP, keystore=fake_keystore, state_dir=tmp_path / "state")
        kw: dict[str, Any] = {} if real_clock else {"monotonic": clock.monotonic, "clock_boot": clock.boottime}
        service = bsvc.BridgeService(
            registrar, cfg or config.BridgeConfig(), classmap=classmap or ClassMap({}, defaults={}),
            watch=RestartWatch(probe or FakeProbe()), keepalive_interval=keepalive, reader_poll=0.05, **kw,
        )
        return service, clock

    return _make


def _bodies(mock: Any, path: str) -> list[Any]:
    return [r.body for r in mock.requests_to(path)]


def _connect(service: bsvc.BridgeService) -> None:
    inst = hypr.find_instance()
    assert inst is not None
    service.handle(hypr.Connected(inst))


def test_service_sends_state_without_titles(
    make_bridge: Callable[..., Any], bridge_keys: Any, fake_keystore: Any, hyprland: FakeHyprland,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    fake_keystore.keys[APP] = bridge_keys.add_app(APP)
    service, clock = make_bridge(classmap=ClassMap({"org.example.term": "terminal"}, defaults={}))
    _connect(service)
    service.step()
    assert service.registered
    assert _bodies(bridge_keys, PROCESSES) == [{"processes": ["org.example.editor", "terminal"]}]
    assert _bodies(bridge_keys, ACTIVE) == [{"process": "org.example.editor"}]
    assert _bodies(bridge_keys, LANGUAGE) == [{"layout": "de"}]
    # focus change: the class from the event is used, mapped; the title is dropped
    service.handle(hypr.parse_event(f"activewindow>>org.example.term,{TITLE_MARK}".encode())[0])
    service.step()
    assert len(_bodies(bridge_keys, ACTIVE)) == 1  # debounced, not due yet
    clock.advance(0.2)
    service.step()
    assert _bodies(bridge_keys, ACTIVE)[-1] == {"process": "terminal"}
    clock.advance(10)
    service.step()  # nothing changed: nothing re-sent
    assert len(_bodies(bridge_keys, ACTIVE)) == 2 and len(_bodies(bridge_keys, PROCESSES)) == 1
    everything = repr([r.body for r in bridge_keys.requests]) + caplog.text
    assert TITLE_MARK not in everything
    for name in ("org.example.editor", "org.example.term", "terminal"):
        assert name not in caplog.text  # class/process names are not logged either
    assert bridge_keys.requests_to(REGISTER) == []


def test_full_resend_logs_result_line_and_rate_limited_warnings(
    make_bridge: Callable[..., Any], bridge_keys: Any, fake_keystore: Any, hyprland: FakeHyprland,
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from flux_hyprland_bridge.polymath.errors import NotRunning

    caplog.set_level(logging.INFO, logger="flux_hyprland_bridge")
    fake_keystore.keys[APP] = bridge_keys.add_app(APP)
    service, clock = make_bridge(classmap=ClassMap({"org.example.editor": "editor"}, defaults={}))
    service.step()  # key accepted, Hyprland not connected yet: the resend stays pending, no result line
    assert "state sent" not in caplog.text and service._force
    _connect(service)
    service.step()
    lines = [r.getMessage() for r in caplog.records if "state sent" in r.getMessage()]
    assert lines == ["bridge: state sent process_list=2 ok, active=mapped ok, layout=ok"]
    # a per-window change stays DEBUG – no new INFO line
    service.handle(hypr.ActiveWindow("org.example.term"))
    clock.advance(1)
    service.step()
    assert sum("state sent" in r.getMessage() for r in caplog.records) == 1
    # failing resend: result line with the error status, one WARNING per endpoint per interval
    real_post = service.client.post
    active_down = [True]

    def failing(path: str, body: Any = None, **kw: Any) -> Any:
        if path == bsvc.LANGUAGE_PATH:
            raise BadRequest(400)
        if path == bsvc.ACTIVE_PATH and active_down[0]:
            raise NotRunning()
        return real_post(path, body, **kw)

    monkeypatch.setattr(service.client, "post", failing)
    caplog.clear()
    service.handle(bsvc._Resend("connected"))
    service.step()
    msgs = [r.getMessage() for r in caplog.records]
    assert "bridge: state sent process_list=2 ok, active=unmapped NotRunning, layout=pending" in msgs
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1 and "updateActiveProcess failed (NotRunning" in warnings[0].getMessage()
    for _ in range(3):  # retries within the interval: no further WARNING
        clock.advance(40)
        service.step()
    assert sum(r.levelno == logging.WARNING and "updateActiveProcess" in r.getMessage()
               for r in caplog.records) == 1
    active_down[0] = False
    clock.advance(40)
    service.step()
    assert "bridge: state sent process_list=2 ok, active=unmapped ok, layout=BadRequest 400" in [
        r.getMessage() for r in caplog.records]
    assert any("updateInputLanguage failed (BadRequest 400" in r.getMessage() for r in caplog.records
               if r.levelno == logging.WARNING)
    for name in ("org.example", "editor", TITLE_MARK, '"de"'):
        assert name not in caplog.text


def test_send_unmapped_false_makes_mapping_an_allowlist(
    make_bridge: Callable[..., Any], bridge_keys: Any, fake_keystore: Any, hyprland: FakeHyprland
) -> None:
    fake_keystore.keys[APP] = bridge_keys.add_app(APP)
    cfg = config.parse({"bridge": {"send_unmapped": False}}).bridge
    assert config.Config().bridge.send_unmapped is True
    service, clock = make_bridge(cfg=cfg, classmap=ClassMap({"org.example.term": "terminal"}, defaults={}))
    _connect(service)
    service.step()
    assert _bodies(bridge_keys, PROCESSES) == [{"processes": ["terminal"]}]
    assert _bodies(bridge_keys, ACTIVE) == [{"process": bsvc.UNMAPPED_PROCESS}]  # editor is not mapped
    service.handle(hypr.ActiveWindow("org.example.term"))
    clock.advance(1)
    service.step()
    assert _bodies(bridge_keys, ACTIVE)[-1] == {"process": "terminal"}
    service.handle(hypr.ActiveWindow("org.example.editor"))
    clock.advance(1)
    service.step()
    assert _bodies(bridge_keys, ACTIVE)[-1] == {"process": bsvc.UNMAPPED_PROCESS}
    assert "org.example.editor" not in repr([r.body for r in bridge_keys.requests])


def test_debounce_sends_only_the_last_focus(
    make_bridge: Callable[..., Any], bridge_keys: Any, fake_keystore: Any, hyprland: FakeHyprland
) -> None:
    fake_keystore.keys[APP] = bridge_keys.add_app(APP)
    service, clock = make_bridge()
    _connect(service)
    service.step()
    for cls in ("a.app", "b.app", "c.app", "org.example.term"):
        service.handle(hypr.ActiveWindow(cls))
        clock.advance(0.03)
    service.step()
    clock.advance(0.2)
    service.step()
    assert _bodies(bridge_keys, ACTIVE) == [{"process": "org.example.editor"}, {"process": "org.example.term"}]
    # an empty workspace (no focused window) keeps the last app
    service.handle(hypr.ActiveWindow(None, empty=True))
    clock.advance(1)
    service.step()
    assert len(_bodies(bridge_keys, ACTIVE)) == 2


def test_windows_changed_and_layout_refresh(
    make_bridge: Callable[..., Any], bridge_keys: Any, fake_keystore: Any, hyprland: FakeHyprland
) -> None:
    fake_keystore.keys[APP] = bridge_keys.add_app(APP)
    service, clock = make_bridge()
    _connect(service)
    service.step()
    hyprland.clients.append(client("org.example.viewer"))
    hyprland.devices["keyboards"][1]["active_layout_index"] = 1
    service.handle(hypr.WindowsChanged())
    service.handle(hypr.WindowsChanged())
    service.handle(hypr.LayoutChanged())
    clock.advance(bsvc.PROCESS_DEBOUNCE)
    service.step()
    assert _bodies(bridge_keys, PROCESSES)[-1] == {
        "processes": ["org.example.editor", "org.example.term", "org.example.viewer"]
    }
    assert len(_bodies(bridge_keys, PROCESSES)) == 2
    assert _bodies(bridge_keys, LANGUAGE)[-1] == {"layout": "us+dvorak"}
    # an implausible class in the event → the class is asked from Hyprland instead
    hyprland.active = client("org.example.viewer")
    service.handle(hypr.ActiveWindow(None))
    clock.advance(1)
    service.step()
    assert _bodies(bridge_keys, ACTIVE)[-1] == {"process": "org.example.viewer"}


def test_resend_after_restart_reconnect_and_suspend_gap(
    make_bridge: Callable[..., Any], bridge_keys: Any, fake_keystore: Any, hyprland: FakeHyprland
) -> None:
    fake_keystore.keys[APP] = bridge_keys.add_app(APP)
    probe = FakeProbe()
    service, clock = make_bridge(probe=probe)
    _connect(service)
    service._on_check(True)
    service.step()
    assert len(_bodies(bridge_keys, ACTIVE)) == 1
    # fast Polymath restart (new process fingerprint, no failed check)
    probe.value = (200, 9000)
    service._on_check(True)
    service.step()
    assert len(_bodies(bridge_keys, ACTIVE)) == 2 and len(_bodies(bridge_keys, LANGUAGE)) == 2
    # suspend: the boot clock jumps although every check succeeded
    clock.boot += 60
    service._on_check(True)
    service.step()
    assert len(_bodies(bridge_keys, PROCESSES)) == 3
    # keep-alive regained (on_regained puts a resend)
    service.events.put(bsvc._Resend("connected"))
    service.step()
    assert len(_bodies(bridge_keys, ACTIVE)) == 4


def test_resend_after_keyboard_usb_reconnect(
    make_bridge: Callable[..., Any], bridge_keys: Any, fake_keystore: Any, hyprland: FakeHyprland, tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="flux_hyprland_bridge")
    fake_keystore.keys[APP] = bridge_keys.add_app(APP)
    service, clock = make_bridge()
    usb = FakeUsb(tmp_path / "sys")
    usb.keyboard()
    service.keyboard = KeyboardWatch(KeyboardConfig().usb_devices, root=usb.root, settle=8.0, monotonic=clock.monotonic)
    _connect(service)
    service.step()
    assert len(_bodies(bridge_keys, ACTIVE)) == 1

    def run(seconds: float) -> None:
        end = clock.mono + seconds
        while clock.mono < end:
            service.step()
            clock.advance(1.0)

    run(10)
    usb.unplug_keyboard()
    run(20)
    usb.keyboard()
    run(5)
    assert len(_bodies(bridge_keys, ACTIVE)) == 1  # settle time first
    run(10)
    assert len(_bodies(bridge_keys, ACTIVE)) == 2 and len(_bodies(bridge_keys, PROCESSES)) == 2
    assert len(_bodies(bridge_keys, LANGUAGE)) == 2
    assert "re-sending state (keyboard reconnected)" in caplog.text
    run(120)
    assert len(_bodies(bridge_keys, ACTIVE)) == 2  # once per reconnect


def test_unregistered_waits_then_sends_everything(
    make_bridge: Callable[..., Any], bridge_keys: Any, fake_keystore: Any, hyprland: FakeHyprland,
    no_real_helpers: list[tuple[str, str]],
) -> None:
    service, clock = make_bridge()
    _connect(service)
    for _ in range(3):
        service.step()
        clock.advance(30)
    assert not service.registered and service.active == "org.example.editor"
    assert bridge_keys.requests_to(ACTIVE) == [] and bridge_keys.requests_to(REGISTER) == []
    assert len(no_real_helpers) == 1  # notified once, never registered
    fake_keystore.keys[APP] = bridge_keys.add_app(APP)
    clock.advance(bsvc.REGISTRATION_RECHECK)
    service.step()
    assert service.registered
    assert _bodies(bridge_keys, ACTIVE) == [{"process": "org.example.editor"}]


def test_403_stops_and_400_is_not_retried(
    make_bridge: Callable[..., Any], bridge_keys: Any, fake_keystore: Any, hyprland: FakeHyprland,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_keystore.keys[APP] = bridge_keys.add_app(APP)
    service, clock = make_bridge()
    _connect(service)
    calls: list[str] = []

    def bad_language(path: str, body: Any = None, **kw: Any) -> Any:
        calls.append(path)
        if path == bsvc.LANGUAGE_PATH:
            raise BadRequest(400)
        return {"message": "Updated"}

    monkeypatch.setattr(service.client, "post", bad_language)
    service.step()
    clock.advance(10)
    service.step()
    assert calls.count(bsvc.LANGUAGE_PATH) == 1 and service.exit_code == bsvc.EXIT_OK

    def denied(path: str, body: Any = None, **kw: Any) -> Any:
        raise Denied(403)

    monkeypatch.setattr(service.client, "post", denied)
    service.handle(hypr.ActiveWindow("org.example.term"))
    clock.advance(1)
    service.step()
    assert service.exit_code == bsvc.EXIT_DENIED and service.stop_event.is_set()


def test_locked_keyring_at_boot_is_waited_for(
    make_bridge: Callable[..., Any], bridge_keys: Any, fake_keystore: Any, hyprland: FakeHyprland,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, logger="flux_hyprland_bridge")
    fake_keystore.keys[APP] = bridge_keys.add_app(APP)
    fake_keystore.unavailable = True
    service, clock = make_bridge()
    _connect(service)
    for _ in range(60):  # 5 minutes locked: no crash, no exit
        service.step()
        clock.advance(bsvc.LOOP_TICK)
    assert not service.registered and service.exit_code == bsvc.EXIT_OK and not service.stop_event.is_set()
    assert len([r for r in caplog.records if r.levelno == logging.WARNING and "keyring" in r.getMessage()]) == 1
    fake_keystore.unavailable = False
    for _ in range(13):
        service.step()
        clock.advance(bsvc.LOOP_TICK)
    assert service.registered and _bodies(bridge_keys, ACTIVE)
    assert bridge_keys.requests_to(REGISTER) == []


def test_keyring_locked_too_long_exits_for_a_restart(
    make_bridge: Callable[..., Any], bridge_keys: Any, fake_keystore: Any
) -> None:
    fake_keystore.unavailable = True
    service, clock = make_bridge()
    for _ in range(1000):
        service.step()
        if service.stop_event.is_set():
            break
        clock.advance(bsvc.LOOP_TICK)
    assert service.exit_code == bsvc.EXIT_UNAVAILABLE == 1


def test_transport_error_retries_with_backoff(
    make_bridge: Callable[..., Any], bridge_keys: Any, fake_keystore: Any, hyprland: FakeHyprland,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from flux_hyprland_bridge.polymath.errors import NotRunning

    fake_keystore.keys[APP] = bridge_keys.add_app(APP)
    service, clock = make_bridge()
    _connect(service)
    real_post = service.client.post
    monkeypatch.setattr(service.client, "post", lambda *a, **k: (_ for _ in ()).throw(NotRunning()))
    service.step()
    assert service._retry_at is not None
    monkeypatch.setattr(service.client, "post", real_post)
    service.step()  # not yet due
    assert bridge_keys.requests_to(ACTIVE) == []
    clock.advance(5)
    service.step()
    assert len(_bodies(bridge_keys, ACTIVE)) == 1


def test_run_end_to_end_keeps_overrides_alive(
    make_bridge: Callable[..., Any], bridge_keys: Any, fake_keystore: Any, hyprland: FakeHyprland,
) -> None:
    """Threads for real: reader + keep-alive. With a 1 s override expiry in the mock, the 0.2 s keep-alive keeps the
    values alive; a mock 'restart' (overrides cleared + checks failing) is healed by the resend."""
    import threading

    fake_keystore.keys[APP] = bridge_keys.add_app(APP)
    bridge_keys.override_expiry = 1.0
    service, _ = make_bridge(real_clock=True, keepalive=0.2)
    thread = threading.Thread(target=service.run, daemon=True)
    thread.start()
    try:
        hyprland.wait_connected()
        _wait(lambda: bridge_keys.override(ACTIVE) == "org.example.editor")
        hyprland.emit(f"activewindow>>org.example.term,{TITLE_MARK}")
        _wait(lambda: bridge_keys.override(ACTIVE) == "org.example.term")
        time.sleep(1.5)  # longer than the expiry: only the keep-alive keeps it
        assert bridge_keys.override(ACTIVE) == "org.example.term"
        assert len(bridge_keys.requests_to(CHECK)) >= 5
        # Polymath restart: values lost, a few checks fail, then the service re-sends everything
        key = bridge_keys.api_keys.pop(APP)
        bridge_keys.clear_overrides()
        _wait(lambda: service.keepalive.connected is False)
        bridge_keys.api_keys[APP] = key
        _wait(lambda: bridge_keys.override(LANGUAGE) == "de", timeout=8)  # sent last
        assert bridge_keys.override(ACTIVE) == "org.example.term"
        assert bridge_keys.override(PROCESSES) == ["org.example.editor", "org.example.term"]
    finally:
        service.stop()
        thread.join(5)
    assert not thread.is_alive()
    assert TITLE_MARK not in repr([r.body for r in bridge_keys.requests])


# --- doctor -------------------------------------------------------------------------------------------------------


def test_doctor_bridge_check(hyprland: FakeHyprland) -> None:
    (check,) = doctor.bridge_checks(config.Config())
    assert check.level is doctor.Level.OK
    assert "layout: de" in check.detail and "2 windows / 2 classes" in check.detail
    assert "org.example" not in check.detail and TITLE_MARK not in check.detail


def test_doctor_bridge_check_without_hyprland(runtime: Path) -> None:
    (check,) = doctor.bridge_checks(config.Config())
    assert check.level is doctor.Level.WARN and "no Hyprland instance" in check.detail
