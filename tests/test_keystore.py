"""secret-tool is never run for real – subprocess.run is replaced."""

from __future__ import annotations

import subprocess
import traceback
from typing import Any

import pytest

from flux_hyprland_bridge.polymath import keystore as ks
from flux_hyprland_bridge.polymath.keystore import KeystoreFailed, KeystoreUnavailable, SecretToolKeystore

APP = "example-app"
SYNTH_KEY = "synthetic-key-" + "0" * 20


class FakeRun:
    def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = "", exc: Exception | None = None):
        self.returncode, self.stdout, self.stderr, self.exc = returncode, stdout, stderr, exc
        self.calls: list[dict[str, Any]] = []

    def __call__(self, argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append({"argv": argv, **kw})
        if self.exc is not None:
            raise self.exc
        return subprocess.CompletedProcess(argv, self.returncode, self.stdout, self.stderr)


@pytest.fixture
def fake_run(monkeypatch: pytest.MonkeyPatch) -> FakeRun:
    fake = FakeRun()
    monkeypatch.setattr(ks, "_run_process", fake)
    monkeypatch.setattr(ks, "_which", lambda name: "/usr/bin/secret-tool")
    return fake


def test_store_passes_key_on_stdin_only(fake_run: FakeRun) -> None:
    SecretToolKeystore().store(APP, SYNTH_KEY)
    (call,) = fake_run.calls
    assert call["input"] == SYNTH_KEY
    assert SYNTH_KEY not in " ".join(call["argv"])
    assert call["argv"][1:2] == ["store"]
    assert call["argv"][-4:] == ["service", APP, "user", "api-key"]


def test_store_rejects_multiline_key(fake_run: FakeRun) -> None:
    with pytest.raises(ValueError):
        SecretToolKeystore().store(APP, "a\nb")
    assert fake_run.calls == []


def test_store_failure(fake_run: FakeRun) -> None:
    fake_run.returncode, fake_run.stderr = 1, "some error"
    with pytest.raises(KeystoreFailed):
        SecretToolKeystore().store(APP, SYNTH_KEY)


def test_lookup_found(fake_run: FakeRun) -> None:
    fake_run.stdout = SYNTH_KEY + "\n"
    assert SecretToolKeystore().lookup(APP) == SYNTH_KEY
    assert fake_run.calls[0]["argv"][1:] == ["lookup", "service", APP, "user", "api-key"]


def test_lookup_not_found(fake_run: FakeRun) -> None:
    fake_run.returncode = 1
    assert SecretToolKeystore().lookup(APP) is None
    assert SecretToolKeystore().has(APP) is False


def test_lookup_locked_keyring(fake_run: FakeRun) -> None:
    fake_run.returncode, fake_run.stderr = 1, "Cannot unlock collection"
    with pytest.raises(KeystoreUnavailable):
        SecretToolKeystore().lookup(APP)


def test_secret_tool_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ks, "_which", lambda name: None)
    with pytest.raises(KeystoreUnavailable, match="not installed"):
        SecretToolKeystore().lookup(APP)


def test_timeout_drops_captured_output(fake_run: FakeRun) -> None:
    fake_run.exc = subprocess.TimeoutExpired(["secret-tool"], 1, output=SYNTH_KEY)
    with pytest.raises(KeystoreUnavailable) as info:
        SecretToolKeystore().lookup(APP)
    assert info.value.__context__ is None
    assert SYNTH_KEY not in "".join(traceback.format_exception(info.value))


def test_clear(fake_run: FakeRun) -> None:
    SecretToolKeystore().clear(APP)
    assert fake_run.calls[0]["argv"][1:] == ["clear", "service", APP, "user", "api-key"]
    fake_run.returncode = 1  # nothing to clear
    SecretToolKeystore().clear(APP)
    fake_run.stderr = "error"
    with pytest.raises(KeystoreFailed):
        SecretToolKeystore().clear(APP)
