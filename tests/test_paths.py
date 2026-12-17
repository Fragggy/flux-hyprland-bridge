"""Private state/cache files: dir 0700, file 0600, safe temp file handling."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from flux_hyprland_bridge import paths


def _mode(p: Path) -> int:
    return stat.S_IMODE(os.lstat(p).st_mode)


def test_write_private_file_mode_despite_umask(tmp_path: Path) -> None:
    d = paths.ensure_private_dir(tmp_path / "state")
    old = os.umask(0)
    try:
        paths.write_private_file(d / "x.json", "synthetic")
    finally:
        os.umask(old)
    assert (d / "x.json").read_text() == "synthetic" and _mode(d / "x.json") == 0o600 and _mode(d) == 0o700
    assert [p.name for p in d.iterdir()] == ["x.json"]  # no temp file left behind


def test_stale_temp_file_and_symlink_not_followed(tmp_path: Path) -> None:
    d = paths.ensure_private_dir(tmp_path / "state")
    victim = tmp_path / "victim"
    victim.write_text("untouched")
    (d / ".x.json.tmp").symlink_to(victim)  # old fixed temp name, planted as a symlink
    paths.write_private_file(d / "x.json", "new")
    paths.write_private_file(d / "x.json", "newer")
    assert victim.read_text() == "untouched" and (d / "x.json").read_text() == "newer"
    assert not (d / "x.json").is_symlink()


def test_failed_write_leaves_no_temp_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    d = paths.ensure_private_dir(tmp_path / "state")

    def broken_replace(src: object, dst: object) -> None:
        raise OSError("disk full (synthetic)")

    monkeypatch.setattr(paths.os, "replace", broken_replace)
    with pytest.raises(OSError):
        paths.write_private_file(d / "x.json", "synthetic")
    assert list(d.iterdir()) == []
