"""데이터 폴더 권한 경고 (Docker 운영에서 /data = 허브 서버의 /data/certhub)."""
from __future__ import annotations

import logging
import os

import pytest

from app.main import _warn_open_data_dir, create_app

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX 권한이 있는 곳에서만 본다")


def _warnings(caplog) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.name == "certhub.main" and r.levelno == logging.WARNING]


@posix_only
def test_open_data_dir_is_warned_at_start(settings, caplog):
    caplog.set_level(logging.WARNING, logger="certhub")
    settings.runtime_dir.mkdir(mode=0o700)
    os.chmod(settings.data_dir, 0o755)
    create_app(settings)
    found = _warnings(caplog)
    assert len(found) == 1
    assert "권한이 0755 다" in found[0] and "chmod 700" in found[0] and "CERTHUB_HOST_DATA_DIR" in found[0]


@posix_only
@pytest.mark.parametrize("mode", [0o750, 0o705, 0o701])
def test_any_group_or_other_bit_is_warned(tmp_path, caplog, mode):
    caplog.set_level(logging.WARNING, logger="certhub")
    os.chmod(tmp_path, mode)
    try:
        _warn_open_data_dir(tmp_path)
    finally:
        os.chmod(tmp_path, 0o700)
    assert len(_warnings(caplog)) == 1


@posix_only
def test_private_data_dir_is_not_warned(settings, caplog):
    caplog.set_level(logging.WARNING, logger="certhub")
    settings.runtime_dir.mkdir(mode=0o700)
    os.chmod(settings.data_dir, 0o700)
    create_app(settings)
    assert _warnings(caplog) == []


def test_missing_data_dir_is_not_warned(tmp_path, caplog):
    caplog.set_level(logging.WARNING, logger="certhub")
    _warn_open_data_dir(tmp_path / "없음")
    assert _warnings(caplog) == []
