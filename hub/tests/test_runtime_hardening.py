"""운영 강화: 배포 임시 폴더 확인, 로그의 제어 문자, 플레이북 환경, 알림 제목 길이, 기록의 NUL."""
import io
import logging
import os
import stat
import subprocess
import sys
from datetime import timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app import db, deployer, logsetup, monitor
from app.models import Alert, CertVersion, utcnow
from conftest import key_pem, pem


def fake_stat(uid=10001, mode=0o40700):
    return SimpleNamespace(st_uid=uid, st_mode=mode)


@pytest.fixture()
def posix(monkeypatch):
    """리눅스의 소유자·권한 확인을 흉내 낸다 (허브 계정 UID 10001)."""
    monkeypatch.setattr(deployer, "_POSIX", True)
    monkeypatch.setattr(deployer, "_geteuid", lambda: 10001)
    state = {"stat": fake_stat()}
    monkeypatch.setattr(deployer, "_lstat", lambda path: state["stat"])
    return state


# ---------- 배포 임시 폴더 (F1) ----------

def test_runtime_dir_owned_by_hub_is_accepted(tmp_path, posix):
    target = tmp_path / "shm" / "certhub"
    deployer.ensure_runtime_dir(target)
    assert target.is_dir()


@pytest.mark.parametrize("info", [
    fake_stat(uid=1000),  # 다른 계정이 먼저 만들었다
    fake_stat(mode=0o40777),  # 누구나 쓸 수 있다
    fake_stat(mode=0o40750),  # 다른 계정이 읽을 수 있다
    fake_stat(mode=stat.S_IFLNK | 0o777),  # 심볼릭 링크
])
def test_runtime_dir_not_private_is_refused(tmp_path, posix, info):
    posix["stat"] = info
    with pytest.raises(deployer.DeployError, match="소유자나 권한이 맞지 않다"):
        deployer.ensure_runtime_dir(tmp_path / "certhub")


def test_runtime_dir_check_is_skipped_off_linux(tmp_path, monkeypatch):
    monkeypatch.setattr(deployer, "_POSIX", False)
    monkeypatch.setattr(deployer, "_lstat", lambda path: fake_stat(uid=1, mode=0o40777))
    deployer.ensure_runtime_dir(tmp_path / "certhub")


def test_deployment_stops_when_runtime_dir_was_replaced(make_session, pki, posix):
    """허브가 시작한 뒤 폴더가 바뀌었으면 배포는 대상에 손대지 않고 실패로 끝난다."""
    from test_app import add_target, upload, wait_finished
    admin = make_session("admin")
    add_target(admin, "web.example.internal")
    assert upload(admin, pki).headers["location"] == "/certs/1"
    posix["stat"] = fake_stat(uid=1000, mode=0o40777)
    admin.post("/certs/1/deploy", token_from="/certs/1")
    status, message, results = wait_finished(1)
    assert status == "failed" and "배포 임시 폴더" in message
    assert results == [("web.example.internal", "skipped")]


def test_app_start_creates_runtime_dir(settings):
    from app import main
    assert not settings.runtime_dir.exists()
    main.create_app(settings)
    assert settings.runtime_dir.is_dir()


# ---------- 로그의 제어 문자 (F3) ----------

def _record(msg, *args, exc_info=None):
    return logging.LogRecord("certhub.test", logging.ERROR, __file__, 1, msg, args, exc_info)


def test_log_message_control_characters_are_escaped():
    formatter = logsetup.SafeFormatter(logsetup.FORMAT)
    line = formatter.format(_record("알림 발송 [%s] %s", "mail", "x.example\n2026-12-22 INFO [certhub.keycheck] FORGED\x1b[2K\r\x85"))
    assert "\n" not in line and "\x1b" not in line and "\r" not in line and "\x85" not in line
    assert "x.example\\n2026-12-22 INFO [certhub.keycheck] FORGED\\x1b[2K\\r\\x85" in line


def test_log_traceback_keeps_lines_but_not_escapes():
    formatter = logsetup.SafeFormatter(logsetup.FORMAT)
    try:
        raise ValueError("bad\x1b[31m")
    except ValueError:
        record = _record("실패: %s", "a\nb", exc_info=sys.exc_info())
    text = formatter.format(record)
    first, *rest = text.split("\n")
    assert first.endswith("실패: a\\nb") and rest and "Traceback" in rest[0]
    assert "\x1b" not in text and "bad\\x1b[31m" in text
    # 다른 처리기가 먼저 만든 오류 추적도 바꿔 쓰고, 기록 자체는 고치지 않는다
    record.exc_text = "Traceback\n  raw\x1b[2K"
    assert formatter.format(record).endswith("Traceback\n  raw\\x1b[2K")
    assert record.exc_text == "Traceback\n  raw\x1b[2K" and record.getMessage() == "실패: a\nb"


def test_hub_log_handler_uses_safe_formatter(monkeypatch):
    logsetup.setup()
    handlers = [h for h in logging.getLogger("certhub").handlers if isinstance(h, logsetup._Stderr)]
    assert handlers and all(isinstance(h.formatter, logsetup.SafeFormatter) for h in handlers)
    out = io.StringIO()
    monkeypatch.setattr(sys, "stderr", out)
    logging.getLogger("certhub.test").warning("CN %s", "a\nFAKE\x1b[2K")
    lines = out.getvalue().splitlines()
    assert len(lines) == 1 and lines[0].endswith("CN a\\nFAKE\\x1b[2K")


# ---------- 플레이북 환경 (RUN-2) ----------

def test_playbook_env_hides_dsa_warning(settings, tmp_path, monkeypatch):
    from test_units import _FakePlaybook, _run_playbook
    monkeypatch.delenv("PYTHONWARNINGS", raising=False)
    fake = _FakePlaybook([(0, b"ok\n", b"")])
    monkeypatch.setattr(deployer.subprocess, "Popen", fake.popen)
    _run_playbook(settings, tmp_path)
    assert fake.calls[0][1]["env"]["PYTHONWARNINGS"] == "ignore:DSA is deprecated"

    monkeypatch.setenv("PYTHONWARNINGS", "default")
    fake = _FakePlaybook([(0, b"ok\n", b"")])
    monkeypatch.setattr(deployer.subprocess, "Popen", fake.popen)
    _run_playbook(settings, tmp_path)
    assert fake.calls[0][1]["env"]["PYTHONWARNINGS"] == "default,ignore:DSA is deprecated"


def test_dsa_warning_filter_works_in_a_child_python():
    """PYTHONWARNINGS 의 문구 거르기가 실제로 그 경고만 숨긴다 (Invalid -W option 없이)."""
    code = (
        "import warnings\n"
        "warnings.warn('DSA is deprecated and support will be removed', UserWarning)\n"
        "warnings.warn('other warning', UserWarning)\n"
    )
    env = dict(os.environ, PYTHONWARNINGS="ignore:DSA is deprecated")
    done = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=30)
    assert done.returncode == 0
    assert "DSA is deprecated" not in done.stderr and "other warning" in done.stderr
    assert "Invalid -W option" not in done.stderr


# ---------- 기록의 NUL (PG-2) ----------

def test_command_output_drops_nul():
    assert deployer._output_text(b"a\x00b\r\nc") == "ab\nc"
    assert deployer._output_text("a\x00b") == "ab"
    assert deployer._output_text(None) == ""


# ---------- 알림 제목 길이 (F4) ----------

def test_long_cn_alert_subject_fits_column(settings):
    db.init(settings.db_url)
    now = utcnow()
    with db.session_scope() as sess:
        # cn 은 열 크기(255) 그대로. 알림 주제("버전 #N " + cn)는 255자를 넘는다
        sess.add(CertVersion(
            cn="a" * 255, sans_json="[]", not_before=now - timedelta(days=60), not_after=now + timedelta(days=10),
            fp_sha256="AA:" * 31 + "AA", thumb_sha1="B" * 40, fullchain_pem="", key_enc=b"x", uploaded_by="t",
        ))
    for _ in range(2):  # 두 번째 점검에서도 같은 알림으로 본다 (새로 열지 않는다)
        with db.session_scope() as sess:
            conditions = monitor.evaluate(sess, now)
            assert conditions and all(len(c.subject) <= 255 for c in conditions)
            monitor.sync_alerts(sess, conditions, now)
    with db.session_scope() as sess:
        alerts = sess.scalars(select(Alert)).all()
        assert len(alerts) == 1 and alerts[0].subject.startswith("버전 #1 aaa") and len(alerts[0].subject) == 255
