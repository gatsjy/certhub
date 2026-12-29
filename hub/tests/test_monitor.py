import dataclasses
import ipaddress
import json
import logging
import secrets
import smtplib
import ssl
import threading
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from sqlalchemy import event, select

from app import db, deployer, monitor
from app.models import Alert, CertVersion, Deployment, DeploymentResult, Target, utcnow

FP_OLD = ":".join(["AA"] * 32)
FP_NEW = ":".join(["BB"] * 32)


@pytest.fixture()
def database(settings):
    db.init(settings.db_url)
    return settings


def add_version(sess, fp, days_left):
    now = utcnow()
    version = CertVersion(
        cn="*.example.internal", not_before=now - timedelta(days=10),
        not_after=now + timedelta(days=days_left, hours=1), fp_sha256=fp, thumb_sha1="0" * 40,
        fullchain_pem="x", key_enc=b"x", uploaded_by="t",
    )
    sess.add(version)
    sess.flush()
    return version


def add_target(sess, name, served_fp=None, error=None, days_left=60, enabled=True):
    now = utcnow()
    target = Target(
        name=name, host="10.0.0.1", port=443, type="nginx", enabled=enabled,
        last_check_at=now, last_served_fp=served_fp, last_check_error=error,
        last_served_not_after=now + timedelta(days=days_left, hours=1) if served_fp else None,
    )
    sess.add(target)
    sess.flush()
    return target


@pytest.mark.parametrize("days,expected", [
    (45, None), (30, "d30"), (20, "d30"), (14, "d14"), (8, "d14"), (7, "d7"),
    (3, "d3"), (2, "d3"), (1, "d1"), (0, "d1"),
])
def test_expiry_bucket(days, expected):
    now = utcnow()
    bucket = monitor.expiry_bucket(now + timedelta(days=days, hours=1), now)
    assert (bucket[0] if bucket else None) == expected


def test_expiry_bucket_expired():
    now = utcnow()
    assert monitor.expiry_bucket(now - timedelta(hours=1), now)[0] == "expired"


def test_healthy_state_has_no_conditions(database):
    with db.session_scope() as sess:
        version = add_version(sess, FP_NEW, 80)
        sess.add(Deployment(version_id=version.id, started_by="t", status="success"))
        add_target(sess, "a.x", FP_NEW, days_left=80)
        assert monitor.evaluate(sess, utcnow()) == []


def test_conditions(database):
    with db.session_scope() as sess:
        version = add_version(sess, FP_NEW, 10)
        sess.add(Deployment(version_id=version.id, started_by="t", status="failed"))
        add_target(sess, "ok.x", FP_NEW, days_left=10)
        add_target(sess, "stale.x", FP_OLD, days_left=2)
        add_target(sess, "down.x", error="TimeoutError: timed out")
        add_target(sess, "excluded.x", FP_OLD, days_left=60, enabled=False)
        sess.add(Target(name="never.x", host="h", port=443, type="nginx"))
        found = {(c.kind, c.subject) for c in monitor.evaluate(sess, utcnow())}
    assert found == {
        ("cert-expiry", "버전 #1 *.example.internal"),  # 기준 인증서 14일 이하
        ("mismatch", "stale.x"),
        ("target-expiry", "stale.x"),  # 옛 인증서가 3일 이하
        ("unreachable", "down.x"),
    }


def test_no_mismatch_before_first_deployment(database):
    with db.session_scope() as sess:
        add_version(sess, FP_NEW, 80)
        add_target(sess, "a.x", FP_OLD, days_left=80)
        assert monitor.evaluate(sess, utcnow()) == []


def test_sync_opens_once_and_resolves(database):
    cond = monitor.Condition("unreachable:1", "unreachable", "a.x", "m")
    now = utcnow()
    with db.session_scope() as sess:
        assert monitor.sync_alerts(sess, [cond], now) == (1, 0)
    with db.session_scope() as sess:
        assert monitor.sync_alerts(sess, [cond], now) == (0, 0)
    with db.session_scope() as sess:
        assert monitor.sync_alerts(sess, [], now) == (0, 1)
    with db.session_scope() as sess:
        # 같은 문제가 다시 생기면 새 알림으로 연다
        assert monitor.sync_alerts(sess, [cond], now) == (1, 0)
        alerts = sess.scalars(select(Alert).order_by(Alert.id)).all()
        assert [a.resolved_at is None for a in alerts] == [False, True]


@pytest.fixture()
def webhook():
    received = []
    status = {"code": 200}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received.append(json.loads(body.decode("utf-8")))
            self.send_response(status["code"])
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/hook", received, status
    server.shutdown()


def test_cycle_notifies_once_and_retries_on_failure(database, webhook, monkeypatch):
    url, received, status = webhook
    settings = dataclasses.replace(database, webhook_url=url, hub_url="https://hub.example.internal")
    monkeypatch.setattr(monitor.deployer, "scan_targets", lambda s: None)
    with db.session_scope() as sess:
        add_version(sess, FP_NEW, 5)
        add_target(sess, "down.x", error="ConnectionRefusedError")

    status["code"] = 500
    assert "새 알림 2건" in monitor.run_cycle(settings)
    with db.session_scope() as sess:
        alerts = sess.scalars(select(Alert)).all()
        assert all(a.notified_at is None and "webhook" in a.notify_error for a in alerts)

    status["code"] = 200
    assert "새 알림 0건" in monitor.run_cycle(settings)  # 새 문제는 없지만 밀린 알림을 다시 보낸다
    text = received[-1]["text"]
    assert "새 알림 2건" in text and "down.x" in text and "접속 불가" in text
    assert "https://hub.example.internal/alerts" in text
    with db.session_scope() as sess:
        assert all(a.notified_at and a.notify_error is None for a in sess.scalars(select(Alert)))

    count = len(received)
    monitor.run_cycle(settings)
    assert len(received) == count  # 이미 보낸 알림은 다시 보내지 않는다



def _problem_target(sess, name, kind):
    """kind 알림 하나만 생기는 대상을 만든다 (기준 인증서 FP_NEW, 80일 남음)."""
    if kind == "unreachable":
        return add_target(sess, name, error="TimeoutError: timed out")
    # 불일치: 마지막 배포와 다른 인증서(80일 남아 만료 알림은 없다).
    # 서버 만료: 배포 기록이 없어 불일치는 없고, 기준과 다른 옛 인증서가 5일 남았다.
    return add_target(sess, name, FP_OLD, days_left=80 if kind == "mismatch" else 5)


def _alert_rows():
    with db.session_scope() as sess:
        return [
            (a.kind, a.subject, a.resolved_at is None, a.notified_at is not None)
            for a in sess.scalars(select(Alert).order_by(Alert.id))
        ]


@pytest.mark.sqlite_only  # SQLite 만 지운 번호를 다시 준다
@pytest.mark.parametrize("kind", ["unreachable", "mismatch", "target-expiry"])
def test_new_target_with_reused_id_gets_its_own_alert(database, webhook, monkeypatch, kind):
    """지운 대상의 id 를 새 대상이 다시 받아도, 새 대상의 문제는 새 알림으로 열고 보낸다.

    알림을 키(대상 id)로만 찾으면 새 서버가 지운 서버의 알림을 물려받아 아무 알림도 가지 않고,
    화면에는 지운 서버 이름이 남는다.
    """
    url, received, _ = webhook
    settings = dataclasses.replace(database, webhook_url=url)
    monkeypatch.setattr(monitor.deployer, "scan_targets", lambda s: None)
    with db.session_scope() as sess:
        version = add_version(sess, FP_NEW, 80)
        if kind == "mismatch":
            sess.add(Deployment(version_id=version.id, started_by="t", status="success"))
        add_target(sess, "healthy.x", FP_NEW, days_left=80)
        old_id = _problem_target(sess, "old.x", kind).id
    assert "새 알림 1건" in monitor.run_cycle(settings)
    assert "old.x" in received[-1]["text"]
    with db.session_scope() as sess:
        sess.delete(sess.get(Target, old_id))
    with db.session_scope() as sess:
        assert _problem_target(sess, "new.x", kind).id == old_id  # SQLite 는 가장 큰 id 를 다시 준다
    sent = len(received)
    assert "새 알림 1건, 해소 1건" in monitor.run_cycle(settings)
    assert len(received) == sent + 1
    assert "new.x" in received[-1]["text"] and "old.x" not in received[-1]["text"]
    assert _alert_rows() == [(kind, "old.x", False, True), (kind, "new.x", True, True)]


def test_renamed_target_alert_reopens_under_new_name(database, webhook, monkeypatch):
    """이름을 바꾼 대상의 알림은 옛 이름으로 닫고 새 이름으로 다시 연다 (새 알림으로 한 번 더 보낸다)."""
    url, received, _ = webhook
    settings = dataclasses.replace(database, webhook_url=url)
    monkeypatch.setattr(monitor.deployer, "scan_targets", lambda s: None)
    with db.session_scope() as sess:
        tid = _problem_target(sess, "before.x", "unreachable").id
    monitor.run_cycle(settings)
    with db.session_scope() as sess:
        sess.get(Target, tid).name = "after.x"
    assert "새 알림 1건, 해소 1건" in monitor.run_cycle(settings)
    assert "after.x" in received[-1]["text"] and "before.x" not in received[-1]["text"]
    assert _alert_rows() == [("unreachable", "before.x", False, True), ("unreachable", "after.x", True, True)]
    sent = len(received)
    assert "새 알림 0건, 해소 0건" in monitor.run_cycle(settings)
    assert len(received) == sent  # 그 뒤로는 같은 알림이다


@pytest.mark.sqlite_only  # SQLite 만 지운 번호를 다시 준다
def test_target_registered_again_under_same_name_keeps_alert(database, webhook, monkeypatch):
    """지웠다가 같은 이름으로 다시 등록해 같은 id 를 받은 대상은 같은 서버로 본다: 다시 보내지 않는다."""
    url, received, _ = webhook
    settings = dataclasses.replace(database, webhook_url=url)
    monkeypatch.setattr(monitor.deployer, "scan_targets", lambda s: None)
    with db.session_scope() as sess:
        tid = _problem_target(sess, "same.x", "unreachable").id
    monitor.run_cycle(settings)
    with db.session_scope() as sess:
        sess.delete(sess.get(Target, tid))
    with db.session_scope() as sess:
        assert _problem_target(sess, "same.x", "unreachable").id == tid
    sent = len(received)
    assert "새 알림 0건, 해소 0건" in monitor.run_cycle(settings)
    assert len(received) == sent
    assert _alert_rows() == [("unreachable", "same.x", True, True)]


def _cycle_settings(database, webhook, monkeypatch):
    """서버에 접속하지 않는 점검 주기 설정 (대상 상태는 시험이 DB 에 직접 넣는다)."""
    url, received, _ = webhook
    monkeypatch.setattr(monitor.deployer, "scan_targets", lambda s: None)
    return dataclasses.replace(database, webhook_url=url), received


def test_two_problems_on_one_target_are_two_alerts(database, webhook, monkeypatch):
    """한 대상의 두 문제(불일치, 제공 인증서 만료 임박)는 알림 둘이고, 주기마다 다시 열지 않는다."""
    settings, received = _cycle_settings(database, webhook, monkeypatch)
    with db.session_scope() as sess:
        version = add_version(sess, FP_NEW, 80)
        sess.add(Deployment(version_id=version.id, started_by="t", status="success"))
        add_target(sess, "stale.x", FP_OLD, days_left=5)
    assert monitor.run_cycle(settings) == "점검 완료: 새 알림 2건, 해소 0건"
    for _ in range(3):
        assert monitor.run_cycle(settings) == "점검 완료: 새 알림 0건, 해소 0건"
    assert len(received) == 1
    assert sorted(_alert_rows()) == [
        ("mismatch", "stale.x", True, True), ("target-expiry", "stale.x", True, True),
    ]


@pytest.mark.parametrize("what", ["served", "base"])
def test_expiry_alert_sent_again_at_next_threshold(database, webhook, monkeypatch, what):
    """만료 알림은 문턱(30, 14, 7, 3, 1일)을 넘을 때마다 새 알림으로 다시 보낸다."""
    settings, received = _cycle_settings(database, webhook, monkeypatch)
    with db.session_scope() as sess:
        if what == "served":
            add_version(sess, FP_NEW, 80)  # 배포 기록이 없어 불일치 알림은 없다
            row_id = add_target(sess, "old.x", FP_OLD, days_left=5).id  # 7일 문턱
        else:
            row_id = add_version(sess, FP_NEW, 10).id  # 14일 문턱
    assert monitor.run_cycle(settings) == "점검 완료: 새 알림 1건, 해소 0건"
    days = 2 if what == "served" else 6  # 3일, 7일 문턱
    later = utcnow() + timedelta(days=days, hours=1)
    with db.session_scope() as sess:
        if what == "served":
            sess.get(Target, row_id).last_served_not_after = later
        else:
            sess.get(CertVersion, row_id).not_after = later
    assert monitor.run_cycle(settings) == "점검 완료: 새 알림 1건, 해소 1건"
    assert len(received) == 2 and f"만료까지 {days}일" in received[-1]["text"]


def test_other_wrong_cert_is_new_alert(database, webhook, monkeypatch):
    """틀린 인증서가 또 다른 틀린 인증서로 바뀌면 새 알림으로 보낸다."""
    settings, received = _cycle_settings(database, webhook, monkeypatch)
    with db.session_scope() as sess:
        version = add_version(sess, FP_NEW, 80)
        sess.add(Deployment(version_id=version.id, started_by="t", status="success"))
        tid = add_target(sess, "stale.x", FP_OLD, days_left=80).id
    assert monitor.run_cycle(settings) == "점검 완료: 새 알림 1건, 해소 0건"
    with db.session_scope() as sess:
        sess.get(Target, tid).last_served_fp = ":".join(["CC"] * 32)
    assert monitor.run_cycle(settings) == "점검 완료: 새 알림 1건, 해소 1건"
    assert len(received) == 2 and "stale.x" in received[-1]["text"]
    assert _alert_rows() == [("mismatch", "stale.x", False, True), ("mismatch", "stale.x", True, True)]


NGINX_FORM = {"type": "nginx", "cert_path": "/etc/nginx/ssl/a.pem", "key_path": "/etc/nginx/ssl/a.key",
              "enabled": "on"}


@pytest.mark.parametrize("change,cleared", [
    ({"stage": "2"}, False),
    ({"cert_path": "/etc/nginx/ssl/b.pem"}, False),
    ({"name": "b.example.internal"}, True),
    ({"host": "10.0.0.2"}, True),
    ({"port": "8443"}, True),
])
def test_target_edit_clears_last_check_when_name_or_address_changes(make_session, change, cleared):
    """이름이나 주소를 바꾸면 지난 점검 결과(옛 대상의 것)를 비워 '미점검'으로 둔다. 다른 값은 그대로다."""
    operator = make_session("operator")
    with db.session_scope() as sess:
        tid = add_target(sess, "a.example.internal", FP_OLD, error="TimeoutError: timed out").id
    form = {"name": "a.example.internal", "host": "10.0.0.1", "port": "443", "stage": "1",
            "orig_name": "a.example.internal", **NGINX_FORM, **change}
    assert operator.post(f"/targets/{tid}/edit", form).headers["location"] == "/targets"
    with db.session_scope() as sess:
        t = sess.get(Target, tid)
        kept = (t.last_check_at, t.last_check_error, t.last_served_fp, t.last_served_not_after)
    dashboard = operator.client.get("/status").text
    if cleared:
        assert kept == (None, None, None, None)
        assert '<span class="muted">미점검</span><b>1</b>' in dashboard
    else:
        assert None not in kept and kept[1:3] == ("TimeoutError: timed out", FP_OLD)
        assert '<span class="muted">미점검</span><b>0</b>' in dashboard


# 저장 전 대상의 지난 점검 상태. 비어 있는 칸이 다르다 (ORM 은 비어 있던 칸을 비우는 것을 UPDATE 에서 뺀다).
_LAST_CHECK = pytest.mark.parametrize("served,error,checked", [
    (None, None, False), (None, "TimeoutError: timed out", True), (FP_NEW, None, True),
], ids=["never-checked", "last-check-failed", "checked"])


def _scan_when_audited(monkeypatch, settings, action):
    """저장이 대상을 읽고 고친 뒤 쓰기 전(감사 기록을 남길 때)에 점검을 한 번 돌린다.

    점검은 아직 쓰이지 않은 옛 이름·주소로 재서 FP_OLD 를 써 넣는다.
    """
    not_after = utcnow() + timedelta(days=80, hours=1)
    monkeypatch.setattr(deployer, "fetch_served", lambda host, port, sni, timeout: (FP_OLD, not_after))
    audit = db.audit

    def scan_in_between(sess, username, name, detail=""):
        audit(sess, username, name, detail)
        if name == action:
            deployer.scan_targets(settings)

    monkeypatch.setattr(db, "audit", scan_in_between)


def _last_check(tid):
    with db.session_scope() as sess:
        t = sess.get(Target, tid)
        return (t.name, t.host, t.stage), (
            t.last_check_at, t.last_check_error, t.last_served_fp, t.last_served_not_after)


@_LAST_CHECK
def test_rename_clears_check_written_while_it_saves(make_session, settings, monkeypatch, served, error, checked):
    """이름을 바꾸는 저장이 대상을 읽은 뒤 쓰기 전에, 점검이 옛 이름으로 잰 값을 써 넣어도 그 값을 지운다.

    ORM 은 읽을 때와 같은 값(비어 있던 값을 비우는 것)을 UPDATE 에 넣지 않는다. 그러면 비어 있던 칸에
    그 사이 들어온 옛 이름의 점검 결과가 새 이름에 남아, 맞는 인증서를 쓰는 서버에 거짓 알림이 간다.
    """
    operator = make_session("operator")
    with db.session_scope() as sess:
        target = add_target(sess, "wrong.example.internal", served, error=error)
        if not checked:
            target.last_check_at = None
        tid = target.id
    _scan_when_audited(monkeypatch, settings, "target.save")
    form = {"name": "right.example.internal", "host": "10.0.0.1", "port": "443", "orig_name": "wrong.example.internal",
            **NGINX_FORM}
    assert operator.post(f"/targets/{tid}/edit", form).headers["location"] == "/targets"
    assert _last_check(tid) == (("right.example.internal", "10.0.0.1", 1), (None, None, None, None))


@_LAST_CHECK
@pytest.mark.parametrize("host", ["10.0.0.2", "10.0.0.1"], ids=["address-changed", "address-kept"])
def test_import_clears_check_when_address_changes(make_session, settings, monkeypatch, served, error, checked, host):
    """CSV 가져오기로 있는 대상의 주소를 바꿔도 지난 점검 결과(옛 주소의 것)를 비워 '미점검'으로 둔다.

    가져오기가 대상을 읽은 뒤 쓰기 전에 점검이 옛 주소로 잰 값을 써 넣어도 지운다. 주소가 그대로면
    그 점검 값은 지금 대상의 것이므로 둔다.
    """
    operator = make_session("operator")
    with db.session_scope() as sess:
        target = add_target(sess, "a.example.internal", served, error=error)
        if not checked:
            target.last_check_at = None
        tid = target.id
    _scan_when_audited(monkeypatch, settings, "target.import")
    # 한 줄만 넣는다. 줄이 더 있으면 다음 줄을 찾을 때 앞 줄이 먼저 쓰여(autoflush) 점검이 쓸 수 없다.
    csv = ("name,host,port,type,stage,cert_path,key_path\n"
           f"a.example.internal,{host},443,nginx,2,/etc/nginx/ssl/a.pem,/etc/nginx/ssl/a.key\n")
    resp = operator.post("/targets/import", files={"csv": ("t.csv", csv.encode("utf-8"))})
    assert resp.headers["location"] == "/targets"
    identity, values = _last_check(tid)
    assert identity == ("a.example.internal", host, 2)
    dashboard = operator.client.get("/status").text
    if host == "10.0.0.2":
        assert values == (None, None, None, None)
        assert '<span class="muted">미점검</span><b>1</b>' in dashboard
    else:
        assert values[0] is not None and values[1:3] == (None, FP_OLD) and values[3] is not None
        assert '<span class="muted">미점검</span><b>0</b>' in dashboard


@pytest.mark.parametrize("fixed", [False, True], ids=["still-wrong", "fixed"])
def test_address_change_while_scan_runs_keeps_alert(make_session, settings, webhook, monkeypatch, fixed):
    """점검이 도는 사이 주소(포트)만 바꿔도 열린 알림을 닫았다가 다시 열지 않는다 (한 번만 보낸다).

    바꾼 대상은 다시 잴 때까지 미점검이라 알림 판단에서 빠진다. 그때 그 대상의 알림을 '해소'로 닫으면
    다음 점검에서 같은 문제로 다시 열려 한 번 더 간다. 새 주소를 잰 뒤에야 닫거나 그대로 둔다.
    """
    url, received, _ = webhook
    cycle_settings = dataclasses.replace(settings, webhook_url=url)
    operator = make_session("operator")
    with db.session_scope() as sess:
        version = add_version(sess, FP_NEW, 80)
        sess.add(Deployment(version_id=version.id, started_by="t", status="success"))
        tid = add_target(sess, "stale.example.internal", FP_OLD, days_left=80).id
    not_after = utcnow() + timedelta(days=80, hours=1)
    served = {443: FP_OLD, 8443: FP_NEW if fixed else FP_OLD}
    hold = {"on": False}
    fetching, edited = threading.Event(), threading.Event()

    def fetch_served(host, port, sni, timeout):
        if hold["on"]:
            fetching.set()
            assert edited.wait(15)
        return served[port], not_after

    monkeypatch.setattr(deployer, "fetch_served", fetch_served)
    assert monitor.run_cycle(cycle_settings) == "점검 완료: 새 알림 1건, 해소 0건"
    hold["on"] = True
    result = {}
    scan = threading.Thread(target=lambda: result.update(summary=monitor.run_cycle(cycle_settings)))
    scan.start()
    try:
        assert fetching.wait(15)
        form = {"name": "stale.example.internal", "host": "10.0.0.1", "port": "8443",
                "orig_name": "stale.example.internal", **NGINX_FORM}
        assert operator.post(f"/targets/{tid}/edit", form).headers["location"] == "/targets"
    finally:
        edited.set()
        scan.join(30)
    hold["on"] = False
    assert result["summary"] == "점검 완료: 새 알림 0건, 해소 0건"  # 새 주소는 아직 재지 않았다
    assert monitor.run_cycle(cycle_settings) == (
        f"점검 완료: 새 알림 0건, 해소 {1 if fixed else 0}건")
    assert len(received) == 1
    assert _alert_rows() == [("mismatch", "stale.example.internal", not fixed, True)]


def test_unchecked_target_keeps_its_alerts_until_checked(database):
    """미점검 대상의 열린 알림은 키의 대상 id 와 제목의 이름이 모두 같을 때만 다시 잴 때까지 둔다."""
    now = utcnow()
    with db.session_scope() as sess:
        moved = add_target(sess, "same.x")  # 주소를 바꿔 미점검이 된 대상
        renamed = add_target(sess, "new-name.x")  # 이름을 바꿔 미점검이 된 대상
        moved.last_check_at = renamed.last_check_at = None
        sess.flush()
        moved_id, renamed_id = moved.id, renamed.id
    conditions = [
        monitor.Condition(f"unreachable:{moved_id}", "unreachable", "same.x", "m"),
        monitor.Condition(f"unreachable:{renamed_id}", "unreachable", "old-name.x", "m"),
        monitor.Condition("unreachable:999", "unreachable", "gone.x", "m"),  # 지운 대상
        monitor.Condition(f"mismatch:999:{FP_OLD}", "mismatch", "same.x", "m"),  # 같은 이름의 다른 대상
    ]
    with db.session_scope() as sess:
        assert monitor.sync_alerts(sess, conditions, now) == (4, 0)
    with db.session_scope() as sess:
        assert monitor.sync_alerts(sess, [], now) == (0, 3)
    assert [row[:3] for row in _alert_rows()] == [
        ("unreachable", "same.x", True), ("unreachable", "old-name.x", False),
        ("unreachable", "gone.x", False), ("mismatch", "same.x", False),
    ]


@pytest.mark.parametrize("new_name,serves", [
    ("right.example.internal", FP_NEW),  # 새 이름(SNI)으로는 맞는 인증서를 준다
    ("other.example.internal", FP_OLD),  # 새 이름으로도 틀린 인증서를 준다
])
def test_rename_while_scan_runs(make_session, settings, webhook, monkeypatch, new_name, serves):
    """점검이 옛 이름(SNI)으로 인증서를 받아 오는 사이 이름을 바꿔도 거짓 알림을 보내지 않는다.

    그 점검 결과는 버려진다. 옛 이름으로 잰 지난 값이 남아 있으면 그 값으로 새 이름의 불일치
    알림을 열어, 맞는 인증서를 쓰는 서버에 대해 알림을 보낸다. 새 이름의 상태는 다음 점검이 정한다.
    """
    url, received, _ = webhook
    cycle_settings = dataclasses.replace(settings, webhook_url=url)
    operator = make_session("operator")
    with db.session_scope() as sess:
        version = add_version(sess, FP_NEW, 80)
        sess.add(Deployment(version_id=version.id, started_by="t", status="success"))
        tid = add_target(sess, "wrong.example.internal", FP_OLD, days_left=80).id
    not_after = utcnow() + timedelta(days=80, hours=1)
    served = {"wrong.example.internal": FP_OLD, new_name: serves}
    hold = {"on": False}
    fetching, renamed = threading.Event(), threading.Event()

    def fetch_served(host, port, sni, timeout):
        if hold["on"]:
            fetching.set()
            assert renamed.wait(15)
        return served[sni], not_after

    monkeypatch.setattr(deployer, "fetch_served", fetch_served)
    assert monitor.run_cycle(cycle_settings) == "점검 완료: 새 알림 1건, 해소 0건"
    hold["on"] = True
    result = {}
    scan = threading.Thread(target=lambda: result.update(summary=monitor.run_cycle(cycle_settings)))
    scan.start()
    try:
        assert fetching.wait(15)
        form = {"name": new_name, "host": "10.0.0.1", "port": "443", "orig_name": "wrong.example.internal",
                **NGINX_FORM}
        assert operator.post(f"/targets/{tid}/edit", form).headers["location"] == "/targets"
    finally:
        renamed.set()
        scan.join(30)
    hold["on"] = False
    assert result["summary"] == "점검 완료: 새 알림 0건, 해소 1건"
    assert len(received) == 1
    with db.session_scope() as sess:
        assert sess.get(Target, tid).last_check_at is None
    if serves == FP_NEW:
        assert monitor.run_cycle(cycle_settings) == "점검 완료: 새 알림 0건, 해소 0건"
        assert len(received) == 1
    else:
        assert monitor.run_cycle(cycle_settings) == "점검 완료: 새 알림 1건, 해소 0건"
        assert len(received) == 2 and new_name in received[-1]["text"]
    assert [row[:3] for row in _alert_rows()] == [("mismatch", "wrong.example.internal", False)] + (
        [] if serves == FP_NEW else [("mismatch", new_name, True)]
    )


def test_cycle_skips_alerts_during_deployment(database, monkeypatch):
    monkeypatch.setattr(monitor.deployer, "scan_targets", lambda s: None)
    with db.session_scope() as sess:
        version = add_version(sess, FP_NEW, 5)
        sess.add(Deployment(version_id=version.id, started_by="t", status="running"))
    assert "건너뛰었다" in monitor.run_cycle(database)
    with db.session_scope() as sess:
        assert sess.scalar(select(Alert)) is None


def test_mail(database, monkeypatch):
    sent = []

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            sent.append(("connect", host, port))

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def starttls(self, context=None):
            sent.append(("starttls", context))

        def send_message(self, msg, to_addrs):
            sent.append(("send", msg["Subject"], to_addrs, msg.get_content()))

    monkeypatch.setattr(monitor.smtplib, "SMTP", FakeSMTP)
    settings = dataclasses.replace(
        database, smtp_host="mail.example.internal", smtp_to="a@example.internal, b@example.internal",
        smtp_starttls=True,
    )
    assert monitor.channels(settings) == ["mail"]
    assert monitor.send(settings, "제목", "본문") == []
    assert sent[0] == ("connect", "mail.example.internal", 25)
    assert sent[1][0] == "starttls"
    # 메일 서버 인증서와 이름을 검증한다
    assert sent[1][1].verify_mode == ssl.CERT_REQUIRED and sent[1][1].check_hostname
    assert sent[2][1] == "제목" and sent[2][2] == ["a@example.internal", "b@example.internal"]
    assert "본문" in sent[2][3]


def test_mail_ssl_uses_verifying_context(database, monkeypatch):
    seen = {}

    class FakeSMTPSSL:
        def __init__(self, host, port, timeout, context):
            seen["context"] = context

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def login(self, user, password):
            seen["login"] = user

        def send_message(self, msg, to_addrs):
            seen["sent"] = True

    monkeypatch.setattr(monitor.smtplib, "SMTP_SSL", FakeSMTPSSL)
    settings = dataclasses.replace(
        database, smtp_host="mail.example.internal", smtp_port=465, smtp_to="a@example.internal",
        smtp_ssl=True,
    )
    assert monitor.send(settings, "s", "b") == []
    assert seen["context"].verify_mode == ssl.CERT_REQUIRED and seen["context"].check_hostname
    assert seen["sent"] and "login" not in seen  # 로그인은 실제 TLS 소켓 시험에서 본다


def test_mail_login_without_tls_is_refused(database, monkeypatch):
    connected = []
    monkeypatch.setattr(monitor.smtplib, "SMTP", lambda *a, **k: connected.append(a))
    settings = dataclasses.replace(
        database, smtp_host="mail.example.internal", smtp_to="a@example.internal",
        smtp_user="certhub", smtp_password="pw",
    )
    errors = monitor.send(settings, "s", "b")
    assert errors == ["mail: MailConfigError: " + errors[0].split("MailConfigError: ", 1)[1]]
    assert "TLS 없이" in errors[0]
    assert connected == []  # 접속도 하지 않는다
    # 인증서 검증을 끈 TLS 로도 로그인하지 않는다
    ignore = dataclasses.replace(settings, smtp_starttls=True, smtp_cert_validation="ignore")
    errors = monitor.send(ignore, "s", "b")
    assert len(errors) == 1 and "ignore" in errors[0] and connected == []


def test_smtp_tls_context_modes(database, tmp_path):
    default = monitor.smtp_tls_context(database)
    assert default.verify_mode == ssl.CERT_REQUIRED and default.check_hostname
    off = monitor.smtp_tls_context(dataclasses.replace(database, smtp_cert_validation="ignore"))
    assert off.verify_mode == ssl.CERT_NONE and not off.check_hostname
    for value in ("IGNORE", " ignore", "0", "", "validate"):  # 정확히 ignore 일 때만 끈다
        ctx = monitor.smtp_tls_context(dataclasses.replace(database, smtp_cert_validation=value))
        assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    ca_path = _tls_files(tmp_path)[0]
    only = monitor.smtp_tls_context(dataclasses.replace(database, smtp_ca_file=str(ca_path)))
    assert [c["subject"] for c in only.get_ca_certs()] == [((("commonName", "Mail Test CA"),),)]
    missing = str(tmp_path / "none.pem")
    with pytest.raises(monitor.MailConfigError, match="none.pem"):  # 파일 이름이 오류에 나온다
        monitor.smtp_tls_context(dataclasses.replace(database, smtp_ca_file=missing))


@pytest.fixture()
def smtp_server():
    """실제 소켓으로 SMTP 대화를 받는 최소 서버. 받은 메일을 목록에 담는다."""
    import socketserver

    mails = []

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            def say(line):
                self.wfile.write(line.encode("ascii") + b"\r\n")

            say("220 test ESMTP")
            mail = {"from": None, "to": [], "data": b""}
            while True:
                line = self.rfile.readline()
                if not line:
                    return
                command = line.strip().upper()
                if command.startswith((b"EHLO", b"HELO")):
                    self.wfile.write(b"250-test\r\n250-8BITMIME\r\n250 SMTPUTF8\r\n")
                elif command.startswith(b"MAIL FROM:"):
                    mail["from"] = line.strip()[10:].split(b" ")[0].decode()
                    say("250 OK")
                elif command.startswith(b"RCPT TO:"):
                    mail["to"].append(line.strip()[8:].decode())
                    say("250 OK")
                elif command == b"DATA":
                    say("354 go")
                    chunks = []
                    while True:
                        data_line = self.rfile.readline()
                        if data_line in (b".\r\n", b""):
                            break
                        chunks.append(data_line)
                    mail["data"] = b"".join(chunks)
                    mails.append(mail)
                    say("250 queued")
                elif command == b"QUIT":
                    say("221 bye")
                    return
                else:
                    say("250 OK")

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1], mails
    server.shutdown()
    server.server_close()


def test_mail_over_real_socket(database, smtp_server):
    from email import message_from_bytes, policy

    port, mails = smtp_server
    settings = dataclasses.replace(
        database, smtp_host="127.0.0.1", smtp_port=port,
        smtp_from="certhub@example.internal", smtp_to="ops@example.internal,dba@example.internal",
    )
    errors = monitor.send(settings, "[인증서 배포 허브] 새 알림 1건", "- [접속 불가] down.x: 접속 실패")
    assert errors == []
    assert len(mails) == 1
    assert mails[0]["from"] == "<certhub@example.internal>"
    assert mails[0]["to"] == ["<ops@example.internal>", "<dba@example.internal>"]
    parsed = message_from_bytes(mails[0]["data"], policy=policy.default)
    assert parsed["Subject"] == "[인증서 배포 허브] 새 알림 1건"  # 한글 제목이 깨지지 않는다
    assert "접속 불가" in parsed.get_content()
    # 받는 쪽 스팸 판정·정렬에 쓰는 머리글
    assert parsed["Date"] and parsed["Message-ID"].endswith("@example.internal>")


def test_mail_failure_is_reported_not_raised(database):
    # 아무도 듣지 않는 포트: 예외가 밖으로 나가지 않고 오류 문장으로 돌아와야 한다
    settings = dataclasses.replace(
        database, smtp_host="127.0.0.1", smtp_port=1, smtp_to="ops@example.internal"
    )
    errors = monitor.send(settings, "s", "b")
    assert len(errors) == 1 and errors[0].startswith("mail:")


def test_webhook_rejects_non_http(database):
    settings = dataclasses.replace(database, webhook_url="file:///etc/passwd")
    errors = monitor.send(settings, "s", "b")
    assert len(errors) == 1 and "http" in errors[0]


def test_alert_pages(make_session, settings):
    admin = make_session()
    with db.session_scope() as sess:
        monitor.sync_alerts(
            sess, [monitor.Condition("unreachable:9", "unreachable", "down.x", "접속 실패")], utcnow()
        )
    assert "열린 알림 1건" in admin.client.get("/status").text
    page = admin.client.get("/alerts").text
    assert "down.x" in page and "접속 불가" in page
    # 알림 경로가 없으면 시험 발송은 안내만 한다
    resp = admin.post("/alerts/test", token_from="/alerts")
    assert resp.headers["location"] == "/alerts"
    assert "설정된 알림 경로가 없다" in admin.client.get("/alerts").text
    operator = make_session("operator")
    assert operator.post("/alerts/test", token_from="/alerts").status_code == 403


def test_scan_does_not_overwrite_newer_deploy_result(database, monkeypatch):
    """점검이 조회한 뒤 기록하기 전에 배포(재배포)가 끝났거나 대상 정보가 바뀐 경우:
    옛 값으로 덮어쓰지 않는다."""
    hour_ago = utcnow() - timedelta(hours=1)
    new_not_after = (utcnow() + timedelta(days=89)).replace(microsecond=0)
    with db.session_scope() as sess:
        version = add_version(sess, FP_NEW, 60)
        dep = Deployment(version_id=version.id, started_by="t", status="success")
        sess.add(dep)
        fixed = add_target(sess, "fixed.example.internal", served_fp=FP_OLD)
        # 이미 새 인증서를 제공하던 대상에 같은 버전을 다시 배포 (지문이 바뀌지 않는다)
        redeployed = add_target(sess, "redeployed.example.internal", served_fp=FP_NEW)
        renamed = add_target(sess, "renamed.example.internal", served_fp=FP_NEW)
        moved_host = add_target(sess, "moved-host.example.internal", served_fp=FP_NEW)
        moved_port = add_target(sess, "moved-port.example.internal", served_fp=FP_NEW)
        targets = (fixed, redeployed, renamed, moved_host, moved_port)
        for t in targets:
            t.last_check_at = hour_ago
        sess.flush()
        results = {
            t.name: DeploymentResult(deployment_id=dep.id, target_id=t.id,
                                     target_name=t.name, stage=1, status="pending")
            for t in (fixed, redeployed)
        }
        sess.add_all(results.values())
        sess.flush()
        ids = {t.name.split(".")[0]: t.id for t in targets}
        result_ids = {name: r.id for name, r in results.items()}

    # 배포는 실제 배포 코드(_deploy_one, _try_fetch)가 대상에 기록하게 한다.
    # 원격 실행과 제공 인증서 조회(네트워크 경계)만 흉내 낸다.
    monkeypatch.setattr(deployer, "_run_ansible", lambda *args: (True, "fake playbook"))
    ansible = dataclasses.replace(database, executor="ansible")
    deploying = threading.local()

    def fetch(host, port, name, timeout):
        if getattr(deploying, "on", False):
            return FP_NEW, new_not_after  # 배포가 확인한 제공 인증서 (새 인증서)
        if name in result_ids:
            # 조회 직후 배포가 새 인증서를 설치하고 기록했다
            deploying.on = True
            try:
                assert deployer._deploy_one(
                    ansible, b"", result_ids[name], ids[name.split(".")[0]], FP_NEW,
                    Path("x"), Path("x"), Path("x"),
                ) == "success"
            finally:
                deploying.on = False
            if name == "fixed.example.internal":
                return FP_OLD, utcnow() + timedelta(days=30)
            # 같은 인증서 재배포: 점검 조회는 서비스 재시작과 겹쳐 실패했다.
            # 지문은 그대로라 기록 시각(last_check_at)으로만 배포가 끼어든 것을 알 수 있다.
            raise ConnectionRefusedError("서비스 재시작 중")
        with db.session_scope() as sess:
            if name == "renamed.example.internal":
                # 조회하는 사이 대상 이름이 바뀌었다: 옛 이름으로 조회한 값은 버린다
                sess.get(Target, ids["renamed"]).name = "renamed2.example.internal"
                return ":".join(["CC"] * 32), utcnow() + timedelta(days=30)
            # 조회하는 사이 주소(호스트·포트)를 고쳤다: 옛 주소의 접속 실패를 적지 않는다
            if name == "moved-host.example.internal":
                sess.get(Target, ids["moved-host"]).host = "10.0.0.99"
            else:
                sess.get(Target, ids["moved-port"]).port = 8443
        raise ConnectionRefusedError("옛 주소")

    monkeypatch.setattr(monitor.deployer, "fetch_served", fetch)
    assert monitor.run_cycle(database) == "점검 완료: 새 알림 0건, 해소 0건"
    with db.session_scope() as sess:
        for name in ("fixed", "redeployed"):
            target = sess.get(Target, ids[name])
            assert target.last_served_fp == FP_NEW and target.last_served_not_after == new_not_after
            assert target.last_check_at > hour_ago and target.last_check_error is None
        for name in ("renamed", "moved-host", "moved-port"):
            target = sess.get(Target, ids[name])
            assert target.last_served_fp == FP_NEW and target.last_check_at == hour_ago
            assert target.last_check_error is None
        assert sess.scalar(select(Alert)) is None


@pytest.mark.parametrize("change", ["deploy", "edit"])
def test_scan_does_not_overwrite_write_committed_after_its_check(database, monkeypatch, change):
    """점검이 '바뀌었으면 건너뜀'을 확인한 뒤 쓰기 전에 배포 기록(또는 대상 수정)이 확정돼도
    덮어쓰지 않는다. 확인과 쓰기가 따로면, 방금 확인된 서버가 '접속 불가'로 남는다."""
    hour_ago = utcnow() - timedelta(hours=1)
    new_not_after = (utcnow() + timedelta(days=89)).replace(microsecond=0)
    with db.session_scope() as sess:
        add_version(sess, FP_NEW, 60)
        target = add_target(sess, "a.example.internal", served_fp=FP_OLD)
        target.last_check_at = hour_ago
        sess.flush()
        tid = target.id

    def fetch(host, port, name, timeout):
        raise ConnectionRefusedError("서비스 재시작 중")  # 점검 조회가 배포의 재시작과 겹쳤다

    monkeypatch.setattr(deployer, "fetch_served", fetch)
    scan_thread = threading.current_thread()
    fired = []

    def commit_other_write(conn, cursor, statement, parameters, context, executemany):
        # 점검이 대상에 쓰기 직전, 다른 연결에서 배포 기록 또는 대상 수정이 확정된다
        if (fired or threading.current_thread() is not scan_thread
                or not statement.startswith("UPDATE target")):
            return
        fired.append(statement)

        def write():
            with db.session_scope() as sess:
                t = sess.get(Target, tid)
                if change == "deploy":
                    t.last_served_fp, t.last_served_not_after = FP_NEW, new_not_after
                    t.last_check_at, t.last_check_error = utcnow(), None
                else:
                    t.host = "10.0.0.99"

        other = threading.Thread(target=write)
        other.start()
        other.join(10)
        assert not other.is_alive()

    event.listen(db._engine, "before_cursor_execute", commit_other_write)
    try:
        deployer.scan_targets(database)
    finally:
        event.remove(db._engine, "before_cursor_execute", commit_other_write)
    assert fired
    with db.session_scope() as sess:
        t = sess.get(Target, tid)
        assert t.last_check_error is None
        if change == "deploy":
            assert t.last_served_fp == FP_NEW and t.last_served_not_after == new_not_after
            assert t.last_check_at > hour_ago
        else:
            assert t.host == "10.0.0.99"
            assert t.last_served_fp == FP_OLD and t.last_check_at == hour_ago


# ---------- 메일 TLS (실제 소켓) ----------

def _tls_files(tmp_path, san="ip"):
    """시험용 CA 와 서버 인증서. (CA PEM 경로, 서버 인증서 경로, 서버 키 경로)

    san="ip": 127.0.0.1 과 localhost, san="dns": mail.example.internal 만 (127.0.0.1 로 접속하면 이름이 다르다).
    """
    from datetime import datetime, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = datetime.now(timezone.utc)

    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    ca_key, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca = (
        x509.CertificateBuilder().subject_name(name("Mail Test CA")).issuer_name(name("Mail Test CA"))
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=False, decipher_only=False,
        ), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    names = (
        [x509.IPAddress(ipaddress.ip_address("127.0.0.1")), x509.DNSName("localhost")] if san == "ip"
        else [x509.DNSName("mail.example.internal")]
    )
    leaf = (
        x509.CertificateBuilder().subject_name(name("mail.test")).issuer_name(ca.subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    paths = tmp_path / f"ca-{san}.pem", tmp_path / f"server-{san}.pem", tmp_path / f"server-{san}.key"
    paths[0].write_bytes(ca.public_bytes(pem))
    paths[1].write_bytes(leaf.public_bytes(pem))
    paths[2].write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return paths


@pytest.fixture()
def tls_smtp(tmp_path):
    """TLS SMTP 서버를 만드는 함수. (포트, CA 경로, 기록)을 돌려준다.

    starttls: STARTTLS 를 내세운다, implicit: 처음부터 TLS(SMTPS), san: _tls_files 참고.
    기록: connections(접속 수), logins(로그인 때 TLS 였는지), mails(본문 받을 때 TLS 였는지), mail_from.
    """
    import socketserver

    servers = []

    def start(*, starttls=True, implicit=False, san="ip"):
        ca_path, cert_path, key_path = _tls_files(tmp_path, san)
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(cert_path, key_path)
        record = {"connections": 0, "logins": [], "mails": [], "mail_from": 0}

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                record["connections"] += 1
                tls = False
                if implicit:
                    try:
                        self.connection = server_context.wrap_socket(self.connection, server_side=True)
                    except (ssl.SSLError, OSError):
                        return
                    self.rfile = self.connection.makefile("rb")
                    self.wfile = self.connection.makefile("wb", buffering=0)
                    tls = True

                def say(line):
                    self.wfile.write(line.encode("ascii") + b"\r\n")

                say("220 test ESMTP")
                while True:
                    try:
                        line = self.rfile.readline()
                    except (ssl.SSLError, OSError):
                        return
                    if not line:
                        return
                    command = line.strip().upper()
                    if command.startswith((b"EHLO", b"HELO")):
                        offer = b"250-STARTTLS\r\n" if starttls and not tls else b""
                        self.wfile.write(b"250-test\r\n" + offer + b"250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n")
                    elif command == b"STARTTLS" and starttls and not tls:
                        say("220 go ahead")
                        try:
                            self.connection = server_context.wrap_socket(self.connection, server_side=True)
                        except (ssl.SSLError, OSError):
                            return
                        self.rfile = self.connection.makefile("rb")
                        self.wfile = self.connection.makefile("wb", buffering=0)
                        tls = True
                    elif command.startswith(b"AUTH"):
                        record["logins"].append(tls)
                        say("235 ok")
                    elif command.startswith(b"MAIL FROM"):
                        record["mail_from"] += 1
                        say("250 OK")
                    elif command == b"DATA":
                        say("354 go")
                        while self.rfile.readline() not in (b".\r\n", b""):
                            pass
                        record["mails"].append(tls)
                        say("250 queued")
                    elif command == b"QUIT":
                        say("221 bye")
                        return
                    else:
                        say("250 OK")

        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return server.server_address[1], ca_path, record

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def _tls_mail_settings(database, port, **extra):
    values = dict(
        smtp_host="127.0.0.1", smtp_port=port, smtp_starttls=True,
        smtp_from="certhub@example.internal", smtp_to="ops@example.internal",
        smtp_user="certhub", smtp_password=secrets.token_urlsafe(12),
    )
    values.update(extra)
    return dataclasses.replace(database, **values)


def test_starttls_verified_with_ca_file_logs_in_over_tls(database, tls_smtp, caplog):
    caplog.set_level(logging.INFO, logger="certhub")
    port, ca_path, record = tls_smtp()
    settings = _tls_mail_settings(database, port, smtp_ca_file=str(ca_path))
    assert monitor.send(settings, "s", "b") == []
    assert record["logins"] == [True] and record["mails"] == [True]  # 로그인과 본문 모두 TLS 안에서
    assert settings.smtp_password not in caplog.text


def test_smtps_verified_with_ca_file(database, tls_smtp):
    port, ca_path, record = tls_smtp(implicit=True, starttls=False)
    settings = _tls_mail_settings(database, port, smtp_starttls=False, smtp_ssl=True, smtp_ca_file=str(ca_path))
    assert monitor.send(settings, "s", "b") == []
    assert record["logins"] == [True] and record["mails"] == [True]


def test_untrusted_mail_cert_is_refused(database, tls_smtp, caplog):
    port, _ca_path, record = tls_smtp()
    errors = monitor.send(_tls_mail_settings(database, port), "s", "b")  # 기본 CA 목록에 없는 CA
    assert len(errors) == 1 and errors[0].startswith("mail: SSLCertVerificationError")
    assert record["logins"] == [] and record["mail_from"] == 0  # 암호도 메일도 보내지 않았다
    assert any(r.levelno == logging.ERROR and "알림 발송 실패 [mail]" in r.getMessage() for r in caplog.records)


def test_mail_hostname_mismatch_is_refused(database, tls_smtp):
    port, ca_path, record = tls_smtp(san="dns")
    errors = monitor.send(_tls_mail_settings(database, port, smtp_ca_file=str(ca_path)), "s", "b")
    assert len(errors) == 1 and "SSLCertVerificationError" in errors[0]
    assert "127.0.0.1" in errors[0] or "mismatch" in errors[0].lower()
    assert record["logins"] == [] and record["mail_from"] == 0


def test_starttls_not_offered_never_falls_back(database, tls_smtp):
    port, ca_path, record = tls_smtp(starttls=False)
    errors = monitor.send(_tls_mail_settings(database, port, smtp_ca_file=str(ca_path)), "s", "b")
    assert len(errors) == 1 and "SMTPNotSupportedError" in errors[0]
    assert record["logins"] == [] and record["mail_from"] == 0


def test_cert_validation_ignore(database, tls_smtp, caplog):
    caplog.set_level(logging.INFO, logger="certhub")
    port, _ca_path, record = tls_smtp()
    settings = _tls_mail_settings(database, port, smtp_cert_validation="ignore", smtp_user="", smtp_password="")
    assert monitor.send(settings, "s", "b") == [] and record["mails"] == [True]
    assert any(r.levelno == logging.WARNING and "검증하지 않고" in r.getMessage() for r in caplog.records)
    with_login = dataclasses.replace(settings, smtp_user="certhub", smtp_password="pw")
    errors = monitor.send(with_login, "s", "b")
    assert len(errors) == 1 and "MailConfigError" in errors[0]
    assert record["connections"] == 1  # 로그인이 필요한 두 번째는 접속하지 않았다


def test_mail_headers(database, smtp_server):
    from email import message_from_bytes, policy
    from email.utils import parsedate_to_datetime

    port, mails = smtp_server
    settings = dataclasses.replace(
        database, smtp_host="127.0.0.1", smtp_port=port,
        smtp_from="인증서 허브 <certhub@example.internal>", smtp_to="ops@example.internal",
    )
    assert monitor.send(settings, "제목", "본문") == [] and monitor.send(settings, "제목", "본문") == []
    first, second = (message_from_bytes(m["data"], policy=policy.default) for m in mails)
    sent_at = parsedate_to_datetime(first["Date"])
    assert abs((sent_at - datetime.now(sent_at.tzinfo)).total_seconds()) < 300
    message_id = str(first["Message-ID"]).strip()
    assert message_id.startswith("<") and message_id.endswith("@example.internal>")
    assert message_id != str(second["Message-ID"]).strip()
    assert first["Auto-Submitted"] == "auto-generated"


def test_mail_warnings_table(database, tmp_path):
    base = dataclasses.replace(database, smtp_host="mail.example.internal", smtp_to="ops@example.internal")

    def warnings(**changes):
        return " | ".join(monitor.mail_warnings(dataclasses.replace(base, **changes)))

    assert monitor.mail_warnings(database) == []  # 메일 경로가 없다
    assert warnings() == ""
    assert "TLS 를 켜지 않았다" in warnings(smtp_user="u")
    assert "검증하지 않는다" in warnings(smtp_starttls=True, smtp_cert_validation="ignore")
    assert "로그인하지 않으므로" in warnings(smtp_starttls=True, smtp_cert_validation="ignore", smtp_user="u")
    assert "모두 1" in warnings(smtp_starttls=True, smtp_ssl=True)
    assert "읽을 수 없다" in warnings(smtp_starttls=True, smtp_ca_file=str(tmp_path / "none.pem"))
    assert "IP 주소" in warnings(smtp_starttls=True, smtp_host="10.0.0.25")
    assert "모른다" in warnings(smtp_cert_validation="off")
    assert "켤 때만" in warnings(smtp_ca_file="/x.pem")
    summary = monitor.channel_summary(dataclasses.replace(base, smtp_port=587, smtp_starttls=True, webhook_url="http://h/t"))
    assert summary == ["메일 (mail.example.internal:587, STARTTLS, 인증서 검증)", "웹훅"]


# ---------- 경로별 발송 상태 ----------

@pytest.fixture()
def fake_mail(monkeypatch):
    sent = []

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def starttls(self, context=None):
            pass

        def send_message(self, msg, to_addrs):
            sent.append(msg.get_content())

    monkeypatch.setattr(monitor.smtplib, "SMTP", FakeSMTP)
    return sent


def _both_channels(database, webhook_url):
    return dataclasses.replace(
        database, smtp_host="mail.example.internal", smtp_to="ops@example.internal",
        webhook_url=webhook_url,
    )


def test_failed_channel_is_retried_alone(database, webhook, fake_mail, monkeypatch):
    url, received, status = webhook
    settings = _both_channels(database, url)
    monkeypatch.setattr(monitor.deployer, "scan_targets", lambda s: None)
    with db.session_scope() as sess:
        add_target(sess, "down.x", error="ConnectionRefusedError")

    status["code"] = 500
    monitor.run_cycle(settings)
    assert len(fake_mail) == 1 and len(received) == 1
    with db.session_scope() as sess:
        alert = sess.scalar(select(Alert))
        assert alert.mail_sent_at and alert.mail_error is None
        assert alert.webhook_sent_at is None and "500" in alert.webhook_error
        assert alert.notified_at is None and alert.notify_error.startswith("webhook:")

    status["code"] = 200
    monitor.run_cycle(settings)
    assert len(fake_mail) == 1  # 메일은 다시 보내지 않는다
    assert len(received) == 2 and "down.x" in received[-1]["text"]
    with db.session_scope() as sess:
        alert = sess.scalar(select(Alert))
        assert alert.webhook_sent_at and alert.webhook_error is None
        assert alert.notified_at and alert.notify_error is None

    monitor.run_cycle(settings)
    assert len(fake_mail) == 1 and len(received) == 2


def test_alert_sent_before_per_channel_columns_is_not_resent(database, webhook, fake_mail):
    url, received, _status = webhook
    with db.session_scope() as sess:
        sess.add(Alert(key="unreachable:1", kind="unreachable", subject="a.x", message="m",
                       notified_at=utcnow()))
    monitor.notify_pending(_both_channels(database, url))
    assert fake_mail == [] and received == []


def test_removed_channel_no_longer_holds_alert_open(database, webhook, fake_mail):
    url, received, status = webhook
    status["code"] = 500
    with db.session_scope() as sess:
        sess.add(Alert(key="unreachable:1", kind="unreachable", subject="a.x", message="m"))
    monitor.notify_pending(_both_channels(database, url))
    # 웹훅을 설정에서 뺐다: 메일로는 이미 보냈으므로 모두 보낸 것이 된다
    monitor.notify_pending(dataclasses.replace(_both_channels(database, url), webhook_url=""))
    assert len(fake_mail) == 1
    with db.session_scope() as sess:
        alert = sess.scalar(select(Alert))
        assert alert.notified_at and alert.notify_error is None


def test_notify_failure_logged_without_secrets(database, webhook, caplog, monkeypatch):
    url, _received, status = webhook
    status["code"] = 500
    secret_url = url + "/SECRET-TOKEN"
    monkeypatch.setattr(monitor.deployer, "scan_targets", lambda s: None)
    with db.session_scope() as sess:
        add_target(sess, "down.x", error="ConnectionRefusedError")
        add_target(sess, "gone.x", error="TimeoutError")
    summary = monitor.run_cycle(dataclasses.replace(database, webhook_url=secret_url))
    assert summary.endswith("발송 실패: webhook")
    messages = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert any(m.startswith("알림 발송 실패 [webhook] 알림 2건 (down.x, gone.x)") for m in messages)
    assert "SECRET-TOKEN" not in caplog.text
    with db.session_scope() as sess:
        for alert in sess.scalars(select(Alert)):
            assert "SECRET-TOKEN" not in alert.webhook_error and "SECRET-TOKEN" not in alert.notify_error


def test_redact_hides_webhook_path_and_password(database):
    settings = dataclasses.replace(database, webhook_url="http://h:1/hook/T0K3N?k=v", smtp_password="pw-secret-1")
    text = "InvalidURL: nonnumeric port: '/hook/T0K3N?k=v' http://h:1/hook/T0K3N?k=v pw-secret-1"
    redacted = monitor._redact(settings, text)
    assert "T0K3N" not in redacted and "pw-secret-1" not in redacted


@pytest.mark.sqlite_only  # 옛 SQLite 파일 DB 에 열 더하기
def test_old_database_gets_alert_delivery_columns(settings):
    import sqlite3

    from sqlalchemy import inspect

    path = settings.db_url[len("sqlite:///"):]
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE alert (id INTEGER PRIMARY KEY, key VARCHAR(255), kind VARCHAR(32), subject VARCHAR(255), "
        "message TEXT, first_seen DATETIME, last_seen DATETIME, resolved_at DATETIME, notified_at DATETIME, "
        "notify_error TEXT)"
    )
    conn.execute(
        "INSERT INTO alert (key, kind, subject, message, first_seen, last_seen, notify_error) "
        "VALUES ('unreachable:1', 'unreachable', 'a.x', 'm', '2026-01-01 00:00:00', '2026-01-01 00:00:00', "
        "'mail: X; webhook: Y')"
    )
    conn.commit()
    conn.close()
    db.init(settings.db_url)
    db.init(settings.db_url)
    columns = {c["name"] for c in inspect(db._engine).get_columns("alert")}
    assert {"mail_sent_at", "mail_error", "webhook_sent_at", "webhook_error"} <= columns
    with db.session_scope() as sess:
        alert = sess.scalar(select(Alert))
        assert alert.deliveries == [("mail", None, None), ("webhook", None, None)]
        assert alert.notify_error == "mail: X; webhook: Y"


def test_alert_page_shows_each_channel(settings, webhook, fake_mail):
    import secrets

    from fastapi.testclient import TestClient

    from app import crypto
    from app.main import create_app
    from app.models import User
    from conftest import Session

    url, _received, status = webhook
    status["code"] = 500
    both = _both_channels(settings, url)
    app = create_app(both)
    password = secrets.token_urlsafe(16)
    with db.session_scope() as sess:
        sess.add(User(username="admin", pw_hash=crypto.hash_password(password), role="admin"))
        sess.add(Alert(key="unreachable:1", kind="unreachable", subject="down.x", message="m"))
    monitor.notify_pending(both)
    admin = Session(TestClient(app))
    assert admin.login("admin", password).headers["location"] == "/"
    page = admin.client.get("/alerts").text
    row = page[page.index("down.x"):]
    assert "메일:" in row and "웹훅:" in row
    assert "실패" in row and "HTTP Error 500" in row


def test_alert_test_reports_each_channel(settings, webhook, fake_mail, caplog):
    import secrets

    from fastapi.testclient import TestClient

    from app import crypto
    from app.main import create_app
    from app.models import AuditLog, User
    from conftest import Session

    url, received, status = webhook
    status["code"] = 500
    both = dataclasses.replace(_both_channels(settings, url + "/T0KEN"), smtp_starttls=True,
                               smtp_cert_validation="ignore")
    app = create_app(both)
    password = secrets.token_urlsafe(16)
    with db.session_scope() as sess:
        sess.add(User(username="admin", pw_hash=crypto.hash_password(password), role="admin"))
    admin = Session(TestClient(app))
    assert admin.login("admin", password).headers["location"] == "/"
    page = admin.client.get("/alerts").text
    assert "메일 (mail.example.internal:25, STARTTLS, 인증서 검증 안 함)" in page and "웹훅" in page
    assert "가로챈 서버" in page  # 검증을 끈 메일 설정 경고
    assert "T0KEN" not in page
    resp = admin.post("/alerts/test", token_from="/alerts")
    assert resp.headers["location"] == "/alerts"
    page = admin.client.get("/alerts").text
    assert "시험 알림을 보냈다 (메일)." in page
    assert "시험 알림 실패 (웹훅): HTTPError" in page and "T0KEN" not in page
    with db.session_scope() as sess:
        detail = sess.scalar(select(AuditLog.detail).where(AuditLog.action == "alert.test"))
    assert detail.startswith("mail: 성공; webhook: HTTPError") and "T0KEN" not in detail
    assert "시험 알림 (admin)" in caplog.text and "T0KEN" not in caplog.text


def test_webhook_with_userinfo_is_refused_without_leaking(database, caplog):
    settings = dataclasses.replace(database, webhook_url="http://hook:S3CRETPW@127.0.0.1:9/x")
    error = monitor.deliver(settings, "webhook", "s", "b", what="시험")
    assert "계정·암호" in error and "S3CRETPW" not in error
    warnings = monitor.setting_warnings(settings)
    assert any(w.startswith("웹훅 설정:") and "계정·암호" in w for w in warnings)
    monitor.log_settings(settings)
    assert "웹훅 설정:" in caplog.text and "S3CRETPW" not in caplog.text
    # 혹시 다른 경로로 오류 문장에 들어가도 가린다
    assert "S3CRETPW" not in monitor._redact(settings, "InvalidURL: nonnumeric port: 'S3CRETPW@127.0.0.1:9'")
    assert monitor.webhook_warnings(dataclasses.replace(database, webhook_url="https://h.x/T0KEN")) == []


@pytest.mark.parametrize("exc, expected", [
    (smtplib.SMTPRecipientsRefused({"ops@example.internal": (550, b"5.1.1 <ops@example.internal> unknown")}),
     "받는 사람 1명을 모두 거부했다 (코드 550)"),
    (smtplib.SMTPSenderRefused(553, b"5.7.1 <certhub@example.internal> denied", "certhub@example.internal"),
     "보내는 주소(CERTHUB_SMTP_FROM)를 거부했다 (코드 553)"),
    (smtplib.SMTPDataError(554, b"5.7.1 <ops@example.internal>: rejected"), "SMTPDataError: (554"),
])
def test_mail_errors_hide_addresses(database, monkeypatch, caplog, exc, expected):
    class Refusing:
        def __init__(self, host, port, timeout):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def send_message(self, msg, to_addrs):
            raise exc

    monkeypatch.setattr(monitor.smtplib, "SMTP", Refusing)
    settings = dataclasses.replace(database, smtp_host="mail.example.internal", smtp_to="ops@example.internal",
                                   smtp_from="certhub@example.internal")
    error = monitor.deliver(settings, "mail", "s", "b", what="시험")
    assert expected in error
    assert "@example.internal" not in error and "@example.internal" not in caplog.text


def test_partly_refused_recipients_are_logged_without_addresses(database, monkeypatch, caplog):
    class PartlyRefusing:
        def __init__(self, host, port, timeout):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def send_message(self, msg, to_addrs):
            return {"gone@example.internal": (550, b"5.1.1 unknown")}

    monkeypatch.setattr(monitor.smtplib, "SMTP", PartlyRefusing)
    settings = dataclasses.replace(database, smtp_host="mail.example.internal",
                                   smtp_to="ops@example.internal, gone@example.internal")
    assert monitor.deliver(settings, "mail", "s", "b", what="시험") is None
    assert "받는 사람 2명 가운데 1명을 거부했다 (코드 550)" in caplog.text
    assert "gone@" not in caplog.text
