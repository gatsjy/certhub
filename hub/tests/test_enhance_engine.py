"""허브 보강 (엔진·서버 쪽): 상태 판정 도우미, 일부 대상만 배포(범위), 대상별 불일치 기준, 인증서 이름 검사,
접속 계정 고치기, 점검 감사 기록과 업로드 메뉴."""
import dataclasses
import ipaddress
import json
import re
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from sqlalchemy import event, inspect, select

from app import crypto, db, deployer, monitor, status
from app.bodylimit import BODY_LIMIT_PATTERNS, FORM_BODY_LIMIT, BodyLimitMiddleware
from app.certs import cert_names, covers, names_cover, parse_upload, uncovered
from conftest import key_pem, pem
from app.models import AuditLog, CertVersion, Credential, Deployment, DeploymentResult, Target, utcnow
from test_app import _flashes, add_target, upload, wait_finished
from test_monitor import FP_NEW, FP_OLD, add_version
from test_monitor import add_target as add_monitored
from test_retry import record_runs, set_fail

# ---------- 도우미 ----------


def audits(action: str) -> list[tuple[str, str]]:
    with db.session_scope() as sess:
        return [(a.username, a.detail) for a in
                sess.scalars(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id)).all()]


def deployments() -> list[tuple[int, str | None, list[str]]]:
    with db.session_scope() as sess:
        return [(d.id, d.scope, [r.target_name for r in d.results])
                for d in sess.scalars(select(Deployment).order_by(Deployment.id)).all()]


def key(name: str) -> str:
    """버전 화면의 체크박스 값 "{id}:{이름}"."""
    with db.session_scope() as sess:
        return f"{sess.scalar(select(Target.id).where(Target.name == name))}:{name}"


def deploy(session, version: int = 1, **data):
    return session.post(f"/certs/{version}/deploy", data, token_from=f"/certs/{version}")


def refused(session, resp, version: int = 1) -> list[tuple[str, str]]:
    """배포 시작이 거부돼 버전 화면으로 돌아왔다. 그 화면의 안내 문구."""
    assert resp.status_code == 303 and resp.headers["location"] == f"/certs/{version}", resp.headers
    return _flashes(session.client.get(f"/certs/{version}").text)


def set_served(name: str, fp: str | None, error: str | None = None) -> None:
    with db.session_scope() as sess:
        target = sess.scalar(select(Target).where(Target.name == name))
        target.last_served_fp, target.last_check_error = fp, error
        target.last_check_at = utcnow()


def version_fp(version_id: int = 1) -> str:
    with db.session_scope() as sess:
        return sess.get(CertVersion, version_id).fp_sha256


@pytest.fixture()
def fleet(make_session, pki):
    """버전 #1 과 대상 a(0단계)·b·c(1단계)."""
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "a.example.internal", stage=0)
    add_target(admin, "b.example.internal", stage=1)
    add_target(admin, "c.example.internal", stage=1)
    return admin


# ---------- G. 인증서가 대상 이름을 덮는지 ----------

@pytest.mark.parametrize("sans,cn,name,expected", [
    (["*.example.internal"], None, "a.example.internal", True),
    (["*.example.internal"], None, "example.internal", False),  # 와일드카드는 한 라벨만
    (["*.example.internal"], None, "a.b.example.internal", False),
    (["*.Example.Internal."], None, "A.EXAMPLE.internal.", True),  # 대소문자, 끝의 점
    (["a.example.internal"], None, "a.example.internal", True),
    (["a.example.internal"], None, "b.example.internal", False),
    (["example.internal"], "*.example.internal", "a.example.internal", False),  # DNS SAN 이 있으면 CN 무시
    ([], "*.example.internal", "a.example.internal", True),  # SAN 이 없으면 CN (옛 인증서)
    ([], "a.example.internal", "b.example.internal", False),
    ([], None, "a.example.internal", False),
    # IP SAN 만 있으면 DNS 이름은 덮지 않는다 (CN 을 보지 않는다. Chromium·Edge 가 거부한다. 검토 F4)
    (["10.0.0.5"], "*.example.internal", "a.example.internal", False),
    (["10.0.0.5", "*.example.internal"], None, "10.0.0.5", True),
    (["10.0.0.6"], None, "10.0.0.5", False),
    (["*.example.internal"], "10.0.0.5", "10.0.0.5", False),  # IP 는 IP SAN 으로만
    ([], "10.0.0.5", "10.0.0.5", False),
    (["2001:db8::1"], None, "2001:db8:0:0::1", True),
    (["w*.example.internal"], None, "web.example.internal", False),  # 라벨 일부 와일드카드는 쓰지 않는다
    (["*.*.example.internal"], None, "a.b.example.internal", False),
    (["*"], None, "localhost", False),
    (["*.example.internal"], None, "", False),
    (["*.example.internal"], None, ".example.internal", False),
])
def test_covers(sans, cn, name, expected):
    assert covers(sans, cn, name) is expected


def test_uncovered_keeps_order():
    names = ["b.example.org", "a.example.internal", "c.example.org"]
    assert uncovered(["*.example.internal"], None, names) == ["b.example.org", "c.example.org"]


def test_deploy_refused_when_cert_does_not_cover_a_target(fleet):
    add_target(fleet, "x.example.org", stage=1)
    flashes = refused(fleet, deploy(fleet))
    assert flashes == [("error", "인증서가 덮지 않는 대상이 있다: x.example.org. "
                                 "그 대상을 배포 제외하거나 고른 대상에서 뺄 것.")]
    assert deployments() == [] and audits("deploy.start") == []
    # 고른 대상에서 빼면 시작한다 (검사는 실제로 보낼 대상에만)
    resp = deploy(fleet, scope="selected", target=[key("a.example.internal")])
    assert resp.headers["location"] == "/deployments/1"
    assert wait_finished(1)[0] == "success"


def test_uncovered_message_lists_ten_names(fleet, settings):
    for i in range(12):
        add_target(fleet, f"n{i:02d}.example.org", stage=1)
    with pytest.raises(deployer.DeployError) as exc:
        deployer.start_deployment(settings, fleet.client.app.state.master_key, 1, "admin")
    shown = ", ".join(f"n{i:02d}.example.org" for i in range(10))
    assert str(exc.value) == (f"인증서가 덮지 않는 대상이 있다: {shown} 외 2대. "
                              "그 대상을 배포 제외하거나 고른 대상에서 뺄 것.")


def test_retry_refused_when_cert_does_not_cover_a_target(fleet, settings):
    """다시 배포도 보낼 대상의 이름을 본다 (옛 버전으로 시작한 배포 따위)."""
    add_target(fleet, "x.example.org", stage=1)
    with db.session_scope() as sess:
        target = sess.scalar(select(Target).where(Target.name == "x.example.org"))
        dep = Deployment(version_id=1, started_by="admin", status="failed", finished_at=utcnow(), scope="all")
        sess.add(dep)
        sess.flush()
        sess.add(DeploymentResult(deployment_id=dep.id, target_id=target.id, target_name=target.name,
                                  stage=1, status="failed"))
    with pytest.raises(deployer.DeployError) as exc:
        deployer.start_retry(settings, fleet.client.app.state.master_key, 1, "admin")
    assert str(exc.value).startswith("인증서가 덮지 않는 대상이 있다: x.example.org.")
    resp = fleet.post("/deployments/1/retry", token_from="/deployments/1")
    assert resp.headers["location"] == "/deployments/1"
    page = fleet.client.get("/deployments/1").text
    assert ("error", "다시 배포 거부: 인증서가 덮지 않는 대상이 있다: x.example.org. "
                     "그 대상을 배포 제외하거나 고른 대상에서 뺄 것.") in _flashes(page)
    assert [d[0] for d in deployments()] == [1]


def test_version_page_context_lists_uncovered(fleet):
    add_target(fleet, "x.example.org", stage=1)
    add_target(fleet, "y.example.org", stage=1, enabled="")  # 배포 제외는 보내지 않으니 경고하지 않는다
    with db.session_scope() as sess:
        version = sess.get(CertVersion, 1)
        enabled = sess.scalars(select(Target).where(Target.enabled.is_(True)).order_by(Target.name)).all()
        assert [t.name for t in deployer.uncovered_targets(version, enabled)] == ["x.example.org"]


# ---------- A. 상태 판정 도우미 ----------

def _target(**values) -> Target:
    base = dict(name="a.example.internal", host="h", port=443, type="nginx")
    return Target(**{**base, **values})


def test_served_state_and_version(settings):
    db.init(settings.db_url)
    with db.session_scope() as sess:
        old = add_version(sess, FP_OLD, 60)
        new = add_version(sess, FP_NEW, 80)
        fp_map = status.fp_versions(sess)
        assert fp_map == {FP_OLD: old.id, FP_NEW: new.id}
        cases = {
            "match": _target(last_served_fp=FP_NEW),
            "old": _target(last_served_fp=FP_OLD),
            "mismatch": _target(last_served_fp="CC:" * 31 + "CC"),
            "error": _target(last_served_fp=FP_NEW, last_check_error="TimeoutError"),
            "unknown": _target(),
        }
        for expected, target in cases.items():
            assert status.served_state(target, new, fp_map) == expected
            assert status.served_state(target, new.fp_sha256, fp_map) == expected  # 지문 글자로도
        assert status.served_version(cases["old"], fp_map) == old.id
        assert status.served_version(cases["mismatch"], fp_map) is None
        assert status.served_version(cases["unknown"], fp_map) is None
        # 올린 인증서가 없으면 제공 인증서는 모르는 인증서다
        assert status.served_state(cases["match"], None, {}) == "mismatch"
        counts = status.count_states(status.served_state(t, new, fp_map) for t in cases.values())
        assert counts == {"match": 1, "old": 1, "mismatch": 1, "error": 1, "unknown": 1}
        assert list(counts) == list(status.STATES) and set(status.STATE_LABELS) == set(status.STATES)


def test_stale_targets_and_scope_text():
    targets = [
        _target(name="same", last_served_fp=FP_NEW),
        _target(name="other", last_served_fp=FP_OLD),
        _target(name="never"),
        _target(name="down", last_served_fp=FP_NEW, last_check_error="TimeoutError"),
    ]
    assert [t.name for t in status.stale_targets(targets, FP_NEW)] == ["other", "never", "down"]
    assert status.scope_text(None) == status.scope_text("all", 5) == "전체"
    assert status.scope_text("stale", 3) == "이 인증서를 쓰지 않는 서버 3대"
    assert status.scope_text("selected", 2) == "고른 서버 2대"
    assert status.scope_text(None, 2, retry_of=7) == "#7 재시도 2대"


# ---------- E. 일부 대상만 배포 ----------

def test_selected_deploys_only_chosen_targets(fleet, monkeypatch):
    names, _ = record_runs(monkeypatch)
    resp = deploy(fleet, scope="selected", target=[key("c.example.internal"), key("a.example.internal")])
    assert resp.headers["location"] == "/deployments/1"
    status_, _, results = wait_finished(1)
    assert status_ == "success"
    assert results == [("a.example.internal", "success"), ("c.example.internal", "success")]
    assert sorted(names) == ["a.example.internal", "c.example.internal"]
    assert deployments() == [(1, "selected", ["a.example.internal", "c.example.internal"])]
    assert audits("deploy.start") == [("admin", "배포 #1, 버전 #1, 대상 2대, 범위: 고른 서버")]


def test_default_scope_is_all(fleet):
    assert deploy(fleet).headers["location"] == "/deployments/1"
    assert wait_finished(1)[0] == "success"
    assert deployments() == [(1, "all", ["a.example.internal", "b.example.internal", "c.example.internal"])]
    assert audits("deploy.start") == [("admin", "배포 #1, 버전 #1, 대상 3대, 범위: 전체")]


def test_targets_refused_unless_selected(fleet):
    """범위가 '고른 서버만'이 아닌데 target 칸이 오면 (서버를 골라 놓고 범위를 바꾸지 않았다) 시작하지 않는다.
    고른 몇 대 대신 전체로 나가지 않게 한다 (화면 보강에서 바꿨다. 전에는 target 칸을 보지 않고 전체로 보냈다)."""
    from app.main import PICKED_BUT_NOT_SELECTED
    for scope in ("all", "stale"):
        assert refused(fleet, deploy(fleet, scope=scope, target=[key("a.example.internal")])) == [
            ("error", PICKED_BUT_NOT_SELECTED)]
    assert deployments() == []
    assert deploy(fleet, scope="all").headers["location"] == "/deployments/1"
    wait_finished(1)
    assert len(deployments()[0][2]) == 3


@pytest.mark.parametrize("change", ["renamed", "disabled", "deleted", "reused"])
def test_selected_refuses_changed_targets(fleet, change):
    chosen = [key("a.example.internal"), key("b.example.internal")]
    with db.session_scope() as sess:
        target = sess.scalar(select(Target).where(Target.name == "b.example.internal"))
        if change == "renamed":
            target.name = "b2.example.internal"
        elif change == "disabled":
            target.enabled = False
        else:
            target_id = target.id
            sess.delete(target)
            if change == "reused":  # 지운 번호를 다른 대상이 받았다 (SQLite)
                sess.flush()
                sess.add(Target(id=target_id, name="z.example.internal", host="10.0.0.9", type="nginx",
                                stage=1, params_json=json.dumps({"cert_path": "/etc/nginx/ssl/a.pem",
                                                                 "key_path": "/etc/nginx/ssl/a.key"})))
    flashes = refused(fleet, deploy(fleet, scope="selected", target=chosen))
    assert flashes == [("error", "고른 대상 가운데 지금 배포할 수 없는 것이 있다: b.example.internal. "
                                 "화면을 새로 고쳐 다시 고를 것.")]
    assert deployments() == []


def test_selected_requires_a_choice_and_valid_values(fleet):
    assert refused(fleet, deploy(fleet, scope="selected")) == [("error", "배포할 대상을 고를 것.")]
    flashes = refused(fleet, deploy(fleet, scope="selected", target=["abc", "x:a.example.internal",
                                                                    "99999999999:b.example.internal"]))
    assert flashes == [("error", "고른 대상 가운데 지금 배포할 수 없는 것이 있다: abc, a.example.internal, "
                                 "b.example.internal. 화면을 새로 고쳐 다시 고를 것.")]
    assert refused(fleet, deploy(fleet, scope="everything")) == [
        ("error", "배포 범위가 올바르지 않다. 화면을 새로 고쳐 다시 고를 것.")]
    assert deployments() == []


def test_selected_refused_names_are_escaped_and_shortened(fleet):
    evil = "<script>alert(1)</script>" + "x" * 100
    resp = deploy(fleet, scope="selected", target=[f"1:{evil}"])
    html = fleet.client.get(resp.headers["location"]).text
    assert "<script>alert(1)" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    shown = evil[:60] + "…"
    assert ("error", f"고른 대상 가운데 지금 배포할 수 없는 것이 있다: {shown}. 화면을 새로 고쳐 다시 고를 것.") in _flashes(html)


def test_selected_limit(fleet, settings):
    master = fleet.client.app.state.master_key
    with pytest.raises(deployer.DeployError) as exc:
        deployer.start_deployment(settings, master, 1, "admin", scope="selected",
                                  target_keys=[(1, "a.example.internal")] * (deployer.MAX_SELECTED + 1))
    assert str(exc.value) == "한 번에 고를 수 있는 대상은 1000대까지다."
    # 양식으로 보내도 양식 크기·칸 수 제한(413·400)이 아니라 이 안내가 나온다
    flashes = refused(fleet, deploy(fleet, scope="selected",
                                    target=[key("a.example.internal")] * (deployer.MAX_SELECTED + 1)))
    assert flashes == [("error", "한 번에 고를 수 있는 대상은 1000대까지다.")]
    # 같은 대상을 여러 번 보내도 한 번만 배포한다
    resp = deploy(fleet, scope="selected", target=[key("b.example.internal")] * 3)
    assert resp.headers["location"] == "/deployments/1"
    wait_finished(1)
    assert deployments()[0][2] == ["b.example.internal"]


def test_deploy_form_body_limit(fleet):
    middleware = BodyLimitMiddleware(None)
    assert middleware.limit_for("/certs/5/deploy") == 256 * 1024
    assert middleware.limit_for("/certs/5/deploy/") == FORM_BODY_LIMIT
    assert middleware.limit_for("/certs/x/deploy") == FORM_BODY_LIMIT
    assert middleware.limit_for("/certs/5/deployx") == FORM_BODY_LIMIT
    assert middleware.limit_for("/x/certs/5/deploy") == FORM_BODY_LIMIT
    assert [limit for _, limit in BODY_LIMIT_PATTERNS] == [256 * 1024]
    # 대상 100대를 고른 양식(16KB 넘음)은 받는다
    many = [key("a.example.internal")] + [f"{i}:{'n' * 200}.example.internal" for i in range(1000, 1100)]
    resp = deploy(fleet, scope="selected", target=many)
    assert resp.status_code == 303  # 413 이 아니다 (대상이 없어 거부될 뿐)
    # 256KB 를 넘으면 413
    token = fleet.csrf("/certs/1")
    resp = fleet.client.post("/certs/1/deploy", data={"csrf": token, "scope": "selected",
                                                      "target": ["1:" + "n" * 250] * 1100})
    assert resp.status_code == 413
    # 다른 화면의 한도는 그대로다
    resp = fleet.client.post("/targets/new", data={"csrf": token, "name": "n" * 20000})
    assert resp.status_code == 413
    assert deployments() == []


def test_stale_deploys_targets_not_serving_this_cert(fleet):
    fp = version_fp()
    add_target(fleet, "d.example.internal", stage=1)
    set_served("a.example.internal", fp)  # 이미 쓴다: 빠진다
    set_served("b.example.internal", FP_OLD)  # 다른 인증서
    # c: 미점검
    set_served("d.example.internal", fp, error="TimeoutError: timed out")  # 접속 오류는 넣는다
    resp = deploy(fleet, scope="stale", stale_seen="3")
    assert resp.headers["location"] == "/deployments/1"
    assert wait_finished(1)[0] == "success"
    assert deployments() == [(1, "stale", ["b.example.internal", "c.example.internal", "d.example.internal"])]
    assert audits("deploy.start") == [("admin", "배포 #1, 버전 #1, 대상 3대, 범위: 이 인증서를 쓰지 않는 서버")]


def test_stale_refused_when_every_target_serves_it(fleet):
    fp = version_fp()
    for name in ("a", "b", "c"):
        set_served(f"{name}.example.internal", fp)
    assert refused(fleet, deploy(fleet, scope="stale", stale_seen="0")) == [
        ("error", "이 인증서를 쓰지 않는 서버가 없다.")]
    assert deployments() == []


def test_stale_count_shown_to_version_page(fleet, monkeypatch):
    """버전 화면에 넘기는 값: 고를 수 있는 대상(배포 포함만)과 지금 상태, 이 인증서를 쓰지 않는 대수."""
    from app import main

    fp = version_fp()
    set_served("a.example.internal", fp)
    add_target(fleet, "off.example.internal", stage=1, enabled="")
    captured = {}
    real = main.templates.TemplateResponse

    def spy(request, name, context, *args, **kwargs):
        if name == "version.html":
            captured.update(context)
        return real(request, name, context, *args, **kwargs)

    monkeypatch.setattr(main.templates, "TemplateResponse", spy)
    assert fleet.client.get("/certs/1").status_code == 200
    assert captured["stale_total"] == 2
    assert [(t.name, state, ver) for t, state, ver in captured["scope_targets"]] == [
        ("a.example.internal", "match", 1), ("b.example.internal", "unknown", None),
        ("c.example.internal", "unknown", None)]
    assert captured["uncovered"] == [] and captured["max_selected"] == 1000


def test_rule_check_only_for_sent_targets(fleet, settings):
    with db.session_scope() as sess:
        target = sess.scalar(select(Target).where(Target.name == "c.example.internal"))
        target.params_json = json.dumps({"cert_path": "/root/evil.pem", "key_path": "/etc/nginx/ssl/a.key"})
    flashes = refused(fleet, deploy(fleet))
    assert flashes and flashes[0][1].startswith("허용 규칙에 맞지 않는 대상이 있어 배포를 시작하지 않았다: c.example.internal")
    resp = deploy(fleet, scope="selected", target=[key("a.example.internal"), key("b.example.internal")])
    assert resp.headers["location"] == "/deployments/1"
    assert wait_finished(1)[0] == "success"


def test_selected_with_stage_approval_holds(fleet):
    from test_shutdown import join_runs

    resp = deploy(fleet, scope="selected", stage_approval="on",
                  target=[key("a.example.internal"), key("b.example.internal")])
    assert resp.headers["location"] == "/deployments/1"
    status_, message, results = wait_finished(1)
    assert status_ == "held"
    assert message == "0단계까지 끝났다. 다음 1단계(대상 1대)는 승인을 기다린다."
    assert results == [("a.example.internal", "success"), ("b.example.internal", "pending")]
    join_runs()
    assert audits("deploy.start") == [("admin", "배포 #1, 버전 #1, 대상 2대, 범위: 고른 서버, 단계마다 승인")]
    # 승인 대기 중에는 범위와 상관없이 새 배포를 막는다
    assert refused(fleet, deploy(fleet, scope="selected", target=[key("c.example.internal")])) == [
        ("error", "승인 대기 중인 배포가 있다 (#1). 그 배포를 진행하거나 중단한 뒤 시작할 것.")]


def test_retry_after_selected_keeps_null_scope(fleet):
    set_fail("b.example.internal", True)
    deploy(fleet, scope="selected", target=[key("a.example.internal"), key("b.example.internal")])
    assert wait_finished(1)[0] == "failed"
    set_fail("b.example.internal", False)
    assert fleet.post("/deployments/1/retry", token_from="/deployments/1").headers["location"] == "/deployments/2"
    assert wait_finished(2)[0] == "success"
    assert deployments() == [
        (1, "selected", ["a.example.internal", "b.example.internal"]),
        (2, None, ["b.example.internal"]),
    ]


def test_old_database_gets_scope_column(settings):
    path = settings.db_url[len("sqlite:///"):]
    if not settings.db_url.startswith("sqlite:///"):
        pytest.skip("SQLite 전용")
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE deployment (id INTEGER PRIMARY KEY, version_id INTEGER, started_by VARCHAR(64), "
        "status VARCHAR(16), message TEXT, started_at DATETIME, finished_at DATETIME)"
    )
    conn.execute("INSERT INTO deployment (version_id, started_by, status, started_at) "
                 "VALUES (1, 'a', 'success', '2026-01-01 00:00:00')")
    conn.commit()
    conn.close()
    db.init(settings.db_url)
    db.init(settings.db_url)
    assert "scope" in {c["name"] for c in inspect(db._engine).get_columns("deployment")}
    with db.session_scope() as sess:
        assert sess.scalar(select(Deployment.scope)) is None


# ---------- F. 불일치 알림 기준을 대상별로 ----------

@pytest.fixture()
def database(settings):
    db.init(settings.db_url)
    return settings


def finished(sess, version, targets, *, scope="all", retry_of=None, results=None):
    """끝난 배포 하나. results: {대상 이름: 결과 상태} (없으면 targets 모두 success)."""
    dep = Deployment(version_id=version.id, started_by="t", status="success", finished_at=utcnow(),
                     scope=scope, retry_of=retry_of)
    sess.add(dep)
    sess.flush()
    for t in targets:
        state = (results or {}).get(t.name, "success")
        sess.add(DeploymentResult(deployment_id=dep.id, target_id=t.id, target_name=t.name, stage=1, status=state))
    sess.flush()
    return dep


def mismatches(sess) -> dict[str, str]:
    return {c.subject: c.message for c in monitor.evaluate(sess, utcnow()) if c.kind == "mismatch"}


def test_selected_deploy_does_not_flag_other_targets(database):
    with db.session_scope() as sess:
        old, new = add_version(sess, FP_OLD, 60), add_version(sess, FP_NEW, 80)
        a, b, c = (add_monitored(sess, n, FP_OLD) for n in ("a.x", "b.x", "c.x"))
        finished(sess, old, [a, b, c])
        finished(sess, new, [a], scope="selected")
        a.last_served_fp = FP_NEW
        assert mismatches(sess) == {}
        # 고른 대상이 새 인증서를 쓰지 않으면 그 대상만 알린다 (기준은 그 대상의 배포)
        a.last_served_fp = FP_OLD
        assert mismatches(sess) == {"a.x": "배포 #2 의 인증서와 다른 인증서를 제공하고 있다. "
                                           "배포 실패, reload 누락, 수동 변경 여부를 확인할 것."}


def test_failed_target_in_partial_deploy_is_flagged(database):
    with db.session_scope() as sess:
        old, new = add_version(sess, FP_OLD, 60), add_version(sess, FP_NEW, 80)
        a, b, c = (add_monitored(sess, n, FP_OLD) for n in ("a.x", "b.x", "c.x"))
        finished(sess, old, [a, b, c])
        finished(sess, new, [a, b], scope="selected", results={"a.x": "success", "b.x": "failed"})
        a.last_served_fp = FP_NEW
        found = mismatches(sess)
        assert set(found) == {"b.x"} and found["b.x"].startswith("배포 #2 의 인증서")


def test_retry_keeps_original_baseline_for_others(database):
    with db.session_scope() as sess:
        new = add_version(sess, FP_NEW, 80)
        a, b = add_monitored(sess, "a.x", FP_NEW), add_monitored(sess, "b.x", FP_OLD)
        first = finished(sess, new, [a, b], results={"a.x": "failed", "b.x": "success"})
        finished(sess, new, [a], scope=None, retry_of=first.id)
        found = mismatches(sess)
        assert set(found) == {"b.x"} and found["b.x"].startswith(f"배포 #{first.id} 의 인증서")


def test_new_target_after_deploys_uses_fleet_baseline(database):
    with db.session_scope() as sess:
        old, new = add_version(sess, FP_OLD, 60), add_version(sess, FP_NEW, 80)
        a = add_monitored(sess, "a.x", FP_NEW)
        full = finished(sess, new, [a])
        late = add_monitored(sess, "late.x", FP_OLD)  # 배포 뒤에 추가했다
        assert mismatches(sess)["late.x"].startswith(f"배포 #{full.id} 의 인증서")
        late.last_served_fp = FP_NEW
        assert mismatches(sess) == {}


def test_new_target_after_only_selected_deploys_is_not_flagged(database):
    """전체 배포가 한 번도 끝나지 않았으면 어느 배포에도 들지 않은 대상은 알리지 않는다 (기준이 없다). 고른 배포에
    들었던 대상은 그 배포가 기준이다."""
    with db.session_scope() as sess:
        old, new = add_version(sess, FP_OLD, 60), add_version(sess, FP_NEW, 80)
        a = add_monitored(sess, "a.x", FP_OLD)
        finished(sess, old, [a], scope="selected")
        second = finished(sess, new, [a], scope="selected")
        a.last_served_fp = FP_NEW
        add_monitored(sess, "late.x", FP_OLD)
        assert mismatches(sess) == {}
        assert None not in monitor.baselines(sess)
        a.last_served_fp = FP_OLD
        assert set(mismatches(sess)) == {"a.x"}
        assert mismatches(sess)["a.x"].startswith(f"배포 #{second.id} 의 인증서")


def test_fresh_hub_first_selected_deploy_does_not_flag_untouched_targets(database):
    """새 허브: 모든 서버가 허브 이전의 인증서를 쓴다. 새 인증서를 시험 서버 한 대에만 '고른 서버만'으로 보내도 그
    배포가 겨냥하지 않은 나머지 서버에는 불일치 알림을 열지 않는다 (검토 F1). 시험 서버가 실패하면 그 서버만 알린다.
    그 뒤 '이 인증서를 쓰지 않는 서버' 배포가 끝나면 그 배포가 나머지 서버의 기준이다."""
    with db.session_scope() as sess:
        new = add_version(sess, FP_NEW, 80)
        test_srv = add_monitored(sess, "test.x", FP_OLD)
        others = [add_monitored(sess, f"s{i}.x", FP_OLD) for i in range(5)]
        assert mismatches(sess) == {}
        finished(sess, new, [test_srv], scope="selected")
        test_srv.last_served_fp = FP_NEW
        assert mismatches(sess) == {}
        test_srv.last_served_fp = FP_OLD  # 시험 서버에서 reload 를 빠뜨렸다
        assert set(mismatches(sess)) == {"test.x"}
        test_srv.last_served_fp = FP_NEW
        stale = finished(sess, new, others, scope="stale", results={"s0.x": "failed"})
        for t in others[1:]:
            t.last_served_fp = FP_NEW
        found = mismatches(sess)
        assert set(found) == {"s0.x"} and found["s0.x"].startswith(f"배포 #{stale.id} 의 인증서")
        add_monitored(sess, "late.x", FP_OLD)  # 전체를 겨냥한 배포 뒤에 추가했다: 그 배포가 기준
        assert mismatches(sess)["late.x"].startswith(f"배포 #{stale.id} 의 인증서")


def test_target_disabled_during_full_deploy_is_flagged_when_enabled_again(database):
    """전체 배포 때 배포 제외였던 대상은 다시 포함하면 그 배포의 인증서를 받아야 한다 (지금까지와 같다)."""
    with db.session_scope() as sess:
        old, new = add_version(sess, FP_OLD, 60), add_version(sess, FP_NEW, 80)
        a, b = add_monitored(sess, "a.x", FP_OLD), add_monitored(sess, "b.x", FP_OLD)
        finished(sess, old, [a, b])
        full = finished(sess, new, [a])  # b 는 그때 배포 제외였다
        a.last_served_fp = FP_NEW
        b.enabled = False
        assert mismatches(sess) == {}
        b.enabled = True
        assert mismatches(sess)["b.x"].startswith(f"배포 #{full.id} 의 인증서")


def test_stale_deploy_is_baseline_for_targets_it_skipped(database):
    with db.session_scope() as sess:
        old, new = add_version(sess, FP_OLD, 60), add_version(sess, FP_NEW, 80)
        a, b = add_monitored(sess, "a.x", FP_OLD), add_monitored(sess, "b.x", FP_NEW)  # b 는 손으로 바꿨다
        finished(sess, old, [a, b])
        assert set(mismatches(sess)) == {"b.x"}
        finished(sess, new, [a], scope="stale")  # 이미 새 인증서를 쓰던 b 는 빠졌다
        a.last_served_fp = FP_NEW
        assert mismatches(sess) == {}


def test_renamed_target_does_not_inherit_old_rows(database):
    """이름을 바꾸면 새 대상으로 본다 (번호와 이름이 모두 같아야 같은 대상: SQLite 는 지운 번호를 다시 준다). 옛 이름의
    결과 행은 기준이 아니고, 기준은 가장 최근의 전체 배포다. 고른 서버만으로 한 번 다시 보내면 기준이 맞춰진다
    (hub/README 의 알림 기준과 대상 수정 화면의 안내, 검토 F3)."""
    with db.session_scope() as sess:
        old, new = add_version(sess, FP_OLD, 60), add_version(sess, FP_NEW, 80)
        a, b = add_monitored(sess, "a.x", FP_OLD), add_monitored(sess, "b.x", FP_OLD)
        full = finished(sess, old, [a, b])
        finished(sess, new, [a], scope="selected")
        a.last_served_fp = FP_NEW
        assert mismatches(sess) == {}
        a.name = "a2.x"
        assert set(mismatches(sess)) == {"a2.x"}
        assert mismatches(sess)["a2.x"].startswith(f"배포 #{full.id} 의 인증서")
        again = finished(sess, new, [a], scope="selected")
        assert mismatches(sess) == {}
        a.last_served_fp = FP_OLD
        assert mismatches(sess)["a2.x"].startswith(f"배포 #{again.id} 의 인증서")


def test_renamed_target_without_full_deploy_is_not_flagged(database):
    with db.session_scope() as sess:
        old, new = add_version(sess, FP_OLD, 60), add_version(sess, FP_NEW, 80)
        a = add_monitored(sess, "a.x", FP_OLD)
        finished(sess, new, [a], scope="selected")
        finished(sess, old, [a], scope="selected")
        a.name = "renamed.x"  # 옛 이름의 행은 이 대상의 기준이 아니고, 전체 배포도 없다: 기준이 없다
        assert mismatches(sess) == {}
        a.last_served_fp = FP_NEW
        assert mismatches(sess) == {}


def test_baseline_queries_do_not_grow_with_targets(database):
    def statements() -> int:
        seen = []

        def hook(conn, cursor, statement, parameters, context, executemany):
            seen.append(statement)

        event.listen(db._engine, "before_cursor_execute", hook)
        try:
            with db.session_scope() as sess:
                monitor.evaluate(sess, utcnow(), held=[])
        finally:
            event.remove(db._engine, "before_cursor_execute", hook)
        return len(seen)

    with db.session_scope() as sess:
        old, new = add_version(sess, FP_OLD, 60), add_version(sess, FP_NEW, 80)
        few = [add_monitored(sess, f"t{i}.x", FP_OLD) for i in range(4)]
        finished(sess, old, few)
        finished(sess, new, few[:2], scope="selected")
    before = statements()
    with db.session_scope() as sess:
        old, new = sess.get(CertVersion, 1), sess.get(CertVersion, 2)
        more = [add_monitored(sess, f"m{i}.x", FP_OLD) for i in range(40)]
        finished(sess, old, more)
        finished(sess, new, more[:20], scope="selected")
    assert statements() == before


def test_no_mismatch_before_any_finished_deploy(database):
    with db.session_scope() as sess:
        new = add_version(sess, FP_NEW, 80)
        a = add_monitored(sess, "a.x", FP_OLD)
        sess.add(Deployment(version_id=new.id, started_by="t", status="held"))
        assert monitor.baselines(sess) == {} and mismatches(sess) == {}
        assert a is not None


# ---------- H. 접속 계정 고치기 ----------

def decrypted(session, name: str) -> str | None:
    with db.session_scope() as sess:
        cred = sess.scalar(select(Credential).where(Credential.name == name))
        if cred.secret_enc is None:
            return None
        return crypto.decrypt(session.client.app.state.master_key, cred.secret_enc, b"credential.secret").decode()


def cred_row(name: str) -> tuple[str, str, bool]:
    with db.session_scope() as sess:
        cred = sess.scalar(select(Credential).where(Credential.name == name))
        return cred.kind, cred.username, cred.secret_enc is not None


def cred_id(name: str) -> int:
    with db.session_scope() as sess:
        return sess.scalar(select(Credential.id).where(Credential.name == name))


@pytest.fixture()
def creds(make_session):
    admin = make_session()
    for data in ({"name": "lin", "kind": "ssh", "username": "deploy", "secret": "Old-Sudo-Test-1"},
                 {"name": "win", "kind": "winrm", "username": "svc", "secret": "Old-Win-Test-1"},
                 {"name": "nopw", "kind": "ssh", "username": "deploy2"}):
        assert admin.post("/credentials/new", data, token_from="/credentials").status_code == 303
    return admin


def edit(session, cred: str, **data):
    """접속 계정 cred 의 '고치기' 양식을 보낸다. 숨은 이름 칸(name)은 주지 않으면 cred 다."""
    data.setdefault("name", cred)
    return session.post(f"/credentials/{cred_id(cred)}/edit", data, token_from="/credentials")


def edit_answer(session, cred: str, **data) -> list[tuple[str, str]]:
    resp = edit(session, cred, **data)
    assert resp.status_code == 303 and resp.headers["location"] == "/credentials"
    return _flashes(session.client.get("/credentials").text)


def test_edit_username_keeps_secret(creds):
    assert edit_answer(creds, "lin", username="deployer") == [("info", "lin 접속 계정을 고쳤다.")]
    assert cred_row("lin") == ("ssh", "deployer", True)
    assert decrypted(creds, "lin") == "Old-Sudo-Test-1"
    assert audits("credential.update") == [("admin", "lin (ssh): username")]


def test_edit_secret(creds):
    assert edit_answer(creds, "win", username="svc", secret="New-Win-Test-2") == [("info", "win 접속 계정을 고쳤다.")]
    assert decrypted(creds, "win") == "New-Win-Test-2" and cred_row("win") == ("winrm", "svc", True)
    assert edit_answer(creds, "lin", username="ops", secret="New-Sudo-Test-2") == [("info", "lin 접속 계정을 고쳤다.")]
    assert decrypted(creds, "lin") == "New-Sudo-Test-2"
    assert audits("credential.update") == [("admin", "win (winrm): secret"), ("admin", "lin (ssh): username, secret")]


def test_clear_ssh_secret_and_set_one_on_passwordless(creds):
    assert edit_answer(creds, "lin", username="deploy", clear_secret="on") == [("info", "lin 접속 계정을 고쳤다.")]
    assert cred_row("lin") == ("ssh", "deploy", False)
    assert edit_answer(creds, "nopw", username="deploy2", secret="Fresh-Sudo-Test-3") == [
        ("info", "nopw 접속 계정을 고쳤다.")]
    assert decrypted(creds, "nopw") == "Fresh-Sudo-Test-3"
    assert audits("credential.update") == [("admin", "lin (ssh): secret"), ("admin", "nopw (ssh): secret")]


def test_edit_without_change(creds):
    assert edit_answer(creds, "lin", username="deploy") == [("info", "lin 접속 계정에서 바뀐 것이 없다.")]
    assert edit_answer(creds, "nopw", username="deploy2", clear_secret="on") == [
        ("info", "nopw 접속 계정에서 바뀐 것이 없다.")]
    assert audits("credential.update") == []


@pytest.mark.parametrize("name,data,message", [
    ("win", {"username": "svc", "clear_secret": "on"}, "WinRM 계정은 암호가 필요하다."),
    ("lin", {"username": "deploy", "secret": "x", "clear_secret": "on"},
     "새 암호를 넣으면서 암호 지우기를 함께 고를 수 없다."),
    ("lin", {"username": ""}, "계정은 필수다."),
    ("lin", {"username": "   "}, "계정은 필수다."),
    ("lin", {"username": "u" * 129}, "계정은 128자까지다."),
    ("lin", {"username": "de ploy"},
     "SSH 계정에 $ % \" \\ ` 공백·제어 문자를 쓸 수 없다. 도메인 계정은 user@domain 형식으로 적을 것."),
    ("lin", {"username": "a$b"},
     "SSH 계정에 $ % \" \\ ` 공백·제어 문자를 쓸 수 없다. 도메인 계정은 user@domain 형식으로 적을 것."),
    ("win", {"username": "{{ lookup('pipe','id') }}"}, "계정 또는 암호에 '{{', '{%' 를 쓸 수 없다."),
    ("lin", {"username": "deploy", "secret": "pw{% raw %}"}, "계정 또는 암호에 '{{', '{%' 를 쓸 수 없다."),
    ("lin", {"username": "deploy", "name": "other"},
     "접속 계정이 바뀌었다 (화면: other, 지금: lin). 목록을 새로 고친 뒤 다시 할 것"),
    ("lin", {"username": "deploy", "name": ""},
     "접속 계정이 바뀌었다 (화면: -, 지금: lin). 목록을 새로 고친 뒤 다시 할 것"),
])
def test_edit_rejects_bad_input(creds, name, data, message):
    before = (cred_row(name), decrypted(creds, name))
    assert edit_answer(creds, name, **data) == [("error", message)]
    assert (cred_row(name), decrypted(creds, name)) == before
    assert audits("credential.update") == []


def test_edit_winrm_allows_spaces_like_add(creds):
    assert edit_answer(creds, "win", username="DOMAIN\\svc deploy") == [("info", "win 접속 계정을 고쳤다.")]
    assert cred_row("win")[1] == "DOMAIN\\svc deploy"


def test_edit_access_control(creds, make_session):
    lin = cred_id("lin")
    for role in ("operator", "viewer"):
        session = make_session(role)
        assert session.post(f"/credentials/{lin}/edit", {"name": "lin", "username": "x"}).status_code == 403
    resp = creds.client.post(f"/credentials/{lin}/edit", data={"name": "lin", "username": "x", "csrf": "forged"})
    assert resp.status_code == 403
    assert creds.post("/credentials/999/edit", {"name": "lin", "username": "x"},
                      token_from="/credentials").status_code == 404
    assert creds.post("/credentials/0/edit", {"name": "lin", "username": "x"},
                      token_from="/credentials").status_code == 422
    assert cred_row("lin") == ("ssh", "deploy", True) and audits("credential.update") == []


def test_audit_never_holds_secret_values(creds):
    edit(creds, "lin", username="deploy", secret="Very-Secret-Test-9")
    edit(creds, "win", username="svc", secret="Win-Secret-Test-9")
    with db.session_scope() as sess:
        details = " ".join(a.detail for a in sess.scalars(select(AuditLog)).all())
    for value in ("Very-Secret-Test-9", "Win-Secret-Test-9", "Old-Sudo-Test-1", "Old-Win-Test-1"):
        assert value not in details


def test_credentials_page_has_edit_forms(creds):
    html = creds.client.get("/credentials").text
    for name in ("lin", "win", "nopw"):
        form = re.search(r'<form method="post" action="/credentials/%d/edit".*?</form>' % cred_id(name), html, re.S)
        assert form, name
        assert 'name="csrf"' in form.group(0) and f'name="name" value="{name}"' in form.group(0)
        assert ('name="clear_secret"' in form.group(0)) is (name != "win")
        assert 'type="password"' in form.group(0)
    assert "Old-Sudo-Test-1" not in html and "<script>" not in html and " style=" not in html


def test_edited_secret_is_used_by_next_deploy(creds, pki, settings, monkeypatch):
    upload(creds, pki)
    add_target(creds, "a.example.internal", stage=0, credential="lin")
    edit(creds, "lin", username="deployer", secret="Edited-Sudo-Test-5")
    seen = []

    def fake_ansible(_settings, snap, cred, *args):
        seen.append(cred)
        return True, "ok"

    monkeypatch.setattr(deployer, "_run_ansible", fake_ansible)
    monkeypatch.setattr(deployer, "fetch_served", lambda host, port, sni, timeout: (None, None))
    ansible = dataclasses.replace(settings, executor="ansible")
    deployer.start_deployment(ansible, creds.client.app.state.master_key, 1, "admin")
    wait_finished(1)
    assert seen == [{"username": "deployer", "secret": "Edited-Sudo-Test-5"}]


# ---------- I. 점검 감사 기록, 업로드 메뉴 ----------

def test_scan_writes_audit(make_session, monkeypatch):
    ran = threading.Event()
    monkeypatch.setattr(monitor, "run_cycle_logged", lambda settings: ran.set())
    operator = make_session("operator")
    resp = operator.post("/scan", token_from="/")
    assert resp.status_code == 303 and resp.headers["location"] == "/status"
    assert ran.wait(5)
    assert audits("scan.start") == [("operator", "")]
    viewer = make_session("viewer")
    assert viewer.post("/scan", token_from="/").status_code == 403
    assert audits("scan.start") == [("operator", "")]


def test_scan_during_shutdown_writes_no_audit(make_session, monkeypatch):
    monkeypatch.setattr(monitor, "run_cycle_logged", lambda settings: None)
    operator = make_session("operator")
    token = operator.csrf("/")
    monkeypatch.setattr(deployer, "shutting_down", lambda: True)
    resp = operator.client.post("/scan", data={"csrf": token}, follow_redirects=False)
    assert resp.headers["location"] == "/status"
    assert audits("scan.start") == []


def _header(html: str) -> str:
    return re.search(r"<header>.*?</header>", html, re.S).group(0)


def test_upload_menu_hidden_from_viewer(make_session):
    for role, shown in (("viewer", False), ("operator", True), ("admin", True)):
        session = make_session(role)
        header = _header(session.client.get("/targets").text)
        assert ('href="/certs/upload"' in header) is shown, role
        assert 'href="/targets"' in header
    # 화면 자체는 그대로 열린다 (보기만)
    assert make_session("viewer").client.get("/certs/upload").status_code == 200


# ---------- 검토 뒤 고침 ----------

# SEC-1·F4: SAN 의 종류(DNS·IP)는 저장한 인증서에서 읽는다. CN 은 SAN 이 아예 없을 때만 본다.

def leaf_with(pki, sans, cn="*.example.internal"):
    """pki 의 중간 인증서가 서명한 서버 인증서와 키 (upload 에 넘긴다). sans 의 글자는 DNS 이름, ipaddress 값은 IP 주소.
    'mail:' 로 시작하면 메일 주소. sans 가 None 이면 SAN 확장이 없다."""
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Inter")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    )
    if sans is not None:
        names = [x509.IPAddress(v) if not isinstance(v, str)
                 else x509.RFC822Name(v[5:]) if v.startswith("mail:") else x509.DNSName(v) for v in sans]
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return SimpleNamespace(leaf=builder.sign(pki.inter_key, hashes.SHA256()), inter=pki.inter, leaf_key=key)


IP5 = ipaddress.ip_address("10.0.0.5")


@pytest.mark.parametrize("sans,cn,name,expected", [
    (["10.0.0.5"], None, "10.0.0.5", False),  # DNS 이름 칸의 IP 글자는 IP 로 인정하지 않는다
    ([IP5], None, "10.0.0.5", True),  # 진짜 IP SAN
    ([IP5], None, "[10.0.0.5]", True),
    ([IP5], "a.example.internal", "a.example.internal", False),  # IP SAN 만 있으면 CN 을 보지 않는다
    (["*.example.internal", IP5], None, "a.example.internal", True),
    (["*.example.internal", "10.0.0.5"], None, "10.0.0.5", False),
    (["mail:ops@example.internal"], "a.example.internal", "a.example.internal", False),  # DNS 없는 SAN 도 SAN 이다
    (None, "*.example.internal", "a.example.internal", True),  # SAN 이 아예 없을 때만 CN (옛 인증서)
    (None, "*.example.internal", "10.0.0.5", False),
])
def test_cert_names_read_san_types_from_leaf(pki, sans, cn, name, expected):
    leaf = leaf_with(pki, sans, cn=cn or "unused-cn")
    names = cert_names((pem(leaf.leaf) + pem(pki.inter)).decode(), ["저장된 글자는 보지 않는다"], "x")
    if cn is None:
        names = dataclasses.replace(names, cn=None)
    assert names_cover(names, name) is expected


def test_cert_names_reads_first_certificate_and_falls_back(pki):
    names = cert_names(pem(pki.leaf) + pem(pki.inter), [], None)  # bytes 도 받는다
    assert names.dns == ("*.example.internal", "example.internal") and names.has_san and names.ips == ()
    assert names.cn == "*.example.internal"
    # 인증서를 읽을 수 없으면(시험용 행 등) 저장된 글자로 판단한다
    for broken in ("x", "", None):
        fallback = cert_names(broken, ["*.example.internal", "10.0.0.5"], "c")
        assert fallback.dns == ("*.example.internal",) and fallback.ips == (IP5,) and fallback.has_san
    assert names_cover(cert_names("x", [], "*.example.internal"), "a.example.internal")
    assert not names_cover(cert_names("x", ["10.0.0.5"], "*.example.internal"), "a.example.internal")


def test_upload_warns_about_ip_text_in_dns_san(pki):
    leaf = leaf_with(pki, ["*.example.internal", "10.0.0.5"])
    bundle = parse_upload(cert_data=pem(leaf.leaf) + pem(pki.inter), key_data=key_pem(leaf.leaf_key))
    assert bundle.sans == ["*.example.internal", "10.0.0.5"]
    assert "DNS 이름 칸에 IP 주소가 있다. 브라우저는 이를 IP 로 인정하지 않는다 " \
           "(IP 로 접속하는 대상은 덮지 않는 것으로 본다)." in bundle.warnings
    real = leaf_with(pki, ["*.example.internal", IP5])
    bundle = parse_upload(cert_data=pem(real.leaf) + pem(pki.inter), key_data=key_pem(real.leaf_key))
    assert bundle.sans == ["*.example.internal", "10.0.0.5"]  # 저장 글자는 같다: 종류는 인증서에서 읽는다
    assert not any("DNS 이름 칸" in w for w in bundle.warnings)


def test_ip_target_needs_ip_san_to_deploy(fleet, pki):
    """대상 이름이 IP 면 인증서의 IP SAN 에 있어야 한다. DNS 이름 칸에 같은 IP 글자가 있어도 시작하지 않는다 (검토 SEC-1)."""
    add_target(fleet, "10.0.0.5", stage=1)
    assert upload(fleet, leaf_with(pki, ["*.example.internal", "10.0.0.5"])).headers["location"] == "/certs/2"
    flashes = refused(fleet, deploy(fleet, version=2, scope="selected", target=[key("10.0.0.5")]), version=2)
    assert flashes == [("error", "인증서가 덮지 않는 대상이 있다: 10.0.0.5. "
                                 "그 대상을 배포 제외하거나 고른 대상에서 뺄 것.")]
    page = fleet.client.get("/certs/2").text
    assert "<li>10.0.0.5</li>" in page  # 버전 화면 경고도 같은 판단
    assert deployments() == []
    assert upload(fleet, leaf_with(pki, ["*.example.internal", IP5])).headers["location"] == "/certs/3"
    assert "<li>10.0.0.5</li>" not in fleet.client.get("/certs/3").text
    resp = deploy(fleet, version=3, scope="selected", target=[key("10.0.0.5")])
    assert resp.headers["location"] == "/deployments/1"
    assert wait_finished(1)[0] == "success"


def test_ip_only_san_does_not_cover_dns_targets(fleet, pki, make_session):
    """IP SAN 만 있는 인증서는 CN 이 맞아도 DNS 이름을 덮지 않는다 (검토 F4). 대상 상세도 같은 판단이다."""
    assert upload(fleet, leaf_with(pki, [IP5], cn="a.example.internal")).headers["location"] == "/certs/2"
    flashes = refused(fleet, deploy(fleet, version=2, scope="selected", target=[key("a.example.internal")]),
                      version=2)
    assert flashes == [("error", "인증서가 덮지 않는 대상이 있다: a.example.internal. "
                                 "그 대상을 배포 제외하거나 고른 대상에서 뺄 것.")]
    assert deployments() == []
    with db.session_scope() as sess:
        tid = sess.scalar(select(Target.id).where(Target.name == "a.example.internal"))
    html = make_session("viewer").client.get(f"/targets/{tid}").text
    assert "가 이 이름(a.example.internal)을 덮지 않는다." in html


# SEC-3: '이 인증서를 쓰지 않는 서버만'은 시작할 때 다시 센 대수가 화면에서 본 대수보다 많으면 시작하지 않는다.

def test_stale_refused_when_more_targets_than_shown(fleet):
    fp = version_fp()
    for name in ("a", "b", "c"):
        set_served(f"{name}.example.internal", fp)
    add_target(fleet, "d.example.internal", stage=1)  # 미점검: 이 인증서를 쓰지 않는 서버 1대
    page = fleet.client.get("/certs/1").text
    form = re.search(r'<form method="post" action="/certs/1/deploy".*?</form>', page, re.S).group(0)
    assert '<input type="hidden" name="stale_seen" value="1">' in form
    assert "(화면을 열 때 1대)" in form
    # 화면을 연 뒤 점검이 접속 오류를 남겼다
    for name in ("a", "b"):
        set_served(f"{name}.example.internal", fp, error="TimeoutError: timed out")
    flashes = refused(fleet, deploy(fleet, scope="stale", stale_seen="1"))
    assert flashes == [("error", "이 인증서를 쓰지 않는 서버가 화면을 열 때 1대에서 지금 3대로 늘었다. "
                                 "화면을 새로 고쳐 다시 확인할 것.")]
    assert deployments() == [] and audits("deploy.start") == []
    # 줄었으면 그대로 시작한다 (다시 센 대상으로)
    for name in ("a", "b"):
        set_served(f"{name}.example.internal", fp)
    resp = deploy(fleet, scope="stale", stale_seen="3")
    assert resp.headers["location"] == "/deployments/1"
    wait_finished(1)
    assert deployments() == [(1, "stale", ["d.example.internal"])]


@pytest.mark.parametrize("seen", [None, "", "-1", "abc", "1.5", " 1", "1234567890", "１"])
def test_stale_requires_the_count_shown(fleet, seen):
    from app.main import STALE_SEEN_MISSING
    data = {"scope": "stale"} if seen is None else {"scope": "stale", "stale_seen": seen}
    assert refused(fleet, deploy(fleet, **data)) == [("error", STALE_SEEN_MISSING)]
    assert deployments() == []


def test_stale_count_check_in_deployer(fleet, settings):
    master = fleet.client.app.state.master_key
    with pytest.raises(deployer.DeployError) as exc:
        deployer.start_deployment(settings, master, 1, "admin", scope="stale", stale_seen=2)
    assert str(exc.value).startswith("이 인증서를 쓰지 않는 서버가 화면을 열 때 2대에서 지금 3대로 늘었다.")
    assert deployments() == []


# RF-1: '고른 서버만'·'이 인증서를 쓰지 않는 서버만'도 실제로 보낼 대상의 허용 규칙과 이름 덮음을 검사한다.

def test_selected_including_uncovered_target_is_refused(fleet):
    add_target(fleet, "x.example.org", stage=1)
    flashes = refused(fleet, deploy(fleet, scope="selected",
                                    target=[key("a.example.internal"), key("x.example.org")]))
    assert flashes == [("error", "인증서가 덮지 않는 대상이 있다: x.example.org. "
                                 "그 대상을 배포 제외하거나 고른 대상에서 뺄 것.")]
    assert deployments() == []


def test_selected_including_rule_violation_is_refused(fleet):
    with db.session_scope() as sess:
        target = sess.scalar(select(Target).where(Target.name == "c.example.internal"))
        params = json.loads(target.params_json)
        params["cert_path"] = "/root/evil.pem"
        target.params_json = json.dumps(params)
    flashes = refused(fleet, deploy(fleet, scope="selected", target=[key("c.example.internal")]))
    assert len(flashes) == 1 and flashes[0][0] == "error"
    assert flashes[0][1].startswith("허용 규칙에 맞지 않는 대상이 있어 배포를 시작하지 않았다: c.example.internal")
    assert deployments() == []


def test_stale_including_uncovered_target_is_refused(fleet):
    add_target(fleet, "x.example.org", stage=1)
    fp = version_fp()
    for name in ("a", "b", "c"):
        set_served(f"{name}.example.internal", fp)
    flashes = refused(fleet, deploy(fleet, scope="stale", stale_seen="1"))
    assert flashes == [("error", "인증서가 덮지 않는 대상이 있다: x.example.org. "
                                 "그 대상을 배포 제외하거나 고른 대상에서 뺄 것.")]
    assert deployments() == []
