"""실패한 대상만 다시 배포."""
import asyncio
import dataclasses
import json
import re
import sqlite3
import threading
import time
from datetime import datetime

import httpx
import pytest
from sqlalchemy import event, inspect, select, update
from sqlalchemy.exc import OperationalError

from app import db, deployer
from app.models import AuditLog, CertVersion, Deployment, DeploymentResult, Target
from conftest import Pki
from test_app import NGINX, add_target, upload, wait_finished


NOT_AFTER = datetime(2027, 3, 1, 12, 0, 0)  # 조회한 제공 인증서의 만료 시각 (흉내)


class Gate:
    """시뮬레이션 실행기가 hold 대상에서 멈춰 기다리게 한다. 실행된 대상도 기록한다."""

    def __init__(self, monkeypatch, hold: str):
        self.hold = hold
        self.reached = threading.Event()
        self.release = threading.Event()
        self.calls: list[tuple[str, str]] = []
        original = deployer._run_simulated

        def run(snap):
            self.calls.append((snap["name"], snap["host"]))
            if snap["name"] == self.hold:
                self.reached.set()
                assert self.release.wait(10)
            return original(snap)

        monkeypatch.setattr(deployer, "_run_simulated", run)

    def wait(self):
        assert self.reached.wait(10), "실행기가 멈춤 지점에 오지 않았다"


def wait_idle(timeout: float = 15.0) -> None:
    """진행 중인 배포가 모두 끝날 때까지 기다린다."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        with db.session_scope() as sess:
            busy = sess.scalar(
                select(Deployment.id).where(Deployment.status.in_(("running", "cancelling")))
            )
        if busy is None:
            return
        time.sleep(0.05)
    raise AssertionError("배포가 끝나지 않았다")


@pytest.fixture()
def gate(monkeypatch):
    """Gate 를 만든다. 시험이 중간에 실패해도 끝날 때 풀어 주고 배포 스레드가 끝나길 기다린다.

    그러지 않으면 남은 배포 스레드가 다음 시험의 DB(전역 db 엔진)에 기록할 수 있다.
    """
    made: list[Gate] = []
    releases: list[threading.Event] = []

    def make(hold: str) -> Gate:
        made.append(Gate(monkeypatch, hold))
        return made[-1]

    make.releases = releases  # 시험이 따로 만든 Event 도 끝날 때 풀어 준다
    yield make
    for g in made:
        g.release.set()
    for event in releases:
        event.set()
    wait_idle()


def set_fail(name: str, fail: bool) -> None:
    with db.session_scope() as sess:
        target = sess.scalar(select(Target).where(Target.name == name))
        params = target.params
        if fail:
            params["simulate_fail"] = True
        else:
            params.pop("simulate_fail", None)
        target.params_json = json.dumps(params)


def target_id(name: str) -> int:
    with db.session_scope() as sess:
        return sess.scalar(select(Target.id).where(Target.name == name))


def deployment_count() -> int:
    with db.session_scope() as sess:
        return len(sess.scalars(select(Deployment)).all())


def page(session, path: str) -> str:
    return session.client.get(path).text


@pytest.fixture()
def failed_run(make_session, pki):
    """배포 #1: canary 성공 → 1단계 web1 실패 / web2 성공 / web3 실패 (한 묶음) → 중단, core 건너뜀."""
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "canary.example.internal", stage=0)
    for name in ("web1", "web2", "web3"):
        add_target(admin, f"{name}.example.internal", stage=1)
    add_target(admin, "core.example.internal", stage=2)
    set_fail("web1.example.internal", True)
    set_fail("web3.example.internal", True)
    admin.post("/certs/1/deploy", token_from="/certs/1")
    status, message, results = wait_finished(1)
    assert status == "failed" and "1단계" in message
    assert dict(results) == {
        "canary.example.internal": "success",
        "web1.example.internal": "failed",
        "web2.example.internal": "success",
        "web3.example.internal": "failed",
        "core.example.internal": "skipped",
    }
    return admin


def test_page_offers_retry(failed_run):
    html = page(failed_run, "/deployments/1")
    assert "실패한 대상 2대 다시 배포" in html
    assert "건너뛴 대상 1대도 함께" in html
    assert 'action="/deployments/1/retry"' in html
    # 무엇이 빠지는지 미리 알린다. 지금은 빠질 대상이 없다.
    assert "이름이 바뀌었거나" in html
    assert "빠지는 대상" not in html


def test_retry_failed_only(failed_run):
    set_fail("web1.example.internal", False)
    set_fail("web3.example.internal", False)
    resp = failed_run.post("/deployments/1/retry", token_from="/deployments/1")
    assert resp.headers["location"] == "/deployments/2"
    status, message, results = wait_finished(2)
    assert status == "success" and message is None
    assert results == [("web1.example.internal", "success"), ("web3.example.internal", "success")]
    with db.session_scope() as sess:
        dep = sess.get(Deployment, 2)
        assert dep.retry_of == 1 and dep.version_id == 1
        entry = sess.scalar(select(AuditLog).where(AuditLog.action == "deploy.retry"))
        assert "원본 배포 #1" in entry.detail and "대상 2대" in entry.detail and "제외 0대" in entry.detail
    # 새 배포 화면에 원본 링크, 목록에 재시도 표시
    assert 'href="/deployments/1">배포 #1</a>' in page(failed_run, "/deployments/2")
    assert "(#1 재시도)" in page(failed_run, "/status")
    assert "(#1 재시도)" in page(failed_run, "/certs/1")
    # 성공한 재배포에는 다시 배포 버튼이 없다
    assert "다시 배포</button>" not in page(failed_run, "/deployments/2")


def test_retry_with_skipped(failed_run):
    set_fail("web1.example.internal", False)
    set_fail("web3.example.internal", False)
    failed_run.post("/deployments/1/retry", {"include_skipped": "on"}, token_from="/deployments/1")
    status, _, results = wait_finished(2)
    assert status == "success"
    # 결과 순서 = 단계, 이름 순
    assert [name for name, _ in results] == [
        "web1.example.internal", "web3.example.internal", "core.example.internal",
    ]


def test_retry_failing_again_can_be_retried(failed_run):
    resp = failed_run.post("/deployments/1/retry", token_from="/deployments/1")
    assert resp.headers["location"] == "/deployments/2"
    status, _, results = wait_finished(2)
    assert status == "failed"
    # 재배포 대상 중 가장 낮은 단계(1)가 시험 배포라 한 대씩: 첫 대상 실패에서 멈춘다
    assert results == [("web1.example.internal", "failed"), ("web3.example.internal", "skipped")]
    html = page(failed_run, "/deployments/2")
    assert "실패한 대상 1대 다시 배포" in html and "건너뛴 대상 1대도 함께" in html

    # 재배포의 재배포: 가장 최근 배포는 #2 이므로 #2 에서 이어 간다
    set_fail("web1.example.internal", False)
    set_fail("web3.example.internal", False)
    resp = failed_run.post("/deployments/2/retry", {"include_skipped": "on"},
                           token_from="/deployments/2")
    assert resp.headers["location"] == "/deployments/3"
    status, _, results = wait_finished(3)
    assert status == "success"
    assert results == [("web1.example.internal", "success"), ("web3.example.internal", "success")]
    with db.session_scope() as sess:
        assert sess.get(Deployment, 3).retry_of == 2


def test_only_latest_deployment(failed_run):
    failed_run.post("/deployments/1/retry", token_from="/deployments/1")
    wait_finished(2)
    assert "더 최근 배포(#2)" in page(failed_run, "/deployments/1")
    resp = failed_run.post("/deployments/1/retry", token_from="/deployments/1")
    assert resp.headers["location"] == "/deployments/1"
    assert "다시 배포 거부" in page(failed_run, "/deployments/1")
    assert deployment_count() == 2


def test_refused_after_new_version(failed_run):
    assert upload(failed_run, Pki()).headers["location"] == "/certs/2"
    html = page(failed_run, "/deployments/1")
    assert "새 인증서(버전 #2)" in html and "다시 배포</button>" not in html
    # 새 버전이 잘못 올라온 것일 수도 있다: 무조건 새 버전을 배포하라고 하지 않는다
    assert "새 인증서가 맞으면 그 버전(#2)을 배포할 것" in html
    assert "이 인증서(버전 #1)를 계속 내보내려면 그 버전 화면에서" in html
    failed_run.post("/deployments/1/retry", token_from="/deployments/1")
    assert "옛 인증서로 되돌리지 않도록" in page(failed_run, "/deployments/1")
    assert deployment_count() == 1


def test_double_submit_creates_one_deployment(failed_run, settings):
    master = failed_run.client.app.state.master_key
    deployer.start_retry(settings, master, 1, "admin")
    with pytest.raises(deployer.DeployError):
        deployer.start_retry(settings, master, 1, "admin")
    wait_finished(2)
    assert deployment_count() == 2


def test_running_deployment_cannot_be_retried(failed_run, settings):
    with db.session_scope() as sess:
        dep = sess.get(Deployment, 1)
        dep.status = "running"
        assert deployer.retry_status(sess, dep)["allowed"] is False
    with pytest.raises(deployer.DeployError, match="끝난 뒤"):
        deployer.start_retry(settings, failed_run.client.app.state.master_key, 1, "admin")
    assert "실패한 대상 2대 다시 배포" not in page(failed_run, "/deployments/1")


def test_excludes_deleted_disabled_and_reused_id(make_session, pki):
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "canary.example.internal", stage=0)
    for name in ("f1", "f2", "f3"):
        add_target(admin, f"{name}.example.internal", stage=1)
        set_fail(f"{name}.example.internal", True)
    admin.post("/certs/1/deploy", token_from="/certs/1")
    _, _, results = wait_finished(1)
    assert [s for _, s in results] == ["success", "failed", "failed", "failed"]

    # f1: 배포 제외 / f2: 삭제 후 같은 id 를 다른 서버가 차지 / f3: 고쳐짐
    with db.session_scope() as sess:
        sess.scalar(select(Target).where(Target.name == "f1.example.internal")).enabled = False
    f2_id = target_id("f2.example.internal")
    admin.post(f"/targets/{f2_id}/delete", {"name": "f2.example.internal"})
    with db.session_scope() as sess:
        sess.add(Target(id=f2_id, name="other.example.internal", host="10.9.9.9", type="nginx",
                        params_json=json.dumps({k: v for k, v in NGINX.items() if k.endswith("path")})))
    set_fail("f3.example.internal", False)

    # 누르기 전에 빠질 대상과 까닭을 보여 준다
    before = page(admin, "/deployments/1")
    assert "실패한 대상 1대 다시 배포" in before  # 실제로 보낼 수 (빠지는 2대 제외)
    assert "지금 다시 배포하면 빠지는 대상 2대" in before
    assert "f1.example.internal (실패, 배포 제외)" in before
    assert "f2.example.internal (실패, 삭제됐거나 이름이 바뀜)" in before

    resp = admin.post("/deployments/1/retry", token_from="/deployments/1")
    assert resp.headers["location"] == "/deployments/2"
    assert "대상 2대는" in page(admin, "/deployments/2")
    status, _, results = wait_finished(2)
    assert status == "success"
    assert results == [("f3.example.internal", "success")]
    with db.session_scope() as sess:
        entry = sess.scalar(select(AuditLog).where(AuditLog.action == "deploy.retry"))
        assert "대상 1대" in entry.detail and "제외 2대" in entry.detail
        assert "f1.example.internal (배포 제외)" in entry.detail
        assert "f2.example.internal (삭제됐거나 이름이 바뀜)" in entry.detail
    # 알림(flash)이 사라진 뒤에도 새 배포 화면에 뺀 대상이 남는다
    html = page(admin, "/deployments/2")
    assert "대상 2대는" not in html
    assert "뺀 대상" in html and "원본에서 다시 배포하지 않은 대상 2대" in html
    assert "<li>f1.example.internal (배포 제외)</li>" in html
    assert "<li>f2.example.internal (삭제됐거나 이름이 바뀜)</li>" in html
    # 원본 화면에서 다시 배포한 기록으로 갈 수 있다
    assert 'href="/deployments/2">배포 #2</a>' in page(admin, "/deployments/1")


def test_all_excluded_refused(failed_run):
    with db.session_scope() as sess:
        for name in ("web1.example.internal", "web3.example.internal"):
            sess.scalar(select(Target).where(Target.name == name)).enabled = False
    failed_run.post("/deployments/1/retry", token_from="/deployments/1")  # 폼을 거치지 않은 요청
    html = page(failed_run, "/deployments/1")
    assert "실패한 대상 2대가 모두" in html and "건너뛴 대상 1대를 보내려면" in html
    assert deployment_count() == 1


def test_skipped_only_deployment(make_session, pki):
    """중단된 배포처럼 실패 없이 건너뜀만 있는 경우."""
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "a.example.internal")
    add_target(admin, "b.example.internal")
    with db.session_scope() as sess:
        dep = Deployment(version_id=1, started_by="admin", status="cancelled")
        sess.add(dep)
        sess.flush()
        for t in sess.scalars(select(Target)).all():
            sess.add(DeploymentResult(deployment_id=dep.id, target_id=t.id, target_name=t.name,
                                      stage=t.stage, status="skipped"))
    html = page(admin, "/deployments/1")
    assert "건너뛴 대상 2대 다시 배포" in html and 'name="include_skipped" value="on"' in html
    # 건너뜀 포함을 고르지 않으면 거부
    admin.post("/deployments/1/retry", token_from="/deployments/1")
    assert "실패한 대상이 없다" in page(admin, "/deployments/1")
    resp = admin.post("/deployments/1/retry", {"include_skipped": "on"}, token_from="/deployments/1")
    assert resp.headers["location"] == "/deployments/2"
    status, _, results = wait_finished(2)
    assert status == "success" and len(results) == 2


def test_nothing_to_retry(make_session, pki):
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "a.example.internal")
    admin.post("/certs/1/deploy", token_from="/certs/1")
    assert wait_finished(1)[0] == "success"
    assert "다시 배포" not in page(admin, "/deployments/1")
    admin.post("/deployments/1/retry", token_from="/deployments/1")
    assert "다시 배포할 대상이 없다" in page(admin, "/deployments/1")
    assert deployment_count() == 1


def test_permissions(failed_run, make_session):
    viewer = make_session("viewer")
    assert "다시 배포</button>" not in page(viewer, "/deployments/1")
    assert viewer.post("/deployments/1/retry", token_from="/deployments/1").status_code == 403
    forged = failed_run.client.post("/deployments/1/retry", data={"csrf": "forged"},
                                    follow_redirects=False)
    assert forged.status_code == 403
    assert deployment_count() == 1
    operator = make_session("operator")
    resp = operator.post("/deployments/1/retry", token_from="/deployments/1")
    assert resp.headers["location"] == "/deployments/2"
    wait_finished(2)
    # 다시 배포한 사람으로 기록한다 (원본을 시작한 admin 이 아니라)
    with db.session_scope() as sess:
        assert sess.get(Deployment, 2).started_by == "operator"
        entry = sess.scalar(select(AuditLog).where(AuditLog.action == "deploy.retry"))
        assert entry.username == "operator"
    assert failed_run.post("/deployments/999/retry").status_code == 404


def test_old_database_gets_retry_column(tmp_path):
    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE deployment (id INTEGER PRIMARY KEY, version_id INTEGER, started_by VARCHAR(64),"
        " status VARCHAR(16), message TEXT, started_at DATETIME, finished_at DATETIME)"
    )
    conn.execute("INSERT INTO deployment (version_id, started_by, status) VALUES (1, 'old', 'success')")
    conn.commit()
    conn.close()

    url = f"sqlite:///{path.as_posix()}"
    db.init(url)
    db.init(url)  # 두 번 불러도 문제없다
    columns = {c["name"] for c in inspect(db._engine).get_columns("deployment")}
    assert {"retry_of", "retry_excluded"} <= columns
    with db.session_scope() as sess:
        old = sess.get(Deployment, 1)
        assert old.started_by == "old" and old.retry_of is None and old.retry_excluded is None


# ---------- 리뷰에서 나온 경우 ----------

def test_rollback_deployment_refusal_explains(make_session, pki):
    """새 버전(#2)이 이미 있는데 일부러 옛 버전(#1)을 내보낸 배포(되돌리기)."""
    admin = make_session()
    upload(admin, pki)
    assert upload(admin, Pki()).headers["location"] == "/certs/2"
    add_target(admin, "canary.example.internal", stage=0)
    add_target(admin, "web1.example.internal")
    set_fail("web1.example.internal", True)
    admin.post("/certs/1/deploy", token_from="/certs/1")
    assert wait_finished(1)[0] == "failed"

    html = page(admin, "/deployments/1")
    assert "최신 인증서(버전 #2)가 아닌 버전 #1 를 내보낸 배포다" in html
    assert "버전 #1 를 마저 내보내려면" in html
    # 거짓 설명(배포 뒤에 올라왔다)과 되돌리기를 무르는 안내를 하지 않는다
    assert "시작한 뒤 새 인증서" not in html and "새 버전을 배포할 것" not in html
    assert "다시 배포</button>" not in html
    admin.post("/deployments/1/retry", token_from="/deployments/1")
    assert "다시 배포 거부: 이 배포는 최신 인증서" in page(admin, "/deployments/1")
    assert deployment_count() == 1


def test_target_changed_during_run_is_not_deployed(make_session, pki, gate):
    """배포를 만든 뒤 대상이 바뀌면 실행 직전에 다시 맞춰 본다."""
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "a.example.internal", stage=0)
    add_target(admin, "b.example.internal", stage=1)
    add_target(admin, "c.example.internal", stage=2)
    add_target(admin, "z.example.internal", stage=3)  # 가장 큰 id
    held = gate("a.example.internal")
    admin.post("/certs/1/deploy", token_from="/certs/1")
    held.wait()

    # 시험 배포(a)가 도는 사이: b 는 배포 제외, z 는 삭제 후 같은 id 를 다른 서버가 받음
    with db.session_scope() as sess:
        sess.scalar(select(Target).where(Target.name == "b.example.internal")).enabled = False
    z_id = target_id("z.example.internal")
    admin.post(f"/targets/{z_id}/delete", {"name": "z.example.internal"})
    with db.session_scope() as sess:
        sess.add(Target(id=z_id, name="intruder.example.internal", host="10.66.66.66",
                        type="nginx", enabled=False,
                        params_json=json.dumps({k: v for k, v in NGINX.items() if k.endswith("path")})))
    held.release.set()

    status, message, results = wait_finished(1)
    assert results == [
        ("a.example.internal", "success"),
        ("b.example.internal", "skipped"),
        ("c.example.internal", "success"),
        ("z.example.internal", "skipped"),
    ]
    # 사람이 대상 목록을 고친 것이지 배포 실패가 아니다: 끝까지 가고, 건너뛴 대상을 알린다
    assert status == "success" and "배포 도중 대상 2대가" in message
    # 실행기는 a, c 에만 불렸다: 배포 제외(b)와 바뀐 대상(intruder)에는 가지 않았다
    assert [name for name, _ in held.calls] == ["a.example.internal", "c.example.internal"]
    with db.session_scope() as sess:
        logs = {r.target_name: r.log for r in sess.get(Deployment, 1).results}
    assert "'배포 제외'로 바뀌어 건너뛰었다" in logs["b.example.internal"]
    assert "삭제됐거나 이름이 바뀌었다" in logs["z.example.internal"]
    assert "intruder.example.internal" in logs["z.example.internal"]
    assert "배포 도중 대상 2대가" in page(admin, "/deployments/1")


def test_target_deleted_or_renamed_during_run_is_skipped(make_session, pki, gate):
    """배포 도중 삭제(같은 id 재사용 없음)하거나 이름을 바꾼 대상은 건너뛰고, 나머지는 이어 간다."""
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "a.example.internal", stage=0)
    add_target(admin, "gone.example.internal", stage=1)
    add_target(admin, "old.example.internal", stage=1)
    add_target(admin, "c.example.internal", stage=2)
    add_target(admin, "last.example.internal", stage=3)  # 가장 큰 id: 지운 id 가 다시 쓰이지 않게
    held = gate("a.example.internal")
    admin.post("/certs/1/deploy", token_from="/certs/1")
    held.wait()
    admin.post(f"/targets/{target_id('gone.example.internal')}/delete", {"name": "gone.example.internal"})
    old_id = target_id("old.example.internal")
    resp = admin.post(f"/targets/{old_id}/edit", {"name": "new.example.internal", "stage": "1",
                                                   "orig_name": "old.example.internal", **NGINX})
    assert resp.headers["location"] == "/targets"
    held.release.set()

    status, message, results = wait_finished(1)
    assert results == [
        ("a.example.internal", "success"),
        ("gone.example.internal", "skipped"),
        ("old.example.internal", "skipped"),
        ("c.example.internal", "success"),
        ("last.example.internal", "success"),
    ]
    assert status == "success" and "배포 도중 대상 2대가" in message
    assert [name for name, _ in held.calls] == [
        "a.example.internal", "c.example.internal", "last.example.internal",
    ]
    with db.session_scope() as sess:
        logs = {r.target_name: r.log for r in sess.get(Deployment, 1).results}
    assert "대상이 삭제돼 건너뛰었다" in logs["gone.example.internal"]
    assert "new.example.internal" in logs["old.example.internal"]
    # 다시 배포로는 보낼 수 없는 대상들이다 (id·이름이 맞지 않음): 이유를 보여 준다
    html = page(admin, "/deployments/1")
    assert "다시 배포할 수 있는 대상이 없다" in html and "다시 배포</button>" not in html


def test_retry_skips_target_disabled_during_run(failed_run, gate):
    set_fail("web1.example.internal", False)
    set_fail("web3.example.internal", False)
    held = gate("web1.example.internal")
    failed_run.post("/deployments/1/retry", {"include_skipped": "on"}, token_from="/deployments/1")
    held.wait()
    with db.session_scope() as sess:
        sess.scalar(select(Target).where(Target.name == "core.example.internal")).enabled = False
    held.release.set()
    status, _, results = wait_finished(2)
    # 사람이 뺀 대상은 실패가 아니다: 배포는 끝까지 간다
    assert status == "success"
    assert results == [
        ("web1.example.internal", "success"),
        ("web3.example.internal", "success"),
        ("core.example.internal", "skipped"),
    ]
    assert "core.example.internal" not in [name for name, _ in held.calls]


def test_result_not_written_to_replaced_target(make_session, pki, settings, monkeypatch):
    """플레이북이 도는 사이 대상이 삭제되고 다른 대상이 같은 id 를 받은 경우."""
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "a.example.internal", stage=0)
    a_id = target_id("a.example.internal")
    with db.session_scope() as sess:
        expected_fp = sess.get(CertVersion, 1).fp_sha256

    def fake_ansible(_settings, snap, *args):
        with db.session_scope() as sess:
            sess.delete(sess.get(Target, a_id))
        with db.session_scope() as sess:
            sess.add(Target(id=a_id, name="other.example.internal", host="10.9.9.9", type="nginx",
                            params_json=json.dumps({k: v for k, v in NGINX.items() if k.endswith("path")})))
        return True, f"fake playbook on {snap['name']}"

    monkeypatch.setattr(deployer, "_run_ansible", fake_ansible)
    monkeypatch.setattr(deployer, "fetch_served", lambda host, port, sni, timeout: (expected_fp, NOT_AFTER))
    ansible = dataclasses.replace(settings, executor="ansible")
    deployer.start_deployment(ansible, admin.client.app.state.master_key, 1, "admin")
    status, _, results = wait_finished(1)
    assert status == "success" and results == [("a.example.internal", "success")]
    with db.session_scope() as sess:
        other = sess.get(Target, a_id)
        assert other.name == "other.example.internal"
        assert other.last_served_fp is None and other.last_check_at is None
        # 결과 기록에 어느 대상·주소 기준인지 남긴다
        assert "배포하는 사이 대상이 삭제됐거나 이름·주소가 바뀌었다" in sess.get(Deployment, 1).results[0].log


@pytest.mark.parametrize("field, value", [
    ("host", "10.9.9.9"),
    ("port", 8443),
    ("name", "b.example.internal"),  # 주소는 그대로, 이름만 바뀜 (확인은 옛 이름으로 SNI 를 보냈다)
])
def test_result_not_written_when_address_changed(make_session, pki, settings, monkeypatch,
                                                 field, value):
    """플레이북이 도는 사이 대상 이름이나 주소를 고친 경우: 옛 값으로 확인한 결과를 기록하지 않는다."""
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "a.example.internal", stage=0)
    a_id = target_id("a.example.internal")
    with db.session_scope() as sess:
        expected_fp = sess.get(CertVersion, 1).fp_sha256

    def fake_ansible(_settings, snap, *args):
        with db.session_scope() as sess:
            setattr(sess.get(Target, a_id), field, value)
        return True, "fake playbook"

    monkeypatch.setattr(deployer, "_run_ansible", fake_ansible)
    monkeypatch.setattr(deployer, "fetch_served", lambda host, port, sni, timeout: (expected_fp, NOT_AFTER))
    ansible = dataclasses.replace(settings, executor="ansible")
    deployer.start_deployment(ansible, admin.client.app.state.master_key, 1, "admin")
    assert wait_finished(1)[0] == "success"
    with db.session_scope() as sess:
        target = sess.get(Target, a_id)
        assert getattr(target, field) == value
        assert target.last_served_fp is None and target.last_check_at is None
        assert "이름·주소가 바뀌었다" in sess.get(Deployment, 1).results[0].log


def test_deploy_records_served_cert_and_expiry(make_session, pki, settings, monkeypatch):
    """배포가 확인한 제공 인증서의 지문과 만료일을 함께 대상에 기록한다."""
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "a.example.internal", stage=0)
    a_id = target_id("a.example.internal")
    long_ago = datetime(2000, 1, 1)
    with db.session_scope() as sess:
        expected_fp = sess.get(CertVersion, 1).fp_sha256
        not_after = sess.get(CertVersion, 1).not_after
        target = sess.get(Target, a_id)
        target.last_served_fp, target.last_served_not_after = "OLD", long_ago
        target.last_check_at, target.last_check_error = long_ago, "옛 오류"
    served = iter([("OLD", long_ago), (expected_fp, not_after)])  # 배포 전, 배포 후
    monkeypatch.setattr(deployer, "_run_ansible", lambda *args: (True, "fake playbook"))
    monkeypatch.setattr(deployer, "fetch_served", lambda host, port, sni, timeout: next(served))
    ansible = dataclasses.replace(settings, executor="ansible")
    deployer.start_deployment(ansible, admin.client.app.state.master_key, 1, "admin")
    assert wait_finished(1)[0] == "success"
    with db.session_scope() as sess:
        target = sess.get(Target, a_id)
        assert target.last_served_fp == expected_fp and target.last_served_not_after == not_after
        assert target.last_check_at > long_ago and target.last_check_error is None
        res = sess.get(Deployment, 1).results[0]
        assert (res.fp_before, res.fp_after) == ("OLD", expected_fp)


def test_credential_secret_masked_in_result_log(make_session, pki, settings, monkeypatch):
    """접속 암호가 실행 출력에 찍혀도 배포·재배포 기록(모든 사용자가 봄)에는 가려서 남긴다."""
    secret = "Sudo{#Test-Only-Secret"  # 시험용 값. '{#' 는 Ansible 템플릿 오류로 인벤토리 줄이 찍히던 경우
    admin = make_session()
    upload(admin, pki)
    admin.post("/credentials/new", {"name": "c", "kind": "ssh", "username": "deploy", "secret": secret},
               token_from="/credentials")
    add_target(admin, "a.example.internal", stage=0, credential="c")
    seen = []

    def fake_ansible(_settings, snap, cred, *args):
        seen.append(cred)
        return False, f"[ERROR] Syntax error in template\nansible_become_password: {cred['secret']}\n"

    monkeypatch.setattr(deployer, "_run_ansible", fake_ansible)
    monkeypatch.setattr(deployer, "fetch_served", lambda host, port, sni, timeout: (None, None))
    ansible = dataclasses.replace(settings, executor="ansible")
    master_key = admin.client.app.state.master_key
    deployer.start_deployment(ansible, master_key, 1, "admin")
    assert wait_finished(1)[0] == "failed"
    deployer.start_retry(ansible, master_key, 1, "admin")
    assert wait_finished(2)[0] == "failed"
    assert [c["secret"] for c in seen] == [secret, secret]  # 실행기에는 진짜 암호가 간다
    viewer = make_session("viewer")
    for dep_id, rid in ((1, 1), (2, 2)):
        log = viewer.client.get(f"/deployments/{dep_id}/log/{rid}").text
        assert secret not in log and "ansible_become_password: ********" in log


def fake_fetch(answers):
    """제공 인증서 조회(네트워크 경계)를 대신한다. 부를 때마다 answers 의 다음 값을 돌려주거나 던진다."""
    answers = iter(answers)

    def fetch(host, port, sni, timeout):
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return answer

    return fetch


def test_deploy_runs_when_server_unreachable_before(make_session, pki, settings, monkeypatch):
    """배포 전 조회가 실패해도 (예: 옛 인증서가 만료돼 서비스가 멈춤) 배포는 진행하고,
    배포 뒤 확인한 값을 대상에 기록한다."""
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "a.example.internal", stage=0)
    with db.session_scope() as sess:
        expected_fp = sess.get(CertVersion, 1).fp_sha256
    ran = []

    def playbook(*args):
        ran.append(True)
        return True, "fake playbook"

    monkeypatch.setattr(deployer, "fetch_served",
                        fake_fetch([ConnectionRefusedError("down"), (expected_fp, NOT_AFTER)]))
    monkeypatch.setattr(deployer, "_run_ansible", playbook)
    ansible = dataclasses.replace(settings, executor="ansible")
    deployer.start_deployment(ansible, admin.client.app.state.master_key, 1, "admin")
    assert wait_finished(1)[0] == "success" and ran == [True]
    with db.session_scope() as sess:
        res = sess.get(Deployment, 1).results[0]
        assert (res.fp_before, res.fp_after) == (None, expected_fp)
        target = sess.get(Target, target_id("a.example.internal"))
        assert target.last_served_fp == expected_fp and target.last_served_not_after == NOT_AFTER


def test_failed_verification_keeps_target_state(make_session, pki, settings, monkeypatch):
    """배포 뒤 확인에 실패하면 결과는 실패이고, 대상의 점검 상태(오류·지문·만료일)는 그대로 둔다.
    지우면 다음 점검까지 접속 불가·불일치 알림이 꺼진다."""
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "a.example.internal", stage=0)
    a_id = target_id("a.example.internal")
    checked = datetime(2026, 1, 1)
    with db.session_scope() as sess:
        target = sess.get(Target, a_id)
        target.last_served_fp, target.last_served_not_after = "OLD", checked
        target.last_check_at, target.last_check_error = checked, "TimeoutError: timed out"
    monkeypatch.setattr(deployer, "fetch_served",
                        fake_fetch([("OLD", checked), ConnectionRefusedError("down")]))
    monkeypatch.setattr(deployer, "_run_ansible", lambda *args: (True, "fake playbook"))
    ansible = dataclasses.replace(settings, executor="ansible")
    deployer.start_deployment(ansible, admin.client.app.state.master_key, 1, "admin")
    status, _, results = wait_finished(1)
    assert status == "failed" and results == [("a.example.internal", "failed")]
    with db.session_scope() as sess:
        res = sess.get(Deployment, 1).results[0]
        assert (res.fp_before, res.fp_after) == ("OLD", None)
        assert "제공 인증서를 확인하지 못했다" in res.log
        target = sess.get(Target, a_id)
        assert (target.last_served_fp, target.last_served_not_after) == ("OLD", checked)
        assert (target.last_check_at, target.last_check_error) == (checked, "TimeoutError: timed out")


def test_cancel_and_late_cancel(make_session, pki, gate):
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "a.example.internal", stage=0)
    add_target(admin, "b.example.internal", stage=1)
    held = gate("a.example.internal")
    admin.post("/certs/1/deploy", token_from="/certs/1")
    held.wait()
    admin.post("/deployments/1/cancel", token_from="/deployments/1")
    with db.session_scope() as sess:
        assert sess.get(Deployment, 1).status == "cancelling"
    held.release.set()
    status, message, results = wait_finished(1)
    assert status == "cancelled" and message == "사용자가 중단했다."
    assert results == [("a.example.internal", "success"), ("b.example.internal", "skipped")]
    # 끝난 배포에 늦게 온 중단 요청은 상태를 되돌리지 않는다
    assert deployer.request_cancel(1, "admin") is False
    with db.session_scope() as sess:
        assert sess.get(Deployment, 1).status == "cancelled"
        cancels = sess.scalars(select(AuditLog).where(AuditLog.action == "deploy.cancel")).all()
        assert len(cancels) == 1
    # 중단된 배포도 이어서 보낼 수 있지만, 사람이 멈춘 배포라는 것을 알린다
    html = page(admin, "/deployments/1")
    assert "건너뛴 대상 1대 다시 배포" in html and "사람이 중단한 배포다" in html


@pytest.mark.parametrize("crash", [False, True], ids=["fails", "crashes"])
def test_cancel_kept_when_running_batch_fails(make_session, pki, gate, monkeypatch, crash):
    """중단을 요청한 사이 진행 중이던 묶음에서 실패(또는 오류)가 나도 사람이 멈춘 배포로 남긴다.

    그러지 않으면 '실패'로만 보여, 다음 운영자가 중단 사실을 모른 채 다시 배포로 이어 간다.
    """
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "canary.example.internal", stage=0)
    for name in ("w1", "w2", "w3"):
        add_target(admin, f"{name}.example.internal", stage=1)
    add_target(admin, "core.example.internal", stage=2)
    held = gate("w3.example.internal")
    if crash:
        gated_run = deployer._run_simulated

        def run(snap):
            if snap["name"] == "w2.example.internal":
                return True, None  # 결과를 적다가 TypeError
            return gated_run(snap)

        monkeypatch.setattr(deployer, "_run_simulated", run)
    else:
        set_fail("w2.example.internal", True)
    admin.post("/certs/1/deploy", token_from="/certs/1")
    held.wait()  # 1단계 묶음(w1, w2, w3)이 도는 중
    admin.post("/deployments/1/cancel", token_from="/deployments/1")
    held.release.set()
    status, message, results = wait_finished(1)
    assert status == "cancelled"
    assert message.startswith("사용자가 중단했다. 중단 요청 때 진행 중이던 묶음의 결과: ")
    assert ("배포 실행 중 오류: TypeError" if crash else "1단계에서 실패해 중단했다") in message
    assert dict(results) == {
        "canary.example.internal": "success",
        "w1.example.internal": "success",
        "w2.example.internal": "failed",
        "w3.example.internal": "success",
        "core.example.internal": "skipped",
    }
    with db.session_scope() as sess:
        finish = sess.scalar(select(AuditLog).where(AuditLog.action == "deploy.finish"))
        assert finish.detail == "배포 #1: cancelled"
    html = page(admin, "/deployments/1")
    assert "사람이 중단한 배포다" in html and "실패한 대상 1대 다시 배포" in html


def test_cancel_during_finish_is_not_lost(make_session, pki, monkeypatch):
    """배포가 끝을 기록하는 순간 온 중단 요청은 거절된다. 받아들인 뒤 '실패'로 덮여 사라지지 않는다."""
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "a.example.internal", stage=0)
    set_fail("a.example.internal", True)  # 배포는 '실패'로 끝난다
    engine = db._engine
    in_finish = threading.Event()
    answers = []
    original_finish = deployer._finish

    def finish(*args):
        in_finish.set()
        return original_finish(*args)

    def cancel_after_read(conn, cursor, statement, parameters, context, executemany):
        # _finish 가 배포 상태를 읽은 바로 뒤, 쓰기 전에 다른 요청이 중단을 요청한다
        if (answers or not in_finish.is_set() or threading.current_thread().name != "deploy-1"
                or not statement.startswith("SELECT deployment.")):
            return
        other = threading.Thread(target=lambda: answers.append(deployer.request_cancel(1, "admin")))
        other.start()
        other.join(1.0)  # 쓰기 잠금이 잡혀 있으면 기다리게 되고, 아니면 바로 끝난다
        if not answers:
            answers.append("waiting")
        cancel_after_read.thread = other

    monkeypatch.setattr(deployer, "_finish", finish)
    event.listen(engine, "after_cursor_execute", cancel_after_read)
    try:
        admin.post("/certs/1/deploy", token_from="/certs/1")
        status, message, _ = wait_finished(1)
        cancel_after_read.thread.join(10)
    finally:
        event.remove(engine, "after_cursor_execute", cancel_after_read)
    # 중단 요청은 배포가 끝날 때까지 기다렸다가, 이미 끝난 배포라 거절됐다
    assert answers == ["waiting", False]
    assert status == "failed" and message.startswith("0단계에서 실패해 중단했다")
    with db.session_scope() as sess:
        assert sess.scalar(select(AuditLog).where(AuditLog.action == "deploy.cancel")) is None


def test_restart_keeps_cancel_intent(make_session, pki):
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "a.example.internal")
    add_target(admin, "b.example.internal")

    def stuck(status):
        with db.session_scope() as sess:
            dep = Deployment(version_id=1, started_by="admin", status=status)
            sess.add(dep)
            sess.flush()
            for t, res_status in zip(sess.scalars(select(Target).order_by(Target.id)).all(),
                                     ("running", "pending")):
                sess.add(DeploymentResult(deployment_id=dep.id, target_id=t.id,
                                          target_name=t.name, stage=t.stage, status=res_status))
            return dep.id

    crashed = stuck("running")
    deployer.recover_interrupted()
    cancelled = stuck("cancelling")
    deployer.recover_interrupted()
    with db.session_scope() as sess:
        dep = sess.get(Deployment, crashed)
        # 강제 종료·전원 차단 따위로 멈춘 배포: '허브 종료로 멈춤'. 돌던 대상은 설치됐는지 모르므로 실패
        assert dep.status == "interrupted" and "허브 재시작으로 중단됨" in dep.message
        assert [r.status for r in dep.results] == ["failed", "skipped"]
        assert "허브가 배포 도중 멈춰 결과를 기록하지 못했다" in dep.results[0].log
        dep = sess.get(Deployment, cancelled)
        assert dep.status == "cancelled" and "중단을 요청한 뒤" in dep.message
        assert [r.status for r in dep.results] == ["failed", "skipped"]
    html = page(admin, f"/deployments/{cancelled}")
    assert "중단을 요청한 뒤 허브 재시작으로 멈췄다" in html and "사람이 중단한 배포다" in html


def submit_retry_form(session, dep_id: int, tick_skipped: bool, stage_approval: bool = False):
    """화면의 다시 배포 폼을 브라우저처럼 보낸다: 체크박스는 체크했을 때만 name=value 가 간다.

    '단계마다 승인 받기'는 기본으로 체크돼 있다 (CERTHUB_STAGE_APPROVAL). stage_approval 을 주지 않으면 체크를 푼 것으로
    보낸다: 여기 시험은 승인 대기 없이 끝까지 돌아야 한다 (승인 받기는 test_hold).
    """
    html = page(session, f"/deployments/{dep_id}")
    form = re.search(r'<form method="post" action="/deployments/%d/retry".*?</form>' % dep_id, html, re.S)
    assert form, "다시 배포 폼이 없다"
    data = {}
    for tag in re.findall(r"<input[^>]*>", form.group(0)):
        name = re.search(r'name="([^"]+)"', tag)
        if not name or name.group(1) == "csrf":
            continue
        value = re.search(r'value="([^"]*)"', tag)
        if 'type="checkbox"' in tag:
            if name.group(1) == "stage_approval":
                ticked = stage_approval
            else:
                ticked = (tick_skipped and name.group(1) == "include_skipped") or " checked" in tag
            if ticked:
                data[name.group(1)] = value.group(1) if value else "on"
        else:
            data[name.group(1)] = value.group(1) if value else ""
    return session.post(f"/deployments/{dep_id}/retry", data, token_from=f"/deployments/{dep_id}")


def test_form_default_is_failed_only(failed_run):
    """건너뛴 대상은 기본으로 빠진다. 체크하면 함께 간다."""
    html = page(failed_run, "/deployments/1")
    checkbox = re.search(r'<input type="checkbox" name="include_skipped"[^>]*>', html).group(0)
    assert "checked" not in checkbox
    assert 'type="hidden" name="include_skipped"' not in html
    set_fail("web1.example.internal", False)
    set_fail("web3.example.internal", False)
    resp = submit_retry_form(failed_run, 1, tick_skipped=False)
    assert resp.headers["location"] == "/deployments/2"
    assert [name for name, _ in wait_finished(2)[2]] == [
        "web1.example.internal", "web3.example.internal",
    ]


def test_form_ticked_includes_skipped(failed_run):
    set_fail("web1.example.internal", False)
    set_fail("web3.example.internal", False)
    resp = submit_retry_form(failed_run, 1, tick_skipped=True)
    assert resp.headers["location"] == "/deployments/2"
    status, _, results = wait_finished(2)
    assert status == "success"  # 건너뛴 2단계 대상까지 실제로 보냈다
    assert results == [
        ("web1.example.internal", "success"), ("web3.example.internal", "success"),
        ("core.example.internal", "success"),
    ]
    # 모두 보냈으니 '뺀 대상' 기록이 없어야 한다
    with db.session_scope() as sess:
        assert sess.get(Deployment, 2).retry_excluded is None
        entry = sess.scalar(select(AuditLog).where(AuditLog.action == "deploy.retry"))
        assert "제외 0대" in entry.detail and "함께 보내지 않은" not in entry.detail
    assert "뺀 대상" not in page(failed_run, "/deployments/2")


def test_same_name_new_id_is_excluded(failed_run):
    """삭제 후 같은 이름으로 다시 등록한 대상은 다른 서버일 수 있어 뺀다 (id·이름 모두 맞아야 한다)."""
    web1_id = target_id("web1.example.internal")
    failed_run.post(f"/targets/{web1_id}/delete", {"name": "web1.example.internal"})
    add_target(failed_run, "web1.example.internal", stage=1, host="10.7.7.7")
    assert target_id("web1.example.internal") != web1_id
    set_fail("web3.example.internal", False)
    assert "web1.example.internal (실패, 삭제됨)" in page(failed_run, "/deployments/1")
    resp = failed_run.post("/deployments/1/retry", token_from="/deployments/1")
    assert resp.headers["location"] == "/deployments/2"
    assert "대상 1대는" in page(failed_run, "/deployments/2")
    assert wait_finished(2)[2] == [("web3.example.internal", "success")]
    with db.session_scope() as sess:
        entry = sess.scalar(select(AuditLog).where(AuditLog.action == "deploy.retry"))
        assert "제외 1대: web1.example.internal (삭제됨)" in entry.detail


def test_retry_refused_while_other_deployment_runs(failed_run, settings):
    """가장 최근 배포가 끝났어도, 진행 중인 배포가 있으면 거부한다 (_ensure_idle)."""
    with db.session_scope() as sess:
        sess.get(Deployment, 1).status = "running"
        dep = Deployment(version_id=1, started_by="admin", status="failed")
        sess.add(dep)
        sess.flush()
        target = sess.scalar(select(Target).where(Target.name == "web1.example.internal"))
        sess.add(DeploymentResult(deployment_id=dep.id, target_id=target.id,
                                  target_name=target.name, stage=target.stage, status="failed"))
    with pytest.raises(deployer.DeployError, match="이미 진행 중인 배포가 있다 \\(#1\\)"):
        deployer.start_retry(settings, failed_run.client.app.state.master_key, 2, "admin")
    assert deployment_count() == 2


def test_retry_and_full_deploy_at_once(failed_run, settings, monkeypatch, gate):
    """재배포를 만드는 도중 들어온 전체 배포는 잠금에서 기다렸다가 '진행 중'으로 거부된다."""
    master = failed_run.client.app.state.master_key
    held = gate("web1.example.internal")
    in_audit, go_on = threading.Event(), threading.Event()
    gate.releases.append(go_on)
    original_audit = db.audit

    def slow_audit(sess, username, action, detail=""):
        if action == "deploy.retry":
            in_audit.set()
            assert go_on.wait(10)
        return original_audit(sess, username, action, detail)

    monkeypatch.setattr(db, "audit", slow_audit)
    outcome = {}

    def full_deploy():
        try:
            outcome["id"] = deployer.start_deployment(settings, master, 1, "admin")
        except deployer.DeployError as exc:
            outcome["error"] = str(exc)

    retry = threading.Thread(target=lambda: deployer.start_retry(settings, master, 1, "admin"))
    retry.start()
    assert in_audit.wait(10)
    other = threading.Thread(target=full_deploy)
    other.start()
    time.sleep(0.3)  # 잠금이 없으면 이 사이에 전체 배포가 진행 중 확인을 통과한다
    go_on.set()
    retry.join(10)
    other.join(10)
    assert "이미 진행 중인 배포가 있다 (#2)" in outcome.get("error", ""), outcome
    held.release.set()
    wait_finished(2)
    assert deployment_count() == 2


def test_failed_all_excluded_offers_skipped_only(failed_run):
    """실패한 대상이 모두 빠지면 '실패만' 버튼은 거부될 뿐이다: 건너뛴 대상 버튼을 낸다."""
    with db.session_scope() as sess:
        for name in ("web1.example.internal", "web3.example.internal"):
            sess.scalar(select(Target).where(Target.name == name)).enabled = False
    html = page(failed_run, "/deployments/1")
    assert "건너뛴 대상 1대 다시 배포" in html and "실패한 대상 2대 다시 배포" not in html
    assert 'name="include_skipped" value="on"' in html
    assert "web1.example.internal (실패, 배포 제외)" in html
    resp = submit_retry_form(failed_run, 1, tick_skipped=False)
    assert resp.headers["location"] == "/deployments/2"
    assert wait_finished(2)[2] == [("core.example.internal", "success")]


def test_nothing_runnable_shows_reason_instead_of_button(failed_run):
    with db.session_scope() as sess:
        for name in ("web1.example.internal", "web3.example.internal", "core.example.internal"):
            sess.scalar(select(Target).where(Target.name == name)).enabled = False
    html = page(failed_run, "/deployments/1")
    assert "다시 배포</button>" not in html
    assert "다시 배포 불가: 다시 배포할 수 있는 대상이 없다" in html
    assert "core.example.internal (건너뜀, 배포 제외)" in html
    failed_run.post("/deployments/1/retry", {"include_skipped": "on"}, token_from="/deployments/1")
    assert "다시 배포 거부: 다시 배포할 수 있는 대상이 없다" in page(failed_run, "/deployments/1")
    assert deployment_count() == 1


def test_left_out_skipped_targets_are_recorded(failed_run):
    """기본(실패만)으로 다시 배포하면 함께 보내지 않은 건너뛴 대상도 새 배포 기록에 남긴다."""
    set_fail("web1.example.internal", False)
    set_fail("web3.example.internal", False)
    resp = submit_retry_form(failed_run, 1, tick_skipped=False)
    assert resp.headers["location"] == "/deployments/2"
    assert wait_finished(2)[0] == "success"
    html = page(failed_run, "/deployments/2")
    assert "원본에서 다시 배포하지 않은 대상 1대" in html
    assert "<li>core.example.internal (건너뜀, 함께 보내지 않음)</li>" in html
    with db.session_scope() as sess:
        entry = sess.scalar(select(AuditLog).where(AuditLog.action == "deploy.retry"))
        assert "제외 0대" in entry.detail and "함께 보내지 않은 건너뜀 1대" in entry.detail


def test_cancel_racing_with_finish_does_not_reopen(make_session, pki):
    """중단 요청의 확인과 변경 사이에 배포가 끝나도, 끝난 배포를 '중단 중'으로 되돌리지 않는다."""
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "a.example.internal")
    with db.session_scope() as sess:
        dep = Deployment(version_id=1, started_by="admin", status="running")
        sess.add(dep)
        sess.flush()
        dep_id = dep.id
    engine = db._engine
    fired = []

    def finish_first(conn, cursor, statement, parameters, context, executemany):
        if fired or not statement.startswith("UPDATE deployment "):
            return
        fired.append(statement)
        # 배포 스레드가 바로 이 순간 배포를 끝냈다 (다른 연결에서 확정)
        with engine.begin() as other:
            other.execute(update(Deployment).where(Deployment.id == dep_id).values(status="success"))

    event.listen(engine, "before_cursor_execute", finish_first)
    try:
        assert deployer.request_cancel(dep_id, "admin") is False
    finally:
        event.remove(engine, "before_cursor_execute", finish_first)
    assert fired, "중단 요청이 배포 상태를 바꾸려 하지 않았다"
    with db.session_scope() as sess:
        assert sess.get(Deployment, dep_id).status == "success"
        assert sess.scalar(select(AuditLog).where(AuditLog.action == "deploy.cancel")) is None


def test_finish_survives_db_error(make_session, pki, gate, monkeypatch):
    """배포를 끝난 상태로 적다가 DB 오류가 나도 다시 시도한다. '진행 중'으로 남으면 모든 배포가 막힌다."""
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "a.example.internal")
    held = gate("a.example.internal")
    admin.post("/certs/1/deploy", token_from="/certs/1")
    held.wait()
    monkeypatch.setattr(deployer, "_FINISH_RETRY_FIRST", 0.01)
    original_audit = db.audit
    failures = []

    def flaky_audit(sess, username, action, detail=""):
        if action == "deploy.finish" and len(failures) < 2:
            failures.append(action)
            raise OperationalError("INSERT INTO audit_log", {}, sqlite3.OperationalError("database is locked"))
        return original_audit(sess, username, action, detail)

    monkeypatch.setattr(db, "audit", flaky_audit)
    held.release.set()
    status, _, results = wait_finished(1)
    assert status == "success" and results == [("a.example.internal", "success")]
    assert len(failures) == 2
    with db.session_scope() as sess:
        assert len(sess.scalars(select(AuditLog).where(AuditLog.action == "deploy.finish")).all()) == 1
    # 막히지 않았다: 다음 배포를 시작할 수 있다
    admin.post("/certs/1/deploy", token_from="/certs/1")
    assert wait_finished(2)[0] == "success"


def test_retry_does_not_block_other_requests(failed_run):
    """다시 배포가 잠금을 기다리는 동안에도 다른 화면은 응답한다 (이벤트 루프를 막지 않는다).

    잠금은 다른 화면이 답한 뒤에 푼다. 막는 구현이면 다른 화면은 잠금이 풀린 뒤에야 답하므로,
    답할 때 다시 배포 요청은 이미 끝나 있다 (시험이 멈추지 않도록 다른 스레드가 10초 뒤에 푼다).
    """
    app = failed_run.client.app
    token = failed_run.csrf("/deployments/1")
    deployer._start_lock.acquire()
    once = threading.Lock()

    def unlock():
        if once.acquire(blocking=False):
            deployer._start_lock.release()

    fallback = threading.Timer(10.0, unlock)
    fallback.start()

    async def scenario():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver",
                                     cookies=failed_run.client.cookies) as client:
            retry = asyncio.create_task(client.post("/deployments/1/retry", data={"csrf": token}))
            await asyncio.sleep(0.3)  # 다시 배포 요청이 잠금을 기다리기 시작한다
            other = await client.get("/login")
            pending = not retry.done()
            unlock()
            return pending, other.status_code, await retry

    try:
        pending, code, resp = asyncio.run(scenario())
    finally:
        fallback.cancel()
        unlock()
        fallback.join()
    assert code == 200 and pending
    assert resp.status_code == 303 and resp.headers["location"] == "/deployments/2"
    wait_finished(2)


def test_result_left_running_by_crash_counts_as_failed(make_session, pki, monkeypatch):
    """대상 결과를 적다가 예기치 못한 오류가 나면, 그 대상은 설치 여부를 모르므로 '실패'로 남긴다
    (건너뜀이 아니다: 다시 배포의 기본 대상이 되어야 한다)."""
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "a.example.internal")
    add_target(admin, "b.example.internal")
    monkeypatch.setattr(deployer, "_run_simulated", lambda snap: (True, None))  # 기록 중 TypeError
    admin.post("/certs/1/deploy", token_from="/certs/1")
    status, message, results = wait_finished(1)
    assert status == "failed" and message.startswith("배포 실행 중 오류: TypeError")
    assert results == [("a.example.internal", "failed"), ("b.example.internal", "skipped")]
    with db.session_scope() as sess:
        assert "결과를 기록하지 못했다" in sess.get(Deployment, 1).results[0].log
    assert "실패한 대상 1대 다시 배포" in page(admin, "/deployments/1")


def test_canary_skipped_next_stage_starts_one_by_one(make_session, pki, gate, monkeypatch):
    """시험 배포 대상이 배포 도중 빠져 한 대도 시험하지 못했으면, 다음 단계도 한 대가 성공할
    때까지 한 대씩 간다. 그러지 않으면 시험 없이 여러 대에 한꺼번에 나간다."""
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "canary.example.internal", stage=0)
    for name in ("w1", "w2", "w3"):
        add_target(admin, f"{name}.example.internal", stage=1)
    set_fail("w1.example.internal", True)
    # 첫 묶음 직전에 멈춰, 그 사이 시험 배포 대상을 배포 제외로 바꾼다
    paused, go_on = threading.Event(), threading.Event()
    gate.releases.append(go_on)
    original_check = deployer._is_cancelling

    def first_check(dep_id):
        if not paused.is_set():
            paused.set()
            assert go_on.wait(10)
        return original_check(dep_id)

    calls = []
    original_run = deployer._run_simulated

    def record(snap):
        calls.append(snap["name"])
        return original_run(snap)

    monkeypatch.setattr(deployer, "_is_cancelling", first_check)
    monkeypatch.setattr(deployer, "_run_simulated", record)
    admin.post("/certs/1/deploy", token_from="/certs/1")
    assert paused.wait(10)
    with db.session_scope() as sess:
        sess.scalar(select(Target).where(Target.name == "canary.example.internal")).enabled = False
    go_on.set()
    status, message, results = wait_finished(1)
    # w1 이 시험 배포 구실을 했다: 실패하자 w2, w3 에는 가지 않았다
    assert calls == ["w1.example.internal"]
    assert results == [
        ("canary.example.internal", "skipped"),
        ("w1.example.internal", "failed"),
        ("w2.example.internal", "skipped"),
        ("w3.example.internal", "skipped"),
    ]
    assert status == "failed" and "1단계에서 실패" in message and "배포 도중 대상 1대가" in message


def test_labels_count_only_targets_that_will_be_sent(failed_run):
    """버튼과 체크박스의 대수는 실제로 보낼 대상만 센다. 규칙으로 빠지는 건너뛴 대상만 있으면
    체크박스와 '나중에 전체 배포' 안내를 내지 않는다."""
    with db.session_scope() as sess:
        for name in ("web1.example.internal", "core.example.internal"):
            sess.scalar(select(Target).where(Target.name == name)).enabled = False
    html = page(failed_run, "/deployments/1")
    assert "실패한 대상 1대 다시 배포" in html
    assert 'name="include_skipped"' not in html and "건너뛴 대상을 빼고 진행하면" not in html
    assert "core.example.internal (건너뜀, 배포 제외)" in html


def test_rule_excluded_skipped_target_recorded_with_its_reason(failed_run):
    """규칙으로 빠지는 건너뛴 대상은 체크박스와 상관없이 그 까닭으로 기록하고 센다
    (미리보기, 알림, 감사 기록, '뺀 대상'이 같은 말을 한다)."""
    with db.session_scope() as sess:
        dep = sess.get(Deployment, 1)
        core = next(r for r in dep.results if r.target_name == "core.example.internal")
        # 원본에 건너뛴 대상을 하나 더 둔다: core 는 배포 제외, late 는 그대로 보낼 수 있음
        late = Target(name="late.example.internal", host="10.0.0.50", type="nginx", stage=2,
                      params_json=json.dumps({k: v for k, v in NGINX.items() if k.endswith("path")}))
        sess.add(late)
        sess.flush()
        sess.add(DeploymentResult(deployment_id=1, target_id=late.id, target_name=late.name,
                                  stage=2, status="skipped"))
        sess.get(Target, core.target_id).enabled = False
    set_fail("web1.example.internal", False)
    set_fail("web3.example.internal", False)
    preview = page(failed_run, "/deployments/1")
    assert "지금 다시 배포하면 빠지는 대상 1대" in preview
    assert "core.example.internal (건너뜀, 배포 제외)" in preview
    assert "건너뛴 대상 1대도 함께" in preview  # late 만 보낼 수 있다

    resp = submit_retry_form(failed_run, 1, tick_skipped=False)
    assert resp.headers["location"] == "/deployments/2"
    assert "대상 1대는" in page(failed_run, "/deployments/2")  # 알림도 core 를 센다
    assert [name for name, _ in wait_finished(2)[2]] == [
        "web1.example.internal", "web3.example.internal",
    ]
    with db.session_scope() as sess:
        assert sess.get(Deployment, 2).retry_excluded.splitlines() == [
            "core.example.internal (배포 제외)",
            "late.example.internal (건너뜀, 함께 보내지 않음)",
        ]
        entry = sess.scalar(select(AuditLog).where(AuditLog.action == "deploy.retry"))
        assert "제외 1대: core.example.internal (배포 제외)" in entry.detail
        assert "함께 보내지 않은 건너뜀 1대" in entry.detail


def test_one_by_one_until_first_success(make_session, pki, monkeypatch):
    """시험 배포 대상과 다음 단계 첫 대상이 모두 배포 도중 빠지면, 그다음 대상도 한 대만
    보내고, 성공한 뒤에야 묶음으로 간다."""
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "canary.example.internal", stage=0)
    for name in ("w1", "w2", "w3", "w4"):
        add_target(admin, f"{name}.example.internal", stage=1)
    paused, go_on = threading.Event(), threading.Event()
    original_check = deployer._is_cancelling

    def first_check(dep_id):
        if not paused.is_set():
            paused.set()
            assert go_on.wait(10)
        return original_check(dep_id)

    batches = []

    class RecordingPool(deployer.ThreadPoolExecutor):
        def __init__(self, max_workers=None, *args, **kwargs):
            batches.append(max_workers)
            super().__init__(max_workers, *args, **kwargs)

    monkeypatch.setattr(deployer, "_is_cancelling", first_check)
    monkeypatch.setattr(deployer, "ThreadPoolExecutor", RecordingPool)
    admin.post("/certs/1/deploy", token_from="/certs/1")
    try:
        assert paused.wait(10)
        with db.session_scope() as sess:
            for name in ("canary.example.internal", "w1.example.internal"):
                sess.scalar(select(Target).where(Target.name == name)).enabled = False
    finally:
        go_on.set()
    status, message, results = wait_finished(1)
    # canary(빠짐) → w1(빠짐) → w2 혼자(성공) → w3, w4 묶음
    assert batches == [1, 1, 1, 2]
    assert status == "success" and "배포 도중 대상 2대가" in message
    assert [s for _, s in results] == ["skipped", "skipped", "success", "success", "success"]


def test_crash_in_batch_keeps_skip_note(make_session, pki, gate, monkeypatch):
    """같은 묶음의 한 대가 예기치 못한 오류를 내도, 배포 도중 빠진 대상은 메모에 센다."""
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "canary.example.internal", stage=0)
    for name in ("a", "b", "x"):
        add_target(admin, f"{name}.example.internal", stage=1)
    held = gate("canary.example.internal")
    original_run = deployer._run_simulated

    def run(snap):
        if snap["name"] == "x.example.internal":
            return True, None  # 결과를 적다가 TypeError
        return original_run(snap)

    admin.post("/certs/1/deploy", token_from="/certs/1")
    held.wait()
    monkeypatch.setattr(deployer, "_run_simulated", run)
    with db.session_scope() as sess:
        sess.scalar(select(Target).where(Target.name == "a.example.internal")).enabled = False
    held.release.set()
    status, message, results = wait_finished(1)
    assert status == "failed" and message.startswith("배포 실행 중 오류: TypeError")
    assert "배포 도중 대상 1대가" in message
    assert dict(results) == {
        "canary.example.internal": "success",
        "a.example.internal": "skipped",
        "b.example.internal": "success",
        "x.example.internal": "failed",
    }


def record_runs(monkeypatch) -> tuple[list[str], list[int]]:
    """실행기에 간 대상 이름과 묶음 크기(ThreadPoolExecutor 의 max_workers)를 기록한다."""
    names: list[str] = []
    batches: list[int] = []
    original = deployer._run_simulated

    def run(snap):
        names.append(snap["name"])
        return original(snap)

    class RecordingPool(deployer.ThreadPoolExecutor):
        def __init__(self, max_workers=None, *args, **kwargs):
            batches.append(max_workers)
            super().__init__(max_workers, *args, **kwargs)

    monkeypatch.setattr(deployer, "_run_simulated", run)
    monkeypatch.setattr(deployer, "ThreadPoolExecutor", RecordingPool)
    return names, batches


def test_canary_stage_stays_one_by_one_after_success(make_session, pki, monkeypatch):
    """가장 낮은 단계는 첫 성공 뒤에도 끝까지 한 대씩: 실패하면 같은 단계의 남은 대상도 보내지 않는다."""
    admin = make_session()
    upload(admin, pki)
    for name in ("c1", "c2", "c3"):
        add_target(admin, f"{name}.example.internal", stage=0)
    add_target(admin, "w1.example.internal", stage=1)
    set_fail("c2.example.internal", True)
    names, batches = record_runs(monkeypatch)
    admin.post("/certs/1/deploy", token_from="/certs/1")
    status, message, results = wait_finished(1)
    assert status == "failed" and message.startswith("0단계에서 실패해 중단했다")
    assert results == [
        ("c1.example.internal", "success"),
        ("c2.example.internal", "failed"),
        ("c3.example.internal", "skipped"),
        ("w1.example.internal", "skipped"),
    ]
    assert names == ["c1.example.internal", "c2.example.internal"]
    assert batches == [1, 1]


def test_canary_stage_one_by_one_then_batches(make_session, pki, monkeypatch):
    """모두 성공해도 가장 낮은 단계는 한 대씩, 다음 단계부터 묶음(batch_size=3)으로 간다."""
    admin = make_session()
    upload(admin, pki)
    for name in ("c1", "c2", "c3"):
        add_target(admin, f"{name}.example.internal", stage=0)
    for name in ("w1", "w2", "w3", "w4"):
        add_target(admin, f"{name}.example.internal", stage=1)
    _, batches = record_runs(monkeypatch)
    admin.post("/certs/1/deploy", token_from="/certs/1")
    assert wait_finished(1)[0] == "success"
    assert batches == [1, 1, 1, 3, 1]


def test_retry_lowest_stage_stays_one_by_one_after_success(make_session, pki, monkeypatch):
    """재배포에서도 대상 중 가장 낮은 단계(여기서는 1단계)가 시험 배포: 첫 성공 뒤에도 한 대씩."""
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "canary.example.internal", stage=0)
    for name in ("r1", "r2", "r3"):
        add_target(admin, f"{name}.example.internal", stage=1)
        set_fail(f"{name}.example.internal", True)
    admin.post("/certs/1/deploy", token_from="/certs/1")
    status, _, results = wait_finished(1)
    # canary 성공 뒤 1단계는 한 묶음: 셋 다 실패
    assert status == "failed" and [s for _, s in results] == ["success", "failed", "failed", "failed"]

    set_fail("r1.example.internal", False)
    set_fail("r3.example.internal", False)
    names, batches = record_runs(monkeypatch)
    resp = admin.post("/deployments/1/retry", token_from="/deployments/1")
    assert resp.headers["location"] == "/deployments/2"
    status, message, results = wait_finished(2)
    assert status == "failed" and message.startswith("1단계에서 실패해 중단했다")
    assert results == [
        ("r1.example.internal", "success"),
        ("r2.example.internal", "failed"),
        ("r3.example.internal", "skipped"),
    ]
    assert names == ["r1.example.internal", "r2.example.internal"]
    assert batches == [1, 1]
