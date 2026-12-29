"""허브 정상 종료 (SIGTERM): 새 배포·새 묶음·새 플레이북을 막고, 이미 시작한 대상을 마친 뒤 멈춘다."""
import collections
import dataclasses
import http.client
import inspect
import logging
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

import pytest
import uvicorn
from fastapi.testclient import TestClient
from sqlalchemy import event, select

import app.main as main_module
from app import db, deployer, lifecycle, monitor, serve
from app.config import load_settings
from app.main import create_app
from app.models import AuditLog, CertVersion, Deployment, DeploymentResult, Target
from test_app import add_target, upload, wait_finished
from test_retry import NOT_AFTER, Gate, page, record_runs, set_fail, wait_idle
from test_units import _KILL, _NGINX_SNAP, _STOP, _FakePlaybook, _FakeProcs, _fake_playbook_command, _running


# ---------- 도우미 ----------

class Background:
    """함수를 다른 스레드에서 돌리고, 결과(또는 예외)를 나중에 받는다."""

    def __init__(self, fn, *args):
        self.result = self.error = None
        self.thread = threading.Thread(target=self._run, args=(fn, *args), daemon=True)
        self.thread.start()

    def _run(self, fn, *args):
        try:
            self.result = fn(*args)
        except BaseException as exc:  # 시험 스레드로 넘긴다
            self.error = exc

    def running(self) -> bool:
        return self.thread.is_alive()

    def join(self, timeout: float = 20.0):
        self.thread.join(timeout)
        assert not self.thread.is_alive(), "끝나지 않았다"
        if self.error is not None:
            raise self.error
        return self.result


def wait_until(check, timeout: float = 10.0, what: str = "조건"):
    deadline = time.monotonic() + timeout
    while not check():
        assert time.monotonic() < deadline, f"{what}이(가) 되지 않았다"
        time.sleep(0.02)


def join_runs(timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    for _, thread in deployer._live_runs():
        if thread.ident is not None:
            thread.join(max(0.0, deadline - time.monotonic()))


@pytest.fixture()
def gates(monkeypatch):
    """Gate 를 만든다. 시험이 끝나면 모두 풀고 배포 스레드가 끝나길 기다린다 (다음 시험의 DB 에 쓰지 않게)."""
    made: list[Gate] = []

    def make(hold: str) -> Gate:
        made.append(Gate(monkeypatch, hold))
        return made[-1]

    yield make
    for g in made:
        g.release.set()
    join_runs()
    wait_idle()


def audits(action: str) -> list[str]:
    with db.session_scope() as sess:
        return [a.detail for a in sess.scalars(select(AuditLog).where(AuditLog.action == action)).all()]


def deployment_count() -> int:
    with db.session_scope() as sess:
        return len(sess.scalars(select(Deployment)).all())


def staged(make_session, pki, *stage1, stage2=("core.example.internal",)):
    """canary(0단계), stage1(1단계), stage2(2단계) 대상과 인증서 버전 #1."""
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "canary.example.internal", stage=0)
    for name in stage1:
        add_target(admin, name, stage=1)
    for name in stage2:
        add_target(admin, name, stage=2)
    return admin


def start_held(admin, gates, hold="canary.example.internal") -> Gate:
    """배포 #1 을 시작하고 hold 대상에서 멈춰 세운다."""
    held = gates(hold)
    assert admin.post("/certs/1/deploy", token_from="/certs/1").headers["location"] == "/deployments/1"
    held.wait()
    return held


def begin_shutdown(fn, *args) -> Background:
    bg = Background(fn, *args)
    wait_until(deployer.shutting_down, what="종료 시작")
    return bg


# ---------- 기다릴 배포가 없을 때 ----------

def test_shutdown_idle_returns_immediately(make_session, settings):
    admin = make_session()
    began = time.monotonic()
    assert deployer.shutdown(45) == "idle"
    assert time.monotonic() - began < 2
    assert deployer.shutting_down() and deployer.active_deployments() == []
    with pytest.raises(deployer.DeployError) as exc:
        deployer.start_deployment(settings, admin.client.app.state.master_key, 1, "admin")
    assert str(exc.value) == deployer.SHUTTING_DOWN_MESSAGE
    assert deployer.shutdown(45) == "idle"  # 두 번째는 첫 결과 그대로
    assert deployment_count() == 0 and audits("hub.shutdown") == []


def test_lifecycle_shutdown_hub_is_idempotent_and_stops_monitor(settings):
    app = create_app(dataclasses.replace(settings, scan_interval_min=1440, scan_initial_delay=60))
    assert isinstance(app.state.monitor_stop, threading.Event)
    assert lifecycle.shutdown_hub(app) == "idle"
    assert app.state.monitor_stop.is_set()
    began = time.monotonic()
    assert lifecycle.shutdown_hub(app) == "idle"
    assert time.monotonic() - began < 1


# ---------- 돌던 묶음을 마치고 멈춘다 ----------

def test_shutdown_waits_for_running_batch(make_session, pki, settings, gates):
    admin = staged(make_session, pki, "w1.example.internal", "w2.example.internal")
    held = start_held(admin, gates)
    app = admin.client.app
    master = app.state.master_key
    bg = begin_shutdown(lifecycle.shutdown_hub, app)
    time.sleep(0.3)
    assert bg.running(), "돌던 시험 배포 대상을 기다리지 않았다"
    assert deployer.active_deployments() == [1]

    # 기다리는 동안: 새 배포·다시 배포·점검을 받지 않는다
    for start in (
        lambda: deployer.start_deployment(settings, master, 1, "admin"),
        lambda: deployer.start_retry(settings, master, 1, "admin", include_skipped=True),
    ):
        with pytest.raises(deployer.DeployError) as exc:
            start()
        assert str(exc.value) == deployer.SHUTTING_DOWN_MESSAGE
    resp = admin.post("/certs/1/deploy", token_from="/certs/1")
    assert resp.headers["location"] == "/certs/1"
    assert deployer.SHUTTING_DOWN_MESSAGE in page(admin, "/certs/1")
    assert deployment_count() == 1
    assert admin.post("/scan", token_from="/").headers["location"] == "/status"
    assert "허브가 종료 중이라 점검을 시작하지 않았다" in page(admin, "/status")
    assert monitor.run_cycle(settings) == "허브 종료 중이라 점검하지 않았다."

    held.release.set()
    assert bg.join() == "drained"
    status, message, results = wait_finished(1)
    assert status == "interrupted"
    assert message.startswith("허브 종료(정지·재시작·서버 재부팅)로 1단계에서 멈췄다.")
    assert "이미 플레이북을 시작한 대상은 끝까지 마쳤고" in message
    assert dict(results) == {
        "canary.example.internal": "success",
        "w1.example.internal": "skipped",
        "w2.example.internal": "skipped",
        "core.example.internal": "skipped",
    }
    assert [name for name, _ in held.calls] == ["canary.example.internal"]  # 다음 단계는 시작하지 않았다
    assert audits("hub.shutdown") == ["배포 #1: 돌던 묶음을 최대 45초 기다린다"]
    assert audits("deploy.finish") == ["배포 #1: interrupted"]
    assert audits("hub.shutdown.forced") == []
    assert deployer.active_deployments() == []


def test_pages_while_draining(make_session, pki, gates):
    admin = staged(make_session, pki, "w1.example.internal")
    anon = make_session(role=None)
    viewer = make_session("viewer")
    held = start_held(admin, gates)
    bg = begin_shutdown(deployer.shutdown, 45)
    for session, path in ((admin, "/status"), (anon, "/login"), (viewer, "/alerts")):
        html = page(session, path)
        assert 'id="shutdown-banner"' in html and "허브가 종료 중이다." in html, path
        assert "새 배포·다시 배포·점검은 받지 않는다" in html
    home = page(admin, "/status")
    assert "배포 #1 은(는) 이미 시작한 대상만 마치고 멈춘다" in home and "최대 약 " in home
    assert "지금 전체 점검" not in home
    version = page(admin, "/certs/1")
    assert 'action="/certs/1/deploy"' not in version and "허브가 종료 중이라 새 배포를 받지 않는다" in version
    running = page(admin, "/deployments/1")
    assert "허브 종료 요청: 이미 시작한 대상이 끝나면 멈춘다" in running
    assert 'action="/deployments/1/cancel"' in running  # 사람의 중단은 그대로 받는다
    held.release.set()
    assert bg.join() == "drained"
    wait_finished(1)
    after = page(admin, "/deployments/1")
    assert "허브 종료로 멈춤" in after
    assert "다시 배포 불가: 허브가 종료 중이다. 허브가 다시 켜진 뒤 다시 배포할 것." in after
    assert "다시 배포</button>" not in after
    assert "배포 #1 은(는)" not in page(admin, "/status")  # 기다릴 배포가 없으면 배포 번호를 적지 않는다


def test_interrupted_deployment_offers_skipped_retry(make_session, pki, gates, monkeypatch):
    admin = staged(make_session, pki, "w1.example.internal", "w2.example.internal", "w3.example.internal",
                   stage2=("c1.example.internal", "c2.example.internal"))
    held = start_held(admin, gates)
    bg = begin_shutdown(deployer.shutdown, 45)
    held.release.set()
    assert bg.join() == "drained"
    assert wait_finished(1)[0] == "interrupted"
    deployer.reset_lifecycle()  # 허브가 다시 켜졌다

    with db.session_scope() as sess:
        assert deployer.retry_status(sess, sess.get(Deployment, 1))["allowed"] is True
    html = page(admin, "/deployments/1")
    assert "허브 종료로 멈춤" in html and "허브 종료로 멈춘 배포다. 이미 시작한 대상은 끝까지 마쳤다." in html
    assert "건너뛴 대상 5대 다시 배포" in html
    names, batches = record_runs(monkeypatch)
    resp = admin.post("/deployments/1/retry", {"include_skipped": "on"}, token_from="/deployments/1")
    assert resp.headers["location"] == "/deployments/2"
    status, _, results = wait_finished(2)
    assert status == "success" and [s for _, s in results] == ["success"] * 5
    # 다시 배포의 가장 낮은 단계(1단계)가 시험 배포라 한 대씩, 그다음 단계는 묶음으로
    assert batches == [1, 1, 1, 2]


def test_cancel_during_drain_wins(make_session, pki, gates):
    admin = staged(make_session, pki, "w1.example.internal")
    held = start_held(admin, gates)
    bg = begin_shutdown(deployer.shutdown, 45)
    assert deployer.request_cancel(1, "admin")
    held.release.set()
    assert bg.join() == "drained"
    status, message, results = wait_finished(1)
    assert status == "cancelled" and message == "사용자가 중단했다."
    assert dict(results)["canary.example.internal"] == "success"


def test_failure_in_draining_batch_stays_failed(make_session, pki, gates):
    admin = staged(make_session, pki, "w1.example.internal", "w2.example.internal", "w3.example.internal")
    set_fail("w2.example.internal", True)
    held = start_held(admin, gates, hold="w3.example.internal")  # 1단계 묶음(w1, w2, w3)이 도는 중
    # 셋 모두 실행을 시작한 뒤에 종료한다 (시작하기 전이면 건너뛴다: test_draining_batch_does_not_start_new_playbooks)
    batch = {"w1.example.internal", "w2.example.internal", "w3.example.internal"}
    wait_until(lambda: batch <= {name for name, _ in held.calls}, what="묶음 실행 시작")
    bg = begin_shutdown(deployer.shutdown, 45)
    held.release.set()
    assert bg.join() == "drained"
    status, message, results = wait_finished(1)
    assert status == "failed" and message.startswith("1단계에서 실패해 중단했다")
    assert dict(results) == {
        "canary.example.internal": "success",
        "w1.example.internal": "success",
        "w2.example.internal": "failed",
        "w3.example.internal": "success",
        "core.example.internal": "skipped",
    }


def test_last_batch_during_drain_is_success(make_session, pki, gates):
    admin = staged(make_session, pki, "w1.example.internal", stage2=())
    held = start_held(admin, gates, hold="w1.example.internal")
    bg = begin_shutdown(deployer.shutdown, 45)
    held.release.set()
    assert bg.join() == "drained"
    status, message, results = wait_finished(1)
    assert status == "success" and message is None
    assert [s for _, s in results] == ["success", "success"]


# ---------- 기다릴 시간이 지나면 강제로 끝낸다 ----------

def test_shutdown_cap_records_forced_status(make_session, pki, gates, monkeypatch):
    admin = staged(make_session, pki, "w1.example.internal", stage2=())
    monkeypatch.setattr(deployer, "_FORCE_RECORD_WAIT", 0.3)
    held = start_held(admin, gates)
    began = time.monotonic()
    assert deployer.shutdown(0.3) == "forced"
    assert time.monotonic() - began < 8
    with db.session_scope() as sess:
        dep = sess.get(Deployment, 1)
        assert dep.status == "failed"
        assert dep.message.startswith("허브 종료: 0.3초 안에 돌던 묶음이 끝나지 않아 플레이북을 강제로 끝냈다.")
        canary, w1 = dep.results
        assert canary.status == "failed" and "허브 종료로 플레이북을 강제로 끝냈고 결과를 기록하지 못했다" in canary.log
        assert w1.status == "skipped"
        message = dep.message
    assert audits("hub.shutdown.forced") == ["플레이북 0개를 강제로 끝냈다"]
    assert audits("deploy.finish") == ["배포 #1: failed"]

    # 늦게 끝난 배포 스레드는 이미 적힌 배포 기록을 바꾸지 않는다
    held.release.set()
    join_runs()
    with db.session_scope() as sess:
        dep = sess.get(Deployment, 1)
        assert (dep.status, dep.message) == ("failed", message)
    assert audits("deploy.finish") == ["배포 #1: failed"]
    assert deployer.active_deployments() == []


def test_forced_stop_with_pending_cancel_is_cancelled(make_session, pki, gates, monkeypatch):
    admin = staged(make_session, pki, "w1.example.internal")
    monkeypatch.setattr(deployer, "_FORCE_RECORD_WAIT", 0.3)
    start_held(admin, gates)
    assert deployer.request_cancel(1, "admin")
    assert deployer.shutdown(0) == "forced"
    with db.session_scope() as sess:
        dep = sess.get(Deployment, 1)
        assert dep.status == "cancelled"
        assert dep.message.startswith("사용자가 중단했다. 중단 요청 때 진행 중이던 묶음의 결과: 허브 종료: 0초 안에")


def test_force_stop_kills_registered_playbook(settings, tmp_path, monkeypatch):
    """돌고 있는 플레이북을 시간 초과 때와 같은 순서(멈춤 → 묶음째 SIGKILL)로 끝내고, 받은 출력에 점검할 파일을 붙인다."""

    class HeldPlaybook(_FakePlaybook):
        def communicate(self, timeout=None):
            self.calls.append(("communicate", timeout))
            wait_until(lambda: ("killpg", self.pid, _KILL) in procs.sent, what="플레이북 종료")
            self.returncode = -9
            return "PLAY [인증서 배포] ***\n".encode(), b""

    db.init(settings.db_url)  # 종료 감사 기록을 이 시험의 DB 에 쓴다
    fake = HeldPlaybook([])
    procs = _FakeProcs({fake.pid: [b"S", 1, fake.pid]})
    procs.install(monkeypatch, fake)
    run = Background(
        deployer._run_ansible, settings, _NGINX_SNAP, None,
        tmp_path / "fullchain.pem", tmp_path / "key.pem", tmp_path,
    )
    wait_until(lambda: fake in deployer._procs, what="플레이북 등록")
    deployer._shutdown.set()
    deployer._force_stop()
    ok, log = run.join()
    assert not ok
    note, output = log.split("\n", 1)
    assert note.startswith("[허브] 허브 종료로 플레이북을 강제로 끝냈다 (복구 단계 없음).")
    assert "인증서 /a 와 개인키 /b 가 서로 맞는지" in note and ".prev" in note
    assert output == "PLAY [인증서 배포] ***\n"
    assert procs.sent == [("kill", fake.pid, _STOP), ("killpg", fake.pid, _KILL)]
    assert fake.calls[1:] == [("communicate", settings.run_timeout), ("exit",)]  # communicate 는 한 번
    assert fake not in deployer._procs and not list(tmp_path.glob("inventory-*"))


def test_run_ansible_does_not_start_once_draining(settings, tmp_path, monkeypatch):
    """종료가 시작되면 (강제로 끝내기 전이라도) 새 플레이북을 띄우지 않는다."""
    called = []
    monkeypatch.setattr(deployer.subprocess, "Popen", lambda *a, **k: called.append(a))
    deployer._shutdown.set()
    result = deployer._run_ansible(
        settings, _NGINX_SNAP, None, tmp_path / "fullchain.pem", tmp_path / "key.pem", tmp_path,
    )
    assert result == (False, deployer._NOT_STARTED_NOTE)
    assert called == [] and not list(tmp_path.glob("inventory-*"))


def test_draining_batch_does_not_start_new_playbooks(make_session, pki, settings, monkeypatch):
    """묶음이 도는 사이 종료가 시작되면, 이미 띄운 플레이북은 끝까지 돌고 아직 띄우지 않은 대상은 건너뛴다.

    그 묶음이 마지막이어도 '성공'이 아니라 '허브 종료로 멈춤'이다 (건너뛴 대상이 있다).
    """
    admin = staged(make_session, pki, "w1.example.internal", "w2.example.internal", stage2=())
    with db.session_scope() as sess:
        fp = sess.get(CertVersion, 1).fp_sha256
    w1_running = threading.Event()

    class SlowPlaybook(_FakePlaybook):
        def communicate(self, timeout=None):
            w1_running.set()
            assert deployer._shutdown.wait(10)
            return super().communicate(timeout)

    started = []

    def popen(cmd, **kwargs):
        name = Path(cmd[cmd.index("-i") + 1]).name[len("inventory-"):-len(".yml")]
        started.append(name)
        fake = (SlowPlaybook if name.startswith("w1.") else _FakePlaybook)([(0, b"PLAY RECAP ok\n", b"")])
        return fake.popen(cmd, **kwargs)

    fetched = collections.Counter()

    def fetch(settings, snap):
        fetched[snap["name"]] += 1
        if fetched[snap["name"]] > 1:
            return fp, NOT_AFTER  # 배포 뒤 확인: 새 인증서
        if snap["name"] == "w2.example.internal":
            assert w1_running.wait(10)
            deployer._shutdown.set()  # w1 의 플레이북이 도는 사이 종료가 시작됐다
        return None, None

    monkeypatch.setattr(deployer.subprocess, "Popen", popen)
    monkeypatch.setattr(deployer, "_try_fetch", fetch)
    ansible = dataclasses.replace(settings, executor="ansible")
    deployer.start_deployment(ansible, admin.client.app.state.master_key, 1, "admin")
    status, message, results = wait_finished(1)
    join_runs()
    assert started == ["canary.example.internal", "w1.example.internal"]
    assert status == "interrupted" and message.startswith("허브 종료(정지·재시작·서버 재부팅)로 1단계에서 멈췄다.")
    assert dict(results) == {
        "canary.example.internal": "success",
        "w1.example.internal": "success",
        "w2.example.internal": "skipped",
    }
    with db.session_scope() as sess:
        w2 = sess.get(Deployment, 1).results[2]
        assert w2.log == deployer._NOT_STARTED_NOTE
    assert "배포 도중 대상" not in message  # 대상 목록이 바뀌어 건너뛴 것으로 세지 않는다


def test_deploy_one_after_shutdown_does_not_touch_target(make_session, pki, settings, monkeypatch):
    admin = staged(make_session, pki, stage2=())
    with db.session_scope() as sess:
        target = sess.scalar(select(Target))
        dep = Deployment(version_id=1, started_by="admin", status="running")
        sess.add(dep)
        sess.flush()
        res = DeploymentResult(deployment_id=dep.id, target_id=target.id, target_name=target.name, stage=0)
        sess.add(res)
        sess.flush()
        rid, tid = res.id, target.id
    monkeypatch.setattr(deployer, "_run_simulated", lambda snap: pytest.fail("대상에 접속했다"))
    deployer._shutdown.set()
    assert deployer._deploy_one(settings, b"", rid, tid, "x", Path("x"), Path("x"), Path("x")) == "unstarted"
    with db.session_scope() as sess:
        res = sess.get(DeploymentResult, rid)
        assert res.status == "skipped" and res.log == deployer._NOT_STARTED_NOTE


@pytest.mark.skipif(os.name != "posix", reason="플레이북 프로세스 트리 종료는 리눅스(운영 Docker)에서만 쓴다")
def test_real_playbook_killed_on_shutdown(make_session, pki, settings, tmp_path, monkeypatch):
    """실제 프로세스: 기다릴 시간이 지나면 플레이북과 그 워커를 모두 끝내고, 받은 출력과 점검 안내를 남긴다."""
    admin = staged(make_session, pki, stage2=())
    work = tmp_path / "play"
    work.mkdir()
    _fake_playbook_command(tmp_path, monkeypatch, f"""
import os, subprocess, time
os.chdir({str(work)!r})
def note(name, text=""):
    with open(name, "w") as file:
        file.write(str(text))
if os.fork() == 0:
    os.setsid()
    devnull = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(devnull, fd)
    note("worker", os.getpid())
    note("child", subprocess.Popen(["sleep", "60"]).pid)
    note("worker-ready")
    time.sleep(60)
    os._exit(0)
print("PLAY [인증서 배포] ***", flush=True)
note("playbook", os.getpid())
while not os.path.exists("worker-ready"):
    time.sleep(0.01)
note("ready")
time.sleep(60)
""")
    monkeypatch.setattr(deployer, "_try_fetch", lambda settings, snap: (None, None))
    ansible = dataclasses.replace(settings, executor="ansible")
    deployer.start_deployment(ansible, admin.client.app.state.master_key, 1, "admin")
    wait_until(lambda: (work / "ready").exists(), timeout=30, what="가짜 플레이북 준비")
    names = ("playbook", "worker", "child")
    left = list(names)
    try:
        began = time.monotonic()
        assert deployer.shutdown(0.5) == "forced"
        took = time.monotonic() - began
        pids = {name: int((work / name).read_text()) for name in names}
        deadline = time.monotonic() + 10
        while (left := [n for n, pid in pids.items() if _running(pid)]) and time.monotonic() < deadline:
            time.sleep(0.05)
    finally:
        for name in names:
            path = work / name
            if path.exists() and _running(int(path.read_text())):
                os.kill(int(path.read_text()), signal.SIGKILL)
    assert left == [] and took < 15
    status, message, _ = wait_finished(1)
    assert status == "failed" and "0.5초 안에 돌던 묶음이 끝나지 않아" in message
    with db.session_scope() as sess:
        log = sess.get(Deployment, 1).results[0].log
    assert "허브 종료로 플레이북을 강제로 끝냈다" in log and "PLAY [인증서 배포] ***" in log


# ---------- 시작과 종료가 겹칠 때 ----------

def test_start_racing_with_shutdown_is_refused(make_session, pki, settings, gates, monkeypatch):
    """확인을 통과한 배포가 기록하는 사이 종료가 시작되면, 종료는 그 배포를 기다리고 배포는 기록을 되돌린다."""
    admin = staged(make_session, pki, "w1.example.internal")
    gates("canary.example.internal").release.set()
    in_audit, go_on = threading.Event(), threading.Event()
    original_audit = db.audit

    def slow_audit(sess, username, action, detail=""):
        if action == "deploy.start":
            in_audit.set()
            assert go_on.wait(10)
        return original_audit(sess, username, action, detail)

    monkeypatch.setattr(db, "audit", slow_audit)
    start = Background(deployer.start_deployment, settings, admin.client.app.state.master_key, 1, "admin")
    assert in_audit.wait(10)
    stop = begin_shutdown(deployer.shutdown, 45)
    time.sleep(0.3)
    assert stop.running(), "시작 중인 배포를 기다리지 않았다"
    go_on.set()
    with pytest.raises(deployer.DeployError) as exc:
        start.join()
    assert str(exc.value) == deployer.SHUTTING_DOWN_MESSAGE
    assert stop.join() == "idle"
    assert deployment_count() == 0 and audits("deploy.start") == []


def test_start_committed_as_shutdown_begins_is_not_run(make_session, pki, settings, gates):
    """기록을 확정한 바로 그때 종료가 시작되면: 사람에게는 시작하지 않았다고 알리고, 대상에 손대지 않고 끝낸다.
    '진행 중'으로 남지 않는다."""
    admin = staged(make_session, pki, "w1.example.internal")
    held = gates("canary.example.internal")
    held.release.set()
    engine = db._engine

    box = {}

    def shutdown_on_commit(conn):
        if threading.current_thread().name == "starter":
            deployer._shutdown.set()  # 종료가 시작됐다 (진짜 종료는 _start_lock 을 기다린다)

    def start():
        try:
            box["result"] = deployer.start_deployment(settings, admin.client.app.state.master_key, 1, "admin")
        except deployer.DeployError as exc:
            box["result"] = exc

    starter = threading.Thread(target=start, name="starter")
    event.listen(engine, "commit", shutdown_on_commit)
    try:
        starter.start()
        starter.join(20)
    finally:
        event.remove(engine, "commit", shutdown_on_commit)
    assert isinstance(box["result"], deployer.DeployError)
    assert str(box["result"]) == deployer.SHUTTING_DOWN_MESSAGE
    status, message, results = wait_finished(1)
    assert status == "interrupted" and message == deployer._NOT_STARTED_MESSAGE
    assert [s for _, s in results] == ["skipped"] * 3
    assert held.calls == []
    assert deployer.shutdown(5) in ("idle", "drained")


def test_launch_failure_is_recorded(make_session, pki, settings, monkeypatch):
    """배포 스레드를 띄우지 못하면 '진행 중'으로 남기지 않는다 (남으면 모든 배포가 막힌다)."""
    admin = staged(make_session, pki, stage2=())
    original_start = threading.Thread.start

    def start(self):
        if self.name.startswith("deploy-"):
            raise RuntimeError("can't start new thread")
        return original_start(self)

    monkeypatch.setattr(threading.Thread, "start", start)
    master = admin.client.app.state.master_key
    with pytest.raises(deployer.DeployError, match="배포를 실행하지 못했다"):
        deployer.start_deployment(settings, master, 1, "admin")
    monkeypatch.undo()
    with db.session_scope() as sess:
        dep = sess.get(Deployment, 1)
        assert dep.status == "failed" and "RuntimeError" in dep.message
        assert [r.status for r in dep.results] == ["skipped"]
    assert deployer.active_deployments() == []
    assert deployer.start_deployment(settings, master, 1, "admin") == 2  # 막히지 않았다
    assert wait_finished(2)[0] == "success"


def test_finish_does_not_overwrite_finished_deployment(make_session, pki):
    staged(make_session, pki, stage2=())
    with db.session_scope() as sess:
        dep = Deployment(version_id=1, started_by="admin", status="success", message="끝")
        sess.add(dep)
        sess.flush()
        dep_id = dep.id
    deployer._finish(dep_id, "failed", "늦게 온 기록")
    with db.session_scope() as sess:
        dep = sess.get(Deployment, dep_id)
        assert (dep.status, dep.message, dep.finished_at) == ("success", "끝", None)
    assert audits("deploy.finish") == []


def test_wait_runs_skips_unstarted_and_finished_threads():
    finished = threading.Thread(target=lambda: None)
    finished.start()
    finished.join()
    unstarted = threading.Thread(target=lambda: None)
    with deployer._runs_lock:
        deployer._runs.update({901: finished, 902: unstarted})
    try:
        assert deployer.active_deployments() == [902]  # 끝난 것은 지우고, 막 띄우는 것은 남긴다
        assert deployer._wait_runs(time.monotonic() + 0.2) is False  # 띄우기 전 스레드를 join 하지 않는다
    finally:
        with deployer._runs_lock:
            deployer._runs.pop(902, None)
    assert 901 not in deployer._runs


def test_retry_status_reason_while_shutting_down(make_session, pki, settings):
    admin = staged(make_session, pki, stage2=())
    set_fail("canary.example.internal", True)
    admin.post("/certs/1/deploy", token_from="/certs/1")
    assert wait_finished(1)[0] == "failed"
    deployer._shutdown.set()
    with db.session_scope() as sess:
        status = deployer.retry_status(sess, sess.get(Deployment, 1))
    assert status["reason"] == "허브가 종료 중이다. 허브가 다시 켜진 뒤 다시 배포할 것." and not status["allowed"]
    resp = admin.post("/deployments/1/retry", token_from="/deployments/1")
    assert resp.headers["location"] == "/deployments/1"
    assert "다시 배포 거부: " + deployer.SHUTTING_DOWN_MESSAGE in page(admin, "/deployments/1")
    assert deployment_count() == 1


# ---------- 점검 ----------

def test_monitor_cycle_refused_while_shutting_down(settings, monkeypatch):
    db.init(settings.db_url)
    monkeypatch.setattr(monitor.deployer, "scan_targets", lambda s: pytest.fail("점검했다"))
    deployer._shutdown.set()
    assert monitor.run_cycle(settings) == "허브 종료 중이라 점검하지 않았다."


def test_monitor_baseline_includes_interrupted(settings):
    from test_monitor import FP_NEW, FP_OLD, add_target as add_monitored, add_version

    db.init(settings.db_url)
    with db.session_scope() as sess:
        old = add_version(sess, FP_OLD, 80)
        new = add_version(sess, FP_NEW, 80)
        sess.add(Deployment(version_id=old.id, started_by="t", status="success"))
        sess.flush()
        sess.add(Deployment(version_id=new.id, started_by="t", status="interrupted"))
        add_monitored(sess, "new.x", FP_NEW, days_left=80)
        add_monitored(sess, "old.x", FP_OLD, days_left=80)
        found = monitor.evaluate(sess, monitor.utcnow())
    assert [(c.kind, c.subject) for c in found] == [("mismatch", "old.x")]
    assert "배포 #2 " in found[0].message


# ---------- 시작할 때 ----------

def test_create_app_resets_lifecycle_and_cleans_runtime(settings):
    settings.runtime_dir.mkdir(mode=0o700)  # 허브가 만드는 권한 그대로 (리눅스에서는 다르면 시작하지 않는다)
    leftover = settings.runtime_dir / "deploy-7-abc"
    leftover.mkdir()
    (leftover / "privkey.pem").write_text("x")
    other = settings.runtime_dir / "keep"
    other.mkdir()
    deployer._shutdown.set()
    deployer._force.set()
    deployer._force_requested.set()
    create_app(settings)
    assert not deployer.shutting_down() and not deployer._force.is_set()
    assert not deployer._force_requested.is_set() and deployer.shutdown_seconds_left() is None
    assert not leftover.exists() and other.is_dir()


def test_shutdown_timeout_setting(monkeypatch):
    monkeypatch.delenv("CERTHUB_SHUTDOWN_TIMEOUT", raising=False)
    assert load_settings().shutdown_timeout == 45
    monkeypatch.setenv("CERTHUB_SHUTDOWN_TIMEOUT", "10")
    assert load_settings().shutdown_timeout == 10
    monkeypatch.setenv("CERTHUB_SHUTDOWN_TIMEOUT", "-5")
    assert load_settings().shutdown_timeout == 0


# ---------- uvicorn 직접 실행 (lifespan) ----------

def test_lifespan_fallback(make_session, pki, settings, gates):
    admin = staged(make_session, pki, "w1.example.internal")
    app = admin.client.app
    began = time.monotonic()
    with TestClient(app) as client:  # lifespan 을 돈다
        assert client.get("/login").status_code == 200
    assert time.monotonic() - began < 5
    assert deployer.shutting_down() and deployer._shutdown_state["result"] == "idle"

    app = create_app(settings)  # 허브를 다시 켠다
    client = TestClient(app)
    client.__enter__()
    held = gates("canary.example.internal")
    deployer.start_deployment(settings, app.state.master_key, 1, "admin")
    held.wait()
    leaving = Background(client.__exit__, None, None, None)
    time.sleep(0.5)
    assert leaving.running() and deployer.shutting_down()
    held.release.set()
    leaving.join()
    assert deployer._shutdown_state["result"] == "drained"
    assert wait_finished(1)[0] == "interrupted"


# ---------- serve.py (운영 실행) ----------

def _hub_server(app):
    return serve.HubServer(uvicorn.Config(app, log_config=None), app)


def test_uvicorn_hooks_still_exist(make_session):
    """serve.HubServer 가 기대는 uvicorn 의 내부: 신호 처리기로 handle_exit(sig, frame) 를 달고 should_exit 를 본다."""
    app = make_session(role=None).client.app
    assert list(inspect.signature(uvicorn.Server.handle_exit).parameters) == ["self", "sig", "frame"]
    server = _hub_server(app)
    assert server.should_exit is False and server.force_exit is False and server._captured_signals == []
    with server.capture_signals():
        assert signal.getsignal(signal.SIGTERM) == server.handle_exit
        assert signal.getsignal(signal.SIGINT) == server.handle_exit
    assert signal.getsignal(signal.SIGTERM) != server.handle_exit


def test_hub_server_drains_before_uvicorn_exits(make_session, pki, gates):
    admin = staged(make_session, pki, "w1.example.internal")
    server = _hub_server(admin.client.app)
    server.start_watcher()
    held = start_held(admin, gates)
    server.handle_exit(signal.SIGTERM, None)
    wait_until(deployer.shutting_down, what="종료 시작")
    time.sleep(0.3)
    assert server.should_exit is False and server._captured_signals == []  # 화면은 아직 열려 있다
    held.release.set()
    assert server._drained.wait(15)
    wait_until(lambda: server.should_exit, what="uvicorn 종료 요청")
    assert server._captured_signals == [signal.SIGTERM]  # uvicorn 이 끝난 뒤 신호를 다시 일으킨다
    assert wait_finished(1)[0] == "interrupted"


def _notices(caplog) -> int:
    return sum(r.name == "certhub.serve" and r.getMessage() == serve.REPEAT_SIGNAL_NOTICE for r in caplog.records)


def test_hub_server_repeated_sigterm_keeps_waiting(make_session, pki, gates, caplog):
    """정리하는 동안 다시 온 SIGTERM 은 강제로 끝내지 않는다. Docker 는 stop·restart·down·up -d 를 다시 할 때마다
    SIGTERM 을 보낸다 (기다리다 같은 명령을 다시 한 관리자). 전에는 그것만으로 플레이북을 복구 단계 없이 끊었다."""
    admin = staged(make_session, pki, "w1.example.internal")
    server = _hub_server(admin.client.app)
    server.start_watcher()
    held = start_held(admin, gates)
    caplog.set_level(logging.INFO, logger="certhub")
    server.handle_exit(signal.SIGTERM, None)
    wait_until(deployer.shutting_down, what="종료 시작")
    for _ in range(2):
        server.handle_exit(signal.SIGTERM, None)  # docker compose stop 을 다시 함
        time.sleep(0.6)
    wait_until(lambda: _notices(caplog) >= 1, what="강제 종료 방법 안내")
    assert "docker compose kill -s SIGINT certhub" in serve.REPEAT_SIGNAL_NOTICE
    assert not server._drained.is_set() and not deployer._force_requested.is_set()
    assert server.should_exit is False
    held.release.set()
    assert server._drained.wait(15)
    wait_until(lambda: server.should_exit, what="uvicorn 종료 요청")
    assert deployer._shutdown_state["result"] == "drained"
    assert server._captured_signals == [signal.SIGTERM]
    assert wait_finished(1)[0] == "interrupted"


def test_hub_server_sigint_while_draining_forces(make_session, pki, gates, monkeypatch, caplog):
    """일부러 강제로 끝낼 때: 터미널의 Ctrl+C 두 번째, docker compose kill -s SIGINT certhub (tini 가 넘긴다)."""
    admin = staged(make_session, pki, "w1.example.internal")
    monkeypatch.setattr(deployer, "_FORCE_RECORD_WAIT", 0.3)
    server = _hub_server(admin.client.app)
    server.start_watcher()
    start_held(admin, gates)
    caplog.set_level(logging.INFO, logger="certhub")
    server.handle_exit(signal.SIGTERM, None)
    wait_until(deployer.shutting_down, what="종료 시작")
    time.sleep(0.2)
    assert not server._drained.is_set()
    server.handle_exit(signal.SIGINT, None)  # 기다리지 않는다 (45초 전에)
    assert server._drained.wait(15)
    assert server.should_exit and server._captured_signals == [signal.SIGTERM]
    assert deployer._shutdown_state["result"] == "forced"
    with db.session_scope() as sess:
        dep = sess.get(Deployment, 1)
        assert dep.status == "failed" and "강제 종료 신호(SIGINT)를 받아 기다리지 않고" in dep.message
    # 로그도 까닭을 바로 적는다 (기다릴 시간이 지난 것이 아니다)
    forced = [r.getMessage() for r in caplog.records if "강제로 끝낸다" in r.getMessage()]
    assert forced and all("강제 종료 신호(SIGINT)를 받아" in m and "기다릴 시간이 지나" not in m for m in forced)


def test_hub_server_after_drain_delegates_to_uvicorn(make_session):
    server = _hub_server(make_session(role=None).client.app)
    server.start_watcher()
    server.handle_exit(signal.SIGINT, None)
    assert server._drained.wait(10)
    wait_until(lambda: server.should_exit, what="uvicorn 종료 요청")
    assert deployer._shutdown_state["result"] == "idle"
    server.handle_exit(signal.SIGINT, None)  # 정리가 끝난 뒤의 Ctrl+C 두 번째: uvicorn 이 바로 끝낸다
    assert server.force_exit is True


def test_serve_keeps_uvicorn_proxy_defaults(monkeypatch):
    """로그인 감사 기록과 로그인 차례가 쓰는 접속 주소: X-Forwarded-For 는 127.0.0.1·::1 에서 온 것만 믿는다."""
    monkeypatch.delenv("FORWARDED_ALLOW_IPS", raising=False)
    kwargs = serve.config_kwargs("0.0.0.0", 8000)
    assert not {"proxy_headers", "forwarded_allow_ips", "log_config", "log_level"} & kwargs.keys()
    config = serve.build_config(lambda: None, "0.0.0.0", 8000, log_config=None)
    assert config.proxy_headers is True and config.forwarded_allow_ips == "127.0.0.1,::1"
    assert config.factory is True and config.workers == 1 and config.timeout_graceful_shutdown == 5
    assert "certhub" not in uvicorn.config.LOGGING_CONFIG["loggers"]


def test_serve_main_exits_3_when_app_refuses(monkeypatch):
    real_build = serve.build_config
    monkeypatch.setattr(serve, "build_config", lambda f, h, p: real_build(f, h, p, log_config=None))
    monkeypatch.setattr(main_module, "create_app", lambda: main_module._refuse("시험: 시작하지 않는다"))
    with pytest.raises(SystemExit) as exc:
        serve.main(["--host", "127.0.0.1", "--port", "0"])
    assert exc.value.code == 3


def test_real_server_stays_up_while_draining(make_session, pki, settings, gates):
    """uvicorn 을 실제로 띄운다 (127.0.0.1, 빈 포트). 정리하는 동안 화면이 열려 있고, 끝나면 서버가 멈춘다."""
    admin = make_session()
    server = None

    def factory():
        server.app = create_app(settings)
        return server.app

    server = serve.HubServer(serve.build_config(factory, "127.0.0.1", 0, log_config=None))
    runner = threading.Thread(target=server.run, name="uvicorn", daemon=True)
    runner.start()
    try:
        wait_until(lambda: server.started, what="서버 시작")
        port = server.servers[0].sockets[0].getsockname()[1]
        upload(admin, pki)
        add_target(admin, "canary.example.internal", stage=0)
        add_target(admin, "w1.example.internal", stage=1)
        held = start_held(admin, gates)
        server.handle_exit(signal.SIGTERM, None)
        wait_until(deployer.shutting_down, what="종료 시작")
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("GET", "/login")
        resp = conn.getresponse()
        body = resp.read().decode("utf-8")
        conn.close()
        assert resp.status == 200 and "허브가 종료 중이다." in body and "#1" in body
        assert runner.is_alive()
        held.release.set()
        runner.join(20)
        assert not runner.is_alive(), "정리가 끝난 뒤 서버가 멈추지 않았다"
        assert wait_finished(1)[0] == "interrupted"
    finally:
        server.should_exit = True
        runner.join(10)


def test_real_process_stops_on_signal(tmp_path):
    """python -m app.serve 를 실제 프로세스로 띄우고 종료 신호를 보낸다. 메인 스레드의 신호 처리기(uvicorn 의
    capture_signals -> HubServer.handle_exit), 정리 스레드, 정리 뒤 uvicorn 이 신호를 다시 일으켜 끝나는 길을 그대로 거친다
    (위 시험들은 handle_exit 를 직접 부르거나 메인 스레드가 아닌 곳에서 uvicorn 을 돌린다). 리눅스에서는 시작할 때
    실제 ensure_runtime_dir(배포 임시 폴더의 소유자·권한 확인)도 거친다.
    리눅스는 SIGTERM 으로 끝난다 (종료 코드 -15, Docker 의 tini 아래에서는 143). Windows 는 CTRL_BREAK(SIGBREAK)를
    보내고, C 런타임의 기본 동작으로 3 으로 끝난다 (시작 실패의 3 과 같은 숫자라 출력으로 가린다).
    """
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith("CERTHUB_")}
    env.update(CERTHUB_DATA_DIR=str(tmp_path), CERTHUB_RUNTIME_DIR=str(tmp_path / "runtime"), CERTHUB_EXECUTOR="simulate",
               CERTHUB_SCAN_INTERVAL_MIN="0", CERTHUB_SECURE_COOKIES="0", PYTHONIOENCODING="utf-8")
    windows = os.name == "nt"
    proc = subprocess.Popen(
        [sys.executable, "-m", "app.serve", "--host", "127.0.0.1", "--port", str(port)],
        cwd=Path(main_module.__file__).resolve().parent.parent, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if windows else 0,
    )
    try:
        deadline = time.monotonic() + 60
        while True:
            assert proc.poll() is None, proc.stdout.read().decode("utf-8", "replace")
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/login", timeout=2) as resp:
                    assert resp.status == 200
                break
            except OSError:
                assert time.monotonic() < deadline, "허브가 뜨지 않았다"
                time.sleep(0.2)
        proc.send_signal(signal.CTRL_BREAK_EVENT if windows else signal.SIGTERM)
        out, _ = proc.communicate(timeout=60)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
    text = out.decode("utf-8", "replace")
    assert "[certhub.serve] 종료 신호를 받았다. 허브를 정리한다: idle" in text, text
    assert "Application shutdown complete." in text and "[중지]" not in text, text
    if windows:
        assert proc.returncode == 3
    else:
        assert proc.returncode == -signal.SIGTERM
