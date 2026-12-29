"""단계마다 승인 받기: 단계가 끝나면 배포가 '승인 대기'(held)로 멈추고, 사람이 다음 단계를 진행하거나 중단한다."""
import contextlib
import dataclasses
import re
import sqlite3
import threading
import time
from datetime import timedelta

import pytest
from sqlalchemy import event, inspect, select, update

from app import cli, db, deployer, monitor
from app.config import load_settings
from app.main import create_app
from app.models import Alert, AuditLog, CertVersion, Deployment, DeploymentResult, Target, utcnow
from app.timefmt import fmt
from conftest import Pki
from test_app import _flashes, add_target, upload, wait_finished
from test_monitor import FP_NEW, FP_OLD, add_version
from test_monitor import add_target as add_monitored
from test_retry import page, record_runs, set_fail
from test_shutdown import Background, begin_shutdown, gates, join_runs, staged  # noqa: F401 (gates 는 fixture)


# ---------- 도우미 ----------

@pytest.fixture()
def settings(settings, request):
    """설정을 바꿔 볼 시험은 indirect 로 바꿀 값을 넘긴다."""
    return dataclasses.replace(settings, **getattr(request, "param", {}))


def deploy(session, version: int = 1, approval: bool = True):
    data = {"stage_approval": "on"} if approval else {}
    return session.post(f"/certs/{version}/deploy", data, token_from=f"/certs/{version}")


def held_run(make_session, pki, *stage1, stage2=("core.example.internal",)):
    """canary(0단계)·stage1(1단계)·stage2(2단계)에 승인 받기로 배포 #1 을 시작해 0단계 뒤 승인 대기로 세운다."""
    admin = staged(make_session, pki, *stage1, stage2=stage2)
    assert deploy(admin).headers["location"] == "/deployments/1"
    assert wait_finished(1)[0] == "held"
    join_runs()  # DB 에 승인 대기가 적힌 뒤에도 스레드는 잠깐 남아 있다 (_runs 에서 빠질 때까지)
    return admin


def continue_fields(session, dep_id: int = 1) -> dict:
    """화면의 '다음 단계 진행' 폼이 보내는 값 (csrf 빼고)."""
    html = page(session, f"/deployments/{dep_id}")
    form = re.search(r'<form method="post" action="/deployments/%d/continue".*?</form>' % dep_id, html, re.S)
    assert form, "다음 단계 진행 폼이 없다"
    fields = re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)">', form.group(0))
    return {name: value for name, value in fields if name != "csrf"}


def press_continue(session, dep_id: int = 1, fields: dict | None = None):
    """'다음 단계 진행'을 누른다. fields 를 주면 지금 화면 대신 그 값(옛 화면)을 보낸다."""
    data = continue_fields(session, dep_id) if fields is None else fields
    return session.post(f"/deployments/{dep_id}/continue", data, token_from=f"/deployments/{dep_id}")


@contextlib.contextmanager
def statements():
    """이 스레드가 DB 에 보낸 문장."""
    seen: list[str] = []
    me = threading.current_thread()

    def hook(conn, cursor, statement, parameters, context, executemany):
        if threading.current_thread() is me:
            seen.append(statement)

    event.listen(db._engine, "before_cursor_execute", hook)
    try:
        yield seen
    finally:
        event.remove(db._engine, "before_cursor_execute", hook)


def row(dep_id: int) -> dict:
    with db.session_scope() as sess:
        dep = sess.get(Deployment, dep_id)
        return {
            "status": dep.status, "message": dep.message, "held_at": dep.held_at,
            "finished_at": dep.finished_at, "approval": dep.stage_approval,
            "results": [(r.target_name, r.status) for r in dep.results],
        }


def audits(action: str) -> list[tuple[str, str]]:
    with db.session_scope() as sess:
        return [(a.username, a.detail) for a in
                sess.scalars(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id)).all()]


def master(session) -> bytes:
    return session.client.app.state.master_key


def leftover_workdirs(settings) -> list:
    return list(settings.runtime_dir.glob("deploy-*")) if settings.runtime_dir.exists() else []


# ---------- 멈추는 곳 ----------

def test_holds_after_first_stage(make_session, pki, settings, gates):
    admin = staged(make_session, pki, "w1.example.internal", "w2.example.internal")
    canary = gates("canary.example.internal")
    assert deploy(admin).headers["location"] == "/deployments/1"
    canary.wait()
    assert len(leftover_workdirs(settings)) == 1  # 도는 동안에는 풀어 둔 개인키가 있다
    canary.release.set()
    status, message, results = wait_finished(1)
    assert status == "held"
    assert message == "0단계까지 끝났다. 다음 1단계(대상 2대)는 승인을 기다린다."
    assert dict(results) == {
        "canary.example.internal": "success",
        "w1.example.internal": "pending",
        "w2.example.internal": "pending",
        "core.example.internal": "pending",
    }
    state = row(1)
    assert state["approval"] is True and state["held_at"] is not None and state["finished_at"] is None
    # 스레드도, 풀어 둔 개인키도 남지 않는다
    join_runs()
    assert deployer.active_deployments() == []
    assert leftover_workdirs(settings) == []
    assert audits("deploy.hold") == [("system", f"배포 #1: {message}")]
    assert audits("deploy.start")[0][1].endswith(", 단계마다 승인")
    assert audits("deploy.finish") == []
    assert [name for name, _ in canary.calls] == ["canary.example.internal"]


def test_no_hold_when_off(make_session, pki):
    admin = staged(make_session, pki, "w1.example.internal")
    deploy(admin, approval=False)
    status, message, results = wait_finished(1)
    assert status == "success" and message is None
    assert [s for _, s in results] == ["success"] * 3
    assert row(1)["approval"] is False
    assert audits("deploy.hold") == [] and not audits("deploy.start")[0][1].endswith("단계마다 승인")


def test_single_stage_never_holds(make_session, pki):
    admin = make_session()
    upload(admin, pki)
    for name in ("a", "b", "c"):
        add_target(admin, f"{name}.example.internal", stage=1)
    deploy(admin)
    status, _, results = wait_finished(1)
    assert status == "success" and [s for _, s in results] == ["success"] * 3
    assert audits("deploy.hold") == []


def test_failing_stage_fails_not_holds(make_session, pki):
    admin = staged(make_session, pki, "w1.example.internal")
    set_fail("canary.example.internal", True)
    deploy(admin)
    status, message, results = wait_finished(1)
    assert status == "failed" and message.startswith("0단계에서 실패해 중단했다")
    assert [s for _, s in results] == ["failed", "skipped", "skipped"]
    assert audits("deploy.hold") == []


# ---------- 다음 단계 진행 ----------

def test_continue_runs_each_remaining_stage_and_holds_again(make_session, pki, monkeypatch):
    admin = held_run(make_session, pki, "w1.example.internal", "w2.example.internal")
    names, _ = record_runs(monkeypatch)
    operator = make_session("operator")
    resp = press_continue(operator)
    assert resp.headers["location"] == "/deployments/1"
    status, message, results = wait_finished(1)
    assert status == "held"
    assert message == "1단계까지 끝났다. 다음 2단계(대상 1대)는 승인을 기다린다."
    assert [s for _, s in results] == ["success", "success", "success", "pending"]
    assert ("info", "다음 단계를 시작했다.") in _flashes(page(operator, "/deployments/1"))

    join_runs()
    press_continue(admin)
    status, message, results = wait_finished(1)
    assert status == "success" and message is None
    assert [s for _, s in results] == ["success"] * 4
    state = row(1)
    assert state["held_at"] is None and state["finished_at"] is not None
    # 앞 단계 대상은 다시 돌지 않는다. 1단계의 두 대상은 동시에 돌아 먼저 시작하는 쪽이 정해져 있지 않다
    assert sorted(names[:2]) == ["w1.example.internal", "w2.example.internal"] and names[2:] == ["core.example.internal"]
    assert audits("deploy.continue") == [
        ("operator", "배포 #1: 1단계부터, 남은 대상 3대"),
        ("admin", "배포 #1: 2단계부터, 남은 대상 1대"),
    ]
    assert len(audits("deploy.hold")) == 2
    assert audits("deploy.finish") == [("admin", "배포 #1: success")]


def test_resume_batches_by_lowest_stage_of_whole_deployment(make_session, pki, settings, monkeypatch):
    """이어 갈 때 남은 단계의 첫 단계가 시험 배포인 것이 아니다: 이 배포에서 가장 낮은 단계(0)가 이미 성공했으니
    묶음(batch_size=3)으로 간다."""
    admin = held_run(make_session, pki, *(f"w{i}.example.internal" for i in range(1, 5)), stage2=())
    _, batches = record_runs(monkeypatch)
    assert settings.batch_size == 3
    deployer.continue_deployment(settings, master(admin), 1, "admin")
    assert wait_finished(1)[0] == "success"
    assert batches == [3, 1]


def test_resume_without_any_success_goes_one_by_one(make_session, pki, settings, monkeypatch):
    """앞 단계에서 한 대도 성공하지 못했으면(시험 배포 대상이 빠졌다) 다음 단계도 첫 성공까지 한 대씩 간다."""
    admin = held_run(make_session, pki, *(f"w{i}.example.internal" for i in range(1, 5)), stage2=())
    with db.session_scope() as sess:
        sess.get(Deployment, 1).results[0].status = "skipped"  # canary 가 배포 도중 빠진 것과 같다
    _, batches = record_runs(monkeypatch)
    deployer.continue_deployment(settings, master(admin), 1, "admin")
    assert wait_finished(1)[0] == "success"
    assert batches == [1, 3]


def test_double_continue_starts_once(make_session, pki, settings, gates, monkeypatch):
    admin = held_run(make_session, pki, "w1.example.internal")
    w1 = gates("w1.example.internal")
    launches = []
    original_launch = deployer._launch

    def launch(*args, **kwargs):
        launches.append(args[2])
        return original_launch(*args, **kwargs)

    monkeypatch.setattr(deployer, "_launch", launch)
    barrier = threading.Barrier(2)

    def press():
        barrier.wait(5)
        deployer.continue_deployment(settings, master(admin), 1, "admin")

    presses = [Background(press), Background(press)]
    outcomes = []
    for bg in presses:
        try:
            bg.join()
            outcomes.append("ok")
        except deployer.DeployError as exc:
            outcomes.append(str(exc))
    assert sorted(outcomes) == ["ok", "승인 대기 중인 배포가 아니다."]
    assert launches == [1]
    w1.wait()
    w1.release.set()
    assert wait_finished(1)[0] == "held"  # 다음 단계(core) 앞에서 다시 멈춘다
    assert [name for name, _ in w1.calls] == ["w1.example.internal"]
    assert len(audits("deploy.continue")) == 1


def test_continue_refused_unless_held(make_session, pki, settings, gates):
    admin = staged(make_session, pki, "w1.example.internal")
    canary = gates("canary.example.internal")
    deploy(admin)
    canary.wait()
    with pytest.raises(deployer.DeployError, match="^승인 대기 중인 배포가 아니다.$"):
        deployer.continue_deployment(settings, master(admin), 1, "admin")  # 진행 중
    canary.release.set()
    assert wait_finished(1)[0] == "held"
    deployer.continue_deployment(settings, master(admin), 1, "admin")
    assert wait_finished(1)[0] == "held"
    deployer.continue_deployment(settings, master(admin), 1, "admin")
    assert wait_finished(1)[0] == "success"
    with pytest.raises(deployer.DeployError, match="^승인 대기 중인 배포가 아니다.$"):
        deployer.continue_deployment(settings, master(admin), 1, "admin")  # 끝났다
    resp = admin.post("/deployments/1/continue", token_from="/deployments/1")
    assert resp.headers["location"] == "/deployments/1"
    assert ("error", "다음 단계 진행 거부: 승인 대기 중인 배포가 아니다.") in _flashes(page(admin, "/deployments/1"))
    with pytest.raises(deployer.DeploymentNotFound):
        deployer.continue_deployment(settings, master(admin), 99, "admin")
    assert admin.post("/deployments/99/continue").status_code == 404
    assert len(audits("deploy.continue")) == 2


def test_stale_continue_refused(make_session, pki, settings, monkeypatch):
    """옛 화면(다른 탭·다른 사람)의 '다음 단계 진행'은 그 화면이 보인 승인 대기에만 듣는다. 그사이 다음 단계를 마치고
    다시 멈췄으면, 아무도 확인하지 않은 단계를 돌리지 않고 거부한다."""
    admin = held_run(make_session, pki, "w1.example.internal")
    operator = make_session("operator")
    assert 'data-confirm="1단계 대상 1대에' in page(operator, "/deployments/1")
    stale = continue_fields(operator)  # 1단계 진행을 묻는 화면을 열어 둔다
    assert stale["hold"].startswith("1@")
    names, _ = record_runs(monkeypatch)
    press_continue(admin)  # 다른 사람이 먼저 진행: 1단계를 돌고 2단계 앞에서 다시 멈춘다
    assert wait_finished(1)[0] == "held"
    join_runs()
    assert row(1)["message"] == "1단계까지 끝났다. 다음 2단계(대상 1대)는 승인을 기다린다."
    refused = ("error", "다음 단계 진행 거부: 화면이 오래됐다. 지금 승인 대기 단계를 확인한 뒤 다시 진행할 것.")
    for fields in (stale, {}, {"hold": "2@x"}):  # 옛 화면, 값 없음, 틀린 값
        resp = press_continue(operator, fields=fields)
        assert resp.headers["location"] == "/deployments/1"
        assert refused in _flashes(page(operator, "/deployments/1"))
    with pytest.raises(deployer.DeployError, match="^화면이 오래됐다"):
        deployer.continue_deployment(settings, master(admin), 1, "operator", shown=stale["hold"])
    state = row(1)
    assert state["status"] == "held" and dict(state["results"])["core.example.internal"] == "pending"
    assert names == ["w1.example.internal"] and len(audits("deploy.continue")) == 1
    # 새로 연 화면에서는 진행한다
    assert 'data-confirm="2단계 대상 1대에' in page(operator, "/deployments/1")
    press_continue(operator)
    assert wait_finished(1)[0] == "success"
    assert names == ["w1.example.internal", "core.example.internal"]
    assert audits("deploy.continue")[-1] == ("operator", "배포 #1: 2단계부터, 남은 대상 1대")


def test_continue_refused_while_shutting_down(make_session, pki, settings):
    admin = held_run(make_session, pki, "w1.example.internal")
    began = time.monotonic()
    assert deployer.shutdown(45) == "idle"  # 승인 대기에는 스레드가 없어 기다리지 않는다
    assert time.monotonic() - began < 2
    assert audits("hub.shutdown") == []
    with pytest.raises(deployer.DeployError) as exc:
        deployer.continue_deployment(settings, master(admin), 1, "admin")
    assert str(exc.value) == deployer.SHUTTING_DOWN_MESSAGE
    html = page(admin, "/deployments/1")
    assert 'action="/deployments/1/continue"' not in html and "허브가 종료 중이라 다음 단계를 진행할 수 없다" in html
    assert 'action="/deployments/1/cancel"' in html
    assert row(1)["status"] == "held" and audits("deploy.continue") == []


def test_continue_refused_after_newer_version(make_session, pki, settings):
    admin = held_run(make_session, pki, "w1.example.internal")
    assert upload(admin, Pki()).headers["location"] == "/certs/2"
    with pytest.raises(deployer.DeployError) as exc:
        deployer.continue_deployment(settings, master(admin), 1, "admin")
    assert "새 인증서(버전 #2)가 올라왔다" in str(exc.value) and "중단한 뒤 새 버전(#2)을 배포할 것" in str(exc.value)
    assert row(1)["status"] == "held"
    # 안내대로: 중단하고 새 버전을 배포한다
    assert deployer.request_cancel(1, "admin")
    assert deploy(admin, version=2, approval=False).headers["location"] == "/deployments/2"
    assert wait_finished(2)[0] == "success"


def test_continue_refused_when_version_expired(make_session, pki, settings):
    admin = held_run(make_session, pki, "w1.example.internal")
    with db.session_scope() as sess:
        sess.get(CertVersion, 1).not_after = utcnow() - timedelta(hours=1)
    with pytest.raises(deployer.DeployError, match=r"인증서\(버전 #1\)가 이미 만료됐다"):
        deployer.continue_deployment(settings, master(admin), 1, "admin")
    assert row(1)["status"] == "held"


def test_continue_rechecks_target_rules(make_session, pki, settings):
    """기다리는 사이 바뀐 대상: 남은 대상이 허용 규칙에 맞지 않으면 진행하지 않는다. 배포 제외한 대상은 보지 않는다."""
    admin = held_run(make_session, pki, "w1.example.internal", "w2.example.internal")
    with db.session_scope() as sess:
        sess.scalar(select(Target).where(Target.name == "w1.example.internal")).params_json = "{x"
    with pytest.raises(deployer.DeployError, match="허용 규칙에 맞지 않는 대상이 있어") as exc:
        deployer.continue_deployment(settings, master(admin), 1, "admin")
    assert "w1.example.internal" in str(exc.value)
    assert row(1)["status"] == "held"
    with db.session_scope() as sess:
        sess.scalar(select(Target).where(Target.name == "w1.example.internal")).enabled = False
    deployer.continue_deployment(settings, master(admin), 1, "admin")
    status, message, results = wait_finished(1)
    assert status == "held" and "배포 도중 대상 1대가" in message
    assert dict(results)["w1.example.internal"] == "skipped"
    assert dict(results)["w2.example.internal"] == "success"


def test_launch_failure_on_continue_returns_to_held(make_session, pki, settings, monkeypatch):
    admin = held_run(make_session, pki, "w1.example.internal")
    original_start = threading.Thread.start

    def start(self):
        if self.name.startswith("deploy-"):
            raise RuntimeError("can't start new thread")
        return original_start(self)

    monkeypatch.setattr(threading.Thread, "start", start)
    with pytest.raises(deployer.DeployError, match="다음 단계를 실행하지 못했다 .*승인 대기로 되돌렸다"):
        deployer.continue_deployment(settings, master(admin), 1, "admin")
    monkeypatch.undo()
    state = row(1)
    assert state["status"] == "held" and state["message"].startswith("0단계까지 끝났다.")
    assert [s for _, s in state["results"]] == ["success", "pending", "pending"]
    deployer.continue_deployment(settings, master(admin), 1, "admin")
    assert wait_finished(1)[0] == "held"


# ---------- 중단 ----------

def test_cancel_while_held(make_session, pki):
    held_run(make_session, pki, "w1.example.internal")
    operator = make_session("operator")
    html = page(operator, "/deployments/1")
    assert 'data-confirm="배포를 중단한다. 남은 대상은 건너뛴다."' in html
    resp = operator.post("/deployments/1/cancel", token_from="/deployments/1")
    assert resp.headers["location"] == "/deployments/1"
    assert ("info", "승인 대기 중이던 배포를 중단했다. 나머지 대상은 건너뛰었다.") in _flashes(page(operator, "/deployments/1"))
    state = row(1)
    assert state["status"] == "cancelled" and state["message"] == "승인 대기 중 사용자가 중단했다. 나머지 대상은 건너뛰었다."
    assert state["held_at"] is None and state["finished_at"] is not None
    assert [s for _, s in state["results"]] == ["success", "skipped", "skipped"]
    assert audits("deploy.cancel") == [("operator", "배포 #1 (승인 대기 중)")]
    assert deployer.request_cancel(1, "admin") is False  # 끝난 배포
    assert len(audits("deploy.cancel")) == 1
    # 끝났으니 다시 배포로 이어 보낼 수 있다
    assert "건너뛴 대상 2대 다시 배포" in page(operator, "/deployments/1")


def test_cancel_wins_over_continue_racing_it(make_session, pki, settings):
    """다음 단계 진행이 확인을 마치고 상태를 바꾸기 직전에 중단이 끼어들면 중단만 된다 (스레드를 띄우지 않는다)."""
    admin = held_run(make_session, pki, "w1.example.internal")
    engine = db._engine
    answers = {}

    def cancel_first(conn, cursor, statement, parameters, context, executemany):
        if (threading.current_thread().name == "continuer" and "cancel" not in answers
                and statement.startswith("UPDATE deployment SET status")):
            def cancel():
                answers["cancel"] = deployer.cancel_deployment(1, "operator")

            other = threading.Thread(target=cancel)
            other.start()
            other.join(15)

    box = {}

    def press():
        try:
            deployer.continue_deployment(settings, master(admin), 1, "admin")
            box["result"] = "ok"
        except deployer.DeployError as exc:
            box["result"] = str(exc)

    event.listen(engine, "before_cursor_execute", cancel_first)
    try:
        continuer = threading.Thread(target=press, name="continuer")
        continuer.start()
        continuer.join(20)
    finally:
        event.remove(engine, "before_cursor_execute", cancel_first)
    assert answers == {"cancel": "cancelled"}
    assert box["result"] == "승인 대기 중인 배포가 아니다."
    state = row(1)
    assert state["status"] == "cancelled"
    assert [s for _, s in state["results"]] == ["success", "skipped", "skipped"]
    assert deployer.active_deployments() == [] and audits("deploy.continue") == []


def test_cancel_decides_in_one_statement(make_session, pki, gates):
    """진행 중·승인 대기의 판단과 변경이 한 문장이다. 두 문장이면 PostgreSQL 에서는 그 사이에 다음 단계 진행이
    확정될 때 둘 다 0행이 되어 중단 요청이 사라진다."""
    admin = held_run(make_session, pki, "w1.example.internal")
    with statements() as seen:
        assert deployer.cancel_deployment(1, "operator") == "cancelled"
    assert len([s for s in seen if s.startswith("UPDATE deployment ")]) == 1
    canary = gates("canary.example.internal")
    deploy(admin, approval=False)
    canary.wait()
    with statements() as seen:
        assert deployer.cancel_deployment(2, "operator") == "cancelling"
    assert len([s for s in seen if s.startswith("UPDATE deployment ")]) == 1
    assert deployer.cancel_deployment(2, "operator") is None  # 이미 중단 요청 중
    canary.release.set()
    assert wait_finished(2)[:2] == ("cancelled", "사용자가 중단했다.")
    assert audits("deploy.cancel") == [("operator", "배포 #1 (승인 대기 중)"), ("operator", "배포 #2")]
    # 중단할 배포가 아니면 화면에 까닭을 띄운다
    admin.post("/deployments/2/cancel", token_from="/deployments/2")
    assert ("error", "중단할 배포가 아니다 (이미 끝났거나 중단 요청 중이다). 화면을 다시 확인할 것.") in _flashes(
        page(admin, "/deployments/2"))
    assert len(audits("deploy.cancel")) == 2


def test_cancel_kept_when_continue_commits_just_before(make_session, pki, settings, gates):
    """다음 단계 진행이 중단 문장 바로 앞에서 확정되면, 중단은 진행 중인 배포의 중단 요청이 된다 (사라지지 않는다)."""
    admin = held_run(make_session, pki, "w1.example.internal")
    w1 = gates("w1.example.internal")
    fired, answers = [], {}

    def continue_first(conn, cursor, statement, parameters, context, executemany):
        if (threading.current_thread().name == "canceller" and not fired
                and statement.startswith("UPDATE deployment ")):
            fired.append(True)
            Background(deployer.continue_deployment, settings, master(admin), 1, "admin").join()
            w1.wait()  # 이어 간 1단계가 돌고 있다

    def cancel():
        answers["cancel"] = deployer.cancel_deployment(1, "operator")

    event.listen(db._engine, "before_cursor_execute", continue_first)
    try:
        canceller = threading.Thread(target=cancel, name="canceller")
        canceller.start()
        canceller.join(20)
    finally:
        event.remove(db._engine, "before_cursor_execute", continue_first)
    assert fired and answers == {"cancel": "cancelling"}
    w1.release.set()
    status, message, results = wait_finished(1)
    assert status == "cancelled" and message == "사용자가 중단했다."
    assert [s for _, s in results] == ["success", "success", "skipped"]
    assert audits("deploy.cancel") == [("operator", "배포 #1")] and len(audits("deploy.continue")) == 1


def test_cancel_after_continue_stops_running_stage(make_session, pki, settings, gates):
    admin = held_run(make_session, pki, "w1.example.internal")
    w1 = gates("w1.example.internal")
    deployer.continue_deployment(settings, master(admin), 1, "admin")
    w1.wait()
    assert deployer.cancel_deployment(1, "admin") == "cancelling"
    w1.release.set()
    status, message, results = wait_finished(1)
    assert status == "cancelled" and message == "사용자가 중단했다."
    assert [s for _, s in results] == ["success", "success", "skipped"]


def test_cancel_request_at_hold_boundary_wins(make_session, pki, gates):
    admin = staged(make_session, pki, "w1.example.internal")
    canary = gates("canary.example.internal")
    deploy(admin)
    canary.wait()
    assert deployer.request_cancel(1, "admin")  # 0단계의 마지막 묶음이 도는 사이
    canary.release.set()
    status, message, results = wait_finished(1)
    assert status == "cancelled" and message == "사용자가 중단했다."
    assert [s for _, s in results] == ["success", "skipped", "skipped"]
    assert audits("deploy.hold") == []


def test_cancel_racing_with_hold_write_wins(make_session, pki, monkeypatch):
    """단계 사이에서 멈춘다고 기록하는 바로 그때 온 중단 요청도 사라지지 않는다 (_finish 가 한 트랜잭션에서 본다)."""
    admin = staged(make_session, pki, "w1.example.internal")
    original_finish = deployer._finish

    def finish(dep_id, final_status, message):
        if final_status == "held":
            assert deployer.request_cancel(dep_id, "operator")
        return original_finish(dep_id, final_status, message)

    monkeypatch.setattr(deployer, "_finish", finish)
    deploy(admin)
    status, message, results = wait_finished(1)
    assert status == "cancelled" and message == "사용자가 중단했다."
    assert [s for _, s in results] == ["success", "skipped", "skipped"]
    state = row(1)
    assert state["held_at"] is None and state["finished_at"] is not None
    assert audits("deploy.hold") == [] and audits("deploy.finish") == [("admin", "배포 #1: cancelled")]


# ---------- 승인 대기 중 다른 배포 ----------

def test_new_deployment_and_retry_refused_while_held(make_session, pki, settings):
    admin = staged(make_session, pki, "w1.example.internal")
    set_fail("w1.example.internal", True)
    deploy(admin, approval=False)
    assert wait_finished(1)[0] == "failed"
    set_fail("w1.example.internal", False)
    deploy(admin)
    assert wait_finished(2)[0] == "held"
    with pytest.raises(deployer.DeployError) as exc:
        deployer.start_deployment(settings, master(admin), 1, "admin")
    assert str(exc.value) == "승인 대기 중인 배포가 있다 (#2). 그 배포를 진행하거나 중단한 뒤 시작할 것."
    assert deploy(admin).headers["location"] == "/certs/1"
    assert ("error", str(exc.value)) in _flashes(page(admin, "/certs/1"))
    with pytest.raises(deployer.DeployError, match="승인 대기 중인 배포다"):
        deployer.start_retry(settings, master(admin), 2, "admin", include_skipped=True)
    with pytest.raises(deployer.DeployError):
        deployer.start_retry(settings, master(admin), 1, "admin")
    with db.session_scope() as sess:
        status = deployer.retry_status(sess, sess.get(Deployment, 2))
    assert status["allowed"] is False and "승인 대기 중인 배포다" in status["reason"]
    assert 'action="/deployments/2/retry"' not in page(admin, "/deployments/2")
    with db.session_scope() as sess:
        assert len(sess.scalars(select(Deployment)).all()) == 2


# ---------- 허브 재시작·종료 ----------

def test_restart_leaves_held_untouched(make_session, pki, settings):
    admin = held_run(make_session, pki, "w1.example.internal")
    before = row(1)
    with db.session_scope() as sess:  # 강제 종료로 '진행 중'으로 남은 다른 기록은 예전처럼 정리한다
        stuck = Deployment(version_id=1, started_by="admin", status="running")
        sess.add(stuck)
        sess.flush()
        stuck_id = stuck.id
    deployer.recover_interrupted()
    assert row(1) == before
    assert row(stuck_id)["status"] == "interrupted"
    create_app(settings)  # 허브를 다시 켠다
    assert row(1) == before
    deployer.continue_deployment(settings, master(admin), 1, "admin")
    assert wait_finished(1)[0] == "held"


def test_shutdown_at_stage_boundary_prefers_held(make_session, pki, settings, gates):
    admin = staged(make_session, pki, "w1.example.internal", stage2=())
    canary = gates("canary.example.internal")
    deploy(admin)
    canary.wait()
    stop = begin_shutdown(deployer.shutdown, 45)
    canary.release.set()
    assert stop.join() == "drained"
    status, message, results = wait_finished(1)
    assert status == "held" and message == "0단계까지 끝났다. 다음 1단계(대상 1대)는 승인을 기다린다."
    assert [s for _, s in results] == ["success", "pending"]
    deployer.reset_lifecycle()  # 허브가 다시 켜졌다
    deployer.continue_deployment(settings, master(admin), 1, "admin")
    assert wait_finished(1)[0] == "success"


def test_shutdown_right_after_continue_returns_to_held(make_session, pki, settings, monkeypatch):
    """승인 뒤 첫 묶음 앞에서 허브 종료가 시작되면, 대상에 손대지 않았으니 '허브 종료로 멈춤' 대신 다시 승인 대기로 둔다."""
    admin = held_run(make_session, pki, "w1.example.internal")
    names, _ = record_runs(monkeypatch)
    original_check = deployer._is_cancelling

    def check(dep_id):
        deployer._shutdown.set()  # 종료가 시작됐다 (확인을 통과한 뒤)
        return original_check(dep_id)

    monkeypatch.setattr(deployer, "_is_cancelling", check)
    try:
        deployer.continue_deployment(settings, master(admin), 1, "admin")
    except deployer.DeployError as exc:  # 스레드가 먼저 종료를 켰으면 사람에게는 시작하지 않았다고 알린다
        assert str(exc) == deployer.SHUTTING_DOWN_MESSAGE
    status, message, results = wait_finished(1)
    join_runs()
    assert status == "held" and message == "0단계까지 끝났다. 다음 1단계(대상 1대)는 승인을 기다린다."
    assert [s for _, s in results] == ["success", "pending", "pending"]
    assert names == []
    assert leftover_workdirs(settings) == []


def test_shutdown_between_batches_of_resumed_stage_interrupts(make_session, pki, settings, gates):
    """이어 간 단계의 묶음 사이에서 종료가 오면 예전처럼 '허브 종료로 멈춤'이다 (승인 대기로 되돌리지 않는다:
    그 단계의 일부는 이미 배포했다)."""
    admin = held_run(make_session, pki, "w1.example.internal", "w2.example.internal")
    w1 = gates("w1.example.internal")
    deployer.continue_deployment(dataclasses.replace(settings, batch_size=1), master(admin), 1, "admin")
    w1.wait()
    stop = begin_shutdown(deployer.shutdown, 45)
    w1.release.set()
    assert stop.join() == "drained"
    status, message, results = wait_finished(1)
    assert status == "interrupted" and message == deployer._INTERRUPTED_MESSAGE.format(stage=1)
    assert dict(results) == {"canary.example.internal": "success", "w1.example.internal": "success",
                             "w2.example.internal": "skipped", "core.example.internal": "skipped"}
    assert len(audits("deploy.hold")) == 1


# ---------- 점검·알림 ----------

@pytest.fixture()
def database(settings):
    db.init(settings.db_url)
    return settings


def add_held(sess, version, results, held_hours: float = 1.0) -> Deployment:
    """승인 대기 중인 배포. results: [(대상, 결과 상태)]"""
    dep = Deployment(version_id=version.id, started_by="t", status="held", stage_approval=True,
                     held_at=utcnow() - timedelta(hours=held_hours))
    sess.add(dep)
    sess.flush()
    for target, status in results:
        sess.add(DeploymentResult(deployment_id=dep.id, target_id=target.id, target_name=target.name,
                                  stage=target.stage, status=status))
    sess.flush()
    return dep


def test_held_does_not_suppress_alerts(database, monkeypatch):
    monkeypatch.setattr(monitor.deployer, "scan_targets", lambda s: None)
    with db.session_scope() as sess:
        version = add_version(sess, FP_NEW, 5)
        target = add_monitored(sess, "down.x", error="TimeoutError: timed out")
        add_held(sess, version, [(target, "pending")])
    summary = monitor.run_cycle(database)
    assert "새 알림 2건" in summary
    with db.session_scope() as sess:
        assert {a.kind for a in sess.scalars(select(Alert))} == {"cert-expiry", "unreachable"}


def test_mismatch_rule_while_held(database):
    """승인 대기 중인 배포가 성공한 대상만 그 배포의 인증서를 써도 된다. 나머지는 가장 최근에 끝난 배포가 기준이다."""
    with db.session_scope() as sess:
        old = add_version(sess, FP_OLD, 80)
        new = add_version(sess, FP_NEW, 80)
        sess.add(Deployment(version_id=old.id, started_by="t", status="success"))
        sess.flush()
        done = add_monitored(sess, "done.x", FP_NEW, days_left=80)  # 승인 대기 배포가 성공: 정상
        waiting = add_monitored(sess, "waiting.x", FP_OLD, days_left=80)  # 아직 대기: 옛 인증서가 정상
        early = add_monitored(sess, "early.x", FP_NEW, days_left=80)  # 대기인데 벌써 새 인증서: 불일치
        renamed = add_monitored(sess, "renamed.x", FP_NEW, days_left=80)  # 결과의 이름이 다르다: 불일치
        add_held(sess, new, [(done, "success"), (waiting, "pending"), (early, "pending"),
                             (renamed, "success")])
        sess.flush()
        for res in sess.scalars(select(DeploymentResult).where(DeploymentResult.target_name == "renamed.x")):
            res.target_name = "old-name.x"
        found = monitor.evaluate(sess, utcnow())
    assert sorted((c.kind, c.subject) for c in found) == [("mismatch", "early.x"), ("mismatch", "renamed.x")]
    assert all("배포 #1 " in c.message for c in found)


def test_long_hold_alert_opens_and_resolves(database, monkeypatch):
    monkeypatch.setattr(monitor.deployer, "scan_targets", lambda s: None)
    with db.session_scope() as sess:
        version = add_version(sess, FP_NEW, 80)
        canary = add_monitored(sess, "canary.x", FP_NEW, days_left=80)
        canary.stage = 0
        rest = [add_monitored(sess, f"w{i}.x", FP_NEW, days_left=80) for i in (1, 2)]
        for target in rest:
            target.stage = 1
        dep = add_held(sess, version, [(canary, "success")] + [(t, "pending") for t in rest], held_hours=25)
        dep_id, held_at = dep.id, dep.held_at
        now = utcnow()
        found = monitor.evaluate(sess, now, hold_alert_hours=24)
        assert monitor.evaluate(sess, now) == []  # 기본은 끔 (설정값을 넘길 때만)
        assert monitor.evaluate(sess, now, hold_alert_hours=0) == []
        assert monitor.evaluate(sess, now, hold_alert_hours=26) == []
    assert [(c.key, c.kind, c.subject) for c in found] == [
        (f"deploy-held:{dep_id}:{held_at.isoformat()}", "deploy-held", f"배포 #{dep_id}")
    ]
    message = found[0].message
    assert fmt(held_at) in message and "다음 1단계(대상 2대)" in message
    assert "다음 단계를 진행하거나 배포를 중단할 것" in message

    settings = dataclasses.replace(database, hold_alert_hours=24)
    assert "새 알림 1건" in monitor.run_cycle(settings)
    assert "새 알림 0건, 해소 0건" in monitor.run_cycle(settings)  # 같은 알림을 다시 열지 않는다
    with db.session_scope() as sess:
        alert = sess.scalar(select(Alert))
        assert alert.kind == "deploy-held" and alert.resolved_at is None
    assert deployer.request_cancel(dep_id, "admin")  # 승인 대기에서 벗어났다
    assert "해소 1건" in monitor.run_cycle(settings)
    with db.session_scope() as sess:
        assert sess.scalar(select(Alert)).resolved_at is not None
    assert monitor.KIND_LABELS["deploy-held"] == "승인 대기 오래됨"


def test_each_hold_gets_its_own_long_hold_alert(database, monkeypatch):
    """단계마다 멈춘 것은 각각 새 알림이다. 사이 점검이 진행 중이라 건너뛰었어도, 다음 멈춤이 오래 가면 다시 알린다."""
    monkeypatch.setattr(monitor.deployer, "scan_targets", lambda s: None)
    sent = []
    monkeypatch.setattr(monitor, "deliver", lambda settings, channel, subject, body, *, what: sent.append(subject))
    settings = dataclasses.replace(database, hold_alert_hours=4, webhook_url="https://hook.invalid/x")
    with db.session_scope() as sess:
        dep_id = add_held(sess, add_version(sess, FP_NEW, 80), [], held_hours=5).id
    assert "새 알림 1건" in monitor.run_cycle(settings) and len(sent) == 1
    with db.session_scope() as sess:  # 다음 단계 진행: 그동안 점검은 알림 판단을 건너뛴다
        sess.execute(update(Deployment).where(Deployment.id == dep_id).values(status="running", held_at=None))
    assert "건너뛰었다" in monitor.run_cycle(settings)
    with db.session_scope() as sess:  # 다음 단계를 마치고 다시 멈췄고, 점검 전에 이미 4시간을 넘겼다
        sess.execute(update(Deployment).where(Deployment.id == dep_id)
                     .values(status="held", held_at=utcnow() - timedelta(hours=6)))
    assert "새 알림 1건, 해소 1건" in monitor.run_cycle(settings)
    assert len(sent) == 2
    with db.session_scope() as sess:
        alerts = sess.scalars(select(Alert).order_by(Alert.id)).all()
        assert [a.resolved_at is not None for a in alerts] == [True, False]
        assert {(a.kind, a.subject) for a in alerts} == {("deploy-held", f"배포 #{dep_id}")}


def test_huge_hold_hours_do_not_stop_other_alerts(database, monkeypatch):
    """설정 검사를 거치지 않은 아주 큰 값도 점검 전체를 멈추지 않는다 (timedelta 의 OverflowError)."""
    monkeypatch.setattr(monitor.deployer, "scan_targets", lambda s: None)
    with db.session_scope() as sess:
        version = add_version(sess, FP_NEW, 5)
        target = add_monitored(sess, "down.x", error="TimeoutError: timed out")
        add_held(sess, version, [(target, "pending")], held_hours=24 * 365)
    assert "새 알림 2건" in monitor.run_cycle(dataclasses.replace(database, hold_alert_hours=10**12))
    with db.session_scope() as sess:
        assert {a.kind for a in sess.scalars(select(Alert))} == {"cert-expiry", "unreachable"}


def test_monitor_cycle_racing_continue_opens_no_false_mismatch(database, monkeypatch):
    """점검이 배포 상태를 읽은 바로 뒤 다음 단계 진행이 확정돼도, 승인 대기 배포가 이미 바꾼 서버를 불일치로 알리지
    않는다 (진행 중·승인 대기를 한 번에 읽는다)."""
    monkeypatch.setattr(monitor.deployer, "scan_targets", lambda s: None)
    with db.session_scope() as sess:
        old = add_version(sess, FP_OLD, 80)
        new = add_version(sess, FP_NEW, 80)
        sess.add(Deployment(version_id=old.id, started_by="t", status="success"))
        sess.flush()
        done = add_monitored(sess, "done.x", FP_NEW, days_left=80)
        waiting = add_monitored(sess, "waiting.x", FP_OLD, days_left=80)
        held_id = add_held(sess, new, [(done, "success"), (waiting, "pending")]).id
    me = threading.current_thread()
    fired = {}

    def press():
        with db.session_scope() as sess:
            fired["rows"] = sess.execute(
                update(Deployment).where(Deployment.id == held_id, Deployment.status == "held")
                .values(status="running", held_at=None)
            ).rowcount

    def continue_right_after(conn, cursor, statement, parameters, context, executemany):
        if (threading.current_thread() is me and "at" not in fired
                and statement.startswith("SELECT deployment.id") and "deployment.status IN" in statement):
            fired["at"] = statement
            other = threading.Thread(target=press)
            other.start()
            other.join(10)

    event.listen(db._engine, "after_cursor_execute", continue_right_after)
    try:
        summary = monitor.run_cycle(database)
    finally:
        event.remove(db._engine, "after_cursor_execute", continue_right_after)
    assert fired.get("rows") == 1
    assert "새 알림 0건" in summary
    with db.session_scope() as sess:
        assert sess.scalars(select(Alert)).all() == []


def test_hold_alert_off_when_zero(database, monkeypatch):
    monkeypatch.setattr(monitor.deployer, "scan_targets", lambda s: None)
    with db.session_scope() as sess:
        version = add_version(sess, FP_NEW, 80)
        add_held(sess, version, [], held_hours=24 * 30)
    assert "새 알림 0건" in monitor.run_cycle(dataclasses.replace(database, hold_alert_hours=0))


def test_hold_alert_label_on_pages(make_session):
    admin = make_session()
    with db.session_scope() as sess:
        sess.add(Alert(key="deploy-held:1", kind="deploy-held", subject="배포 #1", message="m"))
    assert "승인 대기 오래됨" in page(admin, "/alerts")
    assert "승인 대기 오래됨" in page(admin, "/status")


# ---------- 화면 ----------

def _checkbox(html: str, action: str) -> str:
    form = re.search(r'<form method="post" action="%s".*?</form>' % re.escape(action), html, re.S).group(0)
    return re.search(r'<input type="checkbox" name="stage_approval"[^>]*>', form).group(0)


@pytest.mark.parametrize("settings, checked", [({}, True), ({"stage_approval_default": False}, False)],
                         indirect=["settings"], ids=["default-on", "off"])
def test_checkbox_default_follows_setting(make_session, pki, settings, checked):
    admin = staged(make_session, pki, "w1.example.internal")
    set_fail("w1.example.internal", True)
    assert ("checked" in _checkbox(page(admin, "/certs/1"), "/certs/1/deploy")) is checked
    deploy(admin, approval=False)
    assert wait_finished(1)[0] == "failed"
    assert ("checked" in _checkbox(page(admin, "/deployments/1"), "/deployments/1/retry")) is checked
    # 다시 배포도 체크박스를 따른다
    set_fail("w1.example.internal", False)
    resp = admin.post("/deployments/1/retry", {"include_skipped": "on", "stage_approval": "on"},
                      token_from="/deployments/1")
    assert resp.headers["location"] == "/deployments/2"
    status, message, _ = wait_finished(2)
    assert status == "held" and message.startswith("1단계까지 끝났다. 다음 2단계")
    assert row(2)["approval"] is True and audits("deploy.retry")[0][1].endswith(", 단계마다 승인")


def test_continue_route_needs_role_and_csrf(make_session, pki):
    admin = held_run(make_session, pki, "w1.example.internal")
    viewer = make_session("viewer")
    assert viewer.post("/deployments/1/continue", token_from="/deployments/1").status_code == 403
    resp = admin.client.post("/deployments/1/continue", data={}, follow_redirects=False)
    assert resp.status_code == 403
    resp = admin.client.post("/deployments/1/continue", data={"csrf": "forged"}, follow_redirects=False)
    assert resp.status_code == 403
    assert viewer.post("/deployments/1/cancel", token_from="/deployments/1").status_code == 403
    assert row(1)["status"] == "held" and audits("deploy.continue") == []
    assert admin.post(f"/deployments/{2**31}/continue").status_code == 422


def test_held_page(make_session, pki):
    admin = held_run(make_session, pki, "w1.example.internal", "w2.example.internal")
    html = page(admin, "/deployments/1")
    assert '<span class="tag warn">승인 대기</span>' in html
    assert "0단계까지 끝, 다음 1단계 2대 (남은 대상 모두 3대) · " in html
    assert 'action="/deployments/1/continue"' in html and "다음 단계 진행</button>" in html
    with db.session_scope() as sess:
        held_at = sess.get(Deployment, 1).held_at
    assert continue_fields(admin) == {"hold": f"1@{held_at.isoformat()}"}  # 이 승인 대기에만 듣는다
    assert ('data-confirm="1단계 대상 2대에 이 인증서(버전 #1)를 배포한다. 먼저 0단계 서버(시험 서버 포함)에서 '
            '새 인증서가 제대로 쓰이는지 확인할 것. 계속할까?"') in html
    assert "0단계까지 배포를 마치고 멈췄다. 0단계 서버에서 새 인증서가 제대로 쓰이는지 확인한 뒤" in html
    assert 'action="/deployments/1/cancel"' in html
    assert 'http-equiv="refresh"' not in html and "3초마다" not in html
    assert 'action="/deployments/1/retry"' not in html and "다시 배포 불가" not in html
    assert "<script>" not in html and "style=" not in html
    viewer = make_session("viewer")
    seen = page(viewer, "/deployments/1")
    assert "승인 대기" in seen and "0단계까지 끝, 다음 1단계 2대" in seen
    assert 'action="/deployments/1/continue"' not in seen and 'action="/deployments/1/cancel"' not in seen


@pytest.mark.parametrize("role", ["admin", "operator", "viewer"])
def test_dashboard_notice(make_session, pki, role):
    held_run(make_session, pki, "w1.example.internal")
    html = page(make_session(role), "/status")
    assert '승인 대기 중인 배포: <a href="/deployments/1">배포 #1</a>' in html
    assert "0단계까지 끝났다. 다음 1단계(대상 1대)는 승인을 기다린다" in html


def test_dashboard_without_held_has_no_notice(make_session, pki):
    admin = staged(make_session, pki, "w1.example.internal")
    deploy(admin, approval=False)
    wait_finished(1)
    assert "승인 대기 중인 배포" not in page(admin, "/status")


# ---------- 옛 DB, 설정 ----------

@pytest.mark.sqlite_only  # 옛 SQLite 파일 DB 에 열 더하기
def test_old_database_gets_hold_columns(tmp_path):
    assert sqlite3.sqlite_version_info >= (3, 23)  # ADD COLUMN ... DEFAULT FALSE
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
    columns = {c["name"]: c for c in inspect(db._engine).get_columns("deployment")}
    assert str(columns["stage_approval"]["type"]) == "BOOLEAN" and not columns["stage_approval"]["nullable"]
    assert str(columns["held_at"]["type"]) == "TIMESTAMP"
    with db.session_scope() as sess:
        old = sess.get(Deployment, 1)
        assert old.stage_approval is False and old.held_at is None
        old.held_at = utcnow()
    with db.session_scope() as sess:
        assert sess.get(Deployment, 1).held_at is not None


def test_settings(monkeypatch):
    for name in ("CERTHUB_STAGE_APPROVAL", "CERTHUB_HOLD_ALERT_HOURS"):
        monkeypatch.delenv(name, raising=False)
    loaded = load_settings()
    assert loaded.stage_approval_default is True and loaded.hold_alert_hours == 24
    for raw, expected in (("0", False), ("false", False), ("No", False), (" off ", False),
                          ("1", True), ("TRUE", True), ("yes", True), ("on", True), ("", True), ("  ", True)):
        monkeypatch.setenv("CERTHUB_STAGE_APPROVAL", raw)
        assert load_settings().stage_approval_default is expected, raw
    monkeypatch.setenv("CERTHUB_STAGE_APPROVAL", "maybe")
    with pytest.raises(ValueError, match="CERTHUB_STAGE_APPROVAL 는 1 또는 0 이어야 한다"):
        load_settings()
    monkeypatch.delenv("CERTHUB_STAGE_APPROVAL")
    for raw, expected in (("48", 48), ("0", 0), ("-3", 0), ("", 24), ("87600", 87600)):
        monkeypatch.setenv("CERTHUB_HOLD_ALERT_HOURS", raw)
        assert load_settings().hold_alert_hours == expected, raw
    monkeypatch.setenv("CERTHUB_HOLD_ALERT_HOURS", "하루")
    with pytest.raises(ValueError, match="CERTHUB_HOLD_ALERT_HOURS 는 정수여야 한다"):
        load_settings()
    monkeypatch.setenv("CERTHUB_HOLD_ALERT_HOURS", "87601")
    with pytest.raises(ValueError, match=r"^CERTHUB_HOLD_ALERT_HOURS 는 0~87600 이어야 한다 \(지금 87601\)$"):
        load_settings()
    monkeypatch.setenv("CERTHUB_HOLD_ALERT_HOURS", "9" * 60)
    with pytest.raises(ValueError, match=r"\(지금 9{40}…\)$"):
        load_settings()


@pytest.mark.parametrize("name, raw", [("CERTHUB_STAGE_APPROVAL", "maybe"),
                                       ("CERTHUB_HOLD_ALERT_HOURS", "99999999999")])
def test_bad_hold_setting_refuses_start(settings, monkeypatch, capsys, name, raw):
    monkeypatch.setenv("CERTHUB_DATA_DIR", str(settings.data_dir))
    monkeypatch.setenv(name, raw)
    with pytest.raises(SystemExit) as info:
        create_app()
    assert info.value.code == 3
    assert name in capsys.readouterr().err
    with pytest.raises(SystemExit) as info:
        cli._settings_or_exit()
    assert info.value.code == 2
    assert name in capsys.readouterr().err
