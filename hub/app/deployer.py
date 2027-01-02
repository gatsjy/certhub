"""배포 실행: 단계별·묶음별로 대상에 인증서를 설치하고 검증한다."""
from __future__ import annotations

import logging
import math
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

import yaml
from sqlalchemy import case, func, select, update
from sqlalchemy.exc import SQLAlchemyError

from . import certs, crypto, db, logsafe, script_settings, scripts
from . import targets as target_rules
from .config import Settings
from .models import (
    CertVersion, Credential, Deployment, DeploymentResult, DeploymentScript, Target, utcnow,
)
from .status import SCOPE_LABELS, stale_targets
from .timefmt import fmt
from .verify import fetch_served

# 대상별 실행 출력을 담는 지역 변수 이름이 log 라서 logger 로 부른다
logger = logging.getLogger("certhub.deployer")

_start_lock = threading.Lock()


class DeployError(RuntimeError):
    pass


class DeploymentNotFound(DeployError):
    pass


# ---------- 정상 종료 ----------
# 허브가 종료 신호를 받으면(docker compose stop·restart·up -d, Docker 의 live-restore 가 꺼진 서버의 재부팅)
# 새 배포·새 묶음·새 플레이북을 시작하지 않고, 이미 시작한 플레이북이 끝나기를 CERTHUB_SHUTDOWN_TIMEOUT 초까지
# 기다린다(shutdown). 그래도 남거나 SIGINT 를 받으면 강제로 끝내고 기록한다. live-restore 가 켜져 있으면 Docker 는
# 멈출 때 컨테이너를 그대로 두므로, 재부팅은 허브와 플레이북을 함께 끊는다 (기다리지 못한다). 플레이북은 따로 세션으로 띄우므로(start_new_session) 허브가 받은 신호를 받지
# 않고 기다리는 동안 돈다. 이 상태는 프로세스에 하나다 (create_app 이 reset_lifecycle 로 되돌린다).

SHUTTING_DOWN_MESSAGE = "허브가 종료 중이라 새 배포를 시작하지 않는다. 허브가 다시 켜진 뒤 시작할 것."
_RETRY_SHUTTING_DOWN = "허브가 종료 중이다. 허브가 다시 켜진 뒤 다시 배포할 것."
_INTERRUPTED_MESSAGE = (
    "허브 종료(정지·재시작·서버 재부팅)로 {stage}단계에서 멈췄다. 이미 플레이북을 시작한 대상은 끝까지 "
    "마쳤고, 남은 대상은 건너뛰었다. 허브가 다시 켜진 뒤 이 화면의 다시 배포로 이어 갈 것."
)
_NOT_STARTED_MESSAGE = (
    "허브 종료가 시작돼 배포를 시작하지 않았다. 대상에는 손대지 않았다. "
    "허브가 다시 켜진 뒤 이 화면의 다시 배포로 보낼 것."
)
_FORCED_MESSAGE = (
    "허브 종료: {why} 플레이북을 강제로 끝냈다. 실패로 표시된 대상은 설치·reload 도중 끊겼을 수 있고 "
    "복구 단계는 돌지 않았다. 대상별 기록에 적힌 파일을 점검한 뒤 다시 배포할 것."
)
_KILLED_NOTE = "[허브] 허브 종료로 플레이북을 강제로 끝냈다 (복구 단계 없음). {check} 아래 기록은 끊긴 곳까지다."
# 플레이북 출력에 찍히는 작업 이름 (poc/roles/cert_script/tasks/main.yml). 접속이 끊긴 때를 가린다 (_lost_note)
_SENT_TASK = "[cert_script : 스크립트와 암호 파일 보내기]"
_RUN_TASK = "[cert_script : 스크립트 실행 (deploy)]"
_CLEAN_TASK = "[cert_script : 보낸 파일(개인키, 암호 포함) 지우기]"
_NOT_STARTED_NOTE = "[허브] 허브 종료 중이라 플레이북을 시작하지 않았다. 대상은 바뀌지 않았다."
_RECOVERED_MESSAGE = "허브 재시작으로 중단됨. 대상별 상태를 점검할 것."
# 단계마다 승인 받기 (held)
_HELD_MESSAGE = "{done}단계까지 끝났다. 다음 {next}단계(대상 {count}대)는 승인을 기다린다."
_HELD_CANCEL_MESSAGE = "승인 대기 중 사용자가 중단했다. 나머지 대상은 건너뛰었다."
_HELD_BLOCK_MESSAGE = "승인 대기 중인 배포가 있다 (#{id}). 그 배포를 진행하거나 중단한 뒤 시작할 것."
_NOT_HELD_MESSAGE = "승인 대기 중인 배포가 아니다."
_STALE_HOLD_MESSAGE = "화면이 오래됐다. 지금 승인 대기 단계를 확인한 뒤 다시 진행할 것."

_shutdown = threading.Event()  # 종료가 시작됐다: 새 배포·새 묶음·새 플레이북을 시작하지 않는다
_force = threading.Event()  # 기다릴 시간이 지났다: 돌던 플레이북을 강제로 끝냈다
_force_requested = threading.Event()  # 강제 종료 신호(종료 중의 SIGINT): 더 기다리지 않는다
_shutdown_done = threading.Event()
_shutdown_lock = threading.Lock()
_shutdown_state: dict = {}  # started (monotonic), timeout (초), result
_runs: dict[int, threading.Thread] = {}  # 이 프로세스에서 도는 배포 스레드 (배포 ID -> 스레드)
_runs_lock = threading.Lock()
_procs: set = set()  # 돌고 있는 플레이북 (subprocess.Popen)
_force_killed: set = set()  # 종료하며 강제로 끝낸 플레이북
_procs_lock = threading.Lock()
# 종료가 이미 확인을 통과한 배포 시작(_start_lock)을 기다리는 최소 시간(초). 기다릴 시간이 더 길면 그만큼.
_START_BARRIER_WAIT = 10
# 강제로 끝낸 뒤 배포 스레드가 결과를 적기를 기다리는 시간(초)
_FORCE_RECORD_WAIT = 10
# 그래도 남은 배포를 대신 기록할 때 기다리는 시간(초)
_FORCE_WRITE_WAIT = 5
# 종료 감사 기록을 쓸 때 기다리는 시간(초). DB 가 바빠도 종료가 그만큼만 늦어진다
_AUDIT_WAIT = 2.0


def shutting_down() -> bool:
    return _shutdown.is_set()


def shutdown_seconds_left() -> int | None:
    """종료 중이면 돌던 플레이북을 강제로 끝낼 때까지 남은 초(화면 안내), 아니면 None."""
    if not _shutdown.is_set():
        return None
    started = _shutdown_state.get("started")
    if started is None:
        return 0
    return max(0, math.ceil(started + _shutdown_state.get("timeout", 0) - time.monotonic()))


def active_deployments() -> list[int]:
    """이 프로세스에서 돌고 있는 배포 ID."""
    return [dep_id for dep_id, _ in _live_runs()]


def request_force() -> None:
    """더 기다리지 않고 돌던 플레이북을 강제로 끝내게 한다 (종료 중에 받은 SIGINT, serve.HubServer).

    신호 처리기에서 부르므로 Event 만 켠다 (잠금·기록·스레드 없음).
    """
    _force_requested.set()


def reset_lifecycle() -> None:
    """종료 상태를 처음으로 되돌린다 (create_app, 시험 정리). 돌고 있는 배포 스레드는 그대로 두고, 끝난 것만 지운다."""
    for flag in (_shutdown, _force, _force_requested, _shutdown_done):
        flag.clear()
    _shutdown_state.clear()
    with _procs_lock:
        _force_killed.clear()
    _live_runs()


def _live_runs() -> list[tuple[int, threading.Thread]]:
    """돌고 있는(또는 막 띄우는) 배포 스레드 [(배포 ID, 스레드)]. 끝난 스레드는 목록에서 지운다.

    _launch 는 스레드를 등록한 뒤에 띄우므로, 아직 띄우지 않은 스레드(ident 없음)는 끝난 것으로 보지 않는다.
    """
    with _runs_lock:
        for dep_id, thread in list(_runs.items()):
            if thread.ident is not None and not thread.is_alive():
                del _runs[dep_id]
        return sorted(_runs.items())


def _wait_runs(deadline: float, *, until_force: bool = True) -> bool:
    """배포 스레드가 모두 끝나면 True. deadline(monotonic)이 지나거나 (until_force 이면) 강제 종료 신호가 오면 False."""
    while True:
        alive = [thread for _, thread in _live_runs()]
        if not alive:
            return True
        if until_force and _force_requested.is_set():
            return False
        left = deadline - time.monotonic()
        if left <= 0:
            return False
        if alive[0].ident is None:  # 아직 띄우는 중
            time.sleep(min(0.05, left))
        else:
            alive[0].join(min(0.2, left))


def _wait_start_lock(deadline: float) -> None:
    """이미 확인을 통과한 배포 시작이 기록과 스레드 등록을 마칠 때까지 기다린다 (_start_lock).

    시작은 잠금을 잡은 채 기록을 확정하고 스레드를 등록하므로, 잠금을 한 번 잡았다 놓으면 그 배포도 기다릴
    목록에 들어 있다. DB 가 오래 바빠 그때까지 잡지 못하면 그대로 간다: 그 배포가 '진행 중'으로 남으면 다음
    시작 때 recover_interrupted 가 정리한다.
    """
    until = max(deadline, time.monotonic() + _START_BARRIER_WAIT)
    while not _start_lock.acquire(timeout=0.2):
        if _force_requested.is_set() or time.monotonic() >= until:
            logger.warning("허브 종료: 시작 중인 배포를 기다리지 못했다 (DB 사용 중). 다음 시작 때 정리한다.")
            return
    _start_lock.release()


def _audit_quietly(action: str, detail: str) -> None:
    """종료 감사 기록. DB 가 바쁘거나 오류가 나도 종료를 막지 않는다 (_AUDIT_WAIT 초까지만 기다린다)."""

    def write() -> None:
        try:
            with db.session_scope() as sess:
                db.audit(sess, "system", action, detail)
        except Exception as exc:
            logger.warning("감사 기록을 남기지 못했다 (%s): %s", action, type(exc).__name__)

    writer = threading.Thread(target=write, name="shutdown-audit", daemon=True)
    try:
        writer.start()
    except RuntimeError:  # 스레드를 더 띄울 수 없다
        write()
        return
    writer.join(_AUDIT_WAIT)


def _forced_message() -> str:
    if _force_requested.is_set():
        why = "강제 종료 신호(SIGINT)를 받아 기다리지 않고"
    else:
        why = f"{_shutdown_state.get('timeout', 0):g}초 안에 돌던 묶음이 끝나지 않아"
    return _FORCED_MESSAGE.format(why=why)


def shutdown(timeout: float) -> str:
    """허브 종료: 새 배포·새 묶음·새 플레이북을 막고, 돌던 배포를 timeout 초까지 기다린다.

    돌려주는 값: 'idle' (돌던 배포 없음), 'drained' (모두 멈췄다), 'forced' (강제로 끝냈다).
    여러 번 불러도 된다. 두 번째부터는 첫 결과를 돌려준다.
    """
    with _shutdown_lock:
        if _shutdown_done.is_set():
            return _shutdown_state["result"]
        timeout = max(0, timeout)
        started = time.monotonic()
        deadline = started + timeout
        _shutdown_state.update(started=started, timeout=timeout)
        _shutdown.set()
        _wait_start_lock(deadline)
        ids = active_deployments()
        if not ids:
            result = "idle"
            logger.info("허브 종료: 돌던 배포가 없다")
        else:
            shown = ", ".join(f"#{dep_id}" for dep_id in ids)
            logger.warning("허브 종료: 배포 %s 의 돌던 묶음을 최대 %g초 기다린다", shown, timeout)
            _audit_quietly("hub.shutdown", f"배포 {shown}: 돌던 묶음을 최대 {timeout:g}초 기다린다")
            if _wait_runs(deadline):
                result = "drained"
                logger.info("허브 종료: 배포 %s: 돌던 묶음을 마치고 멈췄다", shown)
            else:
                _force_stop()
                result = "forced"
        _shutdown_state["result"] = result
        _shutdown_done.set()
        return result


def _kill_quietly(proc: subprocess.Popen) -> None:
    try:
        _kill_playbook(proc)
    except Exception:
        logger.exception("허브 종료: 플레이북을 끝내다 오류가 났다")


def _finish_quietly(dep_id: int, final_status: str, message: str) -> None:
    try:
        _finish(dep_id, final_status, message)
    except Exception:
        logger.exception("허브 종료: 배포 #%s: 끝난 상태를 기록하지 못했다", dep_id)


def _force_stop() -> None:
    """돌던 플레이북을 강제로 끝내고(시간 초과 때와 같은 _kill_playbook), 배포 스레드가 기록하기를 잠깐 기다린다.

    그래도 남은 배포(출력 통로를 쥔 프로세스, 멈춘 DB)는 따로 '실패'로 기록해 본다. 그것도 못 하면 다음 시작 때
    recover_interrupted 가 정리한다.
    """
    with _procs_lock:
        _force.set()
        killed = list(_procs)
        _force_killed.update(killed)
    why = "강제 종료 신호(SIGINT)를 받아" if _force_requested.is_set() else "기다릴 시간이 지나"
    logger.error("허브 종료: %s 플레이북 %d개를 강제로 끝낸다", why, len(killed))
    # 하나씩 끝내면 대상 수만큼 오래 걸린다. 시험이 바꿔 끼우는 deployer.ThreadPoolExecutor 는 쓰지 않는다.
    killers = []
    for proc in killed:
        killer = threading.Thread(target=_kill_quietly, args=(proc,), name="shutdown-kill", daemon=True)
        try:
            killer.start()
        except RuntimeError:  # 스레드를 더 띄울 수 없다
            _kill_quietly(proc)
            continue
        killers.append(killer)
    for killer in killers:
        killer.join(_STOP_TIMEOUT + 1)
    if not _wait_runs(time.monotonic() + _FORCE_RECORD_WAIT, until_force=False):
        message = _forced_message()
        for dep_id, _ in _live_runs():
            logger.error("허브 종료: 배포 #%s: 배포 스레드가 기록하지 않아 대신 실패로 기록한다", dep_id)
            writer = threading.Thread(
                target=_finish_quietly, args=(dep_id, "failed", message),
                name=f"shutdown-finish-{dep_id}", daemon=True,
            )
            try:
                writer.start()
            except RuntimeError:
                continue
            writer.join(_FORCE_WRITE_WAIT)
    _audit_quietly("hub.shutdown.forced", f"플레이북 {len(killed)}개를 강제로 끝냈다")


# 배포 임시 폴더 확인에 쓰는 함수. 시험에서 리눅스의 소유자·권한을 흉내 낼 수 있도록 모듈 값으로 둔다.
_lstat = os.lstat
_geteuid = getattr(os, "geteuid", lambda: -1)


def ensure_runtime_dir(runtime_dir: Path) -> None:
    """배포 임시 폴더(풀어 둔 개인키, 접속 암호가 든 인벤토리)를 만들고 허브 계정만 쓰는 폴더인지 확인한다.

    기본 위치 /dev/shm/certhub 는 누구나 쓰는 폴더 안의 정해진 이름이다. Docker 밖(systemd 등)에서 다른 계정이
    먼저 만들어 두면, mkdir 은 있는 폴더를 그대로 받으므로 그 계정이 배포 작업 폴더를 바꿔치기해 인벤토리를
    고쳐 쓸 수 있었다 (허브 계정으로 명령 실행). 리눅스에서는 폴더가 심볼릭 링크가 아닌 폴더이고, 허브 계정
    소유이며, 다른 계정에 권한이 없어야 한다. 아니면 DeployError. 허브가 시작할 때와 배포마다 부른다.
    """
    runtime_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not _POSIX:
        return
    info = _lstat(runtime_dir)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != _geteuid() or info.st_mode & 0o077:
        raise DeployError(
            f"배포 임시 폴더({runtime_dir})의 소유자나 권한이 맞지 않다 (허브 계정 소유, 다른 계정 권한 없음이어야 "
            "한다). 다른 계정이 만든 폴더일 수 있다. 확인해 지운 뒤 다시 시도하거나 CERTHUB_RUNTIME_DIR 을 허브 계정만 "
            "쓰는 폴더로 정할 것"
        )


def clean_runtime(runtime_dir: Path) -> int:
    """지난 실행이 남긴 배포 작업 폴더(runtime_dir/deploy-*: 풀어 둔 개인키)를 지운다. 지운 수를 돌려준다.

    허브가 배포 도중 강제로 끝나면 _run 의 정리가 돌지 않는다. Docker 의 /dev/shm 은 컨테이너와 함께
    사라지지만, 그 밖(data_dir/runtime)에서는 남는다. 허브가 시작할 때, 배포를 시작하기 전에 부른다.
    """
    try:
        found = [p for p in runtime_dir.glob("deploy-*") if p.is_dir() and not p.is_symlink()]
    except OSError:
        return 0
    removed = 0
    for path in found:
        shutil.rmtree(path, ignore_errors=True)
        if not path.exists():
            removed += 1
    if removed:
        logger.warning("지난 실행이 남긴 배포 작업 폴더 %d개를 지웠다", removed)
    return removed


def recover_interrupted() -> None:
    """허브가 배포 도중 꺼졌다면, 남은 '진행 중' 기록을 정리한다.

    정상 종료(shutdown)는 스스로 기록하므로, 여기 남는 것은 강제 종료·전원 차단·종료 대기 시간 초과 같은
    경우다. '허브 종료로 멈춤'으로 남기고, 돌던 대상은 설치됐는지 모르므로 실패로 둔다.
    중단 요청 중이던 배포는 '중단됨'으로 남겨, 사람이 멈춘 배포라는 것이 화면에 보이게 한다.
    승인 대기(held) 배포는 그대로 둔다: 돌던 스레드가 없고, 허브가 다시 켜진 뒤 사람이 진행하거나 중단한다.
    """
    with db.session_scope() as sess:
        stuck = sess.scalars(
            select(Deployment).where(Deployment.status.in_(("running", "cancelling")))
        ).all()
        for dep in stuck:
            if dep.status == "cancelling":
                dep.status = "cancelled"
                dep.message = "사용자가 중단을 요청한 뒤 허브 재시작으로 멈췄다. 대상별 상태를 점검할 것."
            else:
                dep.status = "interrupted"
                dep.message = _RECOVERED_MESSAGE
            dep.finished_at = utcnow()
            for res in dep.results:
                if res.status == "pending":
                    res.status, res.finished_at = "skipped", utcnow()
                elif res.status == "running":
                    res.status, res.finished_at = "failed", utcnow()
                    note = "[허브] 허브가 배포 도중 멈춰 결과를 기록하지 못했다. 설치됐는지 확인할 것."
                    res.log = f"{res.log}\n{note}" if res.log else note


def _ensure_idle(sess) -> None:
    running = sess.scalar(
        select(Deployment.id).where(Deployment.status.in_(("running", "cancelling")))
    )
    if running:
        raise DeployError(f"이미 진행 중인 배포가 있다 (#{running})")
    # 승인 대기 중인 배포도 끝난 것이 아니다. 그사이 다른 배포가 돌면 단계 순서와 불일치 판단이 섞인다.
    held = sess.scalar(select(Deployment.id).where(Deployment.status == "held").order_by(Deployment.id))
    if held:
        raise DeployError(_HELD_BLOCK_MESSAGE.format(id=held))


def _create_deployment(
    sess,
    version_id: int,
    username: str,
    targets: list[Target],
    *,
    retry_of: int | None = None,
    excluded: list[str] | None = None,
    left_out: list[str] | None = None,
    stage_approval: bool = False,
    scope: str | None = None,
) -> int:
    """배포 기록과 대상별 결과 행을 만든다. 반드시 _start_lock 을 잡은 채로 부른다.

    다시 배포일 때 원본에서 이번에 보내지 않는 대상 ("이름 (까닭)" 목록):
    excluded 는 규칙으로 뺀 대상(삭제·이름 변경·배포 제외), left_out 은 사람이 함께 보내지
    않기로 한 건너뛴 대상. 둘 다 새 배포 기록에 남긴다.
    stage_approval 이면 단계마다 멈추고 사람의 승인을 기다린다 (continue_deployment).
    scope: 새 배포의 범위 (SCOPES). 다시 배포는 None 이다.
    """
    _ensure_idle(sess)
    if sess.get(CertVersion, version_id) is None:
        raise DeployError("인증서 버전을 찾을 수 없다")
    excluded = excluded or []
    left_out = left_out or []
    dep = Deployment(
        version_id=version_id, started_by=username, status="running", retry_of=retry_of,
        retry_excluded="\n".join(excluded + left_out) or None, stage_approval=stage_approval,
        scope=scope if retry_of is None else None,
    )
    sess.add(dep)
    sess.flush()
    # 실행 순서는 결과 행 순서(id)를 따른다: 단계, 이름 순.
    for t in sorted(targets, key=lambda t: (t.stage, t.name)):
        sess.add(
            DeploymentResult(
                deployment_id=dep.id, target_id=t.id, target_name=t.name, stage=t.stage
            )
        )
    approval = ", 단계마다 승인" if stage_approval else ""
    if retry_of is None:
        label = SCOPE_LABELS.get(scope or "all", SCOPE_LABELS["all"])
        db.audit(
            sess, username, "deploy.start",
            f"배포 #{dep.id}, 버전 #{version_id}, 대상 {len(targets)}대, 범위: {label}{approval}",
        )
    else:
        detail = (
            f"배포 #{dep.id}, 원본 배포 #{retry_of}, 버전 #{version_id}, "
            f"대상 {len(targets)}대, 제외 {len(excluded)}대"
        )
        if excluded:
            detail += ": " + ", ".join(excluded)
        if left_out:
            detail += f", 함께 보내지 않은 건너뜀 {len(left_out)}대"
        db.audit(sess, username, "deploy.retry", detail + approval)
    return dep.id


def _refuse_if_shutting_down() -> None:
    if _shutdown.is_set():
        raise DeployError(SHUTTING_DOWN_MESSAGE)


def _launch(settings: Settings, master_key: bytes, dep_id: int, *, held_message: str | None = None) -> None:
    """배포 스레드를 띄운다. 반드시 _start_lock 을 잡은 채, 배포 기록을 확정한 뒤에 부른다.

    스레드를 띄우기 전에 _runs 에 넣는다: 종료(shutdown)는 _start_lock 을 한 번 잡았다 놓은 뒤 _runs 를 보므로
    이 배포를 놓치지 않는다. 기록을 확정하는 사이 종료가 시작됐으면 스레드는 그래도 띄운다. 첫 묶음 앞에서
    대상에 손대지 않고 '허브 종료로 멈춤'으로 끝낸다 (승인 뒤 이어 가던 배포는 다시 승인 대기로 둔다).
    사람에게는 시작하지 않았다고 알린다 (DeployError).
    held_message: 승인 대기에서 이어 가는 배포. 스레드를 띄우지 못하면 이 문구로 승인 대기로 되돌린다.
    """
    thread = threading.Thread(
        target=_run, args=(settings, master_key, dep_id), name=f"deploy-{dep_id}", daemon=True
    )
    with _runs_lock:
        _runs[dep_id] = thread
    try:
        thread.start()
    except Exception as exc:  # 스레드를 더 띄울 수 없다 (pids_limit 따위)
        with _runs_lock:
            _runs.pop(dep_id, None)
        reason = f"{type(exc).__name__}: {exc}"
        logger.error("배포 #%s: 배포 스레드를 띄우지 못했다: %s", dep_id, reason)
        # '진행 중'으로 남기면 허브를 다시 켤 때까지 모든 배포가 막힌다
        if held_message is not None:
            _finish(dep_id, "held", held_message)
            raise DeployError(
                f"다음 단계를 실행하지 못했다 ({reason}). 승인 대기로 되돌렸다. 잠시 뒤 다시 시도할 것."
            ) from exc
        _finish(dep_id, "failed", f"배포를 실행하지 못했다 ({reason}). 대상에는 손대지 않았다.")
        raise DeployError(f"배포를 실행하지 못했다 ({reason}). 잠시 뒤 다시 시도할 것.") from exc
    if _shutdown.is_set():
        raise DeployError(SHUTTING_DOWN_MESSAGE)


# 허용 규칙 위반으로 배포를 거부할 때 이름을 보여 줄 대상 수와 이름 길이 (안내 문구는 세션 쿠키에 담긴다)
_REFUSE_SHOWN = 10
_REFUSE_NAME_MAX = 60


def _pin_scripts(sess, settings: Settings, dep_id: int, targets: list[Target]) -> None:
    """이 배포가 쓸 스크립트의 지금 내용을 기록한다. 배포는 이 내용만 쓴다 (_pinned_policy).

    승인 대기에서 이어 갈 때도 부른다: 그사이 파일이 바뀌었으면 DeployError. 옛 내용으로 이어 가면 고친 까닭(대개
    스크립트가 틀렸다)을 무시하게 되고, 새 내용으로 이어 가면 시험 단계에서 확인하지 않은 스크립트가 나간다.
    관리자가 정한 것(scripts.Setting)도 함께 적는다. 그사이 기본값이 바뀌어 남은 대상에 넘길 값이 달라졌을 때도 같은
    까닭으로 거부한다. 제한 시간과 기다리는 시간은 바뀌어도 시작할 때의 것으로 이어 간다.
    """
    policy, before = target_rules.policy(settings), _pinned_policy(sess, settings, dep_id)
    pinned = {p.name: p.sha256 for p in sess.scalars(select(DeploymentScript).where(DeploymentScript.deployment_id == dep_id))}
    users: dict[str, list[Target]] = {}
    for t in targets:
        if t.type == "script":
            users.setdefault(t.params.get("script"), []).append(t)
    for name in sorted(users):
        script = policy.script(name)
        if script is None or script.problem:  # 규칙 확인(_refuse_rule_violations) 직후에 파일이 바뀌었다
            raise DeployError(f"스크립트 {name} 을 읽을 수 없다. 배포 스크립트 화면을 확인할 것.")
        if name not in pinned:
            sess.add(DeploymentScript(
                deployment_id=dep_id, name=name, sha256=script.sha256, content=script.content,
                settings_json=script_settings.pinned_text(script.setting),
            ))
        elif pinned[name] != script.sha256:
            raise DeployError(
                f"이 배포를 시작한 뒤 스크립트 {name} 이 바뀌었다. 이 배포를 중단하고 새로 배포할 것 "
                "(새 배포는 바뀐 스크립트를 가장 낮은 단계부터 다시 시험한다)."
            )
        elif any(
            target_rules.script_values(t.params, script) != target_rules.script_values(t.params, before.script(name))
            for t in users[name]
        ):
            raise DeployError(
                f"이 배포를 시작한 뒤 스크립트 {name} 의 기본값이 바뀌어 남은 대상에 넘길 값이 달라졌다. "
                "이 배포를 중단하고 새로 배포할 것."
            )


def _pinned_policy(sess, settings: Settings, dep_id: int) -> target_rules.Policy:
    """배포를 시작할 때 기록한 스크립트와 설정만 쓰는 허용 규칙."""
    rows = sess.scalars(select(DeploymentScript).where(DeploymentScript.deployment_id == dep_id))
    return target_rules.pin(
        target_rules.policy(settings),
        {row.name: (row.content, script_settings.from_pinned(row.settings_json)) for row in rows},
    )


def _refuse_rule_violations(settings: Settings, targets: list[Target]) -> None:
    """배포할 대상 가운데 허용 규칙(targets.target_violations)에 맞지 않는 것이 있으면 DeployError.

    배포 기록을 만들기 전에 부른다. 하나라도 있으면 아무것도 쓰지 않고 거부한다: 옛 버전으로 저장했거나
    DB 를 직접 고친 대상의 명령·서비스·경로가 대상에서 root 로 쓰이지 않고, 이름·주소·IIS 사이트의 템플릿이
    허브 서버(Ansible)에서 실행되지 않게 한다. params_json 이 깨진 대상도 여기서 거부한다. 그 대상만 빼고 나머지를
    보내지 않는다 (빼면 그 서버만 만료되는 인증서로 조용히 남는다). 문구에는 이름과 어긋난 항목만 적는다.
    자세한 까닭은 대상 서버 화면에 나온다.
    """
    policy = target_rules.policy(settings)
    found = []
    for t in targets:
        problems = target_rules.target_violations(t, policy)
        if problems:
            name = str(t.name)
            name = name if len(name) <= _REFUSE_NAME_MAX else name[:_REFUSE_NAME_MAX] + "…"
            found.append(f"{name} ({'; '.join(target_rules.labels(problems))})")
    if not found:
        return
    shown = ", ".join(found[:_REFUSE_SHOWN])
    if len(found) > _REFUSE_SHOWN:
        shown += f" 외 {len(found) - _REFUSE_SHOWN}대"
    logger.warning("허용 규칙에 맞지 않는 대상 %d대가 있어 배포를 시작하지 않았다: %s", len(found), shown)
    raise DeployError(
        f"허용 규칙에 맞지 않는 대상이 있어 배포를 시작하지 않았다: {shown}. "
        "대상 서버 화면에서 고치거나, 배포 제외로 바꾸거나, 삭제할 것. 명령·서비스·폴더를 더하려면 허브 서버 관리자가 "
        ".env 를 고친 뒤 docker compose up -d"
    )


def _names_text(names: list[str]) -> str:
    """거부 문구에 넣을 이름 목록. 처음 _REFUSE_SHOWN 개만, 긴 이름은 줄여서 (안내 문구는 세션 쿠키에 담긴다)."""
    shown = [str(n) if len(str(n)) <= _REFUSE_NAME_MAX else str(n)[:_REFUSE_NAME_MAX] + "…" for n in names]
    text = ", ".join(shown[:_REFUSE_SHOWN])
    if len(shown) > _REFUSE_SHOWN:
        text += f" 외 {len(shown) - _REFUSE_SHOWN}대"
    return text


_UNCOVERED_MESSAGE = "인증서가 덮지 않는 대상이 있다: {names}. 그 대상을 배포 제외하거나 고른 대상에서 뺄 것."


def uncovered_targets(version: CertVersion, targets) -> list[Target]:
    """targets 가운데 인증서(version)가 이름(SNI)을 덮지 않는 대상 (certs.names_cover). 버전 화면의 경고도 이것을 쓴다.
    SAN 의 종류(DNS·IP)는 저장한 인증서에서 읽는다 (certs.cert_names)."""
    names = certs.cert_names(version.fullchain_pem, version.sans, version.cn)
    return [t for t in targets if not certs.names_cover(names, t.name)]


def _refuse_uncovered(version: CertVersion, targets: list[Target]) -> None:
    """보낼 대상 가운데 인증서가 이름을 덮지 않는 것이 있으면 DeployError (배포 기록을 만들기 전에 부른다).

    허브의 검증은 제공 인증서의 지문만 보므로, 덮지 않는 이름에 보내도 '성공'으로 끝나고 브라우저만 거부한다.
    실행기(simulate 포함)와 상관없이 시작할 때 거른다. 끄는 설정은 없다.
    """
    names = [t.name for t in uncovered_targets(version, targets)]
    if not names:
        return
    shown = _names_text(names)
    logger.warning(
        "인증서(버전 #%s)가 덮지 않는 대상 %d대가 있어 배포를 시작하지 않았다: %s", version.id, len(names), shown
    )
    raise DeployError(_UNCOVERED_MESSAGE.format(names=shown))


# ---------- 배포 범위 ----------

# 새 배포의 범위: 배포 포함 대상 전체, 이 인증서를 제공하지 않는 대상만, 고른 대상만 (models.Deployment.scope)
SCOPES = ("all", "stale", "selected")
# 한 번에 고를 수 있는 대상 수. 버전 화면의 양식 크기(bodylimit)와 양식 칸 수(main._FORM_MAX_FIELDS)가 이만큼을 받는다.
MAX_SELECTED = 1000
_BAD_SCOPE_MESSAGE = "배포 범위가 올바르지 않다. 화면을 새로 고쳐 다시 고를 것."
_SELECT_NONE_MESSAGE = "배포할 대상을 고를 것."
_SELECT_TOO_MANY_MESSAGE = f"한 번에 고를 수 있는 대상은 {MAX_SELECTED}대까지다."
_SELECT_GONE_MESSAGE = "고른 대상 가운데 지금 배포할 수 없는 것이 있다: {names}. 화면을 새로 고쳐 다시 고를 것."
_STALE_NONE_MESSAGE = "이 인증서를 쓰지 않는 서버가 없다."
_STALE_GREW_MESSAGE = (
    "이 인증서를 쓰지 않는 서버가 화면을 열 때 {seen}대에서 지금 {now}대로 늘었다. 화면을 새로 고쳐 다시 확인할 것."
)
_NO_TARGETS_MESSAGE = "배포할 대상이 없다. 대상을 먼저 등록할 것."


def _selected_keys(target_keys) -> list[tuple[int | None, str]]:
    """고른 대상 [(id, 이름)] (같은 것은 한 번만). 하나도 없거나 너무 많으면 DeployError. id 가 None 이면 잘못된 값이다."""
    keys = list(target_keys or ())
    if not keys:
        raise DeployError(_SELECT_NONE_MESSAGE)
    if len(keys) > MAX_SELECTED:
        raise DeployError(_SELECT_TOO_MANY_MESSAGE)
    return list(dict.fromkeys((tid, str(name)) for tid, name in keys))


def _scoped_targets(
    enabled: list[Target],
    version: CertVersion,
    scope: str,
    keys: list[tuple[int | None, str]] | None,
    stale_seen: int | None = None,
) -> list[Target]:
    """범위에 맞는 이번 배포의 대상. 반드시 _start_lock 안에서, 지금 배포 포함 대상(enabled)으로 부른다.

    stale_seen: 'stale' 범위에서 사람이 화면에서 본(확인 창에 나온) 대수. 다시 센 대상이 이보다 많으면 거부한다
    (화면을 연 뒤 점검이 접속 오류를 무더기로 남기면, 확인한 것보다 많은 서버로 나간다). 적으면 그대로 시작한다.
    """
    if scope == "selected":
        # id 와 이름이 모두 지금 배포 포함 대상과 같아야 한다 (_exclusion 과 같은 까닭: SQLite 는 지운 id 를 다시 준다)
        by_id = {t.id: t for t in enabled}
        chosen, gone = [], []
        for tid, name in keys or ():
            target = by_id.get(tid) if tid is not None else None
            if target is None or target.name != name:
                gone.append(name)
            else:
                chosen.append(target)
        if gone:
            raise DeployError(_SELECT_GONE_MESSAGE.format(names=_names_text(gone)))
        return chosen
    if not enabled:
        raise DeployError(_NO_TARGETS_MESSAGE)
    if scope == "stale":
        targets = stale_targets(enabled, version.fp_sha256)
        if not targets:
            raise DeployError(_STALE_NONE_MESSAGE)
        if stale_seen is not None and len(targets) > stale_seen:
            raise DeployError(_STALE_GREW_MESSAGE.format(seen=stale_seen, now=len(targets)))
        return targets
    return list(enabled)


def start_deployment(
    settings: Settings,
    master_key: bytes,
    version_id: int,
    username: str,
    *,
    stage_approval: bool = False,
    scope: str | None = "all",
    target_keys=None,
    stale_seen: int | None = None,
) -> int:
    """배포 기록과 대상별 결과 행을 만들고 백그라운드에서 실행을 시작한다. 배포 ID를 돌려준다.

    stage_approval 이면 단계가 끝날 때마다 멈추고 승인을 기다린다 (held, continue_deployment).
    scope (SCOPES):
    - 'all' (기본, None 도 같다): 배포 포함 대상 전체.
    - 'stale': 이 인증서를 제공하지 않는 배포 포함 대상만 (미점검·접속 오류 포함). 시작하는 순간 다시 계산한다.
      stale_seen(화면에서 본 대수)을 주면 다시 센 대수가 그보다 많을 때 거부한다 (_scoped_targets).
    - 'selected': target_keys [(대상 id, 대상 이름)] 의 대상만. 모두 지금 배포 포함 대상과 id·이름이 같아야 한다.
      하나라도 없거나, 이름이 바뀌었거나, 배포 제외면 아무것도 시작하지 않고 거부한다.
    허용 규칙(_refuse_rule_violations)과 인증서 이름 검사(_refuse_uncovered)는 실제로 보낼 대상에만 한다.
    단계·묶음·승인 대기·중단·다시 배포는 범위와 상관없이 같다 (계획 = 이 배포의 결과 행).
    """
    scope = scope or "all"
    if scope not in SCOPES:
        raise DeployError(_BAD_SCOPE_MESSAGE)
    keys = _selected_keys(target_keys) if scope == "selected" else None
    with _start_lock:
        _refuse_if_shutting_down()
        with db.session_scope() as sess:
            _ensure_idle(sess)
            version = sess.get(CertVersion, version_id)
            if version is None:
                raise DeployError("인증서 버전을 찾을 수 없다")
            enabled = sess.scalars(
                select(Target).where(Target.enabled.is_(True)).order_by(Target.stage, Target.name)
            ).all()
            targets = _scoped_targets(list(enabled), version, scope, keys, stale_seen)
            _refuse_rule_violations(settings, targets)
            _refuse_uncovered(version, targets)
            dep_id = _create_deployment(
                sess, version_id, username, targets, stage_approval=stage_approval, scope=scope
            )
            _pin_scripts(sess, settings, dep_id, targets)
            _refuse_if_shutting_down()  # 기록하는 사이 종료가 시작됐으면 기록을 되돌린다
        _launch(settings, master_key, dep_id)
    return dep_id


# ---------- 실패한 대상만 다시 배포 ----------

# 결과 행이 가리키던 대상을 지금 그대로 쓸 수 없는 까닭.
EXCLUDE_LABELS = {
    "deleted": "삭제됨",
    "changed": "삭제됐거나 이름이 바뀜",
    "disabled": "배포 제외",
}


def _exclusion(res: DeploymentResult, target: Target | None) -> str | None:
    """결과 행의 대상을 지금 그대로 쓸 수 없으면 까닭(EXCLUDE_LABELS 의 키), 쓸 수 있으면 None.

    id 와 이름이 모두 같아야 같은 대상으로 본다. SQLite 는 삭제된 가장 큰 id 를
    새 행에 다시 줄 수 있어서, id 만 믿으면 엉뚱한 서버에 배포된다.
    """
    if target is None:
        return "deleted"
    if target.name != res.target_name:
        return "changed"
    if not target.enabled:
        return "disabled"
    return None


def _match(sess, results: list[DeploymentResult]) -> list[tuple[DeploymentResult, Target | None, str | None]]:
    """결과마다 (결과, 지금의 대상, 뺄 까닭)."""
    ids = [r.target_id for r in results if r.target_id is not None]
    found = (
        {t.id: t for t in sess.scalars(select(Target).where(Target.id.in_(ids))).all()}
        if ids else {}
    )
    out = []
    for r in results:
        target = found.get(r.target_id) if r.target_id is not None else None
        out.append((r, target, _exclusion(r, target)))
    return out


def _retry_block_reason(sess, dep: Deployment) -> str | None:
    newer = sess.scalar(select(func.max(Deployment.id)).where(Deployment.id > dep.id))
    if newer is not None:
        return f"더 최근 배포(#{newer})가 있다. 다시 배포는 가장 최근 배포에서만 할 수 있다."
    latest = sess.scalar(select(CertVersion).order_by(CertVersion.id.desc()).limit(1))
    if latest is None or latest.id == dep.version_id:
        return None
    if latest.uploaded_at > dep.started_at:
        return (
            f"이 배포를 시작한 뒤 새 인증서(버전 #{latest.id})가 올라왔다. "
            "옛 인증서로 되돌리지 않도록 막았다. "
            f"새 인증서가 맞으면 그 버전(#{latest.id})을 배포할 것. "
            f"이 인증서(버전 #{dep.version_id})를 계속 내보내려면 그 버전 화면에서 배포를 시작할 것."
        )
    # 새 버전이 이미 있는데 일부러 옛 버전을 내보낸 배포(되돌리기).
    return (
        f"이 배포는 최신 인증서(버전 #{latest.id})가 아닌 버전 #{dep.version_id} 를 내보낸 배포다. "
        "다시 배포는 최신 인증서를 내보낸 배포에서만 할 수 있다. "
        f"버전 #{dep.version_id} 를 마저 내보내려면 그 버전 화면에서 배포를 시작할 것."
    )


def retry_status(sess, dep: Deployment) -> dict:
    """배포 dep 의 실패(·건너뜀) 대상을 다시 배포할 수 있는지.

    화면(버튼 표시)과 start_retry(실제 실행)가 같은 판단을 쓴다.
    돌려주는 값: failed, skipped (대상 수), reason (막힌 이유 또는 None), allowed,
    excluded (지금 다시 배포하면 빠질 결과: name, status, why),
    runnable_failed, runnable_skipped (빠지지 않고 실제로 다시 배포될 수).
    """
    failed = sum(1 for r in dep.results if r.status == "failed")
    skipped = sum(1 for r in dep.results if r.status == "skipped")
    reason = None
    if dep.status in ("running", "cancelling"):
        reason = "배포가 끝난 뒤에 다시 배포할 수 있다."
    elif dep.status == "held":
        reason = "승인 대기 중인 배포다. 다음 단계를 진행하거나 배포를 중단한 뒤에 다시 배포할 수 있다."
    elif _shutdown.is_set():
        reason = _RETRY_SHUTTING_DOWN
    elif failed or skipped:
        reason = _retry_block_reason(sess, dep)
    allowed = reason is None and failed + skipped > 0
    excluded = []
    runnable = {"failed": 0, "skipped": 0}
    if allowed:
        candidates = [r for r in dep.results if r.status in ("failed", "skipped")]
        for r, _, why in _match(sess, candidates):
            if why:
                excluded.append({"name": r.target_name, "status": r.status, "why": EXCLUDE_LABELS[why]})
            else:
                runnable[r.status] += 1
        if not runnable["failed"] and not runnable["skipped"]:
            allowed = False
            reason = (
                "다시 배포할 수 있는 대상이 없다. 실패하거나 건너뛴 대상이 모두 삭제됐거나, "
                "이름이 바뀌었거나, 배포 제외다."
            )
    return {
        "failed": failed,
        "skipped": skipped,
        "reason": reason,
        "allowed": allowed,
        "excluded": excluded,
        "runnable_failed": runnable["failed"],
        "runnable_skipped": runnable["skipped"],
    }


def _retry_targets(
    sess, source: Deployment, include_skipped: bool
) -> tuple[list[Target], list[str], list[str]]:
    """(다시 배포할 대상, 규칙으로 뺀 대상, 함께 보내지 않은 건너뛴 대상).

    원본 결과의 id·이름이 지금 대상과 모두 맞고 배포 포함인 것만 다시 배포한다.
    뒤의 둘은 "이름 (까닭)" 목록이다. 규칙(삭제·이름 변경·배포 제외)으로 빠지는 대상은
    체크박스와 상관없이 그 까닭으로 적는다 (화면의 '빠지는 대상' 미리보기와 같게).
    """
    candidates = [r for r in source.results if r.status in ("failed", "skipped")]
    targets: list[Target] = []
    excluded: list[str] = []
    left_out: list[str] = []
    for r, target, why in _match(sess, candidates):
        if why:
            excluded.append(f"{r.target_name} ({EXCLUDE_LABELS[why]})")
        elif r.status == "failed" or include_skipped:
            targets.append(target)
        else:
            left_out.append(f"{r.target_name} (건너뜀, 함께 보내지 않음)")
    return targets, excluded, left_out


def start_retry(
    settings: Settings,
    master_key: bytes,
    source_id: int,
    username: str,
    *,
    include_skipped: bool = False,
    stage_approval: bool = False,
) -> tuple[int, int]:
    """원본 배포의 실패 대상(선택 시 건너뛴 대상 포함)에만 같은 인증서로 다시 배포한다.

    (새 배포 ID, 뺀 대상 수)를 돌려준다. stage_approval 은 start_deployment 와 같다.
    다시 보낼 대상이 허용 규칙에 맞지 않거나 인증서가 그 이름을 덮지 않으면 거부한다 (start_deployment 와 같다).
    """
    with _start_lock:
        _refuse_if_shutting_down()
        with db.session_scope() as sess:
            source = sess.get(Deployment, source_id)
            if source is None:
                raise DeploymentNotFound("배포를 찾을 수 없다")
            status = retry_status(sess, source)
            if status["reason"]:
                raise DeployError(status["reason"])
            if not status["allowed"]:
                raise DeployError("다시 배포할 대상이 없다. 실패하거나 건너뛴 대상이 없다.")
            if not status["failed"] and not include_skipped:
                raise DeployError(
                    "실패한 대상이 없다. 건너뛴 대상을 다시 배포하려면 함께 배포를 선택할 것."
                )
            _ensure_idle(sess)
            targets, excluded, left_out = _retry_targets(sess, source, include_skipped)
            if not targets:
                # 화면은 이때 '건너뛴 대상만' 버튼을 낸다. 폼을 거치지 않은 요청에 대한 안내.
                raise DeployError(
                    f"다시 배포할 대상이 없다. 실패한 대상 {status['failed']}대가 모두 삭제됐거나, "
                    "이름이 바뀌었거나, 배포 제외로 바뀌었다. "
                    f"건너뛴 대상 {status['runnable_skipped']}대를 보내려면 함께 배포를 선택할 것."
                )
            _refuse_rule_violations(settings, targets)
            _refuse_uncovered(source.version, targets)
            dep_id = _create_deployment(
                sess, source.version_id, username, targets,
                retry_of=source.id, excluded=excluded, left_out=left_out, stage_approval=stage_approval,
            )
            _pin_scripts(sess, settings, dep_id, targets)
            _refuse_if_shutting_down()  # 기록하는 사이 종료가 시작됐으면 기록을 되돌린다
        _launch(settings, master_key, dep_id)
    return dep_id, len(excluded)


def cancel_deployment(deployment_id: int, username: str) -> str | None:
    """배포를 중단한다. 'cancelling' (진행 중: 돌던 묶음이 끝나면 멈춘다), 'cancelled' (승인 대기: 바로 끝냈다),
    None (중단할 배포가 아니다: 없거나 이미 끝났다).

    상태 확인과 변경을 한 문장으로 한다. 따로 하면 배포가 막 끝난 직후의 요청이
    끝난 배포를 '중단 중'으로 되돌려, 허브를 다시 켤 때까지 새 배포가 모두 막힌다.
    승인 대기 중인 배포는 돌던 스레드가 없으므로 여기서 바로 '중단됨'으로 끝낸다. 진행 중과 승인 대기도 한
    문장(CASE)에서 고른다: 두 문장으로 나누면 PostgreSQL 에서는 그 사이에 다음 단계 진행이 확정될 때 둘 다
    0행이 되어 중단 요청이 사라진다. 진행과 겹치면 한쪽만 된다 (진행이 먼저면 진행 중인 배포의 중단 요청이 된다).
    """
    now = utcnow()
    held = Deployment.status == "held"
    with db.session_scope() as sess:
        changed = sess.execute(
            update(Deployment)
            .where(Deployment.id == deployment_id, Deployment.status.in_(("running", "held")))
            .values(  # SET 의 식은 모두 바꾸기 전 행을 본다
                status=case((held, "cancelled"), else_="cancelling"),
                finished_at=case((held, now), else_=Deployment.finished_at),
                message=case((held, _HELD_CANCEL_MESSAGE), else_=Deployment.message),
                held_at=None,
            )
            .execution_options(synchronize_session=False)
        ).rowcount
        if not changed:
            return None
        # 이 트랜잭션이 쓰기 잠금을 쥐고 있어 방금 쓴 값 그대로다
        if sess.scalar(select(Deployment.status).where(Deployment.id == deployment_id)) == "cancelling":
            db.audit(sess, username, "deploy.cancel", f"배포 #{deployment_id}")
            return "cancelling"
        sess.execute(
            update(DeploymentResult)
            .where(DeploymentResult.deployment_id == deployment_id, DeploymentResult.status == "pending")
            .values(status="skipped", finished_at=now)
            .execution_options(synchronize_session=False)
        )
        db.audit(sess, username, "deploy.cancel", f"배포 #{deployment_id} (승인 대기 중)")
        return "cancelled"


def request_cancel(deployment_id: int, username: str) -> bool:
    """진행 중이거나 승인 대기 중인 배포를 중단한다 (cancel_deployment). 받아들였으면 True."""
    return cancel_deployment(deployment_id, username) is not None


# ---------- 단계마다 승인 ----------

def hold_status(dep: Deployment) -> dict | None:
    """승인 대기 중인 배포의 {done: 끝난 단계, next: 다음 단계, count: 다음 단계 대상 수, left: 남은 대상 수,
    token: 이 승인 대기를 가리키는 값}.

    승인 대기가 아니면 None. 화면·알림 문구에 쓴다. token 은 '다음 단계 진행' 폼에 넣는다 (continue_deployment 의 shown).
    """
    if dep.status != "held":
        return None
    pending = [r.stage for r in dep.results if r.status == "pending"]
    done = [r.stage for r in dep.results if r.status != "pending"]
    nxt = min(pending) if pending else None
    return {
        "done": max(done) if done else None,
        "next": nxt,
        "count": pending.count(nxt),
        "left": len(pending),
        # 멈출 때마다 held_at 이 새로 찍힌다: 다음 단계를 마치고 다시 멈추면 값이 바뀐다
        "token": f"{nxt}@{dep.held_at.isoformat() if dep.held_at else '-'}",
    }


def _continue_block_reason(sess, dep: Deployment) -> str | None:
    """승인 대기 중인 배포를 지금 이어 가면 안 되는 까닭. 승인 대기는 며칠 갈 수 있다."""
    latest = sess.scalar(select(CertVersion).order_by(CertVersion.id.desc()).limit(1))
    if latest is not None and latest.id != dep.version_id and latest.uploaded_at > dep.started_at:
        # 다시 배포와 같은 까닭: 나머지 서버에 옛 인증서를 내보내지 않는다
        return (
            f"이 배포를 시작한 뒤 새 인증서(버전 #{latest.id})가 올라왔다. 옛 인증서를 더 내보내지 않도록 막았다. "
            f"이 배포를 중단한 뒤 새 버전(#{latest.id})을 배포할 것."
        )
    if dep.version.not_after <= utcnow():
        return (
            f"인증서(버전 #{dep.version_id})가 이미 만료됐다 ({fmt(dep.version.not_after)}). "
            "이 배포를 중단하고 새 인증서를 올려 배포할 것."
        )
    return None


def continue_deployment(
    settings: Settings, master_key: bytes, dep_id: int, username: str, *, shown: str | None = None
) -> None:
    """승인 대기 중인 배포의 다음 단계를 시작한다 (화면의 '다음 단계 진행').

    남은(대기) 대상만 단계별로 돌고, 단계마다 승인을 다시 기다린다. 개인키는 새 작업 폴더에 다시 푼다.
    거부하면 DeployError: 허브 종료 중, 승인 대기가 아님, 화면이 오래됨, 그사이 새 인증서가 올라옴, 인증서 만료,
    남은 대상이 허용 규칙에 맞지 않음 (기다리는 사이 대상이 바뀌었을 수 있다). 두 번 눌러도 한 번만 시작한다.
    shown: 사람이 화면에서 보고 승인한 승인 대기 (hold_status 의 token). 화면의 진행은 늘 넘긴다. 지금 승인 대기와
    다르면 거부한다: 옛 화면·다른 탭에서 누르면, 그사이 다음 단계를 마치고 다시 멈춘 배포의 확인하지 않은 단계가 돈다.
    """
    with _start_lock:
        _refuse_if_shutting_down()
        with db.session_scope() as sess:
            dep = sess.get(Deployment, dep_id)
            if dep is None:
                raise DeploymentNotFound("배포를 찾을 수 없다")
            hold = hold_status(dep)
            if hold is None:
                raise DeployError(_NOT_HELD_MESSAGE)
            if shown is not None and shown != hold["token"]:
                raise DeployError(_STALE_HOLD_MESSAGE)
            reason = _continue_block_reason(sess, dep)
            if reason:
                raise DeployError(reason)
            pending = [r for r in dep.results if r.status == "pending"]
            # 삭제·이름 변경·배포 제외된 대상은 실행할 때 건너뛴다. 보낼 대상만 규칙을 다시 본다.
            targets = [t for _, t, why in _match(sess, pending) if why is None]
            _refuse_rule_violations(settings, targets)
            _pin_scripts(sess, settings, dep_id, targets)
            held_message = dep.message
            # 확인과 변경을 한 문장으로 한다: 두 번 누름, 중단과 겹쳐도 한쪽만 된다. 본 승인 대기(held_at)도 같아야 한다.
            same_hold = Deployment.held_at.is_(None) if dep.held_at is None else Deployment.held_at == dep.held_at
            changed = sess.execute(
                update(Deployment)
                .where(Deployment.id == dep_id, Deployment.status == "held", same_hold)
                .values(status="running", held_at=None, message=None)
                .execution_options(synchronize_session=False)
            ).rowcount
            if not changed:
                raise DeployError(_NOT_HELD_MESSAGE)
            db.audit(
                sess, username, "deploy.continue",
                f"배포 #{dep_id}: {hold['next']}단계부터, 남은 대상 {hold['left']}대",
            )
            _refuse_if_shutting_down()  # 기록하는 사이 종료가 시작됐으면 기록을 되돌린다
        _launch(settings, master_key, dep_id, held_message=held_message)


# 배포를 끝난 상태로 기록하다 DB 오류가 나면, 이 간격(초)부터 두 배씩 늘려 다시 시도한다.
_FINISH_RETRY_FIRST = 1.0
_FINISH_RETRY_MAX = 30.0


def _run(settings: Settings, master_key: bytes, dep_id: int) -> None:
    """배포 스레드. 대기 중인 대상을 단계별·묶음별로 돌고 끝난 상태를 기록한다.

    단계마다 승인 받기를 켠 배포는 다음 단계 앞에서 '승인 대기'(held)로 멈춘다. 스레드는 끝나고 작업 폴더(풀어 둔
    개인키)도 지운다. 승인하면(continue_deployment) 새 스레드가 남은 대상부터 이어 간다.
    """
    workdir: Path | None = None
    final_status, message = "failed", None
    changed = 0  # 배포 도중 삭제·이름 변경·배포 제외되거나 스크립트가 바뀌어 건너뛴 대상 수
    try:
        with db.session_scope() as sess:
            dep = sess.get(Deployment, dep_id)
            version = dep.version
            expected_fp = version.fp_sha256
            fullchain = version.fullchain_pem.encode("ascii")
            key_pem = crypto.decrypt(master_key, version.key_enc, b"cert_version.key")
            # 처음에는 모두 대기다. 승인 대기에서 이어 가면 아직 하지 않은 대상만 돈다.
            plan = [(r.id, r.target_id, r.stage) for r in dep.results if r.status == "pending"]
            approval = bool(dep.stage_approval)
            # 시험 배포(한 대씩)는 남은 단계가 아니라 이 배포 전체에서 가장 낮은 단계다
            lowest = min((r.stage for r in dep.results), default=None)
            done = [r for r in dep.results if r.status != "pending"]
            last_done = max((r.stage for r in done), default=None)  # 이어 갈 때 앞서 끝낸 단계
            proven = any(r.status == "success" for r in done)  # 한 대라도 배포에 성공했는가
            ran = any(r.status in ("success", "failed") for r in done)  # 한 대라도 대상에 배포를 실행했는가

        ensure_runtime_dir(settings.runtime_dir)
        workdir = Path(tempfile.mkdtemp(prefix=f"deploy-{dep_id}-", dir=settings.runtime_dir))
        fullchain_path, key_path = workdir / "fullchain.pem", workdir / "privkey.pem"
        _write_private(fullchain_path, fullchain)
        _write_private(key_path, key_pem)
        del key_pem

        stages = sorted({stage for _, _, stage in plan})
        stopped = False
        started = False  # 이번 실행에서 묶음을 하나라도 시작했는가
        for index, stage in enumerate(stages):
            items = [(rid, tid) for rid, tid, s in plan if s == stage]
            if approval and index > 0:
                # 한 단계가 끝났다. 다음 단계는 사람이 앞 단계를 확인하고 진행한다 (허브 종료 중이어도 승인
                # 대기로 둔다: 다시 켠 뒤 그대로 이어 갈 수 있다). 사람의 중단 요청이 먼저다.
                if _is_cancelling(dep_id):
                    final_status, message = "cancelled", "사용자가 중단했다."
                else:
                    final_status = "held"
                    message = _HELD_MESSAGE.format(done=stages[index - 1], next=stage, count=len(items))
                stopped = True
                break
            start = 0
            while start < len(items):
                # 가장 낮은 단계는 시험 배포: 한 대씩. 시험 배포 대상이 배포 도중 모두 빠져
                # 아직 한 대도 성공하지 못했으면, 다음 단계도 한 대가 성공할 때까지 한 대씩 간다.
                size = 1 if stage == lowest or not proven else max(1, settings.batch_size)
                if _is_cancelling(dep_id):
                    final_status, message = "cancelled", "사용자가 중단했다."
                    stopped = True
                    break
                if _shutdown.is_set():
                    # 허브 종료: 새 묶음을 시작하지 않는다. 사람의 중단 요청이 먼저다 (위).
                    if approval and last_done is not None and not started:
                        # 승인 뒤 이어 가자마자 종료가 시작됐다. 대상에 손대지 않았으니 다시 승인 대기로 둔다
                        final_status = "held"
                        message = _HELD_MESSAGE.format(done=last_done, next=stage, count=len(items))
                    else:
                        final_status = "interrupted"
                        message = _INTERRUPTED_MESSAGE.format(stage=stage) if ran else _NOT_STARTED_MESSAGE
                    stopped = True
                    break
                batch = items[start : start + size]
                start += size
                started = True
                with ThreadPoolExecutor(max_workers=len(batch)) as pool:
                    futures = [
                        pool.submit(
                            _deploy_one, settings, master_key, rid, tid,
                            expected_fp, fullchain_path, key_path, workdir,
                        )
                        for rid, tid in batch
                    ]
                # 한 대가 예기치 못한 오류를 내도 같은 묶음의 다른 결과는 센다 (메모에 반영).
                outcomes, errors = [], []
                for future in futures:
                    try:
                        outcomes.append(future.result())
                    except Exception as exc:
                        errors.append(exc)
                changed += outcomes.count("skipped")
                proven = proven or "success" in outcomes
                ran = ran or "success" in outcomes or "failed" in outcomes
                if errors:
                    raise errors[0]
                if "failed" in outcomes:
                    if _force.is_set():
                        message = _forced_message()
                    else:
                        message = f"{stage}단계에서 실패해 중단했다. 이후 대상은 건너뛰었다."
                    stopped = True
                    break
                if "unstarted" in outcomes:
                    # 묶음이 도는 사이 허브 종료가 시작돼 띄우지 않은 대상이 있다. 마지막 묶음이었어도 성공이 아니다.
                    final_status = "interrupted"
                    message = _INTERRUPTED_MESSAGE.format(stage=stage) if ran else _NOT_STARTED_MESSAGE
                    stopped = True
                    break
            if stopped:
                break
        if not stopped:
            final_status = "success"
    except Exception as exc:  # 예기치 못한 오류도 기록에 남긴다
        message = f"배포 실행 중 오류: {type(exc).__name__}: {exc}"
    finally:
        try:
            if workdir is not None:
                shutil.rmtree(workdir, ignore_errors=True)
            if changed:
                note = (
                    f"배포 도중 대상 {changed}대가 삭제·이름 변경·배포 제외·스크립트 변경으로 바뀌어 건너뛰었다. "
                    "대상별 기록을 확인하고, 필요하면 전체 배포로 보낼 것."
                )
                message = f"{message} {note}" if message else note
            _finish(dep_id, final_status, message)
        finally:
            with _runs_lock:
                if _runs.get(dep_id) is threading.current_thread():
                    del _runs[dep_id]


def _finish(dep_id: int, final_status: str, message: str | None) -> None:
    """배포를 끝난 상태로 기록한다. DB 오류면 될 때까지 다시 시도한다.

    여기서 포기하면 배포가 '진행 중'으로 남아, 허브를 다시 켤 때까지 새 배포와 다시 배포가
    모두 막히고 점검의 알림 판단도 멈춘다.
    final_status 'held' 는 끝이 아니라 단계 사이의 승인 대기다: 대기 대상은 그대로 두고 finished_at 도 비워 둔다.
    그사이 중단 요청이 왔으면 중단이 먼저다 ('중단됨', 남은 대상 건너뜀).
    """
    hold = final_status == "held"
    delay = _FINISH_RETRY_FIRST
    while True:
        try:
            with db.session_scope() as sess:
                # 먼저 써서 쓰기 잠금부터 잡는다 (SQLite 는 첫 쓰기에서 트랜잭션을 연다). 그래야 아래에서
                # 읽은 상태(중단 요청 여부)와 기록하는 값 사이에 중단 요청이 끼어들어 사라지지 않는다.
                # 아직 끝나지 않은 배포만 고친다: 허브 종료가 강제로 끝내며 이미 기록했으면(_force_stop) 그대로 둔다.
                now = utcnow()
                stamp = {"held_at": now} if hold else {"finished_at": now}
                still_open = sess.execute(
                    update(Deployment)
                    .where(Deployment.id == dep_id, Deployment.status.in_(("running", "cancelling")))
                    .values(**stamp)
                    .execution_options(synchronize_session=False)
                ).rowcount
                if not still_open:
                    return
                dep = sess.get(Deployment, dep_id)
                if hold and dep.status == "running":
                    dep.status, dep.message, dep.held_at = "held", message, now
                    db.audit(sess, "system", "deploy.hold", f"배포 #{dep_id}: {message}")
                    return
                status, note_text = final_status, message
                if hold:
                    # 단계 사이에서 멈추는 순간 중단 요청이 왔다
                    status, note_text = "cancelled", "사용자가 중단했다."
                    dep.held_at = None
                elif dep.status == "cancelling" and final_status in ("failed", "interrupted"):
                    # 중단 요청 뒤 진행 중이던 묶음이 실패했거나 오류가 났다(또는 허브 종료로 멈췄다). 사람이
                    # 멈춘 배포라는 것이 화면과 다시 배포 경고에 보이게 '중단됨'으로 남긴다 (recover_interrupted 와 같다).
                    status = "cancelled"
                    note_text = (
                        f"사용자가 중단했다. 중단 요청 때 진행 중이던 묶음의 결과: {message}"
                        if message and final_status == "failed" else "사용자가 중단했다."
                    )
                for res in dep.results:
                    if res.status == "pending":
                        res.status, res.finished_at = "skipped", utcnow()
                    elif res.status == "running":
                        # 실행 중 오류로(또는 허브 종료가 강제로 끝내) 결과를 적지 못했다. 설치됐는지 모르므로 실패로 둔다.
                        res.status, res.finished_at = "failed", utcnow()
                        if _force.is_set():
                            note = "[허브] 허브 종료로 플레이북을 강제로 끝냈고 결과를 기록하지 못했다. 설치됐는지 확인할 것."
                        else:
                            note = "[허브] 실행 중 오류로 결과를 기록하지 못했다. 설치됐는지 확인할 것."
                        res.log = f"{res.log}\n{note}" if res.log else note
                dep.status = status
                dep.message = note_text
                dep.finished_at = utcnow()
                db.audit(sess, dep.started_by, "deploy.finish", f"배포 #{dep_id}: {status}")
            return
        except SQLAlchemyError:
            time.sleep(delay)
            delay = min(delay * 2, _FINISH_RETRY_MAX)


def _is_cancelling(dep_id: int) -> bool:
    with db.session_scope() as sess:
        return sess.get(Deployment, dep_id).status == "cancelling"


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


# 배포를 시작한 뒤 대상이 바뀌어 건너뛸 때 결과 기록에 남기는 말.
_CHANGED_LOGS = {
    "deleted": "배포를 시작한 뒤 대상이 삭제돼 건너뛰었다.",
    "changed": (
        "배포를 시작한 뒤 대상이 삭제됐거나 이름이 바뀌었다 (지금 이 번호의 대상: {name}). "
        "다른 서버일 수 있어 배포하지 않고 건너뛰었다."
    ),
    "disabled": "배포를 시작한 뒤 '배포 제외'로 바뀌어 건너뛰었다.",
    "script": (
        "배포를 시작한 뒤 이 대상의 스크립트나 값이 바뀌었다. 이 배포는 시작할 때의 스크립트만 쓰므로 접속하지 않고 "
        "건너뛰었다. 이 대상만 다시 배포할 것."
    ),
}


def _deploy_one(
    settings: Settings,
    master_key: bytes,
    result_id: int,
    target_id: int,
    expected_fp: str,
    fullchain_path: Path,
    key_path: Path,
    workdir: Path,
) -> str:
    """대상 한 대에 배포하고 결과를 돌려준다: 'success' | 'failed' | 'skipped' | 'unstarted'.

    'failed' 가 나오면 _run 이 이후 묶음을 멈춘다. 'unstarted' 는 허브 종료가 시작돼 이 대상의 플레이북을
    띄우지 않은 것이다 (결과 행은 건너뜀. _run 은 다음 묶음 앞에서 '허브 종료로 멈춤'으로 끝낸다).
    배포를 만든 뒤 대상이 바뀌었을 수 있다 (긴 배포는 몇 시간 걸린다). 실행 직전에 결과 행의
    id·이름과 지금 대상을 다시 맞춰 보고, 삭제됐거나 다른 대상이 같은 id 를 받았거나(이름이 다름)
    '배포 제외'로 바뀌었으면 배포하지 않고 건너뛴다. 사람이 대상 목록을 고친 것이지 배포가
    실패한 것은 아니므로 나머지 배포는 이어 간다.
    """
    with db.session_scope() as sess:
        res = sess.get(DeploymentResult, result_id)
        if _shutdown.is_set():
            # 묶음을 시작한 직후 허브 종료가 시작됐다. 아직 손대지 않은 대상은 시작하지 않는다.
            res.status, res.finished_at, res.log = "skipped", utcnow(), _NOT_STARTED_NOTE
            return "unstarted"
        target = sess.get(Target, target_id) if target_id is not None else None
        why = _exclusion(res, target)
        if why:
            res.status, res.finished_at = "skipped", utcnow()
            res.log = _CHANGED_LOGS[why].format(name=target.name if target else "")
            return "skipped"
        policy = _pinned_policy(sess, settings, res.deployment_id)
        problems = target_rules.target_violations(target, policy)
        if problems and target.type == "script" and not target_rules.target_violations(
            target, target_rules.policy(settings)
        ):
            # 지금 폴더의 스크립트로는 맞는 설정이다: 배포하는 사이 사람이 다른 스크립트를 골랐거나 스크립트와 값을 함께 고쳤다
            res.status, res.finished_at, res.log = "skipped", utcnow(), _CHANGED_LOGS["script"]
            return "skipped"
        run = None
        if target.type == "script" and not problems:
            run, problems = _script_run(sess, master_key, target, policy)
        if problems:
            # 배포를 시작할 때 거르지만(_refuse_rule_violations), 그 뒤 화면을 거치지 않고 바뀐 대상
            # (DB 직접 수정 따위)도 대상에서 root 로 쓰이거나 허브에서 템플릿으로 실행되지 않게 막는다.
            # 접속하지 않고 실패로 남겨 이후 묶음을 멈춘다. 시뮬레이션도 같다.
            now = utcnow()
            res.status, res.started_at, res.finished_at = "failed", now, now
            res.log = "\n".join([
                "[허브] 대상 설정이 허용 규칙에 맞지 않아 대상에 접속하지 않았다:",
                *(f"- {p}" for p in problems),
                "대상 서버 화면에서 고친 뒤 다시 배포할 것.",
            ])
            logger.warning("허용 규칙에 맞지 않아 %s 에 접속하지 않았다 (배포 #%s)", target.name, res.deployment_id)
            return "failed"
        res.status, res.started_at = "running", utcnow()
        snap = {
            "name": target.name, "host": target.host, "port": target.port,
            "type": target.type, "params": target.params, "script": run,
        }
        cred = None
        if target.credential is not None:
            secret = None
            if target.credential.secret_enc:
                secret = crypto.decrypt(
                    master_key, target.credential.secret_enc, b"credential.secret"
                ).decode("utf-8")
            cred = {"username": target.credential.username, "secret": secret}

    simulate = settings.executor == "simulate"
    fp_before = None if simulate else _try_fetch(settings, snap)[0]
    try:
        with _host_lock(snap["host"]):  # 같은 서버의 다른 대상(다른 이름)과 동시에 돌리지 않는다
            if simulate:
                ok, log = _run_simulated(snap)
            else:
                ok, log = _run_ansible(settings, snap, cred, fullchain_path, key_path, workdir)
    except Exception as exc:
        ok, log = False, f"실행 오류: {type(exc).__name__}: {exc}"
    if log is _NOT_STARTED_NOTE:
        # 확인한 뒤 플레이북을 띄우기 직전에 허브 종료가 시작됐다 (_run_ansible 이 띄우지 않았다)
        with db.session_scope() as sess:
            res = sess.get(DeploymentResult, result_id)
            res.status, res.finished_at, res.log = "skipped", utcnow(), _NOT_STARTED_NOTE
            res.fp_before = fp_before
        return "unstarted"
    if isinstance(log, str):
        # 배포 기록은 모든 사용자가 본다. 개인키 PEM 이나 접속 암호가 어떤 까닭으로든 출력에 찍혔으면 가리고,
        # 너무 긴 줄은 줄인다. 저장하는 기록은 모두 여기를 거친다 (_run_ansible 은 받은 출력 그대로다).
        hidden = [cred["secret"]] if cred and cred["secret"] else []
        if run:
            hidden += run["secrets"].values()
            log = f"[허브] 스크립트 {run['name']} (SHA-256 {run['sha256'][:16]}…){_limits_text(run)}\n{log}"
        log = logsafe.sanitize(log, hidden)

    fp_after = not_after = None
    if not simulate:
        fp_after, not_after = _try_fetch(settings, snap)
        if ok and fp_after is None:
            ok = False
            log += (
                "\n[허브 검증 실패] 플레이북은 성공했지만 허브가 대상에 접속해 제공 인증서를 "
                f"확인하지 못했다 ({snap['host']}:{snap['port']}).\n"
            )
        elif ok and fp_after != expected_fp:
            ok = False
            log += (
                "\n[허브 검증 실패] 플레이북은 성공했지만 허브에서 확인한 제공 인증서가 다르다.\n"
                f"제공: {fp_after}\n기대: {expected_fp}\n"
            )

    with db.session_scope() as sess:
        res = sess.get(DeploymentResult, result_id)
        res.status = "success" if ok else "failed"
        res.fp_before, res.fp_after = fp_before, fp_after
        res.log = logsafe.clip_total(log)
        res.finished_at = utcnow()
        target = sess.get(Target, target_id)
        # 실행하는 사이 대상의 이름이나 주소가 바뀌었으면, 옛 주소에서 확인한 값을
        # 지금 대상의 상태로 기록하지 않는다 (다음 점검이 새 주소로 확인한다).
        same = target is not None and (target.name, target.host, target.port) == (
            snap["name"], snap["host"], snap["port"]
        )
        if not same:
            note = (
                "[허브] 배포하는 사이 대상이 삭제됐거나 이름·주소가 바뀌었다. 이 결과는 "
                f"{snap['name']} ({snap['host']}:{snap['port']}) 기준이다. 지금 대상에는 배포되지 "
                "않았을 수 있으니 점검으로 확인할 것."
            )
            res.log = logsafe.clip_total(f"{res.log}\n{note}") if res.log else note
        elif fp_after is not None:
            target.last_served_fp, target.last_served_not_after = fp_after, not_after
            target.last_check_at, target.last_check_error = utcnow(), None
    return "success" if ok else "failed"


def _script_run(sess, master_key: bytes, target: Target, policy: target_rules.Policy) -> tuple[dict | None, list[str]]:
    """스크립트를 돌리는 데 필요한 것: 내용, 값, 푼 암호. 암호를 찾을 수 없으면 (None, 까닭들)."""
    script = policy.script(target.params["script"])
    values, names = target_rules.script_values(target.params, script)
    # 비운 암호도 (빈 파일로) 보낸다: 스크립트가 없는 변수로 멈추지 않게
    secrets, problems = {p.name: "" for p in script.params if p.kind == "secret"}, []
    for param, name in names.items():
        cred = sess.scalar(select(Credential).where(Credential.name == name, Credential.kind == "script"))
        if cred is None or not cred.secret_enc:
            problems.append(f"스크립트 암호: 접속 계정 화면에 '{name}' 이 없다 ({param})")
        else:
            secrets[param] = crypto.decrypt(master_key, cred.secret_enc, b"credential.secret").decode("utf-8")
    if problems:
        return None, problems
    return {
        "name": script.name, "sha256": script.sha256, "content": script.content, "values": values, "secrets": secrets,
        "run_timeout": script.setting.run_timeout, "verify_wait": script.setting.verify_wait,
    }, []


def _limits_text(run: dict) -> str:
    """관리자가 이 스크립트에 따로 정한 시간. 배포 기록 첫 줄에 남긴다."""
    return "".join(
        f", {label} {run[key]}초" for key, label in (("run_timeout", "제한 시간"), ("verify_wait", "새 인증서 대기"))
        if run.get(key)
    )


# 서버(주소)마다 하나인 잠금. 한 서버에 이름(SNI)이 여럿이면 대상도 여럿이고, 같은 묶음에 들어 동시에 돌 수 있다.
# 같은 인증서·개인키 파일을 쓰면 한쪽의 복구 단계(새로 만든 파일 삭제, .prev 되돌리기)가 다른 쪽이 방금 설치하고
# 검증까지 마친 파일을 지우거나 되돌린다. 그래서 같은 주소의 플레이북은 차례로 돌린다. 주소를 글자로 비교하므로
# 같은 서버를 IP 와 이름으로 따로 적으면 알 수 없다. 서버는 백 대 남짓이라 잠금을 지우지 않는다.
_host_locks: dict[str, threading.Lock] = {}
_host_locks_lock = threading.Lock()


def _host_lock(host: str) -> threading.Lock:
    key = str(host or "").strip().lower()
    with _host_locks_lock:
        return _host_locks.setdefault(key, threading.Lock())


def _try_fetch(settings: Settings, snap: dict) -> tuple[str | None, datetime | None]:
    """(제공 인증서 지문, 만료 시각). 확인하지 못하면 (None, None)."""
    try:
        return fetch_served(snap["host"], snap["port"], snap["name"], settings.verify_timeout)
    except Exception:
        return None, None


def _run_simulated(snap: dict) -> tuple[bool, str]:
    time.sleep(0.05)
    if snap["params"].get("simulate_fail"):
        return False, f"[simulate] {snap['name']}: 실패로 설정된 대상"
    return True, f"[simulate] {snap['name']}: 실제 접속 없이 성공 처리"


class _UnsafeMap(dict):
    """Ansible 이 템플릿으로 해석하면 안 되는 값들 (인벤토리에 !unsafe 로 적는다).

    접속 계정과 암호에 '{#', '{{', '{%' 가 들어 있으면 Ansible 은 템플릿 오류를 내면서 그 인벤토리 줄을
    출력에 그대로 찍는다. 그 출력은 배포 기록으로 저장돼 모든 사용자가 본다 (암호 유출).
    DB 에서 온 다른 값(주소, 경로, 서비스, 설정 검사 명령, IIS 사이트)도 !unsafe 로 적는다. 화면 입력과 배포 전
    확인이 템플릿을 막지만, 그것을 거치지 않은 값이 허브 서버(Ansible 을 돌리는 곳)에서 lookup 따위로 실행되지
    않게 한 겹 더 막는다. 플레이북에서는 보통 글자처럼 쓰인다.

    값 하나하나가 아니라 묶음에 붙인다. ansible-core 2.19 부터는 `!unsafe '0123'` 의 따옴표를 무시하고 값을 다시
    풀어서 83 으로 바꾼다 (yes 는 True, null 은 None). 암호가 다른 값이 되어 로그인이 실패한다. 묶음 안의 값은
    따옴표대로 읽는다. ansible-core 2.16 은 묶음 안의 묶음을 비워 버리므로 안쪽 묶음에도 따로 붙인다.
    """


class _UnsafeList(list):
    """_UnsafeMap 의 목록판."""


class _InventoryDumper(yaml.SafeDumper):
    pass


_InventoryDumper.add_representer(
    _UnsafeMap, lambda dumper, value: dumper.represent_mapping("!unsafe", value)
)
_InventoryDumper.add_representer(
    _UnsafeList, lambda dumper, value: dumper.represent_sequence("!unsafe", value)
)


def inventory_yaml(settings: Settings, snap: dict, cred: dict | None) -> str:
    return yaml.dump(
        build_inventory(settings, snap, cred), Dumper=_InventoryDumper, allow_unicode=True
    )


def build_inventory(settings: Settings, snap: dict, cred: dict | None) -> dict:
    """대상 한 대만 담은 인벤토리. 유형 이름이 곧 플레이북의 그룹 이름이다."""
    params = snap["params"]
    # 대상의 값은 모두 !unsafe (_UnsafeMap 참고). 템플릿으로 남겨 두는 것은 아래 ansible_python_interpreter 뿐이다.
    hostvars = _UnsafeMap(ansible_host=snap["host"], verify_port=snap["port"])
    if snap["type"] in ("nginx", "apache", "script"):
        if snap["type"] == "script":
            run = snap["script"]
            # 값만 넣는다. 암호는 인벤토리에도 환경 변수에도 넣지 않고 파일로 보낸다 (_write_bundle)
            hostvars["script_values"] = _UnsafeMap({f"P_{k}": v for k, v in run["values"].items()})
            hostvars["script_secrets"] = _UnsafeList(f"P_{k}_FILE" for k in run["secrets"])
            if run.get("verify_wait"):
                hostvars["script_verify_retries"] = math.ceil(run["verify_wait"] / scripts.RETRY_DELAY)
        else:
            for key in ("cert_path", "key_path", "cert_service"):
                hostvars[key] = params[key]
            # 허용 목록의 명령 글자 그대로 (옛 기록의 공백만 맞춘다). 플레이북은 이것을 공백으로 나눠 실행한다.
            hostvars["cert_test_cmd"] = target_rules.canonical_cmd(params["cert_test_cmd"])
        if settings.ssh_key_file:
            hostvars["ansible_ssh_private_key_file"] = settings.ssh_key_file
        if cred:
            hostvars["ansible_user"] = cred["username"]
            if cred["secret"]:
                hostvars["ansible_become_password"] = cred["secret"]
    else:
        hostvars.update(
            iis_site=params["iis_site"],
            pfx_legacy=bool(params.get("pfx_legacy")),
            ansible_connection="winrm",
            ansible_port=5986,
            ansible_winrm_scheme="https",
            ansible_winrm_transport=settings.winrm_transport,
            ansible_winrm_server_cert_validation=settings.winrm_cert_validation,
        )
        if cred:
            hostvars["ansible_user"] = cred["username"]
            if cred["secret"]:
                hostvars["ansible_password"] = cred["secret"]
    return {
        "all": {
            "hosts": {
                "localhost": {
                    "ansible_connection": "local",
                    "ansible_python_interpreter": "{{ ansible_playbook_python }}",
                }
            },
            "children": {snap["type"]: {"hosts": {snap["name"]: hostvars}}},
        }
    }


def _output_text(value: str | bytes | None) -> str:
    """명령 출력(bytes)을 글자로 바꾼다. 풀 수 없는 바이트는 � 로 남긴다.

    bytes 를 그대로 f-string 에 넣으면 b'...' 한 줄로 깨져 운영자가 읽을 수 없다.
    """
    if isinstance(value, bytes):
        # text=True 로 받을 때처럼 줄바꿈(\r\n, \r)은 \n 으로 맞춘다. NUL 은 뺀다 (PostgreSQL 은 글자 칸에
        # NUL 을 받지 않아 기록 저장이 실패한다)
        return value.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "")
    return (value or "").replace("\x00", "")


# 리눅스(운영 Docker)인지. 시험에서 바꿔 볼 수 있도록 모듈 값으로 둔다.
_POSIX = os.name == "posix"
# 시간 초과로 플레이북을 끝낸 뒤 남은 출력을 기다리는 시간(초)
_DRAIN_TIMEOUT = 5.0
# 시간 초과 때 플레이북의 프로세스가 모두 멈추기를 기다리는 최대 시간(초)
_STOP_TIMEOUT = 2.0
# /proc 의 프로세스 상태 가운데 더는 새 프로세스를 띄울 수 없는 것: 멈춤, 추적 멈춤, 좀비, 사라지는 중
_HALTED = (b"T", b"t", b"Z", b"X", b"x")


def _signal(pid: int, sig: int, group: bool = False) -> None:
    """번호(group 이면 그 프로세스 묶음 전체)에 신호를 보낸다. 이미 끝났거나 건드릴 수 없으면 넘어간다."""
    try:
        (os.killpg if group else os.kill)(pid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def _parse_stat(stat: bytes) -> tuple[bytes, int, int, int] | None:
    """/proc/<번호>/stat 내용 "번호 (이름) 상태 부모번호 묶음번호 ..." 에서 (상태, 부모 번호, 묶음 번호, 시작 시각).

    이름에 공백이나 괄호가 들어갈 수 있어 마지막 ')' 뒤를 읽는다. 시작 시각(22번째 값, 부팅 뒤 지난
    클록 틱)은 같은 번호를 다른 프로세스가 다시 받았는지 가리는 데 쓴다.
    """
    fields = stat.rsplit(b")", 1)[-1].split()
    if len(fields) < 20 or not all(fields[i].isdigit() for i in (1, 2, 19)):
        return None
    return fields[0], int(fields[1]), int(fields[2]), int(fields[19])


def _read_stat(pid: int) -> tuple[bytes, int, int, int] | None:
    """프로세스의 (상태, 부모 번호, 묶음 번호, 시작 시각). 이미 사라졌거나 읽을 수 없으면 None."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            return _parse_stat(fh.read())
    except OSError:
        return None


def _list_pids() -> list[int]:
    """지금 있는 프로세스 번호들. 리눅스의 /proc 를 읽는다 (읽을 수 없으면 빈 목록)."""
    try:
        return [int(entry) for entry in os.listdir("/proc") if entry.isdigit()]
    except OSError:
        return []


def _stop_tree(root: int, tree: list[tuple[int, int, bool]]) -> None:
    """root 와 그 자손을 위에서부터 모두 멈추고(SIGSTOP), 찾은 자손을 차례로 tree 에 넣는다.

    tree 에는 (번호, 시작 시각, 묶음 대표인지)를 넣는다. root 는 넣지 않는다: 허브가 아직 거두지 않은
    자식이라 번호가 바뀌지 않으므로, 부르는 쪽이 확인 없이 끝낸다.
    멈춘 프로세스는 새 프로세스를 띄우지도, 끝난 자식을 거두지도 못한다. 신호는 바로 듣지 않고, 포크하던
    프로세스는 포크를 마친 뒤 멈춘다. 그래서 찾은 프로세스가 모두 실제로 멈춘(또는 끝난) 것을 본 다음에
    읽은 목록에서도 새 자식이 없을 때 끝낸다. 디스크 대기처럼 멈추지 않는 것이 있으면 _STOP_TIMEOUT 뒤에
    그대로 끝낸다.
    아직 멈추지 않은 부모는 끝난 자식을 거둘 수 있고, 거둔 번호는 다른 프로세스가 다시 받을 수 있다.
    그래서 사라졌거나 시작 시각이 바뀐 번호는 끝난 것으로 보고, 그 번호를 부모로 둔 프로세스는 더 찾지
    않는다. 끝낼 때도 시작 시각을 다시 본다 (_kill_tree).
    """
    _signal(root, signal.SIGSTOP)
    known: dict[int, int | None] = {root: None}  # 번호 -> 시작 시각 (root 는 확인하지 않는다)
    gone: set[int] = set()
    deadline = time.monotonic() + _STOP_TIMEOUT
    while True:
        # 멈췄는지 먼저 보고 목록을 나중에 읽는다. 순서가 바뀌면 목록을 읽은 뒤 포크를 마치고 멈춘
        # 프로세스의 새 자식을 놓친다.
        halted = True
        for pid, started in known.items():
            if pid in gone:
                continue
            info = _read_stat(pid)
            if info is None or (started is not None and info[3] != started):
                gone.add(pid)
            elif info[0] not in _HALTED:
                halted = False
        new = []
        for pid in _list_pids():
            if pid in known:
                continue
            info = _read_stat(pid)
            if info is not None and info[1] in known and info[1] not in gone:
                new.append((pid, info[3], info[2] == pid))
        if halted and not new:
            return
        for pid, started, leader in new:
            tree.append((pid, started, leader))
            known[pid] = started
            _signal(pid, signal.SIGSTOP)
        if time.monotonic() >= deadline:
            return
        if not new:
            time.sleep(0.01)


def _kill_tree(tree: list[tuple[int, int, bool]]) -> None:
    """_stop_tree 가 찾은 자손을 아래부터 끝낸다(SIGKILL). 묶음 대표는 묶음째 끝낸다.

    찾은 뒤에 끝나 거둬진 번호를 다른 프로세스가 받았으면(시작 시각이 다르면) 건너뛴다. 거둬진 묶음
    대표에도 묶음 신호는 보낸다: 묶음에 남은 프로세스가 있는 동안에는 리눅스가 그 번호를 새 프로세스에
    주지 않으므로, 신호는 남은 프로세스에만 간다.
    """
    for pid, started, leader in reversed(tree):
        info = _read_stat(pid)
        if info is None and not leader:
            continue
        if info is not None and info[3] != started:
            continue
        _signal(pid, signal.SIGKILL, group=leader)


def _kill_playbook(proc: subprocess.Popen) -> None:
    """제한 시간을 넘긴 플레이북과 그것이 띄운 프로세스를 모두 끝낸다.

    ansible-playbook 은 대상마다 워커 프로세스를 포크하고, 워커는 ssh 로 대상에서 명령을 실행한다.
    본 프로세스만 죽이면(subprocess.run 의 시간 초과 처리) 워커와 ssh 는 남아, 허브가 '실패'로
    기록하고 작업 폴더를 지운 뒤에도 하던 작업(파일 보내기, 모듈 실행)을 이어 간다. 그사이 다시
    배포하면 같은 서버에서 두 작업이 겹친다. 워커는 스스로 새 세션이나 새 프로세스 묶음을 만들어
    (WORKER_SESSION_ISOLATION, ansible-core 2.21 에서 확인) 플레이북의 묶음을 벗어나므로, 플레이북의
    묶음만 끝내서도 남는다.

    그래서 리눅스에서는 플레이북의 프로세스 트리를 /proc 로 찾아 위에서부터 모두 멈춘 뒤, 아래부터
    SIGKILL 을 보낸다. 묶음 대표(플레이북, 워커)는 묶음째 끝내, 부모를 잃어 트리에서 빠진 같은 묶음의
    프로세스까지 끝낸다. 찾은 프로세스는 시작 시각으로 같은 프로세스인지 확인한 뒤에 신호를 보낸다
    (_stop_tree, _kill_tree). 확인과 신호 사이의 아주 짧은 틈에 번호가 바뀌려면 번호 공간을 한 바퀴
    돌아야 하므로 따로 막지 않는다.
    남는 것: ssh ControlPersist 연결 유지 프로세스(스스로 데몬이 되어 명령 없이 연결만 쥐다가 끝난다)와,
    이미 대상에서 실행되기 시작한 모듈 하나(연결이 끊겨도 대상에서 끝까지 돌 수 있다).
    윈도우(개발용)는 본 프로세스만 끝낸다.
    """
    if proc.returncode is not None:
        return  # 이미 끝나 허브가 거뒀다. 그 번호는 이제 다른 프로세스의 것일 수 있다
    if not _POSIX:
        proc.kill()
        return
    tree: list[tuple[int, int, bool]] = []
    try:
        _stop_tree(proc.pid, tree)
    finally:
        try:
            _kill_tree(tree)
        finally:
            # 플레이북은 허브가 아직 거두지 않아 번호가 그대로다: 확인 없이 묶음째 끝낸다
            _signal(proc.pid, signal.SIGKILL, group=True)


def _output_after_kill(proc: subprocess.Popen) -> tuple:
    """플레이북을 끝낸 뒤 (stdout, stderr) 를 모은다. 보통은 처음부터 받은 출력이 모두 들어 있다.

    리눅스는 _DRAIN_TIMEOUT 까지만 기다린다. 트리와 묶음을 모두 벗어난 프로세스(데몬)가 출력 통로를
    쥐고 있으면 그때까지 받은 데까지만 쓴다. 통로는 닫혔는데 그 안에 플레이북 본체를 거두지 못하면
    (SIGKILL 이 바로 듣지 않는 디스크·NFS 대기 따위) subprocess 가 출력 없이 시간 초과를 내므로 출력이 빠진다.
    윈도우(개발용)는 받은 출력이 통로가 닫혀야 나오고, 통로를 닫는 일(with 를 나갈 때)도 그때까지
    막히므로 끝까지 기다린다 (subprocess.run 과 같다).
    """
    if not _POSIX:
        return proc.communicate()
    try:
        return proc.communicate(timeout=_DRAIN_TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        return exc.stdout, exc.stderr


def _write_bundle(folder: Path, run: dict) -> None:
    """대상으로 보낼 스크립트와 암호 파일을 작업 폴더에 쓴다. 암호 파일 이름은 받는 환경 변수 이름이다 (P_이름_FILE)."""
    folder.mkdir(mode=0o700)
    _write_private(folder / "script.sh", run["content"].encode("utf-8"))
    for name, secret in run["secrets"].items():
        _write_private(folder / f"P_{name}_FILE", f"{secret}\n".encode("utf-8") if secret else b"")


def _run_ansible(
    settings: Settings,
    snap: dict,
    cred: dict | None,
    fullchain_path: Path,
    key_path: Path,
    workdir: Path,
) -> tuple[bool, str]:
    limit = (snap.get("script") or {}).get("run_timeout") or settings.run_timeout  # 스크립트마다 따로 정할 수 있다
    inventory_path = workdir / f"inventory-{snap['name']}.yml"
    _write_private(inventory_path, inventory_yaml(settings, snap, cred).encode("utf-8"))
    bundle = None
    cmd = [
        "ansible-playbook", "-i", str(inventory_path), "deploy.yml",
        "-e", f"cert_fullchain_file={fullchain_path}",
        "-e", f"cert_key_file={key_path}",
    ]
    if snap["type"] == "script":
        bundle = workdir / f"script-{snap['name']}"
        cmd += ["-e", f"script_bundle={bundle}"]
    # cryptography 51 의 DSA 경고가 모든 배포 기록에 남지 않게 한다 (ansible 의 ssh-agent 모듈이 가져온다).
    # 경고 문구로만 거른다: 종류(category)를 적으면 Python 이 시작할 때 cryptography 를 불러오려 한다.
    warnings_filter = "ignore:DSA is deprecated"
    if os.environ.get("PYTHONWARNINGS"):
        warnings_filter = f"{os.environ['PYTHONWARNINGS']},{warnings_filter}"
    env = dict(
        os.environ, ANSIBLE_NOCOLOR="1", ANSIBLE_FORCE_COLOR="0", PYTHONUNBUFFERED="1",
        PYTHONWARNINGS=warnings_filter,
    )
    try:
        if bundle:
            _write_bundle(bundle, snap["script"])
        # 띄우기와 등록을 한 잠금 안에서 한다: 허브 종료가 시작된 뒤에는 새 플레이북을 띄우지 않고,
        # 강제로 끝낼 때(_force_stop) 띄운 플레이북을 하나도 놓치지 않는다.
        with _procs_lock:
            if _shutdown.is_set():
                return False, _NOT_STARTED_NOTE
            try:
                proc = subprocess.Popen(
                    cmd, cwd=settings.ansible_dir, env=env,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    # 리눅스: 새 세션(프로세스 묶음)으로 띄운다. 허브가 받은 신호(터미널, docker stop)와 떨어져
                    # 허브 종료 때도 끝까지 돌고, 시간 초과 때 묶음째 끝낸다
                    start_new_session=_POSIX,
                )
            except FileNotFoundError:
                return False, "ansible-playbook 명령을 찾을 수 없다. 허브에 Ansible이 설치돼 있는지 확인할 것."
            _procs.add(proc)
        with proc:  # 나갈 때 출력 통로를 닫고 프로세스를 거둔다
            try:
                try:
                    out, err = proc.communicate(timeout=limit)
                except subprocess.TimeoutExpired:
                    _kill_playbook(proc)
                    out, err = _output_after_kill(proc)
                    return False, (
                        f"제한 시간({limit}초) 초과."
                        f"{' ' + _check_note(snap) if snap['type'] == 'script' else ''}\n"
                        f"{_output_text(out)}{_output_text(err)}"
                    )
                except BaseException:
                    _kill_playbook(proc)
                    raise
            finally:
                with _procs_lock:
                    _procs.discard(proc)
    finally:
        inventory_path.unlink(missing_ok=True)
        if bundle:
            shutil.rmtree(bundle, ignore_errors=True)
    with _procs_lock:
        killed = proc in _force_killed
    if killed:
        # 허브 종료가 기다릴 시간을 넘겨 다른 스레드에서 끝냈다 (_force_stop). 받은 출력은 끊긴 곳까지 남긴다.
        return False, f"{_killed_note(snap)}\n{_output_text(out)}{_output_text(err)}"
    output = _output_text(out) + _output_text(err)
    if snap["type"] == "script" and proc.returncode != 0:
        output = _lost_note(snap, output) + output
    return proc.returncode == 0, output


def _lost_note(snap: dict, output: str) -> str:
    """스크립트를 보낸 뒤 접속이 끊겼으면 기록 앞에 붙이는 말. 아니면 빈 글자.

    Ansible 은 접속이 끊긴 대상(UNREACHABLE)에서 되돌리기(rescue)도 정리(always)도 하지 않는다.
    어디까지 갔는지는 출력에 찍힌 작업 이름(poc/roles/cert_script)으로 안다.
    """
    if not re.search(r"\bunreachable=[1-9]", output) or _SENT_TASK not in output:
        return ""  # 끊긴 것이 아니거나, 아무것도 보내기 전이다
    if _CLEAN_TASK in output:
        return (
            "[허브] 끝난 뒤 정리하는 중에 접속이 끊겼다. 배포와 되돌리기가 어떻게 됐는지는 아래 기록을 볼 것. 대상의 "
            "/tmp/certhub-* 폴더에 보낸 개인키와 암호 파일이 남아 있을 수 있으니 확인한 뒤 지울 것.\n"
        )
    if _RUN_TASK in output:
        return f"[허브] 접속이 끊겨 되돌리기(rollback)와 정리를 하지 못했을 수 있다. {_check_note(snap)}\n"
    return (
        "[허브] 스크립트를 실행하기 전에 접속이 끊겼다. 대상의 인증서는 바뀌지 않았지만, /tmp/certhub-* 폴더에 보낸 "
        "개인키와 암호 파일이 남아 있을 수 있으니 지울 것.\n"
    )


def _check_note(snap: dict) -> str:
    """복구 단계 없이 끝난 대상에서 점검할 곳. 대상 설정에서 적는다."""
    params = snap.get("params") or {}
    if snap.get("type") == "iis":
        check = f"IIS 사이트 '{params.get('iis_site', '')}' 의 HTTPS 바인딩 인증서를 점검할 것."
    elif snap.get("type") == "script":
        check = (
            f"스크립트 {params.get('script', '')} 가 도중에 멈췄다. 그것이 바꾸는 파일과 서비스를 점검할 것. "
            "대상의 /tmp/certhub-* 폴더에 보낸 개인키와 암호 파일, 바꾸기 전 파일이 남아 있을 수 있으니, 되돌린 뒤 지울 것."
        )
    else:
        check = (
            f"인증서 {params.get('cert_path', '')} 와 개인키 {params.get('key_path', '')} 가 서로 맞는지, "
            f"{params.get('cert_service', '')} 설정 검사와 reload 가 되는지 점검할 것. "
            "바꾸기 전 파일은 같은 이름에 .prev 를 붙여 남아 있을 수 있다."
        )
    return check


def _killed_note(snap: dict) -> str:
    """강제로 끝낸 플레이북의 결과 기록에 붙이는 말."""
    return _KILLED_NOTE.format(check=_check_note(snap))


def scan_targets(settings: Settings) -> None:
    """모든 대상의 제공 인증서를 조회해 기록한다 (백그라운드 스레드에서 호출).

    조회는 오래 걸릴 수 있다. 그사이 배포가 같은 대상에 더 새로운 값을 적었거나
    대상 정보가 바뀌었으면, 그 대상의 조회 결과는 버린다 (시작할 때 본 값과 비교).
    """
    with db.session_scope() as sess:
        items = [
            (t.id, t.host, t.port, t.name, t.last_check_at)
            for t in sess.scalars(select(Target)).all()
        ]

    def check(item):
        tid, host, port, name, _ = item
        try:
            fp, not_after = fetch_served(host, port, name, settings.verify_timeout)
            return tid, fp, not_after, None
        except Exception as exc:
            return tid, None, None, f"{type(exc).__name__}: {exc}"

    if not items:
        return
    with ThreadPoolExecutor(max_workers=min(20, len(items))) as pool:
        found = list(pool.map(check, items))
    seen = {item[0]: item[1:] for item in items}
    with db.session_scope() as sess:
        for tid, fp, not_after, error in found:
            host, port, name, checked = seen[tid]
            values = {"last_check_at": utcnow(), "last_check_error": error}
            if error is None:
                values.update(last_served_fp=fp, last_served_not_after=not_after)
            # 대상이 바뀌었거나(옛 정보로 조회한 값) 배포가 그사이 기록했으면 덮어쓰지 않는다.
            # 확인과 쓰기를 한 문장으로 한다. 따로 하면 확인한 뒤 쓰기 전에 확정된 배포 기록이나
            # 대상 수정을 옛 조회 값으로 덮어쓸 수 있다. 삭제된 대상은 맞는 행이 없어 그대로 지나간다.
            sess.execute(
                update(Target)
                .where(
                    Target.id == tid,
                    Target.host == host,
                    Target.port == port,
                    Target.name == name,
                    Target.last_check_at.is_(None) if checked is None
                    else Target.last_check_at == checked,
                )
                .values(**values)
                .execution_options(synchronize_session=False)
            )
