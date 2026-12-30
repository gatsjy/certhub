"""목록 화면의 거르기·정렬·쪽 나누기. 현황(/status), 대상 서버(/targets), 대상 상세, 배포 기록(/deployments),
인증서 버전(/certs), 감사 기록(/audit), 관리 콘솔의 읽기 API(console.py)가 쓴다.

값은 주소의 GET 값(query string)으로 받는다. 잘못된 값(손으로 고친 주소, 옛 북마크)은 오류 화면을 내지 않고 기본값으로
둔다. 대상 거르기는 DB 가 아니라 읽은 대상 목록에서 한다 (대상은 수백 대 이하다). 그래서 검색어에 어떤 글자가 와도 DB 에
가지 않는다 (PostgreSQL 은 NUL 이 든 글자 값을 받지 않는다).
"""
from __future__ import annotations

import re
import urllib.parse
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.orm import defer

from . import status
from . import targets as target_rules
from .models import Alert, AuditLog, Deployment, DeploymentResult, Target, User
from .targets import TYPES

# 검색어(q) 최대 길이. 넘으면 앞부분만 쓴다.
Q_MAX = 100
# 배포 기록·인증서 버전 목록의 한 쪽 줄 수
PAGE_SIZE = 50
# 대상 상세의 배포 이력 줄 수
HISTORY_MAX = 100
# 감사 기록 화면의 줄 수
AUDIT_MAX = 500

# 정렬 (값: 화면 문구). 기본은 단계순.
SORTS = {
    "stage": "단계",
    "name": "이름",
    "expiry": "만료 빠른 순",
    "checked": "마지막 점검 오래된 순",
    "state": "상태 (손볼 것 먼저)",
}
# 상태순: 접속 오류 → 불일치 → 이전 버전 → 미점검 → 일치
_STATE_ORDER = {state: i for i, state in enumerate(("error", "mismatch", "old", "unknown", "match"))}
ENABLED_LABELS = {"1": "포함", "0": "제외"}

# 제목(subject)이 대상 이름인 알림 (monitor.evaluate). 나머지(기준 인증서 만료, 승인 대기)는 제목이 버전·배포다.
TARGET_ALERT_KINDS = ("unreachable", "mismatch", "target-expiry")


def script_use(sess, policy: target_rules.Policy) -> tuple[Counter, Counter]:
    """유형이 script 인 대상이 쓰는 것: ({스크립트 파일 이름: 대상 수}, {스크립트 암호 이름: 대상 수})."""
    scripts, secrets = Counter(), Counter()
    for target in sess.scalars(select(Target).where(Target.type == "script")):
        params = target_rules.stored_params(target)
        scripts[str((params or {}).get("script") or "")] += 1
        secrets.update(target_rules.script_secrets(target.type, params, policy))
    return scripts, secrets


def _one(params: Mapping, name: str) -> str:
    value = params.get(name)
    return value if isinstance(value, str) else ""


@dataclass(frozen=True)
class TargetFilter:
    """대상 거르기·정렬 값. 빈 값은 '거르지 않음'이다."""

    q: str = ""
    state: str = ""
    type: str = ""
    stage: int | None = None
    enabled: str = ""
    sort: str = "stage"

    @property
    def active(self) -> bool:
        """거르는 값이 하나라도 있으면 True (정렬은 세지 않는다)."""
        return bool(self.q or self.state or self.type or self.stage is not None or self.enabled)

    @property
    def query(self) -> str:
        """이 거르기·정렬의 GET 값 글자 ('q=..&sort=..', 기본값은 뺀다). 검사한 값으로만 만든다."""
        pairs = [("q", self.q), ("state", self.state), ("type", self.type),
                 ("stage", "" if self.stage is None else str(self.stage)), ("enabled", self.enabled),
                 ("sort", "" if self.sort == "stage" else self.sort)]
        return urllib.parse.urlencode([(k, v) for k, v in pairs if v])


def target_filter(params: Mapping) -> TargetFilter:
    """GET 값에서 거르기·정렬 값을 읽는다. 모르는 값, 형식이 틀린 값은 버린다."""
    q = _one(params, "q").strip()[:Q_MAX]
    state = _one(params, "state")
    kind = _one(params, "type")
    raw_stage = _one(params, "stage").strip()
    stage = int(raw_stage) if re.fullmatch(r"-?[0-9]{1,9}", raw_stage) else None
    enabled = _one(params, "enabled")
    sort = _one(params, "sort")
    return TargetFilter(
        q=q,
        state=state if state in status.STATES else "",
        type=kind if kind in TYPES else "",
        stage=stage,
        enabled=enabled if enabled in ENABLED_LABELS else "",
        sort=sort if sort in SORTS else "stage",
    )


def targets_url(back_query) -> str:
    """대상 서버 목록에서 누른 단추(배포 제외/포함, 삭제) 뒤에 돌아갈 주소: 늘 /targets 이고, 그 화면의 거르기·정렬
    (양식의 back_query)을 붙인다. 값은 target_filter 로 다시 검사해 아는 값만 쓴다 (다른 주소로 보내지 않는다)."""
    raw = back_query if isinstance(back_query, str) else ""
    parsed = urllib.parse.parse_qs(raw[:1000], keep_blank_values=True)
    query = target_filter({k: v[0] for k, v in parsed.items() if v}).query
    return "/targets" + ("?" + query if query else "")


@dataclass
class TargetRow:
    """화면의 대상 한 줄: 대상, 지금 상태(status.STATES), 제공 인증서의 버전 번호(모르면 None)."""

    target: Target
    state: str
    version: int | None


def target_rows(targets: Iterable[Target], latest, fp_to_version: Mapping[str, int]) -> list[TargetRow]:
    return [
        TargetRow(t, status.served_state(t, latest, fp_to_version), status.served_version(t, fp_to_version))
        for t in targets
    ]


def _address(target: Target) -> str:
    return f"{target.host}:{target.port}"


def _matches(row: TargetRow, f: TargetFilter) -> bool:
    t = row.target
    if f.q:
        needle = f.q.casefold()
        if needle not in str(t.name or "").casefold() and needle not in _address(t).casefold():
            return False
    if f.state and row.state != f.state:
        return False
    if f.type and t.type != f.type:
        return False
    if f.stage is not None and t.stage != f.stage:
        return False
    if f.enabled and bool(t.enabled) != (f.enabled == "1"):
        return False
    return True


def _stage_key(value) -> tuple:
    # DB 를 직접 고쳐 단계에 숫자가 아닌 값이 들어 있어도 정렬이 멈추지 않게 한다 (SQLite 는 받는다)
    if isinstance(value, int) and not isinstance(value, bool):
        return (0, value, "")
    return (1, 0, str(value))


def _sort_key(sort: str):
    def base(row: TargetRow) -> tuple:
        return (_stage_key(row.target.stage), str(row.target.name or ""))

    if sort == "name":
        return lambda row: (str(row.target.name or "").casefold(), base(row))
    if sort == "expiry":
        # 만료를 모르는 대상(점검 전)은 맨 뒤
        return lambda row: (row.target.last_served_not_after is None,
                            row.target.last_served_not_after or datetime.min, base(row))
    if sort == "checked":
        # 한 번도 점검하지 않은 대상이 가장 오래된 것이다
        return lambda row: (row.target.last_check_at is not None,
                            row.target.last_check_at or datetime.min, base(row))
    if sort == "state":
        return lambda row: (_STATE_ORDER.get(row.state, len(_STATE_ORDER)), base(row))
    return base


def apply(rows: Iterable[TargetRow], f: TargetFilter) -> list[TargetRow]:
    """거르고 정렬한 줄."""
    return sorted((row for row in rows if _matches(row, f)), key=_sort_key(f.sort))


def stages(targets: Iterable[Target]) -> list:
    """대상들의 단계 값 (거르기 양식의 고르기 목록)."""
    return sorted({t.stage for t in targets}, key=_stage_key)


# ---------- 쪽 나누기 ----------

@dataclass(frozen=True)
class Page:
    number: int
    pages: int
    total: int
    size: int = PAGE_SIZE

    @property
    def offset(self) -> int:
        return (self.number - 1) * self.size

    @property
    def has_prev(self) -> bool:
        return self.number > 1

    @property
    def has_next(self) -> bool:
        return self.number < self.pages


def page_number(params: Mapping) -> int:
    """GET 값 page (1부터). 숫자가 아니거나 1보다 작으면 1."""
    raw = _one(params, "page").strip()
    return max(int(raw), 1) if re.fullmatch(r"[0-9]{1,9}", raw) else 1


def paginate(total: int, requested: int, size: int = PAGE_SIZE) -> Page:
    """쪽 정보. 마지막 쪽보다 큰 번호는 마지막 쪽으로 본다 (줄이 없으면 1쪽)."""
    pages = max(1, -(-total // size))
    return Page(number=min(max(requested, 1), pages), pages=pages, total=total, size=size)


# ---------- 배포 결과 집계 ----------

def result_tallies(sess, deployment_ids: Iterable[int]) -> dict[int, dict[str, int]]:
    """배포마다 결과 상태별 대수 {배포 id: {상태: 수}}. 배포 수와 상관없이 쿼리 한 번이다."""
    ids = list(deployment_ids)
    if not ids:
        return {}
    tallies: dict[int, dict[str, int]] = {}
    rows = sess.execute(
        select(DeploymentResult.deployment_id, DeploymentResult.status, func.count())
        .where(DeploymentResult.deployment_id.in_(ids))
        .group_by(DeploymentResult.deployment_id, DeploymentResult.status)
    )
    for dep_id, state, count in rows:
        tallies.setdefault(dep_id, {})[state] = count
    return tallies


def scope_labels(deployments, tallies: Mapping[int, Mapping[str, int]]) -> dict[int, str]:
    """배포마다 범위 문구 (status.scope_text). 대수는 결과 행 수다."""
    return {
        d.id: status.scope_text(d.scope, sum(tallies.get(d.id, {}).values()), d.retry_of) for d in deployments
    }


# ---------- 대상 상세 ----------

@dataclass(frozen=True)
class TargetDetail:
    """대상 한 대의 열린 알림과 배포 이력."""

    alerts: list[Alert]
    history: list  # (결과 행, 버전 번호, 기록이 있는지)
    history_total: int
    other_names: int  # 번호는 같고 이름이 다른 결과 행의 수


def target_detail(sess, target: Target) -> TargetDetail:
    alerts = sess.scalars(
        select(Alert)
        .where(Alert.resolved_at.is_(None), Alert.subject == target.name, Alert.kind.in_(TARGET_ALERT_KINDS))
        .order_by(Alert.first_seen, Alert.id)
    ).all()
    # 배포 이력은 번호와 이름이 모두 같은 결과 행만 (SQLite 는 지운 번호를 다시 준다. 이름을 바꾸기 전의 행은
    # 이 대상의 것이어도 빠진다: 아래 other_names 로 그 수만 알린다)
    mine = (DeploymentResult.target_id == target.id) & (DeploymentResult.target_name == target.name)
    # 기록(log)은 줄마다 20만 자까지라 읽지 않는다. 화면은 기록이 있는지만 본다 (has_log).
    history = sess.execute(
        select(DeploymentResult, Deployment.version_id,
               func.coalesce(DeploymentResult.log != "", False).label("has_log"))
        .options(defer(DeploymentResult.log))
        .join(Deployment, Deployment.id == DeploymentResult.deployment_id)
        .where(mine)
        .order_by(DeploymentResult.id.desc())
        .limit(HISTORY_MAX)
    ).all()
    history_total = sess.scalar(select(func.count()).select_from(DeploymentResult).where(mine)) or 0
    other_names = sess.scalar(
        select(func.count()).select_from(DeploymentResult)
        .where(DeploymentResult.target_id == target.id, DeploymentResult.target_name != target.name)
    ) or 0
    return TargetDetail(alerts=alerts, history=history, history_total=history_total, other_names=other_names)


# ---------- 감사 기록 ----------

def audit_entries(sess, role: str) -> list[tuple[AuditLog, str]]:
    """최근 감사 기록 AUDIT_MAX 건과 화면에 보일 사용자 이름. 관리자가 아니면 없는 계정으로 실패한 로그인의 입력
    이름을 가린다.

    계정 칸에 암호를 잘못 넣는 일이 흔하다. 그 값은 감사 기록과 DB 백업에는 그대로 남지만(앞 64자), 모든 사용자의
    화면에 보이지는 않게 한다.
    """
    entries = sess.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(AUDIT_MAX)).all()
    known = None if role == "admin" else set(sess.scalars(select(User.username)))
    return [
        (e, "(없는 계정)" if known is not None and e.action == "login.fail" and e.username not in known
         else e.username)
        for e in entries
    ]
