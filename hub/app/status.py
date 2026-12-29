"""대상 서버의 지금 상태(제공 인증서)와 배포 범위 문구. 현황·대상 서버 목록·대상 상세·버전 화면이 같은 판단을 쓴다."""
from __future__ import annotations

from collections.abc import Iterable, Mapping

from sqlalchemy import select

from .models import CertVersion, Target

# 상태 이름과 화면 문구. 순서는 합계 칸의 순서다.
STATES = ("match", "old", "mismatch", "error", "unknown")
STATE_LABELS = {
    "match": "일치",
    "old": "이전 버전",
    "mismatch": "불일치",
    "error": "접속 오류",
    "unknown": "미점검",
}


def fp_versions(sess) -> dict[str, int]:
    """허브에 올린 모든 인증서의 {SHA-256 지문: 버전 번호}. 지문은 버전마다 하나다 (같은 지문은 다시 올릴 수 없다).

    쿼리 한 번이다. 화면마다 한 번 읽어 served_state·served_version 에 넘긴다.
    """
    return {fp: version_id for fp, version_id in sess.execute(select(CertVersion.fp_sha256, CertVersion.id))}


def _fp_of(latest) -> str | None:
    if latest is None:
        return None
    if isinstance(latest, str):
        return latest or None
    return getattr(latest, "fp_sha256", None)


def served_state(target: Target, latest, fp_to_version: Mapping[str, int]) -> str:
    """대상의 지금 상태 (STATES 가운데 하나).

    - error: 마지막 점검에서 접속하지 못했다 (last_check_error). 만료·지문 칸은 마지막으로 본 값이다.
    - unknown: 아직 점검하지 않았다 (제공 지문 없음).
    - match: 제공 인증서가 기준 인증서(가장 최근 업로드)다.
    - old: 기준이 아닌, 허브에 올린 다른 버전이다 (served_version 으로 버전 번호).
    - mismatch: 허브에 올린 어느 버전과도 다르다 (모르는 인증서). 올린 인증서가 하나도 없을 때도 이것이다.
    latest: 기준 인증서 (CertVersion, 지문 글자, 또는 None). fp_to_version: fp_versions() 의 값.
    """
    if target.last_check_error:
        return "error"
    served = target.last_served_fp
    if not served:
        return "unknown"
    if served == _fp_of(latest):
        return "match"
    if served in fp_to_version:
        return "old"
    return "mismatch"


def served_version(target: Target, fp_to_version: Mapping[str, int]) -> int | None:
    """대상이 마지막 점검에서 제공하던 인증서의 버전 번호. 모르는 인증서이거나 점검 전이면 None."""
    served = target.last_served_fp
    return fp_to_version.get(served) if served else None


def count_states(states: Iterable[str]) -> dict[str, int]:
    """상태별 대수 {상태: 수}. 모든 상태가 들어 있다 (없으면 0)."""
    counts = dict.fromkeys(STATES, 0)
    for state in states:
        counts[state] = counts.get(state, 0) + 1
    return counts


def stale_targets(targets: Iterable[Target], fp: str) -> list[Target]:
    """targets 가운데 지문 fp 의 인증서를 제공하지 않는 대상 (미점검·접속 오류 포함).

    배포 범위 '이 인증서를 쓰지 않는 서버만'(stale). 화면의 대수와 배포 시작(deployer.start_deployment)이 같은 판단을 쓴다.
    """
    return [t for t in targets if t.last_check_error or t.last_served_fp != fp]


# ---------- 배포 범위 ----------

SCOPE_LABELS = {
    "all": "전체",
    "stale": "이 인증서를 쓰지 않는 서버",
    "selected": "고른 서버",
}


def scope_text(scope: str | None, count: int | None = None, retry_of: int | None = None) -> str:
    """배포 범위 문구. count 는 그 배포의 대상 수 (결과 행 수).

    '전체', '이 인증서를 쓰지 않는 서버 N대', '고른 서버 N대', 다시 배포는 '#N 재시도'.
    """
    if retry_of is not None:
        text = f"#{retry_of} 재시도"
        return f"{text} {count}대" if count is not None else text
    label = SCOPE_LABELS.get(scope or "all", scope or "all")
    if (scope or "all") == "all" or count is None:
        return label
    return f"{label} {count}대"
