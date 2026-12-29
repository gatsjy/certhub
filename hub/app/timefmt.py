"""화면·메일·오류 문구용 시각 표시. 저장은 UTC 그대로 두고, 보여줄 때만 한국 시간으로 바꾼다."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

# 한국은 서머타임이 없어 고정 +9시간으로 충분하다 (Windows 에서도 tzdata 불필요).
KST = timezone(timedelta(hours=9), "KST")


def to_kst(dt: datetime) -> datetime:
    """시간대 정보 없는 값은 UTC로 간주한다 (DB 저장 규칙)."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(KST)


def fmt(dt: datetime | None, with_time: bool = True) -> str:
    if dt is None:
        return "-"
    return to_kst(dt).strftime("%Y-%m-%d %H:%M KST" if with_time else "%Y-%m-%d")
