"""배포 스크립트마다 관리자가 정한 것(scripts.Setting)을 DB 에 저장하고 읽는다.

규칙(targets.Policy)은 스크립트를 물을 때마다 이것을 함께 본다. 대상 수만큼 되풀이해 묻고, 이미 DB 세션을 연 채로
묻기도 하므로 DB 를 매번 읽지 않고 기억해 둔다 (current). 허브는 프로세스 하나이고 바꾸는 곳은 save 뿐이다.
"""
from __future__ import annotations

import json
import threading
from collections.abc import Iterable, Mapping

from sqlalchemy import select

from . import db, scripts
from .models import ScriptSetting, utcnow

_lock = threading.Lock()
_known: tuple[object, Mapping[str, scripts.Setting]] | None = None  # (DB, {파일 이름: 설정})


class SettingConflict(ValueError):
    """화면을 연 뒤 다른 사람이 같은 스크립트의 설정을 바꿨다."""


def _defaults(text: str | None) -> dict[str, str]:
    """저장된 기본값. 깨졌으면 빈 사전: 머리말의 기본값을 쓴다."""
    try:
        found = json.loads(text or "{}")
    except ValueError:
        return {}
    return {k: v for k, v in found.items() if isinstance(v, str) and v} if isinstance(found, dict) else {}


def from_rows(rows: Iterable[tuple]) -> dict[str, scripts.Setting]:
    """[(name, enabled, defaults_json, run_timeout, verify_wait, rev, updated_by, updated_at)] 를 {이름: 설정} 으로."""
    return {
        name: scripts.Setting(
            enabled=bool(enabled), defaults=_defaults(defaults), run_timeout=run_timeout or None,
            verify_wait=verify_wait or None, rev=rev or 0, by=by or "", at=at,
        )
        for name, enabled, defaults, run_timeout, verify_wait, rev, by, at in rows
    }


_COLUMNS = (
    ScriptSetting.name, ScriptSetting.enabled, ScriptSetting.defaults_json, ScriptSetting.run_timeout,
    ScriptSetting.verify_wait, ScriptSetting.rev, ScriptSetting.updated_by, ScriptSetting.updated_at,
)


def reload() -> Mapping[str, scripts.Setting]:
    """DB 에서 다시 읽는다. 허브를 시작할 때와 저장한 뒤에 부른다."""
    global _known
    with _lock:
        engine = db._engine
        if engine is None:
            return {}
        with db.session_scope() as sess:
            found = from_rows(sess.execute(select(*_COLUMNS)).all())
        _known = (engine, found)
        return found


def current() -> Mapping[str, scripts.Setting]:
    """지금 설정 {파일 이름: 설정}. DB 를 열지 않았으면 (관리 명령) 비어 있다."""
    known = _known
    return known[1] if known is not None and known[0] is db._engine else reload()


def _changes(script: scripts.Script, new: scripts.Setting) -> list[str]:
    """감사 기록에 남길 바뀐 항목. 기본값에는 암호가 없다 (암호의 이름뿐이다)."""
    old, out = script.setting, []
    if old.enabled != new.enabled:
        out.append("사용" if new.enabled else "사용 안 함")
    for label, a, b in (
        ("제한 시간", old.run_timeout, new.run_timeout), ("새 인증서 대기", old.verify_wait, new.verify_wait),
    ):
        if a != b:
            out.append(f"{label} {f'{a}초' if a else '기본'} → {f'{b}초' if b else '기본'}")
    for param in script.params:
        a, b = old.defaults.get(param.name, ""), new.defaults.get(param.name, "")
        if a != b:
            out.append(f"{param.label} 기본값 {a or '없음'} → {b or '없음'}")
    return out


def save(script: scripts.Script, new: scripts.Setting, *, seen: int, by: str) -> list[str]:
    """설정을 저장하고 바뀐 항목을 돌려준다. 바뀐 것이 없으면 아무것도 쓰지 않는다. 값은 부르는 쪽이 검사한다.

    seen: 화면에서 본 rev. 지금 것과 다르면 SettingConflict (다른 사람이 바꾼 것을 모르고 덮어쓰지 않게).
    """
    with db.session_scope() as sess:
        row = sess.get(ScriptSetting, script.name)
        if (row.rev if row else 0) != seen:
            raise SettingConflict(
                "설정: 화면을 연 뒤 다른 관리자가 바꿨다. 지금 설정을 불러와 확인한 뒤 다시 저장할 것"
            )
        changed = _changes(script, new)
        if not changed:
            return []
        if row is None:
            row = ScriptSetting(name=script.name, rev=0)
            sess.add(row)
        row.enabled, row.run_timeout, row.verify_wait = new.enabled, new.run_timeout, new.verify_wait
        row.defaults_json = json.dumps(dict(new.defaults), ensure_ascii=False)
        row.rev, row.updated_by, row.updated_at = seen + 1, by, utcnow()
        db.audit(sess, by, "script.update", f"{script.name}: {', '.join(changed)}")
    reload()
    return changed


# ---------- 배포가 시작할 때 적어 두는 것 (models.DeploymentScript.settings_json) ----------

def pinned_text(setting: scripts.Setting) -> str:
    return json.dumps(
        {"defaults": dict(setting.defaults), "run_timeout": setting.run_timeout, "verify_wait": setting.verify_wait},
        ensure_ascii=False,
    )


def from_pinned(text: str | None) -> scripts.Setting:
    """배포에 적어 둔 설정. 이 기능이 생기기 전에 시작한 배포(NULL)는 정한 것이 없다."""
    found = json.loads(text) if text else {}
    return scripts.Setting(
        defaults=found.get("defaults") or {}, run_timeout=found.get("run_timeout"), verify_wait=found.get("verify_wait"),
    )
