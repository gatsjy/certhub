"""로그인 세션.

로그인 상태는 서버에 저장하지 않고 session.key 로 서명한 쿠키(SessionMiddleware)에 둔다. 쿠키에는
session["auth"] = {"uid", "name", "gen", "iat"} 만 넣고 역할은 넣지 않는다. 요청마다 DB 에서 사용자를
다시 읽어 확인하고 역할도 DB 에서 가져온다 (session_user).

- 로그인한 때(iat)부터 SESSION_MAX_AGE 가 지나면 끝난다. 쓰는 동안 늘어나지 않는다. 미들웨어는 응답마다
  쿠키에 다시 서명해 그 자체의 유효 기간은 계속 늘어나므로, 기간은 여기서 iat 로 잰다.
- User.session_gen 을 올리면 그 사용자의 모든 쿠키(다른 브라우저, 새어 나간 사본 포함)가 다음 요청부터
  무효다. 로그아웃과 명령줄의 암호·역할 변경, 사용 중지·재개, logout-user 가 올린다.
- 이름도 확인한다. SQLite 는 가장 큰 번호의 행을 지우면 그 번호를 다음 사용자에게 다시 주므로, 번호만
  보면 지운 사용자의 쿠키로 새 사용자 계정이 열릴 수 있다.

DB 를 읽거나 쓰는 함수는 이벤트 루프에서 부르지 않는다 (run_in_threadpool). FastAPI 를 가져오지 않아
명령줄(cli.py)에서도 쓴다.
"""
from __future__ import annotations

import time

from sqlalchemy import select, update

from . import db
from .models import ROLES, User

SESSION_MAX_AGE = 8 * 3600
# 허브 시계가 조금 뒤로 갔을 때 방금 만든 쿠키를 거부하지 않도록 두는 여유(초)
_CLOCK_SKEW = 60
_now = time.time  # 시험에서 바꾼다


def start_session(session, uid: int, name: str, gen: int) -> None:
    session["auth"] = {"uid": uid, "name": name, "gen": gen, "iat": int(_now())}


def drop_login(session) -> None:
    """쿠키에서 로그인만 지운다. CSRF 토큰과 알림 문구는 남긴다."""
    session.pop("auth", None)
    session.pop("user", None)  # 역할을 쿠키에 담던 예전 형식


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _claims(session) -> dict | None:
    """형식이 맞고 기간 안인 로그인 정보. 아니면 None."""
    auth = session.get("auth")
    if not isinstance(auth, dict):
        return None
    uid, name, gen, iat = (auth.get(key) for key in ("uid", "name", "gen", "iat"))
    if not (_is_int(uid) and isinstance(name, str) and _is_int(gen) and _is_int(iat)):
        return None
    now = _now()
    if not now - SESSION_MAX_AGE < iat <= now + _CLOCK_SKEW:
        return None
    return auth


def has_login(session) -> bool:
    """쿠키에 로그인 정보가 들어 있는가 (유효한지는 따지지 않는다)."""
    return "auth" in session or "user" in session


def session_user(session) -> dict | None:
    """쿠키의 로그인을 DB 와 맞춘다. 맞으면 {"id", "username", "role"}, 아니면 로그인을 지우고 None.

    DB 를 읽는다. 아무것도 쓰지 않는다 (요청마다 불린다).
    """
    claims = _claims(session)
    if claims is None:
        drop_login(session)
        return None
    with db.session_scope() as sess:
        row = sess.execute(
            select(User.username, User.role).where(
                User.id == claims["uid"],
                User.username == claims["name"],
                User.session_gen == claims["gen"],
                User.disabled_at.is_(None),
            )
        ).first()
    if row is None or row.role not in ROLES:
        drop_login(session)
        return None
    return {"id": claims["uid"], "username": row.username, "role": row.role}


def logout(session) -> bool:
    """이 쿠키가 아직 유효하면 그 사용자의 세션 세대를 올려 모든 쿠키를 끊는다 (DB 쓰기).

    세대가 쿠키와 같을 때만 올린다. 이미 끊긴 옛 쿠키(새어 나간 사본)로 로그아웃을 보내 사용자의
    새 로그인을 끊을 수 없게 한다.
    """
    claims = _claims(session)
    if claims is None:
        return False
    with db.session_scope() as sess:
        changed = sess.execute(
            update(User)
            .where(
                User.id == claims["uid"],
                User.username == claims["name"],
                User.session_gen == claims["gen"],
                User.disabled_at.is_(None),
            )
            .values(session_gen=User.session_gen + 1)
            .execution_options(synchronize_session=False)
        ).rowcount
        if changed:
            db.audit(sess, claims["name"], "logout")
    return bool(changed)


def end_sessions(user: User) -> None:
    """열린 DB 세션 안의 사용자. 저장할 때 UPDATE ... SET session_gen = session_gen + 1 이 된다."""
    user.session_gen = User.session_gen + 1


def end_all_sessions(sess) -> int:
    return sess.execute(
        update(User).values(session_gen=User.session_gen + 1)
        .execution_options(synchronize_session=False)
    ).rowcount
