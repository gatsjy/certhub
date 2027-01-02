"""로그인 세션 강화 (app.auth, main 의 로그인·권한, python -m app.cli 사용자 명령)."""
import asyncio
import base64
import json
import sqlite3
import threading
import time

import httpx
import itsdangerous
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.exc import OperationalError

from app import auth, cli, crypto, db, main
from app.models import AuditLog, Target, User
from conftest import Session


# ---------- 도움 함수 ----------

def run_cli(settings, monkeypatch, *args, password=None):
    monkeypatch.setattr(cli, "load_settings", lambda: settings)
    if password is not None:
        monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": password)
    try:
        cli.main(list(args))
    except SystemExit as exc:
        return exc.code
    return 0


def cookie_payload(session: Session) -> dict:
    value = session.client.cookies.get("certhub_session")
    return json.loads(base64.b64decode(value.split(".")[0]))


def forge_cookie(settings, payload: dict) -> str:
    key = crypto.load_or_create_key(settings.session_key_file)
    signer = itsdangerous.TimestampSigner(base64.b64encode(key).decode("ascii"))
    return signer.sign(base64.b64encode(json.dumps(payload).encode("utf-8"))).decode("utf-8")


def browser_with(app, cookie_value: str) -> Session:
    session = Session(TestClient(app))
    session.client.cookies.set("certhub_session", cookie_value)
    return session


def copy_of(session: Session) -> Session:
    return browser_with(session.client.app, session.client.cookies.get("certhub_session"))


def audits(action: str) -> list[tuple[str, str]]:
    with db.session_scope() as sess:
        return [
            (a.username, a.detail)
            for a in sess.scalars(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id))
        ]


def user_row(name: str) -> User:
    with db.session_scope() as sess:
        return sess.scalar(select(User).where(User.username == name))


def logged_in(session: Session) -> bool:
    resp = session.client.get("/", follow_redirects=False)
    assert resp.status_code in (200, 303)
    return resp.status_code == 200


# ---------- 쿠키 내용 ----------

def test_cookie_carries_no_role(make_session):
    admin = make_session("admin")
    payload = cookie_payload(admin)
    assert set(payload["auth"]) == {"uid", "name", "gen", "iat"}
    assert payload["auth"]["name"] == "admin"
    assert "user" not in payload and "role" not in json.dumps(payload)


def test_role_claims_in_cookie_are_ignored(make_session, settings):
    viewer = make_session("viewer")
    app = viewer.client.app
    # 예전 형식 쿠키: 역할을 쿠키에서 읽던 때의 것
    old = browser_with(app, forge_cookie(settings, {"user": {"username": "viewer", "role": "admin"}, "csrf": "t"}))
    resp = old.client.get("/", follow_redirects=False)
    assert resp.status_code == 303 and resp.headers["location"] == "/login"
    # 유효한 viewer 로그인에 역할을 덧붙여도 쓰지 않는다
    payload = cookie_payload(viewer)
    payload["role"] = "admin"
    payload["auth"]["role"] = "admin"
    forged = browser_with(app, forge_cookie(settings, payload))
    assert forged.client.get("/credentials").status_code == 403
    assert forged.post("/targets/new", {"name": "x.example.internal", "type": "nginx"}).status_code == 403


# ---------- 기간 ----------

def test_absolute_lifetime_is_not_extended_by_use(make_session, monkeypatch):
    clock = {"now": 1_000_000.0}
    monkeypatch.setattr(auth, "_now", lambda: clock["now"])
    admin = make_session("admin")
    clock["now"] += 7 * 3600
    assert admin.post("/scan", token_from="/").status_code == 303  # 쿠키를 다시 서명하는 요청
    assert logged_in(admin)
    clock["now"] += 3600 + 1  # 로그인한 때부터 8시간 넘음
    resp = admin.client.get("/", follow_redirects=False)
    assert resp.status_code == 303 and resp.headers["location"] == "/login"
    payload = cookie_payload(admin)
    assert "auth" not in payload and "csrf" in payload  # 로그인만 지우고 CSRF 토큰은 남긴다


def test_login_time_in_the_future_is_rejected(make_session, settings):
    admin = make_session("admin")
    payload = cookie_payload(admin)
    payload["auth"]["iat"] = int(time.time()) + 3600
    assert not logged_in(browser_with(admin.client.app, forge_cookie(settings, payload)))


@pytest.mark.parametrize("bad", [
    "x", [], {"uid": "1", "name": "admin", "gen": 0, "iat": 0},
    {"uid": True, "name": "admin", "gen": 0, "iat": 0}, {"uid": 1, "name": "admin", "gen": 0},
])
def test_malformed_login_claims(bad):
    session = {"auth": bad, "csrf": "t"}
    if isinstance(bad, dict) and "iat" in bad:
        bad["iat"] = int(time.time())
    assert auth._claims(session) is None
    assert auth.session_user(session) is None  # 형식이 틀리면 DB 를 읽지 않고 거부한다
    assert "auth" not in session and session["csrf"] == "t"


# ---------- 로그인·로그아웃 ----------

def test_failed_login_logs_out_current_user(make_session):
    admin = make_session("admin")
    resp = admin.login("admin", "wrong-password")
    assert resp.headers["location"] == "/login"
    assert not logged_in(admin)
    assert "계정 또는 암호가 맞지 않습니다." in admin.client.get("/login").text
    # 다른 계정으로 실패해도 지금 로그인은 끊긴다
    other = make_session("admin")
    other.login("operator", "wrong-password")
    assert not logged_in(other)


def test_logout_invalidates_copies_and_other_browsers(make_session):
    a = make_session("admin")
    stolen = copy_of(a)
    c = make_session("admin")  # 같은 계정의 다른 브라우저
    assert logged_in(stolen) and logged_in(c)
    resp = a.post("/logout", token_from="/")
    assert resp.status_code == 303 and resp.headers["location"] == "/login"
    assert not logged_in(a) and not logged_in(stolen) and not logged_in(c)
    assert audits("logout") == [("admin", "")]
    assert a.login("admin", make_session.passwords["admin"]).headers["location"] == "/"
    assert logged_in(a)


def test_stale_cookie_cannot_log_user_out(make_session):
    a = make_session("admin")
    stale = copy_of(a)
    a.post("/logout", token_from="/")
    a.login("admin", make_session.passwords["admin"])  # 새 세대로 다시 로그인
    stale.post("/logout", token_from="/login")
    assert logged_in(a)
    assert len(audits("logout")) == 1


def test_logout_survives_db_error(make_session, monkeypatch):
    admin = make_session("admin")
    token = admin.csrf("/")

    def broken(session):
        raise OperationalError("UPDATE", {}, Exception("database is locked"))

    monkeypatch.setattr(main.auth, "logout", broken)
    resp = admin.client.post("/logout", data={"csrf": token}, follow_redirects=False)
    assert resp.status_code == 303 and resp.headers["location"] == "/login"
    assert "auth" not in (cookie_payload(admin) if admin.client.cookies.get("certhub_session") else {})
    assert "다른 곳의 로그인은 끊지 못했다" in admin.client.get("/login").text


# ---------- 사용 중지 ----------

def test_disable_user_cuts_off_and_blocks_login(make_session, settings, monkeypatch):
    monkeypatch.setattr(main, "LOGIN_FAIL_DELAY", 0.3)
    operator = make_session("operator")
    assert run_cli(settings, monkeypatch, "disable-user", "operator") == 0
    assert not logged_in(operator)
    before = operator.client.cookies.get("certhub_session")
    resp = operator.client.post(
        "/targets/new", data={"name": "x.example.internal", "type": "nginx", "csrf": "t"},
        follow_redirects=False,
    )
    assert resp.status_code == 303 and resp.headers["location"] == "/login"
    with db.session_scope() as sess:
        assert sess.scalar(select(Target)) is None

    calls = []
    real_verify = crypto.verify_password
    monkeypatch.setattr(main.crypto, "verify_password", lambda p, h: calls.append(1) or real_verify(p, h))
    anon = make_session(None)
    started = time.monotonic()
    resp = anon.login("operator", make_session.passwords["operator"])
    assert time.monotonic() - started >= 0.3
    assert resp.headers["location"] == "/login" and len(calls) == 1
    assert "계정 또는 암호가 맞지 않습니다." in anon.client.get("/login").text
    assert audits("login.fail")[-1] == ("operator", "사용 중지된 계정")
    assert audits("user.disable") == [("cli", "operator")]

    assert run_cli(settings, monkeypatch, "enable-user", "operator") == 0
    assert anon.login("operator", make_session.passwords["operator"]).headers["location"] == "/"
    assert not logged_in(browser_with(operator.client.app, before))  # 중지 전 쿠키는 되살아나지 않는다
    assert audits("user.enable") == [("cli", "operator")]


def test_wrong_password_on_disabled_account_has_no_detail(make_session, settings, monkeypatch):
    anon = make_session(None)
    run_cli(settings, monkeypatch, "disable-user", "viewer")
    anon.login("viewer", "wrong-password")
    assert audits("login.fail")[-1] == ("viewer", "")


# ---------- 역할 ----------

def test_role_is_read_from_db_each_request(make_session):
    operator = make_session("operator")
    with db.session_scope() as sess:  # 세대를 올리지 않고 DB 를 직접 고친 경우
        sess.execute(text("UPDATE \"user\" SET role = 'viewer' WHERE username = 'operator'"))
    assert operator.post("/targets/new", {"name": "x.example.internal", "type": "nginx"}).status_code == 403
    assert "(viewer)" in operator.client.get("/status").text
    with db.session_scope() as sess:
        sess.execute(text("UPDATE \"user\" SET role = 'root' WHERE username = 'operator'"))
    assert not logged_in(operator)
    anon = make_session(None)
    assert anon.login("operator", make_session.passwords["operator"]).headers["location"] == "/login"
    assert audits("login.fail")[-1] == ("operator", "역할이 잘못됐다: root")


def test_set_role_ends_sessions(make_session, settings, monkeypatch):
    operator = make_session("operator")
    assert run_cli(settings, monkeypatch, "set-role", "operator", "operator") == 0
    assert logged_in(operator)  # 같은 역할이면 아무것도 바꾸지 않는다
    assert run_cli(settings, monkeypatch, "set-role", "operator", "viewer") == 0
    assert not logged_in(operator)
    assert audits("user.set-role") == [("cli", "operator: operator → viewer")]
    assert user_row("operator").role == "viewer"


def test_set_password_ends_sessions(make_session, settings, monkeypatch):
    admin = make_session("admin")
    new_password = "new-password-123456"
    assert run_cli(settings, monkeypatch, "set-password", "admin", password=new_password) == 0
    assert not logged_in(admin)
    anon = make_session(None)
    assert anon.login("admin", make_session.passwords["admin"]).headers["location"] == "/login"
    assert anon.login("admin", new_password).headers["location"] == "/"


def test_logout_user_one_and_all(make_session, settings, monkeypatch, capsys):
    sessions = {role: make_session(role) for role in ("admin", "operator", "viewer")}
    assert run_cli(settings, monkeypatch, "logout-user", "operator") == 0
    assert [logged_in(sessions[r]) for r in ("admin", "operator", "viewer")] == [True, False, True]
    assert run_cli(settings, monkeypatch, "logout-user", "--all") == 0
    assert not any(logged_in(s) for s in sessions.values())
    assert audits("user.logout") == [("cli", "operator"), ("cli", "전체 3명")]
    capsys.readouterr()
    assert run_cli(settings, monkeypatch, "logout-user", "operator", "--all") == 2  # 둘 다 주면 거부
    assert run_cli(settings, monkeypatch, "logout-user") == 2  # 아무것도 안 주면 거부


@pytest.mark.sqlite_only  # SQLite 만 지운 번호를 다시 준다
def test_deleted_user_and_reused_id(make_session, settings, monkeypatch):
    sessions = {role: make_session(role) for role in ("admin", "operator", "viewer")}
    viewer_id = user_row("viewer").id
    with db.session_scope() as sess:
        assert sess.scalar(select(User.id).order_by(User.id.desc())) == viewer_id
        sess.execute(text("DELETE FROM \"user\" WHERE username = 'viewer'"))
    assert not logged_in(sessions["viewer"])
    with db.session_scope() as sess:  # SQLite 가 지운 번호를 새 사용자에게 다시 준다
        sess.add(User(username="newbie", pw_hash=crypto.hash_password("x" * 16), role="admin"))
    assert user_row("newbie").id == viewer_id and user_row("newbie").session_gen == 0
    assert not logged_in(sessions["viewer"])


@pytest.mark.parametrize("name", ["a" * 65, " admin2", "admin2 ", "ad min", "ad\tmin", "ad\x1bmin", ""])
def test_cli_create_user_refuses_bad_names(settings, monkeypatch, name):
    """화면 로그인으로 들어올 수 없거나 DB 열(64자)을 넘는 이름은 만들지 않는다."""
    assert run_cli(settings, monkeypatch, "create-user", name, password="x" * 16) == (
        "계정 이름은 1~64자이고 공백·제어 문자를 쓸 수 없다."
    )
    db.init(settings.db_url)
    with db.session_scope() as sess:
        assert sess.scalar(select(User).where(User.username == name)) is None


def test_cli_create_user_accepts_64_chars(settings, monkeypatch):
    name = "svc." + "k" * 60
    assert run_cli(settings, monkeypatch, "create-user", name, "--role", "viewer", password="x" * 16) == 0
    assert user_row(name).role == "viewer"


def test_cli_unknown_user_and_last_admin_warning(make_session, settings, monkeypatch, capsys):
    make_session(None)
    assert run_cli(settings, monkeypatch, "disable-user", "nobody") == "없는 계정이다."
    capsys.readouterr()
    assert run_cli(settings, monkeypatch, "disable-user", "admin") == 0
    assert "쓸 수 있는 admin 이 없다" in capsys.readouterr().err
    assert run_cli(settings, monkeypatch, "list-users") == 0
    out = capsys.readouterr().out
    assert "admin\tadmin\t사용 중지" in out and "operator\toperator\t사용 중\t" in out


# ---------- 요청 처리 ----------

def test_login_page_does_not_look_up_user(make_session, monkeypatch):
    admin = make_session("admin")

    def broken(session):
        raise AssertionError("로그인 화면은 DB 를 읽지 않는다")

    monkeypatch.setattr(main.auth, "session_user", broken)
    page = admin.client.get("/login")
    assert page.status_code == 200 and "로그아웃" not in page.text


def test_writer_reads_user_off_the_event_loop(make_session, monkeypatch):
    operator = make_session("operator")
    token = operator.csrf("/targets")
    entered, release = threading.Event(), threading.Event()
    real = auth.session_user

    def slow(session):
        if threading.current_thread() is threading.main_thread():
            raise AssertionError("이벤트 루프 스레드에서 불렀다")
        entered.set()
        release.wait(5)
        return real(session)

    monkeypatch.setattr(main.auth, "session_user", slow)

    async def scenario():
        transport = httpx.ASGITransport(app=operator.client.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver",
                                     cookies=operator.client.cookies) as client:
            post = asyncio.create_task(client.post(
                "/targets/new",
                data={"name": "x.example.internal", "type": "nginx", "cert_path": "/etc/nginx/a.pem",
                      "key_path": "/etc/nginx/a.key", "csrf": token},
            ))
            while not entered.is_set():
                await asyncio.sleep(0.01)
            other = await asyncio.wait_for(client.get("/login"), 2)  # 그사이 다른 화면은 답한다
            release.set()
            return other, await post

    other, posted = asyncio.run(scenario())
    assert other.status_code == 200
    assert posted.status_code == 303 and posted.headers["location"] == "/targets"


@pytest.mark.sqlite_only  # 옛 SQLite 파일 DB 에 열 더하기
def test_old_database_gets_user_columns(settings):
    path = settings.db_url[len("sqlite:///"):]
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE user (id INTEGER PRIMARY KEY, username VARCHAR(64) UNIQUE, pw_hash VARCHAR(255), "
        "role VARCHAR(16), created_at DATETIME)"
    )
    conn.execute(
        "INSERT INTO user (username, pw_hash, role, created_at) VALUES (?, ?, 'admin', '2026-01-01 00:00:00')",
        ("old", crypto.hash_password("old-password-1234")),
    )
    conn.commit()
    conn.close()
    db.init(settings.db_url)
    db.init(settings.db_url)  # 두 번 해도 된다
    row = user_row("old")
    assert row.session_gen == 0 and row.disabled_at is None
    app = main.create_app(settings)
    session = Session(TestClient(app))
    assert session.login("old", "old-password-1234").headers["location"] == "/"
    assert logged_in(session)


# ---------- auth 단위 ----------

def test_session_user_and_logout_compare_generation(settings):
    db.init(settings.db_url)
    with db.session_scope() as sess:
        sess.add(User(username="u", pw_hash="x", role="viewer"))
    row = user_row("u")
    cookie = {}
    auth.start_session(cookie, row.id, "u", row.session_gen)
    assert auth.session_user(cookie) == {"id": row.id, "username": "u", "role": "viewer"}
    stale = json.loads(json.dumps(cookie))
    assert auth.logout(cookie) is True
    assert user_row("u").session_gen == 1
    assert auth.session_user(cookie) is None and "auth" not in cookie
    assert auth.logout(stale) is False  # 이미 끊긴 쿠키로는 세대를 올리지 못한다
    assert user_row("u").session_gen == 1
