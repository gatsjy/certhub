"""웹 화면 보안 (CSRF 토큰 서명, 보안 헤더·CSP, 화면 권한, 감사 화면, 경로 번호 범위, 쿠키 속성, 시작 검사)."""
import asyncio
import base64
import importlib.util
import json
import re
import threading
from dataclasses import replace
from html import unescape
from pathlib import Path

import httpx
import pytest
from sqlalchemy import event, func, select

from app import config, db, main
from app.models import AuditLog, CertVersion, Credential, Deployment, DeploymentResult, ScriptSetting, Target, User
from conftest import Session, key_pem, pem

NGINX = {"type": "nginx", "cert_path": "/etc/nginx/ssl/a.pem", "key_path": "/etc/nginx/ssl/a.key",
         "enabled": "on"}
TEMPLATES = Path(main.__file__).parent / "templates"


def cookie_payload(session: Session) -> dict:
    value = session.client.cookies.get("certhub_session")
    return json.loads(base64.b64decode(value.split(".")[0]))


def add_target(session, name="a.example.internal"):
    resp = session.post("/targets/new", {"name": name, **NGINX})
    assert resp.headers["location"] == "/targets", resp.headers
    with db.session_scope() as sess:
        return sess.scalar(select(Target.id).where(Target.name == name))


def flashes(page: str) -> list[tuple[str, str]]:
    return [(kind, unescape(text)) for kind, text in re.findall(r'<div class="flash (\w+)">(.*?)</div>', page)]


def upload(session, pki):
    return session.post(
        "/certs/upload",
        files={"cert": ("fullchain.pem", pem(pki.leaf) + pem(pki.inter)), "key": ("privkey.pem", key_pem(pki.leaf_key))},
        token_from="/certs/upload",
    )


# ---------- WEB-1: CSRF 토큰은 쿠키 값에서 만들 수 없다 ----------

def test_cookie_value_alone_does_not_pass_csrf(make_session):
    """쿠키를 받은 사람(127.0.0.1 의 다른 포트 서버)이 쿠키에서 꺼낸 값으로는 양식을 보낼 수 없다."""
    admin = make_session("admin")
    token = admin.csrf("/targets")
    nonce = cookie_payload(admin)["csrf"]
    assert token != nonce and len(token) == 43  # 크기 계산(test_bodylimit)과 같은 길이
    forged = admin.client.post("/targets/new", data={"name": "evil.example.internal", **NGINX, "csrf": nonce},
                               follow_redirects=False)
    assert forged.status_code == 403
    assert admin.client.post("/credentials/new", data={"name": "evil", "kind": "ssh", "username": "x",
                                                       "csrf": nonce}, follow_redirects=False).status_code == 403
    with db.session_scope() as sess:
        assert sess.scalar(select(Target)) is None and sess.scalar(select(Credential)) is None
    # 화면의 토큰은 통과한다
    ok = admin.client.post("/targets/new", data={"name": "ok.example.internal", **NGINX, "csrf": token},
                           follow_redirects=False)
    assert ok.status_code == 303 and ok.headers["location"] == "/targets"


def test_csrf_token_is_bound_to_the_session_key(make_session, settings):
    """같은 쿠키 값이라도 다른 허브(session.key)의 토큰은 통하지 않는다."""
    admin = make_session("admin")
    token = admin.csrf("/targets")
    other = settings.data_dir / "other-session.key"
    from app import crypto
    other_key = crypto.load_or_create_key(other)
    import hashlib
    import hmac
    nonce = cookie_payload(admin)["csrf"]
    foreign = base64.urlsafe_b64encode(
        hmac.new(hmac.new(other_key, b"certhub-csrf", hashlib.sha256).digest(), nonce.encode(), hashlib.sha256)
        .digest()
    ).rstrip(b"=").decode()
    assert foreign != token
    resp = admin.client.post("/targets/new", data={"name": "x.example.internal", **NGINX, "csrf": foreign},
                             follow_redirects=False)
    assert resp.status_code == 403


def test_login_form_token_works_and_cookie_nonce_does_not(make_session):
    anon = make_session(None)
    token = anon.csrf("/login")
    nonce = cookie_payload(anon)["csrf"]
    password = make_session.passwords["admin"]
    bad = anon.client.post("/login", data={"username": "admin", "password": password, "csrf": nonce},
                           follow_redirects=False)
    assert bad.status_code == 403
    good = anon.client.post("/login", data={"username": "admin", "password": password, "csrf": token},
                            follow_redirects=False)
    assert good.status_code == 303 and good.headers["location"] == "/"


# ---------- WEB-5: 한글 CSRF 값, 범위 밖 번호 ----------

@pytest.mark.parametrize("sent", ["한글", "é" * 43, "x" * 43])
def test_non_ascii_csrf_is_403_not_500(make_session, sent):
    anon = make_session(None)
    anon.csrf("/login")
    resp = anon.client.post("/login", data={"username": "admin", "password": "x", "csrf": sent},
                            follow_redirects=False)
    assert resp.status_code == 403
    admin = make_session("admin")
    resp = admin.client.post("/targets/new", data={"name": "a.example.internal", **NGINX, "csrf": sent},
                             follow_redirects=False)
    assert resp.status_code == 403


@pytest.mark.parametrize("path", [
    f"/certs/{2**31}", f"/certs/{2**63}", f"/certs/{10**23}", "/certs/0", "/certs/-1", f"/deployments/{2**31}",
    f"/deployments/{10**23}",
    f"/deployments/1/log/{10**23}", f"/deployments/{10**23}/log/1", f"/targets/{10**23}/edit",
])
def test_out_of_range_ids_are_422(make_session, path):
    admin = make_session("admin")
    assert admin.client.get(path).status_code == 422


@pytest.mark.parametrize("path", [
    f"/targets/{2**31}/delete", f"/targets/{2**31}/enabled", f"/targets/{10**23}/delete", f"/targets/{10**23}/edit",
    f"/credentials/{10**23}/delete",
    f"/certs/{10**23}/deploy", f"/deployments/{10**23}/cancel", f"/deployments/{10**23}/retry",
    f"/deployments/{10**23}/continue",
])
def test_out_of_range_ids_on_writes_are_422(make_session, path):
    admin = make_session("admin")
    assert admin.post(path, NGINX if path.endswith("/edit") else {}).status_code == 422


def test_largest_id_is_still_404(make_session):
    """번호 상한은 2**31-1 이다 (PostgreSQL 의 INTEGER 는 32비트라 그보다 크면 DataError 500)."""
    admin = make_session("admin")
    assert admin.client.get(f"/certs/{2**31 - 1}").status_code == 404
    assert admin.client.get(f"/deployments/{2**31 - 1}").status_code == 404
    assert admin.client.get(f"/deployments/1/log/{2**31 - 1}").status_code == 404


def test_out_of_range_id_needs_login_first(make_session):
    anon = make_session(None)
    resp = anon.client.post(f"/targets/{10**23}/delete", data={"csrf": "x"}, follow_redirects=False)
    assert resp.status_code == 303 and resp.headers["location"] == "/login"


# ---------- WEB-2: 보안 헤더, 인라인 스크립트 없음 ----------

def _assert_security_headers(resp):
    csp = resp.headers.get("content-security-policy", "")
    for directive in ("default-src 'none'", "script-src 'self'", "style-src 'self'", "frame-ancestors 'none'",
                      "form-action 'self'", "base-uri 'none'", "object-src 'none'"):
        assert directive in csp, (resp.status_code, csp)
    assert "unsafe-inline" not in csp
    assert resp.headers.get("x-frame-options") == "DENY"
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("referrer-policy") == "no-referrer"
    assert resp.headers.get("cache-control") == "no-store"
    assert "camera=()" in resp.headers.get("permissions-policy", "")
    for name in ("content-security-policy", "x-frame-options", "x-content-type-options", "cache-control"):
        assert len(resp.headers.get_list(name)) == 1, name


def test_security_headers_on_every_kind_of_response(make_session, pki):
    anon, admin, viewer = make_session(None), make_session("admin"), make_session("viewer")
    responses = {
        "login": anon.client.get("/login"),
        "anon redirect": anon.client.get("/", follow_redirects=False),
        "dashboard": admin.client.get("/"),
        "credentials": admin.client.get("/credentials"),
        "audit": admin.client.get("/audit"),
        "viewer forbidden": viewer.client.get("/credentials"),
        "csrf 403": admin.client.post("/targets/new", data={"csrf": "forged"}, follow_redirects=False),
        "404": admin.client.get("/certs/999"),
        "422": admin.client.get(f"/certs/{2**63}"),
        "post redirect": admin.post("/targets/new", {"name": "a.example.internal", **NGINX}),
        "413": admin.post("/targets/new", {"name": "a.example.internal", "pad": "x" * 20_000}),
        "static": anon.client.get("/static/hub.js"),
    }
    assert responses["413"].status_code == 413
    assert responses["viewer forbidden"].status_code == 403
    assert responses["csrf 403"].status_code == 403
    assert responses["post redirect"].status_code == 303
    for name, resp in responses.items():
        _assert_security_headers(resp)
    # 배포 기록(일반 글자)도
    add_target(admin, "web.example.internal")
    assert upload(admin, pki).headers["location"] == "/certs/1"
    admin.post("/certs/1/deploy", token_from="/certs/1")
    from test_app import wait_finished
    wait_finished(1)
    with db.session_scope() as sess:
        from app.models import DeploymentResult
        rid = sess.scalar(select(DeploymentResult.id))
    _assert_security_headers(admin.client.get(f"/deployments/1/log/{rid}"))


_INLINE = [
    (re.compile(r"<script(?![^>]*\bsrc=)[^>]*>", re.I), "인라인 스크립트"),
    (re.compile(r"<style", re.I), "인라인 스타일"),
    (re.compile(r"\sstyle\s*=", re.I), "style 속성"),
    (re.compile(r"\son[a-z]+\s*=", re.I), "on... 이벤트 속성"),
    (re.compile(r"javascript:", re.I), "javascript: 주소"),
]


@pytest.mark.parametrize("template", sorted(p.name for p in TEMPLATES.glob("*.html")))
def test_templates_have_no_inline_script_or_style(template):
    """CSP(script-src·style-src 'self')가 막는 것을 화면에 두지 않는다. 확인 창은 data-confirm 으로 한다."""
    text = (TEMPLATES / template).read_text(encoding="utf-8")
    for pattern, what in _INLINE:
        assert not pattern.search(text), f"{template}: {what}"


def test_rendered_pages_have_no_inline_script_and_use_static_files(make_session, pki):
    admin = make_session("admin")
    target_id = add_target(admin)
    assert upload(admin, pki).headers["location"] == "/certs/1"
    for path in ("/status", "/certs/upload", "/certs/1", "/targets", "/targets/new", f"/targets/{target_id}/edit",
                 "/credentials", "/alerts", "/audit", "/login"):
        html = admin.client.get(path).text
        for pattern, what in _INLINE:
            assert not pattern.search(html), f"{path}: {what}"
        assert '<script src="/static/hub.js" defer></script>' in html
        assert '<link rel="stylesheet" href="/static/hub.css">' in html
    targets = admin.client.get("/targets").text
    assert 'data-confirm="a.example.internal 을(를) 삭제한다."' in targets
    assert "data-confirm=" in admin.client.get("/certs/1").text


def test_data_confirm_is_escaped_text(make_session):
    """확인 문구는 속성 값(글자)으로만 들어간다. 따옴표·꺾쇠가 이스케이프되고 실행되지 않는다."""
    from app.main import templates
    html = templates.env.from_string('<form data-confirm="{{ name }} 을(를) 삭제한다."></form>').render(
        name="x'); alert(1); ('\"><script>"
    )
    assert "<script>" not in html and "&#34;&gt;&lt;script&gt;" in html


def test_static_files_are_public_and_typed(make_session):
    anon = make_session(None)
    js = anon.client.get("/static/hub.js", follow_redirects=False)
    css = anon.client.get("/static/hub.css", follow_redirects=False)
    assert js.status_code == 200 and js.headers["content-type"].startswith("text/javascript")
    assert "data-confirm" in js.text and "confirm(" in js.text
    assert css.status_code == 200 and css.headers["content-type"].startswith("text/css")
    for path in ("/static/main.py", "/static/..%2fmain.py", "/static/", "/static/hub.js.bak"):
        assert anon.client.get(path, follow_redirects=False).status_code == 404, path


def test_static_files_are_in_the_image_build():
    """Dockerfile 이 hub/app 을 통째로 담고(.dockerignore 가 빼지 않고) 화면 파일이 그 안에 있다."""
    root = Path(main.__file__).resolve().parents[2]
    if not (root / "hub" / "Dockerfile").is_file():
        pytest.skip("소스 폴더에서만 본다 (이미지 안에는 Dockerfile 이 없다)")
    dockerfile = (root / "hub" / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY hub/app ./app" in dockerfile
    ignored = (root / ".dockerignore").read_text(encoding="utf-8")
    assert "*.js" not in ignored and "*.css" not in ignored and "static" not in ignored
    for name in main._STATIC_TYPES:
        assert (Path(main.__file__).parent / "static" / name).is_file()


# ---------- WEB-3: 대상 양식은 저장할 수 있는 역할만 ----------

def test_viewer_cannot_open_target_forms(make_session):
    admin = make_session("admin")
    assert admin.post("/credentials/new", {"name": "linux", "kind": "ssh", "username": "svc_certdeploy"},
                      token_from="/credentials").status_code == 303
    target_id = add_target(admin)
    viewer, operator = make_session("viewer"), make_session("operator")
    for path in ("/targets/new", f"/targets/{target_id}/edit"):
        resp = viewer.client.get(path, follow_redirects=False)
        assert resp.status_code == 403 and "svc_certdeploy" not in resp.text, path
        page = operator.client.get(path)
        assert page.status_code == 200 and "svc_certdeploy" in page.text, path
    anon = make_session(None)
    resp = anon.client.get("/targets/new", follow_redirects=False)
    assert resp.status_code == 303 and resp.headers["location"] == "/login"
    assert viewer.client.get("/targets").status_code == 200  # 목록은 그대로 본다


# ---------- WEB-4: 없는 계정으로 실패한 로그인의 입력 이름 ----------

def test_failed_login_name_hidden_from_non_admins(make_session):
    anon = make_session(None)
    anon.login("Typed-As-Name-Pw-1234", "whatever")
    anon.login("viewer", "wrong-password")
    viewer, operator, admin = make_session("viewer"), make_session("operator"), make_session("admin")
    for session in (viewer, operator):
        page = session.client.get("/audit").text
        assert "Typed-As-Name-Pw-1234" not in page
        assert "(없는 계정)" in page
        assert re.search(r"<td>viewer</td><td class=\"mono\">login\.fail</td>", page)  # 있는 계정은 그대로
    page = admin.client.get("/audit").text
    assert "Typed-As-Name-Pw-1234" in page and "(없는 계정)" not in page
    with db.session_scope() as sess:  # 기록 자체는 그대로다
        assert sess.scalar(select(AuditLog).where(AuditLog.username == "Typed-As-Name-Pw-1234")) is not None


# ---------- WEB-6·7: 쿠키 속성, 자동 이스케이프 ----------

def test_session_cookie_attributes(make_session):
    anon = make_session(None)
    resp = anon.client.get("/login")
    [cookie] = [c for c in resp.headers.get_list("set-cookie") if c.startswith("certhub_session=")]
    attrs = [a.strip().lower() for a in cookie.split(";")[1:]]
    assert "httponly" in attrs and "samesite=lax" in attrs and "path=/" in attrs
    assert not any(a.startswith("domain=") for a in attrs)  # 호스트 전용
    assert "secure" not in attrs  # CERTHUB_SECURE_COOKIES=0 (HTTP)


def test_cross_site_navigation_keeps_login(make_session):
    """다른 사이트에서 연 링크(쿠키가 함께 온다, lax)로 로그인 화면을 열어도 로그인이 그대로다."""
    admin = make_session("admin")
    admin.client.get("/login")
    assert admin.client.get("/", follow_redirects=False).status_code == 200


def test_templates_autoescape():
    from app.main import templates
    autoescape = templates.env.autoescape
    assert autoescape("x.html") if callable(autoescape) else autoescape
    assert templates.env.from_string("{{ v }}").render(v="<b>") == "&lt;b&gt;"


def _floor(requirement_lines, name):
    for line in requirement_lines:
        match = re.match(rf"^{re.escape(name)}\s*>=\s*([0-9.]+)", line.strip(), re.I)
        if match:
            return tuple(int(p) for p in match.group(1).split("."))
    raise AssertionError(f"{name} 하한이 없다")


def test_requirement_floors_exclude_known_vulnerable_versions():
    lines = (Path(main.__file__).resolve().parents[1] / "requirements.txt").read_text(encoding="utf-8").splitlines()
    assert _floor(lines, "python-multipart") >= (0, 0, 18)  # CVE-2024-53981
    assert _floor(lines, "starlette") >= (0, 47, 2)  # CVE-2024-47874 등
    assert _floor(lines, "h11") >= (0, 16)  # CVE-2025-43859
    assert _floor(lines, "jinja2") >= (3, 1, 6)


# ---------- 접속 계정 입력 (F4, OS-1) ----------

@pytest.mark.parametrize("name, username", [("n" * 65, "deploy"), ("c1", "u" * 129)])
def test_credential_lengths_are_checked(make_session, name, username):
    admin = make_session("admin")
    resp = admin.post("/credentials/new", {"name": name, "kind": "ssh", "username": username},
                      token_from="/credentials")
    assert resp.status_code == 303
    assert "이름은 64자, 계정은 128자까지다." in admin.client.get("/credentials").text
    with db.session_scope() as sess:
        assert sess.scalar(select(Credential)) is None


@pytest.mark.parametrize("username", ["a$b", "a%b", "a b", "a\tb", 'a"b', "CORP\\svc", "a`id`", "a\x00b"])
def test_ssh_username_special_characters_refused(make_session, username):
    admin = make_session("admin")
    admin.post("/credentials/new", {"name": "c1", "kind": "ssh", "username": username}, token_from="/credentials")
    with db.session_scope() as sess:
        assert sess.scalar(select(Credential)) is None


@pytest.mark.parametrize("kind, username, secret", [
    ("ssh", "svc_cert-deploy.1", ""), ("ssh", "svc@corp.local", ""), ("winrm", "CORP\\svc", "pw"),
    ("winrm", "svc@corp.local", "pw"),
])
def test_ordinary_usernames_still_accepted(make_session, kind, username, secret):
    admin = make_session("admin")
    admin.post("/credentials/new", {"name": "c1", "kind": kind, "username": username, "secret": secret},
               token_from="/credentials")
    with db.session_scope() as sess:
        assert sess.scalar(select(Credential.username)) == username


# ---------- 업로드 검증은 다른 저장을 막지 않는다 (F2) ----------

def test_slow_certificate_check_does_not_hold_up_target_saves(make_session, pki, monkeypatch):
    """인증서 검증(PFX 암호 풀기)이 오래 걸려도 대상 저장은 바로 끝난다. 검증은 한 번에 하나씩이다."""
    admin = make_session("admin")
    started, release = threading.Event(), threading.Event()
    real = main.parse_upload
    calls = []

    def slow(**kwargs):
        calls.append(1)
        started.set()
        assert release.wait(20)
        return real(**kwargs)

    monkeypatch.setattr(main, "parse_upload", slow)
    upload_token, write_token = admin.csrf("/certs/upload"), admin.csrf("/targets")
    files = {"cert": ("fullchain.pem", pem(pki.leaf) + pem(pki.inter)), "key": ("privkey.pem", key_pem(pki.leaf_key))}

    async def scenario():
        transport = httpx.ASGITransport(app=admin.client.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver",
                                     cookies=admin.client.cookies) as client:
            first = asyncio.create_task(client.post("/certs/upload", data={"csrf": upload_token}, files=files))
            second = asyncio.create_task(client.post("/certs/upload", data={"csrf": upload_token}, files=files))
            try:
                assert await asyncio.to_thread(started.wait, 10)
                saved = await client.post("/targets/new",
                                          data={"name": "w.example.internal", **NGINX, "csrf": write_token})
                state = (saved, first.done() or second.done(), len(calls))
            finally:
                release.set()
            return state, await first, await second

    (saved, any_done, checks_while_blocked), first, second = asyncio.run(scenario())
    assert saved.headers["location"] == "/targets" and not any_done
    assert checks_while_blocked == 1  # 두 번째 업로드는 첫 검증이 끝나기를 기다렸다
    assert {first.headers["location"], second.headers["location"]} == {"/certs/1"}


# ---------- 시작 검사 (RUN-1, PG-1, F1) ----------

def _refused(settings, capsys) -> str:
    with pytest.raises(SystemExit) as info:
        main.create_app(settings)
    assert info.value.code == 3
    err = capsys.readouterr().err
    assert "[중지] 허브를 시작하지 않는다" in err
    return err


@pytest.mark.parametrize("size", [0, -1, 21, 60])
def test_batch_size_out_of_range_refuses_to_start(settings, capsys, size):
    assert f"CERTHUB_BATCH_SIZE 는 1~20 이어야 한다 (지금 {size})" in _refused(replace(settings, batch_size=size), capsys)


def test_batch_size_at_limit_starts(settings):
    main.create_app(replace(settings, batch_size=20))


@pytest.mark.parametrize("url", [
    "postgresql://certhub:pw@127.0.0.1:1/certhub",
    "postgresql+psycopg://certhub:pw@127.0.0.1:1/certhub?sslmode=prefer",
    "postgresql://certhub:pw@127.0.0.1:1/certhub?sslmode=require",
    "postgresql://certhub:pw@127.0.0.1:1/certhub?sslmode=verify-full&sslmode=disable",
])
def test_postgresql_without_certificate_check_refuses_to_start(settings, capsys, url):
    err = _refused(replace(settings, db_url=url), capsys)
    assert "sslmode=verify-full" in err and "pw@" not in err


@pytest.mark.skipif(
    any(importlib.util.find_spec(m) for m in ("psycopg", "psycopg2")), reason="PostgreSQL 드라이버가 있다"
)
def test_postgresql_without_driver_refuses_cleanly(settings, capsys):
    url = "postgresql://certhub:pw@127.0.0.1:1/certhub?sslmode=verify-full&sslrootcert=/x/ca.pem"
    err = _refused(replace(settings, db_url=url), capsys)
    assert "DB 드라이버" in err and "SQLite 만" in err and "pw@" not in err


def test_runtime_dir_owned_by_someone_else_refuses_to_start(settings, capsys, monkeypatch):
    from app import deployer
    from test_runtime_hardening import fake_stat
    monkeypatch.setattr(deployer, "_POSIX", True)
    monkeypatch.setattr(deployer, "_geteuid", lambda: 10001)
    monkeypatch.setattr(deployer, "_lstat", lambda path: fake_stat(uid=1000, mode=0o40777))
    err = _refused(settings, capsys)
    assert "배포 임시 폴더" in err and "소유자나 권한이 맞지 않다" in err


# ---------- WEB-R1: 숫자가 아닌 설정, 만들 수 없는 데이터 폴더, 열 수 없는 DB 도 종료 코드 3 ----------

@pytest.mark.parametrize("var, value", [
    ("CERTHUB_BATCH_SIZE", "abc"), ("CERTHUB_SMTP_PORT", "25a"), ("CERTHUB_SHUTDOWN_TIMEOUT", "45s"),
    ("CERTHUB_RUN_TIMEOUT", "10m"), ("CERTHUB_VERIFY_TIMEOUT", "5초"), ("CERTHUB_SCAN_INTERVAL_MIN", "1d"),
    ("CERTHUB_SCAN_INITIAL_DELAY", "x"),
])
def test_setting_that_is_not_a_number_refuses_to_start(settings, capsys, monkeypatch, var, value):
    """전에는 영어 오류 추적과 종료 코드 1 로 끝났다 (serve.py 와 Dockerfile 은 설정 문제를 종료 코드 3 이라 한다)."""
    monkeypatch.setenv("CERTHUB_DATA_DIR", str(settings.data_dir))
    monkeypatch.setenv(var, value)
    with pytest.raises(SystemExit) as info:
        main.create_app()
    assert info.value.code == 3
    err = capsys.readouterr().err
    assert "[중지] 허브를 시작하지 않는다" in err
    assert f"{var} 는 " in err and repr(value) in err and ".env 의 그 항목을 고친 뒤 docker compose up -d" in err
    assert not (settings.data_dir / "certhub.db").exists()  # 아무것도 만들지 않았다


def test_empty_number_setting_uses_default(monkeypatch):
    """compose 의 ${VAR:-기본값} 처럼 빈 값은 기본값이다."""
    monkeypatch.setenv("CERTHUB_BATCH_SIZE", "")
    monkeypatch.setenv("CERTHUB_VERIFY_TIMEOUT", " ")
    loaded = config.load_settings()
    assert loaded.batch_size == 5 and loaded.verify_timeout == 5.0


def test_data_dir_that_cannot_be_made_refuses_to_start(settings, capsys, tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    err = _refused(replace(settings, data_dir=blocker / "data"), capsys)
    assert f"데이터 폴더({blocker / 'data'})를 만들 수 없다" in err


def test_database_that_cannot_be_opened_refuses_to_start(settings, capsys, tmp_path):
    folder = tmp_path / "certhub.db"
    folder.mkdir()  # DB 파일 자리가 폴더다 (주인이 다른 bind mount 따위)
    err = _refused(replace(settings, db_url=f"sqlite:///{folder.as_posix()}"), capsys)
    assert "CERTHUB_DB_URL 로 DB 를 열지 못했다 (OperationalError)" in err and str(folder) in err


@pytest.mark.parametrize("url, kind", [
    ("not a url", "ArgumentError"), ("postgres://certhub:pw@127.0.0.1:1/certhub", "NoSuchModuleError"),
])
def test_database_url_that_cannot_be_used_refuses_to_start(settings, capsys, url, kind):
    err = _refused(replace(settings, db_url=url), capsys)
    assert f"CERTHUB_DB_URL 로 DB 를 열지 못했다 ({kind})" in err and "pw@" not in err


# ---------- WEB-R2: params_json 이 깨진 대상 ----------

def test_target_with_broken_params_json_can_still_be_excluded_and_deleted(make_session, pki):
    """DB 를 직접 고쳤거나 깨진 행. 목록·수정 화면이 500 이면 배포 제외·삭제 단추를 쓸 수 없어 모든 배포가 막혔다."""
    admin = make_session("admin")
    upload(admin, pki)
    tid = add_target(admin)
    win = add_target(admin, "win.example.internal")
    with db.session_scope() as sess:
        sess.get(Target, tid).params_json = "{bad"
        windows = sess.get(Target, win)
        windows.type, windows.params_json, windows.enabled = "iis", "[1]", False  # JSON 이지만 사전이 아니다
    page = admin.client.get("/targets")
    assert page.status_code == 200
    assert page.text.count("대상 설정: 형식이 잘못됐다") == 2 and "배포 제외" in page.text
    edit = admin.client.get(f"/targets/{tid}/edit")
    assert edit.status_code == 200 and "대상 설정: 형식이 잘못됐다" in edit.text
    resp = admin.post("/certs/1/deploy", token_from="/certs/1")
    assert resp.status_code == 303 and resp.headers["location"] == "/certs/1"
    ((kind, text),) = flashes(admin.client.get("/certs/1").text)
    assert kind == "error" and text.startswith(
        "허용 규칙에 맞지 않는 대상이 있어 배포를 시작하지 않았다: a.example.internal (대상 설정).")
    with db.session_scope() as sess:
        assert sess.scalar(select(Deployment)) is None
    assert admin.post(f"/targets/{tid}/enabled", {"enabled": "1", "name": "a.example.internal"}).status_code == 303
    assert "배포 포함으로 바꿀 수 없다 (대상 설정)" in admin.client.get("/targets").text
    assert admin.post(f"/targets/{tid}/enabled", {"enabled": "0", "name": "a.example.internal"}).status_code == 303
    assert admin.post(f"/targets/{tid}/delete", {"name": "a.example.internal"}).status_code == 303
    with db.session_scope() as sess:
        assert sess.scalars(select(Target.name)).all() == ["win.example.internal"]
    assert admin.client.get("/targets").status_code == 200


# ---------- WEB-R3: DB 에서 바뀐 이름·주소·포트·단계·IIS 사이트 ----------

TEMPLATE = "{{ lookup('pipe', 'id') }}"


@pytest.mark.parametrize("change, label", [
    ({"host": TEMPLATE}, "주소"),
    ({"name": "{{ 7*7 }}"}, "이름"),
    ({"port": 70000}, "포트"),
    ({"stage": 100}, "단계"),
    ({"type": "iis", "params_json": json.dumps({"iis_site": TEMPLATE})}, "IIS 사이트"),
])
def test_target_changed_in_db_cannot_be_enabled_or_deployed(make_session, pki, change, label):
    """화면 입력(clean)을 거치지 않고 DB 에서 바뀐 값. 이름·주소·IIS 사이트는 인벤토리에 들어가 허브 서버의 Ansible 이
    템플릿으로 실행한다 (lookup('pipe', ...) 는 허브 계정으로 명령 실행: master.key 를 읽을 수 있다)."""
    admin = make_session("admin")
    upload(admin, pki)
    tid = add_target(admin)
    with db.session_scope() as sess:
        target = sess.get(Target, tid)
        target.enabled = False
        for key, value in change.items():
            setattr(target, key, value)
        name = target.name
    assert admin.post(f"/targets/{tid}/enabled", {"enabled": "1", "name": name}).status_code == 303
    ((kind, text),) = flashes(admin.client.get("/targets").text)
    assert kind == "error" and f"배포 포함으로 바꿀 수 없다 ({label})" in text
    with db.session_scope() as sess:
        assert sess.get(Target, tid).enabled is False
        sess.get(Target, tid).enabled = True  # DB 에서 바로 켠다
    resp = admin.post("/certs/1/deploy", token_from="/certs/1")
    assert resp.headers["location"] == "/certs/1"
    ((kind, text),) = flashes(admin.client.get("/certs/1").text)
    assert kind == "error" and f"({label})" in text and text.startswith("허용 규칙에 맞지 않는 대상이 있어")
    with db.session_scope() as sess:
        assert sess.scalar(select(Deployment)) is None


# ---------- WEB-R4: 오래된 화면의 삭제·수정 (SQLite 가 지운 번호를 다시 준다) ----------

@pytest.mark.sqlite_only  # PostgreSQL 은 지운 번호를 다시 주지 않는다
def test_stale_delete_and_edit_do_not_touch_target_that_reused_the_id(make_session):
    a, b = make_session("admin"), make_session("operator")
    add_target(a, "a.example.internal")
    z_id = add_target(a, "z.example.internal")  # 가장 큰 번호
    stale_list = a.client.get("/targets").text
    stale_form = a.client.get(f"/targets/{z_id}/edit").text
    assert 'name="name" value="z.example.internal"' in stale_list
    assert 'name="orig_name" value="z.example.internal"' in stale_form
    assert b.post(f"/targets/{z_id}/delete", {"name": "z.example.internal"}).status_code == 303
    assert add_target(b, "y.example.internal") == z_id  # 같은 번호를 받았다
    # A 의 오래된 화면: 삭제 확인 창은 z 를 말한다
    resp = a.post(f"/targets/{z_id}/delete", {"name": "z.example.internal"})
    assert resp.status_code == 303 and resp.headers["location"] == "/targets"
    assert flashes(a.client.get("/targets").text) == [
        ("error", "대상이 바뀌었다 (화면: z.example.internal, 지금: y.example.internal). 목록을 새로 고친 뒤 다시 할 것")]
    resp = a.post(f"/targets/{z_id}/edit", {"name": "z.example.internal", "orig_name": "z.example.internal", **NGINX})
    assert resp.headers["location"] == f"/targets/{z_id}/edit"
    assert flashes(a.client.get("/targets").text)[0][1].startswith("대상이 바뀌었다 (화면: z.example.internal")
    # 이름이 없는 요청(옛 화면)도 거부한다
    assert a.post(f"/targets/{z_id}/delete").status_code == 303
    assert flashes(a.client.get("/targets").text)[0][1].startswith("대상이 바뀌었다 (화면: -, 지금: y.example.internal)")
    with db.session_scope() as sess:
        assert sess.scalars(select(Target.name).order_by(Target.id)).all() == ["a.example.internal", "y.example.internal"]
        actions = sess.scalars(select(AuditLog.action).where(AuditLog.action.like("target.%"))).all()
    assert actions.count("target.delete") == 1
    # 맞는 이름이면 그대로 된다
    assert a.post(f"/targets/{z_id}/delete", {"name": "y.example.internal"}).status_code == 303
    with db.session_scope() as sess:
        assert sess.scalars(select(Target.name)).all() == ["a.example.internal"]


@pytest.mark.sqlite_only  # PostgreSQL 은 지운 번호를 다시 주지 않는다
def test_stale_credential_delete_refused(make_session):
    admin = make_session("admin")
    for name in ("old-ssh", "new-ssh"):
        admin.post("/credentials/new", {"name": name, "kind": "ssh", "username": "deploy"}, token_from="/credentials")
    page = admin.client.get("/credentials").text
    assert 'name="name" value="new-ssh"' in page and 'data-confirm="new-ssh 접속 계정을 삭제한다."' in page
    assert admin.post("/credentials/2/delete", {"name": "new-ssh"}, token_from="/credentials").status_code == 303
    admin.post("/credentials/new", {"name": "other-ssh", "kind": "ssh", "username": "x"}, token_from="/credentials")
    resp = admin.post("/credentials/2/delete", {"name": "new-ssh"}, token_from="/credentials")
    assert resp.headers["location"] == "/credentials"
    assert flashes(admin.client.get("/credentials").text) == [
        ("error", "접속 계정이 바뀌었다 (화면: new-ssh, 지금: other-ssh). 목록을 새로 고친 뒤 다시 할 것")]
    with db.session_scope() as sess:
        assert sorted(sess.scalars(select(Credential.name))) == ["old-ssh", "other-ssh"]


# ---------- WEB-R5: NUL 이 든 로그인 이름 (PostgreSQL 은 NUL 이 든 글자 값을 거부한다) ----------

def test_login_name_with_nul_is_a_failed_login_not_500(make_session):
    """PostgreSQL 드라이버처럼 NUL 이 든 값을 거부하게 하고 로그인한다. 전에는 계정을 찾다가 500 이 되고 실패 기록도
    남지 않았다."""
    anon = make_session(None)

    def refuse_nul(conn, cursor, statement, parameters, context, executemany):
        values = parameters if isinstance(parameters, (list, tuple)) else list((parameters or {}).values())
        if any(isinstance(v, str) and "\x00" in v for v in values):
            raise ValueError("A string literal cannot contain NUL (0x00) characters.")

    event.listen(db._engine, "before_cursor_execute", refuse_nul)
    try:
        resp = anon.login("adm\x00in", make_session.passwords["admin"])
    finally:
        event.remove(db._engine, "before_cursor_execute", refuse_nul)
    assert resp.status_code == 303 and resp.headers["location"] == "/login"
    with db.session_scope() as sess:
        entry = sess.scalar(select(AuditLog).where(AuditLog.action == "login.fail"))
    assert entry.username == "adm\\x00in"


# ---------- WEB-T1: CSRF 토큰의 세션 묶임, 배포 포함 단추, 모든 쓰기 라우트의 역할·CSRF ----------

def test_csrf_token_of_another_session_is_refused(make_session):
    first, second = make_session("admin"), make_session("admin")
    token = first.csrf("/targets")
    resp = second.client.post("/targets/new", data={"name": "x.example.internal", **NGINX, "csrf": token},
                              follow_redirects=False)
    assert resp.status_code == 403
    with db.session_scope() as sess:
        assert sess.scalar(select(Target)) is None


def test_csrf_token_changes_at_login_and_after_logout(make_session):
    anon = make_session(None)
    before_login = anon.csrf("/login")
    assert anon.login("admin", make_session.passwords["admin"]).headers["location"] == "/"
    resp = anon.client.post("/scan", data={"csrf": before_login}, follow_redirects=False)
    assert resp.status_code == 403  # 로그인할 때 세션을 비워 새 임의 값을 받는다
    logged_in = anon.csrf("/targets")
    assert anon.client.post("/logout", data={"csrf": logged_in}, follow_redirects=False).headers["location"] == "/login"
    assert anon.login("admin", make_session.passwords["admin"]).headers["location"] == "/"
    resp = anon.client.post("/scan", data={"csrf": logged_in}, follow_redirects=False)
    assert resp.status_code == 403
    assert anon.post("/scan", token_from="/").status_code == 303  # 지금 화면의 토큰은 통과한다


def test_enabled_toggle_writes_audit_rows_and_missing_target_is_404(make_session):
    admin = make_session("admin")
    tid = add_target(admin)
    for value in ("0", "1"):
        assert admin.post(f"/targets/{tid}/enabled", {"enabled": value, "name": "a.example.internal"}).status_code == 303
    assert flashes(admin.client.get("/targets").text) == []
    with db.session_scope() as sess:
        rows = sess.scalars(select(AuditLog).where(AuditLog.action.like("target.%able")).order_by(AuditLog.id)).all()
        assert [(r.username, r.action, r.detail) for r in rows] == [
            ("admin", "target.disable", "a.example.internal"), ("admin", "target.enable", "a.example.internal")]
        assert sess.get(Target, tid).enabled is True
    assert admin.post("/targets/999999/enabled", {"enabled": "0", "name": "a.example.internal"}).status_code == 404


def _row_counts() -> dict:
    with db.session_scope() as sess:
        return {model.__name__: sess.scalar(select(func.count()).select_from(model))
                for model in (AuditLog, CertVersion, Credential, Deployment, DeploymentResult, ScriptSetting, Target, User)}


def test_every_write_route_needs_role_and_csrf(make_session, pki):
    """로그인·로그아웃을 뺀 모든 POST 라우트: CSRF 토큰이 없으면 관리자도 403, 보기 전용(viewer)은 토큰이 있어도 403.
    아무것도 쓰지 않는다. 라우트 목록은 앱에서 읽으므로 OPERATOR·ADMIN 없이 새로 더한 라우트도 여기서 걸린다."""
    admin = make_session("admin")
    upload(admin, pki)
    target_id = add_target(admin)
    admin.post("/credentials/new", {"name": "linux", "kind": "ssh", "username": "deploy"}, token_from="/credentials")
    with db.session_scope() as sess:
        dep = Deployment(version_id=1, started_by="admin", status="failed")
        sess.add(dep)
        sess.flush()
        ids = {"version_id": 1, "dep_id": dep.id, "target_id": target_id,
               "cred_id": sess.scalar(select(Credential.id)), "name": "tomcat-keystore.sh"}
    viewer = make_session("viewer")
    routes = sorted(r.path for r in admin.client.app.routes
                    if "POST" in getattr(r, "methods", ()) and r.path not in ("/login", "/logout"))
    assert len(routes) >= 13
    before = _row_counts()
    for path in routes:
        url = path.format(**ids)
        resp = admin.client.post(url, data={"name": "a.example.internal", "enabled": "0"}, follow_redirects=False)
        assert resp.status_code == 403, f"관리자, 토큰 없음: {path}"
        resp = viewer.post(url, {"name": "a.example.internal", "enabled": "0"})
        assert resp.status_code == 403, f"viewer, 토큰 있음: {path}"
    assert _row_counts() == before
    with db.session_scope() as sess:
        assert sess.get(Target, target_id).enabled is True


def test_number_setting_typo_refuses_create_app(settings, monkeypatch):
    """WEB-R1 과 같다: create_app() 은 .env 의 숫자 오타로 SystemExit(3) 을 낸다 (uvicorn factory 경로)."""
    monkeypatch.setenv("CERTHUB_DATA_DIR", str(settings.data_dir))
    monkeypatch.setenv("CERTHUB_BATCH_SIZE", "abc")
    with pytest.raises(SystemExit) as info:
        main.create_app()
    assert info.value.code == 3
