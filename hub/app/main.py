"""인증서 배포 허브 웹 애플리케이션.

실행: python -m app.serve --host 127.0.0.1 --port 8000 (종료 신호를 받으면 화면을 연 채로 배포를 정리한다, serve.py)
uvicorn app.main:create_app --factory 로 띄워도 되지만, 그때는 화면을 닫은 뒤에 정리한다 (lifecycle.lifespan).
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import stat
import sys
import threading
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi import Path as PathParam
from fastapi.responses import PlainTextResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import defer
from sqlalchemy.orm.attributes import flag_modified
from starlette.concurrency import run_in_threadpool
from starlette.middleware.sessions import SessionMiddleware

from . import auth, console, crypto, db, deployer, keycheck, lifecycle, listing, logsafe, logsetup, monitor, status
from . import script_settings
from . import targets as target_rules
from .bodylimit import BODY_LIMIT_PATTERNS, BODY_LIMITS, FORM_BODY_LIMIT, BodyLimitMiddleware, size_text
from .certs import MAX_UPLOAD_BYTES, CertError, cert_names, names_cover, parse_upload
from .config import Settings, load_settings
from .secheaders import LOGIN_CONTENT_SECURITY_POLICY, SecurityHeadersMiddleware
from .timefmt import fmt
from .models import (
    ROLES, Alert, CertVersion, Credential, Deployment, DeploymentResult, Target, User, utcnow,
)

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
templates.env.filters["kst"] = fmt

# 로그인에 실패하면 이만큼(초) 쉬었다가 답한다. 로그인 확인은 허브 전체에서 한 번에 하나씩 하므로
# 암호 대입은 초당 2번 아래로 묶인다 (번마다 실패 지연에 암호 확인 시간이 더해진다). 기다리는 시도는
# 접속 주소별로, 한 주소 안에서는 계정 이름별로 돌아가며 차례를 받는다 (아래 로그인 절). 그래서 한 주소에서
# 한 계정으로 몰린 틀린 시도는 다른 계정이나 다른 주소의 로그인을 시도 하나 남짓만 늦춘다. 한계:
# - 몰린 시도와 같은 주소·같은 계정의 로그인은 앞서 줄 선 시도가 모두 끝나야 답을 받는다. 그사이 다른
#   계정·주소의 시도가 (나중에 왔어도) 한 바퀴에 하나씩 끼어들므로, 한 줄로 처리할 때보다 오래 걸릴 수 있다.
# - 한 주소에서 이름을 바꿔 가며 몰리면 그 주소의 다른 로그인은 이름 수만큼, 여러 주소에서 몰리면 다른
#   로그인은 주소 수만큼 기다린다.
# 답을 기다리지 않고 연결을 끊은 시도도 처리한다. 다른 화면과 이미 로그인한 사용자는 그대로다.
LOGIN_FAIL_DELAY = 0.5

# 없는 계정으로 로그인할 때 암호를 확인할 해시. 누구도 모르는 임의 암호로, 지금 crypto 의 scrypt 값으로
# 시작할 때 한 번 만든다. 없는 계정이라고 확인을 건너뛰면 그만큼(scrypt 한 번) 빨리 답해 계정이 있는지
# 드러난다. 있는 계정의 해시도 같은 값으로 만들어졌을 때만 걸리는 시간이 같다: crypto 의 scrypt 값을 바꾸면
# 그 전에 만든 계정은 옛 값으로 확인되므로, 모든 계정의 암호를 다시 정해야(set-password) 다시 같아진다.
_NO_USER_HASH = crypto.hash_password(secrets.token_urlsafe(32))

# 없는 계정으로 로그인할 때 감사 기록에 남기는 계정 이름의 최대 길이 (AuditLog.username 칸 크기).
# 로그인하지 않은 사람이 정하는 값이라, 그대로 남기면 틀린 시도마다 큰 이름으로 DB 와 감사 화면을 키울 수
# 있다. 있는 계정의 이름은 관리자가 만든 것이라 길어도 그대로 남긴다 (그 사용자의 다른 감사 기록과 같아야
# 이름으로 찾을 수 있다).
AUDIT_NAME_MAX = 64

# 접속 계정의 이름·계정 칸 크기 (Credential.name, Credential.username). SQLite 는 넘어도 받지만 PostgreSQL 은
# 거부한다 (처리하지 못한 오류 500).
CREDENTIAL_NAME_MAX = 64
CREDENTIAL_USERNAME_MAX = 128
# SSH 접속 계정에 쓰지 못하는 글자 (공백·제어 문자도). 최신 OpenSSH 는 User 값의 %토큰과 ${환경 변수}를 풀고,
# Ansible 은 -o User="..." 로 넘겨 따옴표·역슬래시가 값을 깨뜨린다. 도메인 계정은 user@domain 형식을 쓴다.
_SSH_USER_FORBIDDEN = frozenset('$%"\\`')
_SECRET_REQUIRED = {"winrm": "WinRM 계정은 암호가 필요하다.", "script": "스크립트 암호는 암호가 필요하다."}
CREDENTIAL_KINDS = ("ssh", "winrm", "script")

# 한 묶음에 동시에 배포하는 대상 수의 상한 (CERTHUB_BATCH_SIZE). 대상 1대마다 프로세스·스레드가 약 10개
# 늘고 ssh 연결 유지 프로세스가 60초 남는다. 컨테이너 한도(pids_limit 512)에 닿으면 플레이북 도중 새 프로세스를
# 띄우지 못해 복구 단계까지 실패할 수 있으므로 시작할 때 거부한다.
MAX_BATCH_SIZE = 20

# 경로의 번호 (버전, 배포, 결과, 대상, 접속 계정). DB 정수 범위 밖이면 SQLite 는 OverflowError(500)를, PostgreSQL 은
# DataError(500)를 내므로 라우트에 오기 전에 422 로 거부한다. 번호 열은 INTEGER 라 PostgreSQL 에서는 32비트다
# (SQLite 는 64비트지만 허브가 그만큼 많은 행을 만들 일은 없다).
_DB_ID_MAX = 2**31 - 1
DbId = Annotated[int, PathParam(ge=1, le=_DB_ID_MAX)]

# 양식 하나에 받는 칸 수의 상한 (Starlette 기본 1000). 버전 화면의 배포 양식은 고른 대상마다 칸 하나다
# (deployer.MAX_SELECTED 대 + CSRF·범위·승인 받기). 넘으면 Starlette 가 400 으로 답한다. 칸 수와 상관없이 본문 크기
# 상한(bodylimit)이 먼저 걸린다.
_FORM_MAX_FIELDS = deployer.MAX_SELECTED + 50

# 버전 화면에서 서버를 골랐는데 범위가 '고른 서버만'이 아닐 때 (POST /certs/{id}/deploy)
# '이 인증서를 쓰지 않는 서버만'인데 화면에서 본 대수(stale_seen)가 없다 (옛 화면, 손으로 만든 요청)
STALE_SEEN_MISSING = "화면이 오래됐다. 새로 고쳐 이 인증서를 쓰지 않는 서버 수를 확인한 뒤 다시 시작할 것."
PICKED_BUT_NOT_SELECTED = (
    "서버를 골랐지만 배포 범위가 '고른 서버만'이 아니다. 범위를 '고른 서버만'으로 바꾸거나 고른 것을 모두 지운 뒤 다시 시작할 것."
)

# 로그인 없이 주는 화면 파일 (스타일, 확인 창 스크립트). 비밀이 없다. 시작할 때 한 번 읽는다.
_STATIC_DIR = Path(__file__).parent / "static"
_STATIC_TYPES = {
    "hub.css": "text/css; charset=utf-8", "hub.js": "text/javascript; charset=utf-8",
    # 관리 콘솔 (첫 화면. console.py)
    "console.css": "text/css; charset=utf-8", "console.js": "text/javascript; charset=utf-8",
    "console-core.js": "text/javascript; charset=utf-8",
    "console-home.css": "text/css; charset=utf-8", "console-home.js": "text/javascript; charset=utf-8",
    "console-deploy.css": "text/css; charset=utf-8", "console-deploy.js": "text/javascript; charset=utf-8",
    "console-certs.css": "text/css; charset=utf-8", "console-certs.js": "text/javascript; charset=utf-8",
    "console-targets.css": "text/css; charset=utf-8", "console-targets.js": "text/javascript; charset=utf-8",
    "console-admin.css": "text/css; charset=utf-8", "console-admin.js": "text/javascript; charset=utf-8",
    "login.css": "text/css; charset=utf-8",
    "icon.svg": "image/svg+xml", "select.svg": "image/svg+xml",
}

# async 라우트 안에서 DB·암호 확인·인증서 해석처럼 기다리거나 오래 걸리는 일을 바로 부르면
# 그동안 이벤트 루프가 멈춰 허브 전체가 응답하지 않는다 (작업자 프로세스는 하나다).
# 그런 일은 스레드 함수로 떼어 run_in_threadpool 로 부른다. 동기(def) 라우트는 FastAPI 가
# 이미 스레드에서 실행한다.


class NotAuthenticated(Exception):
    pass


class Forbidden(Exception):
    pass


# ---------- 인증·권한 ----------

def current_user(request: Request) -> dict:
    """로그인한 사용자 {"id", "username", "role"}. 요청마다 DB 에서 확인한다 (DB 를 읽으므로 스레드에서 부른다).

    쿠키에는 사용자 번호·이름·세대값·로그인 시각만 있다 (auth 모듈). 사용 중지, 역할 변경, 암호 변경,
    로그아웃(세대값 증가), 로그인한 지 8시간이 지난 쿠키는 여기서 걸러진다. 역할은 쿠키가 아니라 DB 에서 읽는다.
    """
    user = getattr(request.state, "user", None)
    if user is not None:
        return user
    had_login = auth.has_login(request.session)
    user = auth.session_user(request.session)
    if user is None:
        if had_login:
            _flash(request, "error", "로그인이 끝났다. 다시 로그인할 것.")
        raise NotAuthenticated
    request.state.user = user
    return user


# ----- CSRF 토큰 -----
# 세션 쿠키는 서명만 하고 암호화하지 않는다. 쿠키에는 임의 값(session["csrf"])만 두고, 양식의 토큰은 그 값을
# session.key 에서 만든 키로 서명(HMAC)한 것이다. 브라우저는 쿠키를 포트별로 나누지 않아, 같은 브라우저로
# 127.0.0.1 의 다른 포트(다른 SSH 터널, 개발 서버)를 열면 그 서버도 허브 쿠키를 받는다. 쿠키 값만 가진 사람은
# 토큰을 만들 수 없으므로 그 서버의 페이지가 허브로 양식을 보내도 거부된다. 쿠키를 허브에 직접 다시 보내는
# 것은 막지 못한다 (로그아웃=세대값 증가와 8시간 제한이 남는다).

def _csrf_for(request: Request, nonce: str) -> str:
    digest = hmac.new(request.app.state.csrf_key, nonce.encode("utf-8"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")  # 43자


async def _check_csrf(request: Request) -> None:
    form = await request.form(max_fields=_FORM_MAX_FIELDS)  # 양식을 처음 읽는 곳이다 (라우트는 읽어 둔 것을 받는다)
    sent = str(form.get("csrf") or "")
    nonce = request.session.get("csrf")
    expected = _csrf_for(request, nonce) if isinstance(nonce, str) and nonce else ""
    # 바이트로 비교한다. 글자로 비교하면 ASCII 가 아닌 값(예: 한글)에서 TypeError(500)가 난다.
    if not expected or not hmac.compare_digest(sent.encode("utf-8"), expected.encode("ascii")):
        raise HTTPException(status_code=403, detail="요청 검증 실패 (CSRF). 화면을 새로 고친 뒤 다시 시도할 것.")


def _reader(*roles: str):
    """보기 화면의 역할 확인 (양식이 없어 CSRF 는 보지 않는다). DB 를 읽으므로 동기 함수다 (스레드에서 실행)."""
    def dependency(request: Request) -> dict:
        user = current_user(request)
        if user["role"] not in roles:
            raise Forbidden
        return user

    return dependency


def _writer(*roles: str):
    async def dependency(request: Request) -> dict:
        user = await run_in_threadpool(current_user, request)
        if user["role"] not in roles:
            raise Forbidden
        await _check_csrf(request)
        return user

    return dependency


OPERATOR = _writer("admin", "operator")
ADMIN = _writer("admin")
# 대상 추가·수정 양식: 모든 접속 계정의 이름과 계정을 보여 주므로 저장할 수 있는 역할만 연다
OPERATOR_FORM = _reader("admin", "operator")


def _csrf_token(request: Request) -> str:
    """양식에 넣을 CSRF 토큰. 세션에 임의 값이 없으면 만든다 (위 CSRF 토큰 절)."""
    nonce = request.session.get("csrf")
    if not isinstance(nonce, str) or not nonce:
        nonce = secrets.token_urlsafe(32)
        request.session["csrf"] = nonce
    return _csrf_for(request, nonce)


def _csrf_known(request: Request) -> str | None:
    """세션에 이미 있는 임의 값의 CSRF 토큰. 없으면 None (만들지 않는다: 세션 쿠키를 쓰지 않는 답에서 쓴다)."""
    nonce = request.session.get("csrf")
    return _csrf_for(request, nonce) if isinstance(nonce, str) and nonce else None


def _flash(request: Request, kind: str, text: str) -> None:
    """다음 화면에 보일 안내 문구. 콘솔이 보낸 요청이면 세션 쿠키 대신 그 답(JSON)에 담는다 (console.JsonReplyMiddleware)."""
    if console.wants_json(request.scope):
        console.add_message(request, kind, text)
        return
    request.session.setdefault("flash", []).append([kind, text])


def _lifecycle_context() -> dict:
    """모든 화면(base.html)의 허브 종료 안내: 종료 중인지, 강제로 끝낼 때까지 남은 초, 멈추기를 기다리는 배포."""
    return {
        "shutting_down": deployer.shutting_down(),
        "shutdown_left": deployer.shutdown_seconds_left(),
        "draining": deployer.active_deployments() if deployer.shutting_down() else [],
    }


def _render(request: Request, name: str, **context):
    context.update(
        user=getattr(request.state, "user", None),
        csrf=_csrf_token(request),
        flashes=request.session.pop("flash", []),
        now=utcnow(),
        **_lifecycle_context(),
    )
    return templates.TemplateResponse(request, name, context)


def _redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


async def _file_bytes(form, field: str) -> bytes:
    upload = form.get(field)
    if upload is None or isinstance(upload, str) or not upload.filename:
        return b""
    data = await upload.read(MAX_UPLOAD_BYTES + 1)
    return data


async def _too_large_page(scope, limit: int):
    """본문 상한을 넘은 요청의 413 화면 (BodyLimitMiddleware 가 라우트 밖에서 부른다).

    세션 안쪽에서 부르므로 로그인한 사용자에게는 메뉴를 그린다. 안내 문구(flash)는 꺼내지 않는다.
    """
    if console.wants_json(scope):
        return console.refusal(scope, 413, f"보낸 내용이 너무 크다 (상한 {size_text(limit)}).")
    request = Request(scope)
    session = scope.get("session")
    user = None
    if session is not None:
        try:
            user = await run_in_threadpool(auth.session_user, session)
        except SQLAlchemyError:  # DB 가 바빠도 413 화면은 보인다 (메뉴만 빠진다)
            user = None
    context = {
        "user": user,
        "csrf": _csrf_token(request) if session is not None else "",
        "flashes": [],
        "now": utcnow(),
        "limit_text": size_text(limit),
        "file_limit_text": size_text(MAX_UPLOAD_BYTES),
        **_lifecycle_context(),
    }
    return templates.TemplateResponse(request, "too_large.html", context, status_code=413)


log = logging.getLogger("certhub.main")


def _warn_open_data_dir(path: Path) -> None:
    """데이터 폴더를 다른 계정이 들여다볼 수 있으면 경고한다. 시작은 그대로 한다.

    Docker 운영에서 /data 는 허브 서버의 데이터 폴더(.env 의 CERTHUB_HOST_DATA_DIR, 기본 /data/certhub)를
    그대로 붙인 것이다. 그 폴더 권한이 넓으면 허브 서버의 다른 계정이 DB(대상 목록, 배포 기록, 암호화된
    개인키·접속 암호)를 읽을 수 있다. POSIX 권한이 없는 Windows 개발 PC 에서는 보지 않는다.
    """
    if os.name != "posix":
        return
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return
    if mode & 0o077:
        log.warning(
            "데이터 폴더 %s 의 권한이 %04o 다. 허브 서버의 다른 계정이 DB 를 읽을 수 있다. "
            "허브 서버에서 그 폴더(.env 의 CERTHUB_HOST_DATA_DIR, 기본 /data/certhub)를 sudo chmod 700 할 것",
            path, mode,
        )


def _refuse(message: str):
    """허브를 시작하지 않는다. uvicorn 의 시작 실패 코드(3)로 끝나고, Docker 는 다시 띄우기를 되풀이한다
    (docker compose ps 에 Restarting). 까닭은 docker compose logs certhub 에 남는다."""
    print(f"[중지] 허브를 시작하지 않는다: {message}", file=sys.stderr, flush=True)
    raise SystemExit(3)


# ---------- 앱 생성 ----------

def _db_open_problem(db_url: str, exc: Exception) -> str:
    """db.init 이 DB 를 열지 못한 까닭 (허브 시작 거부 문구). PostgreSQL 등은 URL 과 오류 문장을 보이지 않는다
    (암호가 들어 있을 수 있다). SQLite 는 파일 위치와 드라이버의 까닭을 보인다."""
    message = f"CERTHUB_DB_URL 로 DB 를 열지 못했다 ({type(exc).__name__})"
    path = keycheck.sqlite_path(db_url)
    if path is not None:
        reason = getattr(exc, "orig", None) or exc
        message += f". SQLite 파일 {path}: {str(reason)[:200]}. 그 폴더가 있고 허브 계정이 쓸 수 있는지 확인할 것"
    return message


def create_app(settings: Settings | None = None) -> FastAPI:
    logsetup.setup()
    if settings is None:
        try:
            settings = load_settings()
        except ValueError as exc:  # 숫자 항목이 숫자가 아니거나 범위를 넘거나 켜고 끄는 항목이 틀렸다 (config._number, _hours, _bool)
            _refuse(f"{exc}. .env 의 그 항목을 고친 뒤 docker compose up -d")
    try:
        target_rules.policy(settings)  # 대상 입력 제한에 더하는 항목(CERTHUB_EXTRA_*)이 틀렸으면 시작하지 않는다
    except ValueError as exc:
        _refuse(f"{exc}. .env 의 그 항목을 고친 뒤 docker compose up -d")
    if not 1 <= settings.batch_size <= MAX_BATCH_SIZE:
        _refuse(
            f"CERTHUB_BATCH_SIZE 는 1~{MAX_BATCH_SIZE} 이어야 한다 (지금 {settings.batch_size}). "
            ".env 를 고친 뒤 docker compose up -d"
        )
    problem = db.url_problem(settings.db_url)
    if problem:
        _refuse(problem)
    try:
        settings.data_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        _refuse(f"데이터 폴더({settings.data_dir})를 만들 수 없다: {exc.strerror or type(exc).__name__}")
    _warn_open_data_dir(settings.data_dir)
    try:
        db.init(settings.db_url)
    except ImportError as exc:  # PostgreSQL 드라이버 등이 없다
        _refuse(f"CERTHUB_DB_URL 의 DB 드라이버({exc.name or exc})가 없다. Docker 이미지는 SQLite 만 쓴다")
    except SQLAlchemyError as exc:  # 형식이 틀린 URL(ArgumentError), 열 수 없는 파일, 연결 실패
        _refuse(_db_open_problem(settings.db_url, exc))
    try:
        master_key = keycheck.load_master_key(settings.master_key_file)
    except keycheck.KeyProblem as exc:
        _refuse(str(exc))
    try:
        session_key = crypto.load_or_create_key(settings.session_key_file)
    except (ValueError, OSError) as exc:
        _refuse(f"{exc}. session.key 는 지우면 시작할 때 새로 만든다 (모두 다시 로그인).")
    try:
        # 배포 임시 폴더를 시작할 때 만들어 둔다. 다른 계정이 먼저 만든 폴더면 시작하지 않는다 (deployer 참고).
        deployer.ensure_runtime_dir(settings.runtime_dir)
    except deployer.DeployError as exc:
        _refuse(str(exc))
    except OSError as exc:
        _refuse(f"배포 임시 폴더({settings.runtime_dir})를 만들 수 없다: {exc}")
    script_settings.reload()
    deployer.reset_lifecycle()
    deployer.recover_interrupted()
    deployer.clean_runtime(settings.runtime_dir)
    dir_warning = target_rules.dir_limit_warning(target_rules.policy(settings))
    if dir_warning:
        # 폴더 제한을 끈 설정(CERTHUB_EXTRA_CERT_DIRS=/)과 넓은 폴더(/etc 따위)는 급할 때만 쓴다. 시작할 때마다 알리고 남긴다.
        target_rules.log.warning(dir_warning)
        with db.session_scope() as sess:
            db.audit(sess, "system", "targets.dir-limit-off", dir_warning)

    # 끝날 때(종료 신호) 자동 점검을 멈추고 돌던 배포를 정리한다. serve.py 가 화면을 연 채로 먼저 하고,
    # uvicorn 을 직접 쓰면 여기서 한다 (lifecycle 참고). on_event 는 Starlette 1.x 에서 없어졌다.
    app = FastAPI(
        title="인증서 배포 허브", docs_url=None, redoc_url=None, openapi_url=None,
        lifespan=lifecycle.lifespan,
    )
    app.state.settings = settings
    app.state.master_key = master_key
    # CSRF 토큰 서명 키 (위 CSRF 토큰 절). 세션 쿠키 서명 키와 용도를 나눈다.
    app.state.csrf_key = hmac.new(session_key, b"certhub-csrf", hashlib.sha256).digest()
    # 요청 본문 크기 제한. add_middleware 는 나중에 넣은 것이 바깥이 되므로 SessionMiddleware 보다 먼저 넣어
    # 세션 안쪽에 둔다 (413 화면이 로그인한 사용자의 메뉴를 그리고 세션 쿠키가 그대로 오간다).
    app.add_middleware(
        BodyLimitMiddleware, default=FORM_BODY_LIMIT, limits=BODY_LIMITS, patterns=BODY_LIMIT_PATTERNS,
        responder=_too_large_page,
    )
    app.add_middleware(
        SessionMiddleware,
        secret_key=base64.b64encode(session_key).decode("ascii"),
        session_cookie="certhub_session",
        # 쿠키 유효기간. 로그인 유지 시간 자체는 auth 가 로그인한 때부터 잰다 (쓰는 동안 늘어나지 않는다)
        max_age=auth.SESSION_MAX_AGE,
        # lax: 다른 사이트의 링크(웹메일의 알림 링크 등)로 열어도 로그인한 채로 보인다. strict 면 쿠키 없이 와서
        # 로그인 화면이 새 쿠키를 써 모든 탭이 로그아웃됐다. 다른 사이트의 POST·iframe 에는 여전히 쿠키가 가지
        # 않고, GET 화면은 모두 읽기만 한다. POST 는 모두 CSRF 토큰을 확인한다.
        same_site="lax",
        https_only=settings.secure_cookies,
    )
    # 콘솔이 보낸 요청의 답을 JSON 으로 바꾸고 세션 쿠키를 뺀다 (세션 바깥, 보안 헤더 안쪽)
    app.add_middleware(console.JsonReplyMiddleware)
    # 보안 헤더(CSP, 화면 띄우기 금지, 캐시 금지 등). 가장 바깥에 두어 413·303·403 응답에도 붙는다.
    app.add_middleware(SecurityHeadersMiddleware)

    @app.exception_handler(NotAuthenticated)
    async def _need_login(request: Request, exc: NotAuthenticated):
        if console.wants_json(request.scope):
            return console.refusal(request.scope, 401, "로그인이 필요하다.")
        return _redirect("/login")

    @app.exception_handler(Forbidden)
    async def _forbidden(request: Request, exc: Forbidden):
        if console.wants_json(request.scope):
            return console.refusal(request.scope, 403, "권한이 없다.")
        return PlainTextResponse("권한이 없다.", status_code=403)

    _register_routes(app)
    monitor.log_settings(settings)
    app.state.monitor_stop = monitor.start_scheduler(settings)
    return app


def _register_routes(app: FastAPI) -> None:  # noqa: C901 - 라우트 목록
    settings: Settings = app.state.settings
    master_key: bytes = app.state.master_key
    policy = target_rules.policy(settings)  # 대상 입력 제한 (기본 목록 + CERTHUB_EXTRA_*)

    # ----- 차례 잠금 -----

    # 이름마다 하나인 잠금으로, 같은 종류의 요청을 한 번에 하나씩 처리한다. 줄 선 요청은 이벤트 루프
    # 안에서 기다리므로 스레드를 쓰지 않고, 다른 화면은 그대로 응답한다.
    # - "login": 로그인 확인. 그 앞에서 주소·계정별 줄로 차례를 돌아가며 준다 (아래 로그인 절 참고).
    # - "upload": 인증서 업로드의 검증(PFX·개인키 암호 풀기). 한 번에 하나라 스레드 하나만 쓴다. 풀기 비용은
    #   certs 가 상한을 두지만, 풀기 전에 볼 수 없는 부분이 오래 걸려도 다른 저장("write")은 기다리지 않는다.
    #   저장할 때는 "upload" 를 쥔 채 "write" 를 잡는다 (이 순서로만 잡는다).
    # - "write": 인증서 업로드 저장, 대상 저장·가져오기·삭제, 접속 계정 삭제. 모두 먼저 확인한 뒤 쓴다.
    #   스레드에서 함께 돌면, 같은 내용을 거의 동시에 두 번 보냈을 때(두 번 누름 등)나 가져오기 도중
    #   같은 이름의 대상을 등록했을 때 둘 다 '없다'고 보고 넣다가 하나가 DB 중복 오류(500)로 끝난다.
    #   삭제가 끼어들면 수정이 지워진 대상을 고치려다(500), 등록이 지워진 계정을 가리키다 실패한다.
    #   (접속 계정 등록은 중복 오류를 잡아 '이미 있다'로 답하므로 차례가 필요 없다.)
    # asyncio.Lock 은 한 이벤트 루프에서만 쓸 수 있다. 운영은 루프가 하나지만, 시험 클라이언트는
    # 요청마다 새 루프를 쓸 수 있어 루프가 바뀌면 새로 만든다.
    loop_locks: dict[str, tuple[asyncio.AbstractEventLoop, asyncio.Lock]] = {}

    def _loop_lock(name: str) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        held = loop_locks.get(name)
        if held is None or held[0] is not loop:
            held = loop_locks[name] = (loop, asyncio.Lock())
        return held[1]

    # ----- 화면 파일 (로그인 없이) -----

    static_files = {
        name: ((_STATIC_DIR / name).read_bytes(), media_type) for name, media_type in _STATIC_TYPES.items()
    }

    fonts = console.load_fonts()
    static_files["fonts.css"] = (console.fonts_css(fonts), "text/css; charset=utf-8")

    @app.get("/static/{name}")
    def static_file(name: str):
        item = static_files.get(name)
        if item is None:
            raise HTTPException(404)
        return Response(item[0], media_type=item[1])

    # ----- 로그인 -----

    # 로그인 확인(암호 확인과 실패 지연)은 허브 전체에서 한 번에 하나씩 한다 ("login" 차례 잠금).
    # 동시에 여러 개를 보내도 실패 지연이 겹치지 않아 암호 대입 속도가 늘지 않는다 (전에는 이벤트 루프를
    # 막아서 허브 전체가 함께 멈췄다). "login" 차례는 저장·업로드의 "write" 차례와 따로라, 틀린 시도가 몰려도
    # 로그인한 사용자의 저장은 기다리지 않는다.
    # 기다리는 시도는 먼저 (접속 주소, 계정 이름) 줄에, 그다음 접속 주소 줄에 선다. 줄마다 맨 앞 하나만
    # 다음으로 가므로, 주소 줄에는 이름마다 하나, "login" 차례에는 주소마다 하나만 기다린다. 잠금은 기다린
    # 순서대로 넘겨지고 나중에 온 시도가 끼어들지 못한다. 끝난 시도 다음의 같은 이름 시도는 주소 줄 맨 뒤에,
    # 그 주소의 다음 시도는 "login" 차례 맨 뒤에 서므로, 차례는 주소 사이에서, 한 주소 안에서는 이름 사이에서
    # 돌아가며 온다. 같은 주소·같은 이름의 시도는 온 순서대로라, 맞힌 시도가 앞선 틀린 시도를 건너뛰지 못한다.
    # 접속 주소는 보낸 쪽이 바꿀 수도 있다 (uvicorn 은 기본으로 127.0.0.1·::1 에서 온 연결의
    # X-Forwarded-For 를 쓴다). 그러면 주소별로 나누는 것은 보낸 쪽이 정하므로 다른 주소를 보호하지 못하고,
    # 확인은 그래도 한 번에 하나라는 것(대입 속도 제한)만 남는다. 모든 접속이 한 주소로 보이면(Docker 포트를
    # SSH 터널로 쓰는 기본 구성) 계정별로만 나뉜다.
    # 줄은 선 시도가 없으면 지운다 (주소·이름은 보낸 쪽이 정하므로 쌓아 두면 안 된다). asyncio.Lock 은
    # 한 이벤트 루프에서만 쓸 수 있어 루프도 키에 넣는다 (위 차례 잠금 참고).
    login_lines: dict[tuple, list] = {}
    app.state.login_lines = login_lines  # 시험이 다 쓴 뒤 비었는지 본다

    @contextlib.asynccontextmanager
    async def _login_line(*key):
        """key 줄의 맨 앞이 될 때까지 기다리고, 끝나면 다음 시도에 넘긴다."""
        key = (asyncio.get_running_loop(), *key)
        line = login_lines.get(key)
        if line is None:
            line = login_lines[key] = [asyncio.Lock(), 0]  # 잠금, 줄에 선 시도 수
        line[1] += 1
        try:
            async with line[0]:
                yield
        finally:
            line[1] -= 1
            if not line[1]:
                del login_lines[key]

    def _check_login(username: str, password: str) -> tuple[int, str, int] | None:
        """맞으면 (사용자 번호, 계정 이름, 세대값), 틀리면 None. 감사 기록을 남긴다 (스레드에서 실행: 암호 확인과
        DB 쓰기).

        없는 계정도 _NO_USER_HASH 로 암호를 한 번 확인해, 있는 계정과 같은 시간이 걸리게 한다.
        사용 중지된 계정과 역할이 잘못된 계정은 암호가 맞아도 들이지 않는다 (화면에는 같은 실패 문구, 까닭은
        감사 기록에만).
        없는 계정의 이름은 감사 기록에 AUDIT_NAME_MAX 자까지만 남기고, 넘으면 원래 길이를 함께 적는다.
        NUL 이 든 이름은 어떤 계정과도 같을 수 없으므로 DB 에서 찾지 않고 없는 계정처럼 확인한다. PostgreSQL 은 NUL 이
        든 글자 값을 받지 않아(DataError) 그대로 찾으면 500 으로 끝나고 실패 기록도 남지 않는다. 감사 기록에는 \\x00 으로
        적는다.
        """
        with db.session_scope() as sess:
            user = None if "\x00" in username else sess.scalar(select(User).where(User.username == username))
            matched = crypto.verify_password(password, user.pw_hash if user is not None else _NO_USER_HASH)
            ok = user is not None and matched and user.disabled_at is None and user.role in ROLES
            shown, details = (username or "-").replace("\x00", "\\x00"), []
            if user is None and len(shown) > AUDIT_NAME_MAX:
                details.append(f"계정 이름 {len(shown)}자 중 앞 {AUDIT_NAME_MAX}자만 남김")
                shown = shown[:AUDIT_NAME_MAX]
            if user is not None and matched and not ok:
                details.append(
                    "사용 중지된 계정" if user.disabled_at is not None else f"역할이 잘못됐다: {user.role}"
                )
            db.audit(sess, shown, "login.ok" if ok else "login.fail", "; ".join(details))
            return (user.id, user.username, user.session_gen or 0) if ok else None

    @app.get("/login")
    def login_form(request: Request):
        page = _render(request, "login.html")
        page.headers["Content-Security-Policy"] = LOGIN_CONTENT_SECURITY_POLICY
        return page

    @app.post("/login")
    async def login(request: Request):
        await _check_csrf(request)
        form = await request.form()
        username = str(form.get("username") or "").strip()
        password = str(form.get("password") or "")
        address = request.client.host if request.client else ""
        async with _login_line(address, username), _login_line(address), _loop_lock("login"):
            who = await run_in_threadpool(_check_login, username, password)
            if who is None:
                await asyncio.sleep(LOGIN_FAIL_DELAY)
        if who is None:
            auth.drop_login(request.session)  # 실패하면 이 브라우저에 남아 있던 로그인도 끝낸다
            _flash(request, "error", "계정 또는 암호가 맞지 않습니다.")
            return _redirect("/login")
        request.session.clear()
        auth.start_session(request.session, *who)
        return _redirect("/")

    @app.post("/logout")
    async def logout(request: Request):
        """이 사용자의 모든 로그인을 끝낸다 (세대값 증가: 다른 브라우저, 새어 나간 쿠키 사본 포함)."""
        await _check_csrf(request)
        try:
            await run_in_threadpool(auth.logout, request.session)
        except SQLAlchemyError:
            request.session.clear()
            _flash(
                request, "error",
                "이 브라우저는 로그아웃했지만 다른 곳의 로그인은 끊지 못했다 (DB 사용 중). "
                "다시 로그인한 뒤 로그아웃할 것.",
            )
            return _redirect("/login")
        request.session.clear()
        return _redirect("/login")

    # ----- 관리 콘솔 (첫 화면 / 과 /api) -----

    console.register(
        app, fonts=fonts, templates=templates, current_user=current_user, reader=_reader, csrf_token=_csrf_token,
        csrf_known=_csrf_known, redirect=_redirect, db_id=DbId,
    )

    # ----- 현황 (콘솔 전의 첫 화면) -----

    def _target_list_context(sess, filt: listing.TargetFilter) -> dict:
        """현황과 대상 서버 목록이 같이 쓰는 값: 거른 줄(rows), 전체 대수와 상태별 대수(거르기와 무관), 양식 값."""
        latest = sess.scalar(select(CertVersion).order_by(CertVersion.id.desc()))
        target_list = sess.scalars(select(Target).order_by(Target.stage, Target.name)).all()
        all_rows = listing.target_rows(target_list, latest, status.fp_versions(sess))
        return {
            "latest": latest, "filt": filt, "rows": listing.apply(all_rows, filt), "total": len(all_rows),
            "counts": status.count_states(row.state for row in all_rows),
            "types": target_rules.TYPES, "stages": listing.stages(target_list), "states": status.STATES,
            "state_labels": status.STATE_LABELS, "sorts": listing.SORTS,
            "target_ids": {t.name: t.id for t in target_list},
        }

    @app.get("/status")
    def dashboard(request: Request, user: dict = Depends(current_user)):
        filt = listing.target_filter(request.query_params)
        with db.session_scope() as sess:
            context = _target_list_context(sess, filt)
            deployments = sess.scalars(
                select(Deployment).order_by(Deployment.id.desc()).limit(10)
            ).all()
            versions = sess.scalars(
                select(CertVersion).order_by(CertVersion.id.desc()).limit(10)
            ).all()
            scopes = listing.scope_labels(deployments, listing.result_tallies(sess, [d.id for d in deployments]))
            open_alerts = sess.scalars(
                select(Alert).where(Alert.resolved_at.is_(None)).order_by(Alert.kind, Alert.subject)
            ).all()
            held = [
                (dep, deployer.hold_status(dep))
                for dep in sess.scalars(
                    select(Deployment).where(Deployment.status == "held").order_by(Deployment.id)
                ).all()
            ]
            return _render(
                request, "dashboard.html", **context,
                deployments=deployments, versions=versions, scopes=scopes, open_alerts=open_alerts,
                kind_labels=monitor.KIND_LABELS, scan_interval=settings.scan_interval_min, held=held,
                target_alert_kinds=listing.TARGET_ALERT_KINDS,
            )

    @app.post("/scan")
    def scan(request: Request, user: dict = Depends(OPERATOR)):
        if deployer.shutting_down():
            _flash(request, "error", "허브가 종료 중이라 점검을 시작하지 않았다. 허브가 다시 켜진 뒤 점검할 것.")
            return _redirect("/status")
        with db.session_scope() as sess:
            db.audit(sess, user["username"], "scan.start")
        threading.Thread(target=monitor.run_cycle_logged, args=(settings,), name="scan", daemon=True).start()
        _flash(request, "info", "점검을 시작했다. 잠시 뒤 화면을 새로 고칠 것.")
        return _redirect("/status")

    # ----- 알림 -----

    @app.get("/alerts")
    def alert_list(request: Request, user: dict = Depends(current_user)):
        with db.session_scope() as sess:
            alerts = sess.scalars(
                select(Alert).order_by(Alert.resolved_at.is_not(None), Alert.id.desc()).limit(300)
            ).all()
            # 제목이 지금 대상 이름과 같은 알림은 대상 상세로 잇는다
            target_ids = {name: tid for name, tid in sess.execute(select(Target.name, Target.id))}
            return _render(
                request, "alerts.html", alerts=alerts, kind_labels=monitor.KIND_LABELS,
                target_ids=target_ids, target_alert_kinds=listing.TARGET_ALERT_KINDS,
                channels=monitor.channels(settings), scan_interval=settings.scan_interval_min,
                thresholds=monitor.THRESHOLDS, channel_summary=monitor.channel_summary(settings),
                setting_warnings=monitor.setting_warnings(settings),
            )

    @app.post("/alerts/test")
    def alert_test(request: Request, user: dict = Depends(ADMIN)):
        if not monitor.channels(settings):
            _flash(request, "error", "설정된 알림 경로가 없다. 메일 또는 웹훅 환경 변수를 설정할 것.")
            return _redirect("/alerts")
        results = monitor.send_each(
            settings, "[인증서 배포 허브] 시험 알림",
            f"{user['username']} 이(가) 보낸 시험 알림이다. 이 메시지가 보이면 알림 경로가 정상이다.",
            what=f"시험 알림 ({user['username']})",
        )
        with db.session_scope() as sess:
            db.audit(
                sess, user["username"], "alert.test",
                "; ".join(f"{name}: {error or '성공'}" for name, error in results.items()),
            )
        for name, error in results.items():
            label = monitor.CHANNEL_NAMES.get(name, name)
            if error:
                _flash(request, "error", f"시험 알림 실패 ({label}): {error}")
            else:
                _flash(request, "info", f"시험 알림을 보냈다 ({label}).")
        return _redirect("/alerts")

    # ----- 인증서 -----

    @app.get("/certs")
    def version_list(request: Request, user: dict = Depends(current_user)):
        """모든 인증서 버전, 최신순, 쪽마다 listing.PAGE_SIZE 개. 버전마다 지금 그 인증서를 제공하는 대상 수."""
        requested = listing.page_number(request.query_params)
        with db.session_scope() as sess:
            page = listing.paginate(sess.scalar(select(func.count()).select_from(CertVersion)) or 0, requested)
            versions = sess.scalars(
                select(CertVersion)
                .options(defer(CertVersion.fullchain_pem), defer(CertVersion.key_enc))  # 목록에는 필요 없다
                .order_by(CertVersion.id.desc()).offset(page.offset).limit(page.size)
            ).all()
            # 접속 오류인 대상은 세지 않는다 (지문은 마지막으로 본 값이다. 현황의 '일치'와 같은 기준)
            serving: dict[str, int] = {}
            for fp, error in sess.execute(select(Target.last_served_fp, Target.last_check_error)):
                if fp and not error:
                    serving[fp] = serving.get(fp, 0) + 1
            return _render(
                request, "certs.html", versions=versions, page=page, serving=serving,
                latest_id=sess.scalar(select(func.max(CertVersion.id))),
            )

    @app.get("/certs/upload")
    def upload_form(request: Request, user: dict = Depends(current_user)):
        return _render(request, "upload.html")

    def _parse_upload(files: dict[str, bytes], password: str):
        """검증한 내용(ParsedBundle). 검증 실패는 CertError. 스레드에서 실행한다 (PFX 암호 풀기·키 확인)."""
        with db.session_scope() as sess:
            latest = sess.scalar(select(CertVersion).order_by(CertVersion.id.desc()))
            previous_sans = latest.sans if latest else None
        return parse_upload(
            cert_data=files["cert"],
            key_data=files["key"],
            chain_data=files["chain"],
            pfx_data=files["pfx"],
            password=password,
            previous_sans=previous_sans,
        )

    def _store_upload(bundle, username: str) -> tuple[int, bool]:
        """저장하고 (버전 번호, 이미 등록된 인증서인지)를 돌려준다 (스레드에서 실행: DB 쓰기)."""
        with db.session_scope() as sess:
            existing = sess.scalar(
                select(CertVersion).where(CertVersion.fp_sha256 == bundle.fp_sha256)
            )
            if existing is not None:
                return existing.id, True
            version = CertVersion(
                cn=bundle.cn,
                sans_json=json.dumps(bundle.sans, ensure_ascii=False),
                not_before=bundle.not_before,
                not_after=bundle.not_after,
                fp_sha256=bundle.fp_sha256,
                thumb_sha1=bundle.thumb_sha1,
                fullchain_pem=bundle.fullchain_pem.decode("ascii"),
                key_enc=crypto.encrypt(master_key, bundle.key_pem, b"cert_version.key"),
                warnings_json=json.dumps(bundle.warnings, ensure_ascii=False),
                uploaded_by=username,
            )
            sess.add(version)
            sess.flush()
            db.audit(sess, username, "cert.upload", f"버전 #{version.id}, {bundle.cn}, {bundle.fp_sha256}")
            return version.id, False

    @app.post("/certs/upload")
    async def upload(request: Request, user: dict = Depends(OPERATOR)):
        form = await request.form()
        files = {field: await _file_bytes(form, field) for field in ("cert", "key", "chain", "pfx")}
        try:
            async with _loop_lock("upload"):
                bundle = await run_in_threadpool(_parse_upload, files, str(form.get("password") or ""))
                async with _loop_lock("write"):
                    version_id, duplicate = await run_in_threadpool(_store_upload, bundle, user["username"])
        except CertError as exc:
            _flash(request, "error", f"업로드 거부: {exc}")
            return _redirect("/certs/upload")
        if duplicate:
            _flash(request, "error", f"이미 등록된 인증서다 (버전 #{version_id}).")
        else:
            _flash(request, "info", "검증을 통과했다. 내용을 확인한 뒤 배포를 시작할 것.")
        return _redirect(f"/certs/{version_id}")

    @app.get("/certs/{version_id}")
    def version_detail(version_id: DbId, request: Request, user: dict = Depends(current_user)):
        with db.session_scope() as sess:
            version = sess.get(CertVersion, version_id)
            if version is None:
                raise HTTPException(404)
            stage_rows = sess.execute(
                select(Target.stage, func.count())
                .where(Target.enabled.is_(True))
                .group_by(Target.stage)
                .order_by(Target.stage)
            ).all()
            deployments = sess.scalars(
                select(Deployment)
                .where(Deployment.version_id == version_id)
                .order_by(Deployment.id.desc())
            ).all()
            # 배포 범위 고르기: 배포 포함 대상과 지금 상태, 이 인증서를 쓰지 않는 대수, 인증서가 덮지 않는 대상
            enabled = sess.scalars(
                select(Target).where(Target.enabled.is_(True)).order_by(Target.stage, Target.name)
            ).all()
            latest = sess.scalar(select(CertVersion).order_by(CertVersion.id.desc()))
            fp_map = status.fp_versions(sess)
            scope_targets = [
                (t, status.served_state(t, latest, fp_map), status.served_version(t, fp_map)) for t in enabled
            ]
            # '고른 서버만' 목록: 단계별로 묶는다 (enabled 는 단계·이름순이다)
            scope_groups: list[tuple[object, list]] = []
            for item in scope_targets:
                if not scope_groups or scope_groups[-1][0] != item[0].stage:
                    scope_groups.append((item[0].stage, []))
                scope_groups[-1][1].append(item)
            uncovered = [t.name for t in deployer.uncovered_targets(version, enabled)]
            return _render(
                request, "version.html", version=version, stage_rows=stage_rows,
                deployments=deployments, target_total=sum(c for _, c in stage_rows),
                batch_size=settings.batch_size, executor=settings.executor,
                stage_approval_default=settings.stage_approval_default,
                scope_targets=scope_targets, scope_groups=scope_groups,
                stale_total=len(status.stale_targets(enabled, version.fp_sha256)),
                uncovered=uncovered, uncovered_set=set(uncovered),
                max_selected=deployer.MAX_SELECTED, is_latest=latest is not None and latest.id == version.id,
                latest_id=latest.id if latest is not None else None,
            )

    def _target_keys(values: list) -> list[tuple[int | None, str]]:
        """버전 화면에서 고른 대상 (target="{id}:{이름}" 칸들) [(id, 이름)]. 형식이 틀린 값은 id 를 None 으로 둔다
        (deployer 가 '지금 배포할 수 없는 대상'으로 거부한다)."""
        keys: list[tuple[int | None, str]] = []
        for value in values:
            text = value if isinstance(value, str) else ""
            raw_id, sep, name = text.partition(":")
            valid = bool(sep) and re.fullmatch(r"[0-9]{1,10}", raw_id) is not None
            valid = valid and 1 <= int(raw_id) <= _DB_ID_MAX
            keys.append((int(raw_id) if valid else None, name if sep else text))
        return keys

    @app.post("/certs/{version_id}/deploy")
    async def deploy(version_id: DbId, request: Request, user: dict = Depends(OPERATOR)):
        """배포 시작. 범위(scope: all·stale·selected)와 고른 대상(target)은 deployer.start_deployment 가 확인한다."""
        form = await request.form()  # OPERATOR 가 CSRF 를 보며 이미 읽은 양식
        scope = form.get("scope")
        scope = scope if isinstance(scope, str) and scope else "all"
        if scope != "selected" and form.getlist("target"):
            # 서버를 골라 놓고 범위를 '고른 서버만'으로 바꾸지 않았다 (JS 없이 쓰면 확인 창도 없다). 고른 몇 대 대신
            # 전체나 다른 범위로 나가지 않게 아무것도 시작하지 않는다.
            _flash(request, "error", PICKED_BUT_NOT_SELECTED)
            return _redirect(f"/certs/{version_id}")
        keys = _target_keys(form.getlist("target")) if scope == "selected" else None
        stale_seen = None
        if scope == "stale":
            # 확인 창의 대수(화면을 열 때 센 것). 시작할 때 다시 센 대수가 이보다 많으면 deployer 가 거부한다.
            raw = form.get("stale_seen")
            if not isinstance(raw, str) or re.fullmatch(r"[0-9]{1,9}", raw) is None:
                _flash(request, "error", STALE_SEEN_MISSING)
                return _redirect(f"/certs/{version_id}")
            stale_seen = int(raw)
        try:
            # start_deployment 는 잠금과 DB 쓰기를 기다릴 수 있다. 다시 배포와 같이 스레드에서 부른다.
            dep_id = await run_in_threadpool(
                deployer.start_deployment, settings, master_key, version_id, user["username"],
                stage_approval=form.get("stage_approval") == "on", scope=scope, target_keys=keys,
                stale_seen=stale_seen,
            )
        except deployer.DeployError as exc:
            _flash(request, "error", str(exc))
            return _redirect(f"/certs/{version_id}")
        return _redirect(f"/deployments/{dep_id}")

    # ----- 배포 -----

    @app.get("/deployments")
    def deployment_list(request: Request, user: dict = Depends(current_user)):
        """모든 배포, 최신순, 쪽마다 listing.PAGE_SIZE 개."""
        requested = listing.page_number(request.query_params)
        with db.session_scope() as sess:
            page = listing.paginate(sess.scalar(select(func.count()).select_from(Deployment)) or 0, requested)
            deployments = sess.scalars(
                select(Deployment).order_by(Deployment.id.desc()).offset(page.offset).limit(page.size)
            ).all()
            tallies = listing.result_tallies(sess, [d.id for d in deployments])
            return _render(
                request, "deployments.html", deployments=deployments, tallies=tallies, page=page,
                scopes=listing.scope_labels(deployments, tallies),
            )

    @app.get("/deployments/{dep_id}")
    def deployment_detail(dep_id: DbId, request: Request, user: dict = Depends(current_user)):
        with db.session_scope() as sess:
            dep = sess.get(Deployment, dep_id)
            if dep is None:
                raise HTTPException(404)
            summary: dict[str, int] = {}
            for res in dep.results:
                summary[res.status] = summary.get(res.status, 0) + 1
            retried_by = sess.scalars(
                select(Deployment.id).where(Deployment.retry_of == dep.id).order_by(Deployment.id)
            ).all()
            # 결과 행의 대상이 지금도 같은 대상(번호와 이름이 모두 같다)일 때만 대상 상세로 잇는다.
            # SQLite 는 지운 번호를 다시 주므로 번호만 같으면 다른 대상일 수 있다.
            ids = {res.target_id for res in dep.results if res.target_id is not None}
            current = {
                (tid, name) for tid, name in sess.execute(select(Target.id, Target.name).where(Target.id.in_(ids)))
            } if ids else set()
            return _render(
                request, "deployment.html", dep=dep, summary=summary,
                active=dep.status in ("running", "cancelling"), hold=deployer.hold_status(dep),
                retry=deployer.retry_status(sess, dep), retried_by=retried_by,
                stage_approval_default=settings.stage_approval_default,
                scope_label=status.scope_text(dep.scope, len(dep.results), dep.retry_of),
                linked={res.id for res in dep.results if (res.target_id, res.target_name) in current},
            )

    @app.get("/deployments/{dep_id}/log/{result_id}")
    def deployment_log(dep_id: DbId, result_id: DbId, user: dict = Depends(current_user)):
        with db.session_scope() as sess:
            res = sess.get(DeploymentResult, result_id)
            if res is None or res.deployment_id != dep_id:
                raise HTTPException(404)
            # 옛 버전이 저장한 기록에는 개인키가 남아 있을 수 있다. DB 값은 그대로 두고 보여 줄 때 가린다.
            return PlainTextResponse(
                logsafe.for_display(res.log) if res.log else "(기록 없음)",
                headers={"X-Content-Type-Options": "nosniff"},
            )

    @app.post("/deployments/{dep_id}/cancel")
    def deployment_cancel(dep_id: DbId, request: Request, user: dict = Depends(OPERATOR)):
        outcome = deployer.cancel_deployment(dep_id, user["username"])
        if outcome == "cancelling":
            _flash(request, "info", "중단을 요청했다. 진행 중인 묶음이 끝나면 멈춘다.")
        elif outcome == "cancelled":
            _flash(request, "info", "승인 대기 중이던 배포를 중단했다. 나머지 대상은 건너뛰었다.")
        else:
            _flash(request, "error", "중단할 배포가 아니다 (이미 끝났거나 중단 요청 중이다). 화면을 다시 확인할 것.")
        return _redirect(f"/deployments/{dep_id}")

    @app.post("/deployments/{dep_id}/continue")
    async def deployment_continue(dep_id: DbId, request: Request, user: dict = Depends(OPERATOR)):
        """승인 대기 중인 배포의 다음 단계를 시작한다 (deployer.continue_deployment)."""
        form = await request.form()  # OPERATOR 가 CSRF 를 보며 이미 읽은 양식
        try:
            # 다시 배포와 같이 잠금과 DB 쓰기를 기다릴 수 있어 스레드에서 부른다.
            # 화면에서 본 승인 대기만 진행한다: 값이 없거나 다르면(옛 화면) 거부한다.
            await run_in_threadpool(
                deployer.continue_deployment, settings, master_key, dep_id, user["username"],
                shown=str(form.get("hold") or ""),
            )
        except deployer.DeploymentNotFound:
            raise HTTPException(404)
        except deployer.DeployError as exc:
            _flash(request, "error", f"다음 단계 진행 거부: {exc}")
            return _redirect(f"/deployments/{dep_id}")
        _flash(request, "info", "다음 단계를 시작했다.")
        return _redirect(f"/deployments/{dep_id}")

    @app.post("/deployments/{dep_id}/retry")
    async def deployment_retry(dep_id: DbId, request: Request, user: dict = Depends(OPERATOR)):
        form = await request.form()
        try:
            # start_retry 는 잠금과 DB 쓰기를 기다릴 수 있다. 이벤트 루프에서 부르면 그동안
            # 허브 전체가 멈추므로 스레드에서 부른다.
            new_id, excluded = await run_in_threadpool(
                deployer.start_retry, settings, master_key, dep_id, user["username"],
                include_skipped=form.get("include_skipped") == "on",
                stage_approval=form.get("stage_approval") == "on",
            )
        except deployer.DeploymentNotFound:
            raise HTTPException(404)
        except deployer.DeployError as exc:
            _flash(request, "error", f"다시 배포 거부: {exc}")
            return _redirect(f"/deployments/{dep_id}")
        if excluded:
            _flash(
                request, "info",
                f"대상 {excluded}대는 삭제됐거나, 이름이 바뀌었거나, 배포 제외라 뺐다. "
                "목록은 이 화면의 '뺀 대상'에 남는다.",
            )
        return _redirect(f"/deployments/{new_id}")

    # ----- 대상 서버 -----

    def _apply_target(sess, target: Target, cleaned: dict) -> None:
        cred_id = None
        if cleaned["credential"]:
            cred = sess.scalar(select(Credential).where(Credential.name == cleaned["credential"]))
            if cred is None:
                # 긴 값은 줄인다. 안내 문구는 세션 쿠키에 담기고, 4KB 가 넘는 쿠키는 브라우저가 버려 안내가 안 뜬다.
                raise target_rules.TargetError(
                    f"접속 계정을 찾을 수 없다: {target_rules._shown(cleaned['credential'])}"
                )
            expected = "winrm" if cleaned["type"] == "iis" else "ssh"
            if cred.kind != expected:
                raise target_rules.TargetError(
                    f"접속 계정 '{cred.name}' 의 종류가 맞지 않다 ({expected} 필요)"
                )
            cred_id = cred.id
        for name in sorted(target_rules.script_secrets(cleaned["type"], cleaned["params"], policy)):
            kind = sess.scalar(select(Credential.kind).where(Credential.name == name))
            if kind != "script":
                raise target_rules.TargetError(
                    f"스크립트 암호를 찾을 수 없다: {target_rules._shown(name)}. 관리자가 접속 계정 화면에 "
                    "종류 '스크립트 암호'로 넣은 이름이어야 한다"
                )
        identity = (cleaned["name"], cleaned["host"], cleaned["port"])
        if (target.name, target.host, target.port) != identity:
            # 이름이나 주소가 바뀌면 지난 점검 결과는 옛 대상의 것이다. 비우고, 다시 점검할 때까지
            # '미점검'으로 둔다. 남겨 두면 점검이 도는 사이 이름을 바꿨을 때(그 점검 결과는 버려진다)
            # 옛 이름(SNI)으로 잰 값으로 새 이름의 알림을 열어, 맞는 인증서를 쓰는 서버에 거짓 알림을 보낸다.
            # 읽을 때 이미 비어 있던 값도 UPDATE 에 넣는다(flag_modified). ORM 은 바뀌지 않은 값을 빼는데,
            # 읽은 뒤 저장하기 전에 점검이나 배포가 옛 이름으로 잰 값을 써 넣었을 수 있다.
            for column in ("last_check_at", "last_check_error", "last_served_fp", "last_served_not_after"):
                setattr(target, column, None)
                flag_modified(target, column)
        target.name, target.host, target.port = identity
        target.type, target.stage, target.credential_id = cleaned["type"], cleaned["stage"], cred_id
        target.params_json = json.dumps(cleaned["params"], ensure_ascii=False)

    @app.get("/targets")
    def target_list(request: Request, user: dict = Depends(current_user)):
        filt = listing.target_filter(request.query_params)
        with db.session_scope() as sess:
            context = _target_list_context(sess, filt)
            items = [row.target for row in context["rows"]]
            problems = {t.id: target_rules.target_violations(t, policy) for t in items}
            # params_json 이 깨진 대상(DB 를 직접 고친 것)도 목록에 그린다. 그래야 배포 제외·삭제 단추를 쓸 수 있다.
            params = {t.id: target_rules.stored_params(t) or {} for t in items}
            return _render(
                request, "targets.html", **context, csv_columns=",".join(target_rules.CSV_COLUMNS),
                policy=policy, problems=problems, params_by_id=params,
            )

    @app.get("/targets/new")
    def target_new_form(request: Request, user: dict = Depends(OPERATOR_FORM)):
        with db.session_scope() as sess:
            creds = sess.scalars(select(Credential).order_by(Credential.name)).all()
            return _render(
                request, "target_form.html", target=None, params={}, creds=creds,
                policy=policy, current_cmd="", legacy_cmd="", scripts=policy.all_scripts(), scripts_problem=policy.scripts_problem(), script_params="",
            )

    # /targets/new 다음에 둔다 (먼저 두면 'new' 가 번호 자리로 가 422 가 된다)
    @app.get("/targets/{target_id}")
    def target_detail(target_id: DbId, request: Request, user: dict = Depends(current_user)):
        """대상 상세: 설정, 지금 상태, 기준 인증서가 이름을 덮는지, 열린 알림, 배포 이력 (모든 역할)."""
        with db.session_scope() as sess:
            target = sess.get(Target, target_id)
            if target is None:
                raise HTTPException(404)
            latest = sess.scalar(select(CertVersion).order_by(CertVersion.id.desc()))
            fp_map = status.fp_versions(sess)
            detail = listing.target_detail(sess, target)
            return _render(
                request, "target_detail.html", target=target, latest=latest,
                state=status.served_state(target, latest, fp_map), version=status.served_version(target, fp_map),
                covered=names_cover(cert_names(latest.fullchain_pem, latest.sans, latest.cn), target.name)
                if latest is not None else None,
                params=target_rules.stored_params(target), problems=target_rules.target_violations(target, policy),
                alerts=detail.alerts, kind_labels=monitor.KIND_LABELS, history=detail.history,
                history_total=detail.history_total, history_max=listing.HISTORY_MAX, other_names=detail.other_names,
            )

    @app.get("/targets/{target_id}/edit")
    def target_edit_form(target_id: DbId, request: Request, user: dict = Depends(OPERATOR_FORM)):
        with db.session_scope() as sess:
            target = sess.get(Target, target_id)
            if target is None:
                raise HTTPException(404)
            creds = sess.scalars(select(Credential).order_by(Credential.name)).all()
            params = target_rules.stored_params(target)  # 깨졌으면 None: 빈 칸으로 보이고 까닭을 위에 적는다
            return _render(
                request, "target_form.html", target=target, params=params or {}, creds=creds,
                policy=policy, problems=target_rules.target_violations(target, policy),
                scripts=policy.all_scripts(), scripts_problem=policy.scripts_problem(), script_params=target_rules.script_text(params),
                **target_rules.command_choice(target.type, params, policy),
            )

    def _store_target(fields: dict, username: str, target_id: int | None) -> None:
        """검사해 저장한다. 규칙 위반은 TargetError, 이름 중복은 IntegrityError (스레드에서 실행).

        수정은 화면에 보였던 이름(orig_name)이 지금 이름과 같을 때만 한다 (target_rules.check_shown_name).
        """
        cleaned = target_rules.clean(fields, policy)
        with db.session_scope() as sess:
            target = sess.get(Target, target_id) if target_id else Target()
            if target is None:
                raise HTTPException(404)
            if target_id:
                target_rules.check_shown_name(target.name, fields.get("orig_name"))
            _apply_target(sess, target, cleaned)
            target.enabled = fields.get("enabled") == "on"
            sess.add(target)
            db.audit(sess, username, "target.save", cleaned["name"])

    async def _save_target(request: Request, user: dict, target_id: int | None):
        form = await request.form()
        fields = {k: str(v) for k, v in form.items() if isinstance(v, str)}
        back = f"/targets/{target_id}/edit" if target_id else "/targets/new"
        try:
            async with _loop_lock("write"):
                await run_in_threadpool(_store_target, fields, user["username"], target_id)
        except target_rules.TargetError as exc:
            _flash(request, "error", str(exc))
            return _redirect(back)
        except IntegrityError:
            _flash(request, "error", "같은 이름의 대상이 이미 있다.")
            return _redirect(back)
        return _redirect("/targets")

    @app.post("/targets/new")
    async def target_new(request: Request, user: dict = Depends(OPERATOR)):
        return await _save_target(request, user, None)

    @app.post("/targets/{target_id}/edit")
    async def target_edit(target_id: DbId, request: Request, user: dict = Depends(OPERATOR)):
        return await _save_target(request, user, target_id)

    def _set_target_enabled(target_id: int, fields: dict, username: str) -> None:
        """배포 포함 여부만 바꾼다. 다른 칸은 다시 검사하지 않는다 (스레드에서 실행).

        규칙을 어긴 옛 대상도 배포 제외로는 바꿀 수 있어야 다른 대상을 배포할 수 있다. 다시 포함하는 것은
        규칙을 지키는 대상만 된다 (target_rules.enabled_change).
        """
        with db.session_scope() as sess:
            target = sess.get(Target, target_id)
            if target is None:
                raise HTTPException(404)
            enabled = target_rules.enabled_change(target, fields, policy)
            if target.enabled != enabled:
                target.enabled = enabled
                db.audit(sess, username, "target.enable" if enabled else "target.disable", target.name)

    @app.post("/targets/{target_id}/enabled")
    async def target_enabled(target_id: DbId, request: Request, user: dict = Depends(OPERATOR)):
        form = await request.form()
        fields = {k: str(v) for k, v in form.items() if isinstance(v, str)}
        try:
            async with _loop_lock("write"):
                await run_in_threadpool(_set_target_enabled, target_id, fields, user["username"])
        except target_rules.TargetError as exc:
            _flash(request, "error", str(exc))
        # 대상 상세에서 누르면 그 화면으로 돌아간다. 목록에서 누르면 그 거르기·정렬로 돌아간다 (정해진 값만 받는다:
        # 다른 주소로 보내지 않는다)
        if fields.get("back") == "detail":
            return _redirect(f"/targets/{target_id}")
        return _redirect(listing.targets_url(fields.get("back_query")))

    def _delete_target(target_id: int, shown: str | None, username: str) -> None:
        """대상을 지운다. 화면에 보였던 이름(shown)과 지금 이름이 다르면 TargetError (스레드에서 실행).

        SQLite 는 지운 가장 큰 번호를 다음 행에 다시 준다. 번호만 믿으면 오래된 화면의 삭제가 그사이 같은 번호를
        받은 다른 대상을 지운다.
        """
        with db.session_scope() as sess:
            target = sess.get(Target, target_id)
            if target is not None:
                target_rules.check_shown_name(target.name, shown)
                db.audit(sess, username, "target.delete", target.name)
                sess.delete(target)

    @app.post("/targets/{target_id}/delete")
    async def target_delete(target_id: DbId, request: Request, user: dict = Depends(OPERATOR)):
        form = await request.form()
        shown = form.get("name")
        try:
            async with _loop_lock("write"):
                await run_in_threadpool(
                    _delete_target, target_id, shown if isinstance(shown, str) else None, user["username"]
                )
        except target_rules.TargetError as exc:
            _flash(request, "error", str(exc))
        return _redirect(listing.targets_url(form.get("back_query")))

    def _import_targets(data: bytes, username: str) -> tuple[int, int]:
        """CSV 를 모두 검사한 뒤 한 번에 저장하고 (추가, 수정) 대수를 돌려준다.

        하나라도 틀리면 아무것도 저장하지 않는다 (스레드에서 실행).
        """
        if not data:
            raise target_rules.TargetError("CSV 파일을 선택할 것")
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = data.decode("cp949")
        rows = target_rules.parse_csv(text, policy)
        created = updated = 0
        with db.session_scope() as sess:
            for cleaned in rows:
                target = sess.scalar(select(Target).where(Target.name == cleaned["name"]))
                if target is None:
                    target = Target(enabled=True)
                    created += 1
                else:
                    updated += 1
                try:
                    _apply_target(sess, target, cleaned)
                except target_rules.TargetError as exc:
                    raise target_rules.TargetError(f"{cleaned['name']}: {exc}") from exc
                # 값을 다 채운 뒤에 넣는다. 먼저 넣으면 _apply_target 이 접속 계정을 찾을 때 이름도 없는 행이
                # DB 로 나가(autoflush) 오류(500)로 끝난다.
                sess.add(target)
            db.audit(sess, username, "target.import", f"추가 {created}, 수정 {updated}")
        return created, updated

    @app.post("/targets/import")
    async def target_import(request: Request, user: dict = Depends(OPERATOR)):
        form = await request.form()
        data = await _file_bytes(form, "csv")
        if len(data) > MAX_UPLOAD_BYTES:
            # _file_bytes 는 1MB 하고 1바이트까지만 읽는다. 잘린 CSV 를 가져오면 마지막 줄이 잘린 값으로 저장되고
            # 뒤 대상은 조용히 빠지므로 거부한다.
            _flash(request, "error", "가져오기 실패 (아무것도 저장하지 않았다): CSV 파일이 너무 크다 (1MB 제한)")
            return _redirect("/targets")
        try:
            async with _loop_lock("write"):
                created, updated = await run_in_threadpool(_import_targets, data, user["username"])
        except (target_rules.TargetError, UnicodeDecodeError) as exc:
            _flash(request, "error", f"가져오기 실패 (아무것도 저장하지 않았다): {exc}")
            return _redirect("/targets")
        _flash(request, "info", f"가져오기 완료: 추가 {created}대, 수정 {updated}대")
        return _redirect("/targets")

    # ----- 접속 계정 (관리자 전용) -----

    @app.get("/credentials")
    def credential_list(request: Request, user: dict = Depends(current_user)):
        if user["role"] != "admin":
            raise Forbidden
        with db.session_scope() as sess:
            creds = sess.scalars(select(Credential).order_by(Credential.name)).all()
            return _render(request, "credentials.html", creds=creds)

    def _credential_problem(kind: str, username: str, secret: str) -> str | None:
        """접속 계정의 계정·암호 입력 검사 (추가와 고치기가 같이 쓴다). 맞으면 None, 틀리면 안내 문구.

        길이 검사는 각 라우트가 먼저 한다 (추가는 이름과 함께 알린다). 여기서는 SSH 계정에 쓰지 못하는 글자와
        Ansible 템플릿 시작('{{', '{%')을 거른다. 스크립트 암호는 계정이 없고 파일로만 보내므로 템플릿이 되지 않는다.
        """
        if kind == "script":
            return None if secret.isprintable() else "암호에 제어 문자를 쓸 수 없다."
        if kind == "ssh" and any(
            c in _SSH_USER_FORBIDDEN or c.isspace() or not c.isprintable() for c in username
        ):
            return "SSH 계정에 $ % \" \\ ` 공백·제어 문자를 쓸 수 없다. 도메인 계정은 user@domain 형식으로 적을 것."
        if "{{" in username or "{%" in username or "{{" in secret or "{%" in secret:
            return "계정 또는 암호에 '{{', '{%' 를 쓸 수 없다."
        return None

    def _store_credential(name: str, kind: str, username: str, secret: str, by: str) -> bool:
        """암호를 암호화해 저장한다. 같은 이름이 이미 있으면 False (스레드에서 실행)."""
        try:
            with db.session_scope() as sess:
                sess.add(
                    Credential(
                        name=name, kind=kind, username=username,
                        secret_enc=crypto.encrypt(master_key, secret.encode("utf-8"), b"credential.secret")
                        if secret else None,
                    )
                )
                db.audit(sess, by, "credential.add", f"{name} ({kind})")
        except IntegrityError:
            return False
        return True

    @app.post("/credentials/new")
    async def credential_new(request: Request, user: dict = Depends(ADMIN)):
        form = await request.form()
        name = str(form.get("name") or "").strip()
        kind = str(form.get("kind") or "")
        username = str(form.get("username") or "").strip()
        secret = str(form.get("secret") or "")
        if kind == "script":
            username = ""  # 접속하는 계정이 아니라 배포 스크립트에 넘기는 암호다
        if not name or kind not in CREDENTIAL_KINDS or not (username or kind == "script"):
            _flash(request, "error", "이름, 종류, 계정은 필수다.")
            return _redirect("/credentials")
        if kind == "script" and not target_rules.valid_secret_name(name):
            _flash(request, "error", "스크립트 암호의 이름에는 ';' 와 '=' 를 쓸 수 없다.")
            return _redirect("/credentials")
        if len(name) > CREDENTIAL_NAME_MAX or len(username) > CREDENTIAL_USERNAME_MAX:
            _flash(request, "error", f"이름은 {CREDENTIAL_NAME_MAX}자, 계정은 {CREDENTIAL_USERNAME_MAX}자까지다.")
            return _redirect("/credentials")
        problem = _credential_problem(kind, username, secret)
        if problem:
            _flash(request, "error", problem)
            return _redirect("/credentials")
        if kind in _SECRET_REQUIRED and not secret:
            _flash(request, "error", _SECRET_REQUIRED[kind])
            return _redirect("/credentials")
        if not await run_in_threadpool(_store_credential, name, kind, username, secret, user["username"]):
            _flash(request, "error", "같은 이름의 접속 계정이 이미 있다.")
        return _redirect("/credentials")

    def _update_credential(
        cred_id: int, shown: str | None, username: str, secret: str, clear: bool, by: str
    ) -> tuple[str, list[str]]:
        """접속 계정의 계정·암호를 고친다. (이름, 바뀐 항목)을 돌려준다 (스레드에서 실행).

        종류와 이름은 바꾸지 않는다. 암호 칸이 비면 지금 암호를 둔다. clear 는 SSH 의 '암호 지우기'(암호 없는 sudo)다.
        WinRM 과 스크립트 암호는 암호가 늘 있어야 한다 (추가와 같다). 화면에 보였던 이름(shown)과 지금 이름이 다르면 TargetError
        (삭제와 같은 까닭). 입력이 틀려도 TargetError. 감사 기록에는 바뀐 항목 이름(username, secret)만 남긴다.
        배포 중이어도 고칠 수 있다: 대상마다 플레이북을 띄울 때 접속 계정을 읽으므로 그다음 대상부터 새 값을 쓴다.
        """
        with db.session_scope() as sess:
            cred = sess.get(Credential, cred_id)
            if cred is None:
                raise HTTPException(404)
            target_rules.check_shown_name(cred.name, shown, what="접속 계정")
            if cred.kind == "script":
                username = ""
            elif not username:
                raise target_rules.TargetError("계정은 필수다.")
            if len(username) > CREDENTIAL_USERNAME_MAX:
                raise target_rules.TargetError(f"계정은 {CREDENTIAL_USERNAME_MAX}자까지다.")
            problem = _credential_problem(cred.kind, username, secret)
            if problem:
                raise target_rules.TargetError(problem)
            if clear and secret:
                raise target_rules.TargetError("새 암호를 넣으면서 암호 지우기를 함께 고를 수 없다.")
            if cred.kind in _SECRET_REQUIRED and (clear or not (secret or cred.secret_enc)):
                raise target_rules.TargetError(_SECRET_REQUIRED[cred.kind])
            changed = []
            if username != cred.username:
                cred.username = username
                changed.append("username")
            if secret:
                cred.secret_enc = crypto.encrypt(master_key, secret.encode("utf-8"), b"credential.secret")
                changed.append("secret")
            elif clear and cred.secret_enc:
                cred.secret_enc = None
                changed.append("secret")
            if changed:
                db.audit(sess, by, "credential.update", f"{cred.name} ({cred.kind}): {', '.join(changed)}")
            return cred.name, changed

    @app.post("/credentials/{cred_id}/edit")
    async def credential_edit(cred_id: DbId, request: Request, user: dict = Depends(ADMIN)):
        form = await request.form()
        shown = form.get("name")
        username = str(form.get("username") or "").strip()
        secret = str(form.get("secret") or "")
        try:
            async with _loop_lock("write"):
                name, changed = await run_in_threadpool(
                    _update_credential, cred_id, shown if isinstance(shown, str) else None, username, secret,
                    form.get("clear_secret") == "on", user["username"],
                )
        except target_rules.TargetError as exc:
            _flash(request, "error", str(exc))
            return _redirect("/credentials")
        if changed:
            _flash(request, "info", f"{name} 접속 계정을 고쳤다.")
        else:
            _flash(request, "info", f"{name} 접속 계정에서 바뀐 것이 없다.")
        return _redirect("/credentials")

    def _delete_credential(cred_id: int, shown: str | None, username: str) -> int:
        """쓰는 대상이 없으면 지운다. 쓰는 대상 수를 돌려준다 (스레드에서 실행).

        화면에 보였던 이름(shown)과 지금 이름이 다르면 TargetError (대상 삭제와 같은 까닭).
        """
        with db.session_scope() as sess:
            cred = sess.get(Credential, cred_id)
            if cred is not None:
                target_rules.check_shown_name(cred.name, shown, what="접속 계정")
            in_use = sess.scalar(
                select(func.count()).select_from(Target).where(Target.credential_id == cred_id)
            )
            if cred is not None and cred.kind == "script":
                in_use = listing.script_use(sess, policy)[1][cred.name]
                where = target_rules.secret_default_in(cred.name, policy)
                if where and not in_use:
                    raise target_rules.TargetError(
                        f"배포 스크립트 {', '.join(where)} 의 기본값이라 삭제할 수 없다. 그 스크립트의 설정을 먼저 바꿀 것"
                    )
            if not in_use and cred is not None:
                db.audit(sess, username, "credential.delete", cred.name)
                sess.delete(cred)
            return in_use

    @app.post("/credentials/{cred_id}/delete")
    async def credential_delete(cred_id: DbId, request: Request, user: dict = Depends(ADMIN)):
        form = await request.form()
        shown = form.get("name")
        try:
            async with _loop_lock("write"):
                in_use = await run_in_threadpool(
                    _delete_credential, cred_id, shown if isinstance(shown, str) else None, user["username"]
                )
        except target_rules.TargetError as exc:
            _flash(request, "error", str(exc))
            return _redirect("/credentials")
        if in_use:
            _flash(request, "error", f"대상 {in_use}대가 사용 중이라 삭제할 수 없다.")
        return _redirect("/credentials")

    # ----- 배포 스크립트의 설정 (관리자 전용. 파일 내용을 바꾸는 경로는 없다) -----

    def _store_script_setting(name: str, fields: dict, username: str) -> list[str]:
        """검사해 저장하고 바뀐 항목을 돌려준다 (스레드에서 실행). 틀리면 TargetError, 그사이 바뀌었으면 SettingConflict."""
        script = policy.script(name)
        if script is None:
            raise HTTPException(404)
        setting = target_rules.clean_setting(script, fields, settings.run_timeout)
        names = {setting.defaults[p.name]: p.label for p in script.params if p.kind == "secret" and p.name in setting.defaults}
        with db.session_scope() as sess:
            known = set(sess.scalars(select(Credential.name).where(Credential.kind == "script", Credential.name.in_(names))))
        for secret, label in names.items():
            if secret not in known:
                raise target_rules.TargetError(f"{label}: 접속 계정에 없는 스크립트 암호다 ({target_rules._shown(secret)})")
        seen = str(fields.get("rev") or "0")
        return script_settings.save(script, setting, seen=int(seen) if seen.isdecimal() else -1, by=username)

    @app.post("/scripts/{name}/settings")
    async def script_setting_save(name: str, request: Request, user: dict = Depends(ADMIN)):
        form = await request.form()
        fields = {k: v for k, v in form.items() if isinstance(v, str)}
        try:
            async with _loop_lock("write"):
                changed = await run_in_threadpool(_store_script_setting, name, fields, user["username"])
        except (target_rules.TargetError, script_settings.SettingConflict) as exc:
            _flash(request, "error", str(exc))
        else:
            _flash(request, "info", f"{name} 의 설정을 저장했다." if changed else f"{name} 의 설정에서 바뀐 것이 없다.")
        return _redirect("/#scripts")

    # ----- 감사 기록 -----

    @app.get("/audit")
    def audit_list(request: Request, user: dict = Depends(current_user)):
        """감사 기록 (모든 역할). 관리자가 아니면 없는 계정으로 실패한 로그인의 입력 이름을 가린다 (listing.audit_entries)."""
        with db.session_scope() as sess:
            return _render(request, "audit.html", entries=listing.audit_entries(sess, user["role"]))
