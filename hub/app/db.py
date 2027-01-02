"""DB 연결과 세션."""
from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from .models import AuditLog, Base

_engine = None
_Session: sessionmaker[Session] | None = None

# create_all 은 이미 있는 테이블에 열을 붙이지 않는다.
# 테이블을 만든 뒤에 모델에 추가한 열은 여기에 적는다: (테이블, 열, SQL 형식).
# 기존 행이 있으므로 NULL 허용이거나, NOT NULL 이면 상수 DEFAULT 가 있어야 한다.
# 형식 이름은 SQLite 와 PostgreSQL 이 모두 받는 것을 쓴다 (DATETIME 대신 TIMESTAMP).
_ADDED_COLUMNS = (
    ("deployment", "retry_of", "INTEGER"),
    ("deployment", "retry_excluded", "TEXT"),
    ("alert", "mail_sent_at", "TIMESTAMP"),
    ("alert", "mail_error", "TEXT"),
    ("alert", "webhook_sent_at", "TIMESTAMP"),
    ("alert", "webhook_error", "TEXT"),
    ("user", "session_gen", "INTEGER NOT NULL DEFAULT 0"),
    ("user", "disabled_at", "TIMESTAMP"),
    ("deployment", "stage_approval", "BOOLEAN NOT NULL DEFAULT FALSE"),
    ("deployment", "held_at", "TIMESTAMP"),
    ("deployment", "scope", "VARCHAR(16)"),
    ("deployment_script", "settings_json", "TEXT"),
)


def _add_missing_columns(engine) -> None:
    for table, column, sql_type in _ADDED_COLUMNS:
        if column in {c["name"] for c in inspect(engine).get_columns(table)}:
            continue
        try:
            with engine.begin() as conn:
                conn.execute(text(f'ALTER TABLE "{table}" ADD COLUMN "{column}" {sql_type}'))
        except SQLAlchemyError:
            # 다른 프로세스가 동시에 먼저 추가했으면 괜찮다. 그 밖의 실패는 그대로 알린다.
            if column not in {c["name"] for c in inspect(engine).get_columns(table)}:
                raise


def url_problem(db_url: str) -> str | None:
    """CERTHUB_DB_URL 이 받을 수 없는 값이면 까닭. 허브 시작(main.create_app)과 관리 명령(cli)이 연결하기 전에 본다.

    Docker 이미지는 SQLite 만 쓴다 (PostgreSQL 드라이버가 없다). 프로그램은 PostgreSQL 16 에서도 시험했다
    (tests/conftest.py 의 CERTHUB_TEST_PG_URL). PostgreSQL 은 서버 인증서를 확인하는 접속만 받는다.
    libpq 기본값(sslmode=prefer)은 인증서를 확인하지 않고, 서버가 TLS 를 안 하면 평문으로 붙는다. 그러면
    같은 망의 누군가가 DB 서버 행세를 하며 관리자 계정 행을 꾸며 주거나, 관리 명령이 보내는 DB 암호와 새
    암호 해시를 읽을 수 있다.
    """
    try:
        url = make_url(db_url)
    except ArgumentError:
        return None  # 형식이 틀리면 연결할 때 알린다
    if url.get_backend_name() != "postgresql":
        return None
    mode = url.query.get("sslmode")
    modes = mode if isinstance(mode, tuple) else (mode,)
    if not all(m in ("verify-full", "verify-ca") for m in modes):
        return (
            "CERTHUB_DB_URL 의 PostgreSQL 접속은 서버 인증서를 확인해야 한다 "
            "(?sslmode=verify-full&sslrootcert=<CA 파일>). Docker 이미지는 SQLite 만 쓴다"
        )
    return None


def init(db_url: str) -> None:
    global _engine, _Session
    if _engine is not None:
        _engine.dispose()
    kwargs = {}
    if db_url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}
    _engine = create_engine(db_url, **kwargs)
    if db_url.startswith("sqlite"):

        @event.listens_for(_engine, "connect")
        def _pragmas(dbapi_conn, _record):  # pragma: no cover - 드라이버 콜백
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()

    Base.metadata.create_all(_engine)
    _add_missing_columns(_engine)
    _Session = sessionmaker(_engine, expire_on_commit=False)


@contextmanager
def session_scope() -> Iterator[Session]:
    if _Session is None:
        raise RuntimeError("db.init() 이 먼저 호출돼야 한다")
    sess = _Session()
    try:
        yield sess
        sess.commit()
    except Exception:
        sess.rollback()
        raise
    finally:
        sess.close()


def audit(sess: Session, username: str, action: str, detail: str = "") -> None:
    sess.add(AuditLog(username=username, action=action, detail=detail))
