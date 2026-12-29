"""master.key 확인.

DB 의 개인키(cert_version.key_enc)와 접속 계정 암호(credential.secret_enc)는 master.key 로 암호화돼
있다. 키를 잃거나 다른 키로 허브를 띄우면 그 값들은 다시 풀 수 없다.

- 허브 시작(create_app, db.init 뒤): load_master_key.
  - 키 파일이 없는데 DB 에 암호화된 값이 있으면 새 키를 만들지 않고 멈춘다. 예전에는 조용히 새 키를
    만들어, 이전 값은 못 풀고 이후 값만 새 키로 암호화돼 두 키가 섞였다.
  - 키 파일을 읽지 못하거나 형식이 틀렸거나, 그 키로 DB 의 암호화된 값을 하나도 풀지 못하면 멈춘다
    (accept-key 로 받아들인 키는 예외).
  - 일부만 풀리면 경고(컨테이너 로그, 감사 기록 key.partial)를 남기고 띄운다. 풀리지 않는 버전·계정만
    배포에 실패하므로, 맞는 키를 찾거나 그 인증서·계정을 다시 등록하는 동안 허브를 쓸 수 있다.
  - 새 키는 키 파일이 없고 DB 에 암호화된 값도 없을 때(새로 설치)만 만든다.
- python -m app.cli check-key: count_url. 허브를 띄우지 않고 DB 를 읽기만 한다 (표를 만들거나 고치지 않는다).
- python -m app.cli accept-key: 맞는 키를 끝내 찾지 못했을 때 지금 키(또는 새 키)로 시작하게 한다.

키 내용과 풀어 낸 값은 어디에도 찍지 않는다. 키는 key id(crypto.key_id)로만 가리킨다.
"""
from __future__ import annotations

import logging
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import create_engine, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError, SQLAlchemyError
from sqlalchemy.pool import NullPool

from . import crypto, db
from .models import AuditLog, CertVersion, Credential

log = logging.getLogger("certhub.keycheck")
CERT_AAD = b"cert_version.key"
CREDENTIAL_AAD = b"credential.secret"
ACCEPT_ACTION = "key.accept"
_CERT_SQL = "SELECT id, key_enc FROM cert_version ORDER BY id"
_CREDENTIAL_SQL = "SELECT name, secret_enc FROM credential WHERE secret_enc IS NOT NULL ORDER BY name"
_ACCEPT_SQL = "SELECT at, detail FROM audit_log WHERE action = 'key.accept' ORDER BY at DESC, id DESC"
_SHOW_BAD = 20  # 풀리지 않는 버전·계정을 이만큼까지 적는다


class KeyProblem(RuntimeError):
    """허브를 띄우면 안 되는(또는 확인할 수 없는) master.key 문제. 문장을 운영자에게 그대로 보여 준다."""


@dataclass(frozen=True)
class KeyReport:
    cert_ok: int
    cert_total: int
    credential_ok: int
    credential_total: int
    key_id: str = ""
    cert_bad: tuple[int, ...] = field(default=(), compare=False)  # 풀리지 않는 cert_version.id
    credential_bad: tuple[str, ...] = field(default=(), compare=False)  # 풀리지 않는 credential.name

    @property
    def ok(self) -> int:
        return self.cert_ok + self.credential_ok

    @property
    def total(self) -> int:
        return self.cert_total + self.credential_total

    @property
    def all_ok(self) -> bool:
        return self.ok == self.total

    @property
    def state(self) -> str:
        """empty(암호화된 값 없음) | ok(모두 풀림) | none(하나도 안 풀림) | mixed(일부만)"""
        if not self.total:
            return "empty"
        if self.all_ok:
            return "ok"
        return "none" if not self.ok else "mixed"

    def line(self) -> str:
        return (
            f"cert {self.cert_ok}/{self.cert_total} "
            f"credential {self.credential_ok}/{self.credential_total}"
        )

    def bad_lines(self) -> list[str]:
        """풀리지 않는 값 목록 (운영자용, 종류마다 최대 _SHOW_BAD 개)."""
        found = []
        for label, items in (
            ("풀리지 않는 인증서 버전", [f"#{i}" for i in self.cert_bad]),
            ("풀리지 않는 접속 계정", list(self.credential_bad)),
        ):
            if items:
                more = f" 외 {len(items) - _SHOW_BAD}개" if len(items) > _SHOW_BAD else ""
                found.append(f"{label}: {', '.join(items[:_SHOW_BAD])}{more}")
        return found


@dataclass
class DbRows:
    """키 확인에 쓰는 DB 값. 이 열들은 예전 판의 DB 에도 모두 있다."""

    certs: list[tuple[int, bytes]]
    credentials: list[tuple[str, bytes]]
    accepts: list[tuple[str, str]]  # (때, 내용) - accept-key 기록, 새것부터


def parse_key(raw: bytes, source: str) -> bytes:
    """키 파일 내용을 32바이트 키로 바꾼다. 형식이 틀리면 KeyProblem."""
    try:
        return crypto.parse_key(raw)
    except ValueError as exc:
        raise KeyProblem(f"{source}: {exc}") from None


def read_key_file(path: Path) -> bytes:
    path = Path(path)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise KeyProblem(
            f"키 파일을 읽지 못했다 ({path}): {exc.strerror or exc}. "
            "있는지, 허브 실행 계정(UID 10001)이 읽을 수 있는지(소유자 10001, 권한 600) 확인할 것."
        ) from None
    return parse_key(raw, str(path))


def _decrypts(key: bytes, blob, aad: bytes) -> bool:
    try:
        crypto.decrypt(key, bytes(blob), aad)
    except Exception:  # 다른 키(InvalidTag), 잘리거나 형식이 틀린 값(ValueError, TypeError)
        return False
    return True


def report_for(key: bytes, rows: DbRows) -> KeyReport:
    cert_bad = tuple(i for i, blob in rows.certs if not _decrypts(key, blob, CERT_AAD))
    credential_bad = tuple(n for n, blob in rows.credentials if not _decrypts(key, blob, CREDENTIAL_AAD))
    return KeyReport(
        len(rows.certs) - len(cert_bad), len(rows.certs),
        len(rows.credentials) - len(credential_bad), len(rows.credentials),
        key_id=crypto.key_id(key), cert_bad=cert_bad, credential_bad=credential_bad,
    )


def accepted_in(rows: DbRows, kid: str) -> str | None:
    """그 key id 를 accept-key 로 받아들인 때 (가장 최근). 없으면 None."""
    for at, detail in rows.accepts:
        if (detail or "").startswith(f"key_id={kid};"):
            return str(at)
    return None


def _rows_from_session(sess) -> DbRows:
    certs = sess.execute(select(CertVersion.id, CertVersion.key_enc).order_by(CertVersion.id))
    credentials = sess.execute(
        select(Credential.name, Credential.secret_enc)
        .where(Credential.secret_enc.is_not(None)).order_by(Credential.name)
    )
    accepts = sess.execute(
        select(AuditLog.at, AuditLog.detail).where(AuditLog.action == ACCEPT_ACTION)
        .order_by(AuditLog.at.desc(), AuditLog.id.desc())
    )
    return DbRows(
        certs=[(i, blob) for i, blob in certs],
        credentials=[(name, blob) for name, blob in credentials],
        accepts=[(str(at), detail) for at, detail in accepts],
    )


def count_db(key: bytes) -> KeyReport:
    """db.init 한 DB 에서 센다."""
    with db.session_scope() as sess:
        return report_for(key, _rows_from_session(sess))


def sqlite_path(db_url: str) -> Path | None:
    """db_url 이 SQLite 파일이면 그 경로, 아니면(메모리 DB, 다른 DB) None."""
    try:
        url = make_url(db_url)
    except ArgumentError:
        return None
    if url.get_backend_name() != "sqlite" or not url.database or url.database == ":memory:":
        return None
    return Path(url.database)


def read_file_rows(db_path: Path) -> DbRows:
    """SQLite 파일을 읽기 전용으로 연다. 없는 파일을 만들거나 표를 만들거나 고치지 않는다."""
    db_path = Path(db_path)
    if not db_path.is_file():
        raise KeyProblem(f"DB 파일이 없다: {db_path}")
    try:
        conn = sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)
        try:
            certs = [(row[0], row[1]) for row in conn.execute(_CERT_SQL)]
            credentials = [(row[0], row[1]) for row in conn.execute(_CREDENTIAL_SQL)]
            try:
                accepts = [(str(row[0]), row[1]) for row in conn.execute(_ACCEPT_SQL)]
            except sqlite3.OperationalError:  # 감사 기록 표가 없는 DB
                accepts = []
        finally:
            conn.close()
    except sqlite3.Error as exc:
        raise KeyProblem(f"DB 를 읽지 못했다 ({db_path}): {exc}") from None
    return DbRows(certs, credentials, accepts)


def count_file(key: bytes, db_path: Path) -> KeyReport:
    return report_for(key, read_file_rows(db_path))


def read_rows(db_url: str) -> DbRows:
    """check-key 용. db.init(표 만들기, 열 더하기)을 부르지 않고 읽기만 한다."""
    path = sqlite_path(db_url)
    if path is not None:
        return read_file_rows(path)
    try:
        url = make_url(db_url)
    except ArgumentError as exc:
        raise KeyProblem(f"DB 주소가 잘못됐다: {exc}") from None
    if url.get_backend_name() == "sqlite":
        raise KeyProblem("메모리 DB 는 확인할 수 없다 (CERTHUB_DB_URL)")
    connect_args = {}
    if url.get_backend_name() == "postgresql":
        connect_args["options"] = "-c default_transaction_read_only=on"
    try:
        engine = create_engine(url, poolclass=NullPool, connect_args=connect_args)
    except (ArgumentError, ImportError) as exc:
        raise KeyProblem(f"DB 에 연결하지 못했다: {type(exc).__name__}: {exc}") from None
    try:
        with engine.connect() as conn:
            try:
                certs = [(row[0], row[1]) for row in conn.execute(text(_CERT_SQL))]
                credentials = [(row[0], row[1]) for row in conn.execute(text(_CREDENTIAL_SQL))]
                accepts = [(str(row[0]), row[1]) for row in conn.execute(text(_ACCEPT_SQL))]
            finally:
                conn.rollback()
    except SQLAlchemyError as exc:
        raise KeyProblem(f"DB 를 읽지 못했다: {type(exc).__name__}: {exc}") from None
    finally:
        engine.dispose()
    return DbRows(certs, credentials, accepts)


def count_url(key: bytes, db_url: str) -> KeyReport:
    return report_for(key, read_rows(db_url))


def encrypted_counts(sess) -> tuple[int, int]:
    """(암호화된 인증서 개인키 수, 암호화된 접속 계정 암호 수)"""
    certs = sess.scalar(select(func.count()).select_from(CertVersion)) or 0
    secrets_count = sess.scalar(
        select(func.count()).select_from(Credential).where(Credential.secret_enc.is_not(None))
    ) or 0
    return certs, secrets_count


def load_master_key(path: Path) -> bytes:
    """허브가 시작할 때 부른다 (db.init 뒤). 띄우면 안 되는 문제는 KeyProblem 으로 알린다."""
    path = Path(path)
    if not path.exists() and not path.is_symlink():
        with db.session_scope() as sess:
            certs, secrets_count = encrypted_counts(sess)
        if certs or secrets_count:
            raise KeyProblem(
                f"master.key 가 없다 ({path}). DB 에는 이 키로 암호화한 인증서 개인키 {certs}개, "
                f"접속 계정 암호 {secrets_count}개가 있으므로 새 키를 만들지 않고 멈춘다. 백업한 master.key 를 "
                "제자리에 놓은 뒤 다시 띄울 것 (README '백업과 복구' - '키만 되돌리기'). "
                "키와 백업을 모두 잃었으면 같은 절의 accept-key --new."
            )
        try:
            key = crypto.create_key_file(path)
        except FileExistsError:  # 그 사이 누가 만들었다. 아래에서 읽어 확인한다
            pass
        else:
            log.warning(
                "master.key 가 없어 새로 만들었다 (key id %s, DB 에 암호화된 값 없음). "
                "README '백업과 복구'대로 master.key.backup 을 받아 둘 것.", crypto.key_id(key),
            )
            return key
    try:
        key = read_key_file(path)
    except KeyProblem as exc:
        raise KeyProblem(
            f"{exc} 백업한 master.key 를 놓고 다시 띄울 것 (README '백업과 복구' - '키만 되돌리기')."
        ) from None
    with db.session_scope() as sess:
        rows = _rows_from_session(sess)
    report = report_for(key, rows)
    if report.state == "none":
        accepted = accepted_in(rows, report.key_id)
        if accepted is None:
            raise KeyProblem(
                f"master.key (key id {report.key_id}) 로 DB 의 암호화된 값을 하나도 풀지 못한다 "
                f"({report.line()}). 다른 서버나 다른 시점의 키일 수 있다. 맞는 키로 바꾼 뒤 다시 띄울 것 "
                "(README '백업과 복구' - '키 확인'). 맞는 키를 끝내 찾지 못했으면 같은 절의 accept-key."
            )
        log.warning(
            "master.key (key id %s) 는 %s 에 accept-key 로 받아들인 키다. 풀리지 않는 값: %s",
            report.key_id, accepted, report.line(),
        )
    elif report.state == "mixed":
        log.warning(
            "master.key (key id %s) 로 풀지 못하는 값이 있다 (%s). %s. 그 인증서 버전·접속 계정은 배포에 "
            "실패한다. README '백업과 복구'의 '결과 읽기'를 볼 것.",
            report.key_id, report.line(), "; ".join(report.bad_lines()),
        )
        with db.session_scope() as sess:
            db.audit(sess, "system", "key.partial", report.line())
    else:
        log.info("master.key 확인: key id %s, %s", report.key_id, report.line())
    return key
