from __future__ import annotations

import os
import re
import secrets
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from app import crypto, db, deployer
from app.config import Settings
from app.main import create_app
from app.models import User


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_cert(cn, key, issuer_cn=None, issuer_key=None, *, ca=False, sans=None,
              not_before=None, not_after=None):
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(issuer_cn or cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or now - timedelta(days=1))
        .not_valid_after(not_after or now + timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False
        )
    return builder.sign(issuer_key or key, hashes.SHA256())


def pem(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def key_pem(key, password: bytes | None = None) -> bytes:
    enc = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc)


class Pki:
    """루트 -> 중간 -> 와일드카드 서버 인증서."""

    def __init__(self, sans=("*.example.internal", "example.internal"), **leaf_kwargs):
        self.root_key = ec.generate_private_key(ec.SECP256R1())
        self.inter_key = ec.generate_private_key(ec.SECP256R1())
        self.leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.root = make_cert("Test Root", self.root_key, ca=True)
        self.inter = make_cert("Test Inter", self.inter_key, "Test Root", self.root_key, ca=True)
        self.leaf = make_cert(
            "*.example.internal", self.leaf_key, "Test Inter", self.inter_key,
            sans=list(sans), **leaf_kwargs,
        )


@pytest.fixture(scope="session")
def pki() -> Pki:
    return Pki()


@pytest.fixture(autouse=True)
def _reset_lifecycle():
    """허브 종료 상태(deployer 모듈 값)를 시험마다 처음으로 되돌린다.

    create_app 이 되돌리지만, DB 만 여는 시험(test_monitor 의 database)도 있다. 끝난 배포 스레드도 목록에서 지운다.
    """
    deployer.reset_lifecycle()
    yield
    deployer.reset_lifecycle()


# PostgreSQL 로 시험할 때만 쓴다 (평소에는 비워 둔다). 시험마다 그 DB 의 public 스키마를 지우고 다시 만드므로
# 시험 전용 DB 를 가리킬 것. 예 (드라이버 psycopg 별도 설치, 인증서 검증 필수):
#   CERTHUB_TEST_PG_URL='postgresql+psycopg://certhub@127.0.0.1:5432/certhub_test?sslmode=verify-full&sslrootcert=/path/ca.pem'
PG_URL = os.environ.get("CERTHUB_TEST_PG_URL", "")


def pytest_collection_modifyitems(config, items):
    if not PG_URL:
        return
    skip = pytest.mark.skip(reason="SQLite 전용 시험 (CERTHUB_TEST_PG_URL)")
    for item in items:
        if item.get_closest_marker("sqlite_only"):
            item.add_marker(skip)


def _test_db_url(tmp_path) -> str:
    if not PG_URL:
        return f"sqlite:///{(tmp_path / 'test.db').as_posix()}"
    from sqlalchemy import create_engine, text

    if db._engine is not None:
        db._engine.dispose()
    engine = create_engine(PG_URL)
    with engine.begin() as conn:
        conn.execute(text("SET lock_timeout = '15s'"))
        conn.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    engine.dispose()
    return PG_URL


@pytest.fixture()
def settings(tmp_path) -> Settings:
    return Settings(
        data_dir=tmp_path,
        db_url=_test_db_url(tmp_path),
        master_key_file=tmp_path / "master.key",
        session_key_file=tmp_path / "session.key",
        ansible_dir=tmp_path,
        runtime_dir=tmp_path / "runtime",
        executor="simulate",
        ssh_key_file="",
        winrm_transport="ntlm",
        winrm_cert_validation="validate",
        batch_size=3,
        run_timeout=30,
        verify_timeout=1.0,
        secure_cookies=False,
    )


class Session:
    """로그인과 CSRF 토큰 처리를 대신하는 시험용 클라이언트."""

    def __init__(self, client: TestClient):
        self.client = client

    def csrf(self, path: str = "/login") -> str:
        html = self.client.get(path).text
        return re.search(r'name="csrf" value="([^"]+)"', html).group(1)

    def post(self, path: str, data=None, files=None, token_from: str = "/targets"):
        data = dict(data or {})
        data["csrf"] = self.csrf(token_from)
        return self.client.post(path, data=data, files=files, follow_redirects=False)

    def login(self, username: str, password: str):
        return self.post("/login", {"username": username, "password": password}, token_from="/login")


@pytest.fixture()
def make_session(settings):
    app = create_app(settings)
    passwords: dict[str, str] = {}
    with db.session_scope() as sess:
        for role in ("admin", "operator", "viewer"):
            passwords[role] = secrets.token_urlsafe(16)
            sess.add(User(username=role, pw_hash=crypto.hash_password(passwords[role]), role=role))

    def factory(role: str | None = "admin") -> Session:
        session = Session(TestClient(app))
        if role:
            assert session.login(role, passwords[role]).headers["location"] == "/"
        return session

    factory.passwords = passwords
    return factory
