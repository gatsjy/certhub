"""master.key 확인 (app.keycheck, python -m app.cli check-key)."""
import base64
import io
import logging
import os
import secrets
import sqlite3
from datetime import timedelta

import pytest
from sqlalchemy import select

from app import cli, crypto, db, keycheck
from app.models import AuditLog, CertVersion, Credential, utcnow


def _key_text(key: bytes) -> bytes:
    return base64.b64encode(key)


def _add_rows(key_for_certs, key_for_creds, *, certs=1, creds=1, plain_creds=0):
    now = utcnow()
    with db.session_scope() as sess:
        for i in range(certs):
            sess.add(CertVersion(
                cn="*.example.internal", not_before=now - timedelta(days=1),
                not_after=now + timedelta(days=90), fp_sha256=secrets.token_hex(16),
                thumb_sha1="0" * 40, fullchain_pem="x", uploaded_by="t",
                key_enc=crypto.encrypt(key_for_certs[i % len(key_for_certs)], b"pem", keycheck.CERT_AAD),
            ))
        for i in range(creds):
            sess.add(Credential(
                name=f"c{i}", kind="winrm", username="u",
                secret_enc=crypto.encrypt(key_for_creds[i % len(key_for_creds)], b"pw", keycheck.CREDENTIAL_AAD),
            ))
        for i in range(plain_creds):
            sess.add(Credential(name=f"p{i}", kind="ssh", username="u", secret_enc=None))


def test_parse_key():
    key = secrets.token_bytes(32)
    assert crypto.parse_key(_key_text(key)) == key
    assert crypto.parse_key(_key_text(key) + b"\n") == key  # 편집기가 붙인 줄바꿈
    with pytest.raises(ValueError, match="base64"):
        crypto.parse_key(_key_text(key)[:20] + b"!" + _key_text(key)[20:])  # 그냥 풀면 '!' 를 건너뛴다
    with pytest.raises(ValueError, match="32바이트"):
        crypto.parse_key(_key_text(key[:16]))
    assert crypto.parse_key(_key_text(key) + b"\r\n") == key
    for empty in (b"", b" \n", b"\r\n\t"):
        with pytest.raises(ValueError, match="비어 있다") as info:
            crypto.parse_key(empty)
        assert "32바이트" in str(info.value)
    with pytest.raises(ValueError, match="base64"):
        crypto.parse_key("키".encode("utf-8"))
    secretish = b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo"  # 길이가 틀린 base64
    with pytest.raises(ValueError) as info:
        crypto.parse_key(secretish)
    assert secretish.decode() not in str(info.value)  # 파일 내용을 오류 문장에 넣지 않는다


def test_create_key_file(tmp_path):
    path = tmp_path / "sub" / "master.key"
    key = crypto.create_key_file(path)
    assert crypto.parse_key(path.read_bytes()) == key and len(key) == 32
    before = path.read_bytes()
    with pytest.raises(FileExistsError):
        crypto.create_key_file(path)
    assert path.read_bytes() == before  # 덮어쓰지 않는다
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
    folder = tmp_path / "folder.key"
    folder.mkdir()
    with pytest.raises(ValueError, match="folder.key"):
        crypto.load_or_create_key(folder)


def test_key_id():
    key, other = secrets.token_bytes(32), secrets.token_bytes(32)
    kid = crypto.key_id(key)
    assert kid == crypto.key_id(key) and len(kid) == 16 and int(kid, 16) >= 0
    assert kid != crypto.key_id(other)
    assert kid not in _key_text(key).decode() and _key_text(key).decode()[:8] not in kid


def test_new_install_creates_key(settings, caplog):
    caplog.set_level(logging.INFO, logger="certhub")
    db.init(settings.db_url)
    key = keycheck.load_master_key(settings.master_key_file)
    assert f"새로 만들었다 (key id {crypto.key_id(key)}" in caplog.text
    assert crypto.parse_key(settings.master_key_file.read_bytes()) == key
    if os.name == "posix":
        assert settings.master_key_file.stat().st_mode & 0o777 == 0o600
    assert keycheck.load_master_key(settings.master_key_file) == key  # 두 번째는 읽기만


def test_missing_key_with_encrypted_rows_refuses_to_start(settings):
    db.init(settings.db_url)
    _add_rows([secrets.token_bytes(32)], [], creds=0)
    with pytest.raises(keycheck.KeyProblem, match="새 키를 만들지 않고") as info:
        keycheck.load_master_key(settings.master_key_file)
    assert "인증서 개인키 1개" in str(info.value) and "accept-key --new" in str(info.value)
    assert not settings.master_key_file.exists()  # 새 키를 만들지 않았다


def test_missing_key_with_only_credential_secret_refuses_to_start(settings):
    db.init(settings.db_url)
    _add_rows([], [secrets.token_bytes(32)], certs=0)
    with pytest.raises(keycheck.KeyProblem):
        keycheck.load_master_key(settings.master_key_file)


def test_missing_key_with_only_plain_credentials_creates_key(settings):
    db.init(settings.db_url)
    _add_rows([], [], certs=0, creds=0, plain_creds=2)  # sudo 암호 없는 SSH 계정은 암호화된 값이 없다
    keycheck.load_master_key(settings.master_key_file)
    assert settings.master_key_file.exists()


def test_matching_key_starts(settings, caplog):
    caplog.set_level(logging.INFO, logger="certhub")
    db.init(settings.db_url)
    key = secrets.token_bytes(32)
    settings.master_key_file.write_bytes(_key_text(key))
    _add_rows([key], [key], certs=2, creds=1, plain_creds=1)
    assert keycheck.load_master_key(settings.master_key_file) == key
    assert f"master.key 확인: key id {crypto.key_id(key)}, cert 2/2 credential 1/1" in caplog.text
    assert keycheck.count_db(key).line() == "cert 2/2 credential 1/1"


def test_wrong_key_refuses_to_start(settings):
    db.init(settings.db_url)
    settings.master_key_file.write_bytes(_key_text(secrets.token_bytes(32)))
    _add_rows([secrets.token_bytes(32)], [secrets.token_bytes(32)])
    with pytest.raises(keycheck.KeyProblem, match="cert 0/1 credential 0/1"):
        keycheck.load_master_key(settings.master_key_file)


def test_partly_matching_key_starts_with_warning(settings, caplog):
    db.init(settings.db_url)
    key, other = secrets.token_bytes(32), secrets.token_bytes(32)
    settings.master_key_file.write_bytes(_key_text(key))
    _add_rows([key, other], [key], certs=2, creds=1)
    assert keycheck.load_master_key(settings.master_key_file) == key
    warning = next(r.getMessage() for r in caplog.records if r.levelname == "WARNING")
    assert "cert 1/2 credential 1/1" in warning and "풀리지 않는 인증서 버전: #2" in warning
    with db.session_scope() as sess:
        entry = sess.scalar(select(AuditLog).where(AuditLog.action == "key.partial"))
        assert entry.detail == "cert 1/2 credential 1/1"


def test_bad_key_file_refuses_to_start(settings):
    db.init(settings.db_url)
    settings.master_key_file.write_bytes(b"not a key")
    with pytest.raises(keycheck.KeyProblem, match="형식"):
        keycheck.load_master_key(settings.master_key_file)
    settings.master_key_file.unlink()
    settings.master_key_file.mkdir()  # 읽을 수 없는 자리
    with pytest.raises(keycheck.KeyProblem, match="읽지 못했다"):
        keycheck.load_master_key(settings.master_key_file)


@pytest.mark.sqlite_only  # SQLite 파일을 읽기 전용으로 여는 시험
def test_count_file_is_read_only(settings, tmp_path):
    db.init(settings.db_url)
    key = secrets.token_bytes(32)
    _add_rows([key, secrets.token_bytes(32)], [key], certs=3, creds=2)
    db_path = keycheck.sqlite_path(settings.db_url)
    before = db_path.read_bytes()
    assert keycheck.count_file(key, db_path).line() == "cert 2/3 credential 2/2"
    assert db_path.read_bytes() == before
    missing = tmp_path / "nothing.db"
    with pytest.raises(keycheck.KeyProblem, match="DB 파일이 없다"):
        keycheck.count_file(key, missing)
    assert not missing.exists()  # 빈 DB 를 만들지 않는다


def test_sqlite_path():
    assert str(keycheck.sqlite_path("sqlite:////data/certhub.db")).replace("\\", "/") == "/data/certhub.db"
    assert keycheck.sqlite_path("sqlite:///C:/x/certhub.db?timeout=5").name == "certhub.db"
    assert keycheck.sqlite_path("sqlite+pysqlite:////data/certhub.db").name == "certhub.db"
    assert keycheck.sqlite_path("sqlite:///:memory:") is None
    assert keycheck.sqlite_path("sqlite://") is None
    assert keycheck.sqlite_path("postgresql://h/db") is None


def test_accepted_key_starts_only_for_that_key(settings, caplog):
    db.init(settings.db_url)
    key = secrets.token_bytes(32)
    settings.master_key_file.write_bytes(_key_text(key))
    _add_rows([secrets.token_bytes(32)], [], creds=0)
    with db.session_scope() as sess:  # 다른 키를 받아들인 기록은 상관없다
        db.audit(sess, "cli", "key.accept", f"key_id={crypto.key_id(secrets.token_bytes(32))}; cert 0/1 credential 0/0")
    with pytest.raises(keycheck.KeyProblem, match="accept-key"):
        keycheck.load_master_key(settings.master_key_file)
    with db.session_scope() as sess:
        db.audit(sess, "cli", "key.accept", f"key_id={crypto.key_id(key)}; cert 0/1 credential 0/0")
    assert keycheck.load_master_key(settings.master_key_file) == key
    assert "accept-key 로 받아들인 키다" in caplog.text


def test_routes_and_checker_use_same_aad(make_session, pki):
    """화면이 암호화한 값을 확인 코드가 풀 수 있어야 한다 (AAD 를 바꾸면 모든 DB 가 시작을 거부한다)."""
    from conftest import key_pem, pem

    admin = make_session("admin")
    resp = admin.post(
        "/certs/upload",
        files={"cert": ("c.pem", pem(pki.leaf) + pem(pki.inter)), "key": ("k.pem", key_pem(pki.leaf_key))},
        token_from="/certs/upload",
    )
    assert resp.status_code == 303
    resp = admin.post(
        "/credentials/new",
        data={"name": "win", "kind": "winrm", "username": "svc", "secret": "pw-1234567890"},
        token_from="/credentials",
    )
    assert resp.status_code == 303
    assert keycheck.count_db(admin.client.app.state.master_key).line() == "cert 1/1 credential 1/1"


@pytest.fixture()
def cli_env(settings, monkeypatch):
    monkeypatch.setenv("CERTHUB_DATA_DIR", str(settings.data_dir))
    monkeypatch.setenv("CERTHUB_DB_URL", settings.db_url)
    monkeypatch.setenv("CERTHUB_MASTER_KEY_FILE", str(settings.master_key_file))
    db.init(settings.db_url)
    return settings


def _run_check(*args):
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["check-key", *args])
    return exit_info.value.code


class FakeTTY(io.TextIOWrapper):
    def isatty(self):
        return True


class Unreadable:
    """pytest 가 출력을 잡을 때의 표준 입력처럼 읽으면 OSError."""

    buffer = property(lambda self: self)

    def isatty(self):
        return False

    def read(self, *args):
        raise OSError("reading from stdin while output is captured")


def _terminal(monkeypatch):
    monkeypatch.setattr("sys.stdin", FakeTTY(io.BytesIO(b"")))


def _piped(monkeypatch, data: bytes):
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(data)))


def test_cli_check_key(cli_env, capsys, monkeypatch, tmp_path):
    key, other = secrets.token_bytes(32), secrets.token_bytes(32)
    cli_env.master_key_file.write_bytes(_key_text(key))
    _add_rows([key], [key], certs=2, creds=1)

    _terminal(monkeypatch)  # 터미널에서 옵션 없이: 허브가 쓰는 키
    assert _run_check() == 0
    out, err = capsys.readouterr()
    assert out == "cert 2/2 credential 1/1\n" and f"key id {crypto.key_id(key)}" in err

    backup = tmp_path / "master.key.backup"
    backup.write_bytes(_key_text(other))
    assert _run_check("--key-file", str(backup)) == 1
    out, err = capsys.readouterr()
    assert out.strip() == "cert 0/2 credential 0/1"
    assert f"다른 키다 (key id {crypto.key_id(key)})" in err
    assert "풀리지 않는 인증서 버전: #1, #2" in err and "풀리지 않는 접속 계정: c0" in err

    # 표준 입력으로 받기 (docker compose run --rm -T certhub python -m app.cli check-key < master.key.backup)
    _piped(monkeypatch, _key_text(key) + b"\n")
    assert _run_check("--key-file", "-") == 0
    out, err = capsys.readouterr()
    assert out.strip() == "cert 2/2 credential 1/1" and "와 같은 키다" in err
    for text in (out, err):
        assert _key_text(key).decode() not in text and _key_text(other).decode() not in text


def test_cli_check_key_reads_piped_stdin_without_option(cli_env, capsys, monkeypatch):
    key, other = secrets.token_bytes(32), secrets.token_bytes(32)
    cli_env.master_key_file.write_bytes(_key_text(key))
    _add_rows([key], [key])
    _piped(monkeypatch, _key_text(other))  # 백업이 다른 키면 1 (설정된 키를 대신 보지 않는다)
    assert _run_check() == 1
    assert capsys.readouterr().out.strip() == "cert 0/1 credential 0/1"
    _piped(monkeypatch, b"")  # 빈 백업 파일: 설정된 키로 넘어가지 않고 2
    assert _run_check() == 2
    assert "비어 있다" in capsys.readouterr().err
    _piped(monkeypatch, b"A" * 5000)
    assert _run_check() == 2
    monkeypatch.setattr("sys.stdin", Unreadable())
    assert _run_check() == 2
    assert "표준 입력을 읽지 못했다" in capsys.readouterr().err


def test_cli_check_key_is_read_only_on_old_schema(cli_env, capsys, monkeypatch, tmp_path):
    """예전 판 DB (표 3개뿐) 도 고치지 않고 읽는다. db.init 을 부르지 않는다."""
    old = tmp_path / "old.db"
    key = secrets.token_bytes(32)
    conn = sqlite3.connect(old)
    conn.executescript(
        "CREATE TABLE cert_version (id INTEGER PRIMARY KEY, key_enc BLOB NOT NULL);"
        "CREATE TABLE credential (id INTEGER PRIMARY KEY, name VARCHAR(64), secret_enc BLOB);"
        "CREATE TABLE audit_log (id INTEGER PRIMARY KEY, at DATETIME, actor VARCHAR(64), action VARCHAR(64), detail TEXT);"
    )
    conn.execute("INSERT INTO cert_version (key_enc) VALUES (?)", (crypto.encrypt(key, b"k", keycheck.CERT_AAD),))
    conn.commit()
    conn.close()
    before = old.read_bytes()
    monkeypatch.setenv("CERTHUB_DB_URL", f"sqlite:///{old.as_posix()}")
    monkeypatch.setattr(db, "init", lambda *a, **k: pytest.fail("db.init 을 불렀다"))
    keyfile = tmp_path / "k"
    keyfile.write_bytes(_key_text(key))
    assert _run_check("--key-file", str(keyfile)) == 0
    assert capsys.readouterr().out.strip() == "cert 1/1 credential 0/0"
    assert old.read_bytes() == before
    tables = {r[0] for r in sqlite3.connect(old).execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert tables == {"cert_version", "credential", "audit_log"}
    missing = tmp_path / "none.db"
    monkeypatch.setenv("CERTHUB_DB_URL", f"sqlite:///{missing.as_posix()}")
    assert _run_check("--key-file", str(keyfile)) == 2
    assert not missing.exists()
    monkeypatch.setenv("CERTHUB_DB_URL", "postgresql://certhub@127.0.0.1:1/certhub")
    assert _run_check("--key-file", str(keyfile)) == 2  # 드라이버가 없어도 db.init 으로 가지 않는다


@pytest.mark.sqlite_only  # SQLite 파일 잠금 중 읽기
def test_cli_check_key_while_db_is_written(cli_env, capsys, monkeypatch):
    key = secrets.token_bytes(32)
    cli_env.master_key_file.write_bytes(_key_text(key))
    _add_rows([key], [key])
    writer = sqlite3.connect(keycheck.sqlite_path(cli_env.db_url), isolation_level=None)
    writer.execute("BEGIN IMMEDIATE")
    try:
        _terminal(monkeypatch)
        assert _run_check() == 0  # WAL 이라 쓰는 중에도 읽는다
    finally:
        writer.execute("ROLLBACK")
        writer.close()


def _accept(*args):
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["accept-key", *args])
    return exit_info.value.code


def _accept_rows():
    with db.session_scope() as sess:
        return [a.detail for a in sess.scalars(select(AuditLog).where(AuditLog.action == "key.accept"))]


def test_cli_accept_key(cli_env, capsys, monkeypatch):
    key = secrets.token_bytes(32)
    cli_env.master_key_file.write_bytes(_key_text(key))
    _add_rows([secrets.token_bytes(32)], [secrets.token_bytes(32)])
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(b"")))  # 터미널 아님
    assert _accept() == 2 and _accept_rows() == []  # --yes 없이는 받아들이지 않는다
    _terminal(monkeypatch)
    monkeypatch.setattr("builtins.input", lambda prompt: "no")
    assert _accept() == 2 and _accept_rows() == []
    monkeypatch.setattr("builtins.input", lambda prompt: "accept")
    assert _accept() == 0
    assert _accept_rows() == [f"key_id={crypto.key_id(key)}; cert 0/1 credential 0/1"]
    assert keycheck.load_master_key(cli_env.master_key_file) == key
    capsys.readouterr()
    assert _accept("--yes") == 0  # 받아들인 뒤에도 0/N 이면 다시 기록할 뿐
    _add_rows([key], [], creds=0)  # 새로 올린 인증서는 풀린다 -> 일부만
    assert _accept("--yes") == 0 and "받아들일 필요가 없다" in capsys.readouterr().out


def test_cli_accept_key_new(cli_env, capsys, monkeypatch):
    other = secrets.token_bytes(32)
    _add_rows([other], [], creds=0)
    cli_env.master_key_file.write_bytes(b"x")
    assert _accept("--new", "--yes") == 2  # 있으면 덮어쓰지 않는다
    assert cli_env.master_key_file.read_bytes() == b"x"
    cli_env.master_key_file.unlink()
    assert _accept("--new", "--yes") == 0
    key = crypto.parse_key(cli_env.master_key_file.read_bytes())
    assert _accept_rows() == [f"key_id={crypto.key_id(key)}; cert 0/1 credential 0/0"]
    assert "master.key.backup" in capsys.readouterr().out
    if os.name == "posix":
        assert cli_env.master_key_file.stat().st_mode & 0o777 == 0o600
    assert keycheck.load_master_key(cli_env.master_key_file) == key


def test_cli_accept_key_new_does_not_overwrite_key_made_meanwhile(cli_env, capsys, monkeypatch):
    _add_rows([secrets.token_bytes(32)], [], creds=0)

    def answer(prompt):  # 확인을 기다리는 사이 허브가 키를 만들었다
        cli_env.master_key_file.write_bytes(b"made meanwhile")
        return "accept"

    monkeypatch.setattr(cli, "_is_tty", lambda stream: True)
    monkeypatch.setattr("builtins.input", answer)
    assert _accept("--new") == 2
    assert cli_env.master_key_file.read_bytes() == b"made meanwhile"
    assert "덮어쓰지 않는다" in capsys.readouterr().err and _accept_rows() == []


def test_cli_check_key_problems(cli_env, capsys, monkeypatch, tmp_path):
    _terminal(monkeypatch)
    assert _run_check() == 2  # master.key 가 아직 없다
    assert "읽지 못했다" in capsys.readouterr().err
    assert not cli_env.master_key_file.exists()  # 만들지 않는다
    bad = tmp_path / "bad.key"
    bad.write_bytes(b"xx")
    assert _run_check("--key-file", str(bad)) == 2
    assert "형식" in capsys.readouterr().err


def test_cli_check_key_on_empty_db(cli_env, capsys, monkeypatch):
    cli_env.master_key_file.write_bytes(_key_text(secrets.token_bytes(32)))
    _terminal(monkeypatch)
    assert _run_check() == 0
    out, err = capsys.readouterr()
    assert out.strip() == "cert 0/0 credential 0/0" and "잃을 것도 없다" in err


# ---------- 허브 시작 (main.create_app) ----------

def _refused(settings, capsys) -> str:
    from app import main

    with pytest.raises(SystemExit) as info:
        main.create_app(settings)
    assert info.value.code == 3  # uvicorn 의 시작 실패 코드
    err = capsys.readouterr().err
    assert "[중지] 허브를 시작하지 않는다" in err
    return err


def test_create_app_refuses_missing_key_with_encrypted_rows(settings, capsys):
    db.init(settings.db_url)
    _add_rows([secrets.token_bytes(32)], [], creds=0)
    assert "새 키를 만들지 않고" in _refused(settings, capsys)
    assert not settings.master_key_file.exists() and not settings.session_key_file.exists()


def test_create_app_refuses_wrong_key_without_touching_it(settings, capsys):
    db.init(settings.db_url)
    settings.master_key_file.write_bytes(_key_text(secrets.token_bytes(32)))
    before = settings.master_key_file.read_bytes()
    _add_rows([secrets.token_bytes(32)], [secrets.token_bytes(32)])
    assert "하나도 풀지 못한다" in _refused(settings, capsys)
    assert settings.master_key_file.read_bytes() == before


def test_create_app_refuses_empty_key_file(settings, capsys):
    settings.master_key_file.write_bytes(b"")
    assert "비어 있다" in _refused(settings, capsys)
    assert settings.master_key_file.read_bytes() == b""


def test_create_app_refuses_bad_session_key(settings, capsys):
    settings.session_key_file.write_bytes(b"not a key")
    assert "session.key 는 지우면" in _refused(settings, capsys)
    assert settings.session_key_file.read_bytes() == b"not a key"


def test_create_app_makes_missing_session_key(settings):
    from app import main

    key = secrets.token_bytes(32)
    settings.master_key_file.write_bytes(_key_text(key))
    app = main.create_app(settings)
    try:
        assert settings.session_key_file.exists() and app.state.master_key == key
        assert settings.master_key_file.read_bytes() == _key_text(key)
    finally:
        if app.state.monitor_stop is not None:
            app.state.monitor_stop.set()
