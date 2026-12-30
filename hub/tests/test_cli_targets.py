"""python -m app.cli check-targets: 지금 허용 규칙에 맞지 않는 대상 목록 (DB 는 읽기만 한다)."""
import json
import sqlite3

import pytest
from sqlalchemy import select

from app import cli, db, keycheck
from app.models import AuditLog, Target

EXTRA_CMD = "/usr/local/apache2/bin/apachectl configtest"
SOURCE_BUILD = {"cert_path": "/usr/local/apache2/conf/ssl/a.pem", "key_path": "/usr/local/apache2/conf/ssl/a.key",
                "cert_service": "httpd24-httpd", "cert_test_cmd": EXTRA_CMD}
EXTRA_ENV = {"CERTHUB_EXTRA_TEST_CMDS": f"apache:{EXTRA_CMD}", "CERTHUB_EXTRA_SERVICES": "apache:httpd24-httpd",
             "CERTHUB_EXTRA_CERT_DIRS": "/usr/local/apache2/conf"}


@pytest.fixture()
def cli_env(settings, monkeypatch):
    monkeypatch.setenv("CERTHUB_DATA_DIR", str(settings.data_dir))
    monkeypatch.setenv("CERTHUB_DB_URL", settings.db_url)
    monkeypatch.setenv("CERTHUB_MASTER_KEY_FILE", str(settings.master_key_file))
    for var in EXTRA_ENV:
        monkeypatch.delenv(var, raising=False)
    db.init(settings.db_url)
    return settings


def _add(name: str, kind: str = "nginx", enabled: bool = True, stage: int = 1, raw: str | None = None, **params):
    if kind == "iis":
        values = {"iis_site": "Default Web Site", "pfx_legacy": False, **params}
    else:
        values = {"cert_path": f"/etc/nginx/ssl/{name}.pem", "key_path": f"/etc/nginx/ssl/{name}.key",
                  "cert_service": "nginx", "cert_test_cmd": "nginx -t", **params}
    with db.session_scope() as sess:
        sess.add(Target(name=name, host=name, port=443, type=kind, stage=stage, enabled=enabled,
                        params_json=raw if raw is not None else json.dumps(values)))


def _run(*args) -> int:
    with pytest.raises(SystemExit) as info:
        cli.main(["check-targets", *args])
    return info.value.code


def test_lists_every_violating_target(cli_env, capsys):
    _add("ok.example.internal", stage=0)
    _add("win.example.internal", kind="iis")
    _add("legacy.example.internal", cert_test_cmd="sh -c id", cert_service="poweroff.target")
    _add("old.example.internal", enabled=False, cert_path="/etc/pki/tls/certs/old.crt")
    _add("confd.example.internal", stage=2, cert_path="/etc/nginx/conf.d/z.pem", key_path="/etc/nginx/ssl/z.conf")
    assert _run() == 1
    out, err = capsys.readouterr()
    assert err == ""
    assert out.splitlines() == [
        "legacy.example.internal (nginx, 배포 포함 - 이 대상이 있으면 배포와 다시 배포가 거부된다)",
        "  - 서비스 이름: 허용 목록에 없는 서비스다 (poweroff.target). nginx 유형은 nginx (이름@인스턴스, "
        "이름.service 도 된다). 다른 서비스는 허브 서버 관리자가 CERTHUB_EXTRA_SERVICES 로 더한다",
        "  - 설정 검사 명령: 허용 목록에 없는 명령이다 (sh -c id). 목록에서 고를 것. 다른 명령은 허브 서버 관리자가 "
        "CERTHUB_EXTRA_TEST_CMDS 로 더한다",
        "old.example.internal (nginx, 배포 제외)",
        "  - 인증서 경로: 허용된 폴더 밖이다 (/etc/pki/tls/certs/old.crt). 대상 서버 화면의 안내에 있는 폴더 안이어야 "
        "한다. 다른 폴더는 허브 서버 관리자가 CERTHUB_EXTRA_CERT_DIRS 로 더한다",
        "confd.example.internal (nginx, 배포 포함 - 이 대상이 있으면 배포와 다시 배포가 거부된다)",
        "  - 인증서 경로: 웹서버가 설정으로 읽어 들이는 폴더(이름이 .d 로 끝나는 폴더, sites-enabled 따위)에는 쓸 수 "
        "없다 (/etc/nginx/conf.d/z.pem)",
        "  - 개인키 경로: 파일 이름 끝이 .key, .pem 가운데 하나여야 한다 (/etc/nginx/ssl/z.conf)",
        "규칙 위반 3대 / 대상 5대 (배포 포함 2대). 대상 서버 화면에서 고치거나 배포 제외로 바꾸거나 삭제할 것. "
        "명령·서비스·폴더를 더하려면 .env 의 CERTHUB_EXTRA_TEST_CMDS, CERTHUB_EXTRA_SERVICES, "
        "CERTHUB_EXTRA_CERT_DIRS 를 고친 뒤 docker compose up -d",
    ]


def test_only_disabled_violations_still_exit_one(cli_env, capsys):
    _add("old.example.internal", enabled=False, cert_service="reboot.target")
    assert _run() == 1
    assert capsys.readouterr().out.splitlines()[-1].startswith("규칙 위반 1대 / 대상 1대 (배포 포함 0대).")


def test_no_violations(cli_env, capsys):
    assert _run() == 0
    assert capsys.readouterr().out == "규칙 위반 없음 (대상 0대)\n"
    _add("ok.example.internal")
    _add("win.example.internal", kind="iis")
    assert _run() == 0
    assert capsys.readouterr().out == "규칙 위반 없음 (대상 2대)\n"


def test_follows_env_extras(cli_env, capsys, monkeypatch):
    """새 이미지로 업그레이드하기 전에 .env 에 더할 항목을 확인한다."""
    _add("src.example.internal", kind="apache", **SOURCE_BUILD)
    assert _run() == 1
    assert capsys.readouterr().out.startswith("src.example.internal (apache, 배포 포함")
    for var, value in EXTRA_ENV.items():
        monkeypatch.setenv(var, value)
    assert _run() == 0
    assert capsys.readouterr().out == "규칙 위반 없음 (대상 1대)\n"


def test_bad_env_entry_exits_two(cli_env, capsys, monkeypatch):
    _add("ok.example.internal")
    monkeypatch.setenv("CERTHUB_EXTRA_SERVICES", "nginx:reboot.target")
    assert _run() == 2
    out, err = capsys.readouterr()
    assert out == "" and err.startswith("CERTHUB_EXTRA_SERVICES: ") and ".env 의 그 항목을 고칠 것" in err


def test_broken_rows_are_reported_not_crashing(cli_env, capsys):
    _add("json.example.internal", raw="{not json")
    _add("type.example.internal", kind="tomcat", raw="{}")
    _add("odd.example.internal", cert_service="nginx\n\x1b[2Jid", cert_path=5)
    assert _run() == 1
    lines = capsys.readouterr().out.splitlines()
    assert "  - 대상 설정: 형식이 잘못됐다" in lines
    assert "  - 유형: nginx, apache, iis, script 중 하나여야 한다" in lines
    assert "  - 인증서 경로: 형식이 잘못됐다" in lines
    # 줄바꿈·제어 문자는 글자로 찍는다 (한 사유는 한 줄, 터미널을 조작하지 않는다)
    assert "  - 서비스 이름: 허용 목록에 없는 서비스다 (nginx\\n\\x1b[2Jid). nginx 유형은 nginx (이름@인스턴스, " \
           "이름.service 도 된다). 다른 서비스는 허브 서버 관리자가 CERTHUB_EXTRA_SERVICES 로 더한다" in lines
    assert not any("\x1b" in line for line in lines)


def test_read_only_and_never_migrates(cli_env, capsys, monkeypatch, tmp_path):
    """예전 판 DB (대상 표만 있음) 도 고치지 않고 읽는다. db.init 을 부르지 않고, 감사 기록도 남기지 않는다."""
    old = tmp_path / "old.db"
    conn = sqlite3.connect(old)
    conn.executescript(
        "CREATE TABLE target (id INTEGER PRIMARY KEY, name VARCHAR(253), host VARCHAR(253), port INTEGER,"
        " type VARCHAR(16), stage INTEGER, enabled BOOLEAN, credential_id INTEGER, params_json TEXT);"
    )
    conn.execute("INSERT INTO target (name, host, port, type, stage, enabled, params_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
                 ("old.example.internal", "10.0.0.1", 443, "nginx", 1, 1,
                  json.dumps({"cert_path": "/etc/ssl/certs/site.pem", "key_path": "/etc/ssl/private/site.key",
                              "cert_service": "nginx", "cert_test_cmd": "nginx -t"})))
    conn.commit()
    conn.close()
    before = old.read_bytes()
    monkeypatch.setenv("CERTHUB_DB_URL", f"sqlite:///{old.as_posix()}")
    monkeypatch.setattr(db, "init", lambda *a, **k: pytest.fail("db.init 을 불렀다"))
    files = sorted(p.name for p in tmp_path.iterdir())
    assert _run() == 1
    assert capsys.readouterr().out.startswith("old.example.internal (nginx, 배포 포함")
    assert old.read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == files  # 키·세션 파일, 폴더를 만들지 않는다
    tables = {r[0] for r in sqlite3.connect(old).execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert tables == {"target"}


def test_no_audit_row(cli_env, capsys):
    _add("legacy.example.internal", cert_test_cmd="sh -c id")
    assert _run() == 1
    with db.session_scope() as sess:
        assert sess.scalar(select(AuditLog)) is None


@pytest.mark.sqlite_only  # SQLite 파일 잠금 중 읽기
def test_works_while_db_is_written(cli_env, capsys):
    _add("ok.example.internal")
    writer = sqlite3.connect(cli_env.db_url.removeprefix("sqlite:///"), isolation_level=None)
    writer.execute("BEGIN IMMEDIATE")
    try:
        assert _run() == 0  # WAL 이라 쓰는 중에도 읽는다
    finally:
        writer.execute("ROLLBACK")
        writer.close()


def test_db_problems_exit_two(cli_env, capsys, monkeypatch, tmp_path):
    missing = tmp_path / "none" / "none.db"
    monkeypatch.setenv("CERTHUB_DB_URL", f"sqlite:///{missing.as_posix()}")
    assert _run() == 2
    assert capsys.readouterr().err.startswith("DB 파일이 없다: ")
    assert not missing.exists() and not missing.parent.exists()
    empty = tmp_path / "empty.db"
    sqlite3.connect(empty).close()
    monkeypatch.setenv("CERTHUB_DB_URL", f"sqlite:///{empty.as_posix()}")
    assert _run() == 2
    assert "DB 를 읽지 못했다" in capsys.readouterr().err  # 대상 표가 없다
    for url, message in (("sqlite://", "메모리 DB 는 확인할 수 없다"), ("nosuchdb://x/y", "DB 에 연결하지 못했다"),
                         ("::not a url::", "DB 주소가 잘못됐다")):
        monkeypatch.setenv("CERTHUB_DB_URL", url)
        assert _run() == 2, url
        assert message in capsys.readouterr().err, url


def test_usage_error_exits_two(cli_env, capsys):
    with pytest.raises(SystemExit) as info:
        cli.main(["check-targets", "--nope"])
    assert info.value.code == 2


def test_identity_changed_in_db_is_listed(cli_env, capsys):
    """이름·주소·포트·단계도 본다 (인벤토리에 들어가 허브 서버의 Ansible 이 템플릿으로 실행한다)."""
    _add("ok.example.internal")
    _add("evil.example.internal")
    _add("win.example.internal", kind="iis", iis_site="{{ lookup('pipe', 'id') }}")
    with db.session_scope() as sess:
        evil = sess.scalar(select(Target).where(Target.name == "evil.example.internal"))
        evil.host, evil.port = "{{ lookup('pipe', 'id') }}", 0
    assert _run() == 1
    assert capsys.readouterr().out.splitlines()[:5] == [
        "evil.example.internal (nginx, 배포 포함 - 이 대상이 있으면 배포와 다시 배포가 거부된다)",
        "  - 주소: 호스트 이름 또는 IP 형식이어야 한다",
        "  - 포트: 1~65535 범위여야 한다",
        "win.example.internal (iis, 배포 포함 - 이 대상이 있으면 배포와 다시 배포가 거부된다)",
        "  - IIS 사이트: 사용할 수 없는 문자가 있다",
    ]


@pytest.mark.parametrize("command", [["check-targets"], ["check-key", "--key-file", "-"], ["list-users"]])
def test_number_setting_typo_exits_two(cli_env, capsys, monkeypatch, command):
    """업그레이드 스크립트는 1(규칙 위반·풀리지 않는 값)과 2(.env·DB 문제)를 가른다. 전에는 오류 추적과 1 이었다."""
    monkeypatch.setenv("CERTHUB_SHUTDOWN_TIMEOUT", "45s")
    with pytest.raises(SystemExit) as info:
        cli.main(command)
    assert info.value.code == 2
    out, err = capsys.readouterr()
    assert out == "" and err == "CERTHUB_SHUTDOWN_TIMEOUT 는 정수여야 한다 (지금 '45s'). .env 의 그 항목을 고칠 것\n"


@pytest.mark.parametrize("command", [
    ["check-targets"], ["check-key", "--key-file", "-"], ["list-users"], ["create-user", "x"], ["set-password", "x"],
    ["set-role", "x", "admin"], ["disable-user", "x"], ["enable-user", "x"], ["logout-user", "x"],
    ["logout-user", "--all"], ["accept-key", "--yes"],
])
def test_postgresql_without_certificate_check_is_refused_before_connecting(cli_env, capsys, monkeypatch, command):
    """허브 시작처럼 관리 명령도 sslmode=verify-full·verify-ca 가 없는 PostgreSQL 주소로는 연결하지 않는다. libpq 기본값
    (prefer)은 서버 인증서를 확인하지 않고, 서버가 허락하면 평문으로 DB 암호와 새 암호 해시를 보낸다."""
    monkeypatch.setenv("CERTHUB_DB_URL", "postgresql+psycopg://certhub:pw@db.invalid/certhub")

    def never(*args, **kwargs):
        raise AssertionError("연결하지 않아야 한다")

    for module in (cli, db, keycheck):
        monkeypatch.setattr(module, "create_engine", never)
    with pytest.raises(SystemExit) as info:
        cli.main(command)
    assert info.value.code == 2
    err = capsys.readouterr().err
    assert "sslmode=verify-full" in err and "pw@" not in err
