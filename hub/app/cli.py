"""관리 명령. 허브가 떠 있는 채로 실행한다. 사용자 변경은 다음 요청부터 적용된다 (재시작 불필요).

사용자 만들기:   python -m app.cli create-user <계정> [--role admin|operator|viewer]
암호 바꾸기:     python -m app.cli set-password <계정>          (그 사용자의 로그인을 모두 끊는다)
역할 바꾸기:     python -m app.cli set-role <계정> <역할>        (그 사용자의 로그인을 모두 끊는다)
사용 중지·재개:  python -m app.cli disable-user <계정> / enable-user <계정>
로그인 끊기:     python -m app.cli logout-user <계정> | logout-user --all
사용자 목록:     python -m app.cli list-users
키 확인:         python -m app.cli check-key [--key-file <파일> | --key-file -]
                 터미널에서 옵션 없이: 허브가 쓰는 master.key. 표준 입력을 돌려 넣으면(< 파일) 그 키.
                 스크립트·cron 에서는 --key-file /data/master.key 를 쓴다 (터미널이 아니면 표준 입력을 읽는다).
키 받아들이기:   python -m app.cli accept-key [--new] [--yes]   (허브를 멈춘 뒤. README '백업과 복구')
대상 규칙 확인:  python -m app.cli check-targets   (지금 허용 규칙에 맞지 않는 대상 목록. DB 는 읽기만 한다)
"""
from __future__ import annotations

import argparse
import getpass
import json
import re
import sqlite3
import sys
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

from sqlalchemy import create_engine, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError, SQLAlchemyError
from sqlalchemy.pool import NullPool

from . import auth, crypto, db, keycheck, script_settings
from . import targets as target_rules
from .config import Settings, load_settings
from .models import ROLES, User, utcnow
from .timefmt import fmt

_MIN_PASSWORD = 12


_USERNAME_RE = re.compile(r"[^\s\x00-\x1f\x7f-\x9f]{1,64}")


def _ask_password() -> str:
    first = getpass.getpass("암호: ")
    if len(first) < _MIN_PASSWORD:
        sys.exit(f"암호는 {_MIN_PASSWORD}자 이상이어야 한다.")
    if first != getpass.getpass("암호 확인: "):
        sys.exit("암호가 서로 다르다.")
    return first


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create-user", help="사용자 만들기")
    create.add_argument("username")
    create.add_argument("--role", choices=ROLES, default="admin")
    sub.add_parser("set-password", help="암호 바꾸기 (그 사용자의 로그인을 모두 끊는다)").add_argument("username")
    role = sub.add_parser("set-role", help="역할 바꾸기 (그 사용자의 로그인을 모두 끊는다)")
    role.add_argument("username")
    role.add_argument("role", choices=ROLES)
    sub.add_parser(
        "disable-user", help="사용 중지 (로그인을 모두 끊고 다시 로그인할 수 없게 한다)"
    ).add_argument("username")
    sub.add_parser("enable-user", help="사용 재개").add_argument("username")
    logout = sub.add_parser("logout-user", help="로그인 끊기 (다른 브라우저, 새어 나간 쿠키 포함)")
    who = logout.add_mutually_exclusive_group(required=True)
    who.add_argument("username", nargs="?")
    who.add_argument("--all", action="store_true", help="모든 사용자")
    sub.add_parser("list-users", help="사용자 목록")
    check = sub.add_parser(
        "check-key",
        help="master.key 로 DB 의 개인키·접속 암호를 모두 풀 수 있는지 확인 (DB 는 읽기만 한다)",
    )
    check.add_argument(
        "--key-file",
        help="확인할 키 파일. - 이면 표준 입력. 없으면 터미널에서는 허브가 쓰는 master.key, "
        "표준 입력을 돌려 넣었으면(< 파일) 그 내용",
    )
    accept = sub.add_parser(
        "accept-key",
        help="맞는 master.key 를 끝내 찾지 못했을 때 지금 키(--new 면 새 키)로 허브가 시작하게 한다 (허브를 멈춘 뒤)",
    )
    accept.add_argument("--new", action="store_true", help="master.key 가 없을 때 새 키를 만든다")
    accept.add_argument("--yes", action="store_true", help="확인 질문 없이 (터미널이 아닐 때 필요)")
    sub.add_parser(
        "check-targets",
        help="지금 허용 규칙(.env 의 CERTHUB_EXTRA_* 포함)에 맞지 않는 대상을 모두 적는다 (DB 는 읽기만 한다)",
    )
    return parser


def _settings_or_exit() -> Settings:
    """.env 설정. 숫자 항목이 틀렸거나 PostgreSQL 접속이 서버 인증서를 확인하지 않으면 까닭을 적고 종료 코드 2.

    DB 에 연결하기 전에 본다 (sslmode 가 없으면 libpq 는 인증서를 확인하지 않고, 서버가 허락하면 평문으로 DB 암호와
    새 암호 해시를 보낸다). check-key·check-targets 의 종료 코드 2(확인하지 못함)와 같다.
    """
    try:
        settings = load_settings()
    except ValueError as exc:
        print(f"{exc}. .env 의 그 항목을 고칠 것", file=sys.stderr)
        sys.exit(2)
    problem = db.url_problem(settings.db_url)
    if problem:
        print(problem, file=sys.stderr)
        sys.exit(2)
    return settings


def main(argv: list[str] | None = None) -> None:
    args = _parser().parse_args(argv)
    settings = _settings_or_exit()
    if args.command == "check-key":
        sys.exit(_check_key(settings, args.key_file))
    if args.command == "check-targets":
        sys.exit(_check_targets(settings))
    if args.command == "accept-key":
        settings.data_dir.mkdir(parents=True, exist_ok=True)
        db.init(settings.db_url)
        sys.exit(_accept_key(settings, new=args.new, yes=args.yes))
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    db.init(settings.db_url)

    with db.session_scope() as sess:
        if args.command == "list-users":
            _list_users(sess)
            return
        if args.command == "logout-user" and args.all:
            count = auth.end_all_sessions(sess)
            db.audit(sess, "cli", "user.logout", f"전체 {count}명")
            print(f"모든 사용자({count}명)의 로그인을 끊었다.")
            return
        user = sess.scalar(select(User).where(User.username == args.username))
        if args.command == "create-user":
            if user is not None:
                sys.exit("이미 있는 계정이다.")
            if not _USERNAME_RE.fullmatch(args.username):
                # 화면 로그인은 앞뒤 공백을 지우고, DB 열은 64자다 (PostgreSQL 은 넘으면 저장하지 않는다).
                sys.exit("계정 이름은 1~64자이고 공백·제어 문자를 쓸 수 없다.")
            sess.add(
                User(
                    username=args.username,
                    pw_hash=crypto.hash_password(_ask_password()),
                    role=args.role,
                )
            )
            db.audit(sess, "cli", "user.create", f"{args.username} ({args.role})")
            print(f"만들었다: {args.username} ({args.role})")
            return
        if user is None:
            sys.exit("없는 계정이다.")
        if args.command == "set-password":
            user.pw_hash = crypto.hash_password(_ask_password())
            auth.end_sessions(user)
            db.audit(sess, "cli", "user.set-password", args.username)
            print("암호를 바꿨다. 이 사용자의 로그인을 모두 끊었다.")
        elif args.command == "set-role":
            if user.role == args.role:
                print("이미 그 역할이다.")
                return
            old = user.role
            user.role = args.role
            auth.end_sessions(user)
            db.audit(sess, "cli", "user.set-role", f"{args.username}: {old} → {args.role}")
            print(f"역할을 바꿨다: {args.username} ({old} → {args.role}). 이 사용자의 로그인을 모두 끊었다.")
        elif args.command == "disable-user":
            if user.disabled_at is not None:
                print(f"이미 사용 중지된 계정이다 ({fmt(user.disabled_at)}). 로그인을 다시 한 번 끊었다.")
            else:
                user.disabled_at = utcnow()
                print(f"사용 중지했다: {args.username}. 로그인을 모두 끊었고 다시 로그인할 수 없다.")
            auth.end_sessions(user)
            db.audit(sess, "cli", "user.disable", args.username)
        elif args.command == "enable-user":
            was = user.disabled_at
            user.disabled_at = None
            # 사용 중지 전에 받은 쿠키(세대를 올리지 않고 DB 를 직접 고친 경우 포함)가 되살아나지 않게 한다
            auth.end_sessions(user)
            db.audit(sess, "cli", "user.enable", args.username)
            print(f"사용 재개했다: {args.username}" if was else f"사용 중지된 계정이 아니다: {args.username}")
        elif args.command == "logout-user":
            auth.end_sessions(user)
            db.audit(sess, "cli", "user.logout", args.username)
            print(f"로그인을 모두 끊었다: {args.username}")
        if args.command in ("set-role", "disable-user"):
            sess.flush()
            _warn_if_no_admin(sess)


def _warn_if_no_admin(sess) -> None:
    admins = sess.scalar(
        select(func.count()).select_from(User).where(User.role == "admin", User.disabled_at.is_(None))
    )
    if not admins:
        print(
            "경고: 쓸 수 있는 admin 이 없다. 필요하면 create-user 또는 set-role 로 만들 것.",
            file=sys.stderr,
        )


def _list_users(sess) -> None:
    for user in sess.scalars(select(User).order_by(User.username)):
        state = f"사용 중지 ({fmt(user.disabled_at)})" if user.disabled_at else "사용 중"
        print(f"{user.username}\t{user.role}\t{state}\t만든 때 {fmt(user.created_at)}")


_STDIN_LIMIT = 4096


def _is_tty(stream) -> bool:
    try:
        return stream is not None and stream.isatty()
    except (AttributeError, ValueError, OSError):
        return False


def _read_stdin_key() -> bytes:
    print(
        "표준 입력에서 키를 읽는다. 허브가 쓰는 키를 보려면 터미널에서 실행하거나 --key-file /data/master.key",
        file=sys.stderr, flush=True,
    )
    try:
        raw = sys.stdin.buffer.read(_STDIN_LIMIT + 1)
    except (AttributeError, OSError, ValueError) as exc:
        raise keycheck.KeyProblem(f"표준 입력을 읽지 못했다: {exc}") from None
    if len(raw) > _STDIN_LIMIT:
        raise keycheck.KeyProblem("표준 입력: 키 파일이 아니다 (4KB 를 넘는다)")
    return keycheck.parse_key(raw, "표준 입력")


def _compare_with_configured(settings: Settings, key: bytes) -> str:
    path = settings.master_key_file
    try:
        current = crypto.parse_key(path.read_bytes())
    except FileNotFoundError:
        return f"{path} 가 없다"
    except OSError as exc:
        return f"{path} 를 읽지 못했다 ({exc.strerror or exc})"
    except ValueError:
        return f"{path} 형식이 틀렸다"
    if current == key:
        return f"{path} 와 같은 키다"
    return f"{path} 와 다른 키다 (key id {crypto.key_id(current)})"


def _check_key(settings: Settings, key_file: str | None) -> int:
    """표준 출력에 'cert 풀린수/전체 credential 풀린수/전체' 한 줄. 나머지 설명은 표준 오류.

    끝 코드: 0 모두 풀림 (값이 하나도 없을 때 포함), 1 풀리지 않는 값이 있음, 2 확인하지 못함.
    키 파일을 만들거나 DB 를 고치지 않는다 (db.init 을 부르지 않는다). 허브가 떠 있어도 쓸 수 있다.
    """
    use_stdin = key_file == "-" or (key_file is None and sys.stdin is not None and not _is_tty(sys.stdin))
    try:
        if use_stdin:
            key, source = _read_stdin_key(), "표준 입력"
        else:
            path = Path(key_file) if key_file else settings.master_key_file
            key, source = keycheck.read_key_file(path), str(path)
        rows = keycheck.read_rows(settings.db_url)
    except keycheck.KeyProblem as exc:
        print(exc, file=sys.stderr)
        return 2
    report = keycheck.report_for(key, rows)
    print(report.line(), flush=True)
    print(f"key id {report.key_id} ({source})", file=sys.stderr)
    if use_stdin or (key_file and Path(key_file) != settings.master_key_file):
        print(_compare_with_configured(settings, key), file=sys.stderr)
    for line in report.bad_lines():
        print(line, file=sys.stderr)
    if report.state == "empty":
        print("암호화된 값이 없다. 이 DB 로는 키가 맞는지 알 수 없다 (잃을 것도 없다).", file=sys.stderr)
    accepted = keycheck.accepted_in(rows, report.key_id)
    if accepted and not report.all_ok:
        print(f"accept-key 로 받아들인 키다 ({accepted}). 위 값은 다시 풀 수 없다.", file=sys.stderr)
    return 0 if report.all_ok else 1


class _DbProblem(RuntimeError):
    """DB 를 읽지 못했다. 문장을 그대로 보여 준다."""


_TARGET_SQL = "SELECT name, host, port, stage, type, enabled, params_json FROM target ORDER BY stage, name"


_SETTING_SQL = (
    "SELECT name, enabled, defaults_json, run_timeout, verify_wait, rev, updated_by, updated_at FROM script_setting"
)


def _read_script_settings(db_url: str) -> dict:
    """관리자가 배포 스크립트마다 정한 것. 표가 없는 옛 DB(업그레이드 전에 돌려 볼 때)면 비어 있다."""
    try:
        return script_settings.from_rows(_read_rows(db_url, _SETTING_SQL))
    except _DbProblem:
        return {}


def _read_target_rows(db_url: str) -> list[tuple]:
    """(이름, 주소, 포트, 단계, 유형, 배포 포함, params_json) 목록."""
    return _read_rows(db_url, _TARGET_SQL)


def _read_rows(db_url: str, sql: str) -> list[tuple]:
    """db.init(표 만들기, 열 더하기)을 부르지 않고 읽기만 한다.

    SQLite 파일은 읽기 전용으로 연다 (없는 파일을 만들지 않는다). 다른 DB 는 읽기 전용 거래로 읽는다.
    """
    path = keycheck.sqlite_path(db_url)
    if path is not None:
        if not path.is_file():
            raise _DbProblem(f"DB 파일이 없다: {path}")
        try:
            conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
            try:
                return [tuple(row) for row in conn.execute(sql)]
            finally:
                conn.close()
        except sqlite3.Error as exc:
            raise _DbProblem(f"DB 를 읽지 못했다 ({path}): {exc}") from None
    try:
        url = make_url(db_url)
    except ArgumentError as exc:
        raise _DbProblem(f"DB 주소가 잘못됐다: {exc}") from None
    if url.get_backend_name() == "sqlite":
        raise _DbProblem("메모리 DB 는 확인할 수 없다 (CERTHUB_DB_URL)")
    connect_args = {}
    if url.get_backend_name() == "postgresql":
        connect_args["options"] = "-c default_transaction_read_only=on"
    try:
        engine = create_engine(url, poolclass=NullPool, connect_args=connect_args)
    except (ArgumentError, ImportError) as exc:
        raise _DbProblem(f"DB 에 연결하지 못했다: {type(exc).__name__}: {exc}") from None
    try:
        with engine.connect() as conn:
            try:
                return [tuple(row) for row in conn.execute(text(sql))]
            finally:
                conn.rollback()
    except SQLAlchemyError as exc:
        raise _DbProblem(f"DB 를 읽지 못했다: {type(exc).__name__}: {exc}") from None
    finally:
        engine.dispose()


def _printable(value) -> str:
    """DB 값을 한 줄로 찍는다 (줄바꿈·제어 문자는 \\n, \\x1b 꼴로)."""
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in str(value))


def _check_targets(settings: Settings) -> int:
    """지금 허용 규칙에 맞지 않는 대상을 모두 표준 출력에 적는다. 업그레이드 전에 새 이미지로 돌려 본다.

    끝 코드: 0 모두 맞음 (대상이 없을 때 포함), 1 맞지 않는 대상이 있음 (배포 제외인 것 포함),
    2 확인하지 못함 (.env 항목이 틀렸거나 DB 를 읽지 못함).
    DB 를 읽기만 한다 (db.init 을 부르지 않는다. 파일을 만들거나 표를 고치지 않는다). 허브가 떠 있어도 쓸 수 있다.
    감사 기록을 남기지 않는다 (check-key 와 같다).
    """
    try:
        policy = target_rules.policy(settings)
    except ValueError as exc:
        print(f"{exc}. .env 의 그 항목을 고칠 것", file=sys.stderr)
        return 2
    try:
        rows = _read_target_rows(settings.db_url)
    except _DbProblem as exc:
        print(exc, file=sys.stderr)
        return 2
    chosen = _read_script_settings(settings.db_url)
    policy = replace(policy, settings_of=lambda: chosen)
    bad = blocking = 0
    for name, host, port, stage, kind, enabled, params_json in rows:
        try:
            params = json.loads(params_json or "{}")
        except (TypeError, ValueError):
            params = None  # target_violations 가 '대상 설정: 형식이 잘못됐다' 로 알린다
        target = SimpleNamespace(name=name, host=host, port=port, stage=stage, type=kind, params=params)
        problems = target_rules.target_violations(target, policy)
        if not problems:
            continue
        bad += 1
        blocking += bool(enabled)
        state = "배포 포함 - 이 대상이 있으면 배포와 다시 배포가 거부된다" if enabled else "배포 제외"
        print(f"{_printable(name)} ({_printable(kind)}, {state})")
        for problem in problems:
            print(f"  - {_printable(problem)}")
    if not bad:
        print(f"규칙 위반 없음 (대상 {len(rows)}대)")
        return 0
    print(
        f"규칙 위반 {bad}대 / 대상 {len(rows)}대 (배포 포함 {blocking}대). 대상 서버 화면에서 고치거나 배포 제외로 "
        "바꾸거나 삭제할 것. 명령·서비스·폴더를 더하려면 .env 의 CERTHUB_EXTRA_TEST_CMDS, CERTHUB_EXTRA_SERVICES, "
        "CERTHUB_EXTRA_CERT_DIRS 를 고친 뒤 docker compose up -d"
    )
    return 1


def _confirm(yes: bool) -> bool:
    if yes:
        return True
    if not _is_tty(sys.stdin):
        print("확인이 필요하다. 터미널에서 실행하거나 --yes 를 붙일 것.", file=sys.stderr)
        return False
    return input("되돌릴 수 없다. 계속하려면 accept 를 입력: ").strip() == "accept"


def _accept_key(settings: Settings, *, new: bool, yes: bool) -> int:
    """맞는 키를 끝내 찾지 못했을 때의 마지막 방법. 감사 기록 key.accept 를 남긴다 (허브 시작이 이것을 본다).

    끝 코드: 0 받아들임 또는 받아들일 필요 없음, 2 거부·취소.
    """
    path = settings.master_key_file
    exists_message = (
        f"{path} 가 이미 있다. 덮어쓰지 않는다. 지금 키를 밖으로 받아 둔 뒤 지우고 다시 실행할 것 "
        "(그 키가 맞는지 먼저 check-key 로 확인할 것)."
    )
    if new:
        if path.exists() or path.is_symlink():
            print(exists_message, file=sys.stderr)
            return 2
        with db.session_scope() as sess:
            certs, secrets_count = keycheck.encrypted_counts(sess)
        if certs or secrets_count:
            print(
                f"새 키로는 DB 에 있는 인증서 개인키 {certs}개와 접속 계정 암호 {secrets_count}개를 다시 풀 수 없다. "
                "새 인증서를 올리고 접속 계정을 새 이름으로 다시 만들어야 한다."
            )
            if not _confirm(yes):
                print("취소했다. 아무것도 바꾸지 않았다.", file=sys.stderr)
                return 2
        try:
            key = crypto.create_key_file(path)
        except FileExistsError:  # 확인을 기다리는 사이 허브나 다른 명령이 만들었다
            print(exists_message, file=sys.stderr)
            return 2
        report = keycheck.count_db(key)
        if report.total:
            with db.session_scope() as sess:
                db.audit(sess, "cli", keycheck.ACCEPT_ACTION, f"key_id={report.key_id}; {report.line()}")
        print(f"새 master.key 를 만들었다 (key id {report.key_id}). 지금 master.key.backup 을 받아 둘 것.")
        return 0
    try:
        key = keycheck.read_key_file(path)
    except keycheck.KeyProblem as exc:
        print(exc, file=sys.stderr)
        return 2
    report = keycheck.count_db(key)
    if report.state != "none":
        print(f"받아들일 필요가 없다: 허브는 이 키로 시작한다 ({report.line()}).")
        return 0
    print(f"{report.line()} - master.key (key id {report.key_id}) 로 하나도 풀리지 않는다.")
    for line in report.bad_lines():
        print(line)
    print(
        "받아들이면 허브가 이 키로 시작하고, 위 값은 다시 풀 수 없다. 다른 키 후보(백업 등)를 check-key 로 "
        "모두 확인한 뒤에만 받아들일 것."
    )
    if not _confirm(yes):
        print("취소했다. 아무것도 바꾸지 않았다.", file=sys.stderr)
        return 2
    with db.session_scope() as sess:
        db.audit(sess, "cli", keycheck.ACCEPT_ACTION, f"key_id={report.key_id}; {report.line()}")
    print(f"받아들였다 (key id {report.key_id}). 새 인증서를 올리고 접속 계정을 새 이름으로 다시 만들 것.")
    return 0


if __name__ == "__main__":
    main()
