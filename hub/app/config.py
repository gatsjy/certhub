"""환경 변수에서 읽는 설정."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

_HUB_DIR = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    db_url: str
    master_key_file: Path
    session_key_file: Path
    ansible_dir: Path
    runtime_dir: Path
    # "ansible": 실제 배포 / "simulate": 개발·시험용 (서버에 접속하지 않음)
    executor: str
    ssh_key_file: str
    winrm_transport: str
    winrm_cert_validation: str
    batch_size: int
    run_timeout: int
    verify_timeout: float
    secure_cookies: bool
    # 자동 점검 주기(분). 0이면 자동 점검을 하지 않는다.
    scan_interval_min: int = 0
    scan_initial_delay: int = 60
    # 알림: 메일 (smtp_host 와 smtp_to 가 있으면 사용)
    smtp_host: str = ""
    smtp_port: int = 25
    smtp_from: str = ""
    smtp_to: str = ""  # 쉼표로 구분
    smtp_starttls: bool = False
    smtp_ssl: bool = False  # 처음부터 TLS로 접속 (보통 465 포트)
    smtp_user: str = ""
    smtp_password: str = ""
    # 메일 서버 인증서(STARTTLS·SSL)를 검증할 CA 파일(PEM). 비우면 시스템 기본 CA 목록
    smtp_ca_file: str = ""
    # 정확히 "ignore" 일 때만 메일 서버 인증서를 검증하지 않는다 (임시 조치. 그때는 로그인하지 않는다)
    smtp_cert_validation: str = "validate"
    # 알림: 웹훅 (JSON {"text": ...} 을 POST)
    webhook_url: str = ""
    # 알림 본문에 넣을 허브 주소
    hub_url: str = ""
    # 대상 입력 제한에 더하는 항목 (';' 로 구분). 해석과 검사는 targets.build_policy 가 한다.
    extra_test_cmds: str = ""  # 유형:명령
    extra_services: str = ""  # 유형:이름
    extra_cert_dirs: str = ""  # 절대 경로. '/' 는 폴더 제한을 끈다
    # 종료 신호를 받은 뒤 이미 시작한 배포 묶음을 기다리는 최대 시간(초). 0 이면 기다리지 않고 바로 강제로 끝낸다
    shutdown_timeout: int = 45
    # 배포 화면의 '단계마다 승인 받기' 를 처음부터 켜 둘지 (화면 기본값만 정한다)
    stage_approval_default: bool = True
    # 승인 대기(held)가 이 시간보다 길면 알린다. 0 이면 알리지 않는다
    hold_alert_hours: int = 24
    # 유형이 script 인 대상이 쓰는 배포 스크립트(.sh) 폴더. 읽기만 한다 (scripts.py)
    scripts_dir: Path | None = None


def _default_runtime_dir(data_dir: Path) -> Path:
    # 개인키 임시 파일은 가능하면 메모리 파일시스템에 둔다.
    shm = Path("/dev/shm")
    if shm.is_dir() and os.access(shm, os.W_OK):
        return shm / "certhub"
    return data_dir / "runtime"


# 숫자 설정값을 보여 줄 때의 최대 길이
_SHOWN_MAX = 40


def _number(name: str, default: str, kind: type):
    """숫자 환경 변수. 비어 있으면 기본값 (compose 의 ${VAR:-기본값} 과 같다).

    숫자가 아니면 변수 이름을 담은 ValueError. 허브 시작(create_app)은 이것을 받아 종료 코드 3 으로, 관리 명령(cli)은
    종료 코드 2 로 끝난다. 받지 않으면 영어 오류 추적과 종료 코드 1 이 되어 어느 항목이 틀렸는지 알기 어렵다.
    """
    raw = os.environ.get(name, "")
    if not raw.strip():
        raw = default
    try:
        return kind(raw)
    except ValueError:
        shown = raw if len(raw) <= _SHOWN_MAX else raw[:_SHOWN_MAX] + "…"
        what = "정수" if kind is int else "숫자"
        raise ValueError(f"{name} 는 {what}여야 한다 (지금 {shown!r})") from None


def _int(name: str, default: str) -> int:
    return _number(name, default, int)


def _float(name: str, default: str) -> float:
    return _number(name, default, float)


_TRUE = ("1", "true", "yes", "on")
_FALSE = ("0", "false", "no", "off")


# CERTHUB_HOLD_ALERT_HOURS 의 상한 (10년)
HOLD_ALERT_HOURS_MAX = 87600


def _hours(name: str, default: str, maximum: int) -> int:
    """시간 수 환경 변수. 음수는 0 (끔). maximum 보다 크면 변수 이름을 담은 ValueError (숫자 항목과 같이 시작하지 않는다)."""
    value = max(0, _int(name, default))
    if value > maximum:
        shown = str(value) if len(str(value)) <= _SHOWN_MAX else str(value)[:_SHOWN_MAX] + "…"
        raise ValueError(f"{name} 는 0~{maximum} 이어야 한다 (지금 {shown})")
    return value


def _bool(name: str, default: str) -> bool:
    """켜고 끄는 환경 변수 (1/0, true/false, yes/no, on/off). 비어 있으면 기본값.

    그 밖의 값이면 변수 이름을 담은 ValueError (숫자 항목과 같이 허브는 시작하지 않고, 관리 명령은 종료 코드 2).
    """
    raw = os.environ.get(name, "")
    value = raw.strip().lower() or default
    if value in _TRUE:
        return True
    if value in _FALSE:
        return False
    shown = raw if len(raw) <= _SHOWN_MAX else raw[:_SHOWN_MAX] + "…"
    raise ValueError(f"{name} 는 1 또는 0 이어야 한다 (지금 {shown!r})")


def load_settings() -> Settings:
    """환경 변수를 읽는다. 숫자 항목이 숫자가 아니거나(또는 범위를 넘거나) 켜고 끄는 항목이 틀리면 그 변수 이름을
    담은 ValueError."""
    env = os.environ.get
    data_dir = Path(env("CERTHUB_DATA_DIR", str(_HUB_DIR / "data"))).resolve()
    return Settings(
        data_dir=data_dir,
        db_url=env("CERTHUB_DB_URL", f"sqlite:///{(data_dir / 'certhub.db').as_posix()}"),
        master_key_file=Path(env("CERTHUB_MASTER_KEY_FILE", str(data_dir / "master.key"))),
        session_key_file=Path(env("CERTHUB_SESSION_KEY_FILE", str(data_dir / "session.key"))),
        ansible_dir=Path(env("CERTHUB_ANSIBLE_DIR", str(_HUB_DIR.parent / "poc"))).resolve(),
        runtime_dir=Path(env("CERTHUB_RUNTIME_DIR", str(_default_runtime_dir(data_dir)))),
        executor=env("CERTHUB_EXECUTOR", "ansible"),
        ssh_key_file=env("CERTHUB_SSH_KEY_FILE", ""),
        winrm_transport=env("CERTHUB_WINRM_TRANSPORT", "ntlm"),
        winrm_cert_validation=env("CERTHUB_WINRM_CERT_VALIDATION", "validate"),
        batch_size=_int("CERTHUB_BATCH_SIZE", "5"),
        run_timeout=_int("CERTHUB_RUN_TIMEOUT", "600"),
        verify_timeout=_float("CERTHUB_VERIFY_TIMEOUT", "5"),
        secure_cookies=env("CERTHUB_SECURE_COOKIES", "1") != "0",
        scan_interval_min=_int("CERTHUB_SCAN_INTERVAL_MIN", "1440"),
        scan_initial_delay=_int("CERTHUB_SCAN_INITIAL_DELAY", "60"),
        smtp_host=env("CERTHUB_SMTP_HOST", ""),
        smtp_port=_int("CERTHUB_SMTP_PORT", "25"),
        smtp_from=env("CERTHUB_SMTP_FROM", ""),
        smtp_to=env("CERTHUB_SMTP_TO", ""),
        smtp_starttls=env("CERTHUB_SMTP_STARTTLS", "0") == "1",
        smtp_ssl=env("CERTHUB_SMTP_SSL", "0") == "1",
        smtp_user=env("CERTHUB_SMTP_USER", ""),
        smtp_password=env("CERTHUB_SMTP_PASSWORD", ""),
        smtp_ca_file=env("CERTHUB_SMTP_CA_FILE", ""),
        smtp_cert_validation=env("CERTHUB_SMTP_CERT_VALIDATION", "validate"),
        webhook_url=env("CERTHUB_WEBHOOK_URL", ""),
        hub_url=env("CERTHUB_HUB_URL", ""),
        extra_test_cmds=env("CERTHUB_EXTRA_TEST_CMDS", ""),
        extra_services=env("CERTHUB_EXTRA_SERVICES", ""),
        extra_cert_dirs=env("CERTHUB_EXTRA_CERT_DIRS", ""),
        shutdown_timeout=max(0, _int("CERTHUB_SHUTDOWN_TIMEOUT", "45")),
        stage_approval_default=_bool("CERTHUB_STAGE_APPROVAL", "1"),
        hold_alert_hours=_hours("CERTHUB_HOLD_ALERT_HOURS", "24", HOLD_ALERT_HOURS_MAX),
        scripts_dir=Path(env("CERTHUB_SCRIPTS_DIR", "") or _HUB_DIR.parent / "scripts").resolve(),
    )
