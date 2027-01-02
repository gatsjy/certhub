"""DB 모델. 시각은 모두 UTC, 시간대 정보 없는 값으로 저장한다."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, LargeBinary, String, Text, false, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


# admin: 전체 / operator: 업로드·배포·대상 관리 / viewer: 조회
ROLES = ("admin", "operator", "viewer")


class User(Base):
    __tablename__ = "user"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    pw_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="operator")  # ROLES 중 하나
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    # 세션 세대. 올리면 이 사용자의 로그인 쿠키가 모두 무효가 된다 (app.auth).
    session_gen: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    # 사용 중지한 시각. 값이 있으면 로그인할 수 없고, 이미 로그인한 쿠키도 다음 요청부터 거부된다.
    disabled_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Credential(Base):
    __tablename__ = "credential"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    kind: Mapped[str] = mapped_column(String(16))  # ssh | winrm | script (배포 스크립트에 넘기는 암호)
    username: Mapped[str] = mapped_column(String(128))
    # ssh: sudo 암호(선택) / winrm: 접속 암호 / script: 스크립트가 쓰는 암호 (username 은 빈 글자)
    secret_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)


class Target(Base):
    __tablename__ = "target"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(253), unique=True)  # 접속 이름 = SNI
    host: Mapped[str] = mapped_column(String(253))
    port: Mapped[int] = mapped_column(Integer, default=443)
    type: Mapped[str] = mapped_column(String(16))  # targets.TYPES 중 하나
    stage: Mapped[int] = mapped_column(Integer, default=1)  # 낮은 단계부터 배포
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    credential_id: Mapped[int | None] = mapped_column(ForeignKey("credential.id"), nullable=True)
    params_json: Mapped[str] = mapped_column(Text, default="{}")
    last_check_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_served_fp: Mapped[str | None] = mapped_column(String(95), nullable=True)
    last_served_not_after: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_check_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    credential: Mapped[Credential | None] = relationship()

    @property
    def params(self) -> dict:
        return json.loads(self.params_json or "{}")


class CertVersion(Base):
    __tablename__ = "cert_version"
    id: Mapped[int] = mapped_column(primary_key=True)
    cn: Mapped[str] = mapped_column(String(255))
    sans_json: Mapped[str] = mapped_column(Text, default="[]")
    not_before: Mapped[datetime] = mapped_column(DateTime)
    not_after: Mapped[datetime] = mapped_column(DateTime)
    fp_sha256: Mapped[str] = mapped_column(String(95), unique=True)  # AA:BB:... 형식
    thumb_sha1: Mapped[str] = mapped_column(String(40))  # Windows 지문
    fullchain_pem: Mapped[str] = mapped_column(Text)
    key_enc: Mapped[bytes] = mapped_column(LargeBinary)
    warnings_json: Mapped[str] = mapped_column(Text, default="[]")
    uploaded_by: Mapped[str] = mapped_column(String(64))
    uploaded_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    @property
    def sans(self) -> list[str]:
        return json.loads(self.sans_json or "[]")

    @property
    def warnings(self) -> list[str]:
        return json.loads(self.warnings_json or "[]")


class Deployment(Base):
    __tablename__ = "deployment"
    id: Mapped[int] = mapped_column(primary_key=True)
    version_id: Mapped[int] = mapped_column(ForeignKey("cert_version.id"))
    started_by: Mapped[str] = mapped_column(String(64))
    # running | cancelling | held | success | failed | cancelled | interrupted
    # interrupted: 허브 종료(정상 종료는 새 묶음 앞에서, 강제 종료 뒤에는 다시 시작할 때 recover_interrupted 가)로 멈춤
    # held: 단계마다 승인 받기를 켠 배포가 한 단계를 마치고 사람의 승인을 기다린다 (스레드 없음, 끝난 것이 아니다)
    status: Mapped[str] = mapped_column(String(16), default="running")
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # 실패한 대상만 다시 배포한 경우 원본 배포 ID.
    # FK 를 걸지 않는다: 기존 DB 에는 db._ADDED_COLUMNS 로 열만 붙이기 때문.
    retry_of: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # 다시 배포할 때 원본에서 뺀 대상. 한 줄에 "이름 (까닭)" 하나.
    retry_excluded: Mapped[str | None] = mapped_column(Text, nullable=True)
    # 단계마다 승인 받기: 한 단계가 끝나면 다음 단계 앞에서 멈춘다 (held)
    stage_approval: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    # 승인 대기(held)에 들어간 시각. 진행하거나 중단하면 비운다.
    held_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # 배포 범위 (deployer.SCOPES). NULL·'all': 배포 포함 대상 전체, 'stale': 시작할 때 이 인증서를 제공하지 않던
    # 대상만, 'selected': 사람이 고른 대상만. 다시 배포(retry_of)는 NULL 이다. 실제 대상은 결과 행이다.
    scope: Mapped[str | None] = mapped_column(String(16), nullable=True)

    version: Mapped[CertVersion] = relationship()
    results: Mapped[list[DeploymentResult]] = relationship(
        back_populates="deployment", order_by="DeploymentResult.id"
    )


class DeploymentResult(Base):
    __tablename__ = "deployment_result"
    id: Mapped[int] = mapped_column(primary_key=True)
    deployment_id: Mapped[int] = mapped_column(ForeignKey("deployment.id"))
    target_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    target_name: Mapped[str] = mapped_column(String(253))
    stage: Mapped[int] = mapped_column(Integer)
    # pending | running | success | failed | skipped
    status: Mapped[str] = mapped_column(String(16), default="pending")
    fp_before: Mapped[str | None] = mapped_column(String(95), nullable=True)
    fp_after: Mapped[str | None] = mapped_column(String(95), nullable=True)
    log: Mapped[str] = mapped_column(Text, default="")
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    deployment: Mapped[Deployment] = relationship(back_populates="results")


class DeploymentScript(Base):
    """배포를 시작할 때의 스크립트 내용. 도는 사이 허브 서버에서 파일을 고쳐도 한 배포는 같은 내용으로 끝까지 돈다."""

    __tablename__ = "deployment_script"
    id: Mapped[int] = mapped_column(primary_key=True)
    deployment_id: Mapped[int] = mapped_column(ForeignKey("deployment.id"), index=True)
    name: Mapped[str] = mapped_column(String(64))
    sha256: Mapped[str] = mapped_column(String(64))
    content: Mapped[str] = mapped_column(Text)
    # 그때의 설정 (script_settings.pinned_text). 도는 사이 관리자가 바꿔도 이 배포는 이것을 쓴다
    settings_json: Mapped[str | None] = mapped_column(Text, nullable=True)


class ScriptSetting(Base):
    """관리자가 배포 스크립트마다 정한 것 (scripts.Setting). 파일 내용은 DB 가 아니라 허브 서버의 폴더에 있다."""

    __tablename__ = "script_setting"
    name: Mapped[str] = mapped_column(String(64), primary_key=True)  # 파일 이름
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    defaults_json: Mapped[str] = mapped_column(Text, default="{}")
    # 초. NULL 이면 허브의 값(CERTHUB_RUN_TIMEOUT, scripts.VERIFY_WAIT)
    run_timeout: Mapped[int | None] = mapped_column(Integer, nullable=True)
    verify_wait: Mapped[int | None] = mapped_column(Integer, nullable=True)
    rev: Mapped[int] = mapped_column(Integer, default=0)
    updated_by: Mapped[str] = mapped_column(String(64), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Alert(Base):
    """점검에서 발견한 문제. 조건이 사라지면 resolved_at 이 채워진다."""

    __tablename__ = "alert"
    id: Mapped[int] = mapped_column(primary_key=True)
    key: Mapped[str] = mapped_column(String(255), index=True)
    # cert-expiry | target-expiry | mismatch | unreachable | deploy-held
    kind: Mapped[str] = mapped_column(String(32))
    subject: Mapped[str] = mapped_column(String(255))
    message: Mapped[str] = mapped_column(Text)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # 그때 설정된 모든 알림 경로로 보낸 시각. 경로별 상태는 아래 mail_*, webhook_*.
    notified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # 아직 보내지 못한 경로의 마지막 오류 요약 ("mail: ...; webhook: ...")
    notify_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    # 경로별 발송 상태. 한 경로만 실패하면 그 경로로만 다시 보낸다 (성공한 경로로 같은 알림을 거듭 보내지 않는다).
    # 이 열들이 생기기 전에 보낸 알림은 notified_at 만 있다.
    mail_sent_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    mail_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    webhook_sent_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    webhook_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    @property
    def deliveries(self) -> list[tuple[str, datetime | None, str | None]]:
        """(경로, 보낸 시각, 마지막 오류)"""
        return [
            ("mail", self.mail_sent_at, self.mail_error),
            ("webhook", self.webhook_sent_at, self.webhook_error),
        ]


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    username: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64))
    detail: Mapped[str] = mapped_column(Text, default="")
