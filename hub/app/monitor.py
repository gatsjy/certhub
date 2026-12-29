"""정기 점검과 알림.

한 번의 점검 주기:
  1. 모든 대상에 접속해 제공 인증서를 기록한다.
  2. 문제 조건을 계산한다 (만료 임박, 불일치, 접속 불가).
  3. 알림 목록과 맞춘다: 새 문제는 열고, 사라진 문제는 닫는다.
  4. 아직 보내지 않은 알림을 메일·웹훅으로 보낸다.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import smtplib
import ssl
import threading
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr

from sqlalchemy import func, or_, select

from . import db, deployer
from .config import Settings
from .models import Alert, CertVersion, Deployment, DeploymentResult, Target, utcnow
from .timefmt import fmt

# 만료까지 남은 날이 이 값 이하로 내려갈 때마다 한 번씩 알린다.
THRESHOLDS = (1, 3, 7, 14, 30)
KIND_LABELS = {
    "cert-expiry": "기준 인증서 만료 임박",
    "target-expiry": "서버 인증서 만료 임박",
    # 상태 '불일치'(허브에 올린 적 없는 인증서, status.STATE_LABELS)와 다른 뜻이다: 그 대상의 기준 배포와 비교한다
    "mismatch": "배포한 인증서와 다름",
    "unreachable": "접속 불가",
    "deploy-held": "승인 대기 오래됨",
}
_cycle_lock = threading.Lock()
log = logging.getLogger("certhub.monitor")


@dataclass(frozen=True)
class Condition:
    key: str
    kind: str
    subject: str
    message: str


def expiry_bucket(not_after: datetime, now: datetime) -> tuple[str, int] | None:
    """(구간 이름, 남은 날)을 돌려준다. 아직 여유가 있으면 None."""
    days = (not_after - now).days
    if not_after <= now:
        return "expired", days
    for threshold in THRESHOLDS:
        if days <= threshold:
            return f"d{threshold}", days
    return None


def _expiry_text(days: int, not_after: datetime) -> str:
    when = fmt(not_after)
    return f"이미 만료됐다 ({when})" if days < 0 else f"만료까지 {days}일 ({when})"


_FINISHED = ("success", "failed", "cancelled", "interrupted")


def baselines(sess) -> dict:
    """대상마다 불일치 판단 기준 {(대상 id, 대상 이름): (배포 번호, 인증서 지문)}. 키 None 은 결과 행이 없는 대상의
    기준(가장 최근의 전체 배포)이다. 전체 배포가 한 번도 끝나지 않았으면 키 None 이 없다: 어느 배포에도 들지 않은
    대상은 알리지 않는다 (첫 배포가 끝나기 전과 같다). 끝난 배포가 하나도 없으면 빈 dict (불일치를 알리지 않는다).

    대상의 기준은 그 대상을 겨냥한, 가장 최근에 끝난 배포(성공·실패·중단·허브 종료로 멈춤)의 인증서다.
    - 그 대상(id·이름 일치)의 결과 행이 있는 배포. 결과 상태와 상관없다: 실패·건너뜀 대상은 새 인증서를 받아야 하므로
      불일치로 알린다.
    - 배포 포함 대상 전체를 겨냥한 배포: 범위가 전체(옛 배포의 NULL 포함)이거나 '이 인증서를 쓰지 않는 서버'인 새
      배포. 결과 행이 없는 대상은 그때 배포 제외였거나(다시 포함하면 그 배포의 인증서를 받아야 한다) 이미 그 인증서를
      쓰던 대상이다(stale). 고른 대상만 보낸 배포(selected)와 다시 배포(retry_of)는 결과 행이 있는 대상만 겨냥한다.
    - 둘 다 없으면 기준이 없다 (알리지 않는다). 새 허브에서 시험 서버 한 대에만 고른 서버 배포를 보내도, 그 배포가
      겨냥하지 않은 나머지 서버(아직 허브 이전의 인증서)에 불일치 알림을 열지 않는다. 그 서버들은 현황의 상태(이전
      버전·불일치)와 서버 인증서 만료 알림으로 보인다.
    대상은 id 와 이름이 모두 같아야 같은 대상이다 (deployer._exclusion). 이름을 바꾸면 옛 이름의 결과 행은 기준이 아니고,
    기준은 가장 최근의 전체 배포다.
    쿼리는 대상 수와 상관없이 네 번이다.
    """
    finished = Deployment.status.in_(_FINISHED)
    last_id = sess.scalar(select(func.max(Deployment.id)).where(finished))
    if last_id is None:
        return {}
    fleet_id = sess.scalar(
        select(func.max(Deployment.id)).where(
            finished,
            Deployment.retry_of.is_(None),
            or_(Deployment.scope.is_(None), Deployment.scope.in_(("all", "stale"))),
        )
    )
    per_target = sess.execute(
        select(DeploymentResult.target_id, DeploymentResult.target_name, func.max(Deployment.id))
        .join(Deployment, Deployment.id == DeploymentResult.deployment_id)
        .where(finished, DeploymentResult.target_id.is_not(None))
        .group_by(DeploymentResult.target_id, DeploymentResult.target_name)
    ).all()
    chosen = {
        (target_id, name): max(dep_id, fleet_id or 0) for target_id, name, dep_id in per_target
    }
    wanted = set(chosen.values())
    if fleet_id is not None:
        wanted.add(fleet_id)
    if not wanted:
        return {}
    fps = dict(sess.execute(
        select(Deployment.id, CertVersion.fp_sha256)
        .join(CertVersion, CertVersion.id == Deployment.version_id)
        .where(Deployment.id.in_(wanted))
    ).all())
    found: dict = {key: (dep_id, fps[dep_id]) for key, dep_id in chosen.items() if dep_id in fps}
    if fleet_id is not None and fleet_id in fps:
        found[None] = (fleet_id, fps[fleet_id])
    return found


def evaluate(
    sess, now: datetime, *, hold_alert_hours: int = 0, held: list[Deployment] | None = None
) -> list[Condition]:
    """현재 DB 상태에서 문제 조건을 계산한다.

    hold_alert_hours: 승인 대기(held)가 이 시간보다 길면 알린다 (CERTHUB_HOLD_ALERT_HOURS). 0 이면 알리지 않는다.
    held: 승인 대기 중인 배포. run_cycle 은 '배포 중' 확인과 같은 조회에서 읽어 넘긴다. 없으면 여기서 읽는다.
    """
    conditions: list[Condition] = []
    latest = sess.scalar(select(CertVersion).order_by(CertVersion.id.desc()))
    if latest is not None:
        bucket = expiry_bucket(latest.not_after, now)
        if bucket:
            conditions.append(Condition(
                key=f"cert-expiry:{latest.fp_sha256}:{bucket[0]}",
                kind="cert-expiry",
                # Alert.subject 칸 크기(255)까지. 넘으면 PostgreSQL 에서는 저장이 실패해 모든 알림이 멈춘다.
                subject=f"버전 #{latest.id} {latest.cn}"[:255],
                message=f"기준 인증서 {_expiry_text(bucket[1], latest.not_after)}. 새 인증서를 올려 배포할 것.",
            ))

    # 불일치 판단 기준은 대상마다 다르다 (baselines): 일부 대상만 보낸 배포 뒤에도 나머지 대상의 기준은 그대로다.
    baseline = baselines(sess)
    latest_fp = latest.fp_sha256 if latest else None
    # 승인 대기 중인 배포가 이미 성공한 대상은 그 배포의 인증서를 써도 불일치가 아니다. 나머지 대상의 기준은
    # 그대로 끝난 배포 가운데 그 대상의 기준(baselines)이다. 대상은 id 와 이름이 모두 같아야 같은 대상으로 본다
    # (deployer._exclusion).
    if held is None:
        held = sess.scalars(select(Deployment).where(Deployment.status == "held").order_by(Deployment.id)).all()
    held_ok: dict[tuple[int, str], set[str]] = {}
    for dep in held:
        for res in dep.results:
            if res.status == "success" and res.target_id is not None:
                held_ok.setdefault((res.target_id, res.target_name), set()).add(dep.version.fp_sha256)

    for target in sess.scalars(select(Target).order_by(Target.name)).all():
        if target.last_check_at is None:
            continue
        if target.last_check_error:
            conditions.append(Condition(
                key=f"unreachable:{target.id}",
                kind="unreachable",
                subject=target.name,
                message=f"{target.host}:{target.port} 에 접속하지 못했다. {target.last_check_error}",
            ))
            continue
        served = target.last_served_fp
        if not served:
            continue
        expected = baseline.get((target.id, target.name), baseline.get(None))
        if (target.enabled and expected and served != expected[1]
                and served not in held_ok.get((target.id, target.name), ())):
            conditions.append(Condition(
                key=f"mismatch:{target.id}:{served}",
                kind="mismatch",
                subject=target.name,
                message=(
                    f"배포 #{expected[0]} 의 인증서와 다른 인증서를 제공하고 있다. "
                    "배포 실패, reload 누락, 수동 변경 여부를 확인할 것."
                ),
            ))
        # 기준 인증서와 같은 것을 쓰는 서버는 위의 기준 인증서 알림 하나로 충분하다.
        if served != latest_fp and target.last_served_not_after is not None:
            bucket = expiry_bucket(target.last_served_not_after, now)
            if bucket:
                conditions.append(Condition(
                    key=f"target-expiry:{target.id}:{served}:{bucket[0]}",
                    kind="target-expiry",
                    subject=target.name,
                    message=f"제공 중인 인증서 {_expiry_text(bucket[1], target.last_served_not_after)}.",
                ))

    # 승인 대기가 오래 간다: 나머지 서버는 옛 인증서로 남아 있다. 진행하거나 중단하면 다음 점검에서 닫힌다.
    # 멈출 때마다(단계마다) 새 알림이다: 키에 멈춘 시각을 넣는다. 앞 단계의 알림은 같은 점검에서 닫힌다.
    if hold_alert_hours > 0:
        for dep in held:
            # timedelta 로 만들지 않는다: 아주 큰 설정값이면 OverflowError 로 점검 전체가 멈춘다
            if dep.held_at is None or (now - dep.held_at).total_seconds() < hold_alert_hours * 3600:
                continue
            hold = deployer.hold_status(dep)
            waiting = "다음 단계"
            if hold and hold["next"] is not None:
                waiting = f"다음 {hold['next']}단계(대상 {hold['count']}대)"
            conditions.append(Condition(
                key=f"deploy-held:{dep.id}:{dep.held_at.isoformat()}",
                kind="deploy-held",
                subject=f"배포 #{dep.id}"[:255],
                message=(
                    f"{fmt(dep.held_at)}부터 {hold_alert_hours}시간 넘게 승인을 기다린다: {waiting}. "
                    "앞 단계 서버를 확인한 뒤 배포 화면에서 다음 단계를 진행하거나 배포를 중단할 것."
                ),
            ))
    return conditions


def sync_alerts(sess, conditions: list[Condition], now: datetime) -> tuple[int, int]:
    """열린 알림을 현재 조건과 맞춘다. (새로 연 수, 닫은 수)를 돌려준다.

    키와 제목이 모두 같아야 같은 알림이다. 대상 알림의 키에는 대상 id 가, 제목에는 대상 이름이 든다.
    SQLite 는 가장 큰 id 의 대상을 지우면 그 id 를 다음에 등록하는 대상에 다시 준다. 키만 비교하면
    새 서버가 지워진 서버의 열린 알림(이미 보낸 것)을 물려받아, 새 서버의 문제는 알림이 가지 않고
    화면에는 지워진 서버 이름이 남는다. 이름을 바꾼 대상도 같은 까닭으로 옛 이름의 알림은 닫고
    새 이름으로 새 알림을 연다 (새 알림이므로 한 번 더 보낸다).

    아직 점검하지 않은 대상(새로 등록했거나 이름·주소를 바꿔 지난 결과를 비운 대상)은 알림 판단에서
    빠진다. 그 대상의 열린 알림(키의 대상 id 와 제목의 이름이 모두 같은 것)은 다시 잴 때까지 닫지 않는다.
    모른다고 닫으면, 점검이 도는 사이 주소만 고친 대상의 알림이 '해소'됐다가 다음 점검에서 같은 문제로
    다시 열려 한 번 더 간다.
    """
    open_alerts = {
        (a.key, a.subject): a
        for a in sess.scalars(select(Alert).where(Alert.resolved_at.is_(None))).all()
    }
    waiting = {
        (str(target_id), name)
        for target_id, name in sess.execute(
            select(Target.id, Target.name).where(Target.last_check_at.is_(None))
        )
    }
    opened = 0
    for cond in conditions:
        alert = open_alerts.pop((cond.key, cond.subject), None)
        if alert is None:
            sess.add(Alert(
                key=cond.key, kind=cond.kind, subject=cond.subject, message=cond.message,
                first_seen=now, last_seen=now,
            ))
            opened += 1
        else:
            alert.last_seen, alert.message = now, cond.message
    closed = 0
    for alert in open_alerts.values():
        if (_target_id_of(alert), alert.subject) in waiting:
            continue
        alert.resolved_at = now
        closed += 1
    return opened, closed


def _target_id_of(alert: Alert) -> str | None:
    """대상 알림 키("종류:대상id:...")의 대상 id. 대상 알림이 아니면 None."""
    if alert.kind not in ("unreachable", "mismatch", "target-expiry"):
        return None
    parts = alert.key.split(":")
    return parts[1] if len(parts) > 1 else None


# ---------- 발송 ----------

CHANNEL_NAMES = {"mail": "메일", "webhook": "웹훅"}


class MailConfigError(ValueError):
    """메일 설정이 보안 규칙에 맞지 않아 보내지 않는다 (접속하기 전에 거부)."""


def channels(settings: Settings) -> list[str]:
    found = []
    if settings.smtp_host and settings.smtp_to:
        found.append("mail")
    if settings.webhook_url:
        found.append("webhook")
    return found


def _verify_cert(settings: Settings) -> bool:
    # 정확히 소문자 ignore 일 때만 끈다. 오타, IGNORE, 0, 빈 값은 모두 검증한다 (CERTHUB_EXECUTOR=simulate 와 같은 규칙)
    return settings.smtp_cert_validation != "ignore"


def _uses_tls(settings: Settings) -> bool:
    return settings.smtp_ssl or settings.smtp_starttls


def smtp_tls_context(settings: Settings) -> ssl.SSLContext:
    """메일 서버 인증서를 검증하는 TLS 설정. 보낼 때마다 만든다 (CA 파일을 바꾸면 재시작 없이 반영).

    인증서 체인과 이름(CERTHUB_SMTP_HOST)을 확인한다. IP 로 접속하면 인증서에 그 IP 가 있어야 한다.
    CERTHUB_SMTP_CA_FILE 이 있으면 그 파일의 CA 만 믿는다 (기본 CA 목록을 대신한다. WinRM CA 파일과 같은 규칙).
    """
    if not _verify_cert(settings):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False  # verify_mode 보다 먼저
        context.verify_mode = ssl.CERT_NONE
        return context
    try:
        return ssl.create_default_context(cafile=settings.smtp_ca_file or None)
    except (OSError, ssl.SSLError) as exc:  # ssl 의 FileNotFoundError 는 파일 이름을 말하지 않는다
        raise MailConfigError(
            f"CERTHUB_SMTP_CA_FILE({settings.smtp_ca_file})을 읽지 못했다: {type(exc).__name__}: {exc}"
        ) from None


def _msgid_domain(sender: str) -> str:
    """Message-ID 의 @ 뒤. 보내는 주소의 도메인을 쓴다.

    make_msgid 에 도메인을 주지 않으면 socket.getfqdn() 으로 DNS 를 물어 폐쇄망에서 오래 멈출 수 있다.
    """
    address = parseaddr(sender)[1]
    domain = address.rsplit("@", 1)[-1] if "@" in address else ""
    return domain if domain and domain.isascii() else "localhost"


def build_mail(settings: Settings, subject: str, body: str, recipients: list[str]) -> EmailMessage:
    sender = settings.smtp_from or "certhub@localhost"
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(idstring="certhub", domain=_msgid_domain(sender))
    # 자동으로 보낸 메일이라는 표시 (RFC 3834). 부재중 자동 회신이 보내는 주소로 돌아오지 않게 한다.
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content(body)
    return msg


def _send_mail(settings: Settings, subject: str, body: str) -> None:
    recipients = [a.strip() for a in settings.smtp_to.split(",") if a.strip()]
    if not recipients:
        raise ValueError("받는 사람 주소가 없다 (CERTHUB_SMTP_TO)")
    tls = _uses_tls(settings)
    if settings.smtp_user and not tls:
        raise MailConfigError(
            "TLS 없이 메일 서버에 로그인하지 않는다. CERTHUB_SMTP_STARTTLS=1 또는 CERTHUB_SMTP_SSL=1 로 켜거나, "
            "CERTHUB_SMTP_USER 를 비우고 로그인 없는 내부 릴레이를 쓸 것"
        )
    if settings.smtp_user and not _verify_cert(settings):
        raise MailConfigError(
            "인증서를 검증하지 않는 연결(CERTHUB_SMTP_CERT_VALIDATION=ignore)로는 메일 서버에 로그인하지 않는다"
        )
    msg = build_mail(settings, subject, body, recipients)
    context = smtp_tls_context(settings) if tls else None
    if settings.smtp_ssl:
        smtp = smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=15, context=context)
    else:
        smtp = smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15)
    # smtp.set_debuglevel() 은 쓰지 않는다: 로그인 대화(암호)를 출력한다.
    with smtp:
        if settings.smtp_starttls and not settings.smtp_ssl:
            # 서버가 STARTTLS 를 내세우지 않으면 SMTPNotSupportedError 로 멈춘다 (평문으로 이어 가지 않는다)
            smtp.starttls(context=context)
        if settings.smtp_user:
            if not isinstance(smtp.sock, ssl.SSLSocket):  # 로그인 직전 마지막 확인
                raise MailConfigError("TLS 연결이 아니어서 메일 서버에 로그인하지 않았다")
            smtp.login(settings.smtp_user, settings.smtp_password)
        refused = smtp.send_message(msg, to_addrs=recipients)
    if refused:  # 일부만 거부되면 예외 없이 거부된 주소를 돌려준다. 주소는 로그에 남기지 않는다
        log.warning(
            "메일 서버가 받는 사람 %d명 가운데 %d명을 거부했다 (코드 %s). 나머지에게는 보냈다",
            len(recipients), len(refused), _codes(refused),
        )
    if tls and not _verify_cert(settings):
        log.warning("메일 서버 인증서를 검증하지 않고 보냈다 (CERTHUB_SMTP_CERT_VALIDATION=ignore)")


_ADDRESS_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def _codes(refused: dict) -> str:
    return ", ".join(str(code) for code in sorted({code for code, _reply in refused.values()}))


def _mail_error_text(exc: Exception) -> str:
    """메일 발송 오류 문장. 로그와 알림 화면(모든 역할)에 남으므로 받는 사람·보내는 주소를 넣지 않는다."""
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return (
            f"SMTPRecipientsRefused: 메일 서버가 받는 사람 {len(exc.recipients)}명을 모두 거부했다 "
            f"(코드 {_codes(exc.recipients)}). CERTHUB_SMTP_TO 와 메일 서버의 릴레이 허용을 확인할 것"
        )
    if isinstance(exc, smtplib.SMTPSenderRefused):
        return f"SMTPSenderRefused: 메일 서버가 보내는 주소(CERTHUB_SMTP_FROM)를 거부했다 (코드 {exc.smtp_code})"
    return _ADDRESS_RE.sub("[주소]", f"{type(exc).__name__}: {exc}")


def _has_userinfo(url: str) -> bool:
    try:
        return "@" in urllib.parse.urlsplit(url).netloc
    except ValueError:
        return False


def _send_webhook(settings: Settings, subject: str, body: str) -> None:
    url = settings.webhook_url
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError("웹훅 주소는 http:// 또는 https:// 로 시작해야 한다")
    if _has_userinfo(url):
        # http.client 는 '사용자:암호@호스트' 를 오류 문장에 그대로 넣는다. 그 문장은 화면과 로그에 남는다
        raise ValueError("웹훅 주소에 계정·암호(사용자:암호@)를 넣지 않는다. 토큰은 주소의 경로나 쿼리에 둘 것")
    request = urllib.request.Request(
        url,
        data=json.dumps({"text": f"{subject}\n{body}"}, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json; charset=utf-8"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=15) as response:  # noqa: S310 - 주소 형식 확인함
        if response.status >= 300:
            raise OSError(f"웹훅 응답 코드 {response.status}")


def _redact(settings: Settings, text: str) -> str:
    """오류 문장에서 웹훅 주소(토큰이 들어 있을 수 있다)와 메일 암호를 가린다."""
    secrets_found = []
    if settings.webhook_url:
        secrets_found.append(settings.webhook_url)
        try:
            parts = urllib.parse.urlsplit(settings.webhook_url)
        except ValueError:
            parts = None
        if parts is not None:
            path = parts.path + (f"?{parts.query}" if parts.query else "")
            if len(path) > 1:
                secrets_found.append(path)  # http.client 는 요청 경로를 오류 문장에 넣기도 한다
            if "@" in parts.netloc:
                secrets_found.append(parts.netloc)
                if parts.password:
                    secrets_found.append(parts.password)
    if settings.smtp_password:
        secrets_found.append(settings.smtp_password)
    for secret in sorted(secrets_found, key=len, reverse=True):
        text = text.replace(secret, "[가림]")
    return text


def deliver(settings: Settings, channel: str, subject: str, body: str, *, what: str) -> str | None:
    """한 경로로 보낸다. 실패하면 (가린) 오류 문장, 성공하면 None. 결과를 컨테이너 로그에 남긴다.

    what 은 로그에 남길 설명 ('알림 3건 (a.x, b.x, c.x)', '시험 알림 (admin)').
    받는 사람, 웹훅 주소, 암호는 로그에 남기지 않는다.
    """
    sender = _send_mail if channel == "mail" else _send_webhook
    try:
        sender(settings, subject, body)
    except Exception as exc:
        text = _mail_error_text(exc) if channel == "mail" else f"{type(exc).__name__}: {exc}"
        error = _redact(settings, text)
        log.error("알림 발송 실패 [%s] %s: %s", channel, what, error)
        return error
    log.info("알림 발송 [%s] %s", channel, what)
    return None


def send_each(settings: Settings, subject: str, body: str, *, what: str = "알림") -> dict[str, str | None]:
    """설정된 모든 경로로 보낸다. {경로: 오류 문장 또는 None}"""
    return {name: deliver(settings, name, subject, body, what=what) for name in channels(settings)}


def send(settings: Settings, subject: str, body: str) -> list[str]:
    """설정된 모든 경로로 보낸다. 실패한 경로의 오류 문장 목록을 돌려준다."""
    return [f"{name}: {error}" for name, error in send_each(settings, subject, body).items() if error]


def compose(settings: Settings, pending: list[Alert], open_total: int) -> tuple[str, str]:
    subject = f"[인증서 배포 허브] 새 알림 {len(pending)}건"
    lines = [f"- [{KIND_LABELS.get(a.kind, a.kind)}] {a.subject}: {a.message}" for a in pending]
    lines.append("")
    lines.append(f"현재 열린 알림: 총 {open_total}건")
    if settings.hub_url:
        lines.append(settings.hub_url.rstrip("/") + "/alerts")
    return subject, "\n".join(lines)


def _alerts_text(subjects: list[str]) -> str:
    shown = ", ".join(subjects[:5])
    more = f" 외 {len(subjects) - 5}건" if len(subjects) > 5 else ""
    return f"알림 {len(subjects)}건 ({shown}{more})"


def _record(alert: Alert, channel: str, at: datetime, error: str | None) -> None:
    if error:
        setattr(alert, f"{channel}_error", error)
    else:
        setattr(alert, f"{channel}_sent_at", at)
        setattr(alert, f"{channel}_error", None)


def _settle(alert: Alert, active: list[str]) -> None:
    """지금 설정된 경로로 모두 보냈으면 notified_at 을 적고, 아니면 남은 경로의 오류를 요약한다."""
    sent = [getattr(alert, f"{name}_sent_at") for name in active]
    if all(sent):
        alert.notified_at, alert.notify_error = max(sent), None
        return
    errors = [
        f"{name}: {getattr(alert, f'{name}_error')}"
        for name in active
        if getattr(alert, f"{name}_sent_at") is None and getattr(alert, f"{name}_error")
    ]
    if errors:
        alert.notify_error = "; ".join(errors)


def notify_pending(settings: Settings) -> list[str]:
    """아직 보내지 않은 열린 알림을 경로마다 한 통으로 묶어 보낸다. 실패한 경로 이름을 돌려준다.

    경로마다 따로 기록한다. 한 경로가 실패하면 다음 주기에 그 경로로만 다시 보낸다.
    보내는 일(네트워크)은 DB 트랜잭션 밖에서 한다 (SQLite 쓰기 잠금을 잡은 채 기다리지 않는다).
    """
    active = channels(settings)
    if not active:
        return []
    with db.session_scope() as sess:
        open_alerts = sess.scalars(
            select(Alert).where(Alert.resolved_at.is_(None)).order_by(Alert.kind, Alert.subject)
        ).all()
        unsent = [a for a in open_alerts if a.notified_at is None]
        for alert in unsent:
            _settle(alert, active)  # 실패하던 경로를 설정에서 뺐으면 남은 경로로 이미 보낸 알림은 끝난다
        batches = []
        for name in active:
            pending = [a for a in unsent if a.notified_at is None and getattr(a, f"{name}_sent_at") is None]
            if pending:
                subject, body = compose(settings, pending, len(open_alerts))
                batches.append(
                    (name, [a.id for a in pending], _alerts_text([a.subject for a in pending]), subject, body)
                )
    outcomes = [
        (name, ids, deliver(settings, name, subject, body, what=what), utcnow())
        for name, ids, what, subject, body in batches
    ]
    if outcomes:
        with db.session_scope() as sess:
            touched = {}
            for name, ids, error, at in outcomes:
                for alert_id in ids:
                    alert = sess.get(Alert, alert_id)
                    if alert is not None:
                        _record(alert, name, at, error)
                        touched[alert_id] = alert
            for alert in touched.values():
                _settle(alert, active)
    return [name for name, _ids, error, _at in outcomes if error]


def mail_warnings(settings: Settings) -> list[str]:
    """메일 설정에서 운영자가 알아야 할 점 (네트워크를 쓰지 않는다). 메일 경로가 없으면 []."""
    if "mail" not in channels(settings):
        return []
    found = []
    tls = _uses_tls(settings)
    value = settings.smtp_cert_validation
    if value not in ("", "validate", "ignore"):
        found.append(f"CERTHUB_SMTP_CERT_VALIDATION 값({value})을 모른다. 인증서는 검증한다 (validate 또는 ignore)")
    if settings.smtp_starttls and settings.smtp_ssl:
        found.append("CERTHUB_SMTP_STARTTLS 와 CERTHUB_SMTP_SSL 이 모두 1 이다. SSL(처음부터 TLS)로 보낸다")
    if settings.smtp_user and not tls:
        found.append("CERTHUB_SMTP_USER 가 있는데 TLS 를 켜지 않았다. TLS 없이는 로그인하지 않으므로 메일이 모두 실패한다")
    if tls and not _verify_cert(settings):
        found.append(
            "메일 서버 인증서를 검증하지 않는다 (CERTHUB_SMTP_CERT_VALIDATION=ignore). 가로챈 서버가 알림 메일을 "
            "받거나 바꾸거나 버릴 수 있다. 임시 조치로만 쓴다"
        )
        if settings.smtp_user:
            found.append("인증서 검증을 끈 채로는 로그인하지 않으므로 메일이 모두 실패한다 (CERTHUB_SMTP_USER)")
    if not tls and (settings.smtp_ca_file or not _verify_cert(settings)):
        found.append("CERTHUB_SMTP_CA_FILE·CERTHUB_SMTP_CERT_VALIDATION 은 STARTTLS·SSL 을 켤 때만 쓴다")
    if tls and _verify_cert(settings) and settings.smtp_ca_file and not os.access(settings.smtp_ca_file, os.R_OK):
        found.append(f"CA 파일을 읽을 수 없다: {settings.smtp_ca_file} (메일 발송이 실패한다)")
    if tls and _verify_cert(settings):
        try:
            ipaddress.ip_address(settings.smtp_host)
        except ValueError:
            pass
        else:
            found.append(
                "CERTHUB_SMTP_HOST 가 IP 주소다. 메일 서버 인증서에 그 IP 가 없으면 검증에 실패하므로 "
                "인증서에 적힌 DNS 이름을 쓴다"
            )
    return found


def webhook_warnings(settings: Settings) -> list[str]:
    """웹훅 설정에서 운영자가 알아야 할 점. 주소 자체는 넣지 않는다 (토큰이 들어 있을 수 있다)."""
    if "webhook" not in channels(settings):
        return []
    found = []
    if not settings.webhook_url.lower().startswith(("http://", "https://")):
        found.append("CERTHUB_WEBHOOK_URL 은 http:// 또는 https:// 로 시작해야 한다. 웹훅 발송이 모두 실패한다")
    if _has_userinfo(settings.webhook_url):
        found.append(
            "CERTHUB_WEBHOOK_URL 에 계정·암호(사용자:암호@)가 들어 있다. 이런 주소로는 보내지 않으므로 웹훅 발송이 "
            "모두 실패한다. 토큰은 주소의 경로나 쿼리에 둔다"
        )
    return found


def setting_warnings(settings: Settings) -> list[str]:
    """알림 화면과 시작 로그에 보여 줄 알림 경로 설정 경고."""
    return [f"메일 설정: {w}" for w in mail_warnings(settings)] + [
        f"웹훅 설정: {w}" for w in webhook_warnings(settings)
    ]


def channel_summary(settings: Settings) -> list[str]:
    """화면·로그용 알림 경로 설명. 웹훅 주소와 받는 사람은 넣지 않는다."""
    found = []
    if "mail" in channels(settings):
        parts = [f"{settings.smtp_host}:{settings.smtp_port}"]
        if _uses_tls(settings):
            parts.append("SSL" if settings.smtp_ssl else "STARTTLS")
            if _verify_cert(settings):
                parts.append("인증서 검증" + (", CA 파일" if settings.smtp_ca_file else ""))
            else:
                parts.append("인증서 검증 안 함")
        else:
            parts.append("암호화 없음")
        if settings.smtp_user:
            parts.append("로그인")
        found.append(f"메일 ({', '.join(parts)})")
    if "webhook" in channels(settings):
        found.append("웹훅")
    return found


def log_settings(settings: Settings) -> None:
    """허브가 시작할 때 알림 설정을 로그에 남긴다."""
    summary = channel_summary(settings)
    log.info("알림 경로: %s", ", ".join(summary) if summary else "없음 (화면에만 표시)")
    for warning in setting_warnings(settings):
        log.warning("%s", warning)
    if "mail" in channels(settings) and _uses_tls(settings):
        try:
            smtp_tls_context(settings)
        except MailConfigError as exc:
            log.error("메일 TLS 설정 오류, 메일 발송이 실패한다: %s", exc)


# ---------- 점검 주기 ----------

def run_cycle(settings: Settings) -> str:
    """점검 한 주기를 실행하고 결과 요약 문장을 돌려준다."""
    if deployer.shutting_down():
        return "허브 종료 중이라 점검하지 않았다."
    if not _cycle_lock.acquire(blocking=False):
        return "이미 점검이 진행 중이다."
    try:
        deployer.scan_targets(settings)
        with db.session_scope() as sess:
            # 진행 중과 승인 대기를 한 번에 읽는다. 따로 읽으면 그 사이 다음 단계 진행이 확정될 때 둘 다 보지 못해,
            # 승인 대기 배포가 이미 바꾼 서버를 불일치로 알린다.
            open_deps = sess.scalars(
                select(Deployment)
                .where(Deployment.status.in_(("running", "cancelling", "held")))
                .order_by(Deployment.id)
            ).all()
            if any(d.status != "held" for d in open_deps):
                # 배포 도중에는 서버마다 인증서가 달라 불일치가 정상이다.
                return "배포가 진행 중이라 알림 판단은 건너뛰었다."
            # 승인 대기(held)는 건너뛰지 않는다: 며칠 갈 수 있어 그동안 만료·접속 불가 알림이 멈추면 안 된다.
            now = utcnow()
            conditions = evaluate(sess, now, hold_alert_hours=settings.hold_alert_hours, held=open_deps)
            opened, closed = sync_alerts(sess, conditions, now)
        failed = notify_pending(settings)
        summary = f"점검 완료: 새 알림 {opened}건, 해소 {closed}건"
        if failed:
            summary += f", 발송 실패: {', '.join(failed)}"
        return summary
    finally:
        _cycle_lock.release()


def cycle_running() -> bool:
    """점검이 도는 중인가 (자동·수동). 화면에 '점검 중'을 보이는 데만 쓴다."""
    return _cycle_lock.locked()


def run_cycle_logged(settings: Settings) -> None:
    """화면의 '지금 전체 점검' (스레드에서 실행). 결과를 컨테이너 로그에 남긴다."""
    try:
        log.info("수동 점검: %s", run_cycle(settings))
    except Exception:
        log.exception("수동 점검 중 오류")


def start_scheduler(settings: Settings) -> threading.Event | None:
    """자동 점검 스레드를 시작한다. 멈추려면 돌려받은 Event 를 set 한다."""
    if settings.scan_interval_min <= 0:
        return None
    stop = threading.Event()

    def loop() -> None:
        if stop.wait(settings.scan_initial_delay):
            return
        while True:
            try:
                summary = run_cycle(settings)
                log.info("자동 점검: %s", summary)
                with db.session_scope() as sess:
                    db.audit(sess, "system", "monitor.cycle", summary)
            except Exception as exc:  # 스케줄러는 어떤 오류에도 죽지 않아야 한다
                log.exception("자동 점검 중 오류")
                try:
                    with db.session_scope() as sess:
                        db.audit(sess, "system", "monitor.error", f"{type(exc).__name__}: {exc}")
                except Exception:
                    pass
            if stop.wait(settings.scan_interval_min * 60):
                return

    threading.Thread(target=loop, name="monitor", daemon=True).start()
    return stop
