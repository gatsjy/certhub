"""관리 콘솔 (첫 화면 /) 과 그 화면이 쓰는 읽기 API (/api/...).

콘솔은 static/console.js 가 그린다. 자료는 여기의 GET /api/... 에서 읽고, 바꾸는 일(업로드, 배포, 승인, 대상·접속 계정
저장 따위)은 기존 화면의 양식과 같은 POST 경로로 보낸다. 검사·권한·CSRF·차례 잠금·본문 크기 제한·감사 기록이 한 곳에만
있게 하기 위해서다. 다른 것은 답의 모양뿐이다:

- 요청의 Accept 에 application/json 이 있으면 (wants_json) 303 이동과 안내 문구(flash) 대신
  {"ok", "messages": [[종류, 문구]], "location"} 을 JSON 으로 준다. ok 는 오류 문구가 없다는 뜻이다.
- 로그인이 없거나 끝났으면 401, 권한이 없으면 403, 본문이 크면 413 을 {"detail": 문구} 로 준다.
- 이 답에는 세션 쿠키를 다시 쓰지 않는다. 콘솔은 뒤에서 되풀이해 물으므로, 늦게 온 옛 답의 쿠키가 다른 탭에서 방금 한
  로그인이나 로그아웃을 되돌리지 않게 한다.

API 는 읽기만 한다. 비밀값(개인키, 접속 암호)은 어떤 답에도 없다. 배포 기록 글자는 기존 경로(/deployments/{번호}/log/{번호})로
읽는다 (logsafe 로 가린 것).
"""
# from __future__ import annotations 를 쓰지 않는다: 라우트의 번호 형식(db_id)은 register 가 받는 값이라, 주석이 글자로
# 남으면 FastAPI 가 찾지 못한다 (부를 때 500).
import functools
import re
from datetime import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import func, select
from sqlalchemy.orm import defer, joinedload, selectinload
from starlette.datastructures import MutableHeaders

from . import db, deployer, listing, logsafe, monitor, scripts, status
from . import targets as target_rules
from .certs import MAX_UPLOAD_BYTES, cert_names, fingerprint_sha256, names_cover
from .models import Alert, CertVersion, Credential, Deployment, DeploymentResult, Target, utcnow
from .secheaders import CONSOLE_CONTENT_SECURITY_POLICY

# 목록에 한 번에 싣는 인증서 버전 수. 넘으면 화면이 전체 수와 함께 알리고 나머지는 /certs (쪽 나눔)에서 본다.
VERSIONS_MAX = 200
# 알림 화면의 줄 수 (기존 알림 화면과 같다)
ALERTS_MAX = 300

# 로그인·로그아웃은 쿠키를 써야 하므로 늘 보통 화면으로 답한다
_NEVER_JSON = frozenset({"/login", "/logout"})


# ---------- JSON 답 ----------

def wants_json(scope) -> bool:
    """콘솔이 보낸 요청인가: /api/ 아래이거나 Accept 에 application/json 이 있다 (브라우저의 화면 이동에는 없다)."""
    path = scope["path"]
    if path.startswith("/api/"):
        return True
    if path in _NEVER_JSON:
        return False
    return any(
        name.lower() == b"accept" and b"application/json" in value.lower() for name, value in scope.get("headers") or ()
    )


def add_message(request: Request, kind: str, text: str) -> None:
    """JSON 답에 담을 안내 문구. 세션 쿠키에 넣지 않는다."""
    if not hasattr(request.state, "messages"):
        request.state.messages = []
    request.state.messages.append([kind, text])


def _messages(scope) -> list:
    return (scope.get("state") or {}).get("messages", [])


def refusal(scope, status_code: int, fallback: str) -> JSONResponse:
    """로그인 필요(401)·권한 없음(403)·본문 초과(413)의 JSON 답. 라우트가 남긴 문구가 있으면 그것을 쓴다."""
    texts = [text for _, text in _messages(scope)]
    return JSONResponse({"detail": " ".join(texts) or fallback}, status_code=status_code)


class JsonReplyMiddleware:
    """wants_json 요청의 답을 바꾼다: 303 이동은 JSON 으로, Set-Cookie 는 뺀다. SessionMiddleware 바깥에 둔다."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not wants_json(scope):
            await self.app(scope, receive, send)
            return
        replaced = False

        async def reply(message):
            nonlocal replaced
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                if message["status"] == 303:
                    replaced = True
                    messages = _messages(scope)
                    await JSONResponse({
                        "ok": all(kind != "error" for kind, _ in messages),
                        "messages": messages,
                        "location": headers.get("location", ""),
                    })(scope, receive, send)
                    return
                if "set-cookie" in headers:
                    del headers["set-cookie"]
            elif replaced:
                return
            await send(message)

        await self.app(scope, receive, reply)


# ---------- 글꼴 (있을 때만) ----------

FONT_DIR = Path(__file__).parent / "static" / "fonts"
# 이 이름으로 static/fonts/ 에 두면 다음 시작부터 쓴다. 없으면 PC 의 글꼴로 보인다. git 에는 올리지 않는다 (fonts/README.txt).
_FONTS = (
    ("Pretendard Variable", "45 920", ("Pretendard Variable",), "PretendardVariable.woff2"),
    ("JetBrains Mono", "100 800", ("JetBrains Mono", "JetBrainsMono-Regular"), "JetBrainsMono-Regular.woff2"),
)


def load_fonts(folder: Path = FONT_DIR) -> dict[str, bytes]:
    """static/fonts/ 에 있는 글꼴 파일 {이름: 내용}. 정해진 이름만 읽는다."""
    found = {}
    for *_, filename in _FONTS:
        try:
            found[filename] = (folder / filename).read_bytes()
        except OSError:
            continue
    return found


def fonts_css(fonts: dict[str, bytes]) -> bytes:
    """글꼴 선언. 파일이 없는 글꼴은 주소를 적지 않는다 (적으면 화면을 열 때마다 404 가 난다)."""
    blocks = []
    for family, weight, names, filename in _FONTS:
        sources = [f'local("{name}")' for name in names]
        if filename in fonts:
            sources.append(f'url("/static/fonts/{filename}") format("woff2")')
        blocks.append(
            f'@font-face {{ font-family: "{family}"; font-weight: {weight}; font-display: swap; '
            f'src: {", ".join(sources)}; }}\n'
        )
    return "".join(blocks).encode("utf-8")


# ---------- 인증서 내용 ----------

_CURVES = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}


def _common_name(name: x509.Name) -> str:
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(attrs[0].value) if attrs else name.rfc4514_string()


def _key_label(cert: x509.Certificate) -> str:
    try:
        key = cert.public_key()
    except Exception:  # 이 라이브러리가 모르는 키 (체인의 CA). 화면은 나머지를 보인다
        return "-"
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA {key.key_size}"
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"ECDSA {_CURVES.get(key.curve.name, key.curve.name)}"
    return type(key).__name__.removesuffix("PublicKey").lstrip("_") or "-"


def _colon_hex(number: int) -> str:
    text = f"{number:X}"
    text = text.zfill(len(text) + len(text) % 2)
    return ":".join(text[i:i + 2] for i in range(0, len(text), 2))


def _iso(value: datetime | None) -> str | None:
    """DB 의 시각(UTC, 시간대 정보 없음)을 화면이 읽는 글자로. 화면이 한국 시간으로 바꿔 보인다."""
    return value.isoformat(timespec="milliseconds") + "Z" if value is not None else None


def _cert_info(cert: x509.Certificate) -> dict:
    return {
        "name": _common_name(cert.subject),
        "subject": cert.subject.rfc4514_string(),
        "issuer": _common_name(cert.issuer),
        "issuer_dn": cert.issuer.rfc4514_string(),
        "root": cert.issuer == cert.subject,
        "key": _key_label(cert),
        "signature": getattr(cert.signature_algorithm_oid, "_name", "") or cert.signature_algorithm_oid.dotted_string,
        "serial": _colon_hex(cert.serial_number),
        "not_before": _iso(cert.not_valid_before_utc.replace(tzinfo=None)),
        "not_after": _iso(cert.not_valid_after_utc.replace(tzinfo=None)),
        "fp": fingerprint_sha256(cert.public_bytes(Encoding.DER)),
    }


@functools.lru_cache(maxsize=VERSIONS_MAX + 56)
def chain_info(fullchain_pem: str) -> tuple[dict, ...]:
    """저장한 fullchain 의 인증서들 (서버 인증서가 처음). 읽을 수 없으면 빈 값 (DB 를 직접 고친 행도 목록은 보인다).

    인증서 내용은 바뀌지 않으므로 되풀이해 묻는 목록(/api/state)에서 다시 풀지 않는다.
    """
    try:
        return tuple(_cert_info(cert) for cert in x509.load_pem_x509_certificates(fullchain_pem.encode("ascii")))
    except ValueError:  # UnicodeEncodeError 포함
        return ()


def _pem_filename(cn: str) -> str:
    """내려받는 파일 이름. 머리글에 들어가므로 영문·숫자·점·하이픈만 남긴다."""
    stem = re.sub(r"[^A-Za-z0-9.-]+", "_", cn.replace("*", "wildcard")).strip("._")[:100]
    return f"{stem or 'certificate'}.fullchain.pem"


# ---------- 줄 만들기 ----------

def _version_row(version: CertVersion, serving: dict[str, int], last: dict[int, dict]) -> dict:
    chain = chain_info(version.fullchain_pem)
    leaf = chain[0] if chain else {}
    return {
        "id": version.id, "cn": version.cn, "sans": version.sans,
        "not_before": _iso(version.not_before), "not_after": _iso(version.not_after),
        "fp": version.fp_sha256, "issuer": leaf.get("issuer", "-"), "key": leaf.get("key", "-"),
        "serial": leaf.get("serial", ""), "warnings": version.warnings,
        "uploaded_by": version.uploaded_by, "uploaded_at": _iso(version.uploaded_at),
        "serving": serving.get(version.fp_sha256, 0), "last": last.get(version.id),
    }


def _serving(sess) -> dict[str, int]:
    """지문마다 지금 그 인증서를 제공하는 대상 수. 접속 오류인 대상은 세지 않는다 (마지막으로 본 값이다)."""
    counts: dict[str, int] = {}
    for fp, error in sess.execute(select(Target.last_served_fp, Target.last_check_error)):
        if fp and not error:
            counts[fp] = counts.get(fp, 0) + 1
    return counts


def _last_deployments(sess) -> dict[int, dict]:
    """버전마다 가장 최근 배포 {버전 번호: {"id", "status"}}. 쿼리 한 번이다."""
    newest = select(func.max(Deployment.id)).group_by(Deployment.version_id)
    return {
        version_id: {"id": dep_id, "status": state}
        for version_id, dep_id, state in sess.execute(
            select(Deployment.version_id, Deployment.id, Deployment.status).where(Deployment.id.in_(newest))
        )
    }


# 화면에 보이는 대상 설정. params 에는 시험용 값(simulate_fail)도 있을 수 있어 아는 것만 보낸다.
_PARAMS = ("cert_path", "key_path", "cert_service", "cert_test_cmd", "iis_site", "pfx_legacy", "script")


def _params(target: Target) -> dict:
    stored = target_rules.stored_params(target) or {}
    shown = {key: stored[key] for key in _PARAMS if isinstance(stored.get(key), (str, bool))}
    if isinstance(stored.get("values"), dict):  # 스크립트에 넘기는 값. 암호는 이름뿐이다
        shown["values"] = {str(k): str(v) for k, v in stored["values"].items()}
    return shown


def _script_row(script: scripts.Script, used: int) -> dict:
    """params 의 default 는 관리자가 정한 것을 입힌 값, file_default 는 머리말의 값이다."""
    setting = script.setting
    return {
        "enabled": setting.enabled, "unfit": script.unfit,
        "setting": {
            "defaults": dict(setting.defaults), "run_timeout": setting.run_timeout, "verify_wait": setting.verify_wait,
            "rev": setting.rev, "by": setting.by, "at": _iso(setting.at),
        },
        "name": script.name, "title": script.title, "problem": script.problem, "used": used,
        "sha256": script.sha256, "modified": _iso(script.modified), "content": script.content,
        "params": [
            {"name": p.name, "kind": p.kind, "label": p.label, "help": p.help, "dirs": p.dirs, "ext": p.ext,
             "values": p.values, "default": p.default, "file_default": p.file_default, "optional": p.optional}
            for p in script.params
        ],
    }


def _target_row(row: listing.TargetRow, policy, names) -> dict:
    t = row.target
    return {
        "id": t.id, "name": t.name, "host": t.host, "port": t.port, "type": t.type, "stage": t.stage,
        "enabled": bool(t.enabled), "credential": t.credential.name if t.credential else None,
        "state": row.state, "version": row.version, "fp": t.last_served_fp,
        "not_after": _iso(t.last_served_not_after), "checked_at": _iso(t.last_check_at), "error": t.last_check_error,
        "params": _params(t), "problems": target_rules.target_violations(t, policy),
        "covered": names_cover(names, str(t.name)) if names is not None else None,
    }


def _hold(dep: Deployment) -> dict | None:
    hold = deployer.hold_status(dep)
    return {**hold, "since": _iso(dep.held_at)} if hold else None


def _deployment_row(dep: Deployment, tally: dict[str, int], scope: str) -> dict:
    return {
        "id": dep.id, "version_id": dep.version_id, "started_by": dep.started_by, "status": dep.status,
        "message": dep.message, "started_at": _iso(dep.started_at), "finished_at": _iso(dep.finished_at),
        "retry_of": dep.retry_of, "stage_approval": bool(dep.stage_approval), "scope": scope, "tally": tally,
    }


def _deployment_rows(sess, deployments) -> list[dict]:
    tallies = listing.result_tallies(sess, [d.id for d in deployments])
    scopes = listing.scope_labels(deployments, tallies)
    return [_deployment_row(d, tallies.get(d.id, {}), scopes[d.id]) for d in deployments]


def _with_results():
    """배포를 결과 행과 함께 읽되 기록 글자(log, 줄마다 20만 자까지)는 읽지 않는다. 진행 중에는 2초마다 묻는다."""
    return selectinload(Deployment.results).defer(DeploymentResult.log)


def _alert_row(alert: Alert, channels: list[str], target_ids: dict[str, int]) -> dict:
    sent = []
    for channel in channels:
        at = getattr(alert, f"{channel}_sent_at") or alert.notified_at
        sent.append({
            "channel": monitor.CHANNEL_NAMES.get(channel, channel), "at": _iso(at),
            "error": None if at else getattr(alert, f"{channel}_error"),
        })
    return {
        "id": alert.id, "kind": alert.kind, "label": monitor.KIND_LABELS.get(alert.kind, alert.kind),
        "subject": alert.subject, "message": alert.message, "first_seen": _iso(alert.first_seen),
        "resolved_at": _iso(alert.resolved_at), "sent": sent,
        # 제목이 지금 대상 이름과 같은 알림만 대상으로 잇는다
        "target_id": target_ids.get(alert.subject) if alert.kind in listing.TARGET_ALERT_KINDS else None,
    }


# ---------- 라우트 ----------

def register(app: FastAPI, *, fonts, templates, current_user, reader, csrf_token, csrf_known, redirect, db_id) -> None:
    """콘솔 화면과 읽기 API 를 앱에 붙인다. 로그인·역할 확인과 CSRF 토큰은 main 의 것을 그대로 받는다."""
    settings = app.state.settings
    policy = target_rules.policy(settings)

    @app.get("/static/fonts/{name}")
    def font_file(name: str):
        if name not in fonts:
            raise HTTPException(404)
        return Response(fonts[name], media_type="font/woff2", headers={"Cache-Control": "private, max-age=86400"})

    @app.get("/")
    def console_page(request: Request, user: dict = Depends(current_user)):
        # 전에는 / 가 현황이었다. 거르기가 붙은 옛 즐겨찾기(/?state=old)는 그 화면으로 보낸다 (아는 값만).
        old = listing.target_filter(request.query_params).query
        if old:
            return redirect(f"/status?{old}")
        return templates.TemplateResponse(
            request, "console.html",
            {"csrf": csrf_token(request), "flashes": request.session.pop("flash", []), "user": user},
            headers={"Content-Security-Policy": CONSOLE_CONTENT_SECURITY_POLICY},
        )

    @app.get("/api/state")
    def api_state(request: Request, user: dict = Depends(current_user)):
        """화면이 되풀이해 읽는 것: 나, 허브 상태, 인증서 버전, 대상과 지금 상태, 최근 배포, 열린 알림 수."""
        with db.session_scope() as sess:
            versions = sess.scalars(
                select(CertVersion).options(defer(CertVersion.key_enc))
                .order_by(CertVersion.id.desc()).limit(VERSIONS_MAX)
            ).all()
            latest = versions[0] if versions else None
            names = cert_names(latest.fullchain_pem, latest.sans, latest.cn) if latest is not None else None
            target_list = sess.scalars(
                select(Target).options(joinedload(Target.credential)).order_by(Target.stage, Target.name)
            ).all()
            rows = listing.target_rows(target_list, latest, status.fp_versions(sess))
            deployments = sess.scalars(
                select(Deployment).order_by(Deployment.id.desc()).limit(listing.PAGE_SIZE)
            ).all()
            held = sess.scalars(
                select(Deployment).options(_with_results())
                .where(Deployment.status == "held").order_by(Deployment.id)
            ).all()
            serving, last = _serving(sess), _last_deployments(sess)
            stopping = deployer.shutting_down()
            return JSONResponse({
                "now": _iso(utcnow()),
                "csrf": csrf_known(request),
                "me": {"name": user["username"], "role": user["role"]},
                "hub": {
                    "simulate": settings.executor == "simulate", "batch": settings.batch_size,
                    "approval": bool(settings.stage_approval_default), "scan_interval": settings.scan_interval_min,
                    "scanning": monitor.cycle_running(), "max_file": MAX_UPLOAD_BYTES,
                    "max_selected": deployer.MAX_SELECTED,
                    "stopping": stopping, "stop_left": deployer.shutdown_seconds_left() if stopping else None,
                    "draining": deployer.active_deployments() if stopping else [],
                },
                "latest_id": latest.id if latest is not None else None,
                "versions": [_version_row(v, serving, last) for v in versions],
                "versions_total": sess.scalar(select(func.count()).select_from(CertVersion)) or 0,
                "targets": [_target_row(row, policy, names) for row in rows],
                "deployments": _deployment_rows(sess, deployments),
                "deployments_total": sess.scalar(select(func.count()).select_from(Deployment)) or 0,
                "held": [{"id": d.id, "version_id": d.version_id, **_hold(d)} for d in held],
                "alerts_open": sess.scalar(
                    select(func.count()).select_from(Alert).where(Alert.resolved_at.is_(None))
                ) or 0,
            })

    @app.get("/api/versions/{version_id}")
    def api_version(version_id: db_id, user: dict = Depends(current_user)):
        """인증서 한 버전: 체인, 덮지 않는 배포 포함 대상, 그 버전의 배포."""
        with db.session_scope() as sess:
            version = sess.get(CertVersion, version_id, options=[defer(CertVersion.key_enc)])
            if version is None:
                raise HTTPException(404)
            enabled = sess.scalars(
                select(Target).where(Target.enabled.is_(True)).order_by(Target.stage, Target.name)
            ).all()
            deployments = sess.scalars(
                select(Deployment).where(Deployment.version_id == version_id)
                .order_by(Deployment.id.desc()).limit(listing.PAGE_SIZE)
            ).all()
            return JSONResponse({
                **_version_row(version, _serving(sess), _last_deployments(sess)),
                "thumb_sha1": version.thumb_sha1,
                "chain": chain_info(version.fullchain_pem),
                "uncovered": [t.id for t in deployer.uncovered_targets(version, enabled)],
                "deployments": _deployment_rows(sess, deployments),
            })

    @app.get("/certs/{version_id}/fullchain.pem")
    def version_fullchain(version_id: db_id, user: dict = Depends(current_user)):
        """서버 인증서와 중간 인증서 (서버가 접속하는 누구에게나 보내는 공개 내용). 개인키는 주지 않는다."""
        with db.session_scope() as sess:
            row = sess.execute(
                select(CertVersion.cn, CertVersion.fullchain_pem).where(CertVersion.id == version_id)
            ).first()
        if row is None:
            raise HTTPException(404)
        return Response(
            logsafe.redact_private_keys(row.fullchain_pem), media_type="application/x-pem-file",
            headers={"Content-Disposition": f'attachment; filename="{_pem_filename(row.cn)}"'},
        )

    @app.get("/api/deployments")
    def api_deployments(request: Request, user: dict = Depends(current_user)):
        """배포 기록 한 쪽 (최신순, listing.PAGE_SIZE 건). /api/state 에는 첫 쪽만 있다."""
        with db.session_scope() as sess:
            page = listing.paginate(
                sess.scalar(select(func.count()).select_from(Deployment)) or 0,
                listing.page_number(request.query_params),
            )
            deployments = sess.scalars(
                select(Deployment).order_by(Deployment.id.desc()).offset(page.offset).limit(page.size)
            ).all()
            return JSONResponse({
                "rows": _deployment_rows(sess, deployments), "page": page.number, "pages": page.pages,
                "total": page.total,
            })

    @app.get("/api/deployments/{dep_id}")
    def api_deployment(dep_id: db_id, user: dict = Depends(current_user)):
        """배포 한 건: 대상별 결과(기록 글자는 빼고 있는지만), 승인 대기, 다시 배포할 수 있는지."""
        with db.session_scope() as sess:
            dep = sess.scalar(select(Deployment).options(_with_results()).where(Deployment.id == dep_id))
            if dep is None:
                raise HTTPException(404)
            tally: dict[str, int] = {}
            for res in dep.results:
                tally[res.status] = tally.get(res.status, 0) + 1
            logged = set(sess.scalars(
                select(DeploymentResult.id)
                .where(DeploymentResult.deployment_id == dep_id, DeploymentResult.log != "")
            ))
            ids = {res.target_id for res in dep.results if res.target_id is not None}
            # 번호와 이름이 모두 같을 때만 지금 대상으로 잇는다 (SQLite 는 지운 번호를 다시 준다)
            current = {
                (tid, name) for tid, name in sess.execute(select(Target.id, Target.name).where(Target.id.in_(ids)))
            } if ids else set()
            return JSONResponse({
                **_deployment_row(dep, tally, status.scope_text(dep.scope, len(dep.results), dep.retry_of)),
                "cn": dep.version.cn,
                "hold": _hold(dep),
                "retry": deployer.retry_status(sess, dep),
                "retried_by": list(sess.scalars(
                    select(Deployment.id).where(Deployment.retry_of == dep_id).order_by(Deployment.id)
                )),
                "excluded": (dep.retry_excluded or "").splitlines(),
                "results": [
                    {
                        "id": r.id, "name": r.target_name, "stage": r.stage, "status": r.status,
                        "target_id": r.target_id if (r.target_id, r.target_name) in current else None,
                        "fp_before": r.fp_before, "fp_after": r.fp_after, "has_log": r.id in logged,
                        "started_at": _iso(r.started_at), "finished_at": _iso(r.finished_at),
                    }
                    for r in dep.results
                ],
            })

    @app.get("/api/targets/{target_id}")
    def api_target(target_id: db_id, user: dict = Depends(current_user)):
        """대상 한 대의 열린 알림과 배포 이력 (설정과 지금 상태는 /api/state 에 있다)."""
        with db.session_scope() as sess:
            target = sess.get(Target, target_id)
            if target is None:
                raise HTTPException(404)
            detail = listing.target_detail(sess, target)
            return JSONResponse({
                "id": target.id, "name": target.name,
                "alerts": [
                    {"label": monitor.KIND_LABELS.get(a.kind, a.kind), "message": a.message,
                     "first_seen": _iso(a.first_seen)}
                    for a in detail.alerts
                ],
                "history": [
                    {"deployment_id": r.deployment_id, "result_id": r.id, "version_id": version_id,
                     "status": r.status, "fp_before": r.fp_before, "fp_after": r.fp_after,
                     "has_log": bool(has_log), "at": _iso(r.finished_at or r.started_at)}
                    for r, version_id, has_log in detail.history
                ],
                "history_total": detail.history_total, "other_names": detail.other_names,
            })

    @app.get("/api/target-form")
    def api_target_form(user: dict = Depends(reader("admin", "operator"))):
        """대상 추가·수정 양식이 고르게 하는 것: 접속 계정, 허용된 명령·서비스·폴더. 저장할 수 있는 역할만."""
        with db.session_scope() as sess:
            credentials = [
                {"name": name, "kind": kind, "username": username}
                for name, kind, username in sess.execute(
                    select(Credential.name, Credential.kind, Credential.username).order_by(Credential.name)
                )
            ]
        return JSONResponse({
            "credentials": credentials, "scripts": [_script_row(s, 0) for s in policy.all_scripts()],
            "scripts_problem": policy.scripts_problem(),
            "test_cmds": {kind: list(cmds) for kind, cmds in policy.test_cmds.items()},
            "services": {kind: list(names) for kind, names in policy.services.items()},
            "defaults": target_rules._DEFAULTS, "cert_dirs": list(policy.cert_dirs),
            "path_rules": list(policy.path_rules), "csv_columns": list(target_rules.CSV_COLUMNS),
        })

    @app.get("/api/scripts")
    def api_scripts(user: dict = Depends(reader("admin", "operator"))):
        """허브 서버의 스크립트 폴더에 있는 배포 스크립트와 그 설정. 물을 때마다 새로 읽는다. 파일을 바꾸는 경로는 없다."""
        with db.session_scope() as sess:
            used = listing.script_use(sess, policy)[0]
        problem = policy.scripts_problem()
        return JSONResponse({
            "rows": [_script_row(s, used[s.name]) for s in policy.all_scripts()], "problem": problem,
            # 대상이 쓰고 있는데 폴더에 없는 것. 그 대상이 있으면 배포가 시작되지 않는다
            "missing": [] if problem else sorted(name for name in used if policy.script(name) is None),
            # 정하지 않았을 때의 시간과 정할 수 있는 범위 (초)
            "limits": {
                "run_timeout": settings.run_timeout, "run_range": scripts.RUN_TIMEOUT_RANGE, "room": scripts.RUN_ROOM,
                "verify_wait": scripts.VERIFY_WAIT, "wait_range": scripts.VERIFY_WAIT_RANGE,
            },
        })

    @app.get("/api/alerts")
    def api_alerts(user: dict = Depends(current_user)):
        channels = monitor.channels(settings)
        with db.session_scope() as sess:
            alerts = sess.scalars(
                select(Alert).order_by(Alert.resolved_at.is_not(None), Alert.id.desc()).limit(ALERTS_MAX)
            ).all()
            target_ids = {name: tid for name, tid in sess.execute(select(Target.name, Target.id))}
            return JSONResponse({
                "rows": [_alert_row(a, channels, target_ids) for a in alerts],
                "total": sess.scalar(select(func.count()).select_from(Alert)) or 0,
                "channels": monitor.channel_summary(settings), "warnings": monitor.setting_warnings(settings),
                "thresholds": sorted(monitor.THRESHOLDS, reverse=True), "hold_hours": settings.hold_alert_hours,
            })

    @app.get("/api/audit")
    def api_audit(user: dict = Depends(current_user)):
        with db.session_scope() as sess:
            return JSONResponse({
                "rows": [
                    {"id": e.id, "at": _iso(e.at), "user": shown, "action": e.action, "detail": e.detail}
                    for e, shown in listing.audit_entries(sess, user["role"])
                ],
                "max": listing.AUDIT_MAX,
            })

    @app.get("/api/credentials")
    def api_credentials(user: dict = Depends(reader("admin"))):
        """접속 계정 (관리자만). 암호는 있는지만 알린다."""
        with db.session_scope() as sess:
            used = dict(sess.execute(
                select(Target.credential_id, func.count()).group_by(Target.credential_id)
            ).all())
            secrets = listing.script_use(sess, policy)[1]
            return JSONResponse({"rows": [
                {"id": c.id, "name": c.name, "kind": c.kind, "username": c.username,
                 "has_secret": bool(c.secret_enc),
                 "used": secrets[c.name] if c.kind == "script" else used.get(c.id, 0),
                 "default_in": target_rules.secret_default_in(c.name, policy) if c.kind == "script" else []}
                for c in sess.scalars(select(Credential).order_by(Credential.name))
            ]})
