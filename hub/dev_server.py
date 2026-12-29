"""개발용 실행기: 시험 모드(simulate)로 허브를 띄우고, 비어 있으면 예시 데이터를 넣는다.

    python dev_server.py [포트]

- 서버에 실제로 접속하지 않는다.
- 데이터는 data-dev/ 에 따로 둔다 (운영 데이터와 섞이지 않는다).
- 처음 실행하면 시험용 관리자 계정을 만들고 data-dev/dev-login.txt 에 적어 둔다.
운영에서는 쓰지 않는다.
"""
from __future__ import annotations

import json
import os
import secrets
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

HUB_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(HUB_DIR))
os.environ.setdefault("CERTHUB_DATA_DIR", str(HUB_DIR / "data-dev"))
os.environ.setdefault("CERTHUB_EXECUTOR", "simulate")
os.environ.setdefault("CERTHUB_SECURE_COOKIES", "0")
os.environ.setdefault("CERTHUB_SCAN_INTERVAL_MIN", "0")  # 예시 서버는 가짜 주소라 자동 점검은 끈다

from sqlalchemy import select  # noqa: E402

from app import crypto, db  # noqa: E402
from app.certs import parse_upload  # noqa: E402
from app.config import load_settings  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models import CertVersion, Credential, Target, User  # noqa: E402

SAMPLE_TARGETS = [
    # (이름, 유형, 단계)
    ("test-web.example.internal", "nginx", 0),
    ("portal.example.internal", "nginx", 1),
    ("intranet.example.internal", "apache", 1),
    ("wiki.example.internal", "apache", 1),
    ("groupware.example.internal", "iis", 1),
    ("report.example.internal", "iis", 1),
    ("api.example.internal", "nginx", 2),
    ("core-app.example.internal", "iis", 5),
]


def _sample_certificate() -> tuple[bytes, bytes]:
    """시험용 루트 -> 와일드카드 인증서. (fullchain PEM, 개인키 PEM)"""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    now = datetime.now(timezone.utc)

    def build(subject, key, issuer, issuer_key, ca, days, sans=None):
        builder = (
            x509.CertificateBuilder()
            .subject_name(name(subject)).issuer_name(name(issuer))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        )
        if sans:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False
            )
        return builder.sign(issuer_key, hashes.SHA256())

    ca_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    ca = build("Dev Sample CA", ca_key, "Dev Sample CA", ca_key, True, 3650)
    leaf = build(
        "*.example.internal", leaf_key, "Dev Sample CA", ca_key, False, 90,
        ["*.example.internal", "example.internal"],
    )
    pem = serialization.Encoding.PEM
    return (
        leaf.public_bytes(pem) + ca.public_bytes(pem),
        leaf_key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
    )


def seed(settings) -> None:
    master = crypto.load_or_create_key(settings.master_key_file)
    with db.session_scope() as sess:
        if sess.scalar(select(User)) is not None:
            return
        password = secrets.token_urlsafe(18)
        sess.add(User(username="dev-admin", pw_hash=crypto.hash_password(password), role="admin"))
        login_file = settings.data_dir / "dev-login.txt"
        login_file.write_text(f"계정: dev-admin\n암호: {password}\n", encoding="utf-8")

        linux = Credential(name="linux-deploy", kind="ssh", username="certdeploy")
        windows = Credential(
            name="win-deploy", kind="winrm", username="certdeploy",
            secret_enc=crypto.encrypt(master, secrets.token_urlsafe(18).encode(), b"credential.secret"),
        )
        sess.add_all([linux, windows])
        sess.flush()
        for index, (name, kind, stage) in enumerate(SAMPLE_TARGETS):
            if kind == "iis":
                params, cred = {"iis_site": "Default Web Site", "pfx_legacy": False}, windows
            else:
                service = "nginx" if kind == "nginx" else "httpd"
                params = {
                    "cert_path": f"/etc/{service}/ssl/site.fullchain.pem",
                    "key_path": f"/etc/{service}/ssl/site.key",
                    "cert_service": service,
                    "cert_test_cmd": "nginx -t" if kind == "nginx" else "apachectl configtest",
                }
                cred = linux
            sess.add(Target(
                name=name, host=f"10.0.0.{11 + index}", port=443, type=kind, stage=stage,
                credential_id=cred.id, params_json=json.dumps(params),
            ))

        fullchain, key = _sample_certificate()
        bundle = parse_upload(cert_data=fullchain, key_data=key)
        sess.add(CertVersion(
            cn=bundle.cn, sans_json=json.dumps(bundle.sans), not_before=bundle.not_before,
            not_after=bundle.not_after, fp_sha256=bundle.fp_sha256, thumb_sha1=bundle.thumb_sha1,
            fullchain_pem=bundle.fullchain_pem.decode("ascii"),
            key_enc=crypto.encrypt(master, bundle.key_pem, b"cert_version.key"),
            warnings_json=json.dumps(bundle.warnings, ensure_ascii=False), uploaded_by="dev-admin",
        ))
    print(f"예시 데이터를 넣었다. 로그인 정보: {login_file}")


def main() -> None:
    import uvicorn

    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8010
    settings = load_settings()
    app = create_app(settings)
    seed(settings)
    uvicorn.run(app, host="127.0.0.1", port=port)


if __name__ == "__main__":
    main()
