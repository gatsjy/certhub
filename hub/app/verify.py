"""대상 서버에 TLS로 접속해 실제 제공되는 인증서를 확인한다."""
from __future__ import annotations

import socket
import ssl
from datetime import datetime

from cryptography import x509

from .certs import fingerprint_sha256


def fetch_served(host: str, port: int, sni: str, timeout: float = 5.0) -> tuple[str, datetime]:
    """(SHA-256 지문, 만료 시각 UTC)을 돌려준다. 접속 실패 시 OSError 계열 예외."""
    # 어떤 인증서가 제공되는지 '관찰'하는 용도라 신뢰 검증은 하지 않는다.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise OSError("서버가 인증서를 제공하지 않았다")
    cert = x509.load_der_x509_certificate(der)
    return fingerprint_sha256(der), cert.not_valid_after_utc.replace(tzinfo=None)
