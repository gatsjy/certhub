"""업로드한 인증서·개인키의 해석과 검증."""
from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtensionOID, NameOID

from .timefmt import fmt

MAX_UPLOAD_BYTES = 1024 * 1024
_MIN_RSA_BITS = 2048
_EXPIRY_WARN_DAYS = 7
# 인증서 이름(CN)의 최대 길이 (CertVersion.cn 칸 크기). SQLite 는 넘어도 받지만 PostgreSQL 은 거부한다.
MAX_CN_LENGTH = 255


class CertError(ValueError):
    """업로드를 거부해야 하는 문제."""


# ---------- 암호 풀기 비용 검사 ----------
#
# PFX 와 암호로 묶은 PKCS#8 개인키는 파일 안에 적힌 반복 횟수만큼 PBKDF2 등을 돌려 암호를 푼다. 횟수에 상한이
# 없어, 반복 횟수를 20억으로 적은 파일 하나가 업로드마다 CPU 하나를 수 분씩 잡았다 (암호를 몰라도, MAC 만 고쳐도
# 된다). 풀기 전에 파일 구조(BER/DER)를 읽어 반복 횟수를 확인한다. 실제 도구가 쓰는 값은 2048~600,000 이다.
# 한계: 암호로 묶인 영역(PFX 의 encryptedData) 안에 또 들어 있는 개인키는 풀기 전에는 볼 수 없다. 그런 파일은
# 업로드 차례(main 의 "upload")만 막고 다른 저장은 막지 않는다.
MAX_KDF_ITERATIONS = 1_000_000
# scrypt 의 비용 N x r x p 상한 (openssl pkcs8 -scrypt 기본값은 16384 x 8 x 1 = 131072)
MAX_SCRYPT_COST = 1 << 20
# 구조를 읽을 때의 상한. 실제 PFX 는 노드 수천 개, 깊이 30 안쪽이다. 넘으면 거부한다.
_MAX_ASN1_NODES = 200_000
_MAX_ASN1_DEPTH = 200
# OCTET STRING 안의 구조를 다시 읽는 깊이의 상한. 실제 PFX 는 3단 안쪽이다. 단마다 내용을 이어 붙여 복사하므로
# (쪼갠 OCTET STRING) 상한이 없으면 1MB 파일 하나가 수백 MB 를 잡는다. 넘으면 거부한다.
_MAX_REPARSE = 8
# 암호 풀기 매개변수의 OID 는 11바이트 안쪽이다. 더 긴 OID 는 읽지 않는다 (긴 값은 숫자로 바꾸는 데 시간이 제곱으로
# 늘고, 아주 길면 int 를 글자로 바꾸지 못한다).
_MAX_OID_BYTES = 32
# 개인키 파일의 PEM 블록 수 상한. 개인키 파일은 보통 1개(EC PARAMETERS 와 함께면 2개)다.
_MAX_PEM_BLOCKS = 8

_OID_PBKDF2 = "1.2.840.113549.1.5.12"
_OID_SCRYPT = "1.3.6.1.4.1.11591.4.11"
_OID_PBES1 = frozenset("1.2.840.113549.1.5." + n for n in ("1", "3", "4", "6", "10", "11"))
_OID_PKCS12_PBE_PREFIX = "1.2.840.113549.1.12.1."

_LEGACY_PEM_KEYS = frozenset((b"RSA PRIVATE KEY", b"EC PRIVATE KEY", b"DSA PRIVATE KEY"))


class _Asn1Error(ValueError):
    """BER/DER 로 읽을 수 없다."""


class _Asn1Limit(Exception):
    """구조가 상한보다 크거나 깊다 (읽을 수 있는지와 상관없이 거부한다)."""


class _KdfTooCostly(Exception):
    pass


class _Asn1Reader:
    """BER(무한 길이, 쪼갠 OCTET STRING 포함)을 읽으며 암호 풀기 매개변수를 확인한다."""

    def __init__(self) -> None:
        self.nodes = 0

    def read(self, data, pos: int, depth: int, segment: int = 0, reparse: int = 0):
        """pos 의 값 하나를 읽는다. (태그 분류, 구성형인지, 태그 번호, 내용, 자식 목록, 다음 위치).

        data 는 memoryview 다 (안쪽 내용을 읽을 때 복사하지 않는다). segment 는 쪼갠 OCTET STRING 의 조각을
        읽는 깊이다 (OpenSSL 처럼 5단까지). reparse 는 OCTET STRING 안의 구조를 다시 읽는 깊이다 (_MAX_REPARSE).
        """
        self.nodes += 1
        if self.nodes > _MAX_ASN1_NODES or depth > _MAX_ASN1_DEPTH or reparse > _MAX_REPARSE:
            raise _Asn1Limit
        if segment > 5:
            raise _Asn1Error("OCTET STRING")
        size = len(data)
        if pos >= size:
            raise _Asn1Error("끝")
        first = data[pos]
        pos += 1
        cls, constructed, number = first >> 6, bool(first & 0x20), first & 0x1F
        if number == 0x1F:  # 큰 태그 번호
            number = 0
            for _ in range(5):
                if pos >= size:
                    raise _Asn1Error("태그")
                octet = data[pos]
                pos += 1
                number = (number << 7) | (octet & 0x7F)
                if not octet & 0x80:
                    break
            else:
                raise _Asn1Error("태그")
        if pos >= size:
            raise _Asn1Error("길이")
        octet = data[pos]
        pos += 1
        indefinite = octet == 0x80
        if indefinite:
            if not constructed:
                raise _Asn1Error("길이")
            length = None
        elif octet & 0x80:
            count = octet & 0x7F
            if count == 0x7F or pos + count > size:
                raise _Asn1Error("길이")
            length = int.from_bytes(data[pos : pos + count], "big")
            pos += count
        else:
            length = octet
        if length is not None and length > size - pos:
            raise _Asn1Error("길이")

        octet_string = cls == 0 and number == 4
        children = []
        if not constructed:
            content = data[pos : pos + length]
            end = pos + length
        else:
            end = None if indefinite else pos + length
            inner_segment = segment + 1 if octet_string else 0
            while True:
                if indefinite:
                    if bytes(data[pos : pos + 2]) == b"\x00\x00":
                        pos += 2
                        break
                elif pos == end:
                    break
                child = self.read(data, pos, depth + 1, inner_segment, reparse)
                children.append(child)
                pos = child[5]
                if end is not None and pos > end:
                    raise _Asn1Error("길이")
            end = pos
            content = memoryview(b"")
            if octet_string:  # 쪼갠 OCTET STRING: 조각을 이어 붙인다
                if any(c[0] != 0 or c[2] != 4 for c in children):
                    raise _Asn1Error("OCTET STRING")
                content = memoryview(b"".join(c[3] for c in children))
                children = []
        node = (cls, constructed, number, content, children, end)
        if cls == 0 and number == 16 and constructed:  # SEQUENCE
            _check_algorithm(children)
        if octet_string and not segment and len(content):
            # 안에 든 구조(PFX 의 SafeContents, 인증서 등)도 읽는다. 구조가 아니면(암호문, 솔트) 그냥 둔다.
            # OpenSSL 처럼 첫 값만 읽고 뒤에 붙은 바이트는 보지 않는다.
            try:
                self.read(content, 0, depth + 1, 0, reparse + 1)
            except _Asn1Error:
                pass
        return node


def _integer(node) -> int | None:
    if node is None or node[0] != 0 or node[2] != 2 or node[1] or not node[3]:
        return None
    if len(node[3]) > 8:
        return 1 << 64  # 8바이트를 넘는 값은 어떻든 너무 크다
    return int.from_bytes(node[3], "big", signed=True)


def _oid(node) -> str | None:
    if node is None or node[0] != 0 or node[2] != 6 or node[1] or not node[3] or len(node[3]) > _MAX_OID_BYTES:
        return None
    parts, value = [], 0
    for octet in node[3]:
        value = (value << 7) | (octet & 0x7F)
        if not octet & 0x80:
            parts.append(value)
            value = 0
    if not parts:
        return None
    first = min(parts[0] // 40, 2)
    return ".".join(str(p) for p in (first, parts[0] - 40 * first, *parts[1:]))


def _check_algorithm(children) -> None:
    """AlgorithmIdentifier(SEQUENCE { OID, 매개변수 }) 이면 반복 횟수·비용을 확인한다."""
    if not children:
        return
    oid = _oid(children[0])
    if oid is None:
        return
    params = children[1] if len(children) > 1 else None
    if params is None or params[0] != 0 or params[2] != 16 or not params[1]:
        return
    fields = params[4]
    if oid == _OID_PBKDF2 or oid in _OID_PBES1 or oid.startswith(_OID_PKCS12_PBE_PREFIX):
        rounds = _integer(fields[1]) if len(fields) > 1 else None
        if rounds is not None and rounds > MAX_KDF_ITERATIONS:
            raise _KdfTooCostly(
                f"PFX·개인키의 암호 반복 횟수({rounds:,})가 너무 크다. {MAX_KDF_ITERATIONS:,} 이하로 다시 내보낼 것"
            )
    elif oid == _OID_SCRYPT:
        values = [_integer(f) for f in fields[1:4]]
        if len(values) == 3 and all(v is not None for v in values):
            cost = max(values[0], 0) * max(values[1], 0) * max(values[2], 0)
            if cost > MAX_SCRYPT_COST:
                raise _KdfTooCostly(
                    f"개인키의 scrypt 비용(N×r×p = {cost:,})이 너무 크다. {MAX_SCRYPT_COST:,} 이하로 다시 내보낼 것"
                )


def _read_checked(data: bytes):
    reader = _Asn1Reader()
    try:
        return reader.read(memoryview(data), 0, 0)
    except _KdfTooCostly as exc:
        raise CertError(str(exc)) from None
    except (_Asn1Limit, RecursionError):
        raise CertError("파일 구조가 너무 크거나 깊어 확인할 수 없다. 다시 내보낼 것") from None
    except _Asn1Error:
        raise
    except ValueError:  # 예상하지 못한 값 (숫자 변환 따위). 처리하지 못한 오류(500)로 끝나지 않게 한다
        raise CertError("파일 구조를 읽을 수 없다. 다시 내보낼 것") from None


def check_pfx_cost(pfx_data: bytes) -> None:
    """PFX 를 풀기 전에 반복 횟수(암호 묶음, 개인키, MAC)를 확인한다. 넘거나 구조를 읽을 수 없으면 CertError."""
    try:
        pfx = _read_checked(pfx_data)
    except _Asn1Error:
        raise CertError("PFX를 읽을 수 없다. 파일이 손상됐거나 PFX(PKCS#12)가 아니다.") from None
    # PFX ::= SEQUENCE { version, authSafe, macData MacData OPTIONAL }
    # MacData ::= SEQUENCE { mac DigestInfo, macSalt OCTET STRING, iterations INTEGER DEFAULT 1 }
    children = pfx[4]
    mac = children[2] if len(children) >= 3 else None
    if mac is not None and mac[0] == 0 and mac[2] == 16 and len(mac[4]) >= 3:
        rounds = _integer(mac[4][2])
        if rounds is not None and rounds > MAX_KDF_ITERATIONS:
            raise CertError(
                f"PFX·개인키의 암호 반복 횟수({rounds:,})가 너무 크다. {MAX_KDF_ITERATIONS:,} 이하로 다시 내보낼 것"
            )


_PEM_UNREADABLE = "개인키 파일의 PEM 구조를 읽을 수 없다 (BEGIN·END 줄이 짝이 맞지 않는다). 다시 내보낼 것"


def _pem_blocks(data: bytes) -> list[tuple[bytes, list[bytes]]]:
    """PEM 블록 [(이름, 본문 줄들)]. 줄을 한 번씩만 본다 (걸리는 시간이 파일 크기에 비례한다).

    '-----BEGIN 이름-----' 줄에서 시작해 '-----END 이름-----' 줄에서 끝난다 (앞뒤 공백은 지운다. 이름에 '-' 가 있어도
    된다). 파일 안의 '-----BEGIN' 은 모두 블록을 시작하는 줄이어야 한다: 머리글 줄이나 다른 블록 안에 숨긴 BEGIN 은
    cryptography 가 따로 읽어 암호를 풀 수 있으므로 거부한다. 블록이 _MAX_PEM_BLOCKS 개를 넘거나 닫히지 않아도 CertError.
    """
    total = data.count(b"-----BEGIN")
    if total > _MAX_PEM_BLOCKS:
        raise CertError(f"개인키 파일에 PEM 블록이 너무 많다 ({_MAX_PEM_BLOCKS}개까지). 개인키만 담은 파일을 올릴 것")
    blocks: list[tuple[bytes, list[bytes]]] = []
    label: bytes | None = None
    body: list[bytes] = []
    for raw in data.splitlines():
        line = raw.strip()
        if label is None:
            if line.startswith(b"-----BEGIN ") and line.endswith(b"-----") and len(line) > 16:
                label, body = line[11:-5], []
        elif line == b"-----END " + label + b"-----":
            blocks.append((label, body))
            label = None
        else:
            body.append(line)
    if label is not None or len(blocks) != total:
        raise CertError(_PEM_UNREADABLE)
    return blocks


def check_key_cost(key_data: bytes) -> None:
    """개인키 파일(PEM 또는 DER)을 풀기 전에 반복 횟수를 확인한다. 넘거나 구조를 읽을 수 없으면 CertError.

    PEM 이면 모든 블록을 본다 (_pem_blocks). 옛 형식(RSA·EC·DSA PRIVATE KEY 의 'Proc-Type: 4,ENCRYPTED' 머리글로
    시작하는 블록) 암호는 반복이 1번이라 건너뛴다. 머리글 줄(':' 가 든 줄)은 빼고 읽는다.
    """
    if b"-----BEGIN" in key_data:
        blobs = []
        for label, body in _pem_blocks(key_data):
            if label in _LEGACY_PEM_KEYS and body and body[0].startswith(b"Proc-Type: 4,ENCRYPTED"):
                continue
            text = b"".join(line for line in body if b":" not in line)
            try:
                blobs.append(base64.b64decode(text))
            except (binascii.Error, ValueError):
                raise CertError("개인키 파일의 PEM 내용을 읽을 수 없다. 다시 내보낼 것") from None
    else:
        blobs = [key_data]
    for blob in blobs:
        try:
            _read_checked(blob)
        except _Asn1Error:
            raise CertError("개인키를 읽을 수 없다. 형식이 잘못됐거나 개인키 파일이 아니다.") from None


@dataclass
class ParsedBundle:
    cn: str
    sans: list[str]
    not_before: datetime  # UTC, 시간대 정보 없음
    not_after: datetime
    fp_sha256: str  # AA:BB:... (openssl 출력과 같은 형식)
    thumb_sha1: str  # Windows 지문 (구분자 없음)
    fullchain_pem: bytes  # 서버 인증서 + 중간 인증서 순서
    key_pem: bytes  # 암호화되지 않은 PKCS#8
    chain_length: int
    warnings: list[str] = field(default_factory=list)


def fingerprint_sha256(der: bytes) -> str:
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))


def _load_certs(data: bytes) -> list[x509.Certificate]:
    if not data or not data.strip():
        return []
    if b"-----BEGIN" in data:
        try:
            return list(x509.load_pem_x509_certificates(data))
        except ValueError as exc:
            raise CertError(f"인증서 PEM을 읽을 수 없다: {exc}") from exc
    try:
        return [x509.load_der_x509_certificate(data)]
    except ValueError as exc:
        raise CertError("인증서 파일 형식을 알 수 없다 (PEM 또는 DER이어야 한다)") from exc


def _load_key(data: bytes, password: bytes | None):
    loaders = (
        (serialization.load_pem_private_key,)
        if b"-----BEGIN" in data
        else (serialization.load_der_private_key,)
    )
    for loader in loaders:
        try:
            return loader(data, password=password)
        except TypeError as exc:
            # 암호가 필요한데 없거나, 필요 없는데 준 경우
            raise CertError(f"개인키 암호가 맞지 않다: {exc}") from exc
        except ValueError as exc:
            raise CertError(
                "개인키를 읽을 수 없다. 형식이 잘못됐거나 암호가 틀렸다."
            ) from exc
    raise CertError("개인키를 읽을 수 없다")  # pragma: no cover


def _spki(public_key) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _order_chain(
    leaf: x509.Certificate, others: list[x509.Certificate], warnings: list[str]
) -> list[x509.Certificate]:
    """서버 인증서에서 시작해 발급자를 따라가며 체인을 정렬하고 서명을 검증한다."""
    remaining = list(others)
    chain: list[x509.Certificate] = []
    current = leaf
    while current.issuer != current.subject:
        issuer = next((c for c in remaining if c.subject == current.issuer), None)
        if issuer is None:
            break
        try:
            current.verify_directly_issued_by(issuer)
        except Exception as exc:  # 서명 불일치, 지원하지 않는 알고리즘 등
            raise CertError(
                f"체인 검증 실패: '{_name(current)}' 은(는) '{_name(issuer)}' 이(가) 발급한 것이 아니다"
            ) from exc
        remaining.remove(issuer)
        chain.append(issuer)
        current = issuer
    if remaining:
        warnings.append(
            f"체인에 속하지 않는 인증서 {len(remaining)}개를 제외했다: "
            + ", ".join(_name(c) for c in remaining)
        )
    if leaf.issuer != leaf.subject and not chain:
        warnings.append(
            "중간 인증서가 없다. 일부 클라이언트에서 신뢰 오류가 날 수 있다."
        )
    if leaf.issuer == leaf.subject:
        warnings.append("자체 서명 인증서다.")
    return chain


_CA_HINT = (
    "서버 인증서와 그 개인키를 올릴 것. 자체 서명 시험 인증서는 CA:FALSE 로 만든다 "
    "(openssl req -x509 ... -addext \"basicConstraints=critical,CA:FALSE\")"
)


def _refuse_ca(leaf: x509.Certificate) -> None:
    """개인키와 짝인 인증서(서버에 놓일 인증서)가 CA 로 쓰일 수 있는 인증서면 CertError.

    CA 인증서와 그 개인키가 대상 서버에 놓이면, 그 서버나 그 파일을 믿는 프로그램이 이 CA 가 발급한 모든
    인증서를 믿게 될 수 있다. 체인 안의 중간·루트 CA 인증서는 그대로 받는다. 거부하는 것:
    - BasicConstraints CA:TRUE
    - KeyUsage keyCertSign (BasicConstraints 가 없어도. OpenSSL 은 엄격 모드가 아니면 이런 인증서를 CA 로 쓴다)
    - X.509 v1 인증서 (확장이 없다. OpenSSL 은 자체 서명 v1 인증서를 CA 로 본다)
    BasicConstraints 가 없기만 한 인증서는 받는다 (서버 인증서는 빠뜨리기도 한다).
    """
    shown = _name(leaf)[:80]
    if leaf.version is x509.Version.v1:
        raise CertError(f"개인키와 짝인 인증서 '{shown}' 이(가) X.509 v1 인증서라 CA 로 쓰일 수 있다. {_CA_HINT}")
    try:
        usage = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        usage = None
    except ValueError as exc:  # 확장을 읽을 수 없다 (형식이 깨졌다)
        raise CertError(f"인증서의 확장을 읽을 수 없다: {exc}") from exc
    if usage is not None and usage.key_cert_sign:
        raise CertError(
            f"개인키와 짝인 인증서 '{shown}' 이(가) 인증서 서명용이다 (KeyUsage keyCertSign). {_CA_HINT}"
        )
    try:
        basic = leaf.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
    except x509.ExtensionNotFound:
        return
    except ValueError as exc:  # 확장을 읽을 수 없다 (형식이 깨졌다)
        raise CertError(f"인증서의 확장을 읽을 수 없다: {exc}") from exc
    if basic.ca:
        raise CertError(f"개인키와 짝인 인증서 '{shown}' 이(가) CA 인증서다 (BasicConstraints CA:TRUE). {_CA_HINT}")


def _name(cert: x509.Certificate) -> str:
    attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(attrs[0].value) if attrs else cert.subject.rfc4514_string()


def _has_control(text: str) -> bool:
    """C0·C1 제어 문자(줄바꿈, ESC, DEL 포함)가 있는가."""
    return any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in text)


def parse_upload(
    *,
    cert_data: bytes = b"",
    key_data: bytes = b"",
    chain_data: bytes = b"",
    pfx_data: bytes = b"",
    password: str = "",
    previous_sans: list[str] | None = None,
    now: datetime | None = None,
) -> ParsedBundle:
    """업로드 내용을 검증하고 배포용 표준 형식으로 바꾼다. 문제가 있으면 CertError."""
    for blob in (cert_data, key_data, chain_data, pfx_data):
        if len(blob) > MAX_UPLOAD_BYTES:
            raise CertError("파일이 너무 크다 (1MB 제한)")
    pw = password.encode("utf-8") if password else None
    warnings: list[str] = []

    if pfx_data:
        check_pfx_cost(pfx_data)
        try:
            key, leaf_cert, extra = pkcs12.load_key_and_certificates(pfx_data, pw)
        except ValueError as exc:
            raise CertError("PFX를 읽을 수 없다. 암호가 틀렸거나 파일이 손상됐다.") from exc
        if key is None or leaf_cert is None:
            raise CertError("PFX에 개인키 또는 인증서가 없다")
        certs = [leaf_cert, *extra]
    else:
        if not cert_data or not key_data:
            raise CertError("인증서 파일과 개인키 파일이 모두 필요하다")
        certs = _load_certs(cert_data) + _load_certs(chain_data)
        if not certs:
            raise CertError("인증서 파일에 인증서가 없다")
        check_key_cost(key_data)
        key = _load_key(key_data, pw)

    if isinstance(key, rsa.RSAPrivateKey):
        if key.key_size < _MIN_RSA_BITS:
            raise CertError(f"RSA 키가 너무 짧다 ({key.key_size}비트). 2048비트 이상이어야 한다.")
    elif not isinstance(key, ec.EllipticCurvePrivateKey):
        raise CertError("지원하지 않는 키 종류다 (RSA 또는 ECDSA만 지원)")

    key_spki = _spki(key.public_key())
    leaf = next((c for c in certs if _spki(c.public_key()) == key_spki), None)
    if leaf is None:
        raise CertError("개인키와 짝이 맞는 인증서가 없다")
    _refuse_ca(leaf)
    others = [c for c in certs if c is not leaf and c != leaf]

    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    if leaf.not_valid_before_utc > now:
        raise CertError(f"아직 유효기간이 시작되지 않았다 (시작: {fmt(leaf.not_valid_before_utc)})")
    if leaf.not_valid_after_utc <= now:
        raise CertError(f"이미 만료된 인증서다 (만료: {fmt(leaf.not_valid_after_utc)})")
    if leaf.not_valid_after_utc - now < timedelta(days=_EXPIRY_WARN_DAYS):
        warnings.append(f"만료까지 {_EXPIRY_WARN_DAYS}일도 남지 않았다.")

    try:
        san_ext = leaf.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        sans = [str(v) for v in san_ext.value.get_values_for_type(x509.DNSName)]
        if any(_ip(v) is not None for v in sans):
            warnings.append("DNS 이름 칸에 IP 주소가 있다. 브라우저는 이를 IP 로 인정하지 않는다 "
                            "(IP 로 접속하는 대상은 덮지 않는 것으로 본다).")
        sans += [str(v) for v in san_ext.value.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        sans = []
        warnings.append("SAN(주체 대체 이름)이 없다. 최신 브라우저는 이 인증서를 거부한다.")

    cn = _name(leaf)
    # 이름은 화면, 알림 메일·웹훅, 컨테이너 로그에 그대로 나간다. 줄바꿈·ESC 가 들면 로그에 가짜 줄을 만들거나
    # 관리자 터미널 화면을 바꿀 수 있다.
    if any(_has_control(value) for value in (cn, *sans)):
        raise CertError("인증서 이름(CN·SAN)에 제어 문자가 있다")
    if len(cn) > MAX_CN_LENGTH:
        raise CertError(f"인증서 이름(CN)이 너무 길다 ({len(cn)}자, {MAX_CN_LENGTH}자 제한)")

    if previous_sans is not None and sorted(previous_sans) != sorted(sans):
        added = sorted(set(sans) - set(previous_sans))
        removed = sorted(set(previous_sans) - set(sans))
        parts = []
        if added:
            parts.append("추가: " + ", ".join(added))
        if removed:
            parts.append("빠짐: " + ", ".join(removed))
        warnings.append("이전 인증서와 도메인 목록이 다르다. " + " / ".join(parts))

    chain = _order_chain(leaf, others, warnings)

    der = leaf.public_bytes(serialization.Encoding.DER)
    fullchain = b"".join(c.public_bytes(serialization.Encoding.PEM) for c in [leaf, *chain])
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return ParsedBundle(
        cn=cn,
        sans=sans,
        not_before=leaf.not_valid_before_utc.replace(tzinfo=None),
        not_after=leaf.not_valid_after_utc.replace(tzinfo=None),
        fp_sha256=fingerprint_sha256(der),
        thumb_sha1=leaf.fingerprint(hashes.SHA1()).hex().upper(),
        fullchain_pem=fullchain,
        key_pem=key_pem,
        chain_length=1 + len(chain),
        warnings=warnings,
    )


# ---------- 인증서가 대상 이름을 덮는지 ----------
#
# 대상 이름(Target.name)이 접속 이름(SNI)이다. 허브의 배포 검증은 제공 인증서의 지문만 보므로, 인증서가 그 이름을
# 덮지 않아도 배포가 '성공'으로 끝난다 (브라우저는 이름 불일치로 거부한다). 배포를 시작할 때 이 함수로 거른다.
# 규칙은 RFC 6125 를 따르되, 브라우저(Chromium·Edge)가 거부하는 경우는 덮지 않는 것으로 본다:
# - 대소문자를 가리지 않고 끝의 점은 무시한다.
# - SAN 이 있으면 SAN 만 본다 (CN 은 보지 않는다). SAN 이 아예 없을 때만 CN 으로 판단한다 (옛 인증서. 업로드 때
#   경고한다). IP SAN 만 있으면 DNS 이름은 덮지 않는다 (Chromium·Edge 는 CN 을 보지 않는다).
# - 와일드카드는 맨 왼쪽 라벨 전체가 '*' 일 때만 쓰고, 정확히 한 라벨만 덮는다
#   ('*.example.internal' 은 'a.example.internal' 은 덮고 'example.internal', 'a.b.example.internal' 은 덮지 않는다).
# - 이름이 IP 주소면 SAN 의 IP 주소(iPAddress)만 덮는다. DNS 이름 칸에 적힌 IP 글자, CN, 와일드카드로는 덮지 않는다.
# SAN 의 종류(DNS·IP)는 저장한 인증서(CertVersion.fullchain_pem 의 첫 인증서 = 서버 인증서)에서 읽는다 (cert_names).
# CertVersion.sans 에는 DNS 이름과 IP 주소가 글자로 함께 들어 있어 둘을 구분할 수 없다. 인증서를 읽을 수 없을 때만
# (DB 를 직접 넣은 시험용 행 등) sans 와 cn 으로 판단하고, 그때는 IP 로 읽히는 값을 IP SAN 으로 본다.

def _ip(value: str):
    try:
        return ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return None


def _dns(value: str) -> str:
    return value.strip().rstrip(".").lower()


def _dns_match(pattern: str, name: str) -> bool:
    if not pattern or not name:
        return False
    if pattern == name:
        return True
    labels, wanted = pattern.split("."), name.split(".")
    if labels[0] != "*" or len(labels) < 2 or len(labels) != len(wanted) or not wanted[0]:
        return False
    return labels[1:] == wanted[1:] and "*" not in labels[1:]


@dataclass(frozen=True)
class CertNames:
    """인증서가 내세우는 이름: DNS SAN, IP SAN(ipaddress 값), SAN 확장이 있는지, CN(없으면 None)."""

    dns: tuple[str, ...]
    ips: tuple
    has_san: bool
    cn: str | None


def _names_from_strings(sans, cn: str | None) -> CertNames:
    """종류를 모르는 SAN 글자 목록(CertVersion.sans)으로 만든 이름. IP 로 읽히는 값을 IP SAN 으로 본다."""
    values = [str(s) for s in sans or ()]
    ips = tuple(a for a in (_ip(v) for v in values) if a is not None)
    dns = tuple(v for v in values if _ip(v) is None)
    return CertNames(dns=dns, ips=ips, has_san=bool(values), cn=cn or None)


def _leaf_names(fullchain_pem) -> CertNames | None:
    """PEM 의 첫 인증서(서버 인증서)에서 읽은 이름. 읽을 수 없으면 None."""
    if not fullchain_pem:
        return None
    data = fullchain_pem.encode() if isinstance(fullchain_pem, str) else bytes(fullchain_pem)
    try:
        leaf = x509.load_pem_x509_certificates(data)[0]
        try:
            ext = leaf.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        except x509.ExtensionNotFound:
            dns, ips, has_san = (), (), False
        else:
            dns = tuple(str(v) for v in ext.get_values_for_type(x509.DNSName))
            ips = tuple(ext.get_values_for_type(x509.IPAddress))
            has_san = True
        attrs = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    except (ValueError, TypeError):
        return None
    return CertNames(dns=dns, ips=ips, has_san=has_san, cn=str(attrs[0].value) if attrs else None)


def cert_names(fullchain_pem, sans, cn: str | None) -> CertNames:
    """인증서 버전(CertVersion 의 fullchain_pem, sans, cn)이 내세우는 이름. SAN 의 종류는 저장한 인증서에서 읽는다.
    인증서를 읽을 수 없으면 sans·cn 으로 만든다 (위 설명)."""
    return _leaf_names(fullchain_pem) or _names_from_strings(sans, cn)


def names_cover(names: CertNames, name: str) -> bool:
    """인증서 이름(names)이 접속 이름 name 을 덮으면 True (위 규칙)."""
    name = str(name or "")
    address = _ip(name)
    if address is not None:
        return address in names.ips
    wanted = _dns(name)
    if names.has_san:
        patterns = [_dns(p) for p in names.dns]
    else:
        patterns = [_dns(names.cn)] if names.cn else []
    return any(_dns_match(pattern, wanted) for pattern in patterns)


def covers(sans: list[str], cn: str | None, name: str) -> bool:
    """SAN 글자 목록과 CN 이 접속 이름 name 을 덮으면 True (위 규칙. 종류를 모르는 SAN 은 IP 로 읽히면 IP SAN 으로 본다).
    인증서 버전에는 cert_names 와 names_cover 를 쓴다 (SAN 의 종류를 인증서에서 읽는다)."""
    return names_cover(_names_from_strings(sans, cn), name)


def uncovered(sans: list[str], cn: str | None, names) -> list[str]:
    """names 가운데 인증서가 덮지 않는 이름 (주어진 순서대로)."""
    return [name for name in names if not covers(sans, cn, name)]
