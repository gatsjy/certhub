"""개인키·접속 암호의 저장 암호화와 사용자 암호 해시."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_NONCE_LEN = 12
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**14, 8, 1


def parse_key(raw: bytes) -> bytes:
    """키 파일 내용(32바이트 키를 base64 로 쓴 한 줄)을 키로 바꾼다. 형식이 틀리면 ValueError.

    base64 가 아닌 글자가 섞이면 거부한다 (그냥 풀면 그 글자를 건너뛰어 엉뚱한 키가 된다).
    오류 문장에 파일 내용을 넣지 않는다.
    """
    text = raw.strip()
    if not text:
        raise ValueError(
            "비어 있다 (0바이트). 32바이트 키를 base64 로 쓴 한 줄이어야 한다. "
            "'cat > 파일' 이 실패하면 빈 파일이 남는다"
        )
    try:
        key = base64.b64decode(text.decode("ascii"), validate=True)
    except ValueError:  # UnicodeDecodeError, binascii.Error
        raise ValueError("키 파일 형식이 아니다 (32바이트 키를 base64 로 쓴 한 줄이어야 한다)") from None
    if len(key) != 32:
        raise ValueError(f"키 길이가 32바이트가 아니다 ({len(key)}바이트)")
    return key


def key_id(key: bytes) -> str:
    """키를 가리키는 짧은 이름 (16자리 16진수). 키 내용은 드러나지 않는다.

    키 파일의 sha256sum 과 달리 끝 줄바꿈이 있든 없든 같다. 시작 로그, check-key, accept-key 기록이 쓴다.
    """
    return hashlib.sha256(b"certhub-key-id\x00" + key).hexdigest()[:16]


def create_key_file(path: Path) -> bytes:
    """새 32바이트 키 파일을 만든다 (소유자만 읽기). 이미 있으면 FileExistsError (덮어쓰지 않는다).

    디스크에 확실히 쓴 뒤 돌아온다: 허브는 곧바로 이 키로 암호화해 DB 에 넣으므로, 정전으로 키 파일만
    사라지면 그 값들은 다시 풀 수 없다.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, base64.b64encode(key))
        os.fsync(fd)
    finally:
        os.close(fd)
    if os.name == "posix":  # 디렉터리 항목(파일 이름)도 디스크에 쓴다
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    return key


def load_or_create_key(path: Path) -> bytes:
    """32바이트 키 파일을 읽는다. 없으면 새로 만든다 (session.key, 개발·시험용)."""
    path = Path(path)
    if path.exists():
        try:
            return parse_key(path.read_bytes())
        except OSError as exc:  # 디렉터리, 권한
            raise ValueError(f"{path}: 읽지 못했다 ({exc.strerror or exc})") from None
        except ValueError as exc:
            raise ValueError(f"{path}: {exc}") from None
    return create_key_file(path)


def encrypt(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = secrets.token_bytes(_NONCE_LEN)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt(key: bytes, blob: bytes, aad: bytes) -> bytes:
    return AESGCM(key).decrypt(blob[:_NONCE_LEN], blob[_NONCE_LEN:], aad)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32
    )
    b64 = lambda b: base64.b64encode(b).decode("ascii")  # noqa: E731
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${b64(salt)}${b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, digest_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        actual = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=int(n), r=int(r), p=int(p), dklen=len(expected)
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)
