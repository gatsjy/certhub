from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.certs import CertError, parse_upload
from conftest import Pki, key_pem, make_cert, pem


def test_valid_fullchain(pki):
    bundle = parse_upload(
        cert_data=pem(pki.leaf) + pem(pki.inter), key_data=key_pem(pki.leaf_key)
    )
    assert bundle.cn == "*.example.internal"
    assert bundle.sans == ["*.example.internal", "example.internal"]
    assert bundle.chain_length == 2
    assert bundle.warnings == []
    assert bundle.fullchain_pem.count(b"BEGIN CERTIFICATE") == 2
    assert len(bundle.fp_sha256.split(":")) == 32
    assert len(bundle.thumb_sha1) == 40
    assert b"BEGIN PRIVATE KEY" in bundle.key_pem


def test_chain_in_wrong_order_is_sorted(pki):
    bundle = parse_upload(
        cert_data=pem(pki.root) + pem(pki.inter) + pem(pki.leaf), key_data=key_pem(pki.leaf_key)
    )
    assert bundle.chain_length == 3
    first = bundle.fullchain_pem.split(b"-----END CERTIFICATE-----")[0]
    assert first.strip() + b"\n-----END CERTIFICATE-----\n" == pem(pki.leaf)


def test_separate_chain_file(pki):
    bundle = parse_upload(
        cert_data=pem(pki.leaf), chain_data=pem(pki.inter), key_data=key_pem(pki.leaf_key)
    )
    assert bundle.chain_length == 2


def test_key_mismatch_rejected(pki):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(CertError, match="짝"):
        parse_upload(cert_data=pem(pki.leaf), key_data=key_pem(other))


def test_expired_rejected():
    now = datetime.now(timezone.utc)
    old = Pki(not_before=now - timedelta(days=100), not_after=now - timedelta(days=1))
    with pytest.raises(CertError, match="만료"):
        parse_upload(cert_data=pem(old.leaf) + pem(old.inter), key_data=key_pem(old.leaf_key))


def test_not_yet_valid_rejected():
    now = datetime.now(timezone.utc)
    future = Pki(not_before=now + timedelta(days=1), not_after=now + timedelta(days=30))
    with pytest.raises(CertError, match="시작"):
        parse_upload(cert_data=pem(future.leaf), key_data=key_pem(future.leaf_key))


def test_broken_chain_rejected(pki):
    # 이름은 같지만 다른 키로 만든 가짜 중간 인증서
    fake = Pki()
    with pytest.raises(CertError, match="체인 검증 실패"):
        parse_upload(cert_data=pem(pki.leaf) + pem(fake.inter), key_data=key_pem(pki.leaf_key))


def test_weak_rsa_rejected():
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    cert = make_cert("weak.example.internal", weak, sans=["weak.example.internal"])
    with pytest.raises(CertError, match="짧다"):
        parse_upload(cert_data=pem(cert), key_data=key_pem(weak))


def test_missing_intermediate_warns(pki):
    bundle = parse_upload(cert_data=pem(pki.leaf), key_data=key_pem(pki.leaf_key))
    assert any("중간 인증서" in w for w in bundle.warnings)


def test_san_change_warns(pki):
    bundle = parse_upload(
        cert_data=pem(pki.leaf) + pem(pki.inter),
        key_data=key_pem(pki.leaf_key),
        previous_sans=["*.example.internal", "old.example.internal"],
    )
    warning = next(w for w in bundle.warnings if "도메인 목록" in w)
    assert "example.internal" in warning and "old.example.internal" in warning


def test_encrypted_key(pki):
    encrypted = key_pem(pki.leaf_key, b"pw-for-test")
    with pytest.raises(CertError):
        parse_upload(cert_data=pem(pki.leaf), key_data=encrypted)
    with pytest.raises(CertError):
        parse_upload(cert_data=pem(pki.leaf), key_data=encrypted, password="wrong")
    bundle = parse_upload(cert_data=pem(pki.leaf), key_data=encrypted, password="pw-for-test")
    assert b"ENCRYPTED" not in bundle.key_pem


def test_pfx(pki):
    blob = pkcs12.serialize_key_and_certificates(
        b"wild", pki.leaf_key, pki.leaf, [pki.inter],
        serialization.BestAvailableEncryption(b"pfx-pw"),
    )
    bundle = parse_upload(pfx_data=blob, password="pfx-pw")
    assert bundle.chain_length == 2
    with pytest.raises(CertError, match="PFX"):
        parse_upload(pfx_data=blob, password="nope")


def test_garbage_rejected():
    with pytest.raises(CertError):
        parse_upload(cert_data=b"not a cert", key_data=b"not a key")
    with pytest.raises(CertError, match="모두 필요"):
        parse_upload(cert_data=b"", key_data=b"")


# ---------- CA 인증서는 서버 인증서로 받지 않는다 ----------

def test_ca_certificate_as_leaf_rejected(pki):
    """개인키와 짝인 인증서가 CA:TRUE 면 거부한다. 대상 서버에서 믿는 CA 로 쓰일 수 있다."""
    with pytest.raises(CertError) as info:
        parse_upload(cert_data=pem(pki.inter) + pem(pki.root), key_data=key_pem(pki.inter_key))
    message = str(info.value)
    assert message.startswith("개인키와 짝인 인증서 'Test Inter' 이(가) CA 인증서다 (BasicConstraints CA:TRUE).")
    assert "basicConstraints=critical,CA:FALSE" in message
    # 서버 인증서와 체인을 함께 올렸어도 키가 CA 의 것이면 거부
    with pytest.raises(CertError, match="CA 인증서다"):
        parse_upload(cert_data=pem(pki.leaf) + pem(pki.inter), key_data=key_pem(pki.inter_key))
    # 자체 서명 루트
    with pytest.raises(CertError, match="'Test Root' 이\\(가\\) CA 인증서다"):
        parse_upload(cert_data=pem(pki.root), key_data=key_pem(pki.root_key))


def test_ca_certificate_in_pfx_rejected(pki):
    blob = pkcs12.serialize_key_and_certificates(
        b"ca", pki.inter_key, pki.inter, [pki.root], serialization.BestAvailableEncryption(b"pfx-pw"),
    )
    with pytest.raises(CertError, match="CA 인증서다"):
        parse_upload(pfx_data=blob, password="pfx-pw")


def test_ca_certificates_in_chain_still_allowed(pki):
    """체인의 중간·루트 CA 인증서(CA:TRUE)는 그대로 받는다."""
    bundle = parse_upload(cert_data=pem(pki.leaf) + pem(pki.inter) + pem(pki.root), key_data=key_pem(pki.leaf_key))
    assert bundle.chain_length == 3 and bundle.cn == "*.example.internal"


def _self_signed(key, *, basic):
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "*.example.internal")])
    builder = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("*.example.internal")]), critical=False)
    )
    if basic is not None:
        builder = builder.add_extension(x509.BasicConstraints(ca=basic, path_length=None), critical=True)
    return builder.sign(key, hashes.SHA256())


def test_self_signed_test_certificates():
    """시험용 자체 서명 인증서: CA:FALSE 나 BasicConstraints 가 없으면 경고만, CA:TRUE(openssl req -x509 의
    기본값)면 거부한다."""
    key = ec.generate_private_key(ec.SECP256R1())
    for basic in (False, None):
        bundle = parse_upload(cert_data=pem(_self_signed(key, basic=basic)), key_data=key_pem(key))
        assert "자체 서명 인증서다." in bundle.warnings
    with pytest.raises(CertError, match="CA 인증서다"):
        parse_upload(cert_data=pem(_self_signed(key, basic=True)), key_data=key_pem(key))



# ---------- 암호 풀기 비용 상한 (반복 횟수를 크게 적은 PFX·개인키) ----------

def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _len(len(content)) + content


def _der_int(n: int) -> bytes:
    return _tlv(0x02, n.to_bytes((n.bit_length() + 8) // 8, "big", signed=True))


def _der_oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    body = bytearray([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        chunk = [part & 0x7F]
        part >>= 7
        while part:
            chunk.append(0x80 | (part & 0x7F))
            part >>= 7
        body += bytes(reversed(chunk))
    return _tlv(0x06, bytes(body))


def _read(data: bytes, i: int):
    tag, length, j = data[i], data[i + 1], i + 2
    if length & 0x80:
        count = length & 0x7F
        length, j = int.from_bytes(data[j:j + count], "big"), j + count
    return tag, j, j + length


def _children(data: bytes, start: int, end: int):
    out, i = [], start
    while i < end:
        tag, cs, ce = _read(data, i)
        out.append((tag, i, cs, ce))
        i = ce
    return out


def _parses(data: bytes) -> bool:
    try:
        tag, cs, ce = _read(data, 0)
        if ce != len(data):
            return False
        if tag & 0x20:
            _children(data, cs, ce)
        return True
    except (IndexError, ValueError):
        return False


def _patch_ints(data: bytes, rounds: int, wanted=lambda v: 1000 <= v <= 10_000_000) -> bytes:
    """DER 안(OCTET STRING 속 구조 포함)의 반복 횟수 INTEGER 를 rounds 로 바꾼다 (길이를 다시 계산한다)."""
    def rebuild(i):
        tag, cs, ce = _read(data, i)
        if tag == 0x02 and wanted(int.from_bytes(data[cs:ce], "big")):
            return _der_int(rounds)
        if tag & 0x20:
            return _tlv(tag, b"".join(rebuild(k[1]) for k in _children(data, cs, ce)))
        if tag == 0x04 and _parses(data[cs:ce]):
            return _tlv(tag, _patch_ints(data[cs:ce], rounds, wanted))
        return data[i:ce]
    return rebuild(0)


def _patch_mac(pfx: bytes, rounds: int) -> bytes:
    """PFX 의 MacData 반복 횟수만 바꾼다 (MAC 값은 그대로라 맞지 않는다)."""
    tag, cs, ce = _read(pfx, 0)
    version, auth_safe, mac = _children(pfx, cs, ce)
    _, mcs, mce = _read(pfx, mac[1])
    digest, salt, _ = _children(pfx, mcs, mce)
    new_mac = _tlv(0x30, pfx[digest[1]:digest[3]] + pfx[salt[1]:salt[3]] + _der_int(rounds))
    return _tlv(0x30, pfx[version[1]:version[3]] + pfx[auth_safe[1]:auth_safe[3]] + new_mac)


def _outer_ber(pfx: bytes) -> bytes:
    """Windows 가 내보내는 PFX 처럼 바깥 구조를 BER(무한 길이, 쪼갠 OCTET STRING)로 바꾼다. MAC 대상은 그대로다."""
    def rebuild(i, depth):
        tag, cs, ce = _read(pfx, i)
        if tag & 0x20 and depth < 3:
            return bytes([tag, 0x80]) + b"".join(rebuild(k[1], depth + 1) for k in _children(pfx, cs, ce)) + b"\0\0"
        if tag == 0x04:
            content = pfx[cs:ce]
            pieces = b"".join(_tlv(0x04, content[k:k + 100]) for k in range(0, len(content), 100))
            return b"\x24\x80" + pieces + b"\0\0"
        return pfx[i:ce]
    return rebuild(0, 0)


def _pfx(pki, rounds=2048, alg=pkcs12.PBES.PBESv2SHA256AndAES256CBC):
    enc = (serialization.PrivateFormat.PKCS12.encryption_builder().kdf_rounds(rounds)
           .key_cert_algorithm(alg).hmac_hash(hashes.SHA256()).build(b"pfx-pw"))
    return pkcs12.serialize_key_and_certificates(b"wild", pki.leaf_key, pki.leaf, [pki.inter], enc)


@pytest.mark.parametrize("alg", [pkcs12.PBES.PBESv2SHA256AndAES256CBC, pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC])
def test_pfx_rounds_over_cap_refused_before_decrypting(pki, alg):
    import time
    blob = _pfx(pki, alg=alg)
    assert parse_upload(pfx_data=blob, password="pfx-pw").chain_length == 2
    huge = _patch_ints(blob, 2**31 - 1, wanted=lambda v: v == 2048)
    for password in ("pfx-pw", "wrong", ""):
        started = time.monotonic()
        with pytest.raises(CertError, match=r"반복 횟수\(2,147,483,647\)가 너무 크다. 1,000,000 이하로"):
            parse_upload(pfx_data=huge, password=password)
        assert time.monotonic() - started < 2  # 그대로 풀면 수 분 걸린다


def test_pfx_rounds_at_cap_accepted(pki):
    from app import certs
    certs.check_pfx_cost(_patch_ints(_pfx(pki), certs.MAX_KDF_ITERATIONS, wanted=lambda v: v == 2048))


def test_pfx_mac_rounds_over_cap_refused(pki):
    patched = _patch_mac(_pfx(pki), 50_000_000)
    for password in ("pfx-pw", ""):
        with pytest.raises(CertError, match=r"반복 횟수\(50,000,000\)"):
            parse_upload(pfx_data=patched, password=password)


def test_ber_pfx_is_read_and_checked(pki):
    """무한 길이·쪼갠 OCTET STRING 으로 된 PFX(Windows 내보내기)도 받고, 그 안의 반복 횟수도 본다."""
    import warnings
    ber = _outer_ber(_pfx(pki))
    assert b"\x24\x80" in ber
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # cryptography 의 'BER 로 다시 읽었다' 경고
        assert parse_upload(pfx_data=ber, password="pfx-pw").chain_length == 2
    huge = _outer_ber(_patch_ints(_pfx(pki), 5_000_000, wanted=lambda v: v == 2048))
    with pytest.raises(CertError, match="반복 횟수"):
        parse_upload(pfx_data=huge, password="pfx-pw")


def test_encrypted_pkcs8_rounds_over_cap_refused(pki):
    import base64
    der = pki.leaf_key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                     serialization.BestAvailableEncryption(b"pw-for-test"))
    huge = _patch_ints(der, 2**31 - 1)
    pem_huge = (b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n" + base64.encodebytes(huge)
                + b"-----END ENCRYPTED PRIVATE KEY-----\n")
    with_header = pem_huge.replace(b"KEY-----\n", b"KEY-----\nProc-Type: 4,ENCRYPTED\n\n", 1)
    for key_data in (huge, pem_huge, with_header, pem(pki.leaf) + pem_huge):
        with pytest.raises(CertError, match="반복 횟수"):
            parse_upload(cert_data=pem(pki.leaf), key_data=key_data, password="pw-for-test")
    # 보통 값은 그대로 받는다 (PEM, DER)
    assert parse_upload(cert_data=pem(pki.leaf), key_data=der, password="pw-for-test").cn == "*.example.internal"


def test_legacy_encrypted_pem_key_still_accepted(pki):
    legacy = pki.leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                        serialization.BestAvailableEncryption(b"pw-for-test"))
    assert b"Proc-Type: 4,ENCRYPTED" in legacy
    assert parse_upload(cert_data=pem(pki.leaf), key_data=legacy, password="pw-for-test").cn == "*.example.internal"


def test_scrypt_cost_over_cap_refused():
    from app import certs
    def scrypt_key(n, r, p):
        kdf = _tlv(0x30, _der_oid("1.3.6.1.4.1.11591.4.11")
                   + _tlv(0x30, _tlv(0x04, b"s" * 16) + _der_int(n) + _der_int(r) + _der_int(p)))
        enc = _tlv(0x30, _der_oid("2.16.840.1.101.3.4.1.42") + _tlv(0x04, b"i" * 16))
        alg = _tlv(0x30, _der_oid("1.2.840.113549.1.5.13") + _tlv(0x30, kdf + enc))
        return _tlv(0x30, alg + _tlv(0x04, b"\x00" * 48))
    certs.check_key_cost(scrypt_key(16384, 8, 1))
    with pytest.raises(CertError, match="scrypt 비용"):
        certs.check_key_cost(scrypt_key(2**20, 8, 1))
    with pytest.raises(CertError, match="scrypt 비용"):
        certs.check_key_cost(scrypt_key(16384, 8, 2**20))


@pytest.mark.parametrize("make", [
    lambda: (lambda x: [x := _tlv(0x04, x) for _ in range(300)][-1])(b"\x05\x00"),  # OCTET STRING 300겹
    lambda: (lambda x: [x := _tlv(0x30, x) for _ in range(300)][-1])(b"\x05\x00"),  # SEQUENCE 300겹
])
def test_too_deep_structure_refused(make):
    from app import certs
    with pytest.raises(CertError, match="너무 크거나 깊어"):
        certs.check_pfx_cost(make())


def test_garbage_pfx_refused():
    with pytest.raises(CertError, match="PFX를 읽을 수 없다"):
        parse_upload(pfx_data=b"\x30\x85garbage", password="x")


# ---------- 인증서 이름 (제어 문자, 길이) ----------

def _named_cert(key, cn, sans=("a.example.internal",)):
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn, _validate=False)])
    return (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=20))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
        .sign(key, hashes.SHA256())
    )


@pytest.mark.parametrize("cn, sans", [
    ("x.example\n2026-12-22 09:00:00 INFO [certhub.keycheck] FORGED\x1b[2K", ("a.example.internal",)),
    ("x.example\r", ("a.example.internal",)),
    ("x.example", ("a\x1b[2K.example.internal",)),
    ("x\x85.example", ("a.example.internal",)),
])
def test_control_characters_in_names_refused(cn, sans):
    key = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(CertError, match="제어 문자"):
        parse_upload(cert_data=pem(_named_cert(key, cn, sans)), key_data=key_pem(key))


def test_overlong_cn_refused():
    import warnings
    key = ec.generate_private_key(ec.SECP256R1())
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # cryptography 의 '64자 넘는 CN' 경고
        long_cert = pem(_named_cert(key, "a" * 256))
        ok_cert = pem(_named_cert(key, "b" * 255))
        with pytest.raises(CertError, match=r"인증서 이름\(CN\)이 너무 길다 \(256자, 255자 제한\)"):
            parse_upload(cert_data=long_cert, key_data=key_pem(key))
        assert len(parse_upload(cert_data=ok_cert, key_data=key_pem(key)).cn) == 255


# ---------- CA 로 쓰일 수 있는 서버 인증서 (F4) ----------

def _self_signed_with_usage(key, usage):
    """BasicConstraints 없이 KeyUsage 만 있는 자체 서명 인증서."""
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "*.example.internal")])
    return (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("*.example.internal")]), critical=False)
        .add_extension(usage, critical=True)
        .sign(key, hashes.SHA256())
    )


def _usage(**flags) -> x509.KeyUsage:
    values = dict(digital_signature=False, content_commitment=False, key_encipherment=False,
                  data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                  encipher_only=False, decipher_only=False)
    values.update(flags)
    return x509.KeyUsage(**values)


def _v1_cert(key):
    """X.509 v1 인증서 (cryptography 는 v3 만 만든다: 판 번호를 빼고 다시 서명한다)."""
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "old-ca.example.internal")])
    v3 = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
          .serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=30))
          .sign(key, hashes.SHA256()))
    tbs = v3.tbs_certificate_bytes
    _, cs, ce = _read(tbs, 0)
    kids = _children(tbs, cs, ce)
    assert tbs[kids[0][1]] == 0xA0  # [0] 판 번호
    v1_tbs = _tlv(0x30, b"".join(tbs[k[1]:k[3]] for k in kids[1:]))
    signature_alg = tbs[kids[2][1]:kids[2][3]]
    signature = key.sign(v1_tbs, ec.ECDSA(hashes.SHA256()))
    return x509.load_der_x509_certificate(_tlv(0x30, v1_tbs + signature_alg + _tlv(0x03, b"\x00" + signature)))


def test_leaf_usable_as_ca_without_basic_constraints_refused():
    """BasicConstraints 가 없어도 keyCertSign 이 있거나 v1 이면 거부한다. OpenSSL 은 엄격 모드가 아니면 이런 인증서로
    서명한 인증서를 믿는다 (openssl verify -CAfile 이 OK). 그 키가 모든 대상 서버에 복사되면 안 된다."""
    key = ec.generate_private_key(ec.SECP256R1())
    signing = _self_signed_with_usage(key, _usage(digital_signature=True, key_cert_sign=True, crl_sign=True))
    with pytest.raises(CertError, match=r"인증서 서명용이다 \(KeyUsage keyCertSign\)"):
        parse_upload(cert_data=pem(signing), key_data=key_pem(key))
    old = _v1_cert(key)
    assert old.version is x509.Version.v1
    with pytest.raises(CertError, match="X.509 v1 인증서라 CA 로 쓰일 수 있다"):
        parse_upload(cert_data=pem(old), key_data=key_pem(key))
    # 서버 인증서의 보통 용도면 BasicConstraints 가 없어도 받는다
    server = _self_signed_with_usage(key, _usage(digital_signature=True, key_encipherment=True))
    assert "자체 서명 인증서다." in parse_upload(cert_data=pem(server), key_data=key_pem(key)).warnings


# ---------- 개인키 파일의 PEM 구조, 긴 OID, 다시 읽는 깊이 (F1, F2, F3) ----------

def _pem_block(label: bytes, der: bytes) -> bytes:
    import base64
    body = base64.encodebytes(der).replace(b"\n", b"")
    lines = b"\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return b"-----BEGIN " + label + b"-----\n" + lines + b"\n-----END " + label + b"-----\n"


def _costly_pkcs8(pki, rounds: int) -> bytes:
    der = pki.leaf_key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                     serialization.BestAvailableEncryption(b"pw-for-test"))
    return _patch_ints(der, rounds)


def test_many_begin_lines_refused_at_once(pki):
    """BEGIN 줄만 수만 개인 개인키 파일. 정규식은 BEGIN 마다 파일 끝까지 찾아 제곱 시간이 걸렸고, 그동안 GIL 을 쥐어
    허브 전체가 멈췄다 (1MB 면 약 4분). 이제 줄을 한 번씩만 보고 바로 거부한다."""
    import time
    from app import certs
    data = b"-----BEGIN A-----\n" * 50_000
    assert len(data) < certs.MAX_UPLOAD_BYTES
    started = time.monotonic()
    with pytest.raises(CertError, match=r"PEM 블록이 너무 많다 \(8개까지\)"):
        parse_upload(cert_data=pem(pki.leaf), key_data=data)
    assert time.monotonic() - started < 1
    with pytest.raises(CertError, match="BEGIN·END 줄이 짝이 맞지 않는다"):
        certs.check_key_cost(b"-----BEGIN A-----\n" * 3 + b"x" * 500_000)


def test_begin_hidden_in_header_or_dashed_label_is_found(pki):
    """머리글 줄에 숨긴 BEGIN 과 이름에 '-' 가 든 블록. cryptography 는 'A-B' 블록을 읽은 뒤 뒤의 암호 묶인 키를 파일에
    적힌 반복 횟수대로 푼다 (GIL 을 쥔 채). 정규식은 둘 다 보지 못해 반복 횟수 검사를 건너뛰었다."""
    import time
    from app import certs
    hidden = (b"-----BEGIN A-B-----\n"
              b"X: -----BEGIN RSA PRIVATE KEY----- Proc-Type: 4,ENCRYPTED\n\n"
              b"AAAA\n"
              b"-----END A-B-----\n"
              + _pem_block(b"ENCRYPTED PRIVATE KEY", _costly_pkcs8(pki, 30_000_000))
              + b"-----END RSA PRIVATE KEY-----\n")
    for password in ("pw-for-test", "wrong"):
        started = time.monotonic()
        with pytest.raises(CertError, match="BEGIN·END 줄이 짝이 맞지 않는다"):
            parse_upload(cert_data=pem(pki.leaf), key_data=hidden, password=password)
        assert time.monotonic() - started < 2  # 풀었으면 몇 초 걸린다
    # 이름에 '-' 가 든 블록도 읽고 반복 횟수를 본다
    with pytest.raises(CertError, match="반복 횟수"):
        certs.check_key_cost(_pem_block(b"A-B", _costly_pkcs8(pki, 30_000_000)))
    # 옛 형식 이름이라도 첫 머리글이 'Proc-Type: 4,ENCRYPTED' 가 아니면 건너뛰지 않는다
    disguised = _pem_block(b"RSA PRIVATE KEY", _costly_pkcs8(pki, 30_000_000)).replace(
        b"KEY-----\n", b"KEY-----\nX-Note: Proc-Type: 4,ENCRYPTED\n\n", 1)
    with pytest.raises(CertError, match="반복 횟수"):
        certs.check_key_cost(disguised)
    # 보통 개인키 파일(블록 하나, 머리글 없음)과 EC PARAMETERS 가 붙은 파일은 그대로 받는다
    assert parse_upload(cert_data=pem(pki.leaf), key_data=key_pem(pki.leaf_key)).cn == "*.example.internal"
    ec_key = ec.generate_private_key(ec.SECP256R1())
    params = _pem_block(b"EC PARAMETERS", _der_oid("1.2.840.10045.3.1.7"))
    traditional = ec_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                       serialization.NoEncryption())
    certs.check_key_cost(params + traditional)


def test_long_oid_is_not_read(pki, make_session):
    """아주 긴 OID: 숫자로 바꾸는 시간이 제곱으로 늘고(1MB 면 약 100초), 끝이 0x01 이면 int 를 글자로 바꾸지 못해
    ValueError(업로드 화면 500)가 났다. 32바이트를 넘는 OID 는 읽지 않는다."""
    import time
    from app import certs
    slow = _tlv(0x30, _tlv(0x06, b"\xff" * 400_000))
    started = time.monotonic()
    certs.check_key_cost(slow)
    certs.check_pfx_cost(_tlv(0x30, _der_int(3) + slow))
    assert time.monotonic() - started < 1
    with pytest.raises(CertError, match="개인키를 읽을 수 없다"):
        parse_upload(cert_data=pem(pki.leaf), key_data=slow)
    digits = _tlv(0x30, _tlv(0x06, b"\xff" * 2100 + b"\x01"))
    operator = make_session("operator")
    for field, data in (("key", digits), ("pfx", _tlv(0x30, _der_int(3) + digits))):
        files = {field: ("x.bin", data)}
        if field == "key":
            files["cert"] = ("fullchain.pem", pem(pki.leaf))
        resp = operator.post("/certs/upload", files=files, token_from="/certs/upload")
        assert resp.status_code == 303 and resp.headers["location"] == "/certs/upload", field
        assert "업로드 거부" in operator.client.get("/certs/upload").text


def test_unexpected_value_error_is_refusal_not_500(monkeypatch):
    from app import certs

    def broken(node):
        raise ValueError("예상하지 못한 값")

    monkeypatch.setattr(certs, "_oid", broken)
    with pytest.raises(CertError, match="파일 구조를 읽을 수 없다"):
        certs.check_key_cost(_tlv(0x30, _der_oid("1.2.3")))


def test_octet_string_reparse_depth_is_capped():
    """OCTET STRING 안의 구조를 다시 읽는 깊이는 8단까지다. 단마다 (쪼갠 OCTET STRING 의) 내용을 복사하므로 1MB 파일
    하나가 수백 MB 를 잡았다. 실제 PFX 는 3단 안쪽이다."""
    import tracemalloc
    from app import certs

    def nested(levels: int, payload: bytes) -> bytes:
        data = payload
        for _ in range(levels):
            data = b"\x24\x80" + _tlv(0x04, data) + b"\x00\x00"
        return data

    certs.check_key_cost(nested(3, _tlv(0x04, b"x" * 100)))
    with pytest.raises(CertError, match="너무 크거나 깊어"):
        certs.check_key_cost(nested(9, _tlv(0x04, b"x" * 100)))
    big = nested(210, _tlv(0x04, b"x" * 900_000))
    tracemalloc.start()
    try:
        with pytest.raises(CertError, match="너무 크거나 깊어"):
            certs.check_key_cost(big)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 30 * 1024 * 1024, peak  # 전에는 약 200MB
