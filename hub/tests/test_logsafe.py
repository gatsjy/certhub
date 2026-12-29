"""배포 기록 다듬기 (app.logsafe): 개인키 가리기, 암호 가리기, 긴 줄·긴 기록 줄이기."""
import json

import pytest
import yaml
from cryptography.hazmat.primitives import serialization

from app import logsafe
from app.logsafe import KEY_MARK, SECRET_MARK
from conftest import key_pem, pem


def _pem(key, fmt, password=None):
    enc = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    return key.private_bytes(serialization.Encoding.PEM, fmt, enc).decode("ascii")


def _keys(pki):
    """머리글이 다른 개인키 PEM 들: PKCS#8, RSA, EC, ENCRYPTED, OPENSSH."""
    fmt = serialization.PrivateFormat
    return {
        "PRIVATE KEY": key_pem(pki.leaf_key).decode("ascii"),
        "RSA PRIVATE KEY": _pem(pki.leaf_key, fmt.TraditionalOpenSSL),
        "EC PRIVATE KEY": _pem(pki.root_key, fmt.TraditionalOpenSSL),
        "ENCRYPTED PRIVATE KEY": _pem(pki.inter_key, fmt.PKCS8, b"test-only-pass"),
        "OPENSSH PRIVATE KEY": _pem(pki.inter_key, fmt.OpenSSH),
    }


def _body(key: str) -> list[str]:
    """머리글·꼬리글을 뺀 본문 줄 (짧은 마지막 줄은 우연히 겹칠 수 있어 뺀다)."""
    return [line for line in key.splitlines() if "-----" not in line and len(line) >= 16]


def _leaks(text: str, key: str) -> list[str]:
    return [line for line in _body(key) if line in text]


@pytest.mark.parametrize("label", ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY",
                                   "ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY"])
def test_raw_pem_redacted(pki, label):
    key = _keys(pki)[label]
    assert key.startswith(f"-----BEGIN {label}-----")
    out = logsafe.redact_private_keys(f"TASK [설정 검사] ***\n{key}이어지는 줄\n")
    assert out == f"TASK [설정 검사] ***\n{KEY_MARK}\n이어지는 줄\n"
    assert _leaks(out, key) == []


def _fatal(key: str) -> str:
    """Ansible 기본 출력의 명령 실패 한 줄: stdout 은 JSON 이스케이프("\\n") 꼴, stdout_lines 는 목록 꼴."""
    result = {"changed": False, "cmd": ["sh", "-c", "cat key"], "rc": 1, "stderr": "",
              "stdout": key.rstrip("\n"), "stdout_lines": key.splitlines(), "msg": "non-zero return code"}
    return f"fatal: [w1.example.internal]: FAILED! => {json.dumps(result)}"


def test_ansible_json_forms_redacted(pki):
    key = key_pem(pki.leaf_key).decode("ascii")
    line = _fatal(key)
    assert "\\n" in line and '"-----BEGIN PRIVATE KEY-----", "' in line  # 두 꼴이 모두 들어 있다
    out = logsafe.redact_private_keys(f"PLAY [x] ***\n{line}\nPLAY RECAP ***\n")
    assert _leaks(out, key) == [] and out.count(KEY_MARK) == 2
    # 나머지는 그대로이고, JSON 모양도 남는다
    assert out.startswith("PLAY [x] ***\nfatal: [w1.example.internal]: FAILED! => {")
    assert f'"stdout": "{KEY_MARK}", "stdout_lines": ["{KEY_MARK}"], "msg": "non-zero return code"}}' in out
    assert out.endswith("\nPLAY RECAP ***\n")


def test_unterminated_begin_redacted_to_end(pki):
    key = key_pem(pki.leaf_key).decode("ascii")
    cut = key[: len(key) // 2]  # 끝이 잘렸다
    out = logsafe.redact_private_keys(f"앞\n{cut}")
    assert out == f"앞\n{KEY_MARK}" and _leaks(out, key) == []


def test_orphan_end_redacted_from_start(pki):
    """옛 버전은 기록의 뒷부분만 남겼다: 앞이 잘린 키(BEGIN 없음)는 기록 처음부터 가린다."""
    key = key_pem(pki.leaf_key).decode("ascii")
    legacy = key[len(key) // 3:] + "TASK [reload] ***\nok\n"
    out = logsafe.redact_private_keys(legacy)
    assert out == f"{KEY_MARK}\nTASK [reload] ***\nok\n" and _leaks(out, key) == []


def test_every_orphan_end_redacted(pki):
    """BEGIN 줄 없이 두 번 찍힌 키(설정 검사와 복구 후 설정 검사): 둘 다 가린다."""
    key = key_pem(pki.leaf_key).decode("ascii")
    headless = key.split("\n", 1)[1]
    out = logsafe.redact_private_keys(f"검사 1\n{headless}검사 2\n{headless}끝\n")
    assert out == f"{KEY_MARK}\n끝\n" and _leaks(out, key) == []


def test_certificates_and_plain_text_untouched(pki):
    text = (f"PLAY [사전 검사] ***\n{pem(pki.leaf).decode()}{pem(pki.inter).decode()}"
            "SHA-256: AB:CD\nPRIVATE KEY 라는 말만 있는 줄\n-----END CERTIFICATE-----\n")
    assert logsafe.redact_private_keys(text) == text
    assert logsafe.for_display(text) == text


def test_mask_secret_with_quote_and_backslash():
    secret = 'Pa"ss\\w0rd-한글{#'  # 시험용 값
    escaped = json.dumps(secret)[1:-1]  # Ansible JSON 출력 안의 꼴: \" \\ \uXXXX
    assert escaped != secret
    text = (f"ansible_become_password: {secret}\n"
            f'{{"msg": "{escaped}"}}\n'
            f'{{"msg": "{json.dumps(secret, ensure_ascii=False)[1:-1]}"}}\n')
    out = logsafe.mask_secrets(text, [secret, "", None])
    assert out == (f"ansible_become_password: {SECRET_MARK}\n"
                   f'{{"msg": "{SECRET_MARK}"}}\n{{"msg": "{SECRET_MARK}"}}\n')
    assert logsafe.mask_secrets("변함없음", []) == "변함없음"


def test_short_secret_cannot_break_key_redaction(pki):
    """비밀값이 PEM 머리글의 일부("KEY")여도 키는 가린다 (키를 먼저 가린다)."""
    key = key_pem(pki.leaf_key).decode("ascii")
    out = logsafe.sanitize(f"KEY 가 든 줄\n{key}", ["KEY"])
    assert out == f"{SECRET_MARK} 가 든 줄\n{KEY_MARK}\n" and _leaks(out, key) == []


def test_clip_lines():
    long_line = "a" * 3000 + "b" * 14000 + "c" * 3000
    out = logsafe.clip_lines(f"첫 줄\n{long_line}\n끝 줄")
    first, clipped, last = out.split("\n")
    assert (first, last) == ("첫 줄", "끝 줄")
    head, marker, tail = clipped.partition(" …[허브: 이 줄의 가운데 12,500자를 줄였다]… ")
    assert marker and head == long_line[: logsafe.LINE_HEAD] and tail == long_line[-logsafe.LINE_TAIL:]
    short = "x" * logsafe.LINE_LIMIT + "\n" + "y" * 10
    assert logsafe.clip_lines(short) == short


def test_clip_total():
    lines = ["PLAY [사전 검사] ***"] + [f"{i:06d} " + "z" * 93 for i in range(3000)] + ["PLAY RECAP ***"]
    text = "\n".join(lines)
    assert len(text) > 300_000
    out = logsafe.clip_total(text)
    marker = f"\n…[허브: 기록이 길어 가운데 {len(text) - logsafe.LOG_LIMIT:,}자를 줄였다]…\n"
    assert out == text[: logsafe.LOG_HEAD] + marker + text[-logsafe.LOG_TAIL:]
    assert len(out) == logsafe.LOG_LIMIT + len(marker)
    assert out.startswith("PLAY [사전 검사] ***\n") and out.endswith("\nPLAY RECAP ***")
    assert logsafe.clip_total("짧은 기록") == "짧은 기록"


def test_clip_total_needs_text():
    """글자가 아닌 값은 그대로 오류: 배포 결과를 적다 난 오류는 '실행 중 오류'로 남아야 한다."""
    with pytest.raises(TypeError):
        logsafe.clip_total(None)


def test_for_display_is_idempotent(pki):
    key = key_pem(pki.leaf_key).decode("ascii")
    raw = "\n".join([key[40:], _fatal(key), "x" * 20_000, key[: len(key) // 2]])
    once = logsafe.for_display(raw)
    assert _leaks(once, key) == []
    assert logsafe.for_display(once) == once
    stored = logsafe.clip_total(logsafe.sanitize(raw + "\n" + "y" * 250_000, ["pw"]))
    assert logsafe.for_display(stored) == stored  # 새 기록은 보여 줄 때 바뀌지 않는다


# ---------- 따옴표 안에 "\n" 으로 찍힌 키, PGP·SSH2 개인키 ----------

def _quoted_forms(key: str) -> dict[str, str]:
    """명령 출력이 따옴표 안의 한 줄로 찍히는 꼴들 (줄바꿈이 글자 그대로의 \\n)."""
    return {
        "json": json.dumps(key),
        "json in json": json.dumps(json.dumps({"stdout": key})),  # 모듈 결과 안의 JSON (\\n 이 두 번 이스케이프)
        "python repr": repr(key),
        "python bytes repr": repr(key.encode("ascii")),
        "yaml double-quoted": yaml.safe_dump({"stdout": key}, default_style='"', width=60),
        "yaml block": yaml.safe_dump({"stdout": key}, default_style="|"),
    }


@pytest.mark.parametrize("form", ["json", "json in json", "python repr", "python bytes repr",
                                  "yaml double-quoted", "yaml block"])
@pytest.mark.parametrize("label", ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY"])
def test_quoted_one_line_keys_redacted(pki, form, label):
    key = _keys(pki)[label]
    quoted = _quoted_forms(key)[form]
    assert "\\n" in quoted or form == "yaml block"
    out = logsafe.redact_private_keys(f"ok: [w1] => {quoted} 뒤")
    assert _leaks(out, key) == [] and KEY_MARK in out
    assert out.startswith("ok: [w1] => ") and out.endswith(" 뒤")
    assert logsafe.for_display(out) == out


def test_yaml_folded_markers_redacted(pki):
    """YAML 큰따옴표 문자열은 긴 줄을 빈칸에서 접는다 ('\\' 줄바꿈 '\\ '). 머리글이 접혀도 가린다."""
    key = _keys(pki)["RSA PRIVATE KEY"]
    for lead in range(0, 70, 7):
        dumped = yaml.safe_dump({"stdout": "x" * lead + " " + key + " 끝"}, default_style='"', width=50)
        out = logsafe.redact_private_keys(f"{dumped}PLAY RECAP\n")
        assert _leaks(out, key) == [] and out.endswith("PLAY RECAP\n"), lead
    folded = "-----BEGIN\\\n  \\ RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEAu1SU1LfVLPHC\\n-----END RSA\\\n  \\ PRIVATE KEY-----"
    assert logsafe.redact_private_keys(f'"{folded}" 뒤') == f'"{KEY_MARK}" 뒤'


# 본문은 시험용으로 지어낸 base64 다 (실제 키가 아니다)
_PGP_BODY = ["lQOYBGVhZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3ODkrL0FCQ0RFRkdI",
             "SUpLTE1OT1BRUlNUVVZXWFlaYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIz",
             "=Zm9v"]


def _pgp(kind: str) -> str:
    return "\n".join([f"-----BEGIN PGP {kind} BLOCK-----", "Version: Test 1.0", "", *_PGP_BODY,
                      f"-----END PGP {kind} BLOCK-----"]) + "\n"


@pytest.mark.parametrize("kind", ["PRIVATE KEY", "SECRET KEY"])
def test_pgp_private_key_block_redacted(kind):
    block = _pgp(kind)
    for text in (f"앞\n{block}뒤\n", f'{{"stdout": {json.dumps(block)}}}\n'):
        out = logsafe.redact_private_keys(text)
        assert not [line for line in _PGP_BODY[:2] if line in out] and KEY_MARK in out
    assert logsafe.redact_private_keys(f"앞\n{block}뒤\n") == f"앞\n{KEY_MARK}\n뒤\n"
    # 앞이 잘린 PGP 키(짝이 없는 END)와 끝이 잘린 PGP 키
    assert logsafe.redact_private_keys(block[40:] + "TASK [x]\n") == f"{KEY_MARK}\nTASK [x]\n"
    assert logsafe.redact_private_keys("앞\n" + block[:90]) == f"앞\n{KEY_MARK}"


def test_ssh2_private_key_redacted():
    body = "P2/56wAAAi4AAAA3aWYtbW9kbntzaWdue3JzYS1wa2NzMS1zaGExfSxlbmNyeXB0e3JzYS1wa2NzMXYyLW9hZXB9fQ=="
    block = f"---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nComment: \"test\"\n{body}\n---- END SSH2 ENCRYPTED PRIVATE KEY ----\n"
    out = logsafe.redact_private_keys(f"앞\n{block}뒤")
    assert out == f"앞\n{KEY_MARK}\n뒤" and body not in out


def test_public_blocks_untouched(pki):
    public = pki.leaf_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
    text = (f"{_pgp('PUBLIC KEY')}{_pgp('SIGNATURE')}{public}"
            "---- BEGIN SSH2 PUBLIC KEY ----\nAAAAB3NzaC1yc2E=\n---- END SSH2 PUBLIC KEY ----\n"
            "PGP PRIVATE KEY BLOCK 라는 말만 있는 줄\n")
    assert logsafe.redact_private_keys(text) == text
    assert logsafe.for_display(text) == text

