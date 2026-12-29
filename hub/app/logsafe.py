"""배포 기록(대상별 실행 출력)을 저장하거나 보여 주기 전에 다듬는다.

배포 기록은 모든 사용자(보기 전용 포함)가 본다. 그래서
- 개인키 PEM 덩어리를 가린다 (여러 줄 그대로, Ansible JSON·YAML·파이썬 repr 의 따옴표 안 한 줄 꼴("\\n"),
  stdout_lines 목록 꼴 모두. PGP·SSH2 개인키 덩어리도). 인증서(CERTIFICATE)와 공개키는 그대로 둔다.
- 접속 암호를 가린다 (그대로인 꼴과 JSON 으로 이스케이프된 꼴).
- 너무 긴 줄은 가운데를 줄이고(Ansible 은 작업 결과 하나를 한 줄로 찍는다), 너무 긴 기록은 앞과 뒤를 남긴다
  (앞에는 사전 검사의 지문이, 뒤에는 실패한 작업과 PLAY RECAP 이 있다).
가리지 않은 사본은 어디에도 남기지 않는다. 표준 라이브러리만 쓴다.
"""
from __future__ import annotations

import json
import re

KEY_MARK = "[허브: 개인키 PEM 을 가렸다]"
SECRET_MARK = "********"

# 기록 전체: 넘으면 앞 LOG_HEAD 자와 뒤 LOG_TAIL 자만 남긴다
LOG_LIMIT = 200_000
LOG_HEAD = 40_000
LOG_TAIL = LOG_LIMIT - LOG_HEAD
# 한 줄: 넘으면 앞 LINE_HEAD 자와 뒤 LINE_TAIL 자만 남긴다
LINE_LIMIT = 8_000
LINE_HEAD = 6_000
LINE_TAIL = 1_500

# 머리글·꼬리글 안의 빈칸: 빈칸 하나, 또는 YAML 큰따옴표 문자열이 그 빈칸에서 줄을 접은 꼴
# ('\' 줄바꿈 들여쓰기 '\ '. 예: "-----BEGIN\<줄바꿈>  \ RSA PRIVATE KEY-----").
_SP = r"(?: |\\\r?\n[ \t]*\\ )"
# 개인키 덩어리의 머리글·꼬리글 안 이름: PRIVATE KEY (PKCS#8), RSA·EC·DSA·ENCRYPTED·OPENSSH PRIVATE KEY,
# PGP PRIVATE KEY BLOCK, 옛 PGP 의 PGP SECRET KEY BLOCK, SSH2(RFC 4716) 의 SSH2 ENCRYPTED PRIVATE KEY.
_KEY_LABEL = rf"(?:(?:[A-Z0-9]+{_SP})*PRIVATE{_SP}KEY(?:{_SP}BLOCK)?|PGP{_SP}SECRET{_SP}KEY{_SP}BLOCK)"
# '-----BEGIN 이름-----' 꼴과 SSH2 의 '---- BEGIN 이름 ----' 꼴
_BEGIN = rf"(?:-----|----{_SP})BEGIN{_SP}{_KEY_LABEL}(?:-----|{_SP}----)"
_END = rf"(?:-----|----{_SP})END{_SP}{_KEY_LABEL}(?:-----|{_SP}----)"
# BEGIN 부터 짝이 되는 END 까지. END 가 없으면(잘렸거나 일부러 뺐으면) 기록 끝까지 가린다.
# 줄을 가리지 않고 찾으므로 여러 줄 그대로인 꼴, JSON·YAML·파이썬 repr 의 따옴표 안에 줄바꿈이 "\n" 으로
# 찍힌 꼴(두 번 이스케이프된 "\\n" 포함), stdout_lines 목록 꼴을 모두 가린다.
_KEY_BLOCK = re.compile(rf"{_BEGIN}.*?(?:{_END}|\Z)", re.S)
# 짝이 없는 END: 그 앞에 남은 것은 앞부분이 잘린 키다 (옛 버전은 기록의 뒷부분만 남겼다). 기록 처음부터 가린다.
_ORPHAN_END = re.compile(rf"\A.*{_END}", re.S)


def redact_private_keys(text: str) -> str:
    """개인키 PEM 덩어리를 KEY_MARK 로 바꾼다."""
    text = _KEY_BLOCK.sub(KEY_MARK, text)
    return _ORPHAN_END.sub(KEY_MARK, text)


def mask_secrets(text: str, secrets=()) -> str:
    """비밀값을 SECRET_MARK 로 바꾼다. Ansible 출력(JSON)에 이스케이프돼 찍힌 꼴도 가린다.

    따옴표나 역슬래시가 든 암호는 JSON 안에서 \\" \\\\ 로, 한글 같은 글자는 \\uXXXX 로 찍힌다.
    긴 꼴부터 바꾼다 (짧은 꼴이 긴 꼴의 일부일 때 긴 꼴의 나머지가 남지 않게).
    """
    forms = set()
    for secret in secrets:
        if secret:
            forms.update((secret, json.dumps(secret)[1:-1], json.dumps(secret, ensure_ascii=False)[1:-1]))
    for form in sorted(forms, key=len, reverse=True):
        text = text.replace(form, SECRET_MARK)
    return text


def clip_lines(text: str) -> str:
    """LINE_LIMIT 자를 넘는 줄은 앞 LINE_HEAD 자와 뒤 LINE_TAIL 자만 남긴다 (작업 하나의 출력 상한)."""
    if len(text) <= LINE_LIMIT:
        return text
    lines = text.split("\n")
    for i, line in enumerate(lines):
        if len(line) > LINE_LIMIT:
            cut = len(line) - LINE_HEAD - LINE_TAIL
            lines[i] = f"{line[:LINE_HEAD]} …[허브: 이 줄의 가운데 {cut:,}자를 줄였다]… {line[-LINE_TAIL:]}"
    return "\n".join(lines)


def clip_total(text: str) -> str:
    """LOG_LIMIT 자를 넘는 기록은 앞 LOG_HEAD 자와 뒤 LOG_TAIL 자만 남긴다."""
    if len(text) <= LOG_LIMIT:
        return text
    cut = len(text) - LOG_HEAD - LOG_TAIL
    return f"{text[:LOG_HEAD]}\n…[허브: 기록이 길어 가운데 {cut:,}자를 줄였다]…\n{text[-LOG_TAIL:]}"


def sanitize(text: str, secrets=()) -> str:
    """저장하기 전에: 개인키를 가리고, 비밀값을 가리고, 긴 줄을 줄인다.

    개인키를 먼저 가린다. 비밀값을 먼저 바꾸면, 짧은 비밀값이 PEM 머리글의 일부("KEY" 따위)일 때
    머리글이 깨져 키를 찾지 못한다.
    """
    return clip_lines(mask_secrets(redact_private_keys(text), secrets))


def for_display(text: str) -> str:
    """보여 주기 전에: 개인키를 가리고 긴 줄을 줄인다. 옛 버전이 저장한 기록도 가려 보인다.

    sanitize 를 거쳐 저장한 기록에는 아무것도 바꾸지 않는다 (몇 번 거쳐도 같다).
    """
    return clip_lines(redact_private_keys(text))
