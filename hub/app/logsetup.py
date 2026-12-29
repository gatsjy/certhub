"""허브 로그(certhub.*)를 컨테이너 로그로 보낸다.

uvicorn 은 자기 로거(uvicorn.*)만 설정하고 루트 로거는 건드리지 않는다. 그대로 두면 허브의 INFO 기록
(점검 결과, 알림 발송, master.key 확인)이 보이지 않으므로 certhub 로거에 표준 오류 출력을 단다.
docker compose logs certhub 로 본다. 받는 사람, 웹훅 주소, 암호, 키는 기록하지 않는다.
"""
from __future__ import annotations

import logging
import re
import sys

FORMAT = "%(asctime)s %(levelname)s [%(name)s] %(message)s"

# 기록 내용의 제어 문자. 인증서 이름(CN)처럼 사용자가 정한 값이 줄바꿈으로 가짜 기록 줄을 만들거나, ESC 로
# docker compose logs 를 보는 관리자 터미널 화면을 바꾸지 못하게 \n, \x1b 처럼 글자로 바꿔 쓴다.
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
# 오류 추적(traceback)은 여러 줄이라 줄바꿈과 탭은 남긴다
_CONTROL_BUT_LINES = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _escape(match: re.Match) -> str:
    return match.group().encode("unicode_escape").decode("ascii")


class SafeFormatter(logging.Formatter):
    """한 기록이 한 줄로 나가게 메시지의 제어 문자를 글자로 바꾼다 (오류 추적은 줄바꿈만 남긴다)."""

    def formatMessage(self, record: logging.LogRecord) -> str:
        original = record.message
        record.message = _CONTROL.sub(_escape, original)
        try:
            return super().formatMessage(record)
        finally:
            record.message = original

    def formatException(self, ei) -> str:
        return _CONTROL_BUT_LINES.sub(_escape, super().formatException(ei))

    def formatStack(self, stack_info: str) -> str:
        return _CONTROL_BUT_LINES.sub(_escape, super().formatStack(stack_info))

    def format(self, record: logging.LogRecord) -> str:
        # 다른 처리기가 먼저 만들어 둔 오류 추적(exc_text)도 바꿔 쓴다. 기록 자체는 고치지 않는다.
        saved = record.exc_text
        if saved:
            record.exc_text = _CONTROL_BUT_LINES.sub(_escape, saved)
        try:
            return super().format(record)
        finally:
            record.exc_text = saved


class _Stderr(logging.StreamHandler):
    """쓸 때마다 그때의 sys.stderr 에 쓴다 (시험 도구가 sys.stderr 를 바꿔도 닫힌 스트림에 쓰지 않는다)."""

    def __init__(self) -> None:
        super().__init__()

    @property
    def stream(self):
        return sys.stderr

    @stream.setter
    def stream(self, value) -> None:
        pass


def setup() -> None:
    """여러 번 불러도 한 번만 단다. 상위(루트)로도 전달한다 (시험의 caplog 가 받는다)."""
    logger = logging.getLogger("certhub")
    if not any(isinstance(h, _Stderr) for h in logger.handlers):
        handler = _Stderr()
        handler.setFormatter(SafeFormatter(FORMAT, "%Y-%m-%d %H:%M:%S"))
        logger.addHandler(handler)
    if logger.level == logging.NOTSET:
        logger.setLevel(logging.INFO)
