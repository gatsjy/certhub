"""요청 본문 크기 제한 (ASGI 미들웨어).

uvicorn 과 Starlette 의 양식 해석에는 요청 전체 크기 제한이 없다. 받은 파일은 /tmp(컨테이너에서는 64MB 메모리
공간)에 쓰고 그 밖의 칸은 메모리에 담으므로, 큰 요청 하나로 /tmp 를 채워 업로드와 IIS 배포(PFX 임시 파일)를
막거나 메모리를 오래 잡을 수 있었다. 로그인 화면의 양식(CSRF 확인)처럼 로그인하지 않은 요청도 본문을 읽는다.

- Content-Length 가 상한을 넘으면 앱을 부르지 않고(본문을 읽지 않고) 413 으로 답한다. 연결은 끊지 않는다:
  남은 본문은 uvicorn 이 받아서 버리고, 브라우저는 보내기를 마친 뒤 413 화면을 본다 (도중에 끊으면 화면 대신
  '연결 재설정'만 보인다).
- 실제로 받은 양도 센다 (Content-Length 가 없는 chunked, 작게 적은 Content-Length). 상한을 넘으면 앱이 더
  읽지 못하게 하고 413 을 Connection: close 로 답한다. 브라우저 양식은 정확한 Content-Length 를 보내므로
  이렇게 되는 것은 그런 클라이언트뿐이다.
"""
from __future__ import annotations

import inspect
import re
from collections.abc import Callable, Mapping, Sequence

from starlette.responses import PlainTextResponse, Response

from .certs import MAX_UPLOAD_BYTES

# 파일이 없는 양식 (로그인, 대상 저장, 접속 계정 등록 등). 가장 큰 대상 저장 양식도 4KB 를 넘지 않는다.
FORM_BODY_LIMIT = 16 * 1024
# 파일을 받는 화면. 파일마다 MAX_UPLOAD_BYTES(1MB) 제한은 전처럼 각 화면이 확인해 안내 문구로 알린다.
# 표에 없는 경로(새 화면, 없는 경로, 끝에 / 가 붙은 경로 포함)는 FORM_BODY_LIMIT. 파일을 받는 화면을 만들면 넣는다.
BODY_LIMITS = {
    "/certs/upload": 5 * MAX_UPLOAD_BYTES,  # 파일 칸 4개(인증서, 개인키, 체인, PFX) x 1MB + 여유 1MB
    "/targets/import": 2 * MAX_UPLOAD_BYTES,  # CSV 1개 x 1MB + 여유 1MB
}
# 번호가 든 경로 (정규식 전체가 경로와 맞아야 한다). BODY_LIMITS 에 없을 때 차례로 본다.
BODY_LIMIT_PATTERNS: tuple[tuple[re.Pattern[str], int], ...] = (
    # 버전 화면의 배포 시작: 고른 대상마다 "target={id}:{이름}" 칸이 하나다 (대상 100대면 약 30KB, 이름이 길면 더).
    # 고를 수 있는 대상은 deployer.MAX_SELECTED(1000)대까지다. 파일은 받지 않는다.
    (re.compile(r"/certs/[0-9]+/deploy"), 256 * 1024),
)


def size_text(size: int) -> str:
    mib = 1024 * 1024
    return f"{size // mib}MB" if size % mib == 0 else f"{size // 1024}KB"


def plain_responder(scope, limit: int) -> Response:
    return PlainTextResponse(f"보낸 내용이 너무 크다 (이 화면의 상한 {size_text(limit)}).", status_code=413)


class BodyTooLarge(Exception):
    """받은 본문이 상한을 넘었다. HTTPException 이 아니다: 앱의 예외 처리기(JSON 응답)가 가로채지 않고
    미들웨어까지 올라와 413 화면이 되게 한다."""

    def __init__(self, limit: int) -> None:
        super().__init__(f"request body larger than {limit} bytes")
        self.limit = limit


def declared_length(scope) -> int | None:
    """Content-Length (여럿이면 가장 큰 값). 없거나 숫자가 아니면 None (그때는 받은 양을 센다)."""
    largest = None
    for name, value in scope.get("headers") or ():
        if name.lower() != b"content-length":
            continue
        try:
            length = int(value)
        except ValueError:
            continue
        if largest is None or length > largest:
            largest = length
    return largest


def _only_too_large(exc: BaseException) -> bool:
    if isinstance(exc, BaseExceptionGroup):  # 작업 그룹 안에서 났을 때
        return all(_only_too_large(inner) for inner in exc.exceptions)
    return isinstance(exc, BodyTooLarge)


class BodyLimitMiddleware:
    def __init__(
        self,
        app,
        *,
        default: int = FORM_BODY_LIMIT,
        limits: Mapping[str, int] = BODY_LIMITS,
        patterns: Sequence[tuple[re.Pattern[str], int]] = BODY_LIMIT_PATTERNS,
        responder: Callable[..., Response] = plain_responder,
    ) -> None:
        self.app = app
        self.default = default
        self.limits = dict(limits)
        self.patterns = tuple(patterns)
        self.responder = responder  # (scope, 상한) -> 413 응답 (async 함수여도 된다)

    async def _response(self, scope, limit: int) -> Response:
        response = self.responder(scope, limit)
        if inspect.isawaitable(response):
            response = await response
        return response

    def limit_for(self, path: str) -> int:
        if path in self.limits:  # 정확히 같은 경로
            return self.limits[path]
        for pattern, limit in self.patterns:  # 번호가 든 경로 (전체가 맞아야 한다)
            if pattern.fullmatch(path):
                return limit
        return self.default

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = self.limit_for(scope["path"])
        declared = declared_length(scope)
        if declared is not None and declared > limit:
            await (await self._response(scope, limit))(scope, receive, send)
            return

        received = 0
        exceeded = False  # 상한을 넘어 앱이 본문을 더 읽지 못하게 했다
        started = False  # 응답을 시작했다
        replaced = False  # 상한을 넘은 뒤 앱이 시작한 응답을 413 으로 바꿨다

        async def too_large() -> None:
            response = await self._response(scope, limit)
            response.headers["connection"] = "close"
            await response(scope, receive, send)

        async def limited_receive():
            nonlocal received, exceeded
            if exceeded:  # 앱이 오류를 삼키고 다시 읽어도 계속 거부한다
                raise BodyTooLarge(limit)
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    exceeded = True
                    raise BodyTooLarge(limit)
            return message

        async def guarded_send(message):
            nonlocal started, replaced
            if message["type"] == "http.response.start" and exceeded and not started:
                # 안쪽 누군가가 읽기 오류를 오류 화면(500 등)으로 바꿔 답하려 한다. 413 으로 대신 답한다.
                started = replaced = True
                await too_large()
                return
            if replaced:
                return
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, guarded_send)
        except Exception as exc:
            if replaced and exceeded:
                return  # 이미 413 으로 답했다. 서버 오류로 기록하지 않는다
            if started or not _only_too_large(exc):
                raise
            await too_large()
            return
        if exceeded and not started:  # 앱이 오류를 삼키고 응답 없이 끝났다
            await too_large()
