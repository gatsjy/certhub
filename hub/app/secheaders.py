"""모든 응답에 붙이는 보안 헤더 (ASGI 미들웨어).

- Content-Security-Policy: 스크립트·스타일은 허브가 주는 /static 파일만 쓴다 (화면 안의 인라인 스크립트, onsubmit
  같은 속성, style 속성은 막힌다). 이스케이프가 한 번 빠져도 끼워 넣은 스크립트가 돌지 않는다. 양식은 허브로만
  보낸다. 다른 페이지가 허브 화면을 iframe 으로 띄우지 못한다 (클릭재킹).
  관리 콘솔(첫 화면)은 여기에 허브로의 읽기 요청과 허브에 둔 글꼴만 더 연다 (CONSOLE_CONTENT_SECURITY_POLICY).
- X-Frame-Options: 위 frame-ancestors 를 모르는 옛 브라우저용.
- Cache-Control: no-store. 함께 쓰는 PC 에서 로그아웃한 뒤 뒤로 가기·디스크 캐시로 접속 계정, 대상, 감사 기록,
  배포 기록 화면이 다시 보이지 않게 한다.
- Referrer-Policy: 허브 주소와 경로(번호)를 다른 곳에 보내지 않는다.

라우트가 같은 헤더를 이미 정했으면 그대로 둔다. SessionMiddleware 바깥에 두어 413 화면, 로그인으로 보내는 303,
권한 없음 403, 404·422 에도 붙는다. 처리하지 못한 오류(500, Starlette 가 가장 바깥에서 만든다)에는 붙지 않는다.
"""
from __future__ import annotations

from starlette.datastructures import MutableHeaders

CONTENT_SECURITY_POLICY = "; ".join((
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "object-src 'none'",
))

# 관리 콘솔(첫 화면 /)만: 스크립트가 허브의 /api 를 읽고(connect-src) 허브에 둔 글꼴을 쓴다(font-src). 나머지는 같다.
CONSOLE_CONTENT_SECURITY_POLICY = CONTENT_SECURITY_POLICY + "; connect-src 'self'; font-src 'self'"

# 로그인 화면: 콘솔과 같은 글꼴을 쓰도록 허브에 둔 글꼴만 더 연다.
LOGIN_CONTENT_SECURITY_POLICY = CONTENT_SECURITY_POLICY + "; font-src 'self'"

SECURITY_HEADERS = (
    ("content-security-policy", CONTENT_SECURITY_POLICY),
    ("x-frame-options", "DENY"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("cache-control", "no-store"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    ("permissions-policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
)


class SecurityHeadersMiddleware:
    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in SECURITY_HEADERS:
                    if name not in headers:
                        headers.append(name, value)
            await send(message)

        await self.app(scope, receive, send_with_headers)
