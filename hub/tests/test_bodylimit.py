"""요청 본문 크기 제한 (app.bodylimit)."""
import asyncio

import pytest
from sqlalchemy import select
from starlette.responses import PlainTextResponse

from app import bodylimit, db, main
from app.bodylimit import BODY_LIMITS, FORM_BODY_LIMIT, BodyLimitMiddleware, BodyTooLarge
from app.certs import MAX_UPLOAD_BYTES
from app.models import AuditLog, CertVersion, Target
from conftest import key_pem, pem


# ---------- ASGI 단위 ----------

class Recorder:
    def __init__(self, chunks, headers=()):
        self.messages = [
            {"type": "http.request", "body": chunk, "more_body": i < len(chunks) - 1}
            for i, chunk in enumerate(chunks)
        ] or [{"type": "http.request", "body": b""}]
        self.headers = list(headers)
        self.receive_calls = 0
        self.sent = []
        self.app_calls = 0
        self.app_bytes = 0

    async def receive(self):
        self.receive_calls += 1
        return self.messages.pop(0) if self.messages else {"type": "http.disconnect"}

    async def send(self, message):
        self.sent.append(message)

    async def counting_app(self, scope, receive, send):
        self.app_calls += 1
        while True:
            message = await receive()
            self.app_bytes += len(message.get("body", b""))
            if not message.get("more_body"):
                break
        await PlainTextResponse(str(self.app_bytes))(scope, receive, send)

    def run(self, app_factory, path="/x", **kwargs):
        middleware = BodyLimitMiddleware(
            app_factory(self), responder=lambda scope, limit: PlainTextResponse("big", 413), **kwargs
        )
        scope = {"type": "http", "method": "POST", "path": path, "headers": self.headers}
        asyncio.run(middleware(scope, self.receive, self.send))
        return self

    @property
    def status(self):
        return next(m["status"] for m in self.sent if m["type"] == "http.response.start")

    @property
    def response_headers(self):
        start = next(m for m in self.sent if m["type"] == "http.response.start")
        return {k.decode(): v.decode() for k, v in start["headers"]}


def test_declared_length_over_limit_skips_app_and_body():
    rec = Recorder([b"x" * 11], [(b"content-length", b"11")]).run(
        lambda r: r.counting_app, default=10, limits={}
    )
    assert rec.status == 413 and rec.app_calls == 0 and rec.receive_calls == 0
    assert "connection" not in rec.response_headers  # 남은 본문은 uvicorn 이 받아 버린다


def test_declared_length_equal_to_limit_passes():
    rec = Recorder([b"x" * 4, b"x" * 3, b"x" * 3], [(b"content-length", b"10")]).run(
        lambda r: r.counting_app, default=10, limits={}
    )
    assert rec.status == 200 and rec.app_bytes == 10


def test_chunked_body_stops_at_limit():
    rec = Recorder([b"x" * 10] * 10).run(lambda r: r.counting_app, default=25, limits={})
    assert rec.status == 413 and rec.response_headers["connection"] == "close"
    assert rec.receive_calls == 3 and rec.app_bytes == 20  # 넘긴 조각은 앱에 주지 않았다


def test_understated_content_length_is_counted():
    rec = Recorder([b"x" * 30] * 4, [(b"content-length", b"5")]).run(
        lambda r: r.counting_app, default=50, limits={}
    )
    assert rec.status == 413


def test_receive_stays_failed_after_limit():
    def factory(rec):
        async def app(scope, receive, send):
            try:
                while True:
                    await receive()
            except BodyTooLarge:
                calls = rec.receive_calls
                with pytest.raises(BodyTooLarge):
                    await receive()
                assert rec.receive_calls == calls  # 밑의 receive 는 더 부르지 않는다
                raise
        return app

    rec = Recorder([b"x" * 30] * 4).run(factory, default=50, limits={})
    assert rec.status == 413


def test_app_that_swallows_the_error_still_gets_413():
    def factory(rec):
        async def app(scope, receive, send):
            try:
                while True:
                    await receive()
            except BodyTooLarge:
                return  # 응답 없이 끝난다
        return app

    assert Recorder([b"x" * 30] * 4).run(factory, default=50, limits={}).status == 413


def test_error_page_from_inner_handler_is_replaced():
    def factory(rec):
        async def app(scope, receive, send):
            try:
                while True:
                    await receive()
            except BodyTooLarge:
                await PlainTextResponse("Internal Server Error", 500)(scope, receive, send)
                raise
        return app

    rec = Recorder([b"x" * 30] * 4).run(factory, default=50, limits={})
    assert [m.get("status") for m in rec.sent if m["type"] == "http.response.start"] == [413]
    assert b"Internal" not in b"".join(m.get("body", b"") for m in rec.sent)


def test_limit_after_response_started_is_reraised():
    def factory(rec):
        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            while True:
                await receive()
        return app

    rec = Recorder([b"x" * 30] * 4)
    with pytest.raises(BodyTooLarge):
        rec.run(factory, default=50, limits={})
    assert [m["status"] for m in rec.sent if m["type"] == "http.response.start"] == [200]


def test_exception_group():
    def factory(exc):
        def make(rec):
            async def app(scope, receive, send):
                try:
                    while True:
                        await receive()
                except BodyTooLarge as first:
                    raise ExceptionGroup("g", [first] if exc is None else [exc]) from None
            return app
        return make

    assert Recorder([b"x" * 30] * 4).run(factory(None), default=50, limits={}).status == 413
    with pytest.raises(ExceptionGroup):
        Recorder([b"x" * 30] * 4).run(factory(ValueError("x")), default=50, limits={})


def test_async_responder():
    async def responder(scope, limit):
        return PlainTextResponse(f"big {limit}", 413)

    rec = Recorder([b"x" * 11], [(b"content-length", b"11")])
    middleware = BodyLimitMiddleware(rec.counting_app, default=10, limits={}, responder=responder)
    scope = {"type": "http", "method": "POST", "path": "/x", "headers": rec.headers}
    asyncio.run(middleware(scope, rec.receive, rec.send))
    assert rec.status == 413 and rec.sent[-1]["body"] == b"big 10"
    chunked = Recorder([b"x" * 10] * 3)
    middleware = BodyLimitMiddleware(chunked.counting_app, default=15, limits={}, responder=responder)
    asyncio.run(middleware({"type": "http", "method": "POST", "path": "/x", "headers": []}, chunked.receive, chunked.send))
    assert chunked.status == 413 and chunked.response_headers["connection"] == "close"


def test_limit_for_exact_path():
    middleware = BodyLimitMiddleware(None)
    assert middleware.limit_for("/certs/upload") == BODY_LIMITS["/certs/upload"] == 5 * MAX_UPLOAD_BYTES
    assert middleware.limit_for("/targets/import") == 2 * MAX_UPLOAD_BYTES
    assert middleware.limit_for("/certs/upload/") == FORM_BODY_LIMIT == 16 * 1024
    assert middleware.limit_for("/login") == FORM_BODY_LIMIT


def test_declared_length_parsing():
    assert bodylimit.declared_length({"headers": [(b"content-length", b"abc")]}) is None
    assert bodylimit.declared_length({"headers": [(b"content-length", b"3"), (b"content-length", b"9")]}) == 9
    assert bodylimit.declared_length({"headers": []}) is None


def test_non_http_scope_passes_through():
    seen = []

    async def app(scope, receive, send):
        seen.append((scope["type"], receive))

    async def receive():
        return {}

    async def send(message):
        pass

    asyncio.run(BodyLimitMiddleware(app)({"type": "lifespan"}, receive, send))
    assert seen == [("lifespan", receive)]


def test_size_text():
    assert bodylimit.size_text(16 * 1024) == "16KB"
    assert bodylimit.size_text(5 * 1024 * 1024) == "5MB"


# ---------- 허브에 붙여서 ----------

def test_body_limit_paths_are_post_routes(make_session):
    client = make_session(None).client
    posts = {route.path for route in client.app.routes if "POST" in getattr(route, "methods", ())}
    assert set(BODY_LIMITS) <= posts  # 경로 이름을 바꾸면 여기서 드러난다


def test_login_over_limit_gets_413_page(make_session):
    anon = make_session(None)
    token = anon.csrf("/login")
    resp = anon.client.post(
        "/login", data={"csrf": token, "username": "admin", "password": "x" * FORM_BODY_LIMIT},
        follow_redirects=False,
    )
    assert resp.status_code == 413 and resp.headers["content-type"].startswith("text/html")
    assert "보낸 내용이 너무 크다" in resp.text and "16KB" in resp.text
    with db.session_scope() as sess:
        assert sess.scalar(select(AuditLog).where(AuditLog.action.like("login.%"))) is None
    assert anon.client.app.state.login_lines == {}
    assert anon.client.get("/login").status_code == 200


def test_chunked_login_body_counted(make_session):
    anon = make_session(None)
    token = anon.csrf("/login")

    def parts():
        yield f"csrf={token}&username=admin&password=".encode()
        for _ in range(10):
            yield b"x" * 4096

    resp = anon.client.post(
        "/login", content=parts(), headers={"content-type": "application/x-www-form-urlencoded"},
        follow_redirects=False,
    )
    assert resp.status_code == 413 and resp.headers["connection"] == "close"


def test_upload_over_cap_413_with_menu_nothing_stored(make_session):
    admin = make_session("admin")
    resp = admin.post(
        "/certs/upload", files={"cert": ("c.pem", b"x" * (5 * MAX_UPLOAD_BYTES + 1))}, token_from="/certs/upload"
    )
    assert resp.status_code == 413
    assert "5MB" in resp.text and 'action="/logout"' in resp.text  # 세션 안쪽에서 그렸다 (메뉴가 있다)
    with db.session_scope() as sess:
        assert sess.scalar(select(CertVersion)) is None
    assert admin.client.get("/").status_code == 200


def test_unauthenticated_large_declared_body_413(make_session):
    anon = make_session(None)
    resp = anon.client.post("/certs/upload", content=b"x" * (6 * MAX_UPLOAD_BYTES), follow_redirects=False)
    assert resp.status_code == 413  # 로그인 확인보다 먼저 거른다


def test_upload_file_over_1mb_under_cap_keeps_flash(make_session, pki):
    admin = make_session("admin")
    resp = admin.post(
        "/certs/upload",
        files={"cert": ("c.pem", b"x" * (MAX_UPLOAD_BYTES + 1)), "key": ("k.pem", key_pem(pki.leaf_key))},
        token_from="/certs/upload",
    )
    assert resp.status_code == 303 and resp.headers["location"] == "/certs/upload"
    assert "1MB" in admin.client.get("/certs/upload").text


def test_csv_over_1mb_rejected_not_truncated(make_session):
    admin = make_session("admin")
    header = "name,type,stage,cert_path,key_path\n"
    rows = "".join(f"t{i:05d}.example.internal,nginx,1,/etc/nginx/a.pem,/etc/nginx/a.key\n" for i in range(25000))
    data = (header + rows).encode()
    assert MAX_UPLOAD_BYTES < len(data) < 2 * MAX_UPLOAD_BYTES
    resp = admin.post("/targets/import", files={"csv": ("t.csv", data)})
    assert resp.status_code == 303
    page = admin.client.get("/targets").text
    assert "CSV 파일이 너무 크다" in page
    with db.session_scope() as sess:
        assert sess.scalar(select(Target)) is None
        assert sess.scalar(select(AuditLog).where(AuditLog.action == "target.import")) is None


def test_csv_over_cap_413(make_session):
    admin = make_session("admin")
    resp = admin.post("/targets/import", files={"csv": ("t.csv", b"x" * (2 * MAX_UPLOAD_BYTES + 1))})
    assert resp.status_code == 413 and "2MB" in resp.text


def test_largest_plausible_target_form_fits():
    from urllib.parse import urlencode

    form = urlencode({
        "csrf": "x" * 43, "name": "a" * 253, "host": "b" * 253, "port": "443", "type": "nginx",
        "stage": "99", "credential": "c" * 64, "cert_path": "/" + "d" * 254, "key_path": "/" + "e" * 254,
        "cert_service": "f" * 64, "cert_test_cmd": "g" * 200, "iis_site": "한" * 30, "enabled": "on",
        "pfx_legacy": "on",
    })
    assert len(form) < FORM_BODY_LIMIT / 2


def test_upload_page_mentions_file_limit(make_session):
    assert "1MB" in make_session("admin").client.get("/certs/upload").text
    assert main.MAX_UPLOAD_BYTES == MAX_UPLOAD_BYTES
