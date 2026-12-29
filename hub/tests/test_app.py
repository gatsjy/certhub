import asyncio
import contextlib
import json
import re
import sqlite3
import threading
import time
from html import unescape

import httpx
import pytest
from sqlalchemy import select

from app import crypto, db, deployer, main
from app.models import AuditLog, CertVersion, Credential, Deployment, Target, User
from conftest import key_pem, pem

NGINX = {"type": "nginx", "cert_path": "/etc/nginx/ssl/a.pem", "key_path": "/etc/nginx/ssl/a.key",
         "enabled": "on"}


def upload(session, pki):
    return session.post(
        "/certs/upload",
        files={
            "cert": ("fullchain.pem", pem(pki.leaf) + pem(pki.inter)),
            "key": ("privkey.pem", key_pem(pki.leaf_key)),
        },
        token_from="/certs/upload",
    )


def add_target(session, name, stage=1, **extra):
    resp = session.post("/targets/new", {"name": name, "stage": str(stage), **NGINX, **extra})
    assert resp.headers["location"] == "/targets", resp.headers
    return resp


def _flashes(page: str) -> list[tuple[str, str]]:
    """화면에 뜬 안내 문구들 [(종류, 문구)]."""
    return [(kind, unescape(text))
            for kind, text in re.findall(r'<div class="flash (\w+)">(.*?)</div>', page)]


def wait_finished(dep_id, timeout=15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        with db.session_scope() as sess:
            dep = sess.get(Deployment, dep_id)
            if dep.status not in ("running", "cancelling"):
                return dep.status, dep.message, [(r.target_name, r.status) for r in dep.results]
        time.sleep(0.05)
    raise AssertionError("배포가 끝나지 않았다")


def test_login_required(make_session):
    anon = make_session(role=None)
    for path in ("/", "/targets", "/certs/upload", "/audit", "/credentials"):
        resp = anon.client.get(path, follow_redirects=False)
        assert resp.status_code == 303 and resp.headers["location"] == "/login"


def test_wrong_password(make_session):
    anon = make_session(role=None)
    resp = anon.login("admin", "definitely-wrong")
    assert resp.headers["location"] == "/login"
    assert anon.client.get("/", follow_redirects=False).status_code == 303
    with db.session_scope() as sess:
        assert sess.scalar(select(AuditLog).where(AuditLog.action == "login.fail")) is not None


def test_csrf_enforced(make_session):
    admin = make_session()
    resp = admin.client.post("/targets/new", data={"name": "a.b", **NGINX, "csrf": "forged"})
    assert resp.status_code == 403
    with db.session_scope() as sess:
        assert sess.scalar(select(Target)) is None


def test_viewer_cannot_write(make_session, pki):
    viewer = make_session("viewer")
    assert viewer.post("/targets/new", {"name": "a.b", **NGINX}).status_code == 403
    assert upload(viewer, pki).status_code == 403
    assert viewer.client.get("/credentials").status_code == 403
    assert viewer.client.get("/").status_code == 200


def test_operator_cannot_manage_credentials(make_session):
    operator = make_session("operator")
    resp = operator.post("/credentials/new", {"name": "c", "kind": "ssh", "username": "u"})
    assert resp.status_code == 403


def test_upload_stores_key_encrypted(make_session, pki, settings):
    admin = make_session()
    resp = upload(admin, pki)
    assert resp.headers["location"] == "/certs/1"
    page = admin.client.get("/certs/1").text
    assert "*.example.internal" in page and "PRIVATE KEY" not in page
    plain = key_pem(pki.leaf_key)
    with db.session_scope() as sess:
        version = sess.get(CertVersion, 1)
        assert b"PRIVATE KEY" not in version.key_enc
        master = crypto.load_or_create_key(settings.master_key_file)
        assert crypto.decrypt(master, version.key_enc, b"cert_version.key") == plain
    # 개인키 원문이 DB 파일 어디에도 없어야 한다
    body = plain.split(b"\n")[1]
    for file in settings.data_dir.glob("test.db*"):
        assert body not in file.read_bytes()


def test_upload_duplicate_and_mismatch(make_session, pki):
    admin = make_session()
    upload(admin, pki)
    assert upload(admin, pki).headers["location"] == "/certs/1"
    bad = admin.post(
        "/certs/upload",
        files={"cert": ("c.pem", pem(pki.leaf)), "key": ("k.pem", key_pem(pki.inter_key))},
        token_from="/certs/upload",
    )
    assert bad.headers["location"] == "/certs/upload"
    assert "업로드 거부" in admin.client.get("/certs/upload").text
    with db.session_scope() as sess:
        assert len(sess.scalars(select(CertVersion)).all()) == 1


def test_deploy_success_in_stage_order(make_session, pki):
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "core.example.internal", stage=5)
    add_target(admin, "canary.example.internal", stage=0)
    for i in range(4):
        add_target(admin, f"web{i}.example.internal", stage=1)
    resp = admin.post("/certs/1/deploy", token_from="/certs/1")
    assert resp.headers["location"] == "/deployments/1"
    status, message, results = wait_finished(1)
    assert status == "success" and message is None
    assert results[0] == ("canary.example.internal", "success")
    assert results[-1] == ("core.example.internal", "success")
    assert all(s == "success" for _, s in results) and len(results) == 6
    assert "성공 6" in admin.client.get("/deployments/1").text
    assert "simulate" in admin.client.get("/deployments/1/log/1").text


def test_canary_failure_stops_everything(make_session, pki):
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "canary.example.internal", stage=0)
    add_target(admin, "web1.example.internal", stage=1)
    add_target(admin, "web2.example.internal", stage=1)
    with db.session_scope() as sess:
        canary = sess.scalar(select(Target).where(Target.name == "canary.example.internal"))
        canary.params_json = json.dumps({**canary.params, "simulate_fail": True})
    admin.post("/certs/1/deploy", token_from="/certs/1")
    status, message, results = wait_finished(1)
    assert status == "failed" and "0단계" in message
    assert dict(results) == {
        "canary.example.internal": "failed",
        "web1.example.internal": "skipped",
        "web2.example.internal": "skipped",
    }


def test_disabled_target_not_deployed(make_session, pki):
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "on.example.internal")
    admin.post("/targets/new", {"name": "off.example.internal", **{k: v for k, v in NGINX.items() if k != "enabled"}})
    admin.post("/certs/1/deploy", token_from="/certs/1")
    _, _, results = wait_finished(1)
    assert results == [("on.example.internal", "success")]


def test_deploy_without_targets_refused(make_session, pki):
    admin = make_session()
    upload(admin, pki)
    resp = admin.post("/certs/1/deploy", token_from="/certs/1")
    assert resp.headers["location"] == "/certs/1"
    with db.session_scope() as sess:
        assert sess.scalar(select(Deployment)) is None


def test_credentials_encrypted_and_kind_checked(make_session, settings):
    admin = make_session()
    admin.post("/credentials/new", {"name": "win", "kind": "winrm", "username": "svc", "secret": "Pw-For-Test-1"},
               token_from="/credentials")
    page = admin.client.get("/credentials").text
    assert "Pw-For-Test-1" not in page and "저장됨" in page
    with db.session_scope() as sess:
        cred = sess.scalar(select(Credential))
        assert b"Pw-For-Test-1" not in cred.secret_enc
    # winrm 계정을 nginx 대상에 붙이면 거부
    resp = admin.post("/targets/new", {"name": "a.example.internal", **NGINX, "credential": "win"})
    assert resp.headers["location"] == "/targets/new"
    # iis 대상에는 허용
    resp = admin.post("/targets/new", {"name": "w.example.internal", "type": "iis",
                                       "iis_site": "Default Web Site", "credential": "win", "enabled": "on"})
    assert resp.headers["location"] == "/targets"
    # 사용 중인 계정은 삭제 불가
    admin.post("/credentials/1/delete", {"name": "win"}, token_from="/credentials")
    assert ("error", "대상 1대가 사용 중이라 삭제할 수 없다.") in _flashes(admin.client.get("/credentials").text)
    with db.session_scope() as sess:
        assert sess.scalar(select(Credential)) is not None


def test_csv_import_all_or_nothing(make_session):
    admin = make_session()
    good = "name,type,stage,cert_path,key_path,iis_site\n" \
           "a.example.internal,nginx,0,/etc/nginx/ssl/a.pem,/etc/nginx/ssl/a.key,\n" \
           "b.example.internal,iis,2,,,Default Web Site\n"
    admin.post("/targets/import", files={"csv": ("t.csv", good.encode("utf-8"))})
    with db.session_scope() as sess:
        assert {t.name: t.stage for t in sess.scalars(select(Target))} == {
            "a.example.internal": 0, "b.example.internal": 2}
    bad = good + "c.example.internal,nginx,1,not-absolute,/etc/c.key,\n"
    admin.post("/targets/import", files={"csv": ("t.csv", bad.encode("utf-8"))})
    assert "4번째 줄" in admin.client.get("/targets").text
    with db.session_scope() as sess:
        assert len(sess.scalars(select(Target)).all()) == 2


_CRED_CSV = "name,type,stage,credential,cert_path,key_path,iis_site\n"
_CRED_NGINX = "{name},nginx,0,{cred},/etc/nginx/ssl/a.pem,/etc/nginx/ssl/a.key,\n"


def _import_csv(admin, text):
    """CSV 를 가져온 뒤 화면에 뜬 안내 문구들."""
    resp = admin.post("/targets/import", files={"csv": ("t.csv", text.encode("utf-8"))})
    assert resp.status_code == 303 and resp.headers["location"] == "/targets"
    return _flashes(admin.client.get("/targets").text)


def _add_credentials(admin):
    for cred in ({"name": "linux-deploy", "kind": "ssh", "username": "deploy"},
                 {"name": "win-deploy", "kind": "winrm", "username": "svc", "secret": "Pw-For-Test-1"}):
        assert admin.post("/credentials/new", cred, token_from="/credentials").headers["location"] == "/credentials"


def test_csv_import_links_credentials(make_session):
    """접속 계정 칸이 채워진 CSV 로 새 대상을 등록하고, 이미 있는 대상도 고친다.

    새 대상을 값을 채우기 전에 세션에 넣으면, 계정을 찾는 조회가 이름 없는 행을 먼저 저장하려다 500 으로 끝난다.
    새 대상은 배포에 넣고, 배포에서 빼 둔 대상은 다시 가져와도 빠진 채로 둔다.
    """
    admin = make_session()
    _add_credentials(admin)
    old = _CRED_CSV + _CRED_NGINX.format(name="old.example.internal", cred="")
    assert _import_csv(admin, old) == [("info", "가져오기 완료: 추가 1대, 수정 0대")]
    with db.session_scope() as sess:
        sess.scalar(select(Target)).enabled = False
    text = (_CRED_CSV + _CRED_NGINX.format(name="old.example.internal", cred="linux-deploy")
            + _CRED_NGINX.format(name="new.example.internal", cred="linux-deploy")
            + "win.example.internal,iis,2,win-deploy,,,Default Web Site\n"
            + _CRED_NGINX.format(name="none.example.internal", cred=""))
    assert _import_csv(admin, text) == [("info", "가져오기 완료: 추가 3대, 수정 1대")]
    with db.session_scope() as sess:
        assert {t.name: (t.credential and t.credential.name, t.enabled) for t in sess.scalars(select(Target))} == {
            "old.example.internal": ("linux-deploy", False), "new.example.internal": ("linux-deploy", True),
            "win.example.internal": ("win-deploy", True), "none.example.internal": (None, True)}
    # 칸을 비운 CSV 를 다시 가져오면 접속 계정이 풀린다
    assert _import_csv(admin, old) == [("info", "가져오기 완료: 추가 0대, 수정 1대")]
    with db.session_scope() as sess:
        assert sess.scalar(select(Target).where(Target.name == "old.example.internal")).credential is None


@pytest.mark.parametrize("cred, reason", [
    ("missing", "접속 계정을 찾을 수 없다: missing"),
    ("win-deploy", "접속 계정 'win-deploy' 의 종류가 맞지 않다 (ssh 필요)"),
])
def test_csv_import_bad_credential_stores_nothing(make_session, cred, reason):
    """새 대상의 접속 계정이 없거나 종류가 다르면 까닭을 알리고, 앞의 맞는 줄도 저장하지 않는다."""
    admin = make_session()
    _add_credentials(admin)
    text = (_CRED_CSV + _CRED_NGINX.format(name="a.example.internal", cred="linux-deploy")
            + _CRED_NGINX.format(name="b.example.internal", cred=cred))
    assert _import_csv(admin, text) == [
        ("error", f"가져오기 실패 (아무것도 저장하지 않았다): b.example.internal: {reason}")]
    with db.session_scope() as sess:
        assert sess.scalar(select(Target)) is None


def test_csv_import_long_credential_message_fits_cookie(make_session):
    """접속 계정 칸이 아주 길어도 까닭이 화면에 뜬다.

    안내 문구는 세션 쿠키에 담긴다. 브라우저는 이름과 값이 4096바이트를 넘는 쿠키를 버리지만 시험용 client 는
    버리지 않으므로 크기를 직접 잰다.
    """
    admin = make_session()
    text = _CRED_CSV + _CRED_NGINX.format(name="a.example.internal", cred="가" * 3000)
    resp = admin.post("/targets/import", files={"csv": ("t.csv", text.encode("utf-8"))})
    cookies = [c.split(";")[0] for c in resp.headers.get_list("set-cookie")]
    assert cookies and max(map(len, cookies)) < 4096
    [(kind, message)] = _flashes(admin.client.get("/targets").text)
    assert kind == "error" and "a.example.internal: 접속 계정을 찾을 수 없다: 가가가" in message


@pytest.mark.parametrize("change, reason", [
    (lambda good: good.replace("\n", "\r"), ": 1번째 줄부터 CSV 를 읽을 수 없다"),  # 줄바꿈이 CR 뿐
    (lambda good: good + "b,ngi\rnx\n", ": 3번째 줄부터 CSV 를 읽을 수 없다"),  # 한 줄에만 CR 이 끼어 있음
    (lambda good: good + '"' + "x\n" * 80_000, ": 3번째 줄부터 CSV 를 읽을 수 없다"),  # 한 칸이 128KB 를 넘음
    (lambda good: good + "," * 7 + "x\n", ": 3번째 줄: 이름: "),  # 열 이름보다 많은 칸에만 값이 있음
], ids=["cr-only", "stray-cr", "huge-cell", "only-extra-cell"])
def test_csv_import_malformed_file_is_refused(make_session, change, reason):
    """CSV 로 읽을 수 없는 파일, 열 이름 밖의 칸에만 값이 있는 줄은 500 이 아니라 까닭을 알리고, 저장하지 않는다."""
    admin = make_session()
    text = change(_CRED_CSV + _CRED_NGINX.format(name="a.example.internal", cred=""))
    [(kind, message)] = _import_csv(admin, text)
    assert kind == "error" and message.startswith("가져오기 실패 (아무것도 저장하지 않았다): ") and reason in message
    with db.session_scope() as sess:
        assert sess.scalar(select(Target)) is None


def _csv_rows(*sites):
    """행마다 마지막 열(iis_site) 값만 다른 nginx 대상 CSV."""
    return _CRED_CSV + "".join(
        _CRED_NGINX.format(name=f"{name}.example.internal", cred="").replace(",\n", f",{site}\n")
        for name, site in zip("abcd", sites))


def _iis_rows(columns, *rows):
    """name, type, iis_site 뒤에 columns 열이 더 있는 iis 대상 CSV. rows 는 대상마다 그 뒤 칸들."""
    return f"name,type,iis_site,{columns}\n" + "".join(
        f"{name}.example.internal,iis,Site{row}\n" for name, row in zip("abcd", rows))


@pytest.mark.parametrize("text, reason", [
    # 둘째 대상에서 따옴표를 닫지 않음. 앞의 빈 줄도 줄 번호에 센다.
    (_csv_rows("", '"', "", "").replace("\nb.", "\n\n\nb."), "5번째 줄부터 CSV 를 읽을 수 없다"),
    # 닫지 않은 따옴표 뒤에서 다음 따옴표를 만남
    (_csv_rows('"Site', '"Site"', ""), "2번째 줄부터 CSV 를 읽을 수 없다"),
    # 닫지 않은 따옴표 둘이 짝이 되어 사이 줄을 삼킴
    (_csv_rows('"', "", '"', ""), "2번째 줄: 다른 대상(b.example.internal)"),
    (_csv_rows("", '"', '"', ""), "3번째 줄: 다른 대상(c.example.internal)"),
    ("name,type,iis_site,cert_path,key_path\n"
     'a.example.internal,nginx,",/etc/nginx/ssl/a.pem,/etc/nginx/ssl/a.key\n'
     'b.example.internal,nginx,",/etc/nginx/ssl/b.pem,/etc/nginx/ssl/b.key\n', "2번째 줄: 다른 대상(b.example.internal)"),
    # 허브가 쓰지 않는 열: 위와 같다는 뜻으로 적은 " 둘, 뒤 칸을 줄여 쓴 행
    (_iis_rows("비고,담당", ',",kim', ',",kim', ",,kim"), "2번째 줄: 다른 대상(b.example.internal)"),
    (_iis_rows("비고,담당", ',"확인', "", "", ',확인"'), "2번째 줄: 다른 대상(b.example.internal)"),
    # 열 이름보다 많은 칸, 이름이 같은 (빈) 열 둘 가운데 앞 열
    (_iis_rows("비고", ',,"', ',,"', ""), "2번째 줄: 다른 대상(b.example.internal)"),
    (_iis_rows(",", ',",', ',",', ",,"), "2번째 줄: 다른 대상(b.example.internal)"),
    # 뒤 대상의 이름 칸 끝에서 닫힘
    (_iis_rows("비고", ',"', ",", "").replace("b.example.internal", 'b.example.internal"'),
     "2번째 줄: 다른 대상(b.example.internal)"),
    # 이름 뒤에 줄바꿈 없는 공백(U+00A0)이 붙음. 이름을 읽을 때도 이 공백은 떼고 받는다.
    (_iis_rows("비고", ',"', ',"', "").replace("b.example.internal", "b.example.internal\u00a0"),
     "2번째 줄: 다른 대상(b.example.internal)"),
    # 유형이 마지막 열이고 (대문자) 줄바꿈이 CRLF
    ('name,iis_site,type\r\na.example.internal,",IIS\r\nb.example.internal,",IIS\r\n',
     "2번째 줄: 다른 대상(b.example.internal)"),
    # 줄 맨 앞에서 닫혀 앞 대상이 삼켜짐
    ('비고,name,type,iis_site\n",a.example.internal,iis,Site\n",b.example.internal,iis,Site\n',
     "2번째 줄: 다른 대상(a.example.internal)"),
    # 열 이름 줄에서 시작함
    (_iis_rows('"', "", ',"', ""), "1번째 줄: 다른 대상(a.example.internal)"),
    # 앞에 빈 줄과 여러 줄인 칸이 있어도 파일의 줄 번호를 알린다
    (_iis_rows("비고", ',"첫 줄\n둘째 줄"\n', ',"', ',"', ""), "5번째 줄: 다른 대상(c.example.internal)"),
], ids=["to-end", "next-quote", "pair", "pair-adjacent", "pair-hub-column", "pair-ditto", "pair-short-rows",
        "pair-extra-cell", "pair-same-column-names", "pair-in-name", "pair-nbsp", "pair-crlf", "pair-line-start", "pair-header", "pair-line-number"])
def test_csv_import_refuses_unclosed_quote(make_session, text, reason):
    """따옴표를 닫지 않아 다른 대상이 한 칸에 삼켜지는 파일은 거부한다. 남은 대상만 조용히 등록하지 않는다."""
    admin = make_session()
    [(kind, message)] = _import_csv(admin, text)
    assert kind == "error" and message.startswith(f"가져오기 실패 (아무것도 저장하지 않았다): {reason}")
    with db.session_scope() as sess:
        assert sess.scalar(select(Target)) is None


def test_csv_import_accepts_proper_quotes(make_session):
    """바르게 닫은 따옴표는 받는다: 쉼표나 따옴표가 든 값, 값 앞뒤의 줄바꿈."""
    admin = make_session()
    text = ("name,type,cert_path,key_path,iis_site\r\n"
            'a.example.internal,iis,,,"Site, ""A"""\r\n'
            '"b.example.internal","iis","","","\nSite B\n"\r\n'
            'c.example.internal,iis,,,Site "C"')
    assert _import_csv(admin, text) == [("info", "가져오기 완료: 추가 3대, 수정 0대")]
    with db.session_scope() as sess:
        assert {t.name: t.params["iis_site"] for t in sess.scalars(select(Target))} == {
            "a.example.internal": 'Site, "A"', "b.example.internal": "Site B", "c.example.internal": 'Site "C"'}


@pytest.mark.parametrize("text", [
    _iis_rows('"비고\n(위치, 담당, 용도, 층)"', ',"담당 홍길동\n포트 80, 443, 8080, 8443"', ',"이전 서버\nWindows 2019, IIS"'),
    _iis_rows("", ',"담당 홍길동\nweb1, 교체 예정"', ","),
    _iis_rows("비고", ',,"담당 홍길동\n내선 1234"', ""),
    # 여러 줄인 칸이 이름보다 앞이면 그 끝줄에 이 행 자신의 이름과 유형이 온다
    '비고,name,type,iis_site\n"1층\n전산실",a.example.internal,iis,Site\n"2층\n",b.example.internal,iis,Site\n',
], ids=["commas", "unnamed-column", "extra-cell", "before-name"])
def test_csv_import_accepts_multiline_notes(make_session, text):
    """허브가 쓰지 않는 칸에는 여러 줄이 있어도 된다 (엑셀의 Alt+Enter). 삼켜진 대상으로 잘못 보지 않는다."""
    admin = make_session()
    assert _import_csv(admin, text) == [("info", "가져오기 완료: 추가 2대, 수정 0대")]


def test_csv_import_error_counts_rows_like_excel(make_session):
    """값이 틀린 행은 엑셀에서 보는 행 번호로 알린다: 빈 줄과 쉼표뿐인 줄도 세고, 여러 줄인 칸은 한 행으로 센다."""
    admin = make_session()
    text = _iis_rows("비고", ',"첫 줄\n둘째 줄"\n\n,,,', ",").replace("b.example.internal", "b_x")
    [(kind, message)] = _import_csv(admin, text)
    assert kind == "error" and ": 5번째 줄: 이름: " in message


def test_csv_import_skips_only_blank_lines(make_session):
    """쉼표나 공백뿐인 줄은 칸 수가 열 이름과 달라도 건너뛴다. 값이 있는 줄은 끝에 쉼표가 더 있어도 넣는다."""
    admin = make_session()
    good = _CRED_NGINX.format(name="a.example.internal", cred="")
    more = _CRED_NGINX.format(name="b.example.internal", cred="").replace("\n", ",,\n")
    text = _CRED_CSV + "," * 9 + "\n" + good + ",,\n , \n" + more + "," * 9 + "\n"
    assert _import_csv(admin, text) == [("info", "가져오기 완료: 추가 2대, 수정 0대")]


def test_write_routes_answer_and_audit(make_session, pki):
    """업로드, 대상 저장, 가져오기, 계정 등록의 안내 문구·이동할 화면·감사 기록·저장 값."""
    admin = make_session("admin")

    def answer(resp):
        assert resp.status_code == 303
        location = resp.headers["location"]
        return location, _flashes(admin.client.get(location).text)

    assert answer(upload(admin, pki)) == (
        "/certs/1", [("info", "검증을 통과했다. 내용을 확인한 뒤 배포를 시작할 것.")])
    assert answer(upload(admin, pki)) == ("/certs/1", [("error", "이미 등록된 인증서다 (버전 #1).")])
    target = {"name": "a.example.internal", **NGINX}
    assert answer(admin.post("/targets/new", target)) == ("/targets", [])
    assert answer(admin.post("/targets/new", target)) == (
        "/targets/new", [("error", "같은 이름의 대상이 이미 있다.")])
    csv = _CSV + b"b.example.internal,nginx,1,/etc/nginx/ssl/b.pem,/etc/nginx/ssl/b.key,\n"
    assert answer(admin.post("/targets/import", files={"csv": ("t.csv", csv)})) == (
        "/targets", [("info", "가져오기 완료: 추가 1대, 수정 1대")])
    cred = {"name": "linux-deploy", "kind": "ssh", "username": "deploy"}
    assert answer(admin.post("/credentials/new", cred, token_from="/credentials")) == ("/credentials", [])
    assert answer(admin.post("/credentials/new", {**cred, "username": "other"},
                             token_from="/credentials")) == (
        "/credentials", [("error", "같은 이름의 접속 계정이 이미 있다.")])
    with db.session_scope() as sess:
        version = sess.get(CertVersion, 1)
        assert version.uploaded_by == "admin"
        assert [(c.name, c.kind, c.username) for c in sess.scalars(select(Credential))] == [
            ("linux-deploy", "ssh", "deploy")]
        audit = [(a.username, a.action, a.detail) for a in sess.scalars(
            select(AuditLog).where(AuditLog.action.not_like("login.%")).order_by(AuditLog.id))]
        uploaded = f"버전 #1, {version.cn}, {version.fp_sha256}"
    assert audit == [
        ("admin", "cert.upload", uploaded),
        ("admin", "target.save", "a.example.internal"),
        ("admin", "target.import", "추가 1, 수정 1"),
        ("admin", "credential.add", "linux-deploy (ssh)"),
    ]


def test_pages_render(make_session, pki):
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "web.example.internal")
    admin.post("/certs/1/deploy", token_from="/certs/1")
    wait_finished(1)
    for path in ("/", "/certs/upload", "/certs/1", "/targets", "/targets/new", "/targets/1/edit",
                 "/credentials", "/deployments/1", "/audit"):
        resp = admin.client.get(path)
        assert resp.status_code == 200, path
    assert admin.client.get("/certs/999").status_code == 404


# ---------- 이벤트 루프를 막지 않는다 ----------

def _alongside(app, cookies, request, ready, release=lambda: None):
    """request(client) 를 보내고, 그 요청이 기다리기 시작하면(await ready()) GET /login 을 보낸다.

    (/login 이 답할 때 request 가 아직 끝나지 않았는지, /login 응답, request 의 응답)을 돌려준다.
    /login 이 답하면 release() 로 request 가 기다리던 것을 풀어 준다. request 가 이벤트 루프를 막으면
    /login 은 그 일이 끝난 뒤에야 답하므로 첫 값이 거짓이 된다 (막힌 일은 시험이 정한 긴 시간 뒤에
    풀린다). 걸린 시간을 재지 않으므로, 기계가 바빠 답이 늦어도 틀리지 않는다.
    """
    async def scenario():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver",
                                     cookies=cookies) as client:
            task = asyncio.create_task(request(client))
            await ready()
            other = await client.get("/login")
            pending = not task.done()
            release()
            return pending, other, await task

    return asyncio.run(scenario())


def _when_audited(monkeypatch, action):
    """감사 기록 action 이 남을 때 켜지는 threading.Event (기록은 그대로 남긴다)."""
    seen = threading.Event()
    audit = db.audit

    def watching(sess, username, name, detail=""):
        audit(sess, username, name, detail)
        if name == action:
            seen.set()

    monkeypatch.setattr(db, "audit", watching)
    return seen


async def _waited(event, timeout=10):
    assert await asyncio.to_thread(event.wait, timeout)


_CSV = b"name,type,stage,cert_path,key_path,iis_site\na.example.internal,nginx,0,/etc/nginx/ssl/a.pem,/etc/nginx/ssl/a.key,\n"


@contextlib.contextmanager
def _db_write_held(settings, seconds):
    """다른 연결이 DB 쓰기 잠금을 쥔다 (배포·점검 결과를 쓰는 중인 것처럼).

    돌려주는 release() 로 풀고, 부르지 않으면 seconds 초 뒤에 저절로 푼다.
    """
    holder = sqlite3.connect(settings.data_dir / "test.db", timeout=5, isolation_level=None,
                             check_same_thread=False)
    holder.execute("BEGIN IMMEDIATE")
    once = threading.Lock()

    def release():
        if once.acquire(blocking=False):
            holder.execute("ROLLBACK")

    timer = threading.Timer(seconds, release)
    timer.start()
    try:
        yield release
    finally:
        timer.cancel()
        release()
        timer.join()
        holder.close()


@pytest.mark.sqlite_only  # SQLite 파일 DB 의 잠금으로 시험한다
@pytest.mark.parametrize("route", ["login", "upload", "target", "import", "credential"])
def test_write_waiting_for_db_does_not_block_other_requests(make_session, pki, settings, route):
    """쓰기가 DB 잠금을 기다리는 동안에도 다른 화면은 응답한다.

    배포·점검 스레드가 DB 에 쓰는 중이면 다른 쓰기는 최대 30초 기다린다.
    async 라우트가 그 기다림을 이벤트 루프에서 하면 그동안 허브 전체가 멈춘다.
    DB 잠금은 다른 화면이 답한 뒤에 푼다 (막는 구현이면 10초 뒤에 저절로 풀린 다음에야 답한다).
    """
    session = make_session(None if route == "login" else "admin")
    path, data, files, token_from, location = {
        "login": ("/login", {"username": "admin", "password": make_session.passwords["admin"]},
                  None, "/login", "/"),
        "upload": ("/certs/upload", {},
                   {"cert": ("fullchain.pem", pem(pki.leaf) + pem(pki.inter)),
                    "key": ("privkey.pem", key_pem(pki.leaf_key))},
                   "/certs/upload", "/certs/1"),
        "target": ("/targets/new", {"name": "a.example.internal", **NGINX}, None, "/targets", "/targets"),
        "import": ("/targets/import", {}, {"csv": ("t.csv", _CSV)}, "/targets", "/targets"),
        "credential": ("/credentials/new", {"name": "c1", "kind": "ssh", "username": "deploy"},
                       None, "/credentials", "/credentials"),
    }[route]
    token = session.csrf(token_from)
    with _db_write_held(settings, 10.0) as release:
        pending, other, resp = _alongside(
            session.client.app, session.client.cookies,
            lambda client: client.post(path, data={**data, "csrf": token}, files=files),
            ready=lambda: asyncio.sleep(0.3),  # 쓰기 요청이 DB 잠금을 기다리기 시작한다
            release=release,
        )
    assert other.status_code == 200 and pending
    assert resp.status_code == 303 and resp.headers["location"] == location


async def _post(app, cookies, path, data, files):
    """요청 하나를 보내고 (상태, 이동할 곳, 그 화면의 안내 문구)."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver", cookies=cookies) as client:
        resp = await client.post(path, data=data, files=files)
        if resp.status_code != 303:
            return resp.status_code, None, []
        location = resp.headers["location"]
        return 303, location, _flashes((await client.get(location)).text)


def _prepared(make_session, path, data, files, token_from):
    """따로 로그인한 운영자 한 명의 요청 (안내 문구는 세션마다 따로 남는다)."""
    session = make_session("admin")
    return session.client.cookies, path, {**data, "csrf": session.csrf(token_from)}, files


@pytest.mark.parametrize("route", ["upload", "import"])
def test_same_write_sent_twice_at_once(make_session, pki, settings, route):
    """같은 쓰기를 거의 동시에 두 번 보내도(두 번 누름, 두 운영자) 둘 다 정상으로 답한다.

    쓰기는 한 번에 하나씩 처리하므로, 뒤 요청은 앞 요청이 넣은 것을 보고 '이미 있다' 쪽으로 답한다.
    다른 연결이 쓰기 잠금을 쥐고 있어 둘이 함께 기다렸다가 풀리는 경우에도 같다.
    함께 처리하면 둘 다 '없다'고 보고 넣다가 하나가 DB 중복 오류(500)로 끝난다.
    """
    write = {
        "upload": ("/certs/upload", {},
                   {"cert": ("fullchain.pem", pem(pki.leaf) + pem(pki.inter)),
                    "key": ("privkey.pem", key_pem(pki.leaf_key))}, "/certs/upload"),
        "import": ("/targets/import", {}, {"csv": ("t.csv", _CSV)}, "/targets"),
    }[route]
    requests = [_prepared(make_session, *write) for _ in range(2)]
    app = make_session(None).client.app

    async def scenario():
        return await asyncio.gather(*(_post(app, *item) for item in requests))

    with _db_write_held(settings, 1.5):
        results = asyncio.run(scenario())
    if route == "upload":
        expected = [
            (303, "/certs/1", [("info", "검증을 통과했다. 내용을 확인한 뒤 배포를 시작할 것.")]),
            (303, "/certs/1", [("error", "이미 등록된 인증서다 (버전 #1).")]),
        ]
    else:
        expected = [
            (303, "/targets", [("info", "가져오기 완료: 추가 1대, 수정 0대")]),
            (303, "/targets", [("info", "가져오기 완료: 추가 0대, 수정 1대")]),
        ]
    assert sorted(results) == sorted(expected), results
    with db.session_scope() as sess:
        assert len(sess.scalars(select(CertVersion if route == "upload" else Target)).all()) == 1


def test_target_added_while_import_runs(make_session, monkeypatch):
    """가져오기가 대상을 넣는 사이 같은 이름의 대상을 화면에서 등록해도 가져오기가 깨지지 않는다.

    가져오기는 이름으로 찾아 없으면 넣는다. 등록이 그 사이에 끼어들어 먼저 넣으면 가져오기가 DB 중복
    오류(500)로 끝난다. 쓰기는 한 번에 하나씩 처리하므로 등록은 가져오기가 끝난 뒤 '이미 있다'로 답한다.
    """
    inside, added = threading.Event(), threading.Event()
    audit = db.audit

    def slow_import(sess, username, action, detail=""):
        audit(sess, username, action, detail)
        if action == "target.import":
            inside.set()
            added.wait(2.0)  # 가져오기가 찾아본 뒤 저장하기 전: 등록이 끼어들 틈

    monkeypatch.setattr(db, "audit", slow_import)
    importing = _prepared(make_session, "/targets/import", {}, {"csv": ("t.csv", _CSV)}, "/targets")
    adding = _prepared(make_session, "/targets/new", {"name": "a.example.internal", **NGINX}, None,
                       "/targets")
    app = make_session(None).client.app

    async def scenario():
        first = asyncio.create_task(_post(app, *importing))
        assert await asyncio.to_thread(inside.wait, 5)
        second = await _post(app, *adding)
        added.set()
        return [await first, second]

    assert asyncio.run(scenario()) == [
        (303, "/targets", [("info", "가져오기 완료: 추가 1대, 수정 0대")]),
        (303, "/targets/new", [("error", "같은 이름의 대상이 이미 있다.")]),
    ]


@pytest.mark.parametrize("route", ["target", "credential"])
def test_delete_sent_while_save_runs(make_session, monkeypatch, route):
    """저장이 도는 사이 삭제를 보내도 둘 다 정상으로 답한다. 삭제도 쓰기 차례를 기다린다.

    - 대상: 수정이 대상을 읽은 뒤 쓰기 전에 삭제가 끼어들면, 수정이 지워진 행을 고치려다 500 으로 끝난다.
    - 접속 계정: 대상 등록이 계정을 찾은 뒤 쓰기 전에 계정 삭제가 끼어들면(쓰는 대상이 아직 없다),
      등록이 지워진 계정을 가리켜 DB 오류로 끝나고 '같은 이름의 대상이 이미 있다'로 잘못 답한다.
    차례를 기다리면 삭제는 저장이 끝난 뒤에 처리된다 (계정은 이제 쓰는 대상이 있어 지우지 않는다).
    """
    admin = make_session("admin")
    admin.post("/credentials/new", {"name": "linux-deploy", "kind": "ssh", "username": "deploy"},
               token_from="/credentials")
    admin.post("/targets/new", {"name": "a.example.internal", **NGINX})
    inside, deleted = threading.Event(), threading.Event()
    audit = db.audit

    def slow_save(sess, username, action, detail=""):
        audit(sess, username, action, detail)
        if action == "target.save":
            inside.set()
            deleted.wait(2.0)  # 저장이 확인을 마치고 쓰기 전: 삭제가 끼어들 틈

    monkeypatch.setattr(db, "audit", slow_save)
    saving, deleting, expected = {
        "target": (
            _prepared(make_session, "/targets/1/edit",
                      {"name": "a.example.internal", "host": "10.0.0.9", "orig_name": "a.example.internal", **NGINX},
                      None, "/targets"),
            _prepared(make_session, "/targets/1/delete", {"name": "a.example.internal"}, None, "/targets"),
            [(303, "/targets", []), (303, "/targets", [])],
        ),
        "credential": (
            _prepared(make_session, "/targets/new",
                      {"name": "b.example.internal", "credential": "linux-deploy", **NGINX}, None, "/targets"),
            _prepared(make_session, "/credentials/1/delete", {"name": "linux-deploy"}, None, "/credentials"),
            [(303, "/targets", []), (303, "/credentials", [("error", "대상 1대가 사용 중이라 삭제할 수 없다.")])],
        ),
    }[route]
    app = make_session(None).client.app

    async def scenario():
        first = asyncio.create_task(_post(app, *saving))
        assert await asyncio.to_thread(inside.wait, 5)
        second = await _post(app, *deleting)
        deleted.set()
        return [await first, second]

    assert asyncio.run(scenario()) == expected
    with db.session_scope() as sess:
        targets = {t.name: t.credential_id for t in sess.scalars(select(Target))}
        credentials = sess.scalars(select(Credential.name)).all()
    if route == "target":
        assert targets == {} and credentials == ["linux-deploy"]
    else:
        assert targets == {"a.example.internal": None, "b.example.internal": 1}
        assert credentials == ["linux-deploy"]


@pytest.mark.parametrize("spread", ["one-address", "address-each"])
def test_failed_login_flood_does_not_tie_up_threads(make_session, monkeypatch, spread):
    """틀린 로그인이 한꺼번에 몰려도(스레드 수 40보다 많이) 다른 화면은 바로 응답한다.

    줄 선 로그인은 이벤트 루프 안에서 기다린다. 스레드 안에서 기다리면 스레드가 모두 묶여, 스레드에서
    도는 다른 화면(동기 라우트)은 앞선 시도 스무 번 남짓(번마다 실패 지연 2초)이 끝나야 답한다.
    그래서 10초 안에 답하면 묶이지 않은 것이다 (보통은 0.1초도 걸리지 않는다).
    모든 시도가 한 주소에서 오면(운영의 기본 구성처럼) 주소·계정 줄에서, 주소마다 하나씩 오면 허브 전체
    차례에서 기다린다. 시도마다 연결(보내는 쪽 포트)은 따로다.
    """
    monkeypatch.setattr(main, "LOGIN_FAIL_DELAY", 2.0)
    anon = make_session(None)
    token = anon.csrf("/login")
    failed = _when_audited(monkeypatch, "login.fail")

    def address(i):
        return "172.17.0.1" if spread == "one-address" else f"10.0.0.{i + 1}"

    async def scenario():
        async with contextlib.AsyncExitStack() as stack:
            senders = [await stack.enter_async_context(_client_from(anon, address(i), 50000 + i))
                       for i in range(60)]
            client = await stack.enter_async_context(_client_from(anon, "10.0.1.1"))
            attempts = [
                asyncio.create_task(_send_login(sender, token, "admin", f"wrong-for-test-{i}"))
                for i, sender in enumerate(senders)
            ]
            try:
                await _waited(failed)  # 첫 시도가 실패 지연에 들어갔고, 나머지는 줄 서 있다
                return await asyncio.wait_for(client.get("/login"), 10)
            finally:
                for task in attempts:
                    task.cancel()
                await asyncio.gather(*attempts, return_exceptions=True)

    assert asyncio.run(scenario()).status_code == 200


def test_correct_login_is_not_delayed(make_session, monkeypatch):
    """실패 지연은 틀린 시도에만 둔다 (지연이 30초여도 맞는 로그인은 바로 끝난다)."""
    monkeypatch.setattr(main, "LOGIN_FAIL_DELAY", 30.0)
    anon = make_session(None)
    started = time.perf_counter()
    assert anon.login("admin", make_session.passwords["admin"]).headers["location"] == "/"
    assert time.perf_counter() - started < 10


def test_failed_login_wait_does_not_block_other_requests(make_session, monkeypatch):
    """로그인 실패 뒤 쉬는 동안에도 다른 화면은 응답한다. 실패 지연 자체는 그대로다.

    다른 화면은 실패 지연(5초)이 끝나기 전에 답해야 한다. 이벤트 루프에서 쉬면 지연이 끝난 뒤에야 답한다.
    """
    monkeypatch.setattr(main, "LOGIN_FAIL_DELAY", 5.0)
    anon = make_session(None)
    token = anon.csrf("/login")
    failed = _when_audited(monkeypatch, "login.fail")
    started = time.perf_counter()
    pending, other, resp = _alongside(
        anon.client.app, anon.client.cookies,
        lambda client: client.post(
            "/login", data={"username": "admin", "password": "wrong-for-test", "csrf": token}
        ),
        ready=lambda: _waited(failed),  # 암호를 확인했고, 이제 쉰다
    )
    assert other.status_code == 200 and pending
    assert resp.status_code == 303 and resp.headers["location"] == "/login"
    assert time.perf_counter() - started >= 5.0


def test_login_attempts_wait_in_line(make_session, monkeypatch):
    """로그인 시도는 한 번에 하나씩 처리하고, 같은 주소에서 같은 계정으로 보낸 시도는 온 순서대로다.

    동시에 보내도 실패 지연이 겹치지 않아 암호 대입이 빨라지지 않고,
    맞힌 시도가 줄을 건너뛰어 앞선 실패보다 먼저 답을 받지도 못한다.
    """
    monkeypatch.setattr(main, "LOGIN_FAIL_DELAY", 0.6)
    anon = make_session(None)
    token = anon.csrf("/login")
    right = make_session.passwords["admin"]
    failed = _when_audited(monkeypatch, "login.fail")

    async def scenario():
        transport = httpx.ASGITransport(app=anon.client.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver",
                                     cookies=anon.client.cookies) as client:
            started = time.perf_counter()
            done = {}

            async def attempt(label, password):
                resp = await client.post(
                    "/login", data={"username": "admin", "password": password, "csrf": token}
                )
                done[label] = time.perf_counter() - started
                return resp.headers["location"]

            first = asyncio.create_task(attempt("wrong1", "wrong-for-test-1"))
            await _waited(failed)  # 첫 시도가 차례를 잡고 암호를 확인했다 (이제 실패 지연에 들어간다)
            rest = await asyncio.gather(attempt("right", right), attempt("wrong2", "wrong-for-test-2"))
            return await first, rest, done

    first, rest, done = asyncio.run(scenario())
    assert first == "/login" and rest == ["/", "/login"]
    assert done["wrong1"] < done["right"] < done["wrong2"]
    assert max(done.values()) >= 1.2  # 두 실패 지연(0.6초씩)이 겹치지 않았다
    with db.session_scope() as sess:
        actions = sess.scalars(select(AuditLog.action).where(AuditLog.action.like("login.%"))).all()
    assert sorted(actions) == ["login.fail", "login.fail", "login.ok"]


def _client_from(anon, address, port=50000):
    """anon 의 쿠키로 address 주소(보내는 쪽 포트 port)에서 보내는 비동기 시험 클라이언트."""
    transport = httpx.ASGITransport(app=anon.client.app, client=(address, port))
    return httpx.AsyncClient(transport=transport, base_url="http://testserver", cookies=anon.client.cookies)


def _send_login(client, token, username, password):
    return client.post("/login", data={"username": username, "password": password, "csrf": token})


def test_login_checks_stay_one_at_a_time_across_addresses(make_session, monkeypatch):
    """주소·계정이 달라도 확인은 한 번에 하나씩이다 (실패 지연이 겹치지 않는다).

    줄을 주소·계정별로 나눠도, 주소를 여럿 쓰거나 계정 이름을 바꿔 보내서 암호 대입이 빨라지지 않는다.
    세 시도가 모두 답하려면 실패 지연 세 번(0.6초씩)이 차례로 지나야 한다.
    """
    monkeypatch.setattr(main, "LOGIN_FAIL_DELAY", 0.6)
    anon = make_session(None)
    token = anon.csrf("/login")

    async def attempt(address, username):
        async with _client_from(anon, address) as client:
            resp = await _send_login(client, token, username, "wrong-for-test")
            return resp.headers["location"]

    async def scenario():
        started = time.perf_counter()
        locations = await asyncio.gather(
            attempt("10.0.0.1", "admin"), attempt("10.0.0.2", "operator"), attempt("10.0.0.3", "nobody")
        )
        return locations, time.perf_counter() - started

    locations, took = asyncio.run(scenario())
    assert locations == ["/login"] * 3
    assert took >= 1.7  # 지연 0.6초 세 번 (타이머가 조금 일찍 깨는 것을 감안)


def test_late_correct_guess_waits_for_queued_wrong_guesses(make_session, monkeypatch):
    """같은 주소·같은 계정의 맞힌 시도는 줄이 넘어간 뒤에 와도, 그때 줄 서 있던 틀린 시도 뒤에 선다.

    틀린 시도 A·B 를 보내고, A 가 끝나 B 만 줄에 남았을 때 C·D 를 보낸다. B 가 끝나 C 가 확인을 받고 D 가
    기다릴 때 맞는 암호 E 를 보낸다. 줄에 시도가 남았는데 줄을 지우면 (남은 시도가 하나일 때 지우거나, 줄을 쥔
    시도만 세면) 뒤에 온 시도가 새 줄을 받고, 남은 시도가 끝나며 그 새 줄까지 지워 E 가 D 를 건너뛴다.
    시도는 만든 순서대로 줄에 선다 (줄에 서기 전에는 다른 일을 기다리지 않는다). 시도마다 연결(보내는 쪽 포트)은
    따로다.
    """
    monkeypatch.setattr(main, "LOGIN_FAIL_DELAY", 0.3)
    anon = make_session(None)
    token = anon.csrf("/login")
    right = make_session.passwords["admin"]

    async def scenario():
        done, ports = [], iter(range(50000, 50010))

        def send(label, password):
            async def attempt():
                async with _client_from(anon, "10.0.0.1", next(ports)) as client:
                    resp = await _send_login(client, token, "admin", password)
                done.append(label)
                return resp.headers["location"]

            return asyncio.create_task(attempt())

        a, b = send("A", "wrong-for-test-a"), send("B", "wrong-for-test-b")
        await a  # B 만 줄에 남았다 (확인·실패 지연 중)
        c, d = send("C", "wrong-for-test-c"), send("D", "wrong-for-test-d")
        await b  # C 가 확인을 받고, D 가 줄에서 기다린다
        e = send("E", right)
        return await asyncio.gather(a, b, c, d, e), done

    locations, done = asyncio.run(scenario())
    assert locations == ["/login"] * 4 + ["/"]
    assert done == ["A", "B", "C", "D", "E"]
    assert not anon.client.app.state.login_lines


def _login_during_flood(anon, token, failed, flood, login, flood_from, login_from):
    """flood [(계정, 암호)] 를 flood_from 주소에서 한꺼번에 보내고, 첫 시도가 실패 지연에 들어가면
    login (계정, 암호) 을 login_from 주소에서 보낸다. 시도마다 연결(보내는 쪽 포트)은 따로다.

    (login 응답, 그 응답이 왔을 때 아직 끝나지 않은 flood 시도 수)를 돌려준다. 남은 시도는 취소한다.
    """
    async def scenario():
        async with contextlib.AsyncExitStack() as stack:
            flooders = [await stack.enter_async_context(_client_from(anon, flood_from, 50000 + i))
                        for i in range(len(flood))]
            other = await stack.enter_async_context(_client_from(anon, login_from, 60000))
            attempts = [asyncio.create_task(_send_login(flooder, token, *attempt))
                        for flooder, attempt in zip(flooders, flood)]
            try:
                await _waited(failed)  # 첫 시도가 실패 지연에 들어갔고, 나머지는 줄 서 있다
                resp = await _send_login(other, token, *login)
                return resp, sum(not task.done() for task in attempts)
            finally:
                for task in attempts:
                    task.cancel()
                await asyncio.gather(*attempts, return_exceptions=True)

    return asyncio.run(scenario())


def test_login_flood_on_one_account_does_not_hold_up_other_accounts(make_session, monkeypatch):
    """한 주소에서 한 계정에 틀린 시도가 몰려도, 같은 주소의 다른 계정 로그인은 시도 하나 남짓만 기다린다.

    차례가 계정 사이에서 돌아가므로, 다른 계정의 로그인이 답할 때 몰린 시도 8개는 거의 그대로 남아 있다.
    한 줄로 처리하면 몰린 시도가 모두(번마다 실패 지연 1초) 끝나야 답한다. 걸린 시간 대신 남은 수로
    확인하므로 기계가 바빠도 틀리지 않는다. 다 쓴 줄은 남지 않는다 (취소된 시도 포함).
    """
    monkeypatch.setattr(main, "LOGIN_FAIL_DELAY", 1.0)
    anon = make_session(None)
    token = anon.csrf("/login")
    failed = _when_audited(monkeypatch, "login.fail")
    flood = [("admin", f"wrong-for-test-{i}") for i in range(8)]
    resp, pending = _login_during_flood(anon, token, failed, flood,
                                        ("operator", make_session.passwords["operator"]),
                                        "127.0.0.1", "127.0.0.1")
    assert resp.headers["location"] == "/"
    assert pending >= 5
    assert not anon.client.app.state.login_lines


@pytest.mark.parametrize("names", ["same-account", "many-accounts"])
def test_login_flood_from_one_address_does_not_hold_up_other_addresses(make_session, monkeypatch, names):
    """한 주소에서 몰린 틀린 시도는 다른 주소의 로그인을 시도 하나 남짓만 늦춘다.

    같은 계정(admin)을 노려도, 계정 이름을 바꿔 가며 보내도 그렇다 (줄은 주소별로, 그 안에서 이름별로
    나뉜다). 확인 방법은 위 시험과 같다.
    """
    monkeypatch.setattr(main, "LOGIN_FAIL_DELAY", 1.0)
    anon = make_session(None)
    token = anon.csrf("/login")
    failed = _when_audited(monkeypatch, "login.fail")
    flood = [("admin" if names == "same-account" else f"nobody-{i}", f"wrong-for-test-{i}") for i in range(8)]
    resp, pending = _login_during_flood(anon, token, failed, flood,
                                        ("admin", make_session.passwords["admin"]),
                                        "10.0.0.1", "10.0.0.2")
    assert resp.headers["location"] == "/"
    assert pending >= 5
    assert not anon.client.app.state.login_lines


def test_unknown_account_checks_password_like_known_one(make_session, monkeypatch):
    """없는 계정도 있는 계정과 같은 비용으로 암호를 확인한다: 시작할 때 만든 해시로, scrypt 를 같은 값으로 한 번.

    확인을 건너뛰거나 (쓸 수 없는 해시라 scrypt 전에 실패하는 경우 포함) 더 싸게 하면 그만큼(scrypt 한 번,
    수십 ms) 빨리 답하고, 해시를 시도마다 만들면 그만큼 느리게 답해, 응답 시간으로 계정이 있는지 드러난다.
    """
    monkeypatch.setattr(main, "LOGIN_FAIL_DELAY", 0)
    anon = make_session(None)
    checked, runs = [], []
    verify, scrypt = crypto.verify_password, crypto.hashlib.scrypt
    monkeypatch.setattr(crypto, "verify_password",
                        lambda password, stored: checked.append(stored) or verify(password, stored))

    def counted(password, *, salt, n, r, p, dklen, **rest):
        runs[-1].append((len(salt), n, r, p, dklen))
        return scrypt(password, salt=salt, n=n, r=r, p=p, dklen=dklen, **rest)

    monkeypatch.setattr(crypto.hashlib, "scrypt", counted)
    for username in ("admin", "nobody"):
        runs.append([])  # 이 로그인에서 돌린 scrypt
        assert anon.login(username, "wrong-for-test").headers["location"] == "/login"
    with db.session_scope() as sess:
        known = sess.scalar(select(User.pw_hash).where(User.username == "admin"))
    assert checked == [known, main._NO_USER_HASH]
    assert len(runs[0]) == 1 and runs[1] == runs[0]  # 소금 길이, n, r, p, 결과 길이가 같은 scrypt 한 번씩


def test_unknown_account_never_logs_in(make_session, monkeypatch):
    """없는 계정은 확인용 해시의 암호를 맞혀도 로그인되지 않는다."""
    monkeypatch.setattr(main, "LOGIN_FAIL_DELAY", 0)
    monkeypatch.setattr(main, "_NO_USER_HASH", crypto.hash_password("known-for-test"))
    anon = make_session(None)
    assert anon.login("nobody", "known-for-test").headers["location"] == "/login"
    with db.session_scope() as sess:
        actions = sess.scalars(select(AuditLog.action).where(AuditLog.username == "nobody")).all()
    assert actions == ["login.fail"]


@pytest.mark.sqlite_only  # PostgreSQL 은 64자 넘는 계정을 만들 수 없다 (VARCHAR(64))
def test_long_account_name_is_cut_in_audit_log(make_session, monkeypatch):
    """없는 계정의 이름은 감사 기록에 앞 64자까지만 남기고, 넘으면 원래 길이를 함께 적는다.

    로그인하지 않은 사람이 정하는 값이라, 그대로 남기면 틀린 시도마다 큰 이름으로 DB 와 감사 화면을 키운다.
    있는 계정의 이름은 관리자가 만든 것이라 길어도 그대로 남긴다 (그 사용자의 다른 감사 기록과 같아야 이름으로
    찾을 수 있다). 답은 다른 로그인과 같다.
    """
    monkeypatch.setattr(main, "LOGIN_FAIL_DELAY", 0)
    anon = make_session(None)
    known = "svc-" + "k" * 70
    with db.session_scope() as sess:
        sess.add(User(username=known, pw_hash=crypto.hash_password("known-for-test"), role="viewer"))
    for username, password, location in [
        ("a" * 64 + "b" * 9_936, "wrong-for-test", "/login"),
        ("z" * 65, "wrong-for-test", "/login"),
        ("y" * 64, "wrong-for-test", "/login"),
        (known, "wrong-for-test", "/login"),
        (known, "known-for-test", "/"),
    ]:
        assert anon.login(username, password).headers["location"] == location
    with db.session_scope() as sess:
        rows = sess.execute(
            select(AuditLog.username, AuditLog.action, AuditLog.detail)
            .where(AuditLog.action.like("login.%")).order_by(AuditLog.id)
        ).all()
    assert [tuple(row) for row in rows] == [
        ("a" * 64, "login.fail", "계정 이름 10000자 중 앞 64자만 남김"),
        ("z" * 64, "login.fail", "계정 이름 65자 중 앞 64자만 남김"),
        ("y" * 64, "login.fail", ""),
        (known, "login.fail", ""),
        (known, "login.ok", ""),
    ]


def test_failed_login_wait_does_not_hold_up_writes(make_session, monkeypatch):
    """틀린 로그인이 실패 지연 중이어도, 로그인한 사용자의 저장(쓰기 차례)은 바로 끝난다.

    로그인 차례는 쓰기 차례와 따로다. 같은 차례를 쓰면 로그인하지 않은 사람의 틀린 시도마다 운영자의 저장이
    실패 지연(여기서는 5초)만큼 기다리고, DB 쓰기를 기다리는 저장 뒤에서 로그인도 기다린다. 걸린 시간 대신
    저장이 답할 때 틀린 시도가 아직 끝나지 않았는지로 확인한다.
    """
    monkeypatch.setattr(main, "LOGIN_FAIL_DELAY", 5.0)
    anon, admin = make_session(None), make_session("admin")
    login_token, write_token = anon.csrf("/login"), admin.csrf("/targets")
    failed = _when_audited(monkeypatch, "login.fail")

    async def scenario():
        async with _client_from(anon, "10.0.0.1") as guesser, _client_from(admin, "10.0.0.2") as operator:
            attempt = asyncio.create_task(_send_login(guesser, login_token, "admin", "wrong-for-test"))
            try:
                await _waited(failed)  # 틀린 시도가 확인을 마치고 실패 지연에 들어갔다
                saved = await operator.post(
                    "/targets/new", data={"name": "w.example.internal", **NGINX, "csrf": write_token}
                )
                return saved, not attempt.done()
            finally:
                attempt.cancel()
                await asyncio.gather(attempt, return_exceptions=True)

    saved, pending = asyncio.run(scenario())
    assert saved.headers["location"] == "/targets" and pending
    assert not anon.client.app.state.login_lines


def test_targets_on_one_server_run_one_at_a_time(make_session, pki, monkeypatch):
    """같은 주소의 대상(한 서버의 여러 이름)은 같은 묶음이어도 차례로 돈다 (주소는 대소문자를 가리지 않는다).

    같이 돌면 한쪽의 복구 단계(새로 만든 파일 삭제, .prev 되돌리기)가 다른 쪽이 방금 설치하고 검증까지 마친 같은
    인증서·개인키 파일을 지우거나 되돌린다. 다른 서버의 대상은 그대로 함께 돈다.
    """
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "canary.example.internal", stage=0)
    add_target(admin, "emr.example.internal", stage=1, host="web1.example.internal")
    add_target(admin, "pacs.example.internal", stage=1, host="WEB1.example.internal")
    add_target(admin, "other.example.internal", stage=1, host="web2.example.internal")
    spans, spans_lock = {}, threading.Lock()

    def run(snap):
        started = time.monotonic()
        time.sleep(0.4)
        with spans_lock:
            spans[snap["name"]] = (started, time.monotonic())
        return True, f"[simulate] {snap['name']}"

    monkeypatch.setattr(deployer, "_run_simulated", run)
    assert admin.post("/certs/1/deploy", token_from="/certs/1").headers["location"] == "/deployments/1"
    status, _, results = wait_finished(1)
    assert status == "success" and len(results) == 4

    def overlap(a, b):
        return a[0] < b[1] and b[0] < a[1]

    emr, pacs, other = (spans[f"{n}.example.internal"] for n in ("emr", "pacs", "other"))
    assert not overlap(emr, pacs)
    assert overlap(other, emr) or overlap(other, pacs)  # 묶음(3대)은 그대로 함께 돈다
