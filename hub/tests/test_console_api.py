"""관리 콘솔 (/) 과 읽기 API (/api/...): 권한, JSON 답, 비밀값이 없는지, 옛 주소."""
import re
import secrets
import time
from pathlib import Path

import pytest
from cryptography import x509
from sqlalchemy import select

from app import console, db, main
from app.models import Credential, Deployment, Target
from conftest import Pki, key_pem, pem

JSON = {"Accept": "application/json"}
NGINX = {"type": "nginx", "cert_path": "/etc/nginx/ssl/a.pem", "key_path": "/etc/nginx/ssl/a.key", "enabled": "on"}
STATIC = Path(main.__file__).parent / "static"
READS = ("/api/state", "/api/deployments", "/api/alerts", "/api/audit", "/api/target-form", "/api/credentials", "/api/scripts")


def token(session) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', session.client.get("/").text).group(1)


def send(session, path, data=None, files=None, csrf=None):
    """콘솔이 보내는 꼴: 기존 양식과 같은 본문, Accept 만 JSON."""
    body = {**(data or {}), "csrf": token(session) if csrf is None else csrf}
    return session.client.post(path, data=body, files=files, headers=JSON, follow_redirects=False)


def add_target(session, name="a.example.internal", **extra) -> int:
    resp = send(session, "/targets/new", {"name": name, **NGINX, **extra})
    assert resp.status_code == 200 and resp.json()["ok"], resp.text
    with db.session_scope() as sess:
        return sess.scalar(select(Target.id).where(Target.name == name))


def upload(session, pki) -> None:
    resp = send(session, "/certs/upload", files={
        "cert": ("fullchain.pem", pem(pki.leaf) + pem(pki.inter)), "key": ("privkey.pem", key_pem(pki.leaf_key)),
    })
    assert resp.status_code == 200 and resp.json()["ok"], resp.text


def deploy(session) -> int:
    """버전 #1 을 전체에 배포하고 끝날 때까지 기다린다."""
    reply = send(session, "/certs/1/deploy", {"scope": "all"}).json()
    assert reply["ok"], reply
    dep_id = int(reply["location"].rsplit("/", 1)[1])
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        with db.session_scope() as sess:
            if sess.get(Deployment, dep_id).finished_at is not None:
                return dep_id
        time.sleep(0.05)
    raise AssertionError("배포가 끝나지 않았다")


@pytest.fixture()
def deployed(make_session, pki):
    """대상 한 대에 배포를 마친 허브: (operator 세션, 대상 번호, 배포 번호)."""
    session = make_session("operator")
    target_id = add_target(session)
    upload(session, pki)
    return session, target_id, deploy(session)


# ---------- 권한 ----------

@pytest.mark.parametrize("path", READS + ("/api/versions/1", "/api/deployments/1", "/api/targets/1"))
def test_api_without_login_is_401_json(make_session, path):
    resp = make_session(None).client.get(path, follow_redirects=False)
    assert resp.status_code == 401 and resp.json()["detail"]
    assert "set-cookie" not in resp.headers


@pytest.mark.parametrize("role, refused", [
    ("admin", set()), ("operator", {"/api/credentials"}), ("viewer", {"/api/credentials", "/api/target-form", "/api/scripts"}),
])
def test_api_roles(make_session, role, refused):
    client = make_session(role).client
    replies = {path: client.get(path) for path in READS}
    assert {path for path, resp in replies.items() if resp.status_code == 403} == refused
    assert all(resp.status_code == 200 for path, resp in replies.items() if path not in refused)
    assert all(replies[path].json()["detail"] for path in refused)


def test_viewer_write_is_refused_as_json(make_session):
    resp = send(make_session("viewer"), "/targets/new", {"name": "x.example.internal", **NGINX})
    assert resp.status_code == 403 and resp.json()["detail"]
    with db.session_scope() as sess:
        assert sess.scalar(select(Target)) is None


@pytest.mark.parametrize("bad", ["", "x" * 43])
def test_json_write_still_needs_the_csrf_token(make_session, bad):
    resp = send(make_session("admin"), "/targets/new", {"name": "x.example.internal", **NGINX}, csrf=bad)
    assert resp.status_code == 403
    with db.session_scope() as sess:
        assert sess.scalar(select(Target)) is None


def test_state_token_is_the_page_token(make_session):
    admin = make_session("admin")
    page = token(admin)
    assert admin.client.get("/api/state").json()["csrf"] == page


# ---------- 답의 모양 ----------

def test_write_replies_with_messages_instead_of_a_redirect(make_session):
    admin = make_session("admin")
    ok = send(admin, "/targets/new", {"name": "a.example.internal", **NGINX})
    assert ok.status_code == 200 and ok.json()["ok"] is True and ok.json()["location"] == "/targets"
    bad = send(admin, "/targets/new", {"name": "b.example.internal", **NGINX, "cert_path": "/etc/passwd"})
    assert bad.status_code == 200 and bad.json()["ok"] is False
    assert any(kind == "error" and text for kind, text in bad.json()["messages"])
    for resp in (ok, bad):
        assert "set-cookie" not in resp.headers and "location" not in resp.headers
    # 안내 문구가 세션에 남아 다음 화면에 또 나오지 않는다
    assert 'class="flash' not in admin.client.get("/targets").text


def test_same_write_without_json_accept_still_redirects(make_session):
    resp = make_session("admin").post("/targets/new", {"name": "a.example.internal", **NGINX})
    assert resp.status_code == 303 and resp.headers["location"] == "/targets"


def test_too_large_body_is_413_json(make_session):
    resp = send(make_session("admin"), "/targets/new", {"name": "a" * 40_000, **NGINX})
    assert resp.status_code == 413 and resp.json()["detail"]


def test_api_replies_never_rewrite_the_session_cookie(deployed):
    session, target_id, dep_id = deployed
    for path in ("/api/state", "/api/versions/1", f"/api/deployments/{dep_id}", f"/api/targets/{target_id}", "/api/alerts"):
        resp = session.client.get(path)
        assert resp.status_code == 200 and "set-cookie" not in resp.headers, path
        assert "no-store" in resp.headers["cache-control"], path


# ---------- 내용 ----------

def test_details_after_a_deployment(deployed, pki):
    session, target_id, dep_id = deployed
    client = session.client
    state = client.get("/api/state").json()
    assert state["me"] == {"name": "operator", "role": "operator"} and state["latest_id"] == 1
    assert [t["id"] for t in state["targets"]] == [target_id] and state["held"] == []
    row = state["versions"][0]
    assert (row["cn"], row["key"], row["issuer"]) == ("*.example.internal", "RSA 2048", "Test Inter")
    assert row["last"] == {"id": dep_id, "status": "success"}

    version = client.get("/api/versions/1").json()
    assert [c["name"] for c in version["chain"]] == ["*.example.internal", "Test Inter"]
    assert int(version["serial"].replace(":", ""), 16) == pki.leaf.serial_number
    assert version["uncovered"] == [] and [d["id"] for d in version["deployments"]] == [dep_id]

    dep = client.get(f"/api/deployments/{dep_id}").json()
    assert (dep["status"], dep["hold"], dep["tally"]) == ("success", None, {"success": 1})
    assert [(r["name"], r["target_id"], r["has_log"]) for r in dep["results"]] == [("a.example.internal", target_id, True)]
    assert "log" not in dep["results"][0]

    target = client.get(f"/api/targets/{target_id}").json()
    assert [h["deployment_id"] for h in target["history"]] == [dep_id] and target["history_total"] == 1


@pytest.mark.parametrize("path", [
    "/api/versions/{}", "/api/deployments/{}", "/api/targets/{}", "/certs/{}/fullchain.pem",
])
def test_unknown_and_out_of_range_numbers(make_session, path):
    client = make_session("admin").client
    assert client.get(path.format(999), headers=JSON).status_code == 404
    for bad in (2**80, -1, "x"):
        assert client.get(path.format(bad), headers=JSON).status_code in (404, 422), bad


def test_renamed_target_is_not_linked_from_old_results(deployed):
    """SQLite 는 지운 번호를 다시 준다. 번호가 같아도 이름이 다르면 잇지 않는다."""
    session, target_id, dep_id = deployed
    with db.session_scope() as sess:
        sess.get(Target, target_id).name = "other.example.internal"
    row = session.client.get(f"/api/deployments/{dep_id}").json()["results"][0]
    assert (row["name"], row["target_id"]) == ("a.example.internal", None)


def test_no_secret_in_any_reply(make_session, pki):
    admin = make_session("admin")
    sudo = "sudo-" + secrets.token_hex(12)
    send(admin, "/credentials/new", {"name": "linux", "kind": "ssh", "username": "certdeploy", "secret": sudo})
    with db.session_scope() as sess:
        cred = sess.scalar(select(Credential))
        stored = cred.secret_enc
    assert stored  # 암호가 저장됐다. 아니면 아래 확인이 뜻이 없다
    target_id = add_target(admin, credential="linux")
    upload(admin, pki)
    dep_id = deploy(admin)
    needles = (sudo, str(stored), key_pem(pki.leaf_key).decode().splitlines()[1], "PRIVATE KEY")
    paths = READS + (
        "/api/versions/1", f"/api/deployments/{dep_id}", f"/api/targets/{target_id}", "/certs/1/fullchain.pem",
    )
    for path in paths:
        resp = admin.client.get(path)
        assert resp.status_code == 200, path
        assert not [n for n in needles if n in resp.text], path
    row = admin.client.get("/api/credentials").json()["rows"][0]
    assert row["has_secret"] is True and row["used"] == 1


def test_fullchain_download(deployed, pki):
    resp = deployed[0].client.get("/certs/1/fullchain.pem")
    certs = x509.load_pem_x509_certificates(resp.content)
    assert [c.serial_number for c in certs] == [pki.leaf.serial_number, pki.inter.serial_number]
    assert resp.headers["content-disposition"] == 'attachment; filename="wildcard.example.internal.fullchain.pem"'


def test_uncovered_target_is_reported(make_session):
    session = make_session("operator")
    add_target(session, "a.example.internal")
    other = add_target(session, "a.other.internal")
    upload(session, Pki())
    assert session.client.get("/api/versions/1").json()["uncovered"] == [other]
    covered = {t["name"]: t["covered"] for t in session.client.get("/api/state").json()["targets"]}
    assert covered == {"a.example.internal": True, "a.other.internal": False}


def test_deployment_list_pages(make_session, pki):
    upload(make_session("operator"), pki)
    with db.session_scope() as sess:
        sess.add_all(Deployment(version_id=1, started_by="operator", status="success") for _ in range(55))
    client = make_session("viewer").client
    first = client.get("/api/deployments").json()
    assert (first["total"], first["pages"], len(first["rows"]), first["rows"][0]["id"]) == (55, 2, 50, 55)
    assert [d["id"] for d in client.get("/api/deployments?page=2").json()["rows"]] == [5, 4, 3, 2, 1]


# ---------- 화면 ----------

def test_console_page_has_no_inline_code_and_a_strict_policy(make_session):
    resp = make_session("admin").client.get("/")
    policy = resp.headers["content-security-policy"]
    assert "default-src 'none'" in policy and not re.search(r"unsafe|https?:|\*", policy)
    assert not re.search(r"<script(?![^>]*\bsrc=)|<style|\sstyle=|\son\w+=", resp.text)
    assert not re.search(r"(?:src|href)=\"(?:https?:)?//", resp.text)


@pytest.mark.parametrize("name", sorted(n for n in main._STATIC_TYPES if n.startswith(("console", "login"))))
def test_console_files_load_nothing_from_outside(name):
    found = re.findall(r"https?://[^\s\"'`)]+", (STATIC / name).read_text("utf-8"))
    assert [u for u in found if not u.startswith("http://www.w3.org/")] == []


def test_every_file_the_console_asks_for_is_served(make_session):
    """화면이 부르는 파일과 모듈이 서로 부르는 파일이 모두 허용 목록(main._STATIC_TYPES)에 있다. 하나라도 빠지면 화면이 통째로 안 뜬다."""
    client = make_session("admin").client
    todo = re.findall(r'(?:src|href)="(/static/[^"]+)"', client.get("/").text)
    todo += re.findall(r'(?:src|href)="(/static/[^"]+)"', make_session(None).client.get("/login").text)
    seen = set()
    while todo:
        url = todo.pop()
        if url in seen:
            continue
        seen.add(url)
        resp = client.get(url)
        assert resp.status_code == 200, url
        if url.endswith(".js"):
            todo += [f"/static/{n}" for n in re.findall(r'(?:from|import) "\./([^"]+)"', resp.text)]
        if url.endswith(".css"):
            todo += re.findall(r'url\("(/static/[^"]+)"\)', resp.text)
    assert {"/static/console.js", "/static/console-core.js", "/static/console.css", "/static/login.css", "/static/select.svg"} <= seen


def test_console_is_for_logged_in_users(make_session):
    resp = make_session(None).client.get("/", follow_redirects=False)
    assert resp.status_code == 303 and resp.headers["location"].startswith("/login")


def test_old_dashboard_bookmark_goes_to_status(make_session):
    client = make_session("admin").client
    resp = client.get("/?state=old&evil=//x", follow_redirects=False)
    assert resp.status_code == 303 and resp.headers["location"] == "/status?state=old"
    assert client.get("/?nothing=1", follow_redirects=False).status_code == 200
    assert client.get("/status").status_code == 200


def test_fonts_are_optional(tmp_path):
    assert console.load_fonts(tmp_path) == {} and b"url(" not in console.fonts_css({})
    (tmp_path / "PretendardVariable.woff2").write_bytes(b"x")
    (tmp_path / "other.woff2").write_bytes(b"y")
    fonts = console.load_fonts(tmp_path)
    assert list(fonts) == ["PretendardVariable.woff2"]
    assert b"/static/fonts/PretendardVariable.woff2" in console.fonts_css(fonts)
