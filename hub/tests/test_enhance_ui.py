"""허브 보강 (화면): 현황의 서버별 상태·거르기·정렬, 대상 서버 목록, 대상 상세, 배포 기록·인증서 버전 목록,
버전 화면의 배포 범위 양식과 이름 경고, 링크, 메뉴, 업로드 화면의 검증 항목."""
import json
import re
from datetime import timedelta
from html import unescape

import pytest
from sqlalchemy import event, select

from app import db, listing, main
from app.models import Alert, CertVersion, Credential, Deployment, DeploymentResult, Target, utcnow
from test_app import _flashes, add_target, upload, wait_finished
from test_monitor import FP_NEW, FP_OLD, add_version

FP_ODD = ":".join(["CC"] * 32)  # 허브에 올리지 않은 인증서
NGINX_PARAMS = {"cert_path": "/etc/nginx/ssl/a.pem", "key_path": "/etc/nginx/ssl/a.key",
                "cert_test_cmd": "nginx -t", "cert_service": "nginx"}


# ---------- 도우미 ----------

def mk_target(sess, name, *, stage=1, kind="nginx", host="10.0.0.1", port=443, enabled=True,
              served=None, error=None, checked=True, days_left=60, checked_ago=0, credential=None):
    now = utcnow()
    params = {"iis_site": "Default Web Site"} if kind == "iis" else NGINX_PARAMS
    target = Target(
        name=name, host=host, port=port, type=kind, stage=stage, enabled=enabled,
        params_json=json.dumps(params), credential_id=credential,
        last_check_at=now - timedelta(hours=checked_ago) if checked else None,
        last_served_fp=served, last_check_error=error,
        last_served_not_after=now + timedelta(days=days_left, hours=1) if served else None,
    )
    sess.add(target)
    sess.flush()
    return target


def target_id(name: str) -> int:
    with db.session_scope() as sess:
        return sess.scalar(select(Target.id).where(Target.name == name))


def section(html: str, start: str, end: str | None) -> str:
    body = html.split(start, 1)[1]
    return body.split(end, 1)[0] if end else body


def dashboard_names(html: str) -> list[str]:
    """현황의 대상 서버 표에 보인 이름 (순서대로)."""
    table = section(html, '<h2 id="targets">', "<h2>최근 배포</h2>")
    return [unescape(n) for n in re.findall(r'<td><a href="/targets/\d+">([^<]*)</a>', table)]


def list_names(html: str) -> list[str]:
    """대상 서버 목록에 보인 이름 (순서대로)."""
    table = section(html, "<th>단계</th><th>이름</th>", None)
    return [unescape(n) for n in re.findall(r'<td><a href="/targets/\d+">([^<]*)</a></td>', table)]


def stat(html: str, label: str) -> int:
    return int(re.search(r'<span class="muted">%s</span><b[^>]*>(\d+)</b>' % re.escape(label), html).group(1))


def header(html: str) -> str:
    return re.search(r"<header>.*?</header>", html, re.S).group(0)


def table_rows(html: str, start: str) -> list[str]:
    body = section(html, start, "</table>")
    return [row for row in re.findall(r"<tr>(.*?)</tr>", body, re.S) if "<th>" not in row]  # 머리 줄 빼고


@pytest.fixture()
def fleet(make_session):
    """버전 #1(옛 지문)·#2(기준), 상태가 서로 다른 대상 6대. 관리자 세션을 돌려준다."""
    admin = make_session()
    with db.session_scope() as sess:
        add_version(sess, FP_OLD, 40)
        add_version(sess, FP_NEW, 80)
        cred = Credential(name="linux-deploy", kind="ssh", username="deploy")
        sess.add(cred)
        sess.flush()
        mk_target(sess, "a.example.internal", stage=0, served=FP_NEW, days_left=80, checked_ago=1, credential=cred.id)
        mk_target(sess, "b.example.internal", served=FP_OLD, days_left=40, checked_ago=5, host="10.0.0.2", port=8443)
        mk_target(sess, "c.example.internal", served=FP_ODD, days_left=10, checked_ago=3)
        mk_target(sess, "d.example.internal", stage=2, served=FP_NEW, days_left=79, checked_ago=2,
                  error="TimeoutError: timed out", kind="apache", host="web-d.example.internal")
        mk_target(sess, "e.example.internal", stage=2, checked=False, kind="apache")
        mk_target(sess, "w.example.internal", stage=1, kind="iis", enabled=False, served=FP_NEW, days_left=80)
    return admin


# ---------- A. 현황 ----------

def test_dashboard_counts_states_and_columns(fleet):
    html = fleet.client.get("/status").text
    assert (stat(html, "전체 대상"), stat(html, "일치"), stat(html, "이전 버전"), stat(html, "불일치"),
            stat(html, "접속 오류"), stat(html, "미점검")) == (6, 2, 1, 1, 1, 1)
    # 합계 칸은 그 상태만 보는 링크다
    assert '<a href="/status?state=old#targets"><span class="muted">이전 버전</span>' in html
    rows = {unescape(re.search(r'<a href="/targets/\d+">([^<]*)</a>', r).group(1)): r
            for r in table_rows(html, '<h2 id="targets">')}
    assert '<span class="tag ok">일치</span>' in rows["a.example.internal"]
    assert 'href="/certs/2">버전 #2</a>' in rows["a.example.internal"]
    b = rows["b.example.internal"]
    assert '<span class="tag warn">이전 버전</span>' in b and 'href="/certs/1">버전 #1</a>' in b
    assert "10.0.0.2:8443" in b
    assert f'title="{FP_OLD}">{FP_OLD[:11]}…<' in b
    c = rows["c.example.internal"]
    assert '<span class="tag bad">불일치</span>' in c and "모르는 인증서" in c
    d = rows["d.example.internal"]
    assert '<span class="tag bad">접속 오류</span>' in d and "TimeoutError: timed out" in d
    assert "마지막으로 본 값" in d and "마지막으로 본 값" not in rows["a.example.internal"]
    e = rows["e.example.internal"]
    assert '<span class="tag idle">미점검</span>' in e and "모르는 인증서" not in e
    assert "배포 제외" in rows["w.example.internal"]
    assert f'href="/targets/{target_id("b.example.internal")}">b.example.internal</a>' in b
    # 거르지 않으면 'N대 중 M대' 는 없다
    assert "대 중 " not in html


def test_dashboard_all_mismatch_before_any_upload(make_session):
    admin = make_session()
    with db.session_scope() as sess:
        mk_target(sess, "a.example.internal", served=FP_OLD)
    html = admin.client.get("/status").text
    assert stat(html, "불일치") == 1 and stat(html, "이전 버전") == 0
    assert "아직 업로드한 인증서가 없다" in html


@pytest.mark.parametrize("query,expected", [
    ("q=B.EXAMPLE", ["b.example.internal"]),  # 대소문자 무시
    ("q=10.0.0.2", ["b.example.internal"]),  # 주소
    ("q=:8443", ["b.example.internal"]),  # 포트
    ("q=web-d", ["d.example.internal"]),
    ("q=+c.example+", ["c.example.internal"]),  # 앞뒤 공백
    ("state=old", ["b.example.internal"]),
    ("state=match", ["a.example.internal", "w.example.internal"]),
    ("state=error", ["d.example.internal"]),
    ("state=unknown", ["e.example.internal"]),
    ("state=mismatch", ["c.example.internal"]),
    ("type=apache", ["d.example.internal", "e.example.internal"]),
    ("type=iis", ["w.example.internal"]),
    ("stage=2", ["d.example.internal", "e.example.internal"]),
    ("stage=0", ["a.example.internal"]),
    ("stage=7", []),
    ("type=nginx&stage=1&state=mismatch", ["c.example.internal"]),
    ("q=nothing-like-this", []),
])
def test_dashboard_filters(fleet, query, expected):
    html = fleet.client.get(f"/status?{query}").text
    assert dashboard_names(html) == expected
    assert f"6대 중 {len(expected)}대" in html
    assert stat(html, "전체 대상") == 6 and stat(html, "일치") == 2  # 합계는 거르기와 무관
    if not expected:
        assert "조건에 맞는 대상이 없다." in html


ALL = ["a.example.internal", "b.example.internal", "c.example.internal", "w.example.internal",
       "d.example.internal", "e.example.internal"]


@pytest.mark.parametrize("query", [
    "", "state=bogus", "type=tomcat", "stage=abc", "stage=1.5", "stage=", "sort=zzz", "q=", "enabled=2",
    "state=%00", "stage=99999999999", "q=%20%20",
])
def test_dashboard_ignores_bad_values(fleet, query):
    resp = fleet.client.get(f"/status?{query}")
    assert resp.status_code == 200
    assert dashboard_names(resp.text) == ALL
    assert "대 중 " not in resp.text


@pytest.mark.parametrize("sort,expected", [
    ("stage", ALL),
    ("name", sorted(ALL)),
    # 만료 빠른 순, 모르는 것(점검 전) 맨 뒤. 같으면 단계·이름순 (a 와 w 는 같은 날)
    ("expiry", ["c.example.internal", "b.example.internal", "d.example.internal", "a.example.internal",
                "w.example.internal", "e.example.internal"]),
    # 점검 안 한 것이 먼저, 그다음 오래된 순
    ("checked", ["e.example.internal", "b.example.internal", "c.example.internal", "d.example.internal",
                 "a.example.internal", "w.example.internal"]),
    # 접속 오류 → 불일치 → 이전 버전 → 미점검 → 일치
    ("state", ["d.example.internal", "c.example.internal", "b.example.internal", "e.example.internal",
               "a.example.internal", "w.example.internal"]),
])
def test_dashboard_sort(fleet, sort, expected):
    html = fleet.client.get(f"/status?sort={sort}").text
    assert dashboard_names(html) == expected
    assert f'<option value="{sort}" selected>' in html


def test_dashboard_q_is_cut_and_escaped(fleet):
    long_q = "x" * 150
    html = fleet.client.get("/status", params={"q": long_q}).text
    assert f'name="q" value="{"x" * 100}"' in html and "x" * 101 not in html
    evil = '"><script>alert(1)</script>'
    html = fleet.client.get("/status", params={"q": evil}).text
    assert "<script>alert(1)" not in html
    assert 'value="&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"' in html
    assert dashboard_names(html) == []


def test_dashboard_recent_lists_link_to_full_lists(fleet):
    html = fleet.client.get("/status").text
    assert 'href="/deployments">배포 기록 전체 보기</a>' in html
    assert 'href="/certs">인증서 버전 전체 보기</a>' in html


def test_dashboard_open_alerts_link_to_target(fleet):
    with db.session_scope() as sess:
        sess.add_all([
            Alert(key="mismatch:x", kind="mismatch", subject="b.example.internal", message="m1"),
            Alert(key="unreachable:y", kind="unreachable", subject="gone.example.internal", message="m2"),
            Alert(key="cert-expiry:z", kind="cert-expiry", subject="a.example.internal", message="m3"),
        ])
    html = fleet.client.get("/status").text
    alerts = section(html, "열린 알림 3건", "알림 전체 보기")
    assert f'<a href="/targets/{target_id("b.example.internal")}">b.example.internal</a>' in alerts
    assert "<td>gone.example.internal</td>" in alerts
    # 대상 알림이 아니면 이름이 같아도 잇지 않는다
    assert "<td>a.example.internal</td>" in alerts


# ---------- B. 대상 서버 목록 ----------

@pytest.mark.parametrize("query,expected", [
    ("", ALL),
    ("enabled=0", ["w.example.internal"]),
    ("enabled=1", [n for n in ALL if n != "w.example.internal"]),
    ("q=A.EXAMPLE", ["a.example.internal"]),
    ("type=apache&stage=2", ["d.example.internal", "e.example.internal"]),
    ("state=old", ["b.example.internal"]),
    ("sort=name&enabled=1", sorted(n for n in ALL if n != "w.example.internal")),
    ("enabled=yes", ALL),
])
def test_targets_list_filters(fleet, query, expected):
    html = fleet.client.get(f"/targets?{query}").text
    assert list_names(html) == expected
    if expected != ALL or query == "enabled=1":
        assert f"6대 중 {len(expected)}대" in html


def test_targets_list_status_column_and_buttons(fleet, make_session):
    html = fleet.client.get("/targets").text
    assert "<th>상태</th>" in html and '<span class="tag warn">이전 버전</span> <span class="hint">#1</span>' in html
    b = target_id("b.example.internal")
    assert f'href="/targets/{b}">b.example.internal</a>' in html
    assert f'action="/targets/{b}/enabled"' in html and f'action="/targets/{b}/delete"' in html
    assert 'action="/targets/import"' in html and "linux-deploy" in html
    viewer = make_session("viewer").client.get("/targets").text
    assert f'href="/targets/{b}">b.example.internal</a>' in viewer
    assert "/enabled" not in viewer and "/delete" not in viewer and "linux-deploy" in viewer
    assert "조건에 맞는 대상이 없다." in fleet.client.get("/targets?q=zzz").text


def test_targets_list_without_targets(make_session):
    html = make_session().client.get("/targets").text
    assert "등록된 대상이 없다." in html and 'class="filters"' not in html


# ---------- C. 대상 상세 ----------

def test_target_detail_basic_info_and_state(fleet, make_session):
    a, b = target_id("a.example.internal"), target_id("b.example.internal")
    for role in ("admin", "operator", "viewer"):
        assert make_session(role).client.get(f"/targets/{b}").status_code == 200, role
    html = fleet.client.get(f"/targets/{b}").text
    assert "대상 서버: b.example.internal" in html and '<span class="tag warn">이전 버전</span>' in html
    assert "10.0.0.2:8443" in html and "/etc/nginx/ssl/a.pem" in html and "nginx -t" in html
    assert 'href="/certs/1">버전 #1</a>' in html and FP_OLD in html
    assert "기준 인증서(<a href=\"/certs/2\">버전 #2</a>)가 이 이름을 덮는다." in html
    assert "규칙 위반" not in html
    html = fleet.client.get(f"/targets/{a}").text
    assert "(기준 인증서)" in html and "linux-deploy" in html
    d = fleet.client.get(f"/targets/{target_id('d.example.internal')}").text
    assert "TimeoutError: timed out" in d and "마지막으로 본 값" in d
    c = fleet.client.get(f"/targets/{target_id('c.example.internal')}").text
    assert "모르는 인증서" in c and FP_ODD in c
    e = fleet.client.get(f"/targets/{target_id('e.example.internal')}").text
    assert "아직 점검하지 않았다" in e
    w = fleet.client.get(f"/targets/{target_id('w.example.internal')}").text
    assert "사이트: Default Web Site" in w and "배포 제외" in w


def test_target_detail_buttons_by_role(fleet, make_session):
    b = target_id("b.example.internal")
    for role, shown in (("admin", True), ("operator", True), ("viewer", False)):
        html = make_session(role).client.get(f"/targets/{b}").text
        assert (f'href="/targets/{b}/edit"' in html) is shown, role
        assert (f'action="/targets/{b}/enabled"' in html) is shown, role
    html = fleet.client.get(f"/targets/{b}").text
    form = re.search(r'<form method="post" action="/targets/%d/enabled".*?</form>' % b, html, re.S).group(0)
    assert 'name="csrf"' in form and 'name="name" value="b.example.internal"' in form
    assert 'name="back" value="detail"' in form and 'name="enabled" value="0"' in form


def test_target_detail_not_found_and_bad_ids(fleet, make_session):
    assert fleet.client.get("/targets/999").status_code == 404
    assert fleet.client.get("/targets/0").status_code == 422
    assert fleet.client.get(f"/targets/{2**31}").status_code == 422
    assert fleet.client.get("/targets/abc").status_code == 422
    # /targets/new 는 그대로 양식이다
    assert 'action="/targets/new"' in fleet.client.get("/targets/new").text
    anon = make_session(None)
    assert anon.client.get(f"/targets/{target_id('a.example.internal')}", follow_redirects=False).headers[
        "location"] == "/login"


def test_target_detail_name_coverage_warning(fleet):
    with db.session_scope() as sess:
        tid = mk_target(sess, "x.example.org").id
    html = fleet.client.get(f"/targets/{tid}").text
    assert "가 이 이름(x.example.org)을 덮지 않는다." in html and "배포 시작이 거부된다" in html


def test_target_detail_without_versions(make_session):
    admin = make_session()
    with db.session_scope() as sess:
        tid = mk_target(sess, "a.example.internal", served=FP_OLD).id
    html = admin.client.get(f"/targets/{tid}").text
    assert "아직 업로드한 인증서가 없다." in html and "모르는 인증서" in html


def test_target_detail_shows_rule_violations(fleet):
    with db.session_scope() as sess:
        target = sess.get(Target, target_id("c.example.internal"))
        target.params_json = json.dumps({**NGINX_PARAMS, "cert_test_cmd": "sh -c id"})
    html = fleet.client.get(f"/targets/{target_id('c.example.internal')}").text
    assert "규칙 위반 — 배포할 수 없다" in html and "허용 목록에 없는 명령이다" in html


def test_target_detail_open_alerts(fleet):
    b = target_id("b.example.internal")
    with db.session_scope() as sess:
        sess.add_all([
            Alert(key=f"mismatch:{b}:x", kind="mismatch", subject="b.example.internal", message="열린 불일치"),
            Alert(key=f"unreachable:{b}", kind="unreachable", subject="b.example.internal", message="해소된 것",
                  resolved_at=utcnow()),
            Alert(key="mismatch:9:x", kind="mismatch", subject="c.example.internal", message="다른 대상"),
            Alert(key="deploy-held:1", kind="deploy-held", subject="b.example.internal", message="대상 알림 아님"),
        ])
    html = section(fleet.client.get(f"/targets/{b}").text, "<h2>열린 알림</h2>", "</table>")
    assert "열린 불일치" in html and "배포한 인증서와 다름" in html
    for other in ("해소된 것", "다른 대상", "대상 알림 아님"):
        assert other not in html
    assert "열린 알림이 없다." in fleet.client.get(f"/targets/{target_id('a.example.internal')}").text


def test_target_detail_history_matches_id_and_name(fleet):
    b = target_id("b.example.internal")
    with db.session_scope() as sess:
        d1 = Deployment(version_id=1, started_by="admin", status="success", finished_at=utcnow(), scope="all")
        d2 = Deployment(version_id=2, started_by="admin", status="failed", finished_at=utcnow(), scope="selected")
        sess.add_all([d1, d2])
        sess.flush()
        sess.add_all([
            DeploymentResult(deployment_id=d1.id, target_id=b, target_name="b.example.internal", stage=1,
                             status="success", fp_before=FP_ODD, fp_after=FP_OLD, log="ok", finished_at=utcnow()),
            DeploymentResult(deployment_id=d2.id, target_id=b, target_name="b.example.internal", stage=1,
                             status="failed", fp_before=FP_OLD, log=""),
            DeploymentResult(deployment_id=d2.id, target_id=b, target_name="renamed-before.example.internal",
                             stage=1, status="success"),
            DeploymentResult(deployment_id=d2.id, target_id=target_id("a.example.internal"),
                             target_name="a.example.internal", stage=0, status="success"),
        ])
    html = fleet.client.get(f"/targets/{b}").text
    rows = table_rows(html, "<h2>배포 이력")
    assert len(rows) == 2
    assert 'href="/deployments/2">#2</a>' in rows[0] and 'href="/certs/2">#2</a>' in rows[0]
    assert '<span class="tag bad">실패</span>' in rows[0] and "보기" not in rows[0]
    assert 'href="/deployments/1">#1</a>' in rows[1] and 'href="/certs/1">#1</a>' in rows[1]
    assert f"{FP_ODD[:23]}…" in rows[1] and f"{FP_OLD[:23]}…" in rows[1]
    with db.session_scope() as sess:
        rid = sess.scalar(select(DeploymentResult.id).where(DeploymentResult.log == "ok"))
    assert f'href="/deployments/1/log/{rid}"' in rows[1]
    assert "renamed-before" not in html and "이름이 다른 기록 1건은 보이지 않는다" in html
    assert "배포 이력이 없다." in fleet.client.get(f"/targets/{target_id('e.example.internal')}").text


def test_target_detail_history_is_limited(fleet):
    b = target_id("b.example.internal")
    with db.session_scope() as sess:
        dep = Deployment(version_id=1, started_by="admin", status="success", finished_at=utcnow())
        sess.add(dep)
        sess.flush()
        sess.add_all([DeploymentResult(deployment_id=dep.id, target_id=b, target_name="b.example.internal",
                                       stage=1, status="success") for _ in range(listing.HISTORY_MAX + 5)])
    html = fleet.client.get(f"/targets/{b}").text
    assert len(table_rows(html, "<h2>배포 이력")) == listing.HISTORY_MAX
    assert f"최근 {listing.HISTORY_MAX}건 (전체 {listing.HISTORY_MAX + 5}건)" in html


def test_enabled_toggle_from_detail_returns_there(fleet, make_session):
    b = target_id("b.example.internal")
    operator = make_session("operator")
    resp = operator.post(f"/targets/{b}/enabled", {"enabled": "0", "name": "b.example.internal", "back": "detail"},
                         token_from=f"/targets/{b}")
    assert resp.status_code == 303 and resp.headers["location"] == f"/targets/{b}"
    html = operator.client.get(f"/targets/{b}").text
    assert 'name="enabled" value="1"' in html and ">배포 포함</button>" in html
    # 정해진 값이 아니면 목록으로 (다른 주소로 보내지 않는다)
    for back in ("", "https://evil.example/", "//evil.example", "/audit"):
        resp = operator.post(f"/targets/{b}/enabled", {"enabled": "1", "name": "b.example.internal", "back": back})
        assert resp.headers["location"] == "/targets", back
    # 이름이 다르면 거부하고 상세에 문구를 보인다
    resp = operator.post(f"/targets/{b}/enabled", {"enabled": "0", "name": "zz.example.internal", "back": "detail"})
    assert resp.headers["location"] == f"/targets/{b}"
    assert _flashes(operator.client.get(f"/targets/{b}").text)[0][1].startswith("대상이 바뀌었다")
    # 보기 전용과 CSRF 없는 요청은 그대로 거부
    assert make_session("viewer").post(f"/targets/{b}/enabled",
                                       {"enabled": "0", "name": "b.example.internal", "back": "detail"}).status_code == 403
    assert operator.client.post(f"/targets/{b}/enabled", data={"enabled": "0", "name": "b.example.internal"},
                                follow_redirects=False).status_code == 403


# ---------- C. 다른 화면에서 대상 상세로 ----------

def test_deployment_page_links_only_current_targets(fleet):
    a, b = target_id("a.example.internal"), target_id("b.example.internal")
    with db.session_scope() as sess:
        dep = Deployment(version_id=2, started_by="admin", status="success", finished_at=utcnow(), scope="selected")
        sess.add(dep)
        sess.flush()
        sess.add_all([
            DeploymentResult(deployment_id=dep.id, target_id=a, target_name="a.example.internal", stage=0,
                             status="success"),
            DeploymentResult(deployment_id=dep.id, target_id=b, target_name="old-b.example.internal", stage=1,
                             status="success"),
            DeploymentResult(deployment_id=dep.id, target_id=None, target_name="legacy.example.internal", stage=1,
                             status="success"),
            DeploymentResult(deployment_id=dep.id, target_id=999, target_name="gone.example.internal", stage=1,
                             status="success"),
        ])
    html = fleet.client.get("/deployments/1").text
    assert f'<a href="/targets/{a}">a.example.internal</a>' in html
    for name in ("old-b.example.internal", "legacy.example.internal", "gone.example.internal"):
        assert f"<td>{name}</td>" in html, name
    assert '<a href="/targets/999">' not in html and f'<a href="/targets/{b}">' not in html
    assert "<tr><th>범위</th><td>고른 서버 4대</td></tr>" in html


def test_alerts_page_links_targets(fleet):
    b = target_id("b.example.internal")
    with db.session_scope() as sess:
        sess.add_all([
            Alert(key="mismatch:1", kind="mismatch", subject="b.example.internal", message="m1"),
            Alert(key="unreachable:2", kind="unreachable", subject="gone.example.internal", message="m2",
                  resolved_at=utcnow()),
            Alert(key="deploy-held:3", kind="deploy-held", subject="배포 #3", message="m3"),
        ])
    html = fleet.client.get("/alerts").text
    assert f'<td><a href="/targets/{b}">b.example.internal</a></td>' in html
    assert "<td>gone.example.internal</td>" in html and "<td>배포 #3</td>" in html


# ---------- D. 배포 기록·인증서 버전 목록 ----------

def _add_deployments(count: int) -> None:
    with db.session_scope() as sess:
        if sess.get(CertVersion, 1) is None:
            add_version(sess, FP_NEW, 80)
        for _ in range(count):
            sess.add(Deployment(version_id=1, started_by="admin", status="success", finished_at=utcnow(),
                                scope="all"))


def deployment_ids(html: str) -> list[int]:
    return [int(n) for n in re.findall(r'<td><a href="/deployments/(\d+)">#\d+</a></td>', html)]


def test_deployments_list_columns(fleet):
    a, b = target_id("a.example.internal"), target_id("b.example.internal")
    with db.session_scope() as sess:
        d1 = Deployment(version_id=1, started_by="op1", status="failed", finished_at=utcnow(), scope="all")
        d2 = Deployment(version_id=2, started_by="op2", status="success", finished_at=utcnow(), scope="stale")
        d3 = Deployment(version_id=2, started_by="op3", status="success", finished_at=utcnow(), retry_of=1)
        d4 = Deployment(version_id=2, started_by="op4", status="running", scope="selected")
        d5 = Deployment(version_id=2, started_by="op5", status="success", finished_at=utcnow(), scope=None)
        sess.add_all([d1, d2, d3, d4, d5])
        sess.flush()
        for dep, states in ((d1, ["success", "failed", "skipped"]), (d2, ["success", "success"]),
                            (d3, ["success"]), (d4, ["success", "running", "pending"])):
            for i, state in enumerate(states):
                sess.add(DeploymentResult(deployment_id=dep.id, target_id=a if i == 0 else b,
                                          target_name=f"t{i}.example.internal", stage=1, status=state))
    html = fleet.client.get("/deployments").text
    assert deployment_ids(html) == [5, 4, 3, 2, 1]
    rows = table_rows(html, "<th>배포</th><th>버전</th>")
    assert '<td class="scope-col">전체</td>' in rows[0] and "성공 0 · 실패 0 · 건너뜀 0<" in rows[0]
    assert '<td class="scope-col">고른 서버 3대</td>' in rows[1] and "성공 1 · 실패 0 · 건너뜀 0 · 남음 2" in rows[1]
    assert '<span class="tag warn">진행 중</span>' in rows[1]
    assert '<td class="scope-col">#1 재시도 1대</td>' in rows[2] and '<a href="/deployments/1">#1</a> 재시도' in rows[2]
    assert '<td class="scope-col">이 인증서를 쓰지 않는 서버 2대</td>' in rows[3] and 'href="/certs/2">#2</a>' in rows[3]
    assert '<td class="scope-col">전체</td>' in rows[4] and "성공 1 · 실패 1 · 건너뜀 1<" in rows[4] and "<td>op1</td>" in rows[4]
    assert "1 / 1쪽 · 전체 5건" in html


def test_deployments_list_empty(make_session):
    html = make_session("viewer").client.get("/deployments").text
    assert "배포 이력이 없다." in html and "1 / 1쪽 · 전체 0건" in html


@pytest.mark.parametrize("query,page", [
    ("", 1), ("page=1", 1), ("page=2", 2), ("page=3", 3), ("page=4", 3), ("page=999999999", 3),
    ("page=0", 1), ("page=-1", 1), ("page=abc", 1), ("page=1.5", 1), ("page=", 1), ("page=%00", 1),
    ("page=99999999999999999999", 1), ("page=%2B2", 1), ("page=+2+", 2),  # '+' 는 공백이다
])
def test_deployments_list_paging(make_session, query, page):
    viewer = make_session("viewer")
    _add_deployments(120)
    resp = viewer.client.get(f"/deployments?{query}")
    assert resp.status_code == 200
    ids = deployment_ids(resp.text)
    expected = list(range(120 - (page - 1) * 50, max(120 - page * 50, 0), -1))
    assert ids == expected
    assert f"{page} / 3쪽 · 전체 120건" in resp.text
    assert ('href="/deployments?page=%d">이전</a>' % (page - 1) in resp.text) is (page > 1)
    assert ('href="/deployments?page=%d">다음</a>' % (page + 1) in resp.text) is (page < 3)


def test_deployments_list_query_count_does_not_grow(make_session):
    admin = make_session()
    with db.session_scope() as sess:
        add_version(sess, FP_NEW, 80)

    def queries() -> int:
        count = 0

        def counter(*args):
            nonlocal count
            count += 1

        event.listen(db._engine, "before_cursor_execute", counter)
        try:
            assert admin.client.get("/deployments").status_code == 200
        finally:
            event.remove(db._engine, "before_cursor_execute", counter)
        return count

    def add(count):
        with db.session_scope() as sess:
            for _ in range(count):
                dep = Deployment(version_id=1, started_by="admin", status="success", finished_at=utcnow())
                sess.add(dep)
                sess.flush()
                sess.add(DeploymentResult(deployment_id=dep.id, target_id=1, target_name="a", stage=1,
                                          status="success"))

    add(2)
    few = queries()
    add(40)
    assert queries() == few


def version_ids(html: str) -> list[int]:
    return [int(n) for n in re.findall(r'<td class="nowrap"><a href="/certs/(\d+)">#\d+</a>', html)]


def test_certs_list_columns(fleet, make_session):
    with db.session_scope() as sess:
        sess.get(CertVersion, 2).sans_json = json.dumps(["*.example.internal", "example.internal"])
    html = fleet.client.get("/certs").text
    assert version_ids(html) == [2, 1]
    rows = table_rows(html, "<th>버전</th><th>이름 (CN)</th>")
    # 버전 #2: a(일치)와 w(배포 제외지만 제공 중). d 는 접속 오류라 세지 않는다
    assert '<span class="tag ok">기준</span>' in rows[0] and "<td>2대</td>" in rows[0]
    assert "*.example.internal, example.internal" in rows[0] and "일 남음" in rows[0]
    assert '<span class="tag ok">기준</span>' not in rows[1] and "<td>1대</td>" in rows[1]
    assert "1 / 1쪽 · 전체 2건" in html
    assert 'href="/certs/upload">인증서 업로드</a>' in section(html, "<main>", None)
    viewer = make_session("viewer").client.get("/certs").text
    assert 'href="/certs/upload"' not in viewer
    # 기존 경로는 그대로
    assert fleet.client.get("/certs/upload").status_code == 200
    assert fleet.client.get("/certs/2").status_code == 200
    assert fleet.client.get("/certs/999").status_code == 404


def test_certs_list_paging(make_session):
    admin = make_session()
    with db.session_scope() as sess:
        for i in range(55):
            add_version(sess, ":".join([f"{i:02X}"] * 32), 60)
    first = admin.client.get("/certs").text
    assert version_ids(first) == list(range(55, 5, -1)) and "1 / 2쪽 · 전체 55건" in first
    assert 'href="/certs?page=2">다음</a>' in first
    second = admin.client.get("/certs?page=2").text
    assert version_ids(second) == [5, 4, 3, 2, 1] and 'href="/certs?page=1">이전</a>' in second
    assert version_ids(admin.client.get("/certs?page=x").text) == list(range(55, 5, -1))
    assert version_ids(admin.client.get("/certs?page=50").text) == [5, 4, 3, 2, 1]


def test_certs_list_empty_and_anonymous(make_session):
    assert "아직 업로드한 인증서가 없다." in make_session().client.get("/certs").text
    anon = make_session(None)
    for path in ("/certs", "/deployments", "/targets/1"):
        assert anon.client.get(path, follow_redirects=False).headers["location"] == "/login", path


# ---------- D. 메뉴 ----------

@pytest.mark.parametrize("role,links", [
    ("admin", ["/", "/status", "/certs/upload", "/certs", "/deployments", "/targets", "/credentials", "/alerts", "/audit"]),
    ("operator", ["/", "/status", "/certs/upload", "/certs", "/deployments", "/targets", "/alerts", "/audit"]),
    ("viewer", ["/", "/status", "/certs", "/deployments", "/targets", "/alerts", "/audit"]),
])
def test_menu(make_session, role, links):
    html = make_session(role).client.get("/deployments").text
    assert re.findall(r'<a href="([^"]+)">', header(html)) == links


# ---------- E. 버전 화면의 배포 범위 ----------

def test_version_page_scope_form(fleet, make_session):
    with db.session_scope() as sess:
        mk_target(sess, "x.example.org", stage=1)
    html = fleet.client.get("/certs/2").text
    form = re.search(r'<form method="post" action="/certs/2/deploy".*?</form>', html, re.S).group(0)
    assert '<input type="radio" name="scope" value="all" checked> 배포 포함 대상 전체 (6대)' in form
    # 이 인증서를 쓰지 않는 서버: b, c, d(접속 오류), e(미점검), x(미점검)
    assert '<input type="radio" name="scope" value="stale"> 이 인증서를 쓰지 않는 서버만 (지금 5대)' in form
    assert '<input type="radio" name="scope" value="selected"> 고른 서버만' in form
    assert 'data-confirm="이 인증서를 배포한다. 계속할까?"' in form
    assert 'data-confirm-selected="고른 서버 {n}대에 이 인증서를 배포한다. 계속할까?"' in form
    values = re.findall(r'name="target" value="([^"]+)"', form)
    names = [v.split(":", 1)[1] for v in values]
    assert names == ["a.example.internal", "b.example.internal", "c.example.internal", "x.example.org",
                     "d.example.internal", "e.example.internal"]  # 배포 제외(w)는 없다, 단계·이름순
    assert values[0] == f"{target_id('a.example.internal')}:a.example.internal"
    groups = re.findall(r"<legend>(\d+)단계 \((\d+)대\)</legend>", form)
    assert groups == [("0", "1"), ("1", "3"), ("2", "2")]
    item = re.search(r'value="\d+:b\.example\.internal">.*?</label>', form, re.S).group(0)
    assert '<span class="tag warn">이전 버전</span>' in item and "#1" in item and "apache" not in item
    x_item = re.search(r'value="\d+:x\.example\.org">.*?</label>', form, re.S).group(0)
    assert '<span class="tag bad">덮지 않음</span>' in x_item
    # 덮지 않는 대상 경고는 양식 위에
    warning = section(html, '<div class="box-warn">', "</div>")
    assert "이 인증서가 덮지 않는 배포 포함 대상 1대" in warning and "<li>x.example.org</li>" in warning
    assert html.index('<div class="box-warn">') < html.index('action="/certs/2/deploy"')
    # 보기 전용에게는 양식이 없다 (경고는 보인다)
    viewer = make_session("viewer").client.get("/certs/2").text
    assert 'action="/certs/2/deploy"' not in viewer and 'name="target"' not in viewer
    assert "<li>x.example.org</li>" in viewer


def test_version_page_stale_radio_disabled_when_none(make_session, pki):
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "a.example.internal")
    with db.session_scope() as sess:
        fp = sess.get(CertVersion, 1).fp_sha256
        sess.scalar(select(Target)).last_served_fp = fp
    html = admin.client.get("/certs/1").text
    assert '<input type="radio" name="scope" value="stale" disabled> 이 인증서를 쓰지 않는 서버만 (지금 0대)' in html
    assert "box-warn" not in html  # 덮지 않는 대상이 없다
    assert '<span class="tag ok">기준 인증서</span>' in html


def test_version_page_marks_older_version(fleet):
    html = fleet.client.get("/certs/1").text
    assert "기준 인증서(가장 최근 업로드)가 아니다." in html and 'href="/certs/2">버전 #2</a>' in html
    # 이 버전(#1)을 쓰는 b 만 빠진다: a, c, d, e
    assert "이 인증서를 쓰지 않는 서버만 (지금 4대)" in html


def test_selected_scope_from_page_values(make_session, pki):
    """화면의 체크박스 값을 그대로 보내면 고른 서버만 배포한다."""
    admin = make_session("operator")
    upload(admin, pki)
    for name, stage in (("a.example.internal", 0), ("b.example.internal", 1), ("c.example.internal", 1)):
        add_target(admin, name, stage=stage)
    html = admin.client.get("/certs/1").text
    values = re.findall(r'name="target" value="([^"]+)"', html)
    chosen = [v for v in values if v.endswith(":c.example.internal")]
    resp = admin.post("/certs/1/deploy", {"scope": "selected", "target": chosen}, token_from="/certs/1")
    assert resp.headers["location"] == "/deployments/1"
    status, _, results = wait_finished(1)
    assert status == "success" and results == [("c.example.internal", "success")]
    page = admin.client.get("/deployments/1").text
    assert "<tr><th>범위</th><td>고른 서버 1대</td></tr>" in page
    assert f'<a href="/targets/{target_id("c.example.internal")}">c.example.internal</a>' in page
    assert "<td>고른 서버 1대</td>" in admin.client.get("/status").text  # 최근 배포의 범위 칸
    assert '<td class="scope-col">고른 서버 1대</td>' in admin.client.get("/deployments").text


@pytest.mark.parametrize("scope", ["all", "stale", ""])
def test_picked_servers_need_selected_scope(make_session, pki, scope):
    """서버를 골라 놓고 범위를 바꾸지 않으면 (JS 없이 쓰면 확인 창도 없다) 아무것도 시작하지 않는다."""
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "a.example.internal", stage=0)
    add_target(admin, "b.example.internal", stage=1)
    data = {"target": [f"{target_id('a.example.internal')}:a.example.internal"]}
    if scope:
        data["scope"] = scope
    resp = admin.post("/certs/1/deploy", data, token_from="/certs/1")
    assert resp.status_code == 303 and resp.headers["location"] == "/certs/1"
    assert _flashes(admin.client.get("/certs/1").text) == [("error", main.PICKED_BUT_NOT_SELECTED)]
    with db.session_scope() as sess:
        assert sess.scalar(select(Deployment)) is None


def test_scope_form_escapes_target_names(make_session, pki):
    admin = make_session()
    upload(admin, pki)
    evil = '<script>alert(1)</script>"x'
    with db.session_scope() as sess:
        mk_target(sess, evil)
    html = admin.client.get("/certs/1").text
    assert "<script>alert(1)" not in html
    assert f'value="{1}:&lt;script&gt;alert(1)&lt;/script&gt;&#34;x"' in html
    assert "<li>&lt;script&gt;alert(1)&lt;/script&gt;&#34;x</li>" in html  # 덮지 않는 대상 경고


# ---------- XSS (대상 이름) ----------

def test_target_names_are_escaped_everywhere(make_session):
    admin = make_session()
    evil = '<img src=x onerror=alert(1)>"\'.example'
    with db.session_scope() as sess:
        add_version(sess, FP_NEW, 80)
        tid = mk_target(sess, evil, served=FP_ODD, error="<b>bad</b>").id
        dep = Deployment(version_id=1, started_by="admin", status="success", finished_at=utcnow())
        sess.add(dep)
        sess.flush()
        sess.add(DeploymentResult(deployment_id=dep.id, target_id=tid, target_name=evil, stage=1, status="success"))
        sess.add(Alert(key=f"unreachable:{tid}", kind="unreachable", subject=evil, message="<i>m</i>"))
    for path in ("/status", "/targets", f"/targets/{tid}", "/deployments/1", "/alerts", "/certs/1", "/status?q=%3Cimg"):
        html = admin.client.get(path).text
        assert "<img src=x" not in html and "<b>bad</b>" not in html and "<i>m</i>" not in html, path
        assert "&lt;img src=x onerror=alert(1)&gt;" in html, path


# ---------- I. 업로드 화면의 검증 항목, H. 접속 계정 양식 ----------

def test_upload_page_lists_all_checks(fleet):
    html = section(fleet.client.get("/certs/upload").text, "<h2>검증 항목</h2>", None)
    for text in ("짝인 인증서", "RSA 2048비트 이상 또는 ECDSA", "CA 인증서", "BasicConstraints CA:TRUE",
                 "이미 만료됐거나 아직 시작되지 않았으면 거부", "7일도 남지 않았으면 경고", "체인 순서와 서명",
                 "중간 인증서가 없거나", "도메인 목록(SAN)", "이미 올린 인증서와 같으면 거부", "1MB",
                 "암호 반복 횟수", "배포를 시작할 때 확인한다", "DNS 이름 칸에 IP 주소가 있으면 경고"):
        assert text in html, text


def test_credentials_edit_form_hints(make_session):
    admin = make_session()
    with db.session_scope() as sess:
        sess.add_all([Credential(name="lin", kind="ssh", username="deploy"),
                      Credential(name="win", kind="winrm", username="svc", secret_enc=b"x")])
    html = admin.client.get("/credentials").text
    [win] = [form for form in re.findall(r'<form method="post" action="/credentials/\d+/edit".*?</form>', html, re.S)
             if 'name="name" value="win"' in form]
    assert "WinRM 계정은 암호를 지울 수 없다." in win and 'name="clear_secret"' not in win
    assert 'maxlength="128"' in win and "이름(win)과 종류(winrm)는 바꾸지 않는다." in win


# ---------- 대상 100대 ----------

def test_pages_with_100_targets_use_fixed_number_of_queries(make_session):
    admin = make_session()
    with db.session_scope() as sess:
        add_version(sess, FP_OLD, 40)
        add_version(sess, FP_NEW, 80)
        cred = Credential(name="linux-deploy", kind="ssh", username="deploy")
        sess.add(cred)
        sess.flush()

    def add(start, count):
        with db.session_scope() as sess:
            for i in range(start, start + count):
                mk_target(sess, f"t{i:03d}.example.internal", stage=i % 4,
                          served=(FP_NEW, FP_OLD, FP_ODD, None)[i % 4], credential=1)

    def queries(path) -> int:
        count = 0

        def counter(*args):
            nonlocal count
            count += 1

        event.listen(db._engine, "before_cursor_execute", counter)
        try:
            assert admin.client.get(path).status_code == 200
        finally:
            event.remove(db._engine, "before_cursor_execute", counter)
        return count

    add(0, 5)
    paths = ("/status", "/targets", "/certs/2", "/certs", "/status?sort=state&q=t0")
    few = {path: queries(path) for path in paths}
    add(5, 95)
    assert {path: queries(path) for path in paths} == few
    html = admin.client.get("/status").text
    assert stat(html, "전체 대상") == 100 and len(dashboard_names(html)) == 100
    assert len(re.findall(r'name="target" value=', admin.client.get("/certs/2").text)) == 100


# ---------- 검토 뒤 고침 ----------

def test_target_detail_history_does_not_load_logs(fleet):
    """배포 이력은 기록(log, 줄마다 20만 자까지)을 읽지 않고, 기록이 있는지만 본다 (검토 SEC-2). 쿼리 수는 줄 수와
    상관없다 (줄마다 기록을 따로 읽지 않는다)."""
    b = target_id("b.example.internal")

    def add_rows(count: int) -> None:
        with db.session_scope() as sess:
            dep = Deployment(version_id=1, started_by="admin", status="success", finished_at=utcnow())
            sess.add(dep)
            sess.flush()
            sess.add_all([DeploymentResult(deployment_id=dep.id, target_id=b, target_name="b.example.internal",
                                           stage=1, status="success", log="x" * 5000 if i % 2 == 0 else "")
                          for i in range(count)])

    def page() -> tuple[str, list[str]]:
        seen: list[str] = []

        def hook(conn, cursor, statement, *args):
            seen.append(statement)

        event.listen(db._engine, "before_cursor_execute", hook)
        try:
            html = fleet.client.get(f"/targets/{b}").text
        finally:
            event.remove(db._engine, "before_cursor_execute", hook)
        return html, seen

    add_rows(2)
    _, few = page()
    add_rows(20)
    html, many = page()
    assert len(many) == len(few)
    assert any("FROM deployment_result JOIN deployment" in st for st in many)
    for statement in many:
        # 기록 칸 자체를 읽는 SELECT 가 없다 (있는지 보는 비교식 'log != ...' 만 있다)
        assert not re.search(r"deployment_result\.log\s*(,|FROM\b)", statement), statement
    rows = table_rows(html, "<h2>배포 이력")
    assert len(rows) == 22
    assert sum(">보기</a>" in row for row in rows) == 11
    assert sum("<td>-</td>" in row for row in rows) == 11


def test_mismatch_alert_label_differs_from_state_labels(fleet):
    """알림 '배포한 인증서와 다름'은 그 대상의 기준 배포와 비교하고, 상태 '불일치'는 허브에 올린 적 없는 인증서다. 같은
    낱말을 쓰지 않는다. 대상 상세의 열린 알림 위에 그 차이를 적는다 (검토 RF-2)."""
    from app import monitor, status
    label = monitor.KIND_LABELS["mismatch"]
    assert label == "배포한 인증서와 다름"
    assert not any(state in label for state in status.STATE_LABELS.values())
    a = target_id("a.example.internal")  # 상태 '일치'
    with db.session_scope() as sess:
        sess.add(Alert(key=f"mismatch:{a}:x", kind="mismatch", subject="a.example.internal",
                       message="배포 #1 의 인증서와 다른 인증서를 제공하고 있다."))
    assert "<tr><th>배포한 인증서와 다름</th>" in fleet.client.get("/status").text
    alerts_page = fleet.client.get("/alerts").text
    assert "배포한 인증서와 다름" in alerts_page and "인증서 불일치" not in alerts_page
    detail = fleet.client.get(f"/targets/{a}").text
    assert '<span class="tag ok">일치</span>' in detail
    alerts = section(detail, "<h2>열린 알림</h2>", "</table>")
    assert ('<p class="hint">알림은 이 대상의 기준 배포가 내보낸 인증서와 비교한다. '
            '위 상태는 가장 최근 업로드와 비교한다.</p>') in alerts
    assert "<td class=\"nowrap\">배포한 인증서와 다름</td>" in alerts
    # 알림 메일·웹훅도 같은 이름이다
    with db.session_scope() as sess:
        pending = sess.scalars(select(Alert)).all()
        _, body = monitor.compose(main_settings(fleet), pending, len(pending))
    assert "- [배포한 인증서와 다름] a.example.internal: 배포 #1 의 인증서와" in body


def main_settings(session):
    return session.client.app.state.settings


def test_targets_list_buttons_keep_filter(fleet, make_session):
    """대상 서버 목록에서 배포 제외/포함·삭제를 누르면 같은 거르기·정렬로 돌아온다 (검토 RF-4). 돌아갈 주소는 늘
    /targets 이고, 거르기 값은 다시 검사해 아는 값만 쓴다."""
    operator = make_session("operator")
    canonical = "q=EXAMPLE&type=nginx&stage=1&enabled=1&sort=name"
    html = operator.client.get("/targets?q=EXAMPLE&type=nginx&stage=1&enabled=1&sort=name&bogus=1").text
    assert list_names(html) == ["b.example.internal", "c.example.internal"]
    forms = re.findall(r'<form method="post" action="/targets/\d+/(?:enabled|delete)".*?</form>', html, re.S)
    assert len(forms) == 4
    for form in forms:
        assert f'<input type="hidden" name="back_query" value="{canonical.replace("&", "&amp;")}">' in form
    plain = operator.client.get("/targets").text
    assert '<input type="hidden" name="back_query" value="">' in plain
    b, c = target_id("b.example.internal"), target_id("c.example.internal")
    resp = operator.post(f"/targets/{b}/enabled",
                         {"enabled": "0", "name": "b.example.internal", "back_query": canonical})
    assert resp.status_code == 303 and resp.headers["location"] == "/targets?" + canonical
    with db.session_scope() as sess:
        assert sess.get(Target, b).enabled is False
    resp = operator.post(f"/targets/{c}/delete", {"name": "c.example.internal", "back_query": canonical})
    assert resp.status_code == 303 and resp.headers["location"] == "/targets?" + canonical
    with db.session_scope() as sess:
        assert sess.get(Target, c) is None
    # 이름이 바뀌어 거부돼도 같은 목록으로 돌아간다
    resp = operator.post(f"/targets/{b}/enabled", {"enabled": "1", "name": "zz.example.internal",
                                                   "back_query": canonical})
    assert resp.headers["location"] == "/targets?" + canonical
    a = target_id("a.example.internal")
    for raw, expected in (
        ("", "/targets"),
        ("sort=stage", "/targets"),
        ("state=bogus&type=x&stage=a&enabled=2&sort=zzz", "/targets"),
        ("state=old&state=match", "/targets?state=old"),
        ("https://evil.example/", "/targets"),
        ("//evil.example/?q=a", "/targets"),
        ("q=a&next=https://evil.example/", "/targets?q=a"),
        ("q=" + "x" * 300, "/targets?q=" + "x" * 100),
        ("q=a%0d%0aSet-Cookie:%20x", "/targets?q=a%0D%0ASet-Cookie%3A+x"),
        ("q=%3Cscript%3E", "/targets?q=%3Cscript%3E"),
    ):
        resp = operator.post(f"/targets/{a}/enabled", {"enabled": "1", "name": "a.example.internal", "back_query": raw})
        assert resp.headers["location"] == expected, raw
    # 대상 상세에서 누른 것은 그대로 상세로
    resp = operator.post(f"/targets/{a}/enabled", {"enabled": "1", "name": "a.example.internal", "back": "detail",
                                                   "back_query": canonical})
    assert resp.headers["location"] == f"/targets/{a}"


def test_older_version_page_marks_servers_on_this_version(fleet):
    """기준이 아닌 버전의 화면(되돌리기): 이 버전을 이미 제공하는 서버에 '이 버전 제공 중' 을 붙인다. 이 버전으로
    바뀌는 서버(이 인증서를 쓰지 않는 서버. 접속 오류 포함)에는 붙이지 않는다 (검토 RF-5)."""
    with db.session_scope() as sess:
        mk_target(sess, "f.example.internal", served=FP_OLD, error="TimeoutError: timed out")
    html = fleet.client.get("/certs/1").text
    form = re.search(r'<form method="post" action="/certs/1/deploy".*?</form>', html, re.S).group(0)

    def item(name: str) -> str:
        return re.search(r'value="\d+:%s">.*?</label>' % re.escape(name), form, re.S).group(0)

    assert '<span class="tag ok">이 버전 제공 중</span>' in item("b.example.internal")
    for name in ("a.example.internal", "c.example.internal", "d.example.internal", "e.example.internal",
                 "f.example.internal"):
        assert "이 버전 제공 중" not in item(name), name
    assert "이 인증서를 쓰지 않는 서버만 (지금 5대)" in form  # a, c, d, e, f
    assert ('상태는 기준 인증서(버전 #2)와 비교한 것이다. 이 버전(#1)으로 바뀌는 서버는 "이 버전 제공 중" 표시가 '
            '없는 서버다.') in form
    latest = fleet.client.get("/certs/2").text
    assert "이 버전 제공 중" not in latest
    assert "상태는 기준 인증서와 비교한 마지막 점검 결과다." in latest


def test_target_edit_form_explains_rename(fleet):
    """이름을 바꾸면 새 대상으로 본다 (알림 기준이 가장 최근의 전체 배포로 돌아간다). 수정 화면에 적는다 (검토 F3)."""
    b = target_id("b.example.internal")
    html = fleet.client.get(f"/targets/{b}/edit").text
    assert "이름을 바꾸면 새 대상으로 본다." in html and "'고른 서버만'으로 한 번 다시 보낼 것." in html
    assert "이름을 바꾸면 새 대상으로 본다." not in fleet.client.get("/targets/new").text
