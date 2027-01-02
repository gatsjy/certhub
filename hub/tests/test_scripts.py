"""배포 스크립트 (유형 script): 머리말 읽기, 값 검사, 대상 저장, 암호, 배포 고정, 대상으로 보내는 것."""
import dataclasses
import json
import shutil
import subprocess
import time
from pathlib import Path

import pytest
import yaml
from sqlalchemy import select, text

from app import cli, db, deployer, script_settings, scripts
from app import targets as target_rules
from app.config import load_settings
from app.models import AuditLog, Credential, Deployment, DeploymentScript, ScriptSetting, Target
from test_console_api import JSON, send, upload
from test_units import _UnsafeLoader

SHIPPED = Path(__file__).resolve().parents[2] / "scripts"
SCRIPT = """#!/bin/bash
# certhub-title: 시험 키스토어
# certhub-param: STORE path dirs=/etc/tomcat/ ext=.p12 | 키스토어 파일 | 도움말
# certhub-param: PASS secret | 키스토어 암호
# certhub-param: UNIT choice values=tomcat,tomcat9 default=tomcat | 서비스
# certhub-param: NOTE text optional | 메모
case "$1" in deploy) true ;; rollback) true ;; esac
"""
VALUES = "STORE=/etc/tomcat/site.p12;PASS=store-pass"
SECRET = "keystore-secret-4821"


def parse(content: str) -> scripts.Script:
    return scripts.parse("t.sh", content, forbidden=target_rules._never)


def policy_of(folder) -> target_rules.Policy:
    return target_rules.build_policy(scripts_dir=folder)


@pytest.fixture()
def folder(tmp_path):
    path = tmp_path / "scripts"
    path.mkdir()
    (path / "store.sh").write_text(SCRIPT, encoding="utf-8")
    return path


@pytest.fixture()
def settings(settings, folder):
    return dataclasses.replace(settings, scripts_dir=folder, run_timeout=600)  # 운영의 기본 제한 시간


def add_secret(admin, name="store-pass", secret=SECRET):
    return send(admin, "/credentials/new", {"name": name, "kind": "script", "username": "", "secret": secret}).json()


def save(session, name="app.example.internal", **extra):
    fields = {"name": name, "type": "script", "script": "store.sh", "script_params": VALUES, "enabled": "on", **extra}
    return send(session, "/targets/new", fields).json()


def configure(session, name="store.sh", rev=None, **fields):
    """관리자가 스크립트 하나의 설정을 저장한다. rev 를 주지 않으면 지금 것을 보고 저장하는 것이다."""
    if rev is None:
        rev = next(r["setting"]["rev"] for r in session.client.get("/api/scripts").json()["rows"] if r["name"] == name)
    return send(session, f"/scripts/{name}/settings", {"enabled": "on", "rev": str(rev), **fields}).json()


def script_row(session, name="store.sh") -> dict:
    return next(r for r in session.client.get("/api/scripts").json()["rows"] if r["name"] == name)


def wait_status(dep_id: int, *wanted: str) -> str:
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        with db.session_scope() as sess:
            status = sess.get(Deployment, dep_id).status
        if status in wanted:
            return status
        time.sleep(0.05)
    raise AssertionError(f"배포 #{dep_id} 가 {wanted} 가 되지 않았다 ({status})")


def result_logs(dep_id: int) -> list[tuple[str, str]]:
    with db.session_scope() as sess:
        return [(r.status, r.log) for r in sess.get(Deployment, dep_id).results]


# ---------- 함께 주는 예시 ----------

@pytest.mark.parametrize("name", ["tomcat-keystore.sh", "pem-bundle.sh"])
def test_shipped_scripts_are_usable(name):
    script = policy_of(SHIPPED).script(name)
    assert script.problem is None and script.title != name and script.params
    bash = shutil.which("bash")
    if bash:
        done = subprocess.run([bash, "-n"], input=script.content.encode("utf-8"), capture_output=True)
        assert done.returncode == 0, done.stderr


# ---------- 머리말 ----------

def test_header_is_read_in_order():
    script = parse(SCRIPT)
    assert script.problem is None and script.title == "시험 키스토어"
    assert [(p.name, p.kind, p.label) for p in script.params] == [
        ("STORE", "path", "키스토어 파일"), ("PASS", "secret", "키스토어 암호"),
        ("UNIT", "choice", "서비스"), ("NOTE", "text", "메모"),
    ]
    assert script.params[0].help == "도움말" and script.params[2].default == "tomcat" and script.params[3].optional


def test_windows_line_endings_and_bom_are_the_same_script():
    assert parse("\ufeff" + SCRIPT.replace("\n", "\r\n")) == parse(SCRIPT)


@pytest.mark.parametrize("line", [
    "# certhub-param: STORE path | 폴더 제한이 없다",
    "# certhub-param: STORE path dirs=/etc/ | 너무 넓다",
    "# certhub-param: STORE path dirs=/etc/tomcat | '/' 로 끝나지 않는다",
    "# certhub-param: STORE path dirs=/etc/tomcat/../ssh/ | 위로 올라간다",
    "# certhub-param: STORE path dirs=/etc/ssh/ | 시스템 폴더",
    "# certhub-param: STORE path dirs=/etc/tomcat/ ext=p12 | 점이 없다",
    "# certhub-param: store text | 소문자",
    "# certhub-param: PATH-X text | 빼기",
    "# certhub-param: STORE",
    "# certhub-param: STORE file | 모르는 종류",
    "# certhub-param: UNIT choice | 고를 것이 없다",
    "# certhub-param: UNIT choice values=a,b default=c | 기본값이 목록에 없다",
    "# certhub-param: UNIT choice values=a;b | 쓸 수 없는 글자",
    "# certhub-param: UNIT choice values=a optional | choice 는 비울 수 없다",
    "# certhub-param: PASS secret default=abc | 암호를 적는다",
    "# certhub-param: A text default=$(id) | 쓸 수 없는 글자",
    "# certhub-param: A text\n# certhub-param: A text",
    "# certhub-tittle: 오타",
    "# certhub-param: STORE secret\n# certhub-param: STORE_FILE text",
    "# certhub-param: STORE_FILE text\n# certhub-param: STORE secret",
])
def test_wrong_header_makes_the_script_unusable(line):
    script = parse(f"{line}\necho deploy rollback\n")
    assert script.problem and script.params == ()


@pytest.mark.parametrize("body", ["echo deploy\n", "echo rollback\n", "# deploy rollback\necho\n", ""])
def test_script_must_handle_both_calls(body):
    assert parse(body).problem


def test_broken_files_are_listed_with_a_reason(folder):
    (folder / "big.sh").write_bytes(b"#" * (scripts.MAX_BYTES + 1))
    (folder / "cp949.sh").write_bytes("# certhub-title: 한글\ndeploy rollback\n".encode("cp949"))
    (folder / "이름.sh").write_text(SCRIPT, encoding="utf-8")
    (folder / "dir.sh").mkdir()
    (folder / "notes.txt").write_text("x", encoding="utf-8")
    found = {s.name: s.problem for s in policy_of(folder).all_scripts()}
    assert set(found) == {"big.sh", "cp949.sh", "이름.sh", "dir.sh", "store.sh"}
    assert found.pop("store.sh") is None and all(found.values())


def test_two_secrets_with_similar_names_are_fine():
    assert parse("# certhub-param: A secret\n# certhub-param: A_FILE secret\necho deploy rollback\n").problem is None


def test_file_name_that_is_not_utf8_does_not_break_the_screens(make_session, monkeypatch):
    """윈도우에서 압축한 한글 이름은 리눅스에서 깨진 글자로 읽힌다. 그 파일 하나 때문에 화면이 500 이 되지 않는다."""
    broken = b"\xc5\xe8\xc4\xb9.sh".decode("utf-8", "surrogateescape")

    class Entry:
        name = broken

    class Listing(list):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        close = list.clear

    monkeypatch.setattr(scripts.os, "scandir", lambda folder: Listing([Entry()]))
    admin = make_session("admin")
    [row] = admin.client.get("/api/scripts").json()["rows"]
    assert row["problem"] and row["name"].endswith(".sh")
    for path in ("/api/target-form", "/targets/new"):
        assert admin.client.get(path).status_code == 200


def test_unreadable_folder_is_not_shown_as_empty(make_session, folder, monkeypatch):
    admin = make_session("admin")
    assert add_secret(admin)["ok"] and save(admin)["ok"]

    def refuse(path):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(scripts.os, "scandir", refuse)
    reply = admin.client.get("/api/scripts").json()
    assert "권한" in reply["problem"] and reply["missing"] == [] and reply["rows"] == []
    assert "권한" in admin.client.get("/api/target-form").json()["scripts_problem"]
    assert "스크립트 폴더를 읽을 수 없다" in admin.client.get("/targets/new").text


def test_link_is_not_followed(folder, tmp_path):
    (tmp_path / "outside.sh").write_text(SCRIPT, encoding="utf-8")
    try:
        (folder / "link.sh").symlink_to(tmp_path / "outside.sh")
    except OSError:
        pytest.skip("심볼릭 링크를 만들 수 없다")
    assert policy_of(folder).script("link.sh").problem


@pytest.mark.parametrize("name", ["../outside.sh", "a/b.sh", "store", "", None, "store.sh\n", ".hidden.sh"])
def test_only_plain_file_names_are_read(folder, tmp_path, name):
    (tmp_path / "outside.sh").write_text(SCRIPT, encoding="utf-8")
    assert policy_of(folder).script(name) is None


def test_missing_folder_is_an_empty_list(tmp_path):
    assert policy_of(tmp_path / "none").all_scripts() == []
    assert target_rules.build_policy().all_scripts() == [] and target_rules.build_policy().script("store.sh") is None


def test_scripts_dir_setting(monkeypatch, tmp_path):
    monkeypatch.setenv("CERTHUB_SCRIPTS_DIR", str(tmp_path))
    assert load_settings().scripts_dir == tmp_path.resolve()
    monkeypatch.setenv("CERTHUB_SCRIPTS_DIR", "")
    assert load_settings().scripts_dir == SHIPPED


# ---------- 값 ----------

def clean(folder, params, **extra):
    fields = {"name": "a.example.internal", "type": "script", "script": "store.sh", "script_params": params, **extra}
    return target_rules.clean(fields, policy_of(folder))["params"]


def test_values_are_stored_with_defaults(folder):
    assert clean(folder, VALUES) == {"script": "store.sh", "values": {
        "STORE": "/etc/tomcat/site.p12", "PASS": "store-pass", "UNIT": "tomcat", "NOTE": "",
    }}


@pytest.mark.parametrize("params", [
    "PASS=store-pass",                                   # 꼭 있어야 하는 값이 없다
    "STORE=/etc/tomcat/site.p12",                        # 암호 이름이 없다
    "STORE=/etc/tomcat/../shadow.p12;PASS=p",
    "STORE=/etc/tomcat//a.p12;PASS=p",
    "STORE=/etc/tomcat9/a.p12;PASS=p",
    "STORE=/etc/tomcat/a.pem;PASS=p",
    "STORE=etc/tomcat/a.p12;PASS=p",
    "STORE=/etc/tomcat/a b.p12;PASS=p",
    "STORE=/etc/tomcat/$(id).p12;PASS=p",
    VALUES + ";UNIT=sshd",
    VALUES + ";NOTE=-rf",
    VALUES + ";NOTE={{ 7 }}",
    VALUES + ";NOTE=a\nb",
    VALUES + ";NOTE=" + "x" * 201,
    VALUES + ";NOTE=a;NOTE=b",
    VALUES + ";LD_PRELOAD=x",
    VALUES + ";NOTE",
])
def test_bad_values_are_refused(folder, params):
    with pytest.raises(target_rules.TargetError):
        clean(folder, params)


def test_system_files_are_refused_even_inside_dirs(folder):
    (folder / "store.sh").write_text(SCRIPT.replace("dirs=/etc/tomcat/ ext=.p12", "dirs=/etc/pki/tls/certs/"), encoding="utf-8")
    assert clean(folder, "STORE=/etc/pki/tls/certs/site.p12;PASS=p")
    with pytest.raises(target_rules.TargetError):
        clean(folder, "STORE=/etc/pki/tls/certs/ca-bundle.crt;PASS=p")


@pytest.mark.parametrize("name", ["", "none.sh", "../store.sh"])
def test_unknown_script_is_refused(folder, name):
    with pytest.raises(target_rules.TargetError):
        clean(folder, VALUES, script=name)


def test_stored_target_is_judged_by_the_file_as_it_is_now(folder):
    params, policy = clean(folder, VALUES), policy_of(folder)
    assert target_rules.violations("script", params, policy) == []
    (folder / "store.sh").write_text(SCRIPT.replace("/etc/tomcat/", "/opt/tomcat/conf/"), encoding="utf-8")
    assert any("키스토어 파일" in p for p in target_rules.violations("script", params, policy))
    (folder / "store.sh").write_text(SCRIPT.replace("rollback", "undo"), encoding="utf-8")
    assert target_rules.violations("script", params, policy)
    (folder / "store.sh").unlink()
    assert target_rules.violations("script", params, policy)
    assert target_rules.violations("script", {"script": "store.sh", "values": []}, policy)
    assert target_rules.violations("script", {}, policy)


def test_csv_rows_can_use_a_script(folder):
    text = (
        "name,type,credential,script,script_params\n"
        f"a.example.internal,script,linux,store.sh,{VALUES}\n"
        "b.example.internal,iis,win,,\n"
    )
    with pytest.raises(target_rules.TargetError, match="3번째 줄"):
        target_rules.parse_csv(text, policy_of(folder))
    rows = target_rules.parse_csv(text.rsplit("b.", 1)[0], policy_of(folder))
    assert rows[0]["params"]["values"]["STORE"] == "/etc/tomcat/site.p12"


# ---------- 화면과 암호 ----------

def test_api_lists_scripts_and_rereads_the_file(make_session, folder):
    operator = make_session("operator")
    [row] = operator.client.get("/api/scripts").json()["rows"]
    assert (row["name"], row["problem"], row["used"], row["content"]) == ("store.sh", None, 0, SCRIPT)
    (folder / "store.sh").write_text(SCRIPT.replace("시험 키스토어", "고친 제목"), encoding="utf-8")
    [after] = operator.client.get("/api/scripts").json()["rows"]
    assert after["title"] == "고친 제목" and after["sha256"] != row["sha256"]
    assert make_session("viewer").client.get("/api/scripts").status_code == 403


def test_api_reports_a_script_that_a_target_uses_but_is_gone(make_session, folder):
    admin = make_session("admin")
    assert add_secret(admin)["ok"] and save(admin)["ok"]
    assert admin.client.get("/api/scripts").json()["rows"][0]["used"] == 1
    (folder / "store.sh").unlink()
    reply = admin.client.get("/api/scripts").json()
    assert (reply["rows"], reply["problem"], reply["missing"]) == ([], None, ["store.sh"])
    [target] = admin.client.get("/api/state").json()["targets"]
    assert target["problems"]


def test_there_is_no_way_to_write_a_script(make_session, folder):
    admin = make_session("admin")
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        assert admin.client.request(method, "/api/scripts", headers=JSON).status_code == 405
    # 화면에서 바꿀 수 있는 것은 설정뿐이다. 설정을 저장해도 파일은 그대로다
    assert {r.path for r in admin.client.app.routes if "script" in r.path} == {"/api/scripts", "/scripts/{name}/settings"}
    assert configure(admin, enabled="", run_timeout="900", content="echo deploy rollback", title="x")["ok"]
    assert (folder / "store.sh").read_text("utf-8") == SCRIPT and [f.name for f in folder.iterdir()] == ["store.sh"]


def test_target_needs_an_existing_script_secret(make_session):
    admin = make_session("admin")
    assert not save(admin)["ok"]
    assert send(admin, "/credentials/new", {
        "name": "store-pass", "kind": "ssh", "username": "certdeploy", "secret": "x",
    }).json()["ok"]
    assert not save(admin)["ok"]  # 접속 계정의 암호를 스크립트에 넘기지 않는다
    assert add_secret(admin, "tomcat-store")["ok"]
    assert save(admin, script_params=VALUES.replace("store-pass", "tomcat-store"))["ok"]


def test_script_secret_cannot_be_a_login_account(make_session):
    admin = make_session("admin")
    assert add_secret(admin)["ok"]
    assert not save(admin, credential="store-pass")["ok"]


def test_script_secret_rules(make_session):
    admin = make_session("admin")
    assert not add_secret(admin, secret="")["ok"]
    assert not add_secret(admin, name="a;b")["ok"] and not add_secret(admin, name="a=b")["ok"]
    assert add_secret(admin)["ok"] and save(admin)["ok"]
    [row] = admin.client.get("/api/credentials").json()["rows"]
    assert (row["kind"], row["username"], row["has_secret"], row["used"]) == ("script", "", True, 1)
    assert not send(admin, f"/credentials/{row['id']}/edit", {"name": "store-pass", "clear_secret": "on"}).json()["ok"]
    assert send(admin, f"/credentials/{row['id']}/edit", {"name": "store-pass", "secret": "{{ new }}"}).json()["ok"]
    assert not send(admin, f"/credentials/{row['id']}/delete", {"name": "store-pass"}).json()["ok"]
    with db.session_scope() as sess:
        target = sess.scalar(select(Target))
        assert send(admin, f"/targets/{target.id}/delete", {"name": target.name}).json()["ok"]
    assert send(admin, f"/credentials/{row['id']}/delete", {"name": "store-pass"}).json()["ok"]


def test_secret_of_an_unreadable_script_is_kept(make_session, folder):
    admin = make_session("admin")
    assert add_secret(admin)["ok"] and save(admin)["ok"]
    (folder / "store.sh").unlink()
    [row] = admin.client.get("/api/credentials").json()["rows"]
    assert row["used"] == 1


def test_old_screens_show_and_keep_script_values(make_session):
    admin = make_session("admin")
    assert add_secret(admin)["ok"] and save(admin)["ok"]
    for path in ("/targets", "/targets/1", "/targets/1/edit", "/targets/new", "/credentials"):
        resp = admin.client.get(path)
        assert resp.status_code == 200 and SECRET not in resp.text
    assert "STORE=/etc/tomcat/site.p12;PASS=store-pass;UNIT=tomcat" in admin.client.get("/targets/1/edit").text


# ---------- 배포 ----------

@pytest.fixture()
def ready(make_session, pki):
    """스크립트를 쓰는 대상 두 대(0단계, 1단계)와 인증서 하나."""
    admin = make_session("admin")
    assert add_secret(admin)["ok"]
    assert save(admin, "a.example.internal", stage="0")["ok"] and save(admin, "b.example.internal", stage="1")["ok"]
    upload(admin, pki)
    return admin


def start(session, approval=False):
    return send(session, "/certs/1/deploy", {"scope": "all", **({"stage_approval": "on"} if approval else {})}).json()


def press_continue(session, dep_id=1):
    token = session.client.get(f"/api/deployments/{dep_id}").json()["hold"]["token"]
    return send(session, f"/deployments/{dep_id}/continue", {"hold": token}).json()


def test_deployment_records_the_script_it_used(ready, folder):
    assert start(ready)["ok"]
    assert wait_status(1, "success", "failed") == "success"
    with db.session_scope() as sess:
        [pinned] = sess.scalars(select(DeploymentScript)).all()
    assert (pinned.name, pinned.content) == ("store.sh", SCRIPT)
    assert all(pinned.sha256[:16] in log for _, log in result_logs(1))


def test_deployment_does_not_start_with_an_unusable_script(ready, folder):
    (folder / "store.sh").write_text("echo\n", encoding="utf-8")
    assert not start(ready)["ok"]
    with db.session_scope() as sess:
        assert sess.scalar(select(Deployment)) is None


def test_running_deployment_keeps_the_script_it_started_with(ready, folder, monkeypatch):
    seen = []

    def run(snap):
        seen.append(snap["script"]["content"])
        (folder / "store.sh").write_text("echo broken\n", encoding="utf-8")
        return True, "ok"

    monkeypatch.setattr(deployer, "_run_simulated", run)
    assert start(ready)["ok"]
    assert wait_status(1, "success", "failed") == "success"
    assert seen == [SCRIPT, SCRIPT]


def test_held_deployment_is_not_continued_with_a_changed_script(ready, folder):
    assert start(ready, approval=True)["ok"]
    wait_status(1, "held")
    (folder / "store.sh").write_text(SCRIPT + "# 고침\n", encoding="utf-8")
    refused = press_continue(ready)
    assert not refused["ok"] and "store.sh" in refused["messages"][0][1]
    assert wait_status(1, "held")
    (folder / "store.sh").write_text(SCRIPT, encoding="utf-8")
    assert press_continue(ready)["ok"]
    assert wait_status(1, "success", "failed") == "success"


def test_held_deployment_records_a_script_chosen_while_waiting(ready, folder):
    assert start(ready, approval=True)["ok"]
    wait_status(1, "held")
    (folder / "other.sh").write_text(SCRIPT, encoding="utf-8")
    fields = {"name": "b.example.internal", "orig_name": "b.example.internal", "type": "script", "stage": "1",
              "script": "other.sh", "script_params": VALUES, "enabled": "on"}
    assert send(ready, "/targets/2/edit", fields).json()["ok"]
    assert press_continue(ready)["ok"]
    assert wait_status(1, "success", "failed") == "success"
    with db.session_scope() as sess:
        assert sorted(sess.scalars(select(DeploymentScript.name))) == ["other.sh", "store.sh"]


@pytest.mark.parametrize("how", ["다른 스크립트", "스크립트와 값을 함께"])
def test_target_changed_during_the_run_is_skipped_not_failed(ready, folder, monkeypatch, how):
    assert save(ready, "c.example.internal", stage="2")["ok"]
    fields = {"name": "b.example.internal", "orig_name": "b.example.internal", "type": "script", "stage": "1",
              "script": "store.sh", "script_params": VALUES, "enabled": "on"}
    seen = []

    def run(snap):
        seen.append(snap["name"])
        if len(seen) == 1:
            if how == "다른 스크립트":
                (folder / "other.sh").write_text(SCRIPT, encoding="utf-8")
                fields["script"] = "other.sh"
            else:
                (folder / "store.sh").write_text(SCRIPT.replace("STORE path", "KEYSTORE path"), encoding="utf-8")
                fields["script_params"] = VALUES.replace("STORE=", "KEYSTORE=")
                with db.session_scope() as sess:  # c 는 그대로 두면 새 머리말과 맞지 않는다. 시작할 때의 내용으로는 맞다
                    assert sess.get(Target, 3).name == "c.example.internal"
            assert send(ready, "/targets/2/edit", fields).json()["ok"]
        return True, "ok"

    monkeypatch.setattr(deployer, "_run_simulated", run)
    assert start(ready)["ok"]
    wait_status(1, "success", "failed", "partial")
    assert seen == ["a.example.internal", "c.example.internal"]
    assert [status for status, _ in result_logs(1)] == ["success", "skipped", "success"]
    assert "스크립트나 값이 바뀌었다" in result_logs(1)[1][1]


def test_missing_secret_fails_without_connecting(ready, monkeypatch):
    monkeypatch.setattr(deployer, "_run_simulated", lambda snap: pytest.fail("접속하면 안 된다"))
    with db.session_scope() as sess:
        sess.delete(sess.scalar(select(Credential)))
    assert start(ready)["ok"]
    assert wait_status(1, "success", "failed") == "failed"
    assert "store-pass" in result_logs(1)[0][1]


# ---------- 대상으로 보내는 것 ----------

class FakeProc:
    """ansible-playbook 대신: 명령과, 그때 디스크에 있는 것을 적어 둔다."""

    returncode = 0

    def __init__(self, seen, cmd, **kwargs):
        seen["cmd"] = cmd
        seen["inventory"] = Path(cmd[2]).read_text(encoding="utf-8")
        seen["bundle"] = folder = Path(next(a for a in cmd if a.startswith("script_bundle=")).split("=", 1)[1])
        seen["files"] = {p.name: p.read_text(encoding="utf-8") for p in folder.iterdir()}
        self.pid = 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def communicate(self, timeout=None):
        return f"스크립트가 암호를 찍었다: {SECRET}\n".encode(), b""


def test_what_is_sent_to_the_target(ready, settings, monkeypatch):
    seen = {}
    monkeypatch.setattr(deployer.subprocess, "Popen", lambda cmd, **kw: FakeProc(seen, cmd, **kw))
    monkeypatch.setattr(deployer, "_run_simulated", None)
    with db.session_scope() as sess:
        target, policy = sess.get(Target, 1), target_rules.policy(settings)
        master = settings.master_key_file.read_bytes()
        from app import crypto
        run, problems = deployer._script_run(sess, crypto.load_or_create_key(settings.master_key_file), target, policy)
        snap = {"name": target.name, "host": target.host, "port": target.port, "type": "script", "params": target.params, "script": run}
    assert problems == [] and master
    settings.runtime_dir.mkdir(exist_ok=True)
    ok, _ = deployer._run_ansible(settings, snap, {"username": "certdeploy", "secret": "sudo-pw"}, Path("f"), Path("k"), settings.runtime_dir)
    assert ok
    assert seen["files"] == {"script.sh": SCRIPT, "P_PASS_FILE": f"{SECRET}\n"}
    # 암호는 인벤토리와 명령에 없다. 값은 템플릿으로 읽히지 않게 적는다
    assert SECRET not in seen["inventory"] and SECRET not in json.dumps(seen["cmd"])
    mark, host = yaml.load(seen["inventory"], _UnsafeLoader)["all"]["children"]["script"]["hosts"]["a.example.internal"]
    assert mark == "unsafe" and host["ansible_user"] == "certdeploy"
    assert host["script_values"] == ("unsafe", {"P_STORE": "/etc/tomcat/site.p12", "P_UNIT": "tomcat", "P_NOTE": ""})
    assert host["script_secrets"] == ("unsafe", ["P_PASS_FILE"])
    assert not seen["bundle"].exists()  # 끝나면 허브에도 남기지 않는다


def test_secret_printed_by_a_script_is_hidden(ready, monkeypatch):
    monkeypatch.setattr(deployer, "_run_simulated", lambda snap: (True, f"pass={SECRET}"))
    assert start(ready)["ok"]
    wait_status(1, "success", "failed")
    assert all(SECRET not in log and "pass=***" in log for _, log in result_logs(1))


SENT = "TASK [cert_script : 스크립트와 암호 파일 보내기] ***\nchanged: [a]\n"
RUN = "TASK [cert_script : 스크립트 실행 (deploy)] ***\nchanged: [a]\n"
CLEAN = "TASK [cert_script : 보낸 파일(개인키, 암호 포함) 지우기] ***\n"
LOST = "PLAY RECAP ***\na : ok=5 changed=4 unreachable=1 failed=0\n"


@pytest.mark.parametrize("output, note", [
    (LOST, None),
    (SENT + LOST, "실행하기 전에 접속이 끊겼다"),
    (SENT + RUN + LOST, "되돌리기(rollback)와 정리를 하지 못했을 수 있다"),
    (SENT + RUN + CLEAN + LOST, "정리하는 중에 접속이 끊겼다"),
    (SENT + RUN + LOST.replace("unreachable=1", "unreachable=0"), None),
])
def test_lost_connection_is_explained(output, note):
    found = deployer._lost_note({"type": "script", "params": {"script": "store.sh"}}, output)
    assert (note in found and "/tmp/certhub-*" in found) if note else found == ""


def test_lost_connection_uses_the_real_task_names():
    role = (SHIPPED.parent / "poc" / "roles" / "cert_script" / "tasks" / "main.yml").read_text(encoding="utf-8")
    for task in (deployer._SENT_TASK, deployer._RUN_TASK, deployer._CLEAN_TASK):
        assert f"- name: {task[len('[cert_script : '):-1]}\n" in role


def test_forced_stop_note_names_the_script(ready):
    note = deployer._killed_note({"type": "script", "params": {"script": "store.sh"}})
    assert "store.sh" in note and "certhub-" in note


# ---------- 스크립트마다 정하는 설정 ----------

def test_settings_are_saved_per_script(make_session, folder):
    (folder / "other.sh").write_text(SCRIPT, encoding="utf-8")
    admin = make_session("admin")
    assert add_secret(admin)["ok"]
    assert configure(admin, run_timeout="900", verify_wait="300", defaults="UNIT=tomcat9;PASS=store-pass;NOTE=")["ok"]
    row = script_row(admin)
    assert row["enabled"] and row["unfit"] == []
    assert row["setting"] | {"at": ""} == {
        "defaults": {"UNIT": "tomcat9", "PASS": "store-pass"}, "run_timeout": 900, "verify_wait": 300, "rev": 1,
        "by": "admin", "at": "",
    }
    assert {p["name"]: (p["default"], p["file_default"]) for p in row["params"]} == {
        "STORE": ("", ""), "PASS": ("store-pass", ""), "UNIT": ("tomcat9", "tomcat"), "NOTE": ("", ""),
    }
    other = script_row(admin, "other.sh")
    assert other["setting"]["rev"] == 0 and other["setting"]["run_timeout"] is None
    assert next(p for p in other["params"] if p["name"] == "UNIT")["default"] == "tomcat"


@pytest.mark.parametrize("role, status", [("operator", 403), ("viewer", 403), (None, 401)])
def test_only_admin_changes_settings(make_session, role, status):
    other = make_session(role) if role else make_session(None)
    resp = other.client.post("/scripts/store.sh/settings", data={"enabled": "", "rev": "0"}, headers=JSON)
    assert resp.status_code == status
    assert make_session("admin").client.get("/api/scripts").json()["rows"][0]["enabled"]


def test_settings_need_the_form_token(make_session):
    admin = make_session("admin")
    assert send(admin, "/scripts/store.sh/settings", {"rev": "0"}, csrf="wrong").status_code == 403
    assert script_row(admin)["setting"]["rev"] == 0


@pytest.mark.parametrize("fields, word", [
    ({"run_timeout": "59"}, "제한 시간"),
    ({"run_timeout": "7201"}, "제한 시간"),
    ({"run_timeout": "열"}, "제한 시간"),
    ({"verify_wait": "9"}, "새 인증서 대기"),
    ({"verify_wait": "1801"}, "새 인증서 대기"),
    ({"run_timeout": "200"}, "240초"),                          # 기본 대기 120초 + 여유 120초
    ({"run_timeout": "600", "verify_wait": "500"}, "620초"),
    ({"verify_wait": "1000"}, "1120초"),                        # 허브의 제한 시간(600초)으로는 모자란다
    ({"defaults": "UNIT=sshd"}, "서비스"),
    ({"defaults": "STORE=/etc/shadow.p12"}, "키스토어 파일"),
    ({"defaults": "STORE=/etc/tomcat/../a.p12"}, "키스토어 파일"),
    ({"defaults": "NOTE=-rf"}, "메모"),
    ({"defaults": "NOTE={{ 7 }}"}, "메모"),
    ({"defaults": "LD_PRELOAD=x"}, "LD_PRELOAD"),
    ({"defaults": "PASS=none"}, "키스토어 암호"),               # 접속 계정에 없는 이름
])
def test_wrong_settings_are_refused(make_session, settings, fields, word):
    assert settings.run_timeout == 600
    admin = make_session("admin")
    reply = configure(admin, **fields)
    assert not reply["ok"] and word in reply["messages"][0][1]
    assert script_row(admin)["setting"]["rev"] == 0


def test_login_password_is_not_a_default(make_session):
    admin = make_session("admin")
    assert send(admin, "/credentials/new", {"name": "linux", "kind": "ssh", "username": "certdeploy", "secret": "x"}).json()["ok"]
    assert not configure(admin, defaults="PASS=linux")["ok"]


@pytest.mark.parametrize("name", ["none.sh", "..%2Fstore.sh", "store", ".hidden.sh"])
def test_settings_of_a_missing_script(make_session, name):
    assert send(make_session("admin"), f"/scripts/{name}/settings", {"enabled": "on", "rev": "0"}).status_code == 404


def test_broken_script_has_no_settings(make_session, folder):
    (folder / "store.sh").write_text("echo\n", encoding="utf-8")
    assert not configure(make_session("admin"), run_timeout="900")["ok"]


def test_settings_changed_by_someone_else_are_not_overwritten(make_session):
    admin = make_session("admin")
    assert configure(admin, rev=0, run_timeout="900")["ok"]
    late = configure(admin, rev=0, run_timeout="1200")
    assert not late["ok"] and "다른 관리자" in late["messages"][0][1]
    assert script_row(admin)["setting"]["run_timeout"] == 900
    assert not configure(admin, rev="x", run_timeout="1200")["ok"]


def test_settings_audit(make_session):
    admin = make_session("admin")
    assert configure(admin, enabled="", run_timeout="900", defaults="UNIT=tomcat9")["ok"]
    assert "바뀐 것이 없다" in configure(admin, enabled="", run_timeout="900", defaults="UNIT=tomcat9")["messages"][0][1]
    assert configure(admin, verify_wait="60")["ok"]
    with db.session_scope() as sess:
        said = sess.scalars(select(AuditLog.detail).where(AuditLog.action == "script.update").order_by(AuditLog.id)).all()
    assert said == [
        "store.sh: 사용 안 함, 제한 시간 기본 → 900초, 서비스 기본값 없음 → tomcat9",
        "store.sh: 사용, 제한 시간 900초 → 기본, 새 인증서 대기 기본 → 60초, 서비스 기본값 tomcat9 → 없음",
    ]


def test_defaults_fill_new_targets_only(make_session):
    """정한 기본값은 비운 칸을 채운다. 이미 저장한 대상의 값은 바뀌지 않는다."""
    admin = make_session("admin")
    assert add_secret(admin)["ok"] and save(admin, "a.example.internal")["ok"]
    assert not save(admin, "b.example.internal", script_params="")["ok"]
    assert configure(admin, defaults="UNIT=tomcat9;PASS=store-pass;STORE=/etc/tomcat/all.p12")["ok"]
    assert save(admin, "b.example.internal", script_params="")["ok"]
    with db.session_scope() as sess:
        values = {t.name[0]: t.params["values"] for t in sess.scalars(select(Target))}
    assert values == {
        "a": {"STORE": "/etc/tomcat/site.p12", "PASS": "store-pass", "UNIT": "tomcat", "NOTE": ""},
        "b": {"STORE": "/etc/tomcat/all.p12", "PASS": "store-pass", "UNIT": "tomcat9", "NOTE": ""},
    }


def test_default_that_no_longer_fits_the_file_is_not_used(make_session, folder):
    admin = make_session("admin")
    assert configure(admin, defaults="UNIT=tomcat9")["ok"]
    (folder / "store.sh").write_text(SCRIPT.replace("values=tomcat,tomcat9", "values=tomcat"), encoding="utf-8")
    row = script_row(admin)
    assert row["problem"] is None and row["unfit"] == ["UNIT"]
    assert next(p for p in row["params"] if p["name"] == "UNIT")["default"] == "tomcat"


def test_secret_used_as_a_default_is_not_deleted(make_session, folder):
    admin = make_session("admin")
    assert add_secret(admin)["ok"] and configure(admin, defaults="PASS=store-pass")["ok"]
    [row] = admin.client.get("/api/credentials").json()["rows"]
    assert row["default_in"] == ["store.sh"] and row["used"] == 0
    refused = send(admin, f"/credentials/{row['id']}/delete", {"name": "store-pass"}).json()
    assert not refused["ok"] and "store.sh" in refused["messages"][0][1]
    (folder / "store.sh").rename(folder / "gone.txt")  # 머리말을 읽을 수 없어도 지우지 않는다
    assert not send(admin, f"/credentials/{row['id']}/delete", {"name": "store-pass"}).json()["ok"]
    (folder / "gone.txt").rename(folder / "store.sh")
    assert configure(admin)["ok"]
    assert send(admin, f"/credentials/{row['id']}/delete", {"name": "store-pass"}).json()["ok"]


def test_settings_survive_a_restart(make_session, settings):
    assert configure(make_session("admin"), enabled="", verify_wait="60")["ok"]
    script_settings._known = None
    [(name, kept)] = script_settings.current().items()
    assert name == "store.sh" and not kept.enabled and kept.verify_wait == 60
    db.init(settings.db_url)  # 다시 연 DB 에서도 읽는다
    assert script_settings.current()["store.sh"].verify_wait == 60


def test_damaged_settings_fall_back_to_the_file(make_session):
    admin = make_session("admin")
    assert configure(admin, defaults="UNIT=tomcat9", run_timeout="900")["ok"]
    for text in ("{", "[]", '{"UNIT": 7}', '{"UNIT": "{{ x }}"}'):
        with db.session_scope() as sess:
            sess.get(ScriptSetting, "store.sh").defaults_json = text
        script_settings.reload()
        assert next(p for p in script_row(admin)["params"] if p["name"] == "UNIT")["default"] == "tomcat"


# ----- 사용 안 함 -----

def test_script_turned_off_cannot_be_chosen_or_deployed(ready):
    assert configure(ready, enabled="")["ok"]
    assert not save(ready, "c.example.internal", stage="2")["ok"]
    targets = ready.client.get("/api/state").json()["targets"]
    assert all("사용하지 않도록" in t["problems"][0] for t in targets)
    assert not start(ready)["ok"]
    with db.session_scope() as sess:
        assert sess.scalar(select(Deployment)) is None
    assert "(사용 안 함)" in ready.client.get("/targets/new").text
    assert configure(ready)["ok"] and start(ready)["ok"]
    assert wait_status(1, "success", "failed") == "success"


def test_script_turned_off_stops_the_next_stage(ready):
    assert start(ready, approval=True)["ok"]
    wait_status(1, "held")
    assert configure(ready, enabled="")["ok"]
    assert not press_continue(ready)["ok"]
    assert configure(ready)["ok"] and press_continue(ready)["ok"]
    assert wait_status(1, "success", "failed") == "success"


def test_check_targets_command_sees_a_script_turned_off(ready, settings, capsys):
    assert cli._check_targets(settings) == 0
    assert configure(ready, enabled="")["ok"]
    assert cli._check_targets(settings) == 1 and "사용하지 않도록" in capsys.readouterr().out
    with db.session_scope() as sess:  # 이 표가 없는 옛 DB 에서도 돈다
        sess.execute(text("DROP TABLE script_setting"))
    assert cli._check_targets(settings) == 0


# ----- 배포 -----

def test_deployment_uses_the_settings_it_started_with(ready, monkeypatch):
    seen = []

    def run(snap):
        seen.append((snap["script"]["run_timeout"], snap["script"]["verify_wait"]))
        assert configure(ready, run_timeout="1200", enabled="")["ok"]
        return True, "ok"

    assert configure(ready, run_timeout="900", verify_wait="300")["ok"]
    monkeypatch.setattr(deployer, "_run_simulated", run)
    assert start(ready)["ok"]
    assert wait_status(1, "success", "failed") == "success"
    assert seen == [(900, 300), (900, 300)]
    assert all("제한 시간 900초, 새 인증서 대기 300초" in log for _, log in result_logs(1))


def test_held_deployment_is_refused_when_a_default_changes_what_is_sent(ready):
    with db.session_scope() as sess:  # 비워 둔 값: 배포할 때 기본값으로 채운다
        target = sess.get(Target, 2)
        target.params_json = json.dumps({"script": "store.sh", "values": {"STORE": "/etc/tomcat/site.p12", "PASS": "store-pass"}})
    assert start(ready, approval=True)["ok"]
    wait_status(1, "held")
    assert configure(ready, defaults="UNIT=tomcat9")["ok"]
    refused = press_continue(ready)
    assert not refused["ok"] and "기본값" in refused["messages"][0][1]
    assert configure(ready, defaults="STORE=/etc/tomcat/other.p12")["ok"]  # 남은 대상이 비워 두지 않은 값이다
    assert press_continue(ready)["ok"]
    assert wait_status(1, "success", "failed") == "success"


def test_deployment_started_before_settings_existed_goes_on(ready):
    assert start(ready, approval=True)["ok"]
    wait_status(1, "held")
    with db.session_scope() as sess:
        sess.scalar(select(DeploymentScript)).settings_json = None
    assert press_continue(ready)["ok"]
    assert wait_status(1, "success", "failed") == "success"


@pytest.mark.parametrize("limit, wait, used, retries", [(None, None, 600, None), (900, 301, 900, 101)])
def test_time_limits_reach_ansible(ready, settings, monkeypatch, limit, wait, used, retries):
    seen = {}

    class Slow(FakeProc):
        def communicate(self, timeout=None):
            seen["timeout"] = timeout
            raise subprocess.TimeoutExpired("ansible-playbook", timeout)

    monkeypatch.setattr(deployer.subprocess, "Popen", lambda cmd, **kw: Slow(seen, cmd, **kw))
    monkeypatch.setattr(deployer, "_kill_playbook", lambda proc: None)
    monkeypatch.setattr(deployer, "_output_after_kill", lambda proc: (b"", b""))
    run = {"name": "store.sh", "content": SCRIPT, "values": {}, "secrets": {}, "run_timeout": limit, "verify_wait": wait}
    snap = {"name": "a.example.internal", "host": "a", "port": 443, "type": "script", "params": {"script": "store.sh"}, "script": run}
    settings.runtime_dir.mkdir(exist_ok=True)
    ok, log = deployer._run_ansible(settings, snap, None, Path("f"), Path("k"), settings.runtime_dir)
    assert not ok and seen["timeout"] == used and f"제한 시간({used}초) 초과" in log
    _, host = yaml.load(seen["inventory"], _UnsafeLoader)["all"]["children"]["script"]["hosts"]["a.example.internal"]
    assert host.get("script_verify_retries") == retries


def test_wait_shown_on_the_screen_is_what_the_role_uses():
    role = (SHIPPED.parent / "poc" / "roles" / "cert_script" / "tasks" / "main.yml").read_text(encoding="utf-8")
    assert f"script_verify_retries | default({scripts.VERIFY_WAIT // scripts.RETRY_DELAY})" in role
    check = (SHIPPED.parent / "poc" / "tasks" / "verify_served_cert.yml").read_text(encoding="utf-8")
    assert f"delay: {scripts.RETRY_DELAY}\n" in check
