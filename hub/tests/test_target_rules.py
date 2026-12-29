"""대상 입력 제한: 설정 검사 명령·서비스·경로의 허용 규칙과, 배포 전 확인·배포 기록 보호.

이름이 test_web_ 으로 시작하는 시험은 main.py 가 규칙(policy)을 화면과 저장에 넘겨야 통과한다.
"""
import dataclasses
import inspect
import json
import logging
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from sqlalchemy import select

from app import db, deployer, logsafe
from app import main as hub_main
from app import targets as rules
from app.config import load_settings
from app.main import create_app
from app.models import AuditLog, CertVersion, Deployment, DeploymentResult, Target, utcnow
from conftest import key_pem
from test_app import NGINX, _flashes, add_target, upload, wait_finished
from test_retry import deployment_count, failed_run, gate, set_fail  # noqa: F401 (failed_run, gate 는 fixture)

BASE = {"name": "w1.example.internal", "type": "nginx",
        "cert_path": "/etc/nginx/ssl/a.pem", "key_path": "/etc/nginx/ssl/a.key"}
APACHE = {**BASE, "type": "apache", "cert_path": "/etc/httpd/ssl/a.pem", "key_path": "/etc/httpd/ssl/a.key"}
# 허브 서버 관리자가 .env 로 더한 항목 (소스 설치 Apache)
EXTRA_CMD = "/usr/local/apache2/bin/apachectl configtest"
EXTRAS = {"extra_test_cmds": f"apache:{EXTRA_CMD}", "extra_services": "apache:httpd24-httpd",
          "extra_cert_dirs": "/usr/local/apache2/conf"}
SOURCE_BUILD = {"cert_path": "/usr/local/apache2/conf/ssl/a.pem", "key_path": "/usr/local/apache2/conf/ssl/a.key",
                "cert_service": "httpd24-httpd", "cert_test_cmd": EXTRA_CMD}
CSV_HEAD = "name,type,cert_path,key_path,cert_service,cert_test_cmd\n"


def _fields(kind: str, **extra) -> dict:
    return {**(BASE if kind == "nginx" else APACHE), **extra}


def _store(name: str, kind: str = "nginx", stage: int = 1, enabled: bool = True, **params) -> int:
    """화면을 거치지 않고 대상을 넣는다 (옛 버전으로 저장했거나 DB 를 직접 고친 대상)."""
    values = {"cert_path": f"/etc/nginx/ssl/{name}.pem", "key_path": f"/etc/nginx/ssl/{name}.key",
              "cert_service": "nginx", "cert_test_cmd": "nginx -t", **params}
    with db.session_scope() as sess:
        target = Target(name=name, host=name, port=443, type=kind, stage=stage, enabled=enabled,
                        params_json=json.dumps(values))
        sess.add(target)
        sess.flush()
        return target.id


def _set_params(name: str, **changes) -> None:
    with db.session_scope() as sess:
        target = sess.scalar(select(Target).where(Target.name == name))
        target.params_json = json.dumps({**target.params, **changes})


def _key_body(key: str) -> list[str]:
    return [line for line in key.splitlines() if "-----" not in line and len(line) >= 16]


# ---------- 설정 검사 명령 ----------

@pytest.mark.parametrize("kind, given, stored", [
    ("nginx", "nginx -t", "nginx -t"),
    ("nginx", "  nginx   \t-t ", "nginx -t"),
    ("nginx", "/usr/sbin/nginx -t", "/usr/sbin/nginx -t"),
    ("apache", "httpd -t", "httpd -t"),
    ("apache", "/usr/sbin/apachectl configtest", "/usr/sbin/apachectl configtest"),
    ("apache", "apache2ctl -t", "apache2ctl -t"),
])
def test_cmd_allowlist_accepts(kind, given, stored):
    assert rules.clean(_fields(kind, cert_test_cmd=given))["params"]["cert_test_cmd"] == stored


@pytest.mark.parametrize("cmd", [
    "sh -c 'cat /etc/nginx/ssl/a.key; false'",
    "cat /etc/nginx/ssl/a.key",
    "nginx -t; id",
    "nginx -t -c /etc/shadow",  # 인자만으로 root 의 암호 해시 줄이 찍힌다
    "nginx -t -g 'load_module /tmp/x.so;'",  # 인자만으로 코드를 올린다
    "nginx -t chdir=/tmp",  # 자유 형식 command 의 옵션
    "/tmp/nginx -t",
    "{{ evil }}",
    "nginx -t {# x #}",
    "nginx -t\nid",
])
def test_cmd_allowlist_rejects(cmd):
    with pytest.raises(rules.TargetError) as info:
        rules.clean(_fields("nginx", cert_test_cmd=cmd))
    message = str(info.value)
    assert message.startswith("설정 검사 명령: 허용 목록에 없는 명령이다 (")
    assert message.endswith("목록에서 고를 것. 다른 명령은 허브 서버 관리자가 CERTHUB_EXTRA_TEST_CMDS 로 더한다")


def test_cmd_of_other_type_is_named():
    with pytest.raises(rules.TargetError, match=re.escape("설정 검사 명령: apache 유형에 쓸 수 없는 명령이다 (nginx -t)")):
        rules.clean(_fields("apache", cert_test_cmd="nginx -t"))


def test_long_value_is_shortened_in_message():
    """오류 문구(세션 쿠키에 담기는 안내)에는 입력값을 80자까지만 보인다."""
    with pytest.raises(rules.TargetError) as info:
        rules.clean(_fields("nginx", cert_test_cmd="g" * 5000))
    assert "g" * 80 + "…)" in str(info.value) and "g" * 81 not in str(info.value)


@pytest.mark.parametrize("fields, cmd, service", [
    (BASE, "nginx -t", "nginx"), (APACHE, "apachectl configtest", "httpd"),
])
def test_empty_cmd_and_service_use_type_defaults(fields, cmd, service):
    params = rules.clean({**fields, "cert_test_cmd": "   ", "cert_service": ""})["params"]
    assert (params["cert_test_cmd"], params["cert_service"]) == (cmd, service)


def test_type_defaults_are_in_default_lists():
    for kind, values in rules._DEFAULTS.items():
        assert values["cert_test_cmd"] in rules.DEFAULT_TEST_CMDS[kind]
        assert values["cert_service"] in rules.DEFAULT_SERVICES[kind]


# ---------- 서비스 ----------

@pytest.mark.parametrize("kind, service", [
    ("nginx", "nginx"), ("nginx", "nginx.service"), ("apache", "httpd"), ("apache", "apache2"),
    ("apache", "httpd@portal"), ("apache", "httpd@portal.service"),
])
def test_service_allowlist_accepts(kind, service):
    assert rules.clean(_fields(kind, cert_service=service))["params"]["cert_service"] == service


@pytest.mark.parametrize("kind, service", [
    ("nginx", "reboot.target"), ("nginx", "poweroff.target"), ("nginx", "debug-shell.service"),
    ("nginx", "systemd-reboot.service"), ("nginx", "sshd"), ("nginx", "firewalld"),
    ("apache", "httpd@x.target"), ("apache", "nginx"), ("nginx", "httpd"), ("nginx", "nginx.socket"),
    ("nginx", "nginx@"), ("nginx", "../nginx"),
])
def test_service_allowlist_rejects(kind, service):
    with pytest.raises(rules.TargetError, match=r"^서비스 이름: 허용 목록에 없는 서비스다 .*CERTHUB_EXTRA_SERVICES"):
        rules.clean(_fields(kind, cert_service=service))


# service: state=reloaded 는 돌고 있지 않은 유닛을 켠다. poweroff.target 이면 대상이 꺼지고, reboot.target 이면
# 다시 켜지고, debug-shell.service 면 tty9 에 암호 없는 root 셸이 열린다.
_UNITS = ("poweroff.target", "reboot.target", "halt.target", "kexec.target", "rescue.target", "emergency.target",
          "ctrl-alt-del.target", "multi-user.target", "systemd-poweroff.service", "systemd-reboot.service",
          "debug-shell.service", "nginx.target", "nginx.socket", "nginx.timer", "nginx@x.target", "httpd.path",
          "httpd@portal.target")


@pytest.mark.parametrize("unit", _UNITS)
def test_dangerous_units_rejected_everywhere(unit):
    kind = "apache" if unit.startswith("httpd") else "nginx"
    fields = _fields(kind, cert_service=unit)
    # 화면 저장 (targets.clean)
    with pytest.raises(rules.TargetError, match=r"^서비스 이름: 허용 목록에 없는 서비스다 \("):
        rules.clean(fields)
    # CSV 가져오기
    row = f"u.x,{kind},{fields['cert_path']},{fields['key_path']},{unit},\n"
    with pytest.raises(rules.TargetError, match=r"^2번째 줄: 서비스 이름: 허용 목록에 없는 서비스다 \("):
        rules.parse_csv(CSV_HEAD + row)
    # 배포할 때 (DB 에 남은 옛 값. 배포 전 확인과 대상별 막음이 쓴다)
    assert rules.labels(rules.violations(kind, {"cert_service": unit})) == ["서비스 이름"]
    # 허브 서버 관리자도 .env 로 더할 수 없다 (이름만 적는다)
    with pytest.raises(ValueError, match="^CERTHUB_EXTRA_SERVICES: "):
        rules.build_policy(extra_services=f"{kind}:{unit}")


def test_web_form_rejects_power_units(make_session):
    operator = make_session("operator")
    for unit in ("poweroff.target", "reboot.target"):
        resp = operator.post("/targets/new", {"name": "p.example.internal", **NGINX, "cert_service": unit})
        assert resp.headers["location"] == "/targets/new"
        ((kind, text),) = _flashes(operator.client.get("/targets/new").text)
        assert kind == "error" and text.startswith(f"서비스 이름: 허용 목록에 없는 서비스다 ({unit}).")
    with db.session_scope() as sess:
        assert sess.scalar(select(Target)) is None


# ---------- 경로 ----------

@pytest.mark.parametrize("path", [
    "/etc/nginx/ssl/a.pem", "/etc/nginx/a.pem", "/etc/pki/nginx/server.crt", "/etc/httpd/ssl/a.pem",
    "/etc/apache2/ssl/a.cer", "/etc/httpd/ssl/SITE.CRT",
    "/etc/nginx/ssl/cert.pem",  # /etc/ssl, /etc/pki 밖의 cert.pem 은 흔한 서버 인증서 이름이다
])
def test_cert_path_accepts(path):
    params = rules.clean(_fields("nginx", cert_path=path, key_path="/etc/nginx/ssl/other.key"))["params"]
    assert params["cert_path"] == path
    assert rules.violations("nginx", params) == []


@pytest.mark.parametrize("path", [
    "/etc/nginx/ssl/a.key", "/etc/pki/tls/private/a.key", "/etc/ssl/private/a.key", "/etc/pki/nginx/private/server.key",
    "/etc/apache2/ssl/a.pem", "/etc/ssl/private/a.pem",
])
def test_key_path_accepts(path):
    params = rules.clean(_fields("nginx", cert_path="/etc/nginx/ssl/other.pem", key_path=path))["params"]
    assert params["key_path"] == path
    assert rules.violations("nginx", params) == []


_SYSTEM = "시스템 파일·폴더라 쓸 수 없다"
_CONFIG_DIR = r"웹서버가 설정으로 읽어 들이는 폴더\(이름이 \.d 로 끝나는 폴더, sites-enabled 따위\)에는 쓸 수 없다"
_OUTSIDE = "허용된 폴더 밖이다"
_SUFFIX = "파일 이름 끝이 "


@pytest.mark.parametrize("path, why", [
    ("/etc/shadow", _SYSTEM),
    ("/root/.ssh/authorized_keys", _SYSTEM),
    ("/etc/sudoers.d/x", _SYSTEM),
    ("/etc/ssh/sshd_config", _SYSTEM),
    ("/etc/pki/tls/certs/ca-bundle.crt", _SYSTEM),
    ("/etc/ssl/certs/ca-certificates.crt", _SYSTEM),
    ("/etc/apache2/envvars", _SYSTEM),
    # 시스템 CA: 해시 이름(OpenSSL 이 믿는 CA 를 찾는 이름), 묶음 파일 이름, CA 를 넣어 두는 폴더
    ("/etc/ssl/certs/9d66eef0.0", _SYSTEM),
    ("/etc/nginx/ssl/9D66EEF0.r1", _SYSTEM),
    ("/etc/nginx/ssl/ca-bundle.crt", _SYSTEM),
    ("/etc/nginx/ssl/ca-bundle.trust.crt", _SYSTEM),
    ("/etc/httpd/ssl/ca-certificates.crt", _SYSTEM),
    ("/etc/pki/nginx/tls-ca-bundle.pem", _SYSTEM),
    ("/etc/pki/nginx/cert.pem", _SYSTEM),
    ("/etc/ssl/private/cert.pem", _SYSTEM),
    ("/etc/pki/ca-trust/source/anchors/x.pem", _SYSTEM),
    ("/usr/local/share/ca-certificates/x.crt", _SYSTEM),
    ("/usr/share/ca-certificates/mozilla/x.crt", _SYSTEM),
    ("/etc/ca-certificates/update.d/x.pem", _SYSTEM),
    ("/etc/ca-certificates.conf", _SYSTEM),
    # 웹서버가 설정으로 읽어 들이는 폴더
    ("/etc/nginx/conf.d/z.pem", _CONFIG_DIR),
    ("/etc/httpd/conf.d/ssl.pem", _CONFIG_DIR),
    ("/etc/httpd/conf.modules.d/a.pem", _CONFIG_DIR),
    ("/etc/nginx/default.d/a.pem", _CONFIG_DIR),
    ("/etc/nginx/sites-enabled/a.pem", _CONFIG_DIR),
    ("/etc/nginx/sites-available/a.pem", _CONFIG_DIR),
    ("/etc/nginx/modules-enabled/a.pem", _CONFIG_DIR),
    ("/etc/nginx/snippets/a.pem", _CONFIG_DIR),
    ("/etc/apache2/mods-enabled/a.pem", _CONFIG_DIR),
    ("/etc/apache2/mods-available/a.pem", _CONFIG_DIR),
    ("/etc/apache2/conf-enabled/a.pem", _CONFIG_DIR),
    ("/etc/apache2/conf-available/a.pem", _CONFIG_DIR),
    ("/etc/nginx/ssl/extra.d/a.pem", _CONFIG_DIR),
    # 파일 이름 끝: .conf 따위는 어디서도 안 된다
    ("/etc/nginx/nginx.conf", _SUFFIX),
    ("/etc/httpd/conf/httpd.conf", _SUFFIX),
    ("/etc/nginx/mime.types", _SUFFIX),
    ("/etc/nginx/ssl/a.pem.conf", _SUFFIX),
    ("/etc/nginx/ssl/site", _SUFFIX),
    ("/etc/nginx/ssl/.pem", _SUFFIX),
    ("/etc/nginx/../shadow", "빈 칸"),
    ("/etc/nginx/./a.pem", "빈 칸"),
    ("/etc/nginx//a.pem", "빈 칸"),
    ("/etc/nginx/ssl/", "빈 칸"),
    ("/etc/nginx-evil/a.pem", _OUTSIDE),
    ("/usr/local/nginx/conf/a.pem", _OUTSIDE),  # 기본 목록이 아니다
    ("/etc/nginx", _OUTSIDE),
    # OpenSSL 의 기본 CA 폴더는 기본 목록에서 뺐다 (운영자가 CA 를 심을 수 있다)
    ("/etc/pki/tls/certs/site.crt", _OUTSIDE),
    ("/etc/ssl/certs/site.pem", _OUTSIDE),
    ("relative/a.pem", "절대 경로여야 한다"),
    ("/etc/nginx/ssl/a b.pem", "절대 경로여야 한다"),
])
def test_cert_dirs_reject(path, why):
    for key, label in (("cert_path", "인증서 경로"), ("key_path", "개인키 경로")):
        fields = {**_fields("nginx", cert_path="/etc/nginx/ssl/ok.pem", key_path="/etc/nginx/ssl/ok.key"), key: path}
        with pytest.raises(rules.TargetError, match=f"^{label}: .*{why}"):
            rules.clean(fields)
        # 저장된 대상(violations)과 CSV 도 같은 규칙이다
        assert re.match(f"^{label}: .*{why}", rules.violations("nginx", {key: path})[0])
        csv = CSV_HEAD + f"c.x,nginx,{fields['cert_path']},{fields['key_path']},,\n"
        with pytest.raises(rules.TargetError, match=f"^2번째 줄: {label}: .*{why}"):
            rules.parse_csv(csv)


@pytest.mark.parametrize("path", [
    "/etc/nginx/ssl/a.key", "/etc/nginx/ssl/A.KEY", "/etc/pki/tls/private/a.pem", "/etc/ssl/private/site.crt",
    "/etc/pki/nginx/private/server.crt",
])
def test_cert_path_not_in_key_places(path):
    """인증서는 누구나 읽을 수 있게(0644) 쓰인다. 다른 서비스의 개인키 자리를 덮어쓰지 않게 한다."""
    message = f"인증서 경로: 개인키 자리(private 폴더, .key 파일)에는 인증서를 쓸 수 없다 ({path})"
    with pytest.raises(rules.TargetError) as info:
        rules.clean(_fields("nginx", cert_path=path, key_path="/etc/nginx/ssl/other.key"))
    assert str(info.value) == message
    assert rules.violations("nginx", {"cert_path": path}) == [message]


@pytest.mark.parametrize("path", ["/etc/nginx/ssl/a.crt", "/etc/nginx/ssl/a.cer", "/etc/ssl/private/a.der"])
def test_key_path_suffix(path):
    message = f"개인키 경로: 파일 이름 끝이 .key, .pem 가운데 하나여야 한다 ({path})"
    with pytest.raises(rules.TargetError) as info:
        rules.clean(_fields("nginx", key_path=path))
    assert str(info.value) == message
    assert rules.violations("nginx", {"key_path": path}) == [message]


def test_cert_and_key_path_must_differ():
    with pytest.raises(rules.TargetError, match="^개인키 경로: 인증서 경로와 같을 수 없다$"):
        rules.clean(_fields("nginx", cert_path="/etc/nginx/ssl/a.pem", key_path="/etc/nginx/ssl/a.pem"))


def test_extra_dirs_open_trust_store_dirs_but_not_ca_names():
    """RHEL mod_ssl 의 localhost.crt, 데비안의 snakeoil 은 허브 서버 관리자가 폴더를 더하면 쓸 수 있다."""
    policy = rules.build_policy(extra_cert_dirs="/etc/pki/tls/certs;/etc/ssl/certs")
    for path in ("/etc/pki/tls/certs/localhost.crt", "/etc/ssl/certs/ssl-cert-snakeoil.pem"):
        fields = _fields("apache", cert_path=path, key_path="/etc/pki/tls/private/localhost.key")
        with pytest.raises(rules.TargetError, match=_OUTSIDE):
            rules.clean(fields)
        assert rules.clean(fields, policy)["params"]["cert_path"] == path
    for path, why in (("/etc/pki/tls/certs/ca-bundle.crt", _SYSTEM), ("/etc/pki/tls/certs/tls-ca-bundle.pem", _SYSTEM),
                      ("/etc/ssl/certs/ca-certificates.crt", _SYSTEM), ("/etc/ssl/certs/cert.pem", _SYSTEM),
                      ("/etc/ssl/certs/9d66eef0.0", _SYSTEM), ("/etc/ssl/certs/java/cacerts.pem", _SYSTEM),
                      ("/etc/ssl/certs/x.d/a.pem", _CONFIG_DIR)):
        with pytest.raises(rules.TargetError, match=f"^인증서 경로: .*{why}"):
            rules.clean(_fields("apache", cert_path=path), policy)


def test_slash_turns_dir_limit_off_but_never_lists_stay():
    policy = rules.build_policy(extra_cert_dirs="/")
    fields = _fields("nginx", cert_path="/srv/a.pem", key_path="/srv/a.key")
    assert rules.clean(fields, policy)["params"]["cert_path"] == "/srv/a.pem"
    with pytest.raises(rules.TargetError, match="허용된 폴더 밖이다"):
        rules.clean(fields)
    for path in ("/etc/shadow", "/etc/sudoers.d/x", "/etc/pam.d/sudo", "/usr/bin/python3", "/root/a.pem", "/etc/ssh",
                 "/etc/pki/ca-trust/source/anchors/a.pem", "/usr/share/ca-certificates/a.crt", "/run/a.pem"):
        with pytest.raises(rules.TargetError, match="시스템 파일·폴더라 쓸 수 없다"):
            rules.clean({**fields, "cert_path": path}, policy)
    # 파일 이름 끝과 설정 폴더 규칙도 그대로다
    for path, why in (("/srv/a.conf", _SUFFIX), ("/etc/sudo.conf", _SUFFIX), ("/etc/ld.so.cache", _SUFFIX),
                      ("/etc/logrotate.d/a.pem", _CONFIG_DIR), ("/etc/init.d/a.pem", _CONFIG_DIR),
                      ("/etc/apt/apt.conf.d/a.pem", _CONFIG_DIR), ("/etc/NetworkManager/dispatcher.d/a.pem", _CONFIG_DIR),
                      ("/srv/conf.d/a.pem", _CONFIG_DIR)):
        with pytest.raises(rules.TargetError, match=f"^인증서 경로: .*{why}"):
            rules.clean({**fields, "cert_path": path}, policy)


@pytest.mark.parametrize("path, broad", [
    ("/usr/local/nginx/conf/a.pem", None), ("/usr/local/apache2/conf/a.pem", None), ("/home/web/a.pem", None),
    ("/var/lib/rpm/a.pem", "/var"), ("/var/lib/dpkg/a.pem", "/var"), ("/tmp/a.pem", None), ("/var/tmp/a.pem", "/var"),
    ("/var/run/a.pem", "/var"), ("/etc/ssl/certs/a.pem", "/etc"), ("/etc/pki/tls/certs/a.crt", "/etc/pki"),
])
def test_slash_switch_keeps_dangerous_dirs_closed(path, broad):
    """'/' 로 폴더 제한을 꺼도, 넓은 폴더(/etc, /var, /usr)를 더해도 /usr/, /home/, /var/lib/, /tmp/,
    OpenSSL CA 폴더 따위는 열리지 않는다. 그 폴더를 직접 적어야 열린다."""
    fields = _fields("nginx", cert_path=path, key_path="/srv/a.key")
    message = (f"인증서 경로: '/' 나 넓은 폴더를 더해도 열리지 않는 폴더다 ({path}). "
               "꼭 필요하면 허브 서버 관리자가 그 폴더를 CERTHUB_EXTRA_CERT_DIRS 에 따로 적는다")
    extras = ["/", "/;/srv"] + ([f"/;{broad}", f"{broad};/srv"] if broad else [])
    for extra in extras:
        with pytest.raises(rules.TargetError) as info:
            rules.clean(fields, rules.build_policy(extra_cert_dirs=extra))
        assert str(info.value) == message, extra
    # 그 폴더를 직접 적으면 쓸 수 있다
    folder = path.rsplit("/", 1)[0]
    assert rules.clean(fields, rules.build_policy(extra_cert_dirs=f"/;{folder}"))["params"]["cert_path"] == path


def test_broad_extra_dir_opens_only_ordinary_folders():
    policy = rules.build_policy(extra_cert_dirs="/etc;/srv")
    for path in ("/etc/x.pem", "/etc/ssl/site.pem", "/etc/pki/tls/site.crt", "/srv/tls/site.pem"):
        assert rules.clean(_fields("nginx", cert_path=path, key_path="/srv/a.key"), policy)["params"]["cert_path"] == path
    for path, why in (("/etc/ssl/certs/x.pem", "넓은 폴더를 더해도 열리지 않는 폴더다"), ("/etc/ssh/x.pem", _SYSTEM),
                      ("/etc/pki/tls/cert.pem", _SYSTEM), ("/etc/systemd/system/x.pem", _SYSTEM)):
        with pytest.raises(rules.TargetError, match=why):
            rules.clean(_fields("nginx", cert_path=path, key_path="/srv/a.key"), policy)


def test_dir_limit_warning():
    assert rules.dir_limit_warning(rules.DEFAULT_POLICY) is None
    assert rules.dir_limit_warning(rules.build_policy(**EXTRAS)) is None
    warning = rules.dir_limit_warning(rules.build_policy(extra_cert_dirs="/srv/tls; /"))
    assert warning.startswith("CERTHUB_EXTRA_CERT_DIRS 에 '/' 가 있어 인증서·개인키 경로의 폴더 제한이 꺼져 있다.")
    assert warning.endswith("급한 일이 끝나면 '/' 를 빼고 필요한 폴더만 적은 뒤 docker compose up -d")
    assert len(rules.DEFAULT_POLICY.path_rules) == 3
    assert rules.build_policy(extra_cert_dirs="/").path_rules[-1].startswith("폴더 제한이 꺼져 있다")
    assert "막는 목록에 없는 파일(다른 서비스가 믿는 CA 파일 따위)은 쓸 수 있다" in warning


@pytest.mark.parametrize("folder, broad", [
    ("/etc", True), ("/var/", True), ("/opt", True), ("/srv", True), ("/usr", True),
    ("/etc/ssl", True), ("/etc/pki", True),
    ("/srv/tls", False), ("/etc/pki/tls", False), ("/opt/app/ssl", False), ("/etc/ssl/private", False),
])
def test_broad_extra_dir_warns_like_slash(folder, broad):
    """'/' 가 아니어도 넓은 폴더(이름 하나뿐이거나 /etc/ssl·/etc/pki 를 덮는 폴더)는 시작할 때 경고한다. 그 아래의
    다른 서비스 CA 파일(/etc/sssd, /etc/openldap 따위)이 막는 목록에 없으면 쓸 수 있었다."""
    warning = rules.dir_limit_warning(rules.build_policy(extra_cert_dirs=folder))
    if not broad:
        assert warning is None
        return
    shown = folder.rstrip("/") + "/"
    assert warning.startswith(f"CERTHUB_EXTRA_CERT_DIRS 에 넓은 폴더({shown})가 있다.")
    assert "다른 서비스가 믿는 CA 파일" in warning and warning.endswith("docker compose up -d")


@pytest.mark.parametrize("path", [
    "/etc/sssd/pki/sssd_auth_ca_db.pem", "/etc/openldap/cacerts/ca.pem", "/etc/docker/ca.pem",
    "/etc/kubernetes/pki/ca.crt", "/etc/pki/CA/cacert.pem", "/etc/pki/libvirt/ca.pem", "/etc/ipa/ca.crt",
])
def test_other_services_trust_files_blocked_even_with_broad_dirs(path):
    for extra in ("/etc", "/", "/etc/pki"):
        with pytest.raises(rules.TargetError, match="시스템 파일·폴더라 쓸 수 없다"):
            rules.clean(_fields("nginx", cert_path=path, key_path="/etc/nginx/ssl/a.key"),
                        rules.build_policy(extra_cert_dirs=extra))


# ---------- .env 로 더하는 항목 ----------

def test_extra_entries_extend_only_their_type():
    policy = rules.build_policy(**EXTRAS)
    apache = _fields("apache", **{**SOURCE_BUILD, "cert_test_cmd": f"  {EXTRA_CMD} ",
                                  "cert_service": "httpd24-httpd@portal.service"})
    params = rules.clean(apache, policy)["params"]
    assert params["cert_test_cmd"] == EXTRA_CMD and params["cert_service"] == "httpd24-httpd@portal.service"
    nginx = {**apache, "type": "nginx"}
    with pytest.raises(rules.TargetError, match="^설정 검사 명령: nginx 유형에 쓸 수 없는 명령이다"):
        rules.clean({**nginx, "cert_service": ""}, policy)
    with pytest.raises(rules.TargetError, match="^서비스 이름: .* nginx 유형은 nginx "):
        rules.clean({**nginx, "cert_test_cmd": ""}, policy)
    for path, why in (("/usr/local/apache2/confx/a.pem", "허용된 폴더 밖이다"),
                      ("/usr/local/apache2/bin/envvars", "시스템 파일·폴더라")):
        with pytest.raises(rules.TargetError, match=why):
            rules.clean({**apache, "cert_path": path}, policy)
    # 규칙을 넘기지 않으면 기본 목록만 쓴다: 잊어도 좁아질 뿐 넓어지지 않는다
    with pytest.raises(rules.TargetError):
        rules.clean(apache)


def test_extra_entry_format():
    policy = rules.build_policy(
        extra_test_cmds=" apache : /opt/httpd/bin/apachectl   -t ;; nginx:/opt/nginx/sbin/nginx -t -q;",
        extra_services="apache:jbcs-httpd24-httpd; apache:httpd",  # 기본 목록과 겹쳐도 된다
        extra_cert_dirs="/opt/certs/ ; /srv/tls",
    )
    assert policy.test_cmds["apache"][-1] == "/opt/httpd/bin/apachectl -t"
    assert policy.test_cmds["nginx"] == (*rules.DEFAULT_TEST_CMDS["nginx"], "/opt/nginx/sbin/nginx -t -q")
    assert policy.services["apache"] == ("httpd", "apache2", "jbcs-httpd24-httpd")
    assert policy.cert_dirs == (*rules.DEFAULT_CERT_DIRS, "/opt/certs/", "/srv/tls/")
    with pytest.raises(TypeError):
        policy.test_cmds["nginx"] = ()  # 모든 요청이 같이 쓰는 값이라 바꿀 수 없다


@pytest.mark.parametrize("field, entry", [
    ("extra_test_cmds", "apache:sh -c 'id'"),
    ("extra_test_cmds", "apache:nginx -t | tee x"),
    ("extra_test_cmds", "tomcat:x"),
    ("extra_test_cmds", "nginx -t"),  # 유형이 없다
    ("extra_test_cmds", "apache:"),  # 명령이 비었다
    ("extra_test_cmds", "apache:../x"),
    ("extra_test_cmds", "apache:/usr/../bin/sh -c x"),
    ("extra_test_cmds", "apache:" + "a" * 201),
    ("extra_services", "apache:reboot.target"),
    ("extra_services", "httpd24-httpd"),
    ("extra_cert_dirs", "etc/nginx"),
    ("extra_cert_dirs", "/etc/../root"),
    ("extra_cert_dirs", "/srv//certs"),
])
def test_bad_extra_entries_rejected(field, entry):
    var = {"extra_test_cmds": "CERTHUB_EXTRA_TEST_CMDS", "extra_services": "CERTHUB_EXTRA_SERVICES",
           "extra_cert_dirs": "CERTHUB_EXTRA_CERT_DIRS"}[field]
    with pytest.raises(ValueError) as info:
        rules.build_policy(**{field: f"; {entry} ;"})
    assert str(info.value).startswith(f"{var}: ") and entry.strip() in str(info.value)


def test_policy_follows_settings(settings):
    assert rules.policy(settings) is rules.policy(settings)
    assert rules.policy(settings).test_cmds == rules.DEFAULT_POLICY.test_cmds
    assert EXTRA_CMD in rules.policy(dataclasses.replace(settings, **EXTRAS)).test_cmds["apache"]
    with pytest.raises(ValueError, match="^CERTHUB_EXTRA_SERVICES: "):
        rules.policy(dataclasses.replace(settings, extra_services="apache:reboot.target"))


def test_load_settings_reads_extra_vars(monkeypatch, tmp_path):
    monkeypatch.setenv("CERTHUB_DATA_DIR", str(tmp_path))
    env = {"CERTHUB_EXTRA_TEST_CMDS": EXTRAS["extra_test_cmds"], "CERTHUB_EXTRA_SERVICES": EXTRAS["extra_services"],
           "CERTHUB_EXTRA_CERT_DIRS": EXTRAS["extra_cert_dirs"]}
    for var, value in env.items():
        monkeypatch.setenv(var, value)
    loaded = load_settings()
    assert (loaded.extra_test_cmds, loaded.extra_services, loaded.extra_cert_dirs) == tuple(env.values())
    for var in env:
        monkeypatch.delenv(var)
    loaded = load_settings()
    assert (loaded.extra_test_cmds, loaded.extra_services, loaded.extra_cert_dirs) == ("", "", "")


# ---------- 저장된 대상 판단 (violations) ----------

def test_violations_check_only_present_keys():
    assert rules.violations("nginx", {}) == []  # 빠진 항목은 지금처럼 배포할 때 실행 오류가 된다
    assert rules.violations("nginx", {"cert_path": "/etc/nginx/ssl/a.pem", "simulate_fail": True}) == []
    assert rules.violations("nginx", {"cert_test_cmd": "nginx   -t"}) == []  # 공백만 다르면 맞다
    assert rules.violations("iis", {"iis_site": "x", "cert_test_cmd": "sh -c id"}) == []
    legacy = {"cert_path": "/etc/shadow", "key_path": "/etc/shadow", "cert_service": "reboot.target",
              "cert_test_cmd": "sh -c id"}
    problems = rules.violations("nginx", legacy)
    assert rules.labels(problems) == ["인증서 경로", "개인키 경로", "서비스 이름", "설정 검사 명령"]
    assert problems[-1] == "개인키 경로: 인증서 경로와 같을 수 없다"
    assert rules.violations("nginx", {"cert_test_cmd": 5}) == ["설정 검사 명령: 형식이 잘못됐다"]
    assert rules.violations("tomcat", {}) == ["유형: nginx, apache, iis 중 하나여야 한다"]
    assert rules.violations("nginx", ["x"]) == ["대상 설정: 형식이 잘못됐다"]
    extra = rules.build_policy(**EXTRAS)
    assert rules.violations("apache", SOURCE_BUILD) != []
    assert rules.violations("apache", SOURCE_BUILD, extra) == []


@pytest.mark.parametrize("kind, stored, expected", [
    ("nginx", None, ("", "")),
    ("nginx", "nginx -t", ("", "")),  # 유형 기본값이면 '유형 기본값'을 고른다
    ("nginx", "nginx   -t", ("", "")),
    ("apache", "httpd -t", ("httpd -t", "")),
    ("apache", "/usr/sbin/httpd   -t", ("/usr/sbin/httpd -t", "")),
    ("apache", "nginx -t", ("", "nginx -t")),  # 다른 유형의 명령
    ("nginx", "sh -c id", ("", "sh -c id")),
    ("iis", "sh -c id", ("", "")),
])
def test_command_choice(kind, stored, expected):
    choice = rules.command_choice(kind, {} if stored is None else {"cert_test_cmd": stored})
    assert (choice["current_cmd"], choice["legacy_cmd"]) == expected


# ---------- 배포 포함·제외 단추 (enabled_change) ----------

def _target(name: str = "legacy.example.internal", kind: str = "nginx", **params) -> SimpleNamespace:
    values = {"cert_path": f"/etc/nginx/ssl/{name}.pem", "key_path": f"/etc/nginx/ssl/{name}.key",
              "cert_service": "nginx", "cert_test_cmd": "nginx -t", **params}
    return _stored(name, kind, values)


def _stored(name: str, kind: str, params, **identity) -> SimpleNamespace:
    """저장된 대상처럼 보이는 것 (이름·주소·포트·단계·유형·설정)."""
    values = {"name": name, "host": name, "port": 443, "stage": 1, "type": kind, "params": params, **identity}
    return SimpleNamespace(**values)


def test_enabled_change_disable_is_always_allowed():
    """규칙에 맞지 않는 옛 대상도 배포 제외로 바꿀 수 있다. 다른 칸은 다시 검사하지 않는다."""
    legacy = _target(cert_test_cmd="sh -c id", cert_service="poweroff.target", cert_path="/etc/shadow")
    assert rules.enabled_change(legacy, {"enabled": "0", "name": legacy.name}) is False
    assert rules.enabled_change(legacy, {"enabled": " 0 ", "name": f" {legacy.name} "}) is False


def test_enabled_change_enables_only_compliant_targets():
    ok = _target("ok.example.internal")
    assert rules.enabled_change(ok, {"enabled": "1", "name": ok.name}) is True
    iis = _stored("win.example.internal", "iis", {"iis_site": "Default Web Site"})
    assert rules.enabled_change(iis, {"enabled": "1", "name": iis.name}) is True
    legacy = _target(cert_test_cmd="sh -c id", cert_path="/etc/nginx/conf.d/z.pem")
    with pytest.raises(rules.TargetError) as info:
        rules.enabled_change(legacy, {"enabled": "1", "name": legacy.name})
    assert str(info.value) == (
        "legacy.example.internal: 허용 규칙에 맞지 않아 배포 포함으로 바꿀 수 없다 (인증서 경로; 설정 검사 명령). "
        "대상 서버 화면에서 고쳐 저장할 것"
    )
    # .env 로 더한 항목을 따른다
    source = _stored("src.example.internal", "apache", SOURCE_BUILD)
    with pytest.raises(rules.TargetError, match="배포 포함으로 바꿀 수 없다"):
        rules.enabled_change(source, {"enabled": "1", "name": source.name})
    assert rules.enabled_change(source, {"enabled": "1", "name": source.name}, rules.build_policy(**EXTRAS)) is True


@pytest.mark.parametrize("value", [None, "", "on", "true", "2", "yes"])
def test_enabled_change_needs_one_or_zero(value):
    target = _target("ok.example.internal")
    with pytest.raises(rules.TargetError, match=r"^배포 포함 여부: 1\(포함\) 또는 0\(제외\)이어야 한다$"):
        rules.enabled_change(target, {"enabled": value, "name": target.name})


def test_enabled_change_refuses_stale_page():
    """화면을 연 뒤 대상이 지워지고 다른 대상이 같은 id 를 받았으면(SQLite) 엉뚱한 대상을 빼지 않는다."""
    target = _target("new.example.internal")
    with pytest.raises(rules.TargetError) as info:
        rules.enabled_change(target, {"enabled": "0", "name": "old.example.internal"})
    assert str(info.value) == ("대상이 바뀌었다 (화면: old.example.internal, 지금: new.example.internal). "
                               "목록을 새로 고친 뒤 다시 할 것")
    with pytest.raises(rules.TargetError, match=r"^대상이 바뀌었다 \(화면: -, 지금: new.example.internal\)"):
        rules.enabled_change(target, {"enabled": "0"})


def test_stored_target_identity_is_checked():
    """DB 를 직접 고친 이름·주소·포트·단계와 IIS 사이트도 지금 규칙으로 본다. 이름·주소·IIS 사이트는 인벤토리에 들어가
    허브 서버의 Ansible 이 템플릿으로 실행한다."""
    template = "{{ lookup('pipe', 'id') }}"
    ok = _target("ok.example.internal")
    assert rules.target_violations(ok) == []
    cases = [
        (dict(host=template), ["주소: 호스트 이름 또는 IP 형식이어야 한다"]),
        (dict(name="{{ 7*7 }}"), ["이름: 호스트 이름 형식이어야 한다 (영문, 숫자, 점, 하이픈)"]),
        (dict(name="../x"), ["이름: 호스트 이름 형식이어야 한다 (영문, 숫자, 점, 하이픈)"]),
        (dict(port=70000), ["포트: 1~65535 범위여야 한다"]),
        (dict(port="443"), ["포트: 1~65535 범위여야 한다"]),
        (dict(port=True), ["포트: 1~65535 범위여야 한다"]),
        (dict(stage=100), ["단계: 0~99 범위여야 한다"]),
        (dict(stage=None), ["단계: 0~99 범위여야 한다"]),
    ]
    for change, expected in cases:
        target = SimpleNamespace(**{**vars(ok), **change})
        assert rules.target_violations(target) == expected, change
    iis = _stored("win.example.internal", "iis", {"iis_site": template})
    assert rules.target_violations(iis) == ["IIS 사이트: 사용할 수 없는 문자가 있다"]
    assert rules.violations("iis", {"iis_site": "Site\nB"}) == ["IIS 사이트: 사용할 수 없는 문자가 있다"]
    assert rules.violations("iis", {"iis_site": 5}) == ["IIS 사이트: 형식이 잘못됐다"]
    assert rules.violations("iis", ["x"]) == ["대상 설정: 형식이 잘못됐다"]
    assert rules.violations("iis", {"iis_site": "Default Web Site"}) == []
    with pytest.raises(rules.TargetError, match=r"배포 포함으로 바꿀 수 없다 \(주소\)"):
        rules.enabled_change(SimpleNamespace(**{**vars(ok), "host": template}), {"enabled": "1", "name": ok.name})


def test_stored_params_survives_broken_rows():
    def row(raw):
        return Target(name="a.example.internal", host="a.example.internal", port=443, stage=1, type="nginx",
                      params_json=raw)
    assert rules.stored_params(row('{"cert_path": "/etc/nginx/ssl/a.pem"}')) == {"cert_path": "/etc/nginx/ssl/a.pem"}
    for raw in ("{bad", "[1]", '"x"', "null", "5"):
        assert rules.stored_params(row(raw)) is None, raw
        assert rules.target_violations(row(raw)) == ["대상 설정: 형식이 잘못됐다"], raw
    assert rules.stored_params(row("")) == {}


def test_enabled_change_with_broken_params_json():
    broken = Target(name="broken.example.internal", host="broken.example.internal", port=443, stage=1, type="nginx",
                    params_json="{x")
    assert rules.enabled_change(broken, {"enabled": "0", "name": broken.name}) is False
    with pytest.raises(rules.TargetError, match=r"배포 포함으로 바꿀 수 없다 \(대상 설정\)"):
        rules.enabled_change(broken, {"enabled": "1", "name": broken.name})


def _has_post_route(app, path: str) -> bool:
    return any(getattr(r, "path", None) == path and "POST" in getattr(r, "methods", ()) for r in app.routes)


def test_web_enabled_toggle_unblocks_deployments(make_session, pki):
    """POST /targets/{id}/enabled (main.py 연결이 필요하다. 없으면 건너뛴다)."""
    operator = make_session("operator")
    if not _has_post_route(operator.client.app, "/targets/{target_id}/enabled"):
        pytest.skip("main.py 에 배포 포함·제외 라우트(POST /targets/{target_id}/enabled)가 아직 없다")
    upload(operator, pki)
    add_target(operator, "ok.example.internal", stage=0)
    name = "legacy.example.internal"
    tid = _store(name, cert_test_cmd="sh -c id")
    with db.session_scope() as sess:
        before = sess.get(Target, tid).params_json
    assert operator.post("/certs/1/deploy", token_from="/certs/1").headers["location"] == "/certs/1"
    page = operator.client.get("/targets").text
    assert f'action="/targets/{tid}/enabled"' in page
    # 보기 전용과 CSRF 없는 요청은 거부한다
    assert make_session("viewer").post(f"/targets/{tid}/enabled", {"enabled": "0", "name": name}).status_code == 403
    assert operator.client.post(f"/targets/{tid}/enabled", data={"enabled": "0", "name": name},
                                follow_redirects=False).status_code == 403
    # 화면을 연 뒤 이름이 바뀌었으면 거부
    resp = operator.post(f"/targets/{tid}/enabled", {"enabled": "0", "name": "other.example.internal"})
    assert resp.headers["location"] == "/targets"
    assert _flashes(operator.client.get("/targets").text)[0][0] == "error"
    # 배포 제외로: 다른 칸은 다시 검사하지 않고 그대로 둔다
    assert operator.post(f"/targets/{tid}/enabled", {"enabled": "0", "name": name}).headers["location"] == "/targets"
    with db.session_scope() as sess:
        target = sess.get(Target, tid)
        assert (target.enabled, target.params_json) == (False, before)
        audit = [(a.username, a.action, a.detail) for a in sess.scalars(
            select(AuditLog).where(AuditLog.action.like("target.%able")).order_by(AuditLog.id))]
    assert audit == [("operator", "target.disable", name)]
    operator.client.get("/targets")  # 안내 문구를 비운다
    # 다시 배포 포함은 규칙에 맞을 때만
    operator.post(f"/targets/{tid}/enabled", {"enabled": "1", "name": name})
    ((kind, text),) = _flashes(operator.client.get("/targets").text)
    assert kind == "error" and text.startswith(f"{name}: 허용 규칙에 맞지 않아 배포 포함으로 바꿀 수 없다 (설정 검사 명령).")
    with db.session_scope() as sess:
        assert sess.get(Target, tid).enabled is False
    # 이제 나머지 대상에 배포된다
    assert operator.post("/certs/1/deploy", token_from="/certs/1").headers["location"] == "/deployments/1"
    status, _, results = wait_finished(1)
    assert status == "success" and results == [("ok.example.internal", "success")]


# ---------- CSV ----------

def test_csv_applies_same_rules():
    ok = "a.x,apache,/etc/httpd/ssl/a.pem,/etc/httpd/ssl/a.key,,httpd   -t\n"
    params = rules.parse_csv(CSV_HEAD + ok)[0]["params"]
    assert (params["cert_test_cmd"], params["cert_service"]) == ("httpd -t", "httpd")
    for bad, label in (
        ("b.x,nginx,/etc/nginx/ssl/b.pem,/etc/nginx/ssl/b.key,,sh -c id\n", "설정 검사 명령"),
        ("b.x,nginx,/etc/nginx/ssl/b.pem,/etc/nginx/ssl/b.key,reboot.target,\n", "서비스 이름"),
        ("b.x,nginx,/etc/shadow,/etc/nginx/ssl/b.key,,\n", "인증서 경로"),
    ):
        with pytest.raises(rules.TargetError, match=f"^3번째 줄: {label}: "):
            rules.parse_csv(CSV_HEAD + ok + bad)
    source = "c.x,apache," + ",".join(SOURCE_BUILD[k] for k in ("cert_path", "key_path", "cert_service",
                                                                 "cert_test_cmd")) + "\n"
    with pytest.raises(rules.TargetError, match="^2번째 줄: "):
        rules.parse_csv(CSV_HEAD + source)
    assert rules.parse_csv(CSV_HEAD + source, rules.build_policy(**EXTRAS))[0]["params"] == SOURCE_BUILD


def test_csv_import_applies_same_rules(make_session):
    operator = make_session("operator")
    bad = CSV_HEAD + "a.example.internal,nginx,/etc/nginx/ssl/a.pem,/etc/nginx/ssl/a.key,,sh -c id\n"
    assert operator.post("/targets/import", files={"csv": ("t.csv", bad.encode())}).headers["location"] == "/targets"
    ((kind, text),) = _flashes(operator.client.get("/targets").text)
    assert kind == "error" and "가져오기 실패" in text and "2번째 줄: 설정 검사 명령: 허용 목록에 없는 명령이다" in text
    with db.session_scope() as sess:
        assert sess.scalar(select(Target)) is None
    good = CSV_HEAD + "b.example.internal,apache,/etc/httpd/ssl/b.pem,/etc/httpd/ssl/b.key,,httpd   -t\n"
    operator.post("/targets/import", files={"csv": ("t.csv", good.encode())})
    with db.session_scope() as sess:
        assert sess.scalar(select(Target)).params["cert_test_cmd"] == "httpd -t"


# ---------- 화면 ----------

def test_no_free_text_for_any_role(make_session):
    for role in ("admin", "operator"):
        session = make_session(role)
        resp = session.post("/targets/new", {"name": f"{role}.example.internal", **NGINX, "cert_test_cmd": "sh -c id"})
        assert resp.headers["location"] == "/targets/new"
        ((kind, text),) = _flashes(session.client.get("/targets/new").text)
        assert kind == "error" and text.startswith("설정 검사 명령: 허용 목록에 없는 명령이다 (sh -c id).")
    with db.session_scope() as sess:
        assert sess.scalar(select(Target)) is None


def test_legacy_target_cannot_be_saved(make_session):
    """허용되지 않는 값이 저장된 대상은 모든 칸이 맞을 때까지 저장되지 않는다 (다른 칸만 바꿔도)."""
    admin = make_session()
    name = "legacy.example.internal"
    tid = _store(name, cert_test_cmd="sh -c id")
    with db.session_scope() as sess:
        before = sess.get(Target, tid).params_json
    form = {"name": name, "type": "nginx", "stage": "1", "enabled": "on", "cert_service": "nginx",
            "cert_path": f"/etc/nginx/ssl/{name}.pem", "key_path": f"/etc/nginx/ssl/{name}.key",
            "cert_test_cmd": "sh -c id", "orig_name": name}
    for sent in (form, {**form, "stage": "5"}):
        assert admin.post(f"/targets/{tid}/edit", sent).headers["location"] == f"/targets/{tid}/edit"
        ((kind, text),) = _flashes(admin.client.get("/targets").text)
        assert kind == "error" and text.startswith("설정 검사 명령: 허용 목록에 없는 명령이다")
    with db.session_scope() as sess:
        target = sess.get(Target, tid)
        assert (target.params_json, target.stage) == (before, 1)
    # 고르면 저장된다
    assert admin.post(f"/targets/{tid}/edit", {**form, "cert_test_cmd": ""}).headers["location"] == "/targets"


def test_web_form_offers_allowed_commands(make_session):
    html = make_session("operator").client.get("/targets/new").text
    select_html = re.search(r'<select id="cert_test_cmd" name="cert_test_cmd">(.*?)</select>', html, re.S).group(1)
    options = re.findall(r'<option value="([^"]*)"', select_html)
    assert options[0] == "" and "nginx -t" in options and "apachectl configtest" in options
    assert sorted(options[1:]) == sorted([*rules.DEFAULT_TEST_CMDS["nginx"], *rules.DEFAULT_TEST_CMDS["apache"]])
    assert "selected" not in select_html  # 새 대상은 '유형 기본값'
    assert 'list="service-names"' in html and '<option value="apache2">' in html
    assert "/etc/pki/tls/private/" in html and "CERTHUB_EXTRA_CERT_DIRS" in html


def test_web_edit_form_preselects_current_command(make_session):
    admin = make_session()
    add_target(admin, "web.example.internal", type="apache", cert_path=APACHE["cert_path"],
               key_path=APACHE["key_path"], cert_test_cmd="httpd -t")
    add_target(admin, "default.example.internal")
    page = admin.client.get("/targets/1/edit").text
    assert '<option value="httpd -t" selected>httpd -t</option>' in page and "저장할 수 없다" not in page
    page = admin.client.get("/targets/2/edit").text
    select_html = re.search(r'<select id="cert_test_cmd".*?</select>', page, re.S).group(0)
    assert "selected" not in select_html


def test_web_legacy_value_shown_not_saved(make_session):
    admin = make_session()
    name = "legacy.example.internal"
    legacy = 'sh -c "id" <x>'
    tid = _store(name, cert_test_cmd=legacy)
    page = admin.client.get(f"/targets/{tid}/edit").text
    group = re.search(r'<optgroup label="지금 값 — 허용 목록에 없어 저장할 수 없다">\s*(<option[^>]*>[^<]*</option>)',
                      page).group(1)
    assert group == '<option value="sh -c &#34;id&#34; &lt;x&gt;" selected>sh -c &#34;id&#34; &lt;x&gt;</option>'
    assert "disabled" not in group  # 안 보내지면 저장할 때 조용히 기본값으로 바뀐다
    form = {"name": name, "type": "nginx", "stage": "1", "enabled": "on", "cert_service": "nginx",
            "cert_path": f"/etc/nginx/ssl/{name}.pem", "key_path": f"/etc/nginx/ssl/{name}.key",
            "cert_test_cmd": legacy, "orig_name": name}
    assert admin.post(f"/targets/{tid}/edit", form).headers["location"] == f"/targets/{tid}/edit"
    assert _flashes(admin.client.get("/targets").text)[0][0] == "error"
    with db.session_scope() as sess:
        assert sess.get(Target, tid).params["cert_test_cmd"] == legacy
    for role in ("admin", "viewer"):
        listing = make_session(role).client.get("/targets").text
        assert "규칙 위반 — 배포할 수 없다" in listing
        assert "설정 검사 명령: 허용 목록에 없는 명령이다 (sh -c &#34;id&#34; &lt;x&gt;)" in listing


def test_web_targets_page_lists_rules(make_session):
    admin = make_session()
    add_target(admin, "ok.example.internal")
    page = admin.client.get("/targets").text
    assert "검사: nginx -t · 서비스: nginx" in page and "규칙 위반" not in page
    assert "cert_test_cmd 는 비우거나" in page and "apachectl configtest · apachectl -t" in page
    assert "/etc/ssl/private/" in page


def test_web_bad_extra_entry_stops_startup(settings, capsys):
    for field, entry, var in (("extra_test_cmds", "apache:sh -c 'id'", "CERTHUB_EXTRA_TEST_CMDS"),
                              ("extra_services", "apache:reboot.target", "CERTHUB_EXTRA_SERVICES"),
                              ("extra_cert_dirs", "relative/dir", "CERTHUB_EXTRA_CERT_DIRS")):
        with pytest.raises(SystemExit) as info:
            create_app(dataclasses.replace(settings, **{field: entry}))
        assert info.value.code == 3
        err = capsys.readouterr().err
        assert f"[중지] 허브를 시작하지 않는다: {var}: " in err and "docker compose up -d" in err
    assert not settings.master_key_file.exists()  # 키 확인 전에 멈춘다


def test_web_slash_switch_warns_at_startup(settings, caplog):
    """폴더 제한을 끈 설정('/')이면 시작할 때마다 경고와 감사 기록을 남긴다 (main.py 연결이 필요하다)."""
    if "dir_limit_warning" not in inspect.getsource(hub_main.create_app):
        pytest.skip("main.create_app 이 아직 targets.dir_limit_warning 을 부르지 않는다")
    warning = rules.dir_limit_warning(rules.build_policy(extra_cert_dirs="/"))
    with caplog.at_level(logging.WARNING, logger="certhub"):
        create_app(dataclasses.replace(settings, extra_cert_dirs="/"))
    assert any(r.name == "certhub.targets" and r.getMessage() == warning for r in caplog.records)
    with db.session_scope() as sess:
        rows = [(a.username, a.action, a.detail) for a in sess.scalars(
            select(AuditLog).where(AuditLog.action == "targets.dir-limit-off"))]
    assert rows == [("system", "targets.dir-limit-off", warning)]


def test_web_no_slash_warning_by_default(settings, caplog):
    with caplog.at_level(logging.WARNING, logger="certhub"):
        create_app(settings)
    assert not [r for r in caplog.records if r.name == "certhub.targets"]
    with db.session_scope() as sess:
        assert sess.scalar(select(AuditLog).where(AuditLog.action == "targets.dir-limit-off")) is None


class TestEnvExtras:
    """허브 서버 관리자가 .env 로 항목을 더한 허브 (소스 설치 Apache)."""

    @pytest.fixture()
    def settings(self, settings):
        return dataclasses.replace(settings, **EXTRAS)

    def test_deploy_follows_env_extras(self, make_session, pki, settings):
        admin = make_session()
        upload(admin, pki)
        _store("src.example.internal", kind="apache", stage=0, **SOURCE_BUILD)
        master_key = admin.client.app.state.master_key
        plain = dataclasses.replace(settings, extra_test_cmds="", extra_services="", extra_cert_dirs="")
        expected = "src.example.internal (인증서 경로; 개인키 경로; 서비스 이름; 설정 검사 명령)"
        with pytest.raises(deployer.DeployError, match=re.escape(expected)):
            deployer.start_deployment(plain, master_key, 1, "admin")
        assert deployment_count() == 0
        assert admin.post("/certs/1/deploy", token_from="/certs/1").headers["location"] == "/deployments/1"
        assert wait_finished(1)[:2] == ("success", None)

    def test_web_form_and_csv_accept_env_extras(self, make_session):
        operator = make_session("operator")
        page = operator.client.get("/targets/new").text
        assert f'<option value="{EXTRA_CMD}">' in page and '<option value="httpd24-httpd">' in page
        assert "/usr/local/apache2/conf/" in page
        form = {"name": "src.example.internal", "type": "apache", "stage": "1", "enabled": "on", **SOURCE_BUILD}
        assert operator.post("/targets/new", form).headers["location"] == "/targets"
        row = ",".join(SOURCE_BUILD[k] for k in ("cert_path", "key_path", "cert_service", "cert_test_cmd"))
        csv = CSV_HEAD + f"csv.example.internal,apache,{row}\n"
        assert operator.post("/targets/import", files={"csv": ("t.csv", csv.encode())}).headers["location"] == "/targets"
        listing = operator.client.get("/targets").text
        assert ("info", "가져오기 완료: 추가 1대, 수정 0대") in _flashes(listing)
        assert "규칙 위반" not in listing
        with db.session_scope() as sess:
            assert {t.name: t.params for t in sess.scalars(select(Target))} == {
                "src.example.internal": SOURCE_BUILD, "csv.example.internal": SOURCE_BUILD}


# ---------- 배포 전 확인과 대상별 막음 ----------

def test_deploy_refused_for_enabled_violating_target(make_session, pki):
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "ok.example.internal", stage=0)
    add_target(admin, "legacy.example.internal", stage=1)
    _set_params("legacy.example.internal", cert_test_cmd="sh -c id")
    resp = admin.post("/certs/1/deploy", token_from="/certs/1")
    assert resp.headers["location"] == "/certs/1"
    ((kind, text),) = _flashes(admin.client.get("/certs/1").text)
    assert kind == "error"
    assert text.startswith(
        "허용 규칙에 맞지 않는 대상이 있어 배포를 시작하지 않았다: legacy.example.internal (설정 검사 명령). "
        "대상 서버 화면에서 고치")
    assert text.endswith("허브 서버 관리자가 .env 를 고친 뒤 docker compose up -d")
    assert deployment_count() == 0
    # 배포 제외인 대상은 막지 않는다
    with db.session_scope() as sess:
        sess.scalar(select(Target).where(Target.name == "legacy.example.internal")).enabled = False
    assert admin.post("/certs/1/deploy", token_from="/certs/1").headers["location"] == "/deployments/1"
    status, _, results = wait_finished(1)
    assert status == "success" and results == [("ok.example.internal", "success")]


def test_refusal_lists_ten_targets_and_stays_short(make_session, pki, settings):
    """안내 문구는 세션 쿠키에 담긴다: 이름은 10대까지, 까닭은 항목 이름만."""
    admin = make_session()
    upload(admin, pki)
    legacy = {"cert_path": "/etc/shadow", "key_path": "/etc/shadow", "cert_service": "reboot.target",
              "cert_test_cmd": "sh -c 'cat /etc/nginx/ssl/a.key'"}
    long_name = "a" * 63 + "." + "b" * 63 + ".example.internal"  # 맨 앞(단계 0)에 온다
    _store(long_name, stage=0, **legacy)
    for i in range(12):
        _store(f"t{i:02d}.example.internal", **legacy)
    with pytest.raises(deployer.DeployError) as info:
        deployer.start_deployment(settings, admin.client.app.state.master_key, 1, "admin")
    message = str(info.value)
    assert f"시작하지 않았다: {long_name[:60]}… (인증서 경로;" in message and long_name[:61] not in message
    assert "t08.example.internal (인증서 경로; 개인키 경로; 서비스 이름; 설정 검사 명령) 외 3대." in message
    assert "t09.example.internal" not in message and len(message) < 1500
    assert deployment_count() == 0


def test_retry_refused_when_failed_target_violates(failed_run, settings):
    _set_params("web1.example.internal", cert_service="reboot.target")
    resp = failed_run.post("/deployments/1/retry", token_from="/deployments/1")
    assert resp.headers["location"] == "/deployments/1"
    ((kind, text),) = _flashes(failed_run.client.get("/deployments/1").text)
    assert kind == "error" and text.startswith(
        "다시 배포 거부: 허용 규칙에 맞지 않는 대상이 있어 배포를 시작하지 않았다: web1.example.internal (서비스 이름).")
    assert deployment_count() == 1
    # 배포 제외로 바꾸면 그 대상은 규칙으로 빠지고, 나머지만 다시 배포한다
    with db.session_scope() as sess:
        sess.scalar(select(Target).where(Target.name == "web1.example.internal")).enabled = False
    set_fail("web3.example.internal", False)
    deployer.start_retry(settings, failed_run.client.app.state.master_key, 1, "admin")
    status, _, results = wait_finished(2)
    assert status == "success" and results == [("web3.example.internal", "success")]


def test_deploy_one_guard(make_session, pki, gate):
    """배포를 시작한 뒤 DB 에서 바뀐 대상은 접속하지 않고 실패로 남기고, 이후 묶음을 멈춘다."""
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "canary.example.internal", stage=0)
    add_target(admin, "web1.example.internal", stage=1)
    add_target(admin, "web2.example.internal", stage=2)
    held = gate("canary.example.internal")
    admin.post("/certs/1/deploy", token_from="/certs/1")
    held.wait()
    _set_params("web1.example.internal", cert_test_cmd="sh -c 'cat /etc/nginx/ssl/a.key >&2; false'")
    held.release.set()
    status, message, results = wait_finished(1)
    assert status == "failed" and message.startswith("1단계에서 실패해 중단했다")
    assert results == [("canary.example.internal", "success"), ("web1.example.internal", "failed"),
                       ("web2.example.internal", "skipped")]
    assert [name for name, _ in held.calls] == ["canary.example.internal"]
    with db.session_scope() as sess:
        res = sess.get(Deployment, 1).results[1]
        assert res.started_at is not None and res.finished_at is not None
        assert res.log.splitlines() == [
            "[허브] 대상 설정이 허용 규칙에 맞지 않아 대상에 접속하지 않았다:",
            "- 설정 검사 명령: 허용 목록에 없는 명령이다 (sh -c 'cat /etc/nginx/ssl/a.key >&2; false'). "
            "목록에서 고를 것. 다른 명령은 허브 서버 관리자가 CERTHUB_EXTRA_TEST_CMDS 로 더한다",
            "대상 서버 화면에서 고친 뒤 다시 배포할 것.",
        ]


@pytest.mark.parametrize("params, reason", [
    ({"cert_path": "/etc/shadow"}, "- 인증서 경로: 시스템 파일·폴더라 쓸 수 없다 (/etc/shadow)"),
    ({"cert_path": "/etc/nginx/conf.d/z.pem"}, "- 인증서 경로: 웹서버가 설정으로 읽어 들이는 폴더"),
    ({"cert_path": "/etc/ssl/certs/x.pem"}, "- 인증서 경로: 허용된 폴더 밖이다 (/etc/ssl/certs/x.pem)"),
    ({"key_path": "/etc/nginx/ssl/a.conf"}, "- 개인키 경로: 파일 이름 끝이 .key, .pem 가운데 하나여야 한다"),
    ({"cert_service": "poweroff.target"}, "- 서비스 이름: 허용 목록에 없는 서비스다 (poweroff.target)"),
    ({"cert_service": "reboot.target"}, "- 서비스 이름: 허용 목록에 없는 서비스다 (reboot.target)"),
])
def test_guard_never_connects_in_ansible_mode(settings, monkeypatch, params, reason):
    """화면을 거치지 않고 DB 에 남은 값(옛 버전, DB 직접 수정)은 대상에 접속하기 전에 막는다."""
    db.init(settings.db_url)
    with db.session_scope() as sess:
        version = CertVersion(cn="*.example.internal", not_before=utcnow(), not_after=utcnow(), fp_sha256="AA",
                              thumb_sha1="0" * 40, fullchain_pem="x", key_enc=b"x", uploaded_by="t")
        sess.add(version)
        sess.flush()
        dep = Deployment(version_id=version.id, started_by="t", status="running")
        sess.add(dep)
        sess.flush()
    tid = _store("a.example.internal", **params)
    with db.session_scope() as sess:
        res = DeploymentResult(deployment_id=dep.id, target_id=tid, target_name="a.example.internal", stage=1)
        sess.add(res)
        sess.flush()
        rid = res.id
    calls = []
    monkeypatch.setattr(deployer, "fetch_served", lambda *args: calls.append("fetch") or (None, None))
    monkeypatch.setattr(deployer, "_run_ansible", lambda *args: calls.append("playbook") or (True, ""))
    ansible = dataclasses.replace(settings, executor="ansible")
    assert deployer._deploy_one(ansible, b"", rid, tid, "AA", Path("x"), Path("x"), Path("x")) == "failed"
    assert calls == []
    with db.session_scope() as sess:
        res = sess.get(DeploymentResult, rid)
        assert res.status == "failed" and reason in res.log


@pytest.mark.parametrize("change, reason", [
    ({"host": "{{ lookup('pipe', 'id') }}"}, "- 주소: 호스트 이름 또는 IP 형식이어야 한다"),
    ({"name": "{{ 7*7 }}"}, "- 이름: 호스트 이름 형식이어야 한다"),
    ({"port": 0}, "- 포트: 1~65535 범위여야 한다"),
    ({"params_json": "{bad"}, "- 대상 설정: 형식이 잘못됐다"),
    ({"type": "iis", "params_json": json.dumps({"iis_site": "{{ lookup('pipe', 'id') }}"})},
     "- IIS 사이트: 사용할 수 없는 문자가 있다"),
])
def test_guard_checks_identity_and_broken_rows(settings, monkeypatch, change, reason):
    """배포를 시작한 뒤 DB 에서 바뀐 이름·주소·포트·IIS 사이트와 깨진 params_json 도 접속하기 전에(인벤토리를 쓰기 전에)
    막는다. 전에는 IIS 를 보지 않았고, 깨진 행은 배포 스레드의 처리하지 못한 오류가 됐다."""
    db.init(settings.db_url)
    with db.session_scope() as sess:
        version = CertVersion(cn="*.example.internal", not_before=utcnow(), not_after=utcnow(), fp_sha256="AA",
                              thumb_sha1="0" * 40, fullchain_pem="x", key_enc=b"x", uploaded_by="t")
        sess.add(version)
        sess.flush()
        dep = Deployment(version_id=version.id, started_by="t", status="running")
        sess.add(dep)
        sess.flush()
    tid = _store("a.example.internal")
    with db.session_scope() as sess:
        target = sess.get(Target, tid)
        for key, value in change.items():
            setattr(target, key, value)
        res = DeploymentResult(deployment_id=dep.id, target_id=tid, target_name=target.name, stage=1)
        sess.add(res)
        sess.flush()
        rid = res.id
    calls = []
    monkeypatch.setattr(deployer, "fetch_served", lambda *args: calls.append("fetch") or (None, None))
    monkeypatch.setattr(deployer, "_run_ansible", lambda *args: calls.append("playbook") or (True, ""))
    ansible = dataclasses.replace(settings, executor="ansible")
    assert deployer._deploy_one(ansible, b"", rid, tid, "AA", Path("x"), Path("x"), Path("x")) == "failed"
    assert calls == []
    with db.session_scope() as sess:
        res = sess.get(DeploymentResult, rid)
        assert res.status == "failed" and reason in res.log


def test_inventory_uses_canonical_cmd(settings):
    snap = {"name": "w1.x", "host": "10.0.0.1", "port": 443, "type": "nginx",
            "params": {"cert_path": "/etc/nginx/ssl/a.pem", "key_path": "/etc/nginx/ssl/a.key",
                       "cert_service": "nginx", "cert_test_cmd": " nginx \t  -t "}}
    host = deployer.build_inventory(settings, snap, None)["all"]["children"]["nginx"]["hosts"]["w1.x"]
    assert host["cert_test_cmd"] == "nginx -t"
    assert "cert_test_cmd: !unsafe 'nginx -t'\n" in deployer.inventory_yaml(settings, snap, None)


# ---------- 배포 기록 ----------

def _fake_playbook(monkeypatch, output: str) -> None:
    monkeypatch.setattr(deployer, "_run_ansible", lambda *args: (False, output))
    monkeypatch.setattr(deployer, "fetch_served", lambda host, port, sni, timeout: (None, None))


def test_private_key_never_stored_or_shown(make_session, pki, settings, monkeypatch):
    """명령 출력에 개인키와 접속 암호가 찍혀도 배포 기록(모든 사용자가 봄)에는 남지 않는다."""
    secret = 'Sudo"Pw\\Test-Only'  # 시험용 값. 따옴표·역슬래시는 Ansible JSON 출력에서 이스케이프된다
    admin = make_session()
    upload(admin, pki)
    admin.post("/credentials/new", {"name": "c", "kind": "ssh", "username": "deploy", "secret": secret},
               token_from="/credentials")
    add_target(admin, "a.example.internal", stage=0, credential="c")
    key = key_pem(pki.leaf_key).decode("ascii")
    result = {"changed": False, "cmd": ["nginx", "-t"], "rc": 1, "stderr": "", "stdout": key.rstrip("\n"),
              "stdout_lines": key.splitlines(), "msg": "non-zero return code"}
    _fake_playbook(monkeypatch, "\n".join([
        "PLAY [Linux 웹서버 배포 (Nginx, Apache)] ***",
        f"fatal: [a.example.internal]: FAILED! => {json.dumps(result)}",
        key.rstrip("\n"),
        f"ansible_become_password: {secret}",
        f'{{"msg": "become {json.dumps(secret)[1:-1]}"}}',
        "PLAY RECAP ***",
    ]))
    deployer.start_deployment(dataclasses.replace(settings, executor="ansible"),
                              admin.client.app.state.master_key, 1, "admin")
    assert wait_finished(1)[0] == "failed"
    with db.session_scope() as sess:
        stored = sess.get(Deployment, 1).results[0].log
    assert stored.count(logsafe.KEY_MARK) == 3
    assert [line for line in _key_body(key) if line in stored] == []
    assert secret not in stored and json.dumps(secret)[1:-1] not in stored
    assert "ansible_become_password: ********" in stored and '{"msg": "become ********"}' in stored
    assert stored.startswith("PLAY [Linux 웹서버 배포") and stored.endswith("PLAY RECAP ***")
    assert make_session("viewer").client.get("/deployments/1/log/1").text == stored


def test_long_output_clipped_in_stored_log(make_session, pki, settings, monkeypatch):
    admin = make_session()
    upload(admin, pki)
    add_target(admin, "a.example.internal", stage=0)
    lines = ["PLAY [사전 검사 (제어 노드)] ***", "fatal: [a.example.internal]: FAILED! => " + "x" * 50_000]
    lines += [f"{i:05d} " + "y" * 94 for i in range(2_600)]
    lines += ["PLAY RECAP ***", "a.example.internal : ok=3 changed=0 failed=1"]
    output = "\n".join(lines)
    assert len(output) > 300_000
    _fake_playbook(monkeypatch, output)
    deployer.start_deployment(dataclasses.replace(settings, executor="ansible"),
                              admin.client.app.state.master_key, 1, "admin")
    assert wait_finished(1)[0] == "failed"
    with db.session_scope() as sess:
        stored = sess.get(Deployment, 1).results[0].log
    cut = len(lines[1]) - logsafe.LINE_HEAD - logsafe.LINE_TAIL
    assert f" …[허브: 이 줄의 가운데 {cut:,}자를 줄였다]… " in stored
    assert "\n…[허브: 기록이 길어 가운데 " in stored
    assert len(stored) <= logsafe.LOG_LIMIT + 100
    assert stored.startswith(lines[0] + "\nfatal: [a.example.internal]: FAILED! => xxx")
    assert stored.endswith("PLAY RECAP ***\na.example.internal : ok=3 changed=0 failed=1")


def test_web_log_route_redacts_legacy_rows(make_session, pki):
    """옛 버전이 저장한 기록(개인키가 든 것)도 가려 보인다. DB 값은 증거로 그대로 둔다."""
    admin = make_session()
    upload(admin, pki)
    key = key_pem(pki.leaf_key).decode("ascii")
    legacy = key[30:] + "TASK [reload] ***\n" + key  # 앞이 잘린 키(옛 버전은 뒷부분만 남겼다)와 온전한 키
    with db.session_scope() as sess:
        dep = Deployment(version_id=1, started_by="old", status="failed")
        sess.add(dep)
        sess.flush()
        res = DeploymentResult(deployment_id=dep.id, target_id=None, target_name="old.example.internal",
                               stage=1, status="failed", log=legacy)
        sess.add(res)
        sess.flush()
        dep_id, rid = dep.id, res.id
    resp = make_session("viewer").client.get(f"/deployments/{dep_id}/log/{rid}")
    assert resp.status_code == 200 and resp.headers["x-content-type-options"] == "nosniff"
    assert resp.text == f"{logsafe.KEY_MARK}\nTASK [reload] ***\n{logsafe.KEY_MARK}\n"
    with db.session_scope() as sess:
        assert sess.get(DeploymentResult, rid).log == legacy


# ---------- 플레이북 ----------

_ROLE = Path(__file__).resolve().parents[2] / "poc" / "roles" / "cert_pem" / "tasks" / "main.yml"


@pytest.mark.skipif(not _ROLE.exists(), reason="poc 플레이북이 없다")
def test_playbook_shape():
    """설정 검사는 셸 없이 argv 로. 실패하면 있던 파일은 원래 권한 그대로 .prev 에서 되돌리고, 없던 파일은 지운다.

    실제 실행(되돌림, 지움, 권한)은 Ansible 로 확인한다 (README 검증 범위).
    """
    tasks = yaml.safe_load(_ROLE.read_text(encoding="utf-8"))
    names = [task["name"] for task in tasks]
    block_at = next(i for i, task in enumerate(tasks) if "block" in task)
    block = tasks[block_at]
    by_name = {task["name"]: task for task in block["block"] + block["rescue"]}
    # 쓰기 전에 두 경로를 확인한다 (블록보다 앞에서)
    stats = {task["register"]: task["ansible.builtin.stat"]["path"] for task in tasks[:block_at] if "register" in task}
    assert stats == {"old_cert": "{{ cert_path }}", "old_key": "{{ key_path }}"}
    for name in ("웹서버 설정 검사", "복구 후 설정 검사"):
        assert by_name[name]["ansible.builtin.command"] == {"argv": "{{ cert_test_cmd.split() }}"}
    # 백업과 복구: 있던 파일만, 원래 권한 그대로
    for name, src, dest, flag in (
        ("기존 인증서 백업", "{{ cert_path }}", "{{ cert_path }}.prev", "old_cert"),
        ("기존 개인키 백업", "{{ key_path }}", "{{ key_path }}.prev", "old_key"),
        ("이전 인증서 복구", "{{ cert_path }}.prev", "{{ cert_path }}", "old_cert"),
        ("이전 개인키 복구", "{{ key_path }}.prev", "{{ key_path }}", "old_key"),
    ):
        copy = by_name[name]["ansible.builtin.copy"]
        assert (copy["src"], copy["dest"], copy["remote_src"], copy["mode"]) == (src, dest, True, "preserve"), name
        assert by_name[name]["when"] == f"{flag}.stat.exists", name
    assert by_name["이전 개인키 복구"]["no_log"] is True
    # 없던 파일은 지운다 (.prev 는 남긴다)
    for name, path, flag in (("새로 만든 인증서 파일 삭제", "{{ cert_path }}", "old_cert"),
                             ("새로 만든 개인키 파일 삭제", "{{ key_path }}", "old_key")):
        assert by_name[name]["ansible.builtin.file"] == {"path": path, "state": "absent"}, name
        assert by_name[name]["when"] == f"not {flag}.stat.exists", name
    rescue = [task["name"] for task in block["rescue"]]
    assert rescue == ["이전 인증서 복구", "이전 개인키 복구", "새로 만든 인증서 파일 삭제", "새로 만든 개인키 파일 삭제",
                      "복구 후 설정 검사", "복구 후 reload", "배포 실패 처리"]
    for task in tasks + block["block"] + block["rescue"]:
        assert "ansible.builtin.shell" not in task
        assert not isinstance(task.get("ansible.builtin.command"), str)  # 자유 형식 없음
        file_task = task.get("ansible.builtin.file") or {}
        assert ".prev" not in str(file_task.get("path", ""))  # 백업은 지우지 않는다
    assert names.index("교체와 검증") == block_at
