"""대상 서버 입력값 검증과 허용 규칙 (화면 입력, CSV 가져오기, 배포 전 확인 공용).

리눅스 대상(nginx, apache)에서 허브는 root 로 설정 검사 명령을 실행하고, 서비스를 다시 읽히고,
인증서·개인키 경로에 파일을 쓴다. 그래서 화면 사용자(운영자·관리자)가 정할 수 있는 값을 셋으로 줄인다.
- 설정 검사 명령: 유형별 허용 목록의 명령 하나. 글자 그대로 같아야 한다 (인자만으로도 파일을 읽거나
  코드를 실행할 수 있다. 예: nginx -t -c /etc/shadow, nginx -t -g 'load_module ...').
- 서비스: 유형별 허용 목록의 이름 하나 (이름@인스턴스, 이름.service 도 된다).
- 인증서·개인키 경로: 허용된 폴더 안. 시스템 파일·폴더(_NEVER_*)는 어떤 설정으로도 안 된다.
  인증서는 .pem·.crt·.cer, 개인키는 .key·.pem 파일이어야 하고, 웹서버가 설정으로 읽어 들이는 폴더(.d 로
  끝나는 폴더, sites-enabled 따위)와 시스템 CA 자리(CA 폴더, 묶음 파일, 해시 이름)는 안 된다.
  인증서는 개인키 자리(private 폴더, .key 파일)에 쓸 수 없다.
목록은 허브 서버 관리자만 .env (CERTHUB_EXTRA_TEST_CMDS, CERTHUB_EXTRA_SERVICES,
CERTHUB_EXTRA_CERT_DIRS) 로 늘린다. 그 사람은 이미 master.key 와 허브 서버를 쥐고 있다.
DB 의 대상은 고치지 않는다. 읽을 때 지금 규칙으로 판단한다 (target_violations).

방식이 다른 서버는 유형 script 를 쓴다: 허브 서버 관리자가 폴더에 넣어 둔 스크립트를 고르고, 스크립트가 선언한
값만 그 범위 안에서 넣는다 (scripts.py). 시스템 파일·폴더(_NEVER_*)는 여기서도 안 된다.
"""
from __future__ import annotations

import csv
import functools
import io
import json
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from types import MappingProxyType
from typing import Iterator, Mapping

from . import script_settings, scripts

TYPES = ("nginx", "apache", "iis", "script")
LINUX_TYPES = ("nginx", "apache")
CSV_COLUMNS = (
    "name", "host", "port", "type", "stage", "credential",
    "cert_path", "key_path", "cert_service", "cert_test_cmd", "iis_site", "pfx_legacy",
    "script", "script_params",
)

_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?$")
_PATH_RE = re.compile(r"^/[A-Za-z0-9._/\-]+$")
# 서비스(systemd 유닛) 이름: 이름, 이름@인스턴스, 이름.service, 이름@인스턴스.service.
# 이름(base)이 허용 목록에 있어야 한다. reboot.target 같은 다른 종류의 유닛은 받지 않는다.
_UNIT_RE = re.compile(r"^(?P<base>[A-Za-z0-9_-]+)(?:@[A-Za-z0-9_-]+)?(?:\.service)?$")
_DEFAULTS = {
    "nginx": {"cert_service": "nginx", "cert_test_cmd": "nginx -t"},
    "apache": {"cert_service": "httpd", "cert_test_cmd": "apachectl configtest"},
}

# 허브 서버 관리자가 목록을 늘리는 환경 변수
ENV_TEST_CMDS = "CERTHUB_EXTRA_TEST_CMDS"
ENV_SERVICES = "CERTHUB_EXTRA_SERVICES"
ENV_CERT_DIRS = "CERTHUB_EXTRA_CERT_DIRS"

# 기본 허용 목록. 맨 이름은 sudo 의 secure_path 를 따라 root 소유의 /usr/sbin 에서 찾는다.
DEFAULT_TEST_CMDS = {
    "nginx": ("nginx -t", "/usr/sbin/nginx -t"),
    "apache": tuple(
        f"{prefix}{cmd}"
        for prefix in ("", "/usr/sbin/")
        for cmd in ("apachectl configtest", "apachectl -t", "apache2ctl configtest", "apache2ctl -t", "httpd -t")
    ),
}
DEFAULT_SERVICES = {"nginx": ("nginx",), "apache": ("httpd", "apache2")}
# /etc/ssl, /etc/pki 전체가 아니다: 그 안에는 openssl.cnf, ca-trust, rpm-gpg, NSS DB 따위가 있다.
# /etc/pki/tls/certs/, /etc/ssl/certs/ 도 기본으로 넣지 않는다. OpenSSL 이 믿는 CA 를 찾는 기본 폴더라
# (데비안은 update-ca-certificates 가 그 안의 .pem·.crt 를 모두 CA 로 등록한다) 운영자가 CA 를 심을 수 있다.
# RHEL mod_ssl 의 localhost.crt, 데비안의 ssl-cert-snakeoil.pem 처럼 꼭 필요하면 허브 서버 관리자가
# CERTHUB_EXTRA_CERT_DIRS 로 더한다 (해시 이름과 묶음 파일 이름은 그래도 안 된다).
# 소스 설치 위치(/usr/local/*)는 넣지 않는다. 서비스 계정 소유인 경우가 있어, 그 계정이 root 가 된다.
DEFAULT_CERT_DIRS = (
    "/etc/nginx/", "/etc/httpd/", "/etc/apache2/", "/etc/pki/tls/private/", "/etc/pki/nginx/", "/etc/ssl/private/",
)

# 어떤 설정(CERTHUB_EXTRA_CERT_DIRS=/ 포함)으로도 쓸 수 없는 파일·폴더·이름.
# 덮어쓰면 로그인·sudo 가 막히거나(복구도 sudo 로 하므로 허브가 손댈 수 없게 된다), 셸이 읽어 실행하거나,
# 시스템이 믿는 CA 가 바뀐다.
_NEVER_FILES = frozenset({
    "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers", "/etc/crontab",
    "/etc/profile", "/etc/bashrc", "/etc/bash.bashrc", "/etc/environment",
    "/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/fstab", "/etc/hosts", "/etc/resolv.conf",
    "/etc/nsswitch.conf", "/etc/rc.local",
    # 시스템 CA 묶음과 그 설정
    "/etc/pki/tls/certs/ca-bundle.crt", "/etc/pki/tls/certs/ca-bundle.trust.crt", "/etc/pki/tls/cert.pem",
    "/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/certs/ca-bundle.crt", "/etc/ssl/certs/ca-bundle.trust.crt",
    "/etc/ssl/cert.pem", "/etc/ca-certificates.conf",
    "/etc/pki/tls/openssl.cnf", "/etc/ssl/openssl.cnf",
})
_NEVER_DIRS = (
    "/etc/sudoers.d/", "/etc/pam.d/", "/etc/security/", "/etc/ssh/", "/etc/systemd/",
    "/etc/cron.d/", "/etc/cron.hourly/", "/etc/cron.daily/", "/etc/cron.weekly/", "/etc/cron.monthly/",
    "/var/spool/cron/",
    "/etc/profile.d/", "/etc/ld.so.conf.d/", "/etc/selinux/", "/etc/sysconfig/", "/etc/default/",
    "/etc/pki/ca-trust/", "/etc/pki/rpm-gpg/", "/etc/pki/java/", "/etc/pki/nssdb/", "/etc/pki/entitlement/",
    "/etc/pki/consumer/", "/etc/pki/product/", "/etc/pki/product-default/", "/etc/ssl/certs/java/",
    # 시스템 CA 를 넣어 두는 폴더 (update-ca-certificates, update-ca-trust 가 읽는다)
    "/usr/local/share/ca-certificates/", "/usr/share/ca-certificates/", "/etc/ca-certificates/",
    "/root/", "/boot/", "/proc/", "/sys/", "/dev/", "/run/",
    "/bin/", "/sbin/", "/lib/", "/lib64/", "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib64/",
    "/usr/libexec/", "/usr/local/bin/", "/usr/local/sbin/",
    # 다른 서비스가 믿는 CA·인증서를 두는 폴더 (로그인, 디렉터리, 컨테이너 API, 가상화). 덮어쓰면 그 서비스가
    # 운영자가 고른 CA 를 믿게 될 수 있다. 넓은 폴더(/etc 따위)를 더해도 열리지 않는다.
    "/etc/sssd/", "/etc/openldap/", "/etc/docker/", "/etc/kubernetes/", "/etc/pki/CA/", "/etc/pki/libvirt/",
    "/etc/ipa/",
)
# 경로의 마지막 이름. envvars 는 apachectl 이 셸 스크립트로 읽는다.
_NEVER_NAMES = frozenset({
    "envvars", "authorized_keys", "authorized_keys2", "sudoers", "passwd", "shadow", "crontab",
    "ld.so.preload",
})
# OpenSSL 이 믿는 CA 를 찾는 해시 이름 (예: 9d66eef0.0, 9d66eef0.r0). /etc/ssl/certs, /etc/pki/tls/certs 는
# OpenSSL 의 기본 CA 폴더라, 이 이름으로 쓰면 그 서버가 올린 인증서를 CA 로 믿는다.
_NEVER_NAME_RE = re.compile(r"^[0-9a-fA-F]{8}\.r?[0-9]+$")
# 시스템 CA 묶음 파일 이름 (어느 폴더든). 서버 인증서를 이 이름으로 두는 일은 없다.
_BUNDLE_NAME_RE = re.compile(r"^(?:ca-bundle[^/]*\.(?:crt|pem)|ca-certificates\.crt|tls-ca-bundle\.pem)$")
# cert.pem 은 /etc/ssl, /etc/pki 아래에서만 막는다. 그 아래의 cert.pem 은 여러 배포판의 시스템 CA 묶음이지만,
# /etc/nginx/ssl/cert.pem 처럼 서버 인증서에 흔히 쓰는 이름이기도 하다.
_TRUST_TREES = ("/etc/ssl/", "/etc/pki/")
# 웹서버가 설정으로 읽어 들이는 폴더. 이름이 .d 로 끝나는 폴더(conf.d, conf.modules.d, default.d 따위)도 안 된다.
# 그 안에 새 파일이 생기면 설정 검사가 실패하고, 복구한 뒤에도 다음 reload·재시작에서 웹서버가 멈출 수 있다.
_CONFIG_DIR_NAMES = frozenset({
    "conf.d", "sites-enabled", "sites-available", "conf.modules.d", "default.d", "modules-enabled",
    "modules-available", "mods-enabled", "mods-available", "conf-enabled", "conf-available", "snippets",
})
# 폴더 제한을 끈 설정(CERTHUB_EXTRA_CERT_DIRS=/)이나 넓은 폴더(/etc, /var 따위)를 더해도 열리지 않는 폴더.
# 허브 서버 관리자가 그 폴더(나 그 아래 폴더)를 CERTHUB_EXTRA_CERT_DIRS 에 직접 적어야 열린다
# (시스템 파일·폴더는 그래도 안 된다).
_NAMED_ONLY_DIRS = (
    "/var/lib/", "/home/", "/root/", "/usr/", "/boot/", "/proc/", "/sys/", "/dev/", "/run/", "/var/run/",
    "/tmp/", "/var/tmp/", "/etc/ssl/certs/", "/etc/pki/tls/certs/",
)
# 파일 이름 끝 (대소문자는 가리지 않는다)
CERT_EXTENSIONS = (".pem", ".crt", ".cer")
KEY_EXTENSIONS = (".key", ".pem")

# .env 항목의 형식
_CMD_TOKEN_RE = re.compile(r"^[A-Za-z0-9._/=:@,+-]+$")
_BARE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_CMD_MAX = 200
# 오류 문구에 그대로 보여 주는 입력값의 최대 길이 (안내 문구는 세션 쿠키에 담긴다)
_SHOWN_MAX = 80


# 허브 시작 때 dir_limit_warning 의 경고를 남기는 로거 (main.create_app)
log = logging.getLogger("certhub.targets")


class TargetError(ValueError):
    pass


@dataclass(frozen=True)
class Policy:
    """화면 사용자가 고를 수 있는 값. 유형별 설정 검사 명령·서비스 이름과, 경로가 들어갈 폴더.

    cert_dirs 의 폴더는 '/' 로 끝난다. '/' 하나는 폴더 제한이 없다는 뜻이다 (시스템 파일·폴더는 그래도 안 된다).
    scripts_dir 의 스크립트는 물을 때마다 새로 읽는다. pinned 가 있으면 폴더 대신 그것만 쓴다 (돌고 있는 배포).
    settings_of 는 관리자가 스크립트마다 정한 것을 주는 함수다 (script_settings.current). 없으면 파일 그대로다.
    """

    test_cmds: Mapping[str, tuple[str, ...]]
    services: Mapping[str, tuple[str, ...]]
    cert_dirs: tuple[str, ...]
    scripts_dir: Path | None = None
    pinned: Mapping[str, scripts.Script] | None = None
    settings_of: Callable[[], Mapping[str, scripts.Setting]] | None = None

    def script(self, name) -> scripts.Script | None:
        if self.pinned is not None:
            return self.pinned.get(name)
        found = scripts.read(self.scripts_dir, name, forbidden=_never) if self.scripts_dir else None
        return None if found is None else self._with_settings([found])[0]

    def all_scripts(self) -> list[scripts.Script]:
        return self._with_settings(scripts.read_all(self.scripts_dir, forbidden=_never)) if self.scripts_dir else []

    def _with_settings(self, found: list[scripts.Script]) -> list[scripts.Script]:
        known = self.settings_of() if self.settings_of else {}
        return [_applied(s, known[s.name]) if s.name in known else s for s in found]

    def scripts_problem(self) -> str | None:
        """스크립트 폴더를 읽을 수 없는 까닭."""
        return scripts.folder_problem(self.scripts_dir) if self.scripts_dir else None

    @property
    def path_rules(self) -> tuple[str, ...]:
        """화면 안내에 쓰는 경로 규칙 문장 (폴더 목록은 cert_dirs 로 따로 보인다)."""
        rules = [
            "인증서는 .pem·.crt·.cer, 개인키는 .key·.pem 파일이어야 한다",
            "인증서는 private 폴더에 둘 수 없다",
            "설정 폴더(이름이 .d 로 끝나는 폴더, sites-enabled 따위)와 시스템 CA 폴더·묶음 파일은 안 된다",
        ]
        if "/" in self.cert_dirs:
            rules.append(
                f"폴더 제한이 꺼져 있다 ({ENV_CERT_DIRS}=/). /usr/, /home/, /var/lib/, /tmp/ 따위는 그래도 안 된다. "
                "막는 목록에 없는 다른 서비스의 CA 파일은 쓸 수 있으니 경로를 확인할 것"
            )
        return tuple(rules)


def canonical_cmd(value: str) -> str:
    """공백을 맞춘 명령 (앞뒤 공백을 지우고, 사이 공백은 한 칸)."""
    return " ".join(value.split())


def _entries(text: str) -> list[str]:
    return [entry.strip() for entry in (text or "").split(";") if entry.strip()]


def _typed(var: str, entry: str) -> tuple[str, str]:
    kind, sep, value = entry.partition(":")
    kind = kind.strip().lower()
    if not sep or kind not in LINUX_TYPES:
        raise ValueError(f"{var}: '유형:값' 형식이어야 하고 유형은 {', '.join(LINUX_TYPES)} 중 하나다 ({entry})")
    return kind, value.strip()


def _bad_segments(path: str) -> bool:
    """빈 칸('//' 이나 끝의 '/'), '.', '..' 이 있는가 (맨 앞 '/' 다음부터 본다)."""
    return any(part in ("", ".", "..") for part in path.split("/")[1:])


def _valid_cmd(cmd: str) -> bool:
    tokens = cmd.split(" ")
    if not cmd or len(cmd) > _CMD_MAX or not all(_CMD_TOKEN_RE.match(t) for t in tokens):
        return False
    program = tokens[0]
    if program.startswith("/"):
        return not _bad_segments(program)
    return bool(_BARE_NAME_RE.match(program)) and program not in (".", "..")


def build_policy(
    extra_test_cmds: str = "", extra_services: str = "", extra_cert_dirs: str = "", scripts_dir: Path | None = None,
    settings_of: Callable[[], Mapping[str, scripts.Setting]] | None = None,
) -> Policy:
    """기본 목록에 .env 항목을 더한다. 틀린 항목이 있으면 변수 이름과 항목을 담은 ValueError.

    항목은 ';' 로 나누고 빈 항목은 건너뛴다.
    - 명령: '유형:명령'. 공백을 맞춘 뒤 글자 그대로 목록에 넣는다. 단어마다 [A-Za-z0-9._/=:@,+-] 만 쓰고,
      프로그램은 맨 이름이거나 '.', '..' 없는 절대 경로. 200자까지.
    - 서비스: '유형:이름'. 이름은 [A-Za-z0-9_-] (이름@인스턴스, 이름.service 는 저절로 된다).
    - 폴더: 절대 경로 ('.', '..', 빈 칸 없음). '/' 하나는 폴더 제한을 끈다.
    """
    cmds = {kind: list(DEFAULT_TEST_CMDS[kind]) for kind in LINUX_TYPES}
    for entry in _entries(extra_test_cmds):
        kind, value = _typed(ENV_TEST_CMDS, entry)
        cmd = canonical_cmd(value)
        if not _valid_cmd(cmd):
            raise ValueError(
                f"{ENV_TEST_CMDS}: 쓸 수 없는 명령이다 ({entry}). 단어마다 영문·숫자와 ._/=:@,+- 만 쓰고, "
                f"프로그램은 맨 이름이거나 절대 경로여야 한다 ({_CMD_MAX}자까지)"
            )
        if cmd not in cmds[kind]:
            cmds[kind].append(cmd)

    services = {kind: list(DEFAULT_SERVICES[kind]) for kind in LINUX_TYPES}
    for entry in _entries(extra_services):
        kind, name = _typed(ENV_SERVICES, entry)
        if not _SERVICE_NAME_RE.match(name):
            raise ValueError(
                f"{ENV_SERVICES}: 서비스 이름은 영문·숫자와 _- 만 쓴다 ({entry}). "
                "이름@인스턴스, 이름.service 는 이름만 적으면 저절로 된다"
            )
        if name not in services[kind]:
            services[kind].append(name)

    dirs = list(DEFAULT_CERT_DIRS)
    for entry in _entries(extra_cert_dirs):
        path = entry[:-1] if entry != "/" and entry.endswith("/") else entry
        if path != "/" and (not _PATH_RE.match(path) or _bad_segments(path)):
            raise ValueError(f"{ENV_CERT_DIRS}: '.', '..', 빈 칸이 없는 절대 경로여야 한다 ({entry})")
        folder = path if path == "/" else path + "/"
        if folder not in dirs:
            dirs.append(folder)

    return Policy(
        test_cmds=MappingProxyType({k: tuple(v) for k, v in cmds.items()}),
        services=MappingProxyType({k: tuple(v) for k, v in services.items()}),
        cert_dirs=tuple(dirs),
        scripts_dir=scripts_dir,
        settings_of=settings_of,
    )


DEFAULT_POLICY = build_policy()


@functools.lru_cache(maxsize=16)
def _cached_policy(extra_test_cmds: str, extra_services: str, extra_cert_dirs: str, scripts_dir) -> Policy:
    return build_policy(extra_test_cmds, extra_services, extra_cert_dirs, scripts_dir, script_settings.current)


def policy(settings) -> Policy:
    """설정(.env)에 맞는 허용 규칙. 같은 설정이면 한 번만 만든다. 틀린 항목이면 ValueError."""
    return _cached_policy(
        getattr(settings, "extra_test_cmds", "") or "",
        getattr(settings, "extra_services", "") or "",
        getattr(settings, "extra_cert_dirs", "") or "",
        getattr(settings, "scripts_dir", None),
    )


def _applied(script: scripts.Script, setting: scripts.Setting) -> scripts.Script:
    return scripts.apply(script, setting, forbidden=_never, secret_name=valid_secret_name)


def pin(policy: Policy, contents: Mapping[str, tuple[str, scripts.Setting]]) -> Policy:
    """scripts_dir 대신 주어진 것({파일 이름: (내용, 설정)})만 쓰는 허용 규칙."""
    return replace(policy, pinned={
        name: _applied(scripts.parse(name, text, forbidden=_never), setting) for name, (text, setting) in contents.items()
    })


def _shown(value: str) -> str:
    return value if len(value) <= _SHOWN_MAX else value[:_SHOWN_MAX] + "…"


def _check_cmd(kind: str, value: str, policy: Policy) -> str:
    """허용 목록의 명령이면 공백을 맞춘 명령을 돌려준다. 아니면 TargetError."""
    cmd = canonical_cmd(value)
    if cmd in policy.test_cmds.get(kind, ()):
        return cmd
    hint = f"목록에서 고를 것. 다른 명령은 허브 서버 관리자가 {ENV_TEST_CMDS} 로 더한다"
    if any(cmd in cmds for other, cmds in policy.test_cmds.items() if other != kind):
        raise TargetError(f"설정 검사 명령: {kind} 유형에 쓸 수 없는 명령이다 ({_shown(cmd)}). {hint}")
    raise TargetError(f"설정 검사 명령: 허용 목록에 없는 명령이다 ({_shown(cmd)}). {hint}")


def _check_service(kind: str, value: str, policy: Policy) -> str:
    allowed = policy.services.get(kind, ())
    match = _UNIT_RE.match(value)
    if match is None or match.group("base") not in allowed:
        raise TargetError(
            f"서비스 이름: 허용 목록에 없는 서비스다 ({_shown(value)}). {kind} 유형은 {', '.join(allowed)} "
            f"(이름@인스턴스, 이름.service 도 된다). 다른 서비스는 허브 서버 관리자가 {ENV_SERVICES} 로 더한다"
        )
    return value


def _never(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return (
        path in _NEVER_FILES
        or name in _NEVER_NAMES
        or bool(_NEVER_NAME_RE.match(name))
        or bool(_BUNDLE_NAME_RE.match(name))
        or (name == "cert.pem" and path.startswith(_TRUST_TREES))
        or any(path.startswith(d) or path + "/" == d for d in _NEVER_DIRS)
    )


def _in_config_dir(path: str) -> bool:
    """폴더 가운데 웹서버가 설정으로 읽어 들이는 것이 있는가 (마지막 이름인 파일은 보지 않는다)."""
    return any(part.endswith(".d") or part in _CONFIG_DIR_NAMES for part in path.split("/")[1:-1])


def _check_path(label: str, value: str, policy: Policy, role: str) -> str:
    """role: 'cert'(인증서 경로) 또는 'key'(개인키 경로)."""
    if not _PATH_RE.match(value):
        raise TargetError(f"{label}: 절대 경로여야 한다 (예: /etc/nginx/ssl/site.pem)")
    if _bad_segments(value):
        raise TargetError(f"{label}: 경로에 빈 칸('//'), '.', '..' 이 있거나 '/' 로 끝난다 ({_shown(value)})")
    if _never(value):
        raise TargetError(f"{label}: 시스템 파일·폴더라 쓸 수 없다 ({_shown(value)})")
    if _in_config_dir(value):
        raise TargetError(
            f"{label}: 웹서버가 설정으로 읽어 들이는 폴더(이름이 .d 로 끝나는 폴더, sites-enabled 따위)에는 "
            f"쓸 수 없다 ({_shown(value)})"
        )
    covering = [d for d in policy.cert_dirs if value.startswith(d)]  # '/' 는 모든 경로를 덮는다
    if not covering:
        raise TargetError(
            f"{label}: 허용된 폴더 밖이다 ({_shown(value)}). 대상 서버 화면의 안내에 있는 폴더 안이어야 한다. "
            f"다른 폴더는 허브 서버 관리자가 {ENV_CERT_DIRS} 로 더한다"
        )
    for closed in _NAMED_ONLY_DIRS:
        if value.startswith(closed) and not any(d.startswith(closed) for d in covering):
            raise TargetError(
                f"{label}: '/' 나 넓은 폴더를 더해도 열리지 않는 폴더다 ({_shown(value)}). "
                f"꼭 필요하면 허브 서버 관리자가 그 폴더를 {ENV_CERT_DIRS} 에 따로 적는다"
            )
    name = value.rsplit("/", 1)[-1]
    if role == "cert":
        if "private" in value.split("/")[1:-1] or name.lower().endswith(".key"):
            raise TargetError(f"{label}: 개인키 자리(private 폴더, .key 파일)에는 인증서를 쓸 수 없다 ({_shown(value)})")
        extensions = CERT_EXTENSIONS
    else:
        extensions = KEY_EXTENSIONS
    stem, dot, ext = name.rpartition(".")
    if not (stem and dot and f".{ext.lower()}" in extensions):
        raise TargetError(f"{label}: 파일 이름 끝이 {', '.join(extensions)} 가운데 하나여야 한다 ({_shown(value)})")
    return value


_SAME_PATH = "개인키 경로: 인증서 경로와 같을 수 없다"
# (항목, 이름, 역할)
_PATH_FIELDS = (("cert_path", "인증서 경로", "cert"), ("key_path", "개인키 경로", "key"))


# 넓은 폴더로 보는 신뢰 폴더. 이것을 덮는 폴더(/etc/ 따위)를 더하면 경고한다.
_TRUST_DIRS = ("/etc/ssl/", "/etc/pki/")


def _broad_dirs(policy: Policy) -> list[str]:
    """.env 로 더한 폴더 가운데 넓은 것: 이름이 하나뿐인 폴더(/etc/, /var/, /opt/, /srv/ 따위)나 /etc/ssl/·/etc/pki/
    를 덮는 폴더. '/' 는 따로 본다."""
    found = []
    for folder in policy.cert_dirs:
        if folder == "/" or folder in DEFAULT_CERT_DIRS:
            continue
        if folder.count("/") <= 2 or any(trust.startswith(folder) for trust in _TRUST_DIRS):
            found.append(folder)
    return found


def dir_limit_warning(policy: Policy) -> str | None:
    """폴더 제한을 끈 설정(CERTHUB_EXTRA_CERT_DIRS=/)이나 넓은 폴더를 더한 설정이면 허브 시작 때 남길 경고 문장,
    아니면 None. 막는 목록(_NEVER_*)은 흔한 시스템 파일·폴더만 담는다. 다른 서비스가 믿는 CA 파일이 그 목록에 없는
    곳에 있으면 넓은 폴더 아래에서는 쓸 수 있다."""
    trust_note = "막는 목록에 없는 파일(다른 서비스가 믿는 CA 파일 따위)은 쓸 수 있다"
    if "/" in policy.cert_dirs:
        return (
            f"{ENV_CERT_DIRS} 에 '/' 가 있어 인증서·개인키 경로의 폴더 제한이 꺼져 있다. 운영자·관리자가 대상 서버의 "
            "거의 모든 곳에 root 로 파일을 쓸 수 있다 (막는 목록의 시스템 파일·폴더, 설정 폴더, "
            f"/usr/·/home/·/var/lib/·/tmp/ 따위는 그래도 안 되지만, {trust_note}). "
            "급한 일이 끝나면 '/' 를 빼고 필요한 폴더만 적은 뒤 docker compose up -d"
        )
    broad = _broad_dirs(policy)
    if not broad:
        return None
    return (
        f"{ENV_CERT_DIRS} 에 넓은 폴더({', '.join(broad)})가 있다. 운영자·관리자가 그 아래 거의 모든 곳에 root 로 "
        f"파일을 쓸 수 있다 (막는 목록의 시스템 파일·폴더는 그래도 안 되지만, {trust_note}). "
        "인증서를 두는 폴더만 좁게 적은 뒤 docker compose up -d"
    )


def _no_template(label: str, value: str) -> str:
    # Ansible은 인벤토리 값의 Jinja 표현식을 실행한다. 입력값에는 허용하지 않는다.
    # '{#'(주석)도 템플릿 문법이다: 값이 조용히 잘리거나, 닫히지 않으면 오류와 함께 인벤토리 줄이 찍힌다.
    # (설정 검사 명령은 허용 목록이 이것까지 막는다.)
    if any(mark in value for mark in ("{{", "{%", "{#", "\n", "\r")):
        raise TargetError(f"{label}: 사용할 수 없는 문자가 있다")
    return value


def _int(label: str, value: str, default: int, lo: int, hi: int) -> int:
    value = (value or "").strip()
    if not value:
        return default
    try:
        number = int(value)
    except ValueError as exc:
        raise TargetError(f"{label}: 숫자여야 한다") from exc
    if not lo <= number <= hi:
        raise TargetError(f"{label}: {lo}~{hi} 범위여야 한다")
    return number


# ---------- 스크립트 유형 ----------

def _usable_script(name, policy: Policy) -> scripts.Script:
    if not name:
        raise TargetError("스크립트: 고를 것")
    script = policy.script(name)
    if script is None:
        where = "이 배포를 시작할 때 쓰기로 한 것이 아니다" if policy.pinned is not None else "허브 서버의 스크립트 폴더에 없다"
        raise TargetError(f"스크립트: {where} ({_shown(str(name))})")
    if script.problem:
        raise TargetError(f"스크립트: {script.name} 을 쓸 수 없다. {script.problem}")
    if not script.setting.enabled:
        raise TargetError(f"스크립트: {script.name} 은 관리자가 사용하지 않도록 설정했다")
    return script


def _script_pairs(text: str) -> dict[str, str]:
    """'이름=값;이름=값' 을 사전으로. 화면과 CSV 가 같은 꼴로 보낸다."""
    pairs: dict[str, str] = {}
    for entry in _entries(text):
        name, sep, value = entry.partition("=")
        name = name.strip()
        if not sep:
            raise TargetError(f"스크립트 값: '이름=값;이름=값' 꼴이어야 한다 ({_shown(entry)})")
        if name in pairs:
            raise TargetError(f"스크립트 값: {_shown(name)} 이 두 번 있다")
        pairs[name] = value.strip()
    return pairs


def _script_value(param: scripts.Param, value) -> str:
    if not isinstance(value, str):
        raise TargetError(f"{param.label}: 형식이 잘못됐다")
    try:
        return scripts.check_value(param, value, forbidden=_never, secret_name=valid_secret_name)
    except scripts.ScriptError as exc:
        raise TargetError(str(exc)) from exc


def clean_setting(script: scripts.Script, fields: Mapping[str, str], hub_timeout: int) -> scripts.Setting:
    """화면에서 보낸 스크립트 설정을 검사한다. 틀리면 TargetError ('항목: 까닭').

    fields: enabled("on"), run_timeout, verify_wait (초. 비우면 정하지 않음), defaults('이름=값;이름=값').
    hub_timeout: 허브의 제한 시간(CERTHUB_RUN_TIMEOUT). 스크립트에 정하지 않았을 때의 값이다.
    """
    if script.problem:
        raise TargetError(f"스크립트: {script.name} 을 쓸 수 없다. {script.problem}")

    def seconds(key: str, label: str, span: tuple[int, int]) -> int | None:
        text = (fields.get(key) or "").strip()
        return _int(label, text, 0, *span) if text else None

    limit = seconds("run_timeout", "제한 시간", scripts.RUN_TIMEOUT_RANGE)
    wait = seconds("verify_wait", "새 인증서 대기", scripts.VERIFY_WAIT_RANGE)
    least = (wait or scripts.VERIFY_WAIT) + scripts.RUN_ROOM
    if (limit or wait) and (limit or hub_timeout) < least:
        # 모자라면 되돌리기 전에 플레이북이 끊긴다
        raise TargetError(
            f"제한 시간: 새 인증서 대기({wait or scripts.VERIFY_WAIT}초)보다 {scripts.RUN_ROOM}초 이상 길어야 한다. "
            f"{least}초 이상으로 할 것"
        )
    given = _script_pairs(fields.get("defaults") or "")
    params = {p.name: p for p in script.params}
    unknown = [name for name in given if name not in params]
    if unknown:
        raise TargetError(f"기본값: {script.name} 에 없는 이름이다 ({_shown(', '.join(unknown))})")
    return scripts.Setting(
        enabled=fields.get("enabled") == "on", run_timeout=limit, verify_wait=wait,
        defaults={name: _script_value(params[name], value) for name, value in given.items() if value},
    )


def valid_secret_name(value: str) -> bool:
    """스크립트 암호(접속 계정)의 이름으로 쓸 수 있는가. ';' 와 '=' 는 script_params 를 나누는 글자라 안 된다."""
    return len(value) <= 64 and value.isprintable() and not set(value) & {";", "="}


def _clean_script(get, policy: Policy) -> dict:
    script = _usable_script(get("script"), policy)
    given = _script_pairs(get("script_params"))
    unknown = [name for name in given if name not in {p.name for p in script.params}]
    if unknown:
        raise TargetError(f"스크립트 값: {script.name} 에 없는 이름이다 ({_shown(', '.join(unknown))})")
    values = {p.name: _script_value(p, given.get(p.name, "")) for p in script.params}
    return {"script": script.name, "values": values}


def _script_violations(params: dict, policy: Policy) -> list[str]:
    """저장된 값이 지금 스크립트의 머리말에 맞지 않는 까닭들. 머리말에서 없어진 값은 넘기지 않으므로 보지 않는다."""
    try:
        script = _usable_script(params.get("script"), policy)
    except TargetError as exc:
        return [str(exc)]
    values = params.get("values")
    if not isinstance(values, dict):
        return ["스크립트 값: 형식이 잘못됐다"]
    problems = []
    for param in script.params:
        try:
            _script_value(param, values.get(param.name, ""))
        except TargetError as exc:
            problems.append(str(exc))
    return problems


def script_values(params: dict, script: scripts.Script) -> tuple[dict[str, str], dict[str, str]]:
    """배포할 때 넘길 값과 암호 이름: ({값 이름: 값}, {값 이름: 접속 계정 이름}). 비운 값은 기본값으로 채운다."""
    values = params.get("values") or {}
    plain, secret = {}, {}
    for param in script.params:
        value = str(values.get(param.name) or "").strip() or param.default
        (secret if param.kind == "secret" else plain)[param.name] = value
    return plain, {name: value for name, value in secret.items() if value}


def script_secrets(kind: str, params, policy: Policy) -> set[str]:
    """이 대상이 쓰는 '스크립트 암호'(접속 계정)의 이름들. 스크립트를 읽을 수 없으면 값 전체를 후보로 본다 (지우지 못하게)."""
    if kind != "script" or not isinstance(params, dict) or not isinstance(params.get("values"), dict):
        return set()
    script = policy.script(params.get("script"))
    if script is None or script.problem:
        return {str(v) for v in params["values"].values() if v}
    return set(script_values(params, script)[1].values())


def secret_default_in(name: str, policy: Policy) -> list[str]:
    """이 '스크립트 암호'를 기본값으로 정해 둔 스크립트 (파일 이름). 머리말을 읽을 수 없으면 같은 글자를 모두 후보로 본다."""
    found = []
    for script_name, setting in sorted((policy.settings_of() if policy.settings_of else {}).items()):
        script = policy.script(script_name)
        kinds = None if script is None or script.problem else {p.name: p.kind for p in script.params}
        if any(v == name and (kinds is None or kinds.get(k) == "secret") for k, v in setting.defaults.items()):
            found.append(script_name)
    return found


def script_text(params) -> str:
    """저장된 값을 'script_params' 칸의 글자로 (기존 양식이 다시 보여 준다)."""
    values = params.get("values") if isinstance(params, dict) else None
    return ";".join(f"{k}={v}" for k, v in values.items() if v) if isinstance(values, dict) else ""


def clean(fields: dict[str, str], policy: Policy = DEFAULT_POLICY) -> dict:
    """검증된 값을 돌려준다: name, host, port, type, stage, credential, params.

    policy 를 넘기지 않으면 기본 목록만 쓴다 (.env 로 더한 항목은 거부된다. 더 넓어지지는 않는다).
    """
    get = lambda k: (fields.get(k) or "").strip()  # noqa: E731
    name, host, kind = get("name"), get("host") or get("name"), get("type").lower()
    if not _HOST_RE.match(name):
        raise TargetError("이름: 호스트 이름 형식이어야 한다 (영문, 숫자, 점, 하이픈)")
    if not _HOST_RE.match(host):
        raise TargetError("주소: 호스트 이름 또는 IP 형식이어야 한다")
    if kind not in TYPES:
        raise TargetError(f"유형: {', '.join(TYPES)} 중 하나여야 한다")

    params: dict = {}
    if kind in LINUX_TYPES:
        for key, label, role in _PATH_FIELDS:
            params[key] = _check_path(label, get(key), policy, role)
        if params["cert_path"] == params["key_path"]:
            raise TargetError(_SAME_PATH)
        params["cert_service"] = _check_service(
            kind, get("cert_service") or _DEFAULTS[kind]["cert_service"], policy
        )
        # 공백을 맞춘 명령을 저장한다. 실행되는 것은 허용 목록의 글자 그대로다.
        params["cert_test_cmd"] = _check_cmd(
            kind, canonical_cmd(get("cert_test_cmd")) or _DEFAULTS[kind]["cert_test_cmd"], policy
        )
    elif kind == "script":
        params = _clean_script(get, policy)
    else:
        site = _no_template("IIS 사이트", get("iis_site"))
        if not site:
            raise TargetError("IIS 사이트 이름이 필요하다")
        params["iis_site"] = site
        params["pfx_legacy"] = get("pfx_legacy").lower() in ("1", "true", "yes", "on", "y")

    return {
        "name": name,
        "host": host,
        "port": _int("포트", get("port"), 443, 1, 65535),
        "type": kind,
        "stage": _int("단계", get("stage"), 1, 0, 99),
        "credential": get("credential"),
        "params": params,
    }


def violations(kind: str, params, policy: Policy = DEFAULT_POLICY) -> list[str]:
    """저장된 대상의 유형과 설정(params)이 지금 허용 규칙에 맞지 않는 까닭들. 맞으면 빈 목록.

    이름·주소·포트·단계까지 보려면 target_violations 를 쓴다 (배포 전 확인과 화면은 그것을 쓴다).
    값이 있는 항목만 본다. 빠진 항목은 지금처럼 배포할 때 '실행 오류'로 실패한다.
    문구는 모두 '항목 이름: 까닭' 꼴이다 (labels 참고).
    """
    if kind not in TYPES:
        return [f"유형: {', '.join(TYPES)} 중 하나여야 한다"]
    if not isinstance(params, dict):
        return ["대상 설정: 형식이 잘못됐다"]
    if kind == "script":
        return _script_violations(params, policy)
    if kind not in LINUX_TYPES:
        # IIS 사이트 이름은 인벤토리에 들어가 플레이북이 템플릿으로 쓴다 (화면 입력과 같은 _no_template)
        site = params.get("iis_site")
        if site is None or site == "":
            return []
        if not isinstance(site, str):
            return ["IIS 사이트: 형식이 잘못됐다"]
        try:
            _no_template("IIS 사이트", site)
        except TargetError as exc:
            return [str(exc)]
        return []
    checks = (
        ("cert_path", "인증서 경로", lambda v: _check_path("인증서 경로", v, policy, "cert")),
        ("key_path", "개인키 경로", lambda v: _check_path("개인키 경로", v, policy, "key")),
        ("cert_service", "서비스 이름", lambda v: _check_service(kind, v, policy)),
        ("cert_test_cmd", "설정 검사 명령", lambda v: _check_cmd(kind, v, policy)),
    )
    problems = []
    for key, label, check in checks:
        value = params.get(key)
        if value is None or value == "":
            continue
        if not isinstance(value, str):
            problems.append(f"{label}: 형식이 잘못됐다")
            continue
        try:
            check(value)
        except TargetError as exc:
            problems.append(str(exc))
    if params.get("cert_path") and params.get("cert_path") == params.get("key_path"):
        problems.append(_SAME_PATH)
    return problems


def stored_params(target) -> dict | None:
    """저장된 대상의 설정(params). JSON 이 아니거나 사전이 아니면 None (DB 를 직접 고친 대상, 깨진 행).

    Target.params 는 그대로 json.loads 라 깨진 행에서 ValueError 를 낸다. 화면·배포 전 확인은 이것을 거쳐 그 대상을
    '대상 설정: 형식이 잘못됐다'로 보이고, 목록·배포 제외·삭제는 그대로 쓸 수 있게 한다.
    """
    try:
        params = target.params
    except ValueError:  # json.JSONDecodeError 포함
        return None
    return params if isinstance(params, dict) else None


def _identity_violations(target) -> list[str]:
    """이름·주소·포트·단계가 화면 입력 규칙(clean)에 맞지 않는 까닭들.

    이름과 주소는 인벤토리의 호스트 이름과 ansible_host 가 되고, 이름은 인벤토리 파일 이름에도 들어간다. clean() 을
    거치지 않고 DB 를 직접 고친 대상에 템플릿('{{ ... }}')이나 경로 문자가 들어 있으면 허브 서버에서 실행될 수 있다.
    """
    problems = []
    for label, value, message in (
        ("이름", target.name, "호스트 이름 형식이어야 한다 (영문, 숫자, 점, 하이픈)"),
        ("주소", target.host, "호스트 이름 또는 IP 형식이어야 한다"),
    ):
        if not isinstance(value, str) or not _HOST_RE.match(value):
            problems.append(f"{label}: {message}")
    for label, value, lo, hi in (("포트", target.port, 1, 65535), ("단계", target.stage, 0, 99)):
        if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
            problems.append(f"{label}: {lo}~{hi} 범위여야 한다")
    return problems


def target_violations(target, policy: Policy = DEFAULT_POLICY) -> list[str]:
    """저장된 대상이 지금 허용 규칙에 맞지 않는 까닭들 (이름·주소·포트·단계와 유형·설정). 맞으면 빈 목록.

    DB 에 있는 대상(옛 버전으로 저장했거나 DB 를 직접 고친 것)을 배포 전에(deployer), 배포 포함으로 바꿀 때
    (enabled_change), 화면과 check-targets 에서 판단한다. target 은 name, host, port, stage, type, params 가 있는 것
    (models.Target). params 를 읽을 수 없으면 '대상 설정: 형식이 잘못됐다'.
    """
    return _identity_violations(target) + violations(target.type, stored_params(target), policy)


def labels(problems: list[str]) -> list[str]:
    """violations() 의 문구에서 항목 이름만 (같은 이름은 한 번). 짧은 안내에 쓴다."""
    return list(dict.fromkeys(p.split(":", 1)[0] for p in problems))


def check_shown_name(current: str, shown: str | None, *, what: str = "대상") -> None:
    """화면에 보였던 이름(shown)이 지금 이름(current)과 다르면 TargetError. 앞뒤 공백은 지운다.

    번호로 고르는 단추(배포 제외·포함, 삭제, 수정 저장)에 쓴다. SQLite 는 지운 가장 큰 번호를 다음 행에 다시 주므로,
    오래된 화면에서 누르면 그사이 같은 번호를 받은 다른 행을 고치거나 지울 수 있다. 이름이 없어도(옛 화면) 거부한다.
    """
    shown = (shown or "").strip()
    if shown != current:
        raise TargetError(
            f"{what}이 바뀌었다 (화면: {_shown(shown) or '-'}, 지금: {_shown(current)}). 목록을 새로 고친 뒤 다시 할 것"
        )


def enabled_change(target, fields: Mapping[str, str], policy: Policy = DEFAULT_POLICY) -> bool:
    """대상 목록의 '배포 제외'·'배포 포함' 단추 (POST /targets/{id}/enabled). 새 enabled 값을 돌려준다.

    배포 포함 여부만 바꾸고 다른 칸은 다시 검사하지 않는다. 수정 화면은 모든 칸을 검사하므로, 규칙에 맞지
    않는 옛 대상은 거기서 배포 제외로도 바꿀 수 없다. 그 대상이 배포 포함인 동안에는 모든 배포와 다시 배포가
    거부된다 (deployer._refuse_rule_violations).
    - target: name, type, params 가 있는 것 (models.Target).
    - fields["enabled"]: "1" 이면 배포 포함, "0" 이면 배포 제외. 다른 값은 TargetError.
    - fields["name"]: 화면에 보였던 대상 이름. 지금 이름과 다르면 TargetError (그 사이 대상이 지워지고 다른
      대상이 같은 id 를 받았거나 이름이 바뀌었다. 엉뚱한 대상을 조용히 빼지 않는다).
    배포 제외는 언제나 된다. 배포 포함은 지금 규칙(target_violations: 이름·주소·포트·단계 포함)에 맞을 때만 된다
    (맞지 않는 대상을 넣으면 모든 배포가 다시 막힌다).
    """
    value = (fields.get("enabled") or "").strip()
    if value not in ("0", "1"):
        raise TargetError("배포 포함 여부: 1(포함) 또는 0(제외)이어야 한다")
    check_shown_name(target.name, fields.get("name"))
    if value == "0":
        return False
    problems = target_violations(target, policy)
    if problems:
        raise TargetError(
            f"{_shown(target.name)}: 허용 규칙에 맞지 않아 배포 포함으로 바꿀 수 없다 ({'; '.join(labels(problems))}). "
            "대상 서버 화면에서 고쳐 저장할 것"
        )
    return True


def command_choice(kind: str, params, policy: Policy = DEFAULT_POLICY) -> dict[str, str]:
    """대상 수정 화면의 설정 검사 명령 선택 상태: current_cmd, legacy_cmd.

    current_cmd: 저장된 명령이 그 유형에 허용되고 유형 기본값과 다르면 그 명령 (아니면 '').
      ''이면 '유형 기본값'이 골라져, 유형을 바꿔 저장해도 맞는 기본값이 들어간다.
    legacy_cmd: 저장된 명령이 그 유형에 허용되지 않으면 그 값 그대로 (아니면 ''). 화면에 보이되 저장은 거부된다.
    """
    stored = params.get("cert_test_cmd") if isinstance(params, dict) else None
    if kind not in LINUX_TYPES or not isinstance(stored, str) or not stored.strip():
        return {"current_cmd": "", "legacy_cmd": ""}
    cmd = canonical_cmd(stored)
    if cmd not in policy.test_cmds.get(kind, ()):
        return {"current_cmd": "", "legacy_cmd": stored}
    return {"current_cmd": "" if cmd == _DEFAULTS[kind]["cert_test_cmd"] else cmd, "legacy_cmd": ""}


def _records(text: str) -> Iterator[tuple[int, list[str], list[str]]]:
    """CSV 의 행마다 (시작하는 줄 번호, 칸들, 그 행의 원문 줄들). 읽을 수 없으면 줄 번호와 함께 TargetError.

    strict 로 읽는다. 아니면 csv 모듈은 파일이 따옴표 안에서 끝나거나 닫는 따옴표 바로 뒤에 다른 글자가 있어도 넘어간다.
    """
    lines = text.split("\n")
    reader = csv.reader(io.StringIO(text), strict=True)
    start = 1
    try:
        for cells in reader:
            yield start, cells, lines[start - 1:reader.line_num]
            start = reader.line_num + 1
    except csv.Error as exc:
        # 오류가 난 줄이 아니라 그 행이 시작하는 줄을 알린다. 닫지 않은 따옴표는 파일 끝에 가서야 드러난다.
        raise TargetError(
            f"{start}번째 줄부터 CSV 를 읽을 수 없다. 따옴표를 모두 닫았는지, 닫는 따옴표 바로 뒤에 "
            "공백이나 글자가 없는지, 줄바꿈이 CRLF 나 LF 인지, 한 칸이 128KB 를 넘지 않는지 확인할 것"
        ) from exc


def _check_swallowed(start: int, cells: list[str], lines: list[str], header: list[str]) -> None:
    """여러 줄인 행에 다른 대상의 줄이 들어 있으면 TargetError.

    닫지 않은 따옴표가 둘이면 서로 짝이 되어 strict 도 모르고 지나간다. 그 사이 대상은 한 칸의 값이 되어 조용히
    빠진다. 칸의 값은 닫는 따옴표에서 잘려 있으므로 파일의 줄을 그대로 본다. 이름과 유형이 제자리에 있고 이름이
    이 행의 것이 아니면 다른 대상의 줄이다. 비고처럼 허브가 쓰지 않는 열의 여러 줄 값은 받는다.
    """
    if len(lines) < 2:
        return
    name_at, type_at = header.index("name"), header.index("type")
    own = cells[name_at].strip() if name_at < len(cells) else ""
    for line in lines:
        parts = [part.strip().strip('"').strip() for part in line.split(",")]
        if len(parts) <= max(name_at, type_at) or parts[name_at] == own:
            continue
        if parts[type_at].lower() in TYPES and _HOST_RE.match(parts[name_at]):
            raise TargetError(
                f"{start}번째 줄: 다른 대상({parts[name_at]})이 한 칸 안에 들어 있다. "
                "따옴표를 모두 닫았는지 확인하고, 칸 안에 적은 내용이면 줄바꿈을 지울 것"
            )


def parse_csv(text: str, policy: Policy = DEFAULT_POLICY) -> list[dict]:
    """CSV 전체를 검증한다. 한 줄이라도 틀리면 줄 번호와 함께 TargetError."""
    records = _records(text.lstrip("\ufeff"))
    start, header, lines = next(records, (1, [], []))
    if "name" not in header or "type" not in header:
        raise TargetError("CSV 첫 줄에 열 이름이 필요하다 (최소 name, type)")
    _check_swallowed(start, header, lines, header)
    rows, seen = [], set()
    # line_no 는 엑셀에서 보는 행 번호다: 빈 줄도 세고, 여러 줄인 칸이 있어도 한 행으로 센다
    for line_no, (start, cells, lines) in enumerate(records, start=2):
        if not any(cell.strip() for cell in cells):
            continue
        _check_swallowed(start, cells, lines, header)
        try:
            cleaned = clean(dict(zip(header, cells)), policy)
        except TargetError as exc:
            raise TargetError(f"{line_no}번째 줄: {exc}") from exc
        if cleaned["name"] in seen:
            raise TargetError(f"{line_no}번째 줄: 이름이 중복된다 ({cleaned['name']})")
        seen.add(cleaned["name"])
        rows.append(cleaned)
    if not rows:
        raise TargetError("CSV에 대상이 없다")
    return rows
