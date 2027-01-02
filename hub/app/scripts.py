"""배포 스크립트: nginx·Apache·IIS 와 방식이 다른 리눅스 서버(Tomcat 키스토어, 합친 파일 따위)에 쓴다.

스크립트는 허브 서버의 폴더(CERTHUB_SCRIPTS_DIR, Docker 에서는 compose.yaml 옆 scripts/)에 있는 .sh 파일이다. 대상
서버에서 root 로 돌기 때문에 화면에서는 올리거나 고칠 수 없다. 그 폴더에 쓸 수 있는 사람(허브 서버 관리자)만 넣고
고친다. 화면 사용자는 스크립트를 고르고, 스크립트가 머리말에 선언한 값만 정해진 범위 안에서 넣는다.

머리말 (주석. 순서는 화면에 보이는 순서다):

    # certhub-title: Tomcat 키스토어
    # certhub-param: KEYSTORE path dirs=/etc/tomcat/,/opt/tomcat/conf/ ext=.p12 | 키스토어 파일 | 도움말
    # certhub-param: SERVICE choice values=tomcat,tomcat9 default=tomcat | 다시 시작할 서비스
    # certhub-param: ALIAS text default=tomcat | 인증서 별칭
    # certhub-param: STORE_PASS secret | 키스토어 암호

값의 종류: path (dirs 아래의 파일. 시스템 파일·폴더는 dirs 에 적어도 안 된다), choice (values 가운데 하나),
text (짧은 글자), secret (접속 계정 화면에 넣어 둔 '스크립트 암호'의 이름). optional 을 붙이면 비울 수 있다.

스크립트는 대상에서 이렇게 돈다 (poc/roles/cert_script): `bash script.sh deploy`, 실패하면 `bash script.sh rollback`.
값은 환경 변수 P_이름, 암호는 파일 경로 P_이름_FILE 로 받는다. 파일은 저장할 때마다 새로 읽으므로 허브를 다시 켤
필요가 없다. 한 배포는 시작할 때의 내용으로 끝까지 돈다 (models.DeploymentScript).

파일과 따로, 관리자가 화면에서 스크립트마다 정하는 것이 있다 (Setting. 저장은 script_settings.py): 쓸지 말지, 값의
기본값, 제한 시간, 새 인증서를 기다리는 시간. 기본값도 머리말이 정한 범위 안에서만 받으므로, 이 설정으로는 파일이
할 수 있는 일이 넓어지지 않는다.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path

MAX_BYTES = 64 * 1024
# 폴더에서 읽는 파일 수. 넘으면 이름 순서로 앞의 것만 읽는다
MAX_FILES = 100
VALUE_MAX = 200
# 새 인증서가 나오기를 기다리는 시간(초). 설정이 없을 때의 값은 poc/roles/cert_script 의 기본과 같다 (RETRY_DELAY 마다 40번)
VERIFY_WAIT = 120
RETRY_DELAY = 3
# 관리자가 정할 수 있는 범위(초). 제한 시간을 넘기면 플레이북을 끝내므로 되돌리기(rollback)도 하지 못한다. 그래서 제한
# 시간은 기다리는 시간보다 RUN_ROOM 이상 길어야 한다 (스크립트를 돌리고 되돌릴 시간)
RUN_TIMEOUT_RANGE = (60, 7200)
VERIFY_WAIT_RANGE = (10, 1800)
RUN_ROOM = 120

KINDS = ("path", "choice", "text", "secret")
_FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,59}\.sh\Z")
_PARAM_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,30}\Z")
_EXT_RE = re.compile(r"^\.[A-Za-z0-9]{1,16}\Z")
# 맨 앞에 '-' 를 받지 않는다: 스크립트가 명령의 인자로 쓸 때 옵션으로 읽힌다
_VALUE_RE = re.compile(rf"^[A-Za-z0-9._@:/+][A-Za-z0-9._@:/+-]{{0,{VALUE_MAX - 1}}}\Z")
_PATH_RE = re.compile(r"^/[A-Za-z0-9._/\-]+\Z")
_HEADER_RE = re.compile(r"^#\s*certhub-(?P<key>[a-z]+)\s*:\s*(?P<value>.*?)\s*$")


class ScriptError(ValueError):
    """머리말이나 파일이 잘못됐다. 문구는 화면에 그대로 보인다."""


@dataclass(frozen=True)
class Param:
    name: str
    kind: str
    label: str
    help: str = ""
    dirs: tuple[str, ...] = ()
    ext: tuple[str, ...] = ()
    values: tuple[str, ...] = ()
    default: str = ""  # 비운 칸에 쓰는 값. 관리자가 정한 것이 있으면 그것 (apply)
    optional: bool = False
    file_default: str = ""  # 머리말에 적힌 기본값


@dataclass(frozen=True)
class Setting:
    """관리자가 스크립트 하나에 정한 것. None 과 없는 기본값은 '정하지 않음'이다 (허브와 머리말의 값을 쓴다)."""

    enabled: bool = True
    defaults: Mapping[str, str] = field(default_factory=dict)  # {값 이름: 기본값}
    run_timeout: int | None = None
    verify_wait: int | None = None
    rev: int = 0  # 저장할 때마다 는다. 그사이 다른 사람이 바꿨는지 본다
    by: str = ""
    at: datetime | None = None


@dataclass(frozen=True)
class Script:
    name: str
    title: str
    content: str
    sha256: str
    params: tuple[Param, ...] = ()
    modified: datetime | None = None
    problem: str | None = None  # 쓸 수 없는 까닭. 있으면 고르거나 배포할 수 없다
    setting: Setting = field(default_factory=Setting)
    unfit: tuple[str, ...] = ()  # 정한 기본값이 지금 머리말에 맞지 않아 쓰지 않는 값의 이름


def valid_name(name) -> bool:
    return isinstance(name, str) and bool(_FILE_RE.match(name))


def bad_segments(path: str) -> bool:
    """빈 칸('//' 이나 끝의 '/'), '.', '..' 이 있는가."""
    return any(part in ("", ".", "..") for part in path.split("/")[1:])


def _parse_param(text: str, forbidden) -> Param:
    spec, *rest = (part.strip() for part in text.split("|", 2))
    words = spec.split()
    if len(words) < 2:
        raise ScriptError(f"certhub-param 은 '이름 종류 | 라벨' 꼴이어야 한다 ({text[:60]})")
    name, kind, *options = words
    if not _PARAM_RE.match(name):
        raise ScriptError(f"값 이름은 영문 대문자·숫자·_ 만 쓴다 ({name[:60]})")
    if kind not in KINDS:
        raise ScriptError(f"{name}: 종류는 {', '.join(KINDS)} 중 하나여야 한다 ({kind[:60]})")
    given = {"name": name, "kind": kind, "label": (rest[0] if rest else "") or name,
             "help": rest[1] if len(rest) > 1 else ""}
    allowed = {"path": ("dirs", "ext"), "choice": ("values", "default"), "text": ("default",), "secret": ()}[kind]
    for option in options:
        key, sep, value = option.partition("=")
        if option == "optional" and kind != "choice":
            given["optional"] = True
        elif sep and key in allowed and value:
            given[key] = value if key == "default" else tuple(v for v in value.split(",") if v)
        else:
            raise ScriptError(f"{name}: {kind} 에 쓸 수 없는 항목이다 ({option[:60]})")
    param = Param(**given)
    if kind == "path":
        if not param.dirs:
            raise ScriptError(f"{name}: path 에는 dirs=/폴더/ 가 있어야 한다")
        for folder in param.dirs:
            inner = folder[:-1] if folder.endswith("/") else folder
            # /etc, /opt 처럼 이름이 하나뿐인 폴더는 너무 넓다
            if not folder.endswith("/") or not _PATH_RE.match(folder) or bad_segments(inner) or inner.count("/") < 2:
                raise ScriptError(f"{name}: dirs 는 두 단계 이상인 절대 경로이고 '/' 로 끝나야 한다 ({folder[:60]})")
            if forbidden(inner):
                raise ScriptError(f"{name}: dirs 에 시스템 폴더를 쓸 수 없다 ({folder[:60]})")
        for ext in param.ext:
            if not _EXT_RE.match(ext):
                raise ScriptError(f"{name}: ext 는 .p12 처럼 점으로 시작해야 한다 ({ext[:60]})")
    if kind == "choice":
        if not param.values:
            raise ScriptError(f"{name}: choice 에는 values=하나,둘 이 있어야 한다")
        for value in param.values:
            if not _VALUE_RE.match(value):
                raise ScriptError(f"{name}: values 에 쓸 수 없는 글자가 있다 ({value[:60]})")
        if param.default and param.default not in param.values:
            raise ScriptError(f"{name}: default 가 values 에 없다 ({param.default[:60]})")
    if kind == "text" and param.default and not _VALUE_RE.match(param.default):
        raise ScriptError(f"{name}: default 에 쓸 수 없는 글자가 있다 ({param.default[:60]})")
    return replace(param, file_default=param.default)


def parse(name: str, content: str, *, forbidden, modified: datetime | None = None) -> Script:
    """스크립트 내용에서 머리말을 읽는다. 틀린 곳이 있어도 오류를 내지 않고 problem 에 적는다.

    forbidden(path): 어떤 설정으로도 쓸 수 없는 경로인가 (targets._never).
    """
    # 윈도우에서 고친 파일도 받는다. 대상의 bash 는 \r 과 BOM 을 읽지 못한다
    content = content.removeprefix("\ufeff").replace("\r\n", "\n")
    title, params, problem = name, [], None
    try:
        for line in content.split("\n"):
            match = _HEADER_RE.match(line)
            if match is None:
                continue
            key, value = match["key"], match["value"]
            if key == "title":
                title = value[:80] or name
            elif key == "param":
                param = _parse_param(value, forbidden)
                if any(p.name == param.name for p in params):
                    raise ScriptError(f"{param.name}: 같은 이름의 값이 두 번 있다")
                params.append(param)
            else:
                raise ScriptError(f"모르는 머리말이다 (certhub-{key[:40]})")
        # 암호는 P_이름_FILE 로 간다. 같은 이름의 값이 있으면 화면에서 넣은 값이 암호 파일 경로로 조용히 바뀐다
        plain = {p.name for p in params if p.kind != "secret"}
        for param in params:
            if param.kind == "secret" and f"{param.name}_FILE" in plain:
                raise ScriptError(f"{param.name}_FILE: 암호 {param.name} 의 파일 경로(P_{param.name}_FILE)와 겹친다. 다른 이름을 쓸 것")
        if "\x00" in content or "\r" in content:
            raise ScriptError("글자 파일이 아니다")
        code = [line for line in content.split("\n") if not line.lstrip().startswith("#")]
        for word in ("deploy", "rollback"):
            if not any(word in line for line in code):
                raise ScriptError(f"{word} 를 처리하는 곳이 없다. 첫 인자가 deploy 일 때와 rollback 일 때를 모두 적을 것")
    except ScriptError as exc:
        problem, params = str(exc), []
    return Script(
        name=name, title=title, content=content.replace("\x00", ""), params=tuple(params), modified=modified,
        sha256=hashlib.sha256(content.encode("utf-8", "replace")).hexdigest(), problem=problem,
    )


def _broken(name: str, problem: str) -> Script:
    return Script(name=name, title=name, content="", sha256="", problem=problem)


def read(folder: Path, name: str, *, forbidden) -> Script | None:
    """폴더에서 스크립트 하나를 읽는다. 파일이 없거나 이름이 맞지 않으면 None."""
    if not valid_name(name):
        return None
    path = folder / name
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            return _broken(name, "보통 파일이 아니다 (링크나 폴더는 쓰지 않는다)")
        with open(path, "rb") as fh:
            data = fh.read(MAX_BYTES + 1)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return _broken(name, f"읽을 수 없다. 파일 권한을 확인할 것 ({exc.strerror or type(exc).__name__})")
    if len(data) > MAX_BYTES:
        return _broken(name, f"너무 크다 ({MAX_BYTES // 1024}KB 까지)")
    try:
        content = data.decode("utf-8")
    except UnicodeDecodeError:
        return _broken(name, "UTF-8 로 저장한 파일이 아니다")
    modified = datetime.fromtimestamp(info.st_mtime, timezone.utc).replace(tzinfo=None)
    return parse(name, content, forbidden=forbidden, modified=modified)


def names(folder: Path) -> list[str]:
    """폴더에 있는 .sh 파일 이름 (이름 순서). 쓸 수 없는 이름도 넣는다: 화면이 까닭과 함께 보여 준다.

    폴더가 없거나 읽을 수 없으면 빈 목록 (읽을 수 없는 까닭은 folder_problem).
    """
    try:
        with os.scandir(folder) as entries:
            found = [e.name for e in entries if e.name.endswith(".sh") and not e.name.startswith(".")]
    except OSError:
        return []
    # UTF-8 이 아닌 이름(윈도우에서 압축한 한글 이름)은 리눅스에서 깨진 글자로 읽힌다. 그대로 두면 답을 만들다
    # 오류가 나서 스크립트 화면과 대상 양식이 모두 열리지 않는다
    return sorted(n.encode("utf-8", "backslashreplace").decode("utf-8") for n in found)[:MAX_FILES]


def folder_problem(folder: Path) -> str | None:
    """폴더를 읽을 수 없는 까닭. 폴더가 없는 것은 스크립트를 쓰지 않는 것이므로 문제가 아니다."""
    try:
        os.scandir(folder).close()
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"스크립트 폴더를 읽을 수 없다. 폴더 권한을 확인할 것 ({exc.strerror or type(exc).__name__})"
    return None


def read_all(folder: Path, *, forbidden) -> list[Script]:
    """폴더의 모든 스크립트. 쓸 수 없는 것도 까닭과 함께 넣는다."""
    found = []
    for name in names(folder):
        if not valid_name(name):
            found.append(_broken(name, "파일 이름은 영문·숫자·-·_ 만 쓴다 (60자까지, .sh)"))
        elif (script := read(folder, name, forbidden=forbidden)) is not None:
            found.append(script)
    return found


def check_value(param: Param, value: str, *, forbidden, secret_name) -> str:
    """값 하나를 검사해 돌려준다. 비어 있으면 기본값. 틀리면 ScriptError ('라벨: 까닭')."""
    value = value.strip() or param.default
    if not value:
        if param.optional:
            return ""
        raise ScriptError(f"{param.label}: 값이 필요하다")
    shown = value if len(value) <= 80 else value[:80] + "…"
    if param.kind == "secret":
        # 암호가 아니라 접속 계정 화면에 넣어 둔 '스크립트 암호'의 이름이다
        if not secret_name(value):
            raise ScriptError(f"{param.label}: 접속 계정 화면에 있는 스크립트 암호의 이름이어야 한다")
        return value
    if param.kind == "choice":
        if value not in param.values:
            raise ScriptError(f"{param.label}: {', '.join(param.values)} 중 하나여야 한다 ({shown})")
        return value
    if param.kind == "text":
        if not _VALUE_RE.match(value):
            raise ScriptError(
                f"{param.label}: 영문·숫자와 ._@:/+- 만 쓴다. '-' 로 시작할 수 없고 {VALUE_MAX}자까지다 ({shown})"
            )
        return value
    if len(value) > VALUE_MAX or not _PATH_RE.match(value) or bad_segments(value):
        raise ScriptError(f"{param.label}: '//', '.', '..' 이 없는 절대 경로여야 한다 ({shown})")
    if forbidden(value):
        raise ScriptError(f"{param.label}: 시스템 파일·폴더라 쓸 수 없다 ({shown})")
    if not any(value.startswith(folder) for folder in param.dirs):
        raise ScriptError(f"{param.label}: {', '.join(param.dirs)} 안이어야 한다 ({shown})")
    if param.ext and not value.lower().endswith(tuple(e.lower() for e in param.ext)):
        raise ScriptError(f"{param.label}: 파일 이름 끝이 {', '.join(param.ext)} 가운데 하나여야 한다 ({shown})")
    return value


def apply(script: Script, setting: Setting, *, forbidden, secret_name) -> Script:
    """관리자가 정한 것을 입힌 스크립트. 파일을 고쳐 기본값이 머리말에 맞지 않게 됐으면 머리말의 기본값을 쓴다 (unfit)."""
    params, unfit = [], []
    for param in script.params:
        value = setting.defaults.get(param.name, "")
        if value:
            try:
                param = replace(param, default=check_value(param, value, forbidden=forbidden, secret_name=secret_name))
            except ScriptError:
                unfit.append(param.name)
        params.append(param)
    return replace(script, params=tuple(params), setting=setting, unfit=tuple(unfit))
