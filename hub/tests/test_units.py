import dataclasses
import os
import signal
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest
import yaml
from cryptography.exceptions import InvalidTag

from app import crypto, deployer
from app.targets import TargetError, clean, parse_csv


def test_encrypt_roundtrip_and_tamper(tmp_path):
    key = crypto.load_or_create_key(tmp_path / "k")
    assert crypto.load_or_create_key(tmp_path / "k") == key
    blob = crypto.encrypt(key, b"secret", b"aad")
    assert b"secret" not in blob
    assert crypto.decrypt(key, blob, b"aad") == b"secret"
    with pytest.raises(InvalidTag):
        crypto.decrypt(key, blob, b"other-aad")
    with pytest.raises(InvalidTag):
        crypto.decrypt(key, blob[:-1] + bytes([blob[-1] ^ 1]), b"aad")


def test_password_hash():
    stored = crypto.hash_password("correct horse")
    assert crypto.verify_password("correct horse", stored)
    assert not crypto.verify_password("wrong", stored)
    assert not crypto.verify_password("x", "garbage")


def test_target_clean_defaults():
    t = clean({"name": "web1.example.internal", "type": "nginx",
               "cert_path": "/etc/nginx/ssl/a.pem", "key_path": "/etc/nginx/ssl/a.key"})
    assert t["host"] == "web1.example.internal"
    assert t["port"] == 443 and t["stage"] == 1
    assert t["params"]["cert_service"] == "nginx"
    assert t["params"]["cert_test_cmd"] == "nginx -t"


_PATHS = {"cert_path": "/etc/nginx/ssl/a.pem", "key_path": "/etc/nginx/ssl/a.key"}


@pytest.mark.parametrize("fields", [
    {"name": "bad name", "type": "nginx", "cert_path": "/a", "key_path": "/b"},
    {"name": "a.b", "type": "tomcat"},
    {"name": "a.b", "type": "nginx", "cert_path": "relative.pem", "key_path": "/b"},
    {"name": "a.b", "type": "nginx", **_PATHS, "cert_test_cmd": "{{ evil }}"},
    {"name": "a.b", "type": "nginx", **_PATHS, "port": "70000"},
    {"name": "a.b", "type": "iis"},
    {"name": "a.b", "type": "iis", "iis_site": "{% x %}"},
    {"name": "a.b", "type": "iis", "iis_site": "Site{#x"},
    {"name": "a.b", "type": "nginx", **_PATHS, "cert_test_cmd": "nginx -t {# x #}"},
])
def test_target_clean_rejects(fields):
    with pytest.raises(TargetError):
        clean(fields)


def test_csv_reports_line_number():
    text = ("name,type,cert_path,key_path,iis_site\n"
            "w1.x,nginx,/etc/nginx/ssl/a.pem,/etc/nginx/ssl/a.key,\nw2.x,iis,,,\n")
    with pytest.raises(TargetError, match="3번째 줄"):
        parse_csv(text)


def test_csv_duplicate_rejected():
    text = "name,type,iis_site\nw1.x,iis,Site\nw1.x,iis,Site\n"
    with pytest.raises(TargetError, match="중복"):
        parse_csv(text)


def test_inventory_linux(settings):
    snap = {"name": "w1.x", "host": "10.0.0.1", "port": 8443, "type": "apache",
            "params": {"cert_path": "/a", "key_path": "/b", "cert_service": "httpd",
                       "cert_test_cmd": "apachectl configtest"}}
    inv = deployer.build_inventory(settings, snap, {"username": "deploy", "secret": "sudo-pw"})
    host = inv["all"]["children"]["apache"]["hosts"]["w1.x"]
    assert host["ansible_host"] == "10.0.0.1" and host["verify_port"] == 8443
    assert host["ansible_user"] == "deploy" and host["ansible_become_password"] == "sudo-pw"
    assert "ansible_connection" not in host
    assert inv["all"]["hosts"]["localhost"]["ansible_connection"] == "local"


def test_inventory_windows(settings):
    snap = {"name": "win.x", "host": "10.0.0.2", "port": 443, "type": "iis",
            "params": {"iis_site": "Default Web Site", "pfx_legacy": True}}
    inv = deployer.build_inventory(settings, snap, {"username": "svc", "secret": "pw"})
    host = inv["all"]["children"]["iis"]["hosts"]["win.x"]
    assert host["ansible_connection"] == "winrm" and host["ansible_port"] == 5986
    assert host["ansible_winrm_server_cert_validation"] == "validate"
    assert host["ansible_password"] == "pw" and host["pfx_legacy"] is True


class _UnsafeLoader(yaml.SafeLoader):
    """Ansible 처럼 !unsafe 를 읽는다 (시험용: 묶음을 ("unsafe", 값) 으로 돌려준다).

    글자 하나에 붙은 !unsafe 는 거부한다: ansible-core 2.19 부터 그 값을 숫자나 참/거짓으로 바꿔 읽는다.
    """


def _read_unsafe(loader, node):
    assert not isinstance(node, yaml.ScalarNode), node.value
    read = loader.construct_mapping if isinstance(node, yaml.MappingNode) else loader.construct_sequence
    return ("unsafe", read(node, deep=True))


_UnsafeLoader.add_constructor("!unsafe", _read_unsafe)


@pytest.mark.parametrize("kind, password_key", [("nginx", "ansible_become_password"),
                                                ("iis", "ansible_password")])
def test_inventory_marks_credentials_unsafe(settings, kind, password_key):
    """접속 계정·암호는 Ansible 이 템플릿으로 해석하지 않게 !unsafe 로 적는다.

    '{#' 같은 템플릿 문자가 들어 있으면 Ansible 이 오류를 내면서 그 인벤토리 줄(암호)을 출력에 찍었다.
    """
    params = ({"cert_path": "/a", "key_path": "/b", "cert_service": "nginx", "cert_test_cmd": "nginx -t"}
              if kind == "nginx" else {"iis_site": "Default Web Site"})
    snap = {"name": "w1.x", "host": "10.0.0.1", "port": 443, "type": kind, "params": params}
    cred = {"username": "u{#4", "secret": "P{#w-Secret 9 '\"{{x}}"}  # 시험용 값
    text = deployer.inventory_yaml(settings, snap, cred)
    mark, host = yaml.load(text, Loader=_UnsafeLoader)["all"]["children"][kind]["hosts"]["w1.x"]
    assert mark == "unsafe"
    assert host[password_key] == cred["secret"] and host["ansible_user"] == cred["username"]
    assert host["ansible_host"] == "10.0.0.1" and host["verify_port"] == 443


@pytest.mark.parametrize("secret", ["0123", "12345678", "1_000", "12:30", "2026-12-30", "yes", "null", "~", "1.5", "=", " x "])
@pytest.mark.parametrize("kind, password_key", [("nginx", "ansible_become_password"), ("iis", "ansible_password")])
def test_inventory_keeps_number_like_passwords_as_text(settings, kind, password_key, secret):
    params = ({"cert_path": "/a", "key_path": "/b", "cert_service": "nginx", "cert_test_cmd": "nginx -t"}
              if kind == "nginx" else {"iis_site": secret})
    snap = {"name": "w1.x", "host": "10.0.0.1", "port": 443, "type": kind, "params": params}
    text = deployer.inventory_yaml(settings, snap, {"username": secret, "secret": secret})
    _, host = yaml.load(text, Loader=_UnsafeLoader)["all"]["children"][kind]["hosts"]["w1.x"]
    assert (host[password_key], host["ansible_user"], host.get("iis_site", secret)) == (secret,) * 3


@pytest.mark.parametrize("kind", ["nginx", "iis"])
def test_inventory_marks_every_db_value_unsafe(settings, kind):
    """주소·경로·서비스·설정 검사 명령·IIS 사이트도 !unsafe 로 적는다. 배포 전 확인이 템플릿을 막지만, 그것을 거치지 않은
    값이 허브 서버(Ansible 을 돌리는 곳)에서 lookup 따위로 실행되지 않게 한 겹 더 막는다. 템플릿으로 남기는 값은
    localhost 의 ansible_python_interpreter 뿐이다."""
    evil = "{{ lookup('pipe', 'id') }}"
    params = ({"cert_path": evil, "key_path": evil, "cert_service": evil, "cert_test_cmd": evil}
              if kind == "nginx" else {"iis_site": evil, "pfx_legacy": False})
    snap = {"name": "w1.x", "host": evil, "port": 443, "type": kind, "params": params}
    text = deployer.inventory_yaml(settings, snap, None)
    inv = yaml.load(text, Loader=_UnsafeLoader)
    mark, host = inv["all"]["children"][kind]["hosts"]["w1.x"]
    assert mark == "unsafe"
    keys = ("cert_path", "key_path", "cert_service", "cert_test_cmd") if kind == "nginx" else ("iis_site",)
    for key in ("ansible_host", *keys):
        assert host[key] == evil, key
    assert inv["all"]["hosts"]["localhost"]["ansible_python_interpreter"] == "{{ ansible_playbook_python }}"


class _FakePlaybook:
    """subprocess.Popen 대역. communicate 를 부를 때마다 steps 에서 하나씩 꺼내
    (종료 코드, stdout, stderr) 를 돌려주거나, 예외면 일으킨다. 부른 순서를 calls 에 남긴다."""

    # 진짜 프로세스 번호와 겹치지 않는 값 (실수로 진짜 os.killpg 에 넘어가도 아무것도 죽이지 않는다)
    pid = 2**31 - 1

    def __init__(self, steps):
        self.steps = list(steps)
        self.calls = []
        self.returncode = None
        self.inventory = None

    def popen(self, cmd, **kwargs):
        self.calls.append(("popen", kwargs))
        self.inventory = Path(cmd[cmd.index("-i") + 1]).read_text(encoding="utf-8")
        return self

    def communicate(self, timeout=None):
        self.calls.append(("communicate", timeout))
        step = self.steps.pop(0)
        if isinstance(step, BaseException):
            # returncode 가 붙은 예외: 플레이북이 끝나 거둔 직후에 난 오류
            self.returncode = getattr(step, "returncode", self.returncode)
            raise step
        self.returncode = step[0]
        return step[1], step[2]

    def kill(self):
        self.calls.append(("kill",))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.calls.append(("exit",))


_NGINX_SNAP = {"name": "w1.x", "host": "10.0.0.1", "port": 443, "type": "nginx",
               "params": {"cert_path": "/a", "key_path": "/b", "cert_service": "nginx",
                          "cert_test_cmd": "nginx -t"}}


def _run_playbook(settings, tmp_path, cred=None, snap=_NGINX_SNAP):
    return deployer._run_ansible(
        settings, snap, cred, tmp_path / "fullchain.pem", tmp_path / "key.pem", tmp_path
    )


@pytest.mark.parametrize("code, ok", [(0, True), (2, False)])
def test_ansible_run_writes_unsafe_inventory(settings, tmp_path, monkeypatch, code, ok):
    """실제 실행 경로(_run_ansible)가 !unsafe 인벤토리를 쓰고, 출력을 받아 오고, 끝나면 지운다."""
    fake = _FakePlaybook([(code, b"PLAY RECAP\r\n", b"[WARNING]: x\n")])
    monkeypatch.setattr(deployer.subprocess, "Popen", fake.popen)
    assert _run_playbook(settings, tmp_path, {"username": "deploy", "secret": "S{#x"}) == (
        ok, "PLAY RECAP\n[WARNING]: x\n"
    )
    assert "ansible_become_password: S{#x\n" in fake.inventory and "w1.x: !unsafe" in fake.inventory
    kwargs = fake.calls[0][1]
    assert kwargs["stdout"] == subprocess.PIPE and kwargs["stderr"] == subprocess.PIPE
    assert kwargs["start_new_session"] is deployer._POSIX
    assert fake.calls[1:] == [("communicate", settings.run_timeout), ("exit",)]
    assert not list(tmp_path.glob("inventory-*"))


def test_ansible_missing_reported(settings, tmp_path, monkeypatch):
    def missing(cmd, **kwargs):
        raise FileNotFoundError(cmd[0])

    monkeypatch.setattr(deployer.subprocess, "Popen", missing)
    ok, log = _run_playbook(settings, tmp_path)
    assert not ok and "ansible-playbook 명령을 찾을 수 없다" in log
    assert not list(tmp_path.glob("inventory-*"))


def test_ansible_unexpected_error_still_stops_playbook(settings, tmp_path, monkeypatch):
    """출력을 받다가 예기치 못한 오류가 나도 플레이북을 끝내고 인벤토리를 지운다."""
    fake = _FakePlaybook([RuntimeError("boom")])
    monkeypatch.setattr(deployer.subprocess, "Popen", fake.popen)
    monkeypatch.setattr(deployer, "_POSIX", False)
    with pytest.raises(RuntimeError):
        _run_playbook(settings, tmp_path)
    assert fake.calls[1:] == [("communicate", settings.run_timeout), ("kill",), ("exit",)]
    assert not list(tmp_path.glob("inventory-*"))


def test_kst_format():
    from datetime import datetime, timezone

    from app.timefmt import fmt

    # DB 값(시간대 없는 UTC) 15:30 -> 한국 시간 다음 날 00:30
    assert fmt(datetime(2026, 12, 9, 15, 30)) == "2026-12-10 00:30 KST"
    assert fmt(datetime(2026, 12, 9, 15, 30, tzinfo=timezone.utc), with_time=False) == "2026-12-10"
    assert fmt(None) == "-"


_PLAY_OUT = "PLAY [사전 검사] ***\nTASK [필수 변수 확인] ***\n"
_PLAY_ERR = "[WARNING]: 경고 한 줄\n"


def _timeout(stdout=None, stderr=None):
    return subprocess.TimeoutExpired(["ansible-playbook"], 30, output=stdout, stderr=stderr)


def _fake_platform(monkeypatch, fake, posix):
    """가짜 플레이북을 리눅스(가짜 /proc 에 플레이북만 있다) 또는 윈도우에서 돌리는 것처럼 둔다."""
    if posix:
        _FakeProcs({fake.pid: [b"S", 1, fake.pid]}).install(monkeypatch, fake)
    else:
        monkeypatch.setattr(deployer.subprocess, "Popen", fake.popen)
        monkeypatch.setattr(deployer, "_POSIX", False)


@pytest.mark.parametrize("posix", [True, False], ids=["linux", "windows"])
@pytest.mark.parametrize("steps, shown", [
    # 끝낸 뒤 다시 받으면 처음부터의 출력이 모두 온다 (bytes)
    ([_timeout(b"PLAY"), (-9, _PLAY_OUT.encode(), _PLAY_ERR.encode())], _PLAY_OUT + _PLAY_ERR),
    # 글자 중간에서 잘린 출력 ('한' 3바이트 중 2바이트): 잘린 글자만 �, 나머지는 그대로
    ([_timeout(), (-9, _PLAY_OUT.encode() + "한".encode()[:2], _PLAY_ERR.encode())],
     _PLAY_OUT + "\ufffd" + _PLAY_ERR),
    # 줄바꿈은 \n 으로 맞춘다
    ([_timeout(), (-9, _PLAY_OUT.replace("\n", "\r\n").encode(), b"")], _PLAY_OUT),
    # 출력 없음
    ([_timeout(), (-9, b"", b"")], ""),
], ids=["bytes", "cut", "crlf", "empty"])
def test_ansible_timeout_log_is_readable(settings, tmp_path, monkeypatch, steps, shown, posix):
    """플레이북이 제한 시간을 넘기면 끝내고, 그때까지의 출력과 오류 출력을 읽을 수 있는 글자로 남긴다.

    끝낸 뒤 남은 출력은 리눅스에서는 _DRAIN_TIMEOUT 까지만 기다려 받는다. 윈도우는 받은 출력이 통로가
    닫혀야 나오므로 끝까지 기다린다 (subprocess.run 과 같다).
    """
    fake = _FakePlaybook(steps)
    _fake_platform(monkeypatch, fake, posix)
    assert _run_playbook(settings, tmp_path) == (False, f"제한 시간(30초) 초과.\n{shown}")
    stop = [] if posix else [("kill",)]
    assert fake.calls[1:] == [
        ("communicate", settings.run_timeout), *stop,
        ("communicate", deployer._DRAIN_TIMEOUT if posix else None), ("exit",),
    ]
    assert not list(tmp_path.glob("inventory-*"))


@pytest.mark.parametrize("left, shown", [
    ((_PLAY_OUT.encode(), _PLAY_ERR.encode()), _PLAY_OUT + _PLAY_ERR), ((None, None), ""),
])
def test_ansible_timeout_output_wait_is_bounded_on_linux(settings, tmp_path, monkeypatch, left, shown):
    """리눅스: 묶음 밖 프로세스가 출력 통로를 쥐고 있으면, 그때까지 받은 데까지만 남기고 멈추지 않는다."""
    fake = _FakePlaybook([_timeout(), _timeout(*left)])
    _fake_platform(monkeypatch, fake, True)
    assert _run_playbook(settings, tmp_path) == (False, f"제한 시간(30초) 초과.\n{shown}")
    assert not list(tmp_path.glob("inventory-*"))


@pytest.mark.parametrize("posix", [True, False], ids=["linux", "windows"])
def test_reaped_playbook_is_not_signalled(settings, tmp_path, monkeypatch, posix):
    """플레이북이 끝나 허브가 거둔 뒤에 오류가 나면 아무 신호도 보내지 않는다.

    거둔 번호는 다른 프로세스가 다시 받을 수 있어, 그 번호로 멈추거나 끝내면 엉뚱한 프로세스가 다친다.
    """
    error = RuntimeError("boom")
    error.returncode = 0
    fake = _FakePlaybook([error])
    _fake_platform(monkeypatch, fake, posix)
    sent = []
    monkeypatch.setattr(deployer, "_signal", lambda *args, **kwargs: sent.append(args))
    with pytest.raises(RuntimeError):
        _run_playbook(settings, tmp_path)
    assert sent == [] and fake.calls[1:] == [("communicate", settings.run_timeout), ("exit",)]
    assert not list(tmp_path.glob("inventory-*"))


_STOP, _KILL = 19, 9


class _FakeProcs:
    """가짜 /proc 와 신호. procs: 번호 -> [상태, 부모 번호, 묶음 번호(, 시작 시각)].

    시작 시각을 주지 않으면 번호와 같은 값으로 둔다.
    멈춤 신호(SIGSTOP)는 바로 듣지 않는다: 받은 뒤 stop_delay[번호] 번 더 읽힐 때까지는 돌다가 멈추고,
    멈추는 순간 forks[번호] 의 자식을 띄운다(하던 포크를 마치고 멈춘다). vanish 의 번호는 신호를 받기 전에
    스스로 끝나 사라진다. SIGKILL 을 받으면 좀비가 된다. 묶음 신호는 그 묶음의 프로세스 모두에 간다.
    reuse[n] 은 n 번째 목록을 돌려준 직후에 바뀌는 프로세스들이다 (끝나 거둬진 번호를 새 프로세스가 받는다).
    """

    def __init__(self, procs, forks=None, stop_delay=None, vanish=(), reuse=None, max_scans=1000):
        self.procs = {pid: self._entry(pid, info) for pid, info in procs.items()}
        self.forks = dict(forks or {})
        self.stop_delay = dict(stop_delay or {})
        self.vanish = set(vanish)
        self.reuse = dict(reuse or {})
        self.stopping = set()
        self.sent = []
        self.scans = 0
        self.max_scans = max_scans

    @staticmethod
    def _entry(pid, info):
        return list(info) if len(info) > 3 else [*info, pid]

    def install(self, monkeypatch, playbook):
        monkeypatch.setattr(deployer.subprocess, "Popen", playbook.popen)
        monkeypatch.setattr(deployer, "_POSIX", True)
        monkeypatch.setattr(deployer, "_read_stat", self.read_stat)
        monkeypatch.setattr(deployer, "_list_pids", self.list_pids)
        monkeypatch.setattr(deployer, "os", types.SimpleNamespace(
            **{**vars(os), "kill": self.kill, "killpg": self.killpg}))
        monkeypatch.setattr(deployer, "signal", types.SimpleNamespace(SIGKILL=_KILL, SIGSTOP=_STOP))

    def kill(self, pid, sig):
        self.sent.append(("kill", pid, sig))
        self._deliver([pid] if pid in self.procs else [], sig)

    def killpg(self, pgid, sig):
        self.sent.append(("killpg", pgid, sig))
        self._deliver([pid for pid, info in self.procs.items() if info[2] == pgid], sig)

    def _deliver(self, pids, sig):
        for pid in [pid for pid in pids if pid in self.vanish]:
            del self.procs[pid]
        pids = [pid for pid in pids if pid in self.procs]
        if not pids:
            raise ProcessLookupError
        for pid in pids:
            if sig == _KILL:
                self.procs[pid][0] = b"Z"
                self.stopping.discard(pid)
            elif sig == _STOP and self.procs[pid][0] not in (b"T", b"Z"):
                self.stopping.add(pid)

    def read_stat(self, pid):
        if pid in self.stopping:
            if self.stop_delay.get(pid, 0) > 0:
                self.stop_delay[pid] -= 1
            else:
                self.stopping.discard(pid)
                self.procs[pid][0] = b"T"
                for child, info in self.forks.pop(pid, []):
                    self.procs[child] = self._entry(child, info)
        info = self.procs.get(pid)
        return None if info is None else tuple(info)

    def list_pids(self):
        self.scans += 1
        assert self.scans <= self.max_scans, "멈추지 않는 프로세스를 끝없이 기다린다"
        listed = list(self.procs)
        for pid, info in self.reuse.pop(self.scans, {}).items():
            self.stopping.discard(pid)
            self.procs[pid] = self._entry(pid, info)
        return listed

    def signals(self, sig):
        return [(kind, pid) for kind, pid, s in self.sent if s == sig]


def test_ansible_timeout_stops_process_tree_on_linux(settings, tmp_path, monkeypatch):
    """리눅스: 시간 초과 때 플레이북의 프로세스 트리를 위에서부터 모두 멈추고(SIGSTOP), 아래부터
    끝낸다(SIGKILL). 묶음 대표(플레이북, 워커)는 묶음째 끝낸다.

    Ansible 워커는 새 세션(setsid)이나 새 묶음(setpgid)을 만들어 플레이북의 묶음을 벗어난다.
    멈춤 신호를 늦게 듣고 그사이 자식(ssh)을 띄운 워커, 신호 전에 끝난 자식, 좀비, 부모를 잃은 같은 묶음
    프로세스(고아), 먼저 끝나 거둬진 워커 묶음에 남은 고아를 모두 처리하고, 상관없는 프로세스는 건드리지 않는다.
    """
    fake = _FakePlaybook([_timeout(), (-9, b"out", b"")])
    root = fake.pid
    procs = _FakeProcs(
        {
            root: [b"S", 1, root],
            11: [b"S", root, 11],    # 워커 (setsid)
            12: [b"R", root, 12],    # 워커 (setpgid): 멈춤 신호를 늦게 듣고, 그사이 ssh(22)를 띄운다
            13: [b"S", root, root],  # 신호를 받기 전에 끝나 사라진다 (끝낼 때는 건너뛴다)
            14: [b"Z", root, root],  # 이미 끝나 거둬지기를 기다리는 자식
            15: [b"S", root, 15],    # 워커 (setsid): 신호를 받기 전에 끝나 거둬진다
            21: [b"S", 11, 11],      # 워커 11 의 ssh
            31: [b"S", 1, 11],       # 워커 11 묶음의 고아 (부모가 먼저 끝났다)
            35: [b"S", 1, 15],       # 거둬진 워커 15 묶음의 고아 (묶음 신호로만 닿는다)
            41: [b"S", 1, 41],       # 상관없는 프로세스
        },
        forks={12: [(22, [b"S", 12, 12])]},
        stop_delay={12: 2},
        vanish={13, 15},
    )
    procs.install(monkeypatch, fake)
    assert _run_playbook(settings, tmp_path) == (False, "제한 시간(30초) 초과.\nout")
    assert fake.calls[0][1]["start_new_session"] is True and ("kill",) not in fake.calls
    assert [pid for _, pid in procs.signals(_STOP)] == [root, 11, 12, 13, 14, 15, 21, 22]
    assert procs.signals(_KILL) == [
        ("kill", 22), ("kill", 21), ("killpg", 15), ("kill", 14), ("killpg", 12), ("killpg", 11),
        ("killpg", root),
    ]
    assert {pid for pid, info in procs.procs.items() if info[0] != b"Z"} == {41}
    assert 41 not in [pid for _, pid, _ in procs.sent]
    # 모두 멈춘 것을 확인한 다음 목록에 새 자식이 없을 때 바로 끝낸다 (제한 시간까지 기다리지 않는다)
    assert procs.scans == 5
    assert fake.calls[1:] == [
        ("communicate", settings.run_timeout), ("communicate", deployer._DRAIN_TIMEOUT), ("exit",),
    ]
    assert not list(tmp_path.glob("inventory-*"))


@pytest.mark.parametrize("leader", [False, True], ids=["member", "leader"])
def test_ansible_timeout_skips_number_taken_over_by_other_process(settings, tmp_path, monkeypatch, leader):
    """찾은 자식이 끝나, 아직 멈추지 않은 부모가 거둔 번호를 상관없는 프로세스가 받아도 그 프로세스와
    그 자식에는 신호를 보내지 않는다 (시작 시각이 달라 다른 프로세스로 본다).
    """
    fake = _FakePlaybook([_timeout(), (-9, b"", b"")])
    root = fake.pid
    procs = _FakeProcs(
        {
            root: [b"S", 1, root],
            11: [b"R", root, 11],                     # 워커: 멈춤 신호를 늦게 듣는다
            21: [b"S", 11, 21 if leader else 11],     # 워커의 ssh: 찾은 뒤 끝나 워커가 거둔다
        },
        stop_delay={11: 3},
        reuse={3: {
            21: [b"S", 1, 21, 9_000_001],             # 상관없는 프로세스가 번호 21 을 받는다 (새 묶음 대표)
            51: [b"S", 21, 21, 9_000_002],            # 그 프로세스의 자식
        }},
    )
    procs.install(monkeypatch, fake)
    assert _run_playbook(settings, tmp_path) == (False, "제한 시간(30초) 초과.\n")
    assert [pid for _, pid in procs.signals(_STOP)] == [root, 11, 21]  # 21 은 끝나기 전 그 ssh 였다
    assert procs.signals(_KILL) == [("killpg", 11), ("killpg", root)]
    assert procs.procs[21][0] == b"S" and procs.procs[51][0] == b"S"


def test_ansible_timeout_does_not_wait_forever_for_stuck_process(settings, tmp_path, monkeypatch):
    """멈춤 신호를 듣지 못하는 프로세스(디스크 대기 등)가 있어도 _STOP_TIMEOUT 뒤에 모두 끝낸다."""
    fake = _FakePlaybook([_timeout(), (-9, b"", b"")])
    root = fake.pid
    procs = _FakeProcs({root: [b"S", 1, root], 11: [b"D", root, 11]}, stop_delay={11: 10**9})
    procs.install(monkeypatch, fake)
    monkeypatch.setattr(deployer, "_STOP_TIMEOUT", 0.05)
    assert _run_playbook(settings, tmp_path) == (False, "제한 시간(30초) 초과.\n")
    assert procs.signals(_KILL) == [("killpg", 11), ("killpg", root)]
    assert procs.procs[11][0] == b"Z"


@pytest.mark.parametrize("broken", ["_list_pids", "_kill_tree"])
def test_ansible_timeout_kills_playbook_even_if_tree_walk_fails(settings, tmp_path, monkeypatch, broken):
    """프로세스 트리를 찾거나 끝내다 예기치 못한 오류가 나도 플레이북의 묶음은 끝내고 인벤토리를 지운다."""
    fake = _FakePlaybook([_timeout()])
    root = fake.pid
    procs = _FakeProcs({root: [b"S", 1, root]})
    procs.install(monkeypatch, fake)

    def fail(*args):
        raise RuntimeError("boom")

    monkeypatch.setattr(deployer, broken, fail)
    with pytest.raises(RuntimeError):
        _run_playbook(settings, tmp_path)
    assert procs.sent == [("kill", root, _STOP), ("killpg", root, _KILL)]
    assert not list(tmp_path.glob("inventory-*"))


@pytest.mark.parametrize("group", [False, True], ids=["process", "group"])
@pytest.mark.parametrize("error", [ProcessLookupError, PermissionError])
def test_signal_ignores_finished_or_foreign_process(monkeypatch, group, error):
    """이미 끝났거나(ProcessLookupError) 건드릴 수 없는(PermissionError) 프로세스는 넘어간다."""
    called = []

    def send(kind):
        def raise_error(pid, sig):
            called.append((kind, pid, sig))
            raise error
        return raise_error

    monkeypatch.setattr(deployer, "os", types.SimpleNamespace(
        **{**vars(os), "kill": send("kill"), "killpg": send("killpg")}))
    deployer._signal(123, 9, group=group)
    assert called == [("killpg" if group else "kill", 123, 9)]


# 실제 /proc/<번호>/stat 의 상태 뒤 값들 (부모 번호, 묶음 번호, ... 22번째 시작 시각 123456, ...)
_STAT_TAIL = (b" 77 4321 4321 0 -1 4194560 2370 0 0 0 30 5 0 0 20 0 2 0 123456 30000000 5000"
              b" 18446744073709551615 1 1 0 0 0 0 0 16781312 2 0 0 0 17 3 0 0 0 0 0 0 0 0 0 0 0 0 0\n")


@pytest.mark.parametrize("stat, parsed", [
    (b"4321 (ansible-playboo) S" + _STAT_TAIL, (b"S", 77, 4321, 123456)),
    (b"55 (a) b (c) R" + _STAT_TAIL, (b"R", 77, 4321, 123456)),  # 이름에 공백·괄호
    (b"56 () Z" + _STAT_TAIL, (b"Z", 77, 4321, 123456)),
    (b"57 (x) T 1 57 57 0", None),  # 시작 시각이 없다
    (b"58 (x) S" + _STAT_TAIL.replace(b" 123456 ", b" x "), None),
    (b"garbage", None),
])
def test_parse_proc_stat(stat, parsed):
    assert deployer._parse_stat(stat) == parsed


def _uptime() -> float:
    with open("/proc/uptime", encoding="ascii") as f:
        return float(f.read().split()[0])


@pytest.mark.skipif(not os.path.exists("/proc/self/stat"), reason="리눅스 /proc 가 필요하다")
def test_read_stat_of_real_processes():
    """실제 /proc 에서 읽은 값이 맞는 자리에서 나온다 (상태, 부모, 묶음, 시작 시각).

    시작 시각은 부팅 뒤 지난 시간(클럭 틱)이다. 자식을 띄우기 바로 전과 바로 뒤에 읽은 /proc/uptime
    사이에 있어야 하고, 자식이 끝나 좀비가 된 뒤에도(아직 거두지 않음) 그대로다.
    """
    state, ppid, pgrp, started = deployer._read_stat(os.getpid())
    assert (state, ppid, pgrp) == (b"R", os.getppid(), os.getpgrp()) and started > 0
    tick = os.sysconf("SC_CLK_TCK")
    before = _uptime()
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], start_new_session=True)
    after = _uptime()
    try:
        info = deployer._read_stat(child.pid)
        assert info[1:3] == (os.getpid(), child.pid)
        assert before - 0.02 <= info[3] / tick <= after + 0.02, (before, info[3], after)
        assert child.pid in deployer._list_pids()
        child.kill()
        deadline = time.monotonic() + 10
        while deployer._read_stat(child.pid)[0] != b"Z":
            assert time.monotonic() < deadline
            time.sleep(0.01)
        assert deployer._read_stat(child.pid)[3] == info[3]
    finally:
        child.kill()
        child.wait()


def _fake_playbook_command(tmp_path, monkeypatch, body):
    """PATH 앞에 가짜 ansible-playbook (파이썬 스크립트) 을 둔다."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    script = bin_dir / "ansible-playbook"
    script.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")


def _start_timeout_when_ready(monkeypatch, tmp_path, *names):
    """가짜 플레이북이 준비를 마친 뒤(names 파일을 모두 만든 뒤)부터 제한 시간이 흐르게 한다.

    허브는 Popen 이 돌아온 뒤부터 제한 시간을 잰다. 그래서 준비될 때까지 Popen 이 돌아오지 않게 한다. 컴퓨터가
    바빠 준비가 늦어도, 출력을 찍기 전이나 자식을 띄우기 전에 시간 초과가 나지 않는다.
    돌려주는 목록에는 준비를 마친 시각이 들어간다.
    """
    real_popen, ready_at = subprocess.Popen, []

    def popen(*args, **kwargs):
        proc = real_popen(*args, **kwargs)
        deadline = time.monotonic() + 60
        while not all((tmp_path / name).exists() for name in names):
            if proc.poll() is not None or time.monotonic() > deadline:
                proc.kill()
                pytest.fail("가짜 플레이북이 준비를 마치지 못했다")
            time.sleep(0.02)
        ready_at.append(time.monotonic())
        return proc

    monkeypatch.setattr(deployer.subprocess, "Popen", popen)
    return ready_at


def _running(pid):
    """아직 끝나지 않은 프로세스인가. 끝났지만 부모가 거두지 않은 것(좀비)은 끝난 것으로 본다."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return False
    return stat.rpartition(")")[2].split()[0] not in ("Z", "X")


@pytest.mark.skipif(os.name != "posix", reason="프로세스 트리 종료는 리눅스(운영 Docker)에서만 쓴다")
def test_ansible_timeout_stops_whole_process_tree(settings, tmp_path, monkeypatch):
    """실제 프로세스: 시간 초과 때 플레이북이 띄운 프로세스를 모두 끝내, 허브가 '실패'로 적은 뒤에는
    아무 작업도 이어지지 않는다.

    가짜 플레이북은 Ansible 처럼 워커를 포크하고, 워커는 새 세션(os.setsid, Ansible 기본)이나 새 묶음
    (os.setpgid, WORKER_SESSION_ISOLATION 끔)을 만든 뒤 표준 입출력을 /dev/null 로 돌리고 ssh 역할 자식을
    띄운다. 부모를 잃은 고아(셸이 띄우고 바로 끝나 부모가 바뀐 프로세스)도 플레이북 묶음과 워커 묶음마다
    하나씩 둔다. 저마다 프로세스 번호를 파일로 남기고, 그대로 두면 60초 동안 산다.
    """
    names = [f"{worker}-{what}" for worker in ("setsid", "setpgid") for what in ("worker", "child", "orphan")]
    names.append("playbook-orphan")
    _fake_playbook_command(tmp_path, monkeypatch, f"""
import os, subprocess, time
os.chdir({str(tmp_path)!r})
def note(name, text=""):
    with open(name, "w") as file:
        file.write(str(text))
def orphan(name):
    subprocess.Popen(["sh", "-c", f"sleep 60 & echo $! > {{name}}"]).wait()
for detach in ("setsid", "setpgid"):
    if os.fork() == 0:
        os.setsid() if detach == "setsid" else os.setpgid(0, 0)
        devnull = os.open(os.devnull, os.O_RDWR)
        for fd in (0, 1, 2):
            os.dup2(devnull, fd)
        note(f"{{detach}}-worker", os.getpid())
        note(f"{{detach}}-child", subprocess.Popen(["sleep", "60"]).pid)
        orphan(f"{{detach}}-orphan")
        note(f"{{detach}}-ready")
        time.sleep(60)
        os._exit(0)
orphan("playbook-orphan")
print("PLAY [인증서 배포] ***", flush=True)
note("playbook-ready")
time.sleep(60)
""")
    ready_at = _start_timeout_when_ready(monkeypatch, tmp_path, "setsid-ready", "setpgid-ready", "playbook-ready")
    settings = dataclasses.replace(settings, run_timeout=1)
    ok, log = _run_playbook(settings, tmp_path)
    took = time.monotonic() - ready_at[0]
    pids = {name: int((tmp_path / name).read_text()) for name in names}
    try:
        # SIGKILL 을 받은 프로세스가 사라지기까지 잠깐 걸릴 수 있다. 살아남은 것은 기다려도 그대로 있다.
        deadline = time.monotonic() + 10
        while (left := [name for name, pid in pids.items() if _running(pid)]) and time.monotonic() < deadline:
            time.sleep(0.05)
    finally:
        for pid in filter(_running, pids.values()):
            os.kill(pid, signal.SIGKILL)
    assert left == []
    assert not ok and log == "제한 시간(1초) 초과.\nPLAY [인증서 배포] ***\n"
    assert took < 30


@pytest.mark.skipif(os.name != "posix", reason="프로세스 트리 종료는 리눅스(운영 Docker)에서만 쓴다")
def test_ansible_timeout_does_not_hang_on_escaped_process(settings, tmp_path, monkeypatch):
    """실제 프로세스: 트리와 묶음을 모두 벗어난 프로세스(데몬)가 출력 통로를 60초 동안 쥐고 있어도
    기다리다 멈추지 않고, 받은 데까지 남긴다."""
    pid_file = tmp_path / "escaped.pid"
    _fake_playbook_command(tmp_path, monkeypatch, f"""
import subprocess, time
subprocess.Popen(["sh", "-c", "sleep 60 & echo $! > {pid_file}"], start_new_session=True).wait()
print("PLAY [인증서 배포] ***", flush=True)
open({str(tmp_path / "ready")!r}, "w").close()
time.sleep(60)
""")
    ready_at = _start_timeout_when_ready(monkeypatch, tmp_path, "ready")
    monkeypatch.setattr(deployer, "_DRAIN_TIMEOUT", 0.5)
    settings = dataclasses.replace(settings, run_timeout=1)
    try:
        ok, log = _run_playbook(settings, tmp_path)
        took = time.monotonic() - ready_at[0]
    finally:
        if pid_file.exists():
            os.kill(int(pid_file.read_text()), signal.SIGKILL)
    assert not ok and log == "제한 시간(1초) 초과.\nPLAY [인증서 배포] ***\n"
    assert took < 30
