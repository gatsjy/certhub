"""운영 실행: python -m app.serve --host 0.0.0.0 --port 8000 (Docker 이미지의 CMD).

uvicorn 을 그대로 쓰되, 종료 신호(SIGTERM·SIGINT)를 받으면 화면을 연 채로 먼저 허브를 정리한다
(lifecycle.shutdown_hub: 새 배포·다시 배포·점검을 막고, 이미 시작한 플레이북을 CERTHUB_SHUTDOWN_TIMEOUT 초까지
기다린다). uvicorn 은 정리가 끝난 뒤에 접속을 닫는다. uvicorn 을 직접 쓰면 접속을 먼저 닫고 정리한다.
- 첫 신호: 정리를 시작한다. 그동안 화면은 '허브가 종료 중이다' 안내와 함께 계속 열린다.
- 정리가 끝나기 전 SIGINT (터미널의 Ctrl+C 두 번째, docker compose kill -s SIGINT certhub): 더 기다리지 않고 돌던
  플레이북을 강제로 끝내고 기록한다.
- 정리가 끝나기 전 다시 온 SIGTERM 은 강제로 끝내지 않는다. Docker 는 docker compose stop·restart·down·up -d 를
  다시 할 때마다 SIGTERM 을 보낸다. 기다리다 지쳐 같은 명령을 다시 한 것으로 플레이북을 복구 단계 없이 끊지 않는다.
  로그에 강제로 끝내는 방법만 남긴다.
- 정리가 끝난 뒤에는 uvicorn 그대로다 (처리 중인 요청을 최대 5초 기다린 뒤 끝낸다).
허브는 프로세스 하나로만 띄운다 (자동 점검과 배포 상태가 프로세스 안에 있다). 허브가 시작하지 않으면
(설정·키 문제, 포트 사용 중) 종료 코드 3 으로 끝난다.
"""
from __future__ import annotations

import argparse
import logging
import signal
import sys
import threading
from types import FrameType
from typing import Any

import uvicorn
from fastapi import FastAPI

from . import deployer, lifecycle, logsetup

log = logging.getLogger("certhub.serve")

# 정리가 끝난 뒤 처리 중인 요청을 기다리는 시간(초). 넘으면 끊는다.
HTTP_GRACE_SECONDS = 5
# 허브가 시작하지 못했을 때의 종료 코드 (uvicorn 과 create_app 의 시작 거부와 같다)
STARTUP_FAILURE = 3
# 정리하는 동안 SIGTERM 을 다시 받았을 때 남기는 안내
REPEAT_SIGNAL_NOTICE = (
    "허브가 종료 중이다. 돌던 배포 묶음을 CERTHUB_SHUTDOWN_TIMEOUT 초까지 기다린다. 기다리지 않고 강제로 끝내려면 "
    "SIGINT 를 보낼 것 (docker compose kill -s SIGINT certhub). 강제로 끝내면 플레이북이 복구 단계 없이 끊긴다"
)


class HubServer(uvicorn.Server):
    """종료 신호를 받으면 화면을 연 채로 허브를 정리한 뒤 uvicorn 에 신호를 넘기는 서버.

    uvicorn 은 신호 처리기로 handle_exit 를 단다 (Server.capture_signals). 처리기는 메인 스레드에서 돌므로
    잠금을 잡거나 스레드를 띄우지 않고 Event 만 켠다. 정리는 'shutdown' 스레드가, 다시 온 SIGTERM 의 안내는
    'shutdown-notice' 스레드가 남긴다.
    """

    def __init__(self, config: uvicorn.Config, app: FastAPI | None = None) -> None:
        super().__init__(config)
        self.app = app  # create_app 이 만든 앱. main() 은 uvicorn 이 앱을 만들 때 채운다
        self._exit_signal: int | None = None
        self._exit_requested = threading.Event()
        self._drained = threading.Event()
        self._repeat_signal = threading.Event()  # 정리하는 동안 SIGINT 가 아닌 신호를 다시 받았다
        self._watcher: threading.Thread | None = None

    def handle_exit(self, sig: int, frame: FrameType | None) -> None:
        if self._drained.is_set():
            super().handle_exit(sig, frame)  # 정리가 끝났다: uvicorn 그대로 (Ctrl+C 두 번이면 바로 끝낸다)
        elif self._exit_signal is None:
            self._exit_signal = sig
            self._exit_requested.set()
        elif sig == signal.SIGINT:
            deployer.request_force()  # 일부러 보낸 강제 종료 (Ctrl+C 두 번째, docker compose kill -s SIGINT)
        else:
            self._repeat_signal.set()  # stop·restart·down·up -d 를 다시 했다: 기다리기를 이어 간다

    def run(self, sockets: Any = None) -> None:
        self.start_watcher()
        return super().run(sockets=sockets)

    def start_watcher(self) -> threading.Thread:
        if self._watcher is None:
            self._watcher = threading.Thread(target=self._watch, name="shutdown", daemon=True)
            self._watcher.start()
            threading.Thread(target=self._notice_repeats, name="shutdown-notice", daemon=True).start()
        return self._watcher

    def _notice_repeats(self) -> None:
        """정리하는 동안 다시 온 SIGTERM 마다 강제로 끝내는 방법을 로그에 남긴다. 정리가 끝나면 그친다."""
        while not self._drained.is_set():
            if self._repeat_signal.wait(0.5) and not self._drained.is_set():
                self._repeat_signal.clear()
                log.warning(REPEAT_SIGNAL_NOTICE)

    def _watch(self) -> None:
        self._exit_requested.wait()
        try:
            if self.app is not None:  # 앱을 만들기 전에 온 신호면 uvicorn 이 lifespan 으로 정리한다
                log.info("종료 신호를 받았다. 허브를 정리한다: %s", lifecycle.shutdown_hub(self.app))
        except Exception:
            log.exception("허브 종료 정리 중 오류")
        finally:
            self._drained.set()
            super().handle_exit(self._exit_signal, None)


def config_kwargs(host: str, port: int) -> dict:
    """uvicorn.Config 에 넘길 값. 나머지는 uvicorn 기본값 그대로다: 프록시 헤더는 127.0.0.1·::1 에서 온 것만 믿고
    (로그인 감사 기록과 로그인 차례가 접속 주소를 쓴다), 로그 설정은 uvicorn 의 것이다 (허브 로그는 create_app 의
    logsetup 이 따로 단다)."""
    return {
        "host": host,
        "port": port,
        "factory": True,
        "workers": 1,
        "timeout_graceful_shutdown": HTTP_GRACE_SECONDS,
    }


def build_config(app_factory: Any, host: str, port: int, **extra: Any) -> uvicorn.Config:
    return uvicorn.Config(app_factory, **config_kwargs(host, port), **extra)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m app.serve", description="인증서 배포 허브 실행")
    parser.add_argument("--host", default="127.0.0.1", help="받을 주소 (기본 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="받을 포트 (기본 8000)")
    args = parser.parse_args(argv)
    server: HubServer | None = None

    def factory() -> FastAPI:
        from .main import create_app

        app = create_app()
        server.app = app
        return app

    # 앱은 uvicorn 이 로그 설정(dictConfig)을 마친 뒤에 만든다 (factory). 먼저 만들면 create_app 이 단 허브 로그
    # 처리기(logsetup)를 uvicorn 의 로그 설정이 닫는다.
    config = build_config(factory, args.host, args.port)
    logsetup.setup()
    server = HubServer(config)
    try:
        server.run()
    except KeyboardInterrupt:  # Ctrl+C: 정리를 마친 뒤 uvicorn 이 신호를 다시 일으킨다
        pass
    if not server.started:
        sys.exit(STARTUP_FAILURE)


if __name__ == "__main__":
    main()
