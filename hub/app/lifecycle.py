"""허브 종료 정리: 자동 점검을 멈추고 돌던 배포를 정리한다 (deployer.shutdown).

운영(python -m app.serve)은 종료 신호를 받으면 화면을 연 채로 먼저 shutdown_hub 를 부른다 (serve.HubServer).
uvicorn 을 직접 쓰거나 dev_server.py 로 띄우면 FastAPI lifespan 이 부른다. 이때는 화면이 이미 닫혀 있다.
serve 가 이미 정리했으면 lifespan 의 호출은 첫 결과를 바로 돌려준다.
"""
from __future__ import annotations

import contextlib
from typing import AsyncIterator

from fastapi import FastAPI
from starlette.concurrency import run_in_threadpool

from . import deployer


def shutdown_hub(app: FastAPI) -> str:
    """자동 점검을 멈추고 deployer.shutdown 의 결과('idle' | 'drained' | 'forced')를 돌려준다. 여러 번 불러도 된다."""
    stop = getattr(app.state, "monitor_stop", None)
    if stop is not None:
        stop.set()
    return deployer.shutdown(app.state.settings.shutdown_timeout)


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """FastAPI(lifespan=...). 시작할 때 할 일은 없다 (create_app 이 한다). 끝날 때 정리를 스레드에서 기다린다."""
    yield
    await run_in_threadpool(shutdown_hub, app)
