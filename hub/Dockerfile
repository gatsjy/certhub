# syntax=docker/dockerfile:1
#
# 인증서 배포 허브 이미지 (웹 화면 + Ansible 배포 엔진)
#
# 빌드 위치는 프로젝트 최상위 폴더다 (hub/ 와 poc/ 를 함께 담는다).
#   docker build -f hub/Dockerfile -t certhub:<날짜> .
#
# 폐쇄망: 인터넷이 되는 PC에서 빌드한 뒤 이미지를 파일로 옮긴다 (최상위 README.md 참고).

# ansible-core 2.16 과 2.21 을 모두 돌릴 수 있는 Python 3.12 (아래 ANSIBLE_CORE_SPEC 참고).
# Debian 판(trixie)도 고정한다. 다음 Debian 으로 넘어가면 OpenSSH·OpenSSL 기본값이 바뀌므로 다시 시험한다.
ARG PYTHON_VERSION=3.12
FROM python:${PYTHON_VERSION}-slim-trixie

# 배포 엔진(ansible-core) 버전. 시험한 버전대로 고정한다.
#   기본 2.21.x: 대상 Linux 서버에 Python 3.9 이상이 있어야 한다 (RHEL/Rocky 9, Ubuntu 22.04+, Debian 11+).
#   Python 3.8 이하 대상(CentOS/RHEL 7, RHEL/Rocky 8, Ubuntu 20.04 이하, Debian 10 이하)이 있으면:
#     --build-arg "ANSIBLE_CORE_SPEC=ansible-core>=2.16,<2.17"
#   (2.16 은 대상 Python 2.7, 3.6 이상을 지원하지만 보안 수정이 끝난 버전이다.)
ARG ANSIBLE_CORE_SPEC="ansible-core>=2.21,<2.22"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    TZ=Asia/Seoul

# openssl: 플레이북의 사전 검사, PFX 생성, 제공 인증서 확인
# openssh-client: Linux 대상 접속
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl openssh-client \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app/hub

COPY hub/requirements.txt ./requirements.txt
# pywinrm 0.5: WinRM 인증서의 내부 CA 를 REQUESTS_CA_BUNDLE 로 받는 동작을 확인한 버전.
# requests·urllib3 는 pywinrm 이 쓰는 HTTP 묶음이다. 하한은 시험한 이미지의 버전이다.
# 설치된 버전 목록은 이미지 안 /app/installed-packages.txt 에 남긴다.
RUN pip install -r requirements.txt "${ANSIBLE_CORE_SPEC}" "pywinrm>=0.5,<0.6" "requests>=2.34" "urllib3>=2.8" \
 && pip freeze > /app/installed-packages.txt

ENV ANSIBLE_COLLECTIONS_PATH=/usr/share/ansible/collections
COPY poc/requirements.yml /tmp/ansible-requirements.yml
RUN ansible-galaxy collection install -r /tmp/ansible-requirements.yml -p /usr/share/ansible/collections \
 && ansible-galaxy collection list >> /app/installed-packages.txt \
 && rm /tmp/ansible-requirements.yml

# 실행 계정: 고정 UID 10001 (SSH 키 파일 소유자를 이 UID 로 맞춘다)
# setuid/setgid 비트는 모두 지운다 (su, passwd, mount, ssh-keysign 따위. 허브는 쓰지 않는다).
# compose.yaml 의 no-new-privileges 와 겹치지만, compose 없이 docker run 으로 띄워도 권한을 올릴 길을 남기지 않는다.
RUN useradd --uid 10001 --user-group --create-home --home-dir /home/certhub --shell /usr/sbin/nologin certhub \
 && install -d -o certhub -g certhub -m 700 /data /home/certhub/.ssh /home/certhub/.ansible \
 && find / -xdev -type f -perm /6000 -exec chmod a-s {} +

# 프로그램과 플레이북. 필요한 파일만 골라 담는다 (시험용 키·인벤토리가 이미지에 들어가지 않게).
COPY hub/app ./app
COPY poc/ansible.cfg poc/deploy.yml poc/requirements.yml /app/poc/
COPY poc/tasks /app/poc/tasks
COPY poc/roles /app/poc/roles

ENV CERTHUB_DATA_DIR=/data \
    CERTHUB_ANSIBLE_DIR=/app/poc

USER certhub
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/login', timeout=4)"]

# 자동 점검과 배포 상태가 프로세스 안에 있으므로 프로세스는 하나다 (app.serve 는 worker 1개로만 띄운다).
# 종료 신호(docker compose stop·restart·up -d, live-restore 가 꺼진 Docker 의 서버 재부팅)를 받으면 화면을 연 채로
# 새 배포를 받지 않고, 이미 시작한 플레이북을 CERTHUB_SHUTDOWN_TIMEOUT(기본 45초)까지 기다린 뒤 기록하고 끝낸다.
# 기다리는 동안 SIGTERM 을 다시 받아도(stop 을 다시 함) 계속 기다린다. 강제로 끝내려면 SIGINT
# (docker compose kill -s SIGINT certhub). compose 의 init(tini)은 신호를 python 에만 넘기고, 플레이북은 따로 세션으로
# 띄우므로 기다리는 동안 계속 돈다. 기다리는 동안에도 HEALTHCHECK 는 통과한다.
# 시작을 거부하면(설정·키 문제) 종료 코드 3 으로 끝난다.
CMD ["python", "-m", "app.serve", "--host", "0.0.0.0", "--port", "8000"]
