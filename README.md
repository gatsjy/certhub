# 인증서 배포 허브 — Docker 운영

웹 화면에 인증서를 올리면 등록된 서버(Linux nginx·apache, Windows IIS, 스크립트로 Tomcat 같은 다른 Linux 서버)에 단계별로 배포하고 검증한다.

| 파일·폴더 | 내용 |
|---|---|
| [docs/](docs/index.html) | 소개 페이지 (정적 HTML) |
| [hub/](hub/README.md) | 허브 웹 앱: 기능, 사용 순서, 화면(서버별 상태), 환경 변수, 점검·알림 |
| [poc/](poc/README.md) | 허브가 대상마다 실행하는 Ansible 플레이북. **대상 서버 쪽 준비**(배포 계정, sudo, WinRM)도 여기 |
| [scripts/](scripts/README.md) | nginx·apache·IIS 와 방식이 다른 Linux 서버용 배포 스크립트. 예시 2개(Tomcat 키스토어, 인증서와 키를 합친 파일)와 만드는 법 |
| `hub/Dockerfile`, `compose.yaml`, `.env.example` | Docker 운영 파일 (이 문서) |
| [SSL-자동갱신-가이드.md](SSL-자동갱신-가이드.md), [인증서-배포-허브-설계.md](인증서-배포-허브-설계.md) | 조사 자료, 설계 |

## 구성

- 컨테이너 1개 `certhub`: 웹 화면(HTTP 8000), 배포 실행(Ansible), 자동 점검
- 허브의 상태는 네 곳에 있다. 무엇을 어떻게 백업하는지는 6단계
  - 허브 서버의 데이터 폴더 `/data/certhub` (컨테이너 `/data`, `.env` 의 `CERTHUB_HOST_DATA_DIR`): DB(백업), `master.key`(DB 와 따로 백업·보관), `session.key`(백업하지 않는다. 없으면 시작할 때 새로 만든다). 폴더를 통째로 복사·스냅샷하면 두 키가 DB 와 한 덩어리로 담기므로 6단계 방법으로 백업한다
  - 허브 서버의 `/appl/certhub/secrets/` 폴더 → 컨테이너 `/run/certhub/secrets` (읽기 전용): Linux 대상 접속 키, `known_hosts`, (선택) 내부 CA
  - 허브 서버의 `/appl/certhub/scripts/` 폴더 → 컨테이너 `/run/certhub/scripts` (읽기 전용): 배포 스크립트. 고친 내용은 여기에만 있다
  - 허브 서버의 `/appl/certhub/.env`(설정, 메일 암호)와 (있으면) `compose.override.yaml`. `compose.yaml` 도 이 폴더에 둔다
- 컨테이너 안 실행 계정은 UID 10001 (root 아님). 루트 파일시스템 읽기 전용, 추가 권한 없음, 프로세스 512개 제한
- 임시 공간은 크기를 제한한 메모리 파일시스템: `/tmp` 64MB, Ansible 작업 공간 128MB. 배포 중 개인키 임시 파일은 `/dev/shm`
- 메모리: 대기 약 80MB, 동시에 배포하는 1대마다 약 100MB 더 (5대 동시 시험에서 최대 약 490MiB). `CERTHUB_BATCH_SIZE` 를 키우면 그만큼 늘고, 프로세스도 1대마다 약 10개씩 늘어 512개 한도에 가까워진다 (5대 동시에 58개). 컨테이너 메모리 제한은 일부러 두지 않았다. 배포 도중 한도에 걸려 강제 종료되면 대상이 반쯤 바뀐 채 남기 때문이다. 허브 서버는 2GB 이상 권장
- 화면·로그 시간은 한국 시간(KST)

## HTTPS 없음 — 꼭 읽을 것

허브 화면은 HTTP로만 열린다. 그래서 다음이 **암호화되지 않은 채** 관리자 PC와 허브 사이를 지난다.

- 로그인 암호와 세션 쿠키
- 접속 계정 화면에 넣는 암호 (Windows 관리자 계정 암호, sudo 암호)
- 업로드하는 인증서 개인키

이 구간을 엿볼 수 있는 사람은 와일드카드 개인키로 모든 내부 서비스를 가장할 수 있고, 대상 서버의 관리자 권한도 얻는다. 그래서 기본 설정은 **허브 서버 안(127.0.0.1)에서만 화면을 열고, 관리자 PC는 SSH 터널로 접속**하는 것이다. HTTPS를 설정하지 않아도 이 구간은 SSH가 암호화한다.

### SSH 터널로 접속 (기본)

관리자 PC(Windows 10 이상은 `ssh` 기본 포함)에서:

```
ssh -N -L 8000:127.0.0.1:8000 <계정>@<허브 서버>
```

창을 열어 둔 채 브라우저에서 `http://certhub.localhost:8000` 을 연다 (권장. Chrome, Edge, Firefox 는 `*.localhost` 를 이 PC 로 연결한다. 위 `ssh` 명령은 그대로다). 허브 서버 sshd 의 `AllowTcpForwarding` 이 꺼져 있으면 안 된다.

- 까닭: 브라우저는 쿠키를 포트로 나누지 않는다. `http://127.0.0.1:8000` 으로 열면 같은 브라우저로 `127.0.0.1` 의 다른 포트에 여는 웹 서비스(다른 SSH 터널, 개발 서버 등)도 허브 세션 쿠키를 받는다. `certhub.localhost` 로 열면 쿠키가 그 이름에만 간다.
- 그 서비스가 쿠키로 허브에 양식을 보내는 것은 CSRF 토큰이 막는다. 그러나 받은 쿠키를 허브에 그대로 보내는 것은 막지 못한다. 그 사용자가 로그아웃하거나 로그인 8시간이 지날 때까지 쓸 수 있다.
- `certhub.localhost` 가 열리지 않는 브라우저면 `http://127.0.0.1:8000` 을 쓰고, 로그인한 동안 같은 브라우저 프로필로 `127.0.0.1` 의 다른 웹 서비스를 열지 않는다.

터널만 쓸 계정은 셸과 다른 포워딩(유닉스 소켓 포워딩 포함)을 막아 둔다. 허브 서버 `/etc/ssh/sshd_config` 끝에 넣고 `sudo systemctl reload sshd` (Ubuntu 는 `ssh`):

```
Match Group certhub-tunnel
    AllowTcpForwarding local
    PermitOpen 127.0.0.1:8000
    AllowStreamLocalForwarding no
    X11Forwarding no
    AllowAgentForwarding no
    PermitTTY no
    ForceCommand /usr/sbin/nologin
```

이 그룹 계정은 위 명령을 글자 그대로(`127.0.0.1:8000`) 써야 한다. docker 그룹이나 sudo 에는 넣지 않는다.

### 화면을 네트워크에 열 때

`.env` 의 `CERTHUB_BIND` 를 관리 NIC 의 IP로 바꾸면 그 IP로 접속할 수 있다. 이것은 **접속할 수 있는 PC를 줄일 뿐, 도청과 변조는 막지 못한다** (같은 구간의 ARP 스푸핑 등). 이 주소로 로그인하면 로그인 암호와 세션 쿠키가 그대로 지나간다. 중간에 끼어든 사람은 화면에 스크립트를 끼워 넣어 그 사용자 권한으로 요청을 보낼 수도 있다. operator·admin 권한이면 대상 주소·접속 계정 변경, 허용 폴더 안의 인증서·개인키 파일 쓰기, 인증서 업로드·배포가 모두 되므로, 업로드와 접속 계정 등록만 터널로 해서는 개인키도 대상 서버도 지켜지지 않는다. 그래서 **NIC 주소로는 viewer 만 로그인하고, operator·admin 은 로그인을 포함한 모든 작업을 SSH 터널로 한다.**

이렇게 열면 포트가 NIC IP 에만 열린다. 터널은 `ssh -N -L 8000:<관리 NIC IP>:8000 <계정>@<허브 서버>` 로 열고, 터널 전용 계정의 `PermitOpen` 도 `<관리 NIC IP>:8000` 으로 바꾼다 (`127.0.0.1:8000` 으로는 연결이 거부된다).

- 접근 제한은 네트워크 방화벽에서 관리자 PC만 허용하는 식으로 한다. 허브 서버의 firewalld·ufw 규칙은 Docker가 연 포트에 적용되지 않을 수 있다.
- Docker Engine 28 이상을 쓴다. 28부터 같은 네트워크의 다른 서버가 컨테이너로 직접 들어오는 경로를 기본으로 막는다 ([Docker 28 릴리스 노트](https://docs.docker.com/engine/release-notes/28/), [설명 글](https://www.docker.com/blog/docker-engine-28-hardening-container-networking-by-default/)).
- 설치 후 허브와 같은 대역의 다른 서버에서 확인한다. 127.0.0.1 로 묶었거나 허용하지 않은 PC라면 `curl -m 3 http://<허브 IP>:8000/login` 이 실패해야 한다. 이 확인은 허브 IP 로 들어오는 경로(묶은 주소, 방화벽)만 본다. Docker 28 이 막는 "컨테이너 IP 로 바로 들어오는 경로"는 드러나지 않으므로 Docker 버전 확인을 대신하지 못한다. (선택) 그 경로까지 보려면 같은 대역의 시험 서버에서 `sudo ip route add <certhub_default 대역> via <허브 IP>` 뒤 `curl -m 3 http://<컨테이너 IP>:8000/login` 이 실패하는지 보고, `sudo ip route del <certhub_default 대역>` 으로 지운다 (대역과 컨테이너 IP 는 허브에서 `docker network inspect certhub_default`).

### 그 밖의 주의

- **docker 명령을 쓸 수 있는 계정(docker 그룹, sudo)은 허브 서버의 root 와 같다.** `ssh_key`(모든 Linux 대상의 배포 계정 키), `master.key`, DB를 모두 읽을 수 있다. docker 그룹에는 허브 관리자만 넣는다.
- 세션은 서명 쿠키이고, 허브는 화면을 열 때마다 DB 에서 그 사용자가 있는지, 사용 중지되지 않았는지, 역할과 세대값을 확인한다. 로그아웃, 암호 변경, 역할 변경, 사용 중지는 그 사용자의 모든 쿠키(다른 브라우저와 새어 나간 사본 포함)를 바로 무효로 만든다. 로그인은 8시간이 지나면 끝나고 쓰는 동안 늘어나지 않는다. 그 8시간 안에는 새어 나간 쿠키 사본도 쓸 수 있으므로, 노출이 의심되면 4단계의 "사용자 접근 끊기"를 끝까지(접근 끊기, 대상 설정 점검, 필요하면 접속 암호·개인키 교체) 한다.

## 1. 대상 서버 확인 → 이미지 종류 결정

### Linux: Python 버전

Ansible은 대상 Linux 서버의 Python으로 작업한다. 기본 이미지(ansible-core 2.21)는 대상에 **Python 3.9 이상**이 필요하다.

| 대상 OS 예 | 기본 Python | 기본 이미지 |
|---|---|---|
| CentOS·RHEL 7 | 2.7 | 안 됨 |
| RHEL·Rocky 8 | 3.6 | 안 됨 |
| Ubuntu 20.04 이하, Debian 10 이하 | 3.8 이하 | 안 됨 |
| RHEL·Rocky 9, Ubuntu 22.04 이상, Debian 11 이상 | 3.9 이상 | 됨 |

- 서버에 python3.9 이상을 따로 설치해 두었다면(예: RHEL 8 의 `python39`, `python3.11` 패키지) 기본 이미지로도 된다. Ansible이 `python3.14` ~ `python3.9`, `python3` 순으로 찾아 쓴다.
- 안 되는 서버가 한 대라도 있으면 ansible-core 2.16 으로 빌드한다 (대상 Python 2.7, 3.6 이상 지원). 2.16 은 보안 수정이 끝난 버전이라는 점은 감안한다.
- 2.16 은 이미지 빌드와 아래 "검증 범위"의 종단 시험 1(대상 1대), 최종 코드의 종단 시험(12-24: 단계마다 승인, sudo 암호 계정, 정상·강제 종료, 다시 배포)을 통과했다. 여러 대 동시 배포와 백업·복구 뒤 재배포(종단 시험 2·3)는 2.21 로만 했다. 2.16 으로 운영하면 시험 단계 대상으로 먼저 확인한다.

### Windows (IIS)

- PowerShell 5.1 과 `IISAdministration` 모듈이 필요하다. Windows Server 2016 이상은 기본으로 있다. 2012·2012 R2 는 WMF 5.1 을 설치하고 `IISAdministration` 모듈을 반입해 설치해야 한다. 이미지 종류(2.21/2.16)와 상관없다.
- 확인 (대상에서): `$PSVersionTable.PSVersion`, `Get-Module -ListAvailable IISAdministration`
- WinRM HTTPS(5986) 리스너 인증서에 허브가 접속할 이름이 들어 있어야 한다 (3단계 "Windows 대상").

## 2. 이미지 만들기 (인터넷 되는 PC)

Docker가 설치된 PC에서, 이 프로젝트 최상위 폴더에서:

```bash
# 기본 (대상 Python 3.9 이상)
docker build -f hub/Dockerfile -t certhub:2026.12.10 .

# Python 3.8 이하 대상이 있을 때
docker build -f hub/Dockerfile --build-arg "ANSIBLE_CORE_SPEC=ansible-core>=2.16,<2.17" -t certhub:2026.12.10 .

# 파일로 저장 (시험한 PC에서 약 80MB)과 지문
docker save -o certhub-2026.12.10.tar certhub:2026.12.10
sha256sum certhub-2026.12.10.tar > certhub-2026.12.10.tar.sha256
# Windows PowerShell 이면 아래 두 줄 (허브 서버의 sha256sum -c 가 읽는 형식. Get-FileHash 를 > 로 저장한 파일은 읽지 못한다)
#   $h = (Get-FileHash -Algorithm SHA256 certhub-2026.12.10.tar).Hash.ToLower()
#   [IO.File]::WriteAllText("$PWD\certhub-2026.12.10.tar.sha256", "$h  certhub-2026.12.10.tar`n")
```

- 태그는 날짜 등으로 매번 바꾼다. 되돌릴 때 이전 태그를 쓴다.
- 빌드 PC가 ARM(Apple 실리콘 등)이면 `--platform linux/amd64` 를 붙인다.
- 기반 이미지(Python 3.12, Debian 13)와 ansible-core(2.21.x), pywinrm(0.5.x), ansible.windows(3.9.2)는 시험한 버전대로 고정돼 있다. 웹 프레임워크 등 나머지는 `hub/requirements.txt`(requests·urllib3 는 `hub/Dockerfile`)의 하한(시험한 버전) 이상에서 빌드할 때 최신을 받는다 (FastAPI·Starlette·uvicorn·Jinja2·SQLAlchemy 등은 다음 주 버전으로 넘어가지 않게 막혀 있다). 다시 빌드했다면 이전 이미지와 버전 목록을 비교한다: `docker run --rm certhub:<태그> cat /app/installed-packages.txt`
- 프로그램 수정과 Debian 의 openssh·openssl 보안 수정은 이미지를 다시 빌드해야 들어간다. 빌드 PC 에서 `docker run --rm certhub:<태그> dpkg-query -W openssh-client openssl` 로 들어간 버전을 확인한다.
- 새 이미지로 하는 첫 배포는 시험 단계만 먼저 보낸다. "단계마다 승인 받기"(기본 켜짐)를 켠 채 "배포 시작"을 누르면 가장 낮은 단계(시험 단계)가 끝난 뒤 배포가 `승인 대기` 로 멈춘다 (단계가 하나뿐이면 멈추지 않는다). 그 대상들의 결과(배포 기록, 제공 인증서, 서비스 상태)를 확인한 뒤 배포 화면의 "다음 단계 진행"으로 다음 단계를 보내거나 "배포 중단"으로 끝낸다. 시험 서버 한 대만 먼저 보려면 버전 화면의 "배포 범위"에서 '고른 서버만'으로 그 한 대만 골라 배포하고, 확인한 뒤 '이 인증서를 쓰지 않는 서버만'으로 나머지를 보낸다 (방금 보낸 서버는 빠진다. [hub/README.md](hub/README.md) "사용 순서" 3·5).
- 이미지에는 비밀 파일이 들어가지 않는다 (`.dockerignore` 가 `.env`, `secrets/`, 키 파일, 데이터 폴더를 뺀다).

## 3. 허브 서버에 설치

### 준비 확인

- Linux x86_64, **Docker Engine 28 이상** (`docker version --format '{{.Server.Version}}'`), Docker Compose v2 이상 (`docker compose version`. v5 도 된다). 폐쇄망이면 Docker 설치 패키지도 반입한다.
- 부팅 때 Docker 가 뜨게 한다: `sudo systemctl enable --now docker`. `systemctl is-enabled docker` 가 `enabled` 여야 한다 (RHEL 계열은 패키지 설치만으로 켜지지 않는다). 켜지 않으면 서버를 재부팅한 뒤 허브가 뜨지 않고 만료 알림도 멈춘다.
- docker 명령은 root 권한이 필요하다. 아래 명령 앞에 `sudo` 를 붙이거나 운영 계정을 docker 그룹에 넣는다 (root 와 같은 권한).
- `getent passwd 10001` 이 아무것도 출력하지 않아야 한다. 이 UID를 쓰는 계정이 있으면 그 계정이 접속 키를 읽을 수 있다.
- `docker info --format '{{.SecurityOptions}}'` 에 `name=selinux` 가 있으면(SELinux 를 켠 Docker) 아래 "파일 놓기"의 SELinux 표시를 한다.
- `docker info --format '{{.SecurityOptions}}'` 에 `userns` 나 `rootless` 가 없어야 한다. 있으면 컨테이너의 UID 10001 이 호스트의 다른 UID로 바뀌어 아래 `chown` 이 맞지 않는다.
- `docker info --format '{{.LiveRestoreEnabled}}'` 가 `false` 여야 서버 재부팅 때 허브가 돌던 배포 묶음을 기다린 뒤 멈춘다 (4단계 "허브를 멈출 때"). `true`(보안 기준으로 `daemon.json` 에 `"live-restore": true` 를 넣은 서버 등)면 Docker 를 멈춰도 컨테이너는 그대로 돌아, 재부팅이 허브와 돌던 플레이북을 기다리지 않고 끊는다. 그런 서버는 재부팅 전에 배포 중이 아닌지 확인하고 `docker compose stop` 을 직접 한 뒤, 재부팅한 다음 `docker compose start` 로 다시 띄운다 (`stop` 한 컨테이너는 재부팅해도 저절로 뜨지 않는다).
- **Docker 내부 대역.** Docker는 허브 서버에 `172.17.0.0/16`(docker0)과 `172.18.0.0/16` 부터의 대역을 만든다. 대상 서버, 메일·DNS 서버, 관리자 PC가 172.17~172.31.x.x 나 192.168.x.x 대역에 있으면 그쪽 통신이 막힐 수 있다. 네트워크 담당자에게 확인하고, 겹치면 처음 띄우기 전에 `/etc/docker/daemon.json` 에 쓰지 않는 대역을 지정한 뒤 `sudo systemctl restart docker`:

  ```json
  { "bip": "10.255.0.1/24", "default-address-pools": [ { "base": "10.255.16.0/20", "size": 24 } ] }
  ```

  예시 대역은 담당자와 정한다. `daemon.json` 이 이미 있으면 덮어쓰지 말고 항목을 합친다. 띄운 뒤 확인: `ip route`, `docker network inspect certhub_default`

  이미 띄운 뒤에 대역을 바꿨다면, docker 를 재시작해도 기존 `certhub_default` 네트워크는 만들 때의 대역 그대로다(docker0 만 바뀐다). 배포 중이 아닐 때 `docker compose down`(-v 없이) → `docker compose up -d` 로 네트워크를 다시 만든 뒤 다시 확인한다. `systemctl restart docker` 도 허브를 멈췄다 띄우므로(live-restore 를 끈 Docker) 배포 중에는 하지 않는다.

### 파일 놓기

허브 서버로 옮길 파일: `certhub-<태그>.tar`, `certhub-<태그>.tar.sha256`, `compose.yaml`, `.env.example`, `README.md`(이 문서. `compose.yaml`·`.env` 주석이 가리킨다), `scripts` 폴더(배포 스크립트). 나머지 소스 폴더는 필요 없다.

```bash
sudo install -d -m 700 -o "$USER" /appl/certhub && cd /appl/certhub    # 위 파일을 여기에
sudo install -d -m 700 -o 10001 -g 10001 /data/certhub    # 데이터 폴더 (DB, master.key). 비어 있어야 한다
# SELinux 를 켠 Docker 일 때만 (docker info --format '{{.SecurityOptions}}' 에 name=selinux 가 있을 때):
# sudo semanage fcontext -a -t container_file_t '/data/certhub(/.*)?' && sudo restorecon -Rv /data/certhub
sha256sum -c certhub-2026.12.10.tar.sha256       # 옮기는 중 손상되지 않았는지
docker load -i certhub-2026.12.10.tar

cp .env.example .env
chmod 600 .env
vi .env         # CERTHUB_IMAGE_TAG=2026.12.10 (필수), 메일 서버 등
```

- 데이터 폴더 `/data/certhub` 는 컨테이너 실행 계정(UID 10001)만 쓰고 읽게 소유자 10001, 권한 700 으로 만든다. 권한이 이보다 넓으면 허브가 시작할 때 로그에 `데이터 폴더 /data 의 권한이 0755 다 ...` 경고를 남긴다 (시작은 한다). 폴더가 없으면 `docker compose up -d` 가 `bind source path does not exist: /data/certhub` 로 멈춘다(빈 폴더에 새 DB·새 키를 만들지 않게 일부러 그렇게 했다). 소유자가 다르면 허브가 `[중지] ... SQLite 파일 /data/certhub.db: unable to open database file` 로 시작하지 않는다. 다른 위치를 쓰려면 `.env` 의 `CERTHUB_HOST_DATA_DIR` 을 바꾼다. NFS 같은 네트워크 파일시스템은 쓰지 않는다 (SQLite 잠금이 맞지 않는다). `/data` 가 따로 붙인 디스크면 부팅 때 Docker 보다 먼저 마운트되게 한다(`/etc/fstab`). 마운트되지 않은 채 Docker 가 뜨면 폴더가 없어 허브가 뜨지 않으므로, 마운트한 뒤 `cd /appl/certhub && docker compose up -d` 로 띄운다.
- SELinux 표시: SELinux 가 Enforcing 이고 Docker 가 SELinux 를 쓰면(`docker info` 의 `SecurityOptions` 에 `name=selinux`) 컨테이너는 `container_file_t` 표시가 있는 폴더에만 쓸 수 있다. 표시가 없으면 소유자·권한이 맞아도 허브가 `unable to open database file` 로 시작하지 않는다. 위 주석의 명령으로 붙인다. `semanage` 는 `policycoreutils-python-utils` 패키지에 있다. 없으면 `sudo chcon -R -t container_file_t /data/certhub` 로 붙이되, 이 표시는 파일시스템 전체를 다시 표시(relabel)하면 지워진다. 확인: `ls -Zd /data/certhub` 에 `container_file_t`. `compose.yaml` 이 이 폴더를 "없으면 시작하지 않는" 방식으로 붙이므로 Compose 가 대신 표시하지 못한다 (`secrets/` 는 Compose 가 `:z` 로 표시한다).
- `.env` 값에 `$` 나 "공백 + #" 이 있으면 작은따옴표로 감싼다 (`.env.example` 첫머리 참고). 감싸지 않으면 Compose가 값을 바꾼다.
- 이 서버에만 필요한 설정(아래 `extra_hosts` 등)은 `compose.yaml` 을 고치지 말고 같은 폴더의 `compose.override.yaml` 에 둔다. Compose가 자동으로 함께 읽고, 업그레이드 때 `compose.yaml` 을 새 파일로 바꿔도 남는다. 고친 뒤에는 배포 중이 아닐 때 `docker compose up -d` 로 반영한다 (`docker compose restart` 로는 반영되지 않는다). Docker 내부 대역은 여기가 아니라 위 `daemon.json` 으로 바꾼다 (`compose.override.yaml` 로는 docker0 대역을 바꿀 수 없다).

### 배포 스크립트 (`scripts/`)

nginx·apache·IIS 대상만 있으면 할 일이 없다. Tomcat 이나 HAProxy 처럼 방식이 다른 Linux 서버가 있으면 `/appl/certhub/scripts/` 의 스크립트를 쓴다.

```bash
cd /appl/certhub
sudo chown -R root:root scripts            # 이 폴더의 파일은 대상 서버에서 root 로 돈다. 관리자만 쓸 수 있게 한다
sudo chmod 755 scripts && sudo chmod 644 scripts/*    # 컨테이너 실행 계정(UID 10001)은 읽기만 한다
```

- 넣기와 고치기는 이 폴더에서 한다 (`sudo vi scripts/tomcat-keystore.sh`). 저장하면 다음에 시작하는 배포부터 쓰고, 허브를 다시 켜지 않는다. 화면의 **배포 스크립트** 에서 내용, 고친 시각, 쓰는 대상을 보고, 머리말이 틀렸으면 까닭도 거기에 나온다. 화면에서는 고칠 수 없다.
- 스크립트를 쓰는 순서: 필요한 암호(키스토어 암호 등)를 관리자가 **접속 계정** 에 종류 `스크립트 암호` 로 넣는다 → **배포 대상** 에서 유형 `스크립트` 를 고르고 값을 넣는다 → 시험 서버 한 대만 골라 배포한다.
- 대상 쪽 준비(배포 계정, sudo, 호스트 키)는 nginx·apache 와 같다. 만드는 법과 스크립트가 지킬 것은 [scripts/README.md](scripts/README.md).
- SELinux 를 켠 Docker 이면(`docker info --format '{{.SecurityOptions}}'` 에 `name=selinux`) 다른 곳에서 만든 파일을 `mv` 로 옮기지 않는다. 옛 라벨이 따라와 컨테이너가 읽지 못하고, 화면에는 `읽을 수 없다` 로 나온다. `sudo cp 새파일.sh scripts/` 로 넣고 위 권한을 준다 (`cp -a` 는 옛 라벨을 함께 옮긴다). 이미 옮겼으면 `sudo chcon -t container_file_t scripts/*`.
- 폴더가 없이 띄우면 Docker 가 빈 폴더를 만들고 화면의 스크립트 목록이 비어 있다. 그때는 파일을 넣고 위 권한을 준다.

### Linux 대상 접속 준비 (`secrets/`)

Linux 대상이 없으면 `mkdir secrets` 로 빈 폴더만 만든다.

```bash
mkdir -p secrets

# 1) 접속 키
ssh-keygen -t ed25519 -N "" -C certhub -f secrets/ssh_key
```

공개키(`secrets/ssh_key.pub`)는 각 대상 배포 계정의 `~/.ssh/authorized_keys` 에 **허브 서버 IP에서만 쓰이게** 넣는다 (허브 IP가 여러 개면 쉼표로 모두):

```
from="10.0.0.5",no-agent-forwarding,no-port-forwarding,no-X11-forwarding ssh-ed25519 AAAA... certhub
```

```bash
# 2) 대상 호스트 키: ed25519 만, 허브 화면의 "주소" 칸에 넣을 값(IP 또는 이름) 그대로
ssh-keyscan -t ed25519 -H 10.0.0.11 10.0.0.12 >> secrets/known_hosts
#    지문 대조: 아래 출력이 대상 서버에서 실행한 ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub 와 같아야 한다
#    다르면 ssh-keygen -R 10.0.0.11 -f secrets/known_hosts 로 지우고, 까닭을 확인하기 전에는 그 대상을 등록하지 않는다
ssh-keygen -l -F 10.0.0.11 -f secrets/known_hosts

# 3) (선택) WinRM 리스너 인증서를 내부 CA가 발급했다면 그 CA 의 루트 인증서
#    (중간 CA 가 있으면 이어 붙인 PEM 한 파일. 아래 "Windows 대상"). .env 의 CERTHUB_WINRM_CA_FILE 주석을 푼다
cp /경로/internal-ca.pem secrets/internal-ca.pem

# 4) 권한: 파일 먼저, 소유자는 마지막에 (컨테이너 실행 계정 UID 10001 만 읽게)
chmod 600 secrets/*
sudo chown -R 10001:10001 secrets
sudo chmod 700 secrets
```

- `known_hosts` 에 없는 서버, 등록한 것과 다른 키를 내미는 서버에는 접속하지 않는다. 대상을 추가할 때마다 호스트 키도 지문을 대조한 뒤 넣는다 (4단계 "호스트 키 넣기").
- FIPS 모드라 ed25519 키가 없는 서버만 `-t ecdsa` 로 받는다.
- 허브는 Linux 대상에 **SSH 22번 포트로** 접속한다 (다른 SSH 포트는 지원하지 않는다). 또 제공 인증서를 확인하려고(배포 검증, 배포 전후 확인, 정기 점검) 대상의 **웹 TLS 포트**(허브에 등록한 대상의 포트, 기본 443)에도 허브 서버 IP에서 직접 접속한다. 두 포트를 모두 허브 IP에서 열어 둔다 (Windows 대상은 5986 과 IIS https 포트). TLS 포트가 거부되면 배포가 검증에서 실패해 이전 인증서로 복구되고, 방화벽이 응답 없이 버리면(DROP) 제한 시간을 넘겨 자동 복구 없이 실패한다 (7단계).
- 대상 주소에 이름을 쓰면 그 이름이 **컨테이너 안에서** 풀려야 한다. 허브 서버의 `/etc/hosts` 는 컨테이너에 적용되지 않는다. 허브를 띄운 뒤 확인: `docker compose exec certhub getent hosts <이름>`. 사내 DNS가 없으면 IP를 쓰거나 `compose.override.yaml` 에 넣는다:

  ```yaml
  services:
    certhub:
      extra_hosts:
        - "web1.example.internal:10.0.0.12"
  ```

- 배포 계정의 sudo 설정에 `requiretty` 가 있으면 배포가 실패한다 (`Defaults:certdeploy !requiretty`).
- 대상 서버 쪽 준비 전체는 [poc/README.md](poc/README.md) "대상 서버 준비".

### Windows 대상 (WinRM)

- 허브는 `https://<주소>:5986` 으로 접속하고 리스너 인증서를 검증한다 (`CERTHUB_WINRM_CERT_VALIDATION=validate`).
- 대상의 "주소" 칸에는 **리스너 인증서의 SAN에 들어 있는 DNS 이름**(보통 서버의 FQDN)을 넣는다. IP를 넣으려면 그 인증서 SAN에 IP가 있어야 한다. CN에만 이름이 있는 인증서는 이름으로 넣어도 실패한다.
- 그 이름이 컨테이너 안에서 풀려야 한다 (위 `extra_hosts`).
- 리스너 인증서를 내부 CA가 발급했으면 그 CA 의 **루트** 인증서를 (중간 CA 가 있으면 중간 CA 도 이어 붙여) PEM 한 파일로 `secrets/` 에 두고 `.env` 에 `CERTHUB_WINRM_CA_FILE` 을 지정한다. 중간(발급) CA 만 넣으면 `unable to get issuer certificate` 등으로 실패한다. 이 파일은 기본 CA 목록을 대신하므로 모든 Windows 대상의 리스너 인증서 CA 가 이 파일에 있어야 한다. 서버마다 자체 서명 인증서라면 모든 서버의 인증서를 이 파일에 이어 붙여야 하므로, 내부 CA로 발급하는 편이 낫다. 설치 뒤에 넣거나 바꿀 때는 4단계 표.
- 허브를 띄운 뒤 확인 (숫자가 나오면 통과, `SSLError` 면 실패):

  ```bash
  docker compose exec certhub python -c "import requests,sys; print(requests.get('https://'+sys.argv[1]+':5986/wsman', timeout=5).status_code)" app1.ad.example.internal
  ```

- 검증을 `ignore` 로 끄지 않는다. 모든 Windows 대상에 한꺼번에 적용되고, 가로챈 서버에 관리자 암호와 PFX(개인키)를 보내게 된다.

### 시작과 첫 관리자

```bash
docker compose up -d
docker compose ps          # STATUS 가 (healthy) 가 되면 준비 완료
docker compose exec certhub python -m app.cli create-user admin --role admin     # 암호 12자 이상, 두 번 입력
```

SSH 터널을 연 뒤 브라우저에서 `http://certhub.localhost:8000` (열리지 않으면 `http://127.0.0.1:8000`. 위 "SSH 터널로 접속"). 화면을 NIC 로 열었더라도 admin 로그인과 아래 접속 계정 등록은 터널로 한다 (위 "화면을 네트워크에 열 때"). 이후 화면 사용 순서는 [hub/README.md](hub/README.md) "사용 순서", 화면별 내용(서버별 상태, 거르기, 대상 상세, 배포 범위 고르기)은 같은 문서의 "화면".

화면의 **접속 계정**을 만들 때:

- `ssh`: 계정 = 대상의 배포 계정. 접속은 `secrets/ssh_key` 로만 한다. 암호 칸은 **sudo 암호**다. 암호 없는 sudo 도 되지만, 그러면 키 파일 하나로 모든 Linux 대상의 root 가 되므로 권장하지 않는다.
- `winrm`: 계정 = Windows 계정, 암호 = 그 계정 암호. 5986(HTTPS), NTLM
- 암호가 바뀌면 접속 계정 화면의 '고치기'로 새 암호를 넣는다 (계정도 바꿀 수 있다. 이름과 종류는 바꾸지 않는다). 그 접속 계정을 쓰는 모든 대상에 다음 배포부터 새 값이 쓰인다.

역할: **operator 는 대상의 주소·접속 계정을 정하고, 설정 검사 명령·서비스·인증서 경로를 허용 목록 안에서 골라 배포를 시작할 수 있다.** 그래서 operator 권한은 다음과 같다.

- Linux 대상(nginx·apache)의 설정 검사 명령과 서비스는 허용 목록에 있는 것만, 인증서·개인키 경로는 허용 폴더 안에서 경로 규칙(파일 이름 끝, 설정 폴더·시스템 CA 자리 금지)을 지킬 때만 저장된다. 화면, CSV 가져오기, 배포 시작 때 같은 규칙으로 검사한다. 목록과 폴더는 허브 서버 관리자만 `.env` 로 늘린다 (`.env.example` "대상 입력 제한").
- 스크립트 대상은 허브 서버 관리자가 `scripts/` 에 넣은 스크립트 가운데서만 고르고, 값은 스크립트가 적어 둔 폴더·목록 안에서만 넣는다. 스크립트 내용은 operator 도 볼 수 있으므로 암호를 적지 않는다. 스크립트 암호는 이름만 고르고 값은 볼 수 없다.
- 그래도 operator 는 올린 아무 인증서나 모든 대상에 배포할 수 있고, Linux 대상의 주소를 `known_hosts` 에 있는 아무 서버로 바꿀 수 있으며, 허용 폴더 안의 웹서버 파일(같은 폴더의 다른 인증서·개인키 등)을 root 로 덮어쓰고 허용된 서비스를 reload 할 수 있다.
- IIS 대상을 만들거나 주소를 바꿔 배포하면, 허브는 저장된 Windows 계정으로 그 주소에 NTLM 인증을 하고(그 응답은 암호 대입·중계 공격에 쓰일 수 있다) PFX(개인키)와 그 암호를 보낸다. 이를 막는 것은 WinRM 리스너 인증서 검증뿐이다. `CERTHUB_WINRM_CA_FILE` 을 비우면 공인 CA 가 발급한 인증서는 모두 통과한다 (와일드카드가 공인 CA 발급이면, 배포한 와일드카드로도 통과한다).
- viewer 는 대상 추가·수정 화면을 열 수 없다 (`권한이 없다.`, 403). 그 화면이 모든 접속 계정의 이름과 계정을 보여 주기 때문이다.

그러므로 operator 는 와일드카드 개인키, 모든 대상의 웹서버 인증서 파일과 서비스, 저장된 Windows 계정을 맡길 수 있는 사람에게만 주고, 조회만 할 사람은 viewer 로 만든다. Windows 리스너 인증서는 내부 CA 로 발급하고 `CERTHUB_WINRM_CA_FILE` 에는 그 CA 의 루트 인증서(중간 CA 가 있으면 함께)만 넣는다 (위 "Windows 대상"). 그 루트 아래의 어느 CA 가 발급한 인증서든 통과하므로, 배포하는 와일드카드는 그 루트 아래에서 발급된 것이 아니어야 한다 (발급 CA 가 달라도 루트가 같으면 막지 못한다).

## 4. 일상 운영 (허브 서버, `/appl/certhub`)

| 할 일 | 명령 |
|---|---|
| 상태 | `docker compose ps` |
| 로그 | `docker compose logs -f --tail 100` (10MB × 5개까지 보관) |
| 설정 변경 반영 | `.env`·`compose.override.yaml` 수정 후, 배포 중이 아닐 때 `docker compose up -d` (컨테이너를 새로 만든다. `restart` 로는 반영되지 않는다) |
| 배포 스크립트 넣기·고치기 | `sudo vi scripts/<이름>.sh` (다시 켤 필요 없다. 3단계 "배포 스크립트") |
| 재시작 | 배포 중이 아닐 때 `docker compose restart` (배포 중이면 아래 "허브를 멈출 때") |
| 사용자 추가 | `docker compose exec certhub python -m app.cli create-user <이름> --role operator` |
| 사용자 목록 (역할, 사용 중지 여부) | `docker compose exec certhub python -m app.cli list-users` |
| 암호 바꾸기 | `docker compose exec certhub python -m app.cli set-password <이름>` (그 사용자의 로그인이 모두 끊긴다) |
| 역할 바꾸기 | `docker compose exec certhub python -m app.cli set-role <이름> viewer` (그 사용자의 로그인이 모두 끊긴다) |
| 사용자 접근 끊기 (퇴사, 쿠키·암호 노출 의심) | 아래 "사용자 접근 끊기" (`disable-user`, `logout-user`) |
| 키 확인 | `docker compose run --rm -T certhub python -m app.cli check-key --key-file /data/master.key` (6단계 "키 확인") |
| 대상 규칙 확인 | `docker compose exec certhub python -m app.cli check-targets` (허용 규칙에 맞지 않는 대상 목록. DB 는 읽기만 한다. 5단계) |
| 호스트 키 넣기 (대상 추가) | 아래 "호스트 키 넣기" (재시작 불필요) |
| 바뀐 호스트 키 교체 | 먼저 대상 서버 담당자에게 키가 바뀐 까닭(OS 재설치, 호스트 키 재생성)을 확인하고, 대상 콘솔에서 새 지문을 받는다. **까닭을 확인하지 못하면 교체하지 말고 그 대상을 배포 제외로 둔다.** 가로채기라면 다음 배포에서 sudo 암호와 인증서 개인키가 그쪽으로 넘어간다. 확인되면 `sudo ssh-keygen -R <주소> -f secrets/known_hosts && sudo chown 10001:10001 secrets/known_hosts` 후 "호스트 키 넣기". chown 을 빠뜨리면 컨테이너가 파일을 못 읽어 모든 Linux 배포가 실패한다 |
| WinRM CA 파일 넣기·바꾸기 | `<PEM 파일>` 은 모든 Windows 대상의 CA 를 담은 전체 파일이다 (3단계 "Windows 대상"). `sudo cp <PEM 파일> secrets/internal-ca.pem && sudo chown 10001:10001 secrets/internal-ca.pem && sudo chmod 600 secrets/internal-ca.pem`. 처음 지정하거나 파일 이름이 바뀌면 `.env` 의 `CERTHUB_WINRM_CA_FILE` 을 고치고 배포 중이 아닐 때 `docker compose up -d`. 같은 이름으로 내용만 바꿨으면 다음 배포부터 쓰인다 |
| 공개키 보기 | `sudo cat secrets/ssh_key.pub` |

- 허브를 멈추는 일은 배포 중이 아닐 때 한다. 배포 중에 멈추면 허브는 이미 시작한 대상만 마치고 배포를 `허브 종료로 멈춤` 으로 끝내며, 기다릴 시간을 넘기면 돌던 플레이북을 강제로 끝낸다 (아래 "허브를 멈출 때").
- 허브를 멈추기 전(재시작, 설정 반영, 업그레이드, DB 백업, 서버 재부팅, Docker 재시작)에는 현황 화면 "최근 배포"의 맨 위 배포가 `진행 중`·`중단 중` 이 아닌지 확인한다 (배포는 한 번에 하나만 돈다). `승인 대기` 는 돌던 묶음이 없으므로 멈춰도 된다 (다시 켜도 그대로 `승인 대기` 다).
- 진행 중인 배포를 멈추려면 허브를 끄지 말고 배포 화면의 "배포 중단"을 누른다. 이미 돌고 있는 묶음은 끝까지 실행되므로(최대 약 `CERTHUB_RUN_TIMEOUT` 초, 스크립트에 제한 시간을 따로 정했으면 그 시간. 실패하면 복구 포함) 상태가 `진행 중`·`중단 중` 에서 바뀔 때까지 기다린다. 마지막 묶음이었다면 `성공` 으로 끝날 수 있다. 남은 대상은 `건너뜀` 이 되고, 나중에 그 배포 화면의 다시 배포 단추로 보낸다. `승인 대기` 인 배포는 "배포 중단"을 누르면 기다리지 않고 바로 `중단됨` 이 된다 (남은 대상은 `건너뜀`).
- 서버가 재부팅되면 컨테이너는 자동으로 다시 뜬다 (`sudo systemctl enable docker` 필요).
- 허브가 떠 있는 동안 `/data/certhub` 의 파일을 복사·이동·삭제하지 않는다. 백업은 6단계 방법으로 한다 (DB 는 임시 파일 `-wal` 과 한 덩어리다).
- 허브 자체 감시: Docker 헬스체크는 상태를 표시만 하고 재시작이나 알림은 하지 않는다. 메일 발송 실패도 허브의 알림 화면에만 나온다. 그래서
  - 월 1회 알림 화면의 "시험 알림 보내기"로 메일이 오는지 확인한다
  - 감시 시스템이 있으면 허브 서버에서 `docker inspect -f '{{.State.Health.Status}}' certhub-certhub-1` 가 `healthy` 인지 점검하게 한다
  - 와일드카드 인증서 만료일은 허브와 별개로 담당자 일정에도 넣는다

### 허브를 멈출 때

`docker compose stop`·`restart`·`down`·`up -d`(설정 반영, 업그레이드)는 허브에 종료 신호(SIGTERM)를 보낸다. 서버 재부팅과 Docker 재시작도 Docker 의 live-restore 가 꺼져 있으면(기본) 같다. live-restore 가 켜져 있으면 Docker 재시작은 허브를 멈추지 않고, 재부팅은 기다리지 않고 끊으므로 재부팅 전에 `docker compose stop` 을 직접 하고 재부팅 뒤 `docker compose start` 한다 (3단계 "준비 확인"). 허브는 이렇게 멈춘다.

1. 새 배포, 다시 배포, 점검을 받지 않는다. 화면은 그동안 열려 있고, 모든 화면 위에 `허브가 종료 중이다.` 안내(멈추기를 기다리는 배포 번호, 강제로 끝낼 때까지 남은 초)가 나온다. 배포 시작은 `허브가 종료 중이라 새 배포를 시작하지 않는다. 허브가 다시 켜진 뒤 시작할 것.`, 다시 배포는 `허브가 종료 중이다. 허브가 다시 켜진 뒤 다시 배포할 것.`, 점검은 `허브가 종료 중이라 점검을 시작하지 않았다. 허브가 다시 켜진 뒤 점검할 것.` 으로 거부된다.
2. 이미 플레이북을 시작한 대상은 끝까지 마친다 (실패하면 복구 단계 포함). 같은 묶음에서 아직 시작하지 않은 대상(기록: `[허브] 허브 종료 중이라 플레이북을 시작하지 않았다. 대상은 바뀌지 않았다.`)과 남은 묶음의 대상은 `건너뜀` 이 된다.
3. 최대 `CERTHUB_SHUTDOWN_TIMEOUT` 초(기본 45초) 기다린다. 다 마치면 배포는 `허브 종료로 멈춤` 상태, 메모 `허브 종료(정지·재시작·서버 재부팅)로 N단계에서 멈췄다. ...` 로 남고 허브가 끝난다. 아직 한 대도 시작하지 않았으면 메모는 `허브 종료가 시작돼 배포를 시작하지 않았다. 대상에는 손대지 않았다. ...` 이다. 그 묶음에 실패한 대상이 있으면 여느 때처럼 `실패`, 중단을 요청해 둔 배포는 `중단됨` 으로 남는다. "단계마다 승인 받기"를 켠 배포는 단계 사이에서 멈추면(돌던 묶음이 그 단계의 마지막 묶음이고 실패 없이 모두 마쳤으며 다음 단계가 남았을 때, 또는 "다음 단계 진행" 직후 첫 묶음을 시작하기 전) `허브 종료로 멈춤` 대신 `승인 대기` 로 남는다. 다음 단계에는 손대지 않았다. 돌던 배포가 없으면(`승인 대기` 만 있을 때 포함) 바로 끝난다.

이어 가기: 허브가 다시 뜬 뒤 그 배포 화면의 "건너뛴 대상 N대 다시 배포"로 남은 대상을 보낸다 (실패한 대상이 있으면 "실패한 대상 N대 다시 배포"와 "건너뛴 대상 N대도 함께"). 다시 배포는 그 배포가 가장 최근 배포이고 최신 인증서를 내보낸 배포일 때만 된다. `승인 대기` 로 남은 배포는 그 배포 화면의 "다음 단계 진행"으로 이어 간다.

**강제로 끝낼 때.** 기다릴 시간이 지나거나 종료 중에 강제 종료 신호(SIGINT)를 받으면, 허브는 돌던 플레이북을 강제로 끝내고 기록한 뒤 멈춘다. 플레이북의 복구 단계는 돌지 않는다. 종료 중에 `docker compose stop`·`restart`·`down`·`up -d` 를 다시 해도(SIGTERM) 강제로 끝내지 않고 계속 기다린다. 그때마다 로그에 `허브가 종료 중이다. 돌던 배포 묶음을 CERTHUB_SHUTDOWN_TIMEOUT 초까지 기다린다. 기다리지 않고 강제로 끝내려면 SIGINT 를 보낼 것 (docker compose kill -s SIGINT certhub). ...` 경고가 남는다.

- 배포는 `실패`, 메모는 `허브 종료: 45초 안에 돌던 묶음이 끝나지 않아 플레이북을 강제로 끝냈다. ...` (45 는 `CERTHUB_SHUTDOWN_TIMEOUT` 값. SIGINT 면 `강제 종료 신호(SIGINT)를 받아 기다리지 않고`) 로 남는다. 중단을 요청해 둔 배포는 `중단됨` 으로 남는다. 감사 기록에는 사용자 `system` 으로 `hub.shutdown`(기다리기 시작)과 `hub.shutdown.forced` 가 남는다.
- 강제로 끝낸 대상의 기록은 `[허브] 허브 종료로 플레이북을 강제로 끝냈다 (복구 단계 없음).` 으로 시작하고, 점검할 인증서·개인키 경로와 서비스(IIS 는 사이트)를 적는다.
- 그 대상은 새 파일이 놓이기만 하고 reload 전이거나, 새 인증서와 옛 개인키가 섞였거나, 적용됐지만 검증되지 않은 채일 수 있다. 다시 배포하기 전에 대상에서 확인한다: 제공 인증서 지문, 인증서와 개인키의 짝, `.prev` 백업, 설정 검사(`nginx -t` 등)와 reload, IIS 는 그 사이트의 HTTPS 바인딩 인증서. 짝이 어긋났으면 다시 배포하기 전에 `.prev` 로 되돌린다 ([poc/README.md](poc/README.md) "알려진 한계"). 그대로 다시 배포하면 첫 단계에서 어긋난 짝이 `.prev` 를 덮어쓴다.
- 기다리지 않고 바로 끝내야 하면 종료 중에(`docker compose stop` 등을 한 뒤) 다른 터미널에서 `docker compose kill -s SIGINT certhub` 를 보낸다. 그러면 위 점검이 필요해진다.

**허브가 기록하지 못하고 끝날 때.** Docker 는 `stop_grace_period`(compose.yaml 75초)가 지나도 허브가 끝나지 않으면 강제로 끝낸다. 전원 차단, `docker kill`(`-s` 없이. SIGKILL), 메모리 부족 강제 종료도 같다. 그러면 다음 시작 때 배포는 `허브 종료로 멈춤`, 메모 `허브 재시작으로 중단됨. 대상별 상태를 점검할 것.` 으로, 돌던 대상은 기록 끝에 `[허브] 허브가 배포 도중 멈춰 결과를 기록하지 못했다. 설치됐는지 확인할 것.` 이 붙은 실패로 남는다 (중단을 요청해 둔 배포는 `중단됨`, 메모 `사용자가 중단을 요청한 뒤 허브 재시작으로 멈췄다. ...`). 위와 같이 점검한 뒤 다시 배포한다. 허브는 시작할 때 지난 실행이 남긴 배포 작업 폴더(풀어 둔 개인키)를 지우고, 지웠으면 로그에 `지난 실행이 남긴 배포 작업 폴더 N개를 지웠다` 를 남긴다.

**시간 설정.**

- `stop_grace_period` 는 `CERTHUB_SHUTDOWN_TIMEOUT` + 30초 이상이어야 한다 (강제로 끝낸 뒤 기록하는 시간). `CERTHUB_SHUTDOWN_TIMEOUT` 을 늘리면 `compose.override.yaml` 의 `services.certhub.stop_grace_period` 도 함께 늘린다.
- 서버를 재부팅하면(live-restore 를 끈 Docker) systemd 는 Docker 가 멈추기를 기본 90초 기다린다 (`systemctl show docker -p TimeoutStopUSec`). 그래서 `stop_grace_period` 는 80초를, `CERTHUB_SHUTDOWN_TIMEOUT` 은 50초를 넘기지 않는다. 더 길게 하려면 docker.service 의 `TimeoutStopSec` 도 늘린다.
- 확인: `docker inspect -f '{{.Config.StopTimeout}}' certhub-certhub-1` 이 `75`(override 로 바꿨으면 그 값)를 찍어야 한다.
- 2026-12-22 수정판 전 이미지는 종료 신호를 받으면 기다리지 않는다. 그 이미지에서 올리는 `docker compose up -d` 한 번은 돌던 플레이북을 곧바로 끝내므로, 배포 중이 아닐 때 한다 (5단계).

### 호스트 키 넣기

3단계처럼 지문이 대상 서버의 것과 같을 때만 넣는다. `known_hosts` 는 허브가 Linux 대상을 알아보는 유일한 근거다.

```bash
cd /appl/certhub
t=$(mktemp)
ssh-keyscan -t ed25519 -H <주소> > "$t"
ssh-keygen -lf "$t"      # 대상 서버 콘솔에서 실행한 ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub 와 비교
```

같을 때만 아래를 실행한다. 다르면 넣지 않고(`rm -f "$t"`) 그 대상에는 배포하지 않는다.

```bash
sudo tee -a secrets/known_hosts < "$t" > /dev/null
rm -f "$t"
```

### 사용자 접근 끊기

퇴사, 쿠키·암호 노출 의심 때. 아래 사용자 명령은 허브를 멈추지 않고 다음 요청부터 적용된다. 명령은 감사 기록에 사용자 `cli` 로 남는다.

1. `docker compose exec certhub python -m app.cli disable-user <이름>`. 그 사용자의 모든 로그인(다른 브라우저, 새어 나간 쿠키 사본 포함)이 끊기고, 암호를 알아도 다시 로그인할 수 없다. 계정과 감사 기록은 남는다 (`enable-user <이름>` 으로 되살린다). 계속 일할 사람의 쿠키만 새었으면 `logout-user <이름>`, 암호도 의심되면 `set-password <이름>` (둘 다 그 사용자의 로그인을 모두 끊는다). 누구의 쿠키가 새었는지 모르면 `logout-user --all`. 이미 시작된 배포는 계속 돌므로 필요하면 배포 화면의 "배포 중단"을 누른다.
2. 허브 서버에 그 사람의 OS 계정(SSH 터널 계정 포함)이 있으면 지운다. **docker 그룹·sudo 권한이 있던 사람(허브 관리자)이면 먼저 그 권한을 회수하고, 남은 로그인 세션과 프로세스를 끝낸 뒤(`sudo loginctl terminate-user <계정>`) 계정을 지운다.** 그 사람이 허브를 설치했으면(`ls -ld /appl/certhub` 의 소유자) 계정을 지우기 전에 `sudo find /appl/certhub -user <계정> -exec chown -h <남은 관리자> {} +` 로 허브 파일의 소유자를 넘긴다 (`secrets/` 는 UID 10001 소유라 바뀌지 않는다). 그대로 지우면 나중에 같은 UID 를 받은 새 계정이 `.env` 를 읽고 `compose.yaml` 을 고칠 수 있다. 그룹이나 sudoers 에서 빼도 이미 열려 있는 SSH 셸·tmux·screen 과 `sudo -i` 로 연 root 셸은 권한을 그대로 갖는다. 권한이나 세션이 남아 있으면 다음 단계에서 새로 만드는 `session.key` 도 읽어 관리자 쿠키를 만들 수 있다.
3. 허브 관리자였거나 `session.key` 가 새었다고 의심되면 세션 키를 바꾼다. 이 파일이 있으면 암호 없이 사용 중지하지 않은 아무 사용자(관리자 포함)의 쿠키를 만들 수 있으므로 1단계만으로는 막지 못한다. 배포 중이 아닐 때 `docker compose exec certhub rm /data/session.key && docker compose restart`. 모든 사용자가 다시 로그인하게 된다.
4. 끊어도 이미 바뀐 설정은 그대로다. 그 계정(쿠키 노출이면 의심 기간 전체)의 감사 기록에서 `target.save`·`target.import`·`target.delete`·`target.enable`·`target.disable`·`credential.add`·`credential.update`·`credential.delete`·`cert.upload`·`deploy.*` 를 찾고, 모든 대상의 주소·접속 계정·경로·서비스 이름·설정 검사 명령과 배포 포함 여부를 하나씩 확인한다. 감사 기록에는 대상 이름(가져오기는 대수)만 남는다. 설정 검사 명령과 서비스는 허용 목록의 값만 저장되지만, 주소·접속 계정과 허용 폴더 안의 경로는 바꿔 둘 수 있다. 화면에는 최근 500건만 나온다. 그 계정의 기록 전체 (시간은 UTC):
   `docker compose exec certhub python -c "import sqlite3,sys; [print(*r, sep=' | ') for r in sqlite3.connect('file:/data/certhub.db?mode=ro',uri=True).execute('select at,action,detail from audit_log where username=? order by id',(sys.argv[1],))]" <이름>`
5. 키·암호가 새었다고 볼 때:
   - 허브 관리자였거나 HTTP 구간 도청이 의심되면, `master.key`·DB·`secrets/ssh_key` 가 복사됐거나 그동안 입력한 접속 계정 암호와 올린 개인키가 새었다고 본다. 허브 관리자는 허브 서버 root 와 같았으므로 허브 서버 자체(다른 계정의 `authorized_keys`, cron, systemd 서비스, 다른 컨테이너)도 점검한다.
   - 그렇지 않아도, 노출 기간에 그 계정으로 한 `target.save`·`target.import` 가 있고 그 뒤에 배포(누가 시작했든)가 있었으며 그 변경이 정상 작업이었는지 확인할 수 없으면, 지금 대상 설정이 깨끗해도 그 배포의 인증서 개인키와 그 배포에 쓰인 접속 계정 암호가 새었다고 본다. 바꿨다가 되돌린 설정은 감사 기록에 드러나지 않는다. 2026-12-22 수정판 전 버전으로 한 배포면 그 계정이 정한 설정 검사 명령이 대상에서 root 로 실행됐을 수 있다. IIS 대상을 만들거나 주소를 바꿨다면(뒤에 지우거나 되돌렸어도) Windows 계정의 NTLM 응답과 PFX(개인키)·그 암호가 다른 서버로 갔을 수 있다. 그 배포를 받은 Linux 대상은 root·배포 계정의 `authorized_keys`, cron, sudoers 도 점검한다.
   - 옛 버전의 배포 기록에는 개인키가 찍혀 있을 수 있다 (실패한 설정 검사 명령의 출력 등. 그 기록은 viewer 도 볼 수 있었다). 이 버전은 화면에서 가려 보이지만 DB 와 DB 백업에는 그대로 남는다. 아래 명령(읽기만 한다)이 찍는 배포의 인증서 버전(둘째 값 `version_id`)은 개인키가 새었다고 보고 재발급한다. 이 버전이 저장하는 기록은 개인키를 가린 뒤 저장하므로 나오지 않는다:
     `docker compose exec certhub python -c "import sqlite3; [print(*r, sep=' | ') for r in sqlite3.connect('file:/data/certhub.db?mode=ro',uri=True).execute(\"select r.deployment_id, d.version_id, r.target_name, r.finished_at from deployment_result r join deployment d on d.id = r.deployment_id where r.log like '%PRIVATE KEY-----%' order by r.id\")]"`
   - 조치: sudo·Windows 암호를 바꿔 접속 계정 화면의 '고치기'로 새 암호를 넣고, 인증서 개인키 재발급을 검토한다. 허브 관리자였거나 도청이 의심되면 `secrets/ssh_key` 도 새로 만들어 모든 Linux 대상의 `authorized_keys` 를 바꾼다.

## 5. 업그레이드와 되돌리기

새 이미지와 함께 받은 `compose.yaml`, `.env.example`, `README.md`, `scripts/` 폴더도 가져온다. 새 버전이 Compose 설정이나 운영 절차를 바꿨을 수 있다. **`compose.yaml` 은 늘 새 것으로 바꾼다** (새 설정 변수는 `compose.yaml` 이 넘겨야 컨테이너에 들어간다).

```bash
cd /appl/certhub
# 배포 중이 아닐 때. 먼저 6단계 백업
docker load -i certhub-2027.01.15.tar
# 새 이미지로 키를 미리 확인한다 (지금 허브는 그대로 돈다). 두 값이 n/n 이 아니면 6단계부터 해결한다
CERTHUB_IMAGE_TAG=2027.01.15 docker compose run --rm -T certhub python -m app.cli check-key --key-file /data/master.key < /dev/null
cp compose.yaml compose.yaml.2026.12.10 && cp .env .env.2026.12.10      # 되돌리기용
cp /반입경로/compose.yaml compose.yaml
# 스크립트 폴더: 없으면 새로 넣는다 (먼저 하지 않으면 Docker 가 빈 폴더를 만든다). 있으면 다른 점만 보인다. 직접 고친
# 스크립트를 덮어쓰지 않게, 새로 생기거나 필요한 파일만 골라 옮긴다 (3단계 "배포 스크립트"의 권한)
if [ -d scripts ]; then diff -r scripts /반입경로/scripts; else sudo cp -r /반입경로/scripts scripts && sudo chown -R root:root scripts && sudo chmod 755 scripts && sudo chmod 644 scripts/*; fi
#   /반입경로/.env.example 에 새로 생긴 변수가 있으면 .env 에 추가
vi .env                      # CERTHUB_IMAGE_TAG=2027.01.15
# 새 이미지로 대상 규칙을 미리 확인한다 (DB 는 읽기만 한다). 끝 코드 0 이면 넘어가고, 1 이면 아래 "대상 규칙", 2 면 찍힌 .env 항목이나 DB 문제를 고친다
docker compose run --rm -T certhub python -m app.cli check-targets < /dev/null; echo "끝 코드 $?"
docker compose up -d         # 새 이미지로 바꿔 띄운다. 데이터 폴더(/data/certhub), secrets/, scripts/, compose.override.yaml 은 그대로
docker compose ps            # (healthy) 확인. Restarting 이면 7단계 [중지] 행
docker compose logs certhub | grep -E 'master.key|설정:|알림 경로'
```

2026-12-22 보안·운영 수정판으로 처음 올릴 때 더 볼 것:

- 이 수정판 코드로 다시 빌드한 이미지여야 한다 (2단계). `compose.yaml`·`.env` 만 바꿔서는 들어가지 않는다.
- 대상 규칙: 이 버전부터 Linux 대상(nginx·apache)의 설정 검사 명령과 서비스는 허용 목록에 있는 것만, 인증서·개인키 경로는 허용 폴더 안에서 경로 규칙을 지킬 때만 받는다 (3단계 "역할", `.env.example` "대상 입력 제한"). `check-targets` 는 이름·주소·포트·단계·IIS 사이트 이름이 화면 입력 규칙에 맞는지도 본다 (화면·CSV 로 저장한 대상은 원래 이 규칙을 지켰으므로, 나오면 DB 를 직접 고친 대상이다). 위 `check-targets` 가 끝 코드 1 이면 찍힌 대상마다 다음 가운데 하나를 한다.
  - 올리기 전에 지금 허브 화면에서 그 대상의 명령·서비스·경로를 목록의 값으로 고친다.
  - 쓰던 명령·서비스·폴더가 맞으면 `.env` 의 `CERTHUB_EXTRA_TEST_CMDS`·`CERTHUB_EXTRA_SERVICES`·`CERTHUB_EXTRA_CERT_DIRS` 에 더하고 `check-targets` 를 다시 돌린다. 예: RHEL mod_ssl 기본값 `/etc/pki/tls/certs/localhost.crt` 는 `CERTHUB_EXTRA_CERT_DIRS=/etc/pki/tls/certs`, Debian 기본값 `/etc/ssl/certs/ssl-cert-snakeoil.pem` 은 `CERTHUB_EXTRA_CERT_DIRS=/etc/ssl/certs` 가 있어야 열린다.
  - `.env` 로도 열리지 않는 경로가 있다: 인증서를 `private` 폴더나 `.key` 파일에 둔 것, 인증서 파일 이름 끝이 `.pem`·`.crt`·`.cer` 가 아닌 것, `conf.d`·`sites-enabled` 처럼 웹서버가 설정으로 읽는 폴더(이름이 `.d` 로 끝나는 폴더 포함) 안, 시스템 파일·폴더. 그런 대상은 올리기 전에 대상 서버에서 파일을 허용 폴더로 옮기고 웹서버 설정과 그 대상의 경로를 함께 바꾸거나, 올린 뒤 배포 제외로 둔다.
  - 올린 뒤 그 대상을 배포 제외로 바꾸거나 삭제한다. 규칙에 맞지 않는 배포 포함 대상이 하나라도 있으면 '전체' 배포가 거부되고, 그 대상이 들어가는 다른 범위의 배포와 다시 배포도 거부된다. 수정 화면은 규칙에 맞게 고치기 전에는 저장되지 않지만, 대상 목록의 배포 제외 단추는 늘 된다.
- 화면을 열어 둔 채 올렸으면 한 번 새로 고친다 (양식에 넣는 CSRF 토큰 형식이 바뀌었다). 옛 화면에서 보내면 `요청 검증 실패 (CSRF). 화면을 새로 고친 뒤 다시 시도할 것.` (403)이 나온다.
- 옛 배포 기록에 개인키가 찍혔을 수 있다. 이 버전은 화면에서 가리지만 DB 에는 그대로 남는다. 4단계 "사용자 접근 끊기" 5의 읽기 전용 명령으로 찾는다.
- 자체 서명 시험 인증서는 `basicConstraints=critical,CA:FALSE` 로 만든 것만 올라간다 ([poc/README.md](poc/README.md) "시험용 인증서 만들기").
- 이 버전부터 허브는 `master.key` 가 DB 와 맞지 않으면 시작하지 않는다 (예전 버전은 키 파일이 사라지면 알리지 않고 새 키를 만들었다). 위 `check-key` 가 `n/n` 이 아니면 그대로 올리지 말고 6단계 "키 확인"부터 한다. 그대로 올리면 시작을 거부하며 다시 뜨기를 되풀이하고, 그동안 점검과 알림 메일도 멈춘다.
- 이전 버전 컨테이너는 멈출 때 돌던 배포를 기다리지 않는다. 이번 업그레이드는 반드시 배포 중이 아닐 때 한다 (다음부터는 4단계 "허브를 멈출 때"대로 돌던 묶음을 기다린다).
- 쿠키 형식이 바뀌어 모든 사용자가 한 번 다시 로그인한다. 로그인은 8시간이 지나면 끝나고, 쓰는 동안 늘어나지 않는다.
- 메일: STARTTLS·SSL 을 쓰면 이제 메일 서버 인증서를 검증하고, TLS 없이는 메일 서버에 로그인하지 않는다. 내부 CA 가 발급한 메일 서버 인증서면 `CERTHUB_SMTP_CA_FILE` 을 먼저 준비하고(hub/README.md "알림 메일 설정"), 올린 뒤 알림 화면 위쪽의 "알림 경로"와 설정 경고를 보고 "시험 알림 보내기"로 확인한다. 실패 까닭은 화면과 `docker compose logs certhub` 에 나온다 (7단계 표).
- 메일·웹훅 가운데 한 경로만 실패해 남아 있던 알림은 업그레이드 뒤 첫 발송 때 두 경로로 한 번 더 간다.

"단계마다 승인 받기"가 들어간 버전으로 처음 올릴 때 더 볼 것:

- 배포 시작·다시 배포 양식의 "단계마다 승인 받기"가 기본으로 켜져 있다 (`CERTHUB_STAGE_APPROVAL=1`). 단계가 둘 이상이면 한 단계가 끝날 때마다 배포가 `승인 대기` 로 멈추고, 사람이 "다음 단계 진행"을 눌러야 이어 간다 ([hub/README.md](hub/README.md) "사용 순서" 3). 예전처럼 멈추지 않고 이어 가려면 배포할 때 끄거나 `.env` 에 `CERTHUB_STAGE_APPROVAL=0` 을 넣는다.
- 승인 대기가 24시간을 넘기면 알림 `승인 대기 오래됨` 이 열린다 (`CERTHUB_HOLD_ALERT_HOURS`, `0` 이면 끔).
- 허브는 시작할 때 DB 의 배포 표에 칸 둘(단계마다 승인 여부, 승인 대기 시각)을 더한다.

배포 범위·서버별 상태가 들어간 버전(2026-12-28)으로 처음 올릴 때 더 볼 것:

- 인증서가 대상 이름(접속 이름 = SNI)을 덮지 않으면 배포와 다시 배포를 시작하지 않는다 (`인증서가 덮지 않는 대상이 있다: ...`). 예전에는 덮지 않아도 지문만 맞으면 `성공` 이었다. 올린 뒤 기준 인증서의 버전 화면에서 "이 인증서가 덮지 않는 배포 포함 대상" 목록을 보고, 그 대상의 이름을 고치거나 배포 제외로 둔다. 와일드카드 `*.example.com` 은 `example.com` 과 `a.b.example.com` 을 덮지 않고, 이름이 IP 인 대상은 인증서의 IP SAN 에 있어야 한다 ([hub/README.md](hub/README.md) "사용 순서" 5).
- 알림 `인증서 불일치` 의 이름이 `배포한 인증서와 다름` 으로 바뀌었다 (메일·웹훅 문장도). 현황의 상태 `불일치` 는 이제 허브에 올린 어느 버전과도 다른 인증서라는 뜻이고, 허브에 올린 예전 버전을 쓰는 서버는 `이전 버전` 으로 보인다 ([hub/README.md](hub/README.md) "화면").
- '배포한 인증서와 다름' 알림의 기준이 대상마다 정해진다 (그 대상이 들어 있던 배포와 전체 배포 가운데 가장 최근 것). 올리기 전의 배포(다시 배포가 아닌 것)는 전체 배포로 보므로, 올린 뒤의 알림은 예전과 같다.
- 허브는 시작할 때 DB 의 배포 표에 칸 하나(배포 범위)를 더한다.

데이터를 Docker 볼륨(`certhub-data`)에 두던 설치(`/opt/certhub`, 2026.12.28 까지의 묶음)에서 올릴 때: 데이터를 `/data/certhub` 로, 허브 파일을 `/appl/certhub` 로 옮긴다.

```bash
# 배포 중이 아닐 때. 먼저 6단계 백업 (옛 폴더에서)
cd /opt/certhub && docker compose stop
sudo install -d -m 700 -o 10001 -g 10001 /data/certhub
# SELinux 를 켠 Docker 일 때만 (docker info --format '{{.SecurityOptions}}' 에 name=selinux 가 있을 때):
# sudo semanage fcontext -a -t container_file_t '/data/certhub(/.*)?' && sudo restorecon -Rv /data/certhub
docker load -i /반입경로/certhub-<새 태그>.tar
docker run --rm --user 10001:10001 --entrypoint sh -v certhub-data:/from:ro -v /data/certhub:/to:z certhub:<새 태그> -c 'cp -a /from/. /to/ && ls -l /to'
docker compose down                                  # -v 없이. 볼륨은 확인이 끝날 때까지 남겨 둔다
sudo install -d -m 700 -o "$USER" /appl/certhub
sudo cp -a /opt/certhub/. /appl/certhub/             # .env, secrets/, compose.override.yaml, 백업 파일
sudo chown "$USER" /appl/certhub /appl/certhub/.env && sudo chmod 700 /appl/certhub   # cp -a 가 옛 폴더의 소유자·권한을 덮어쓴다
cd /appl/certhub
cp /반입경로/compose.yaml compose.yaml                 # 새 compose.yaml (데이터 폴더를 쓴다)
[ -d scripts ] || { sudo cp -r /반입경로/scripts scripts && sudo chown -R root:root scripts && sudo chmod 755 scripts && sudo chmod 644 scripts/*; }   # 배포 스크립트
vi .env                                              # CERTHUB_IMAGE_TAG=<새 태그>, CERTHUB_HOST_DATA_DIR=/data/certhub 줄 추가
docker compose run --rm -T certhub python -m app.cli check-key --key-file /data/master.key < /dev/null   # 두 값이 n/n
docker compose up -d && docker compose ps
```

- `ls -l /to` 에 `certhub.db` 와 `master.key` 가 보여야 한다. `total 0` 이면 옛 볼륨 이름이 다르다(`docker volume ls` 로 확인. 없는 이름을 주면 Docker 가 빈 볼륨을 새로 만든다). 그때는 진행하지 말고 맞는 이름으로 다시 복사한다.
- `cp -a /from/.` 는 DB 와 그 임시 파일(`certhub.db-wal`, `-shm`)을 함께 옮긴다. 허브를 멈춰도 최근 기록이 `-wal` 에만 있을 수 있으므로 DB 파일만 골라 옮기지 않는다.
- 화면에서 대상, 배포 기록, 인증서 버전이 그대로인지 확인한 뒤에 옛 볼륨과 폴더를 지운다 (`docker volume rm certhub-data`, `sudo rm -rf /opt/certhub`). 그 전에는 남겨 둔다. 되돌리려면 `cd /appl/certhub && docker compose down` 뒤 `/opt/certhub` 에서 `docker compose up -d` (옛 이미지 태그 그대로). 옛 볼륨은 옮긴 날의 데이터라, 그 뒤 새 허브에서 바뀐 내용(올린 인증서, 배포 기록, 대상·암호 변경)은 없다.

되돌리기: 보관한 `compose.yaml.<태그>`, `.env.<태그>` 를 되살리고 `docker compose up -d`. 단, 데이터를 볼륨에서 `/data/certhub` 로 옮긴 뒤에는 2026.12.28 까지의 묶음에 든 `compose.yaml`(옮길 때 함께 복사된 `compose.yaml.<옛 태그>` 포함)을 되살리지 않는다. 그 파일은 옛 볼륨 `certhub-data` 를 쓰므로 옮긴 날의 DB 로, 볼륨을 지웠으면 빈 DB 와 새 키로 뜬다. 지금의 `compose.yaml` 을 그대로 두고 `.env` 의 `CERTHUB_IMAGE_TAG` 만 옛 태그로 바꾼 뒤 `docker compose up -d` 한다. 새 버전이 DB를 바꿨을 수 있으므로 문제가 있으면 업그레이드 전 백업으로 복구한다. 이전 이미지 파일도 지우지 않고 둔다.

- 2026-12-22 수정판에서 그 전 이미지로 되돌리면 고친 문제가 돌아온다. 사용 중지한 계정도 암호로 다시 로그인할 수 있고, 로그아웃·암호 변경이 다른 쿠키를 끊지 못하며, 메일 서버 인증서를 검증하지 않고, `master.key` 가 없으면 알리지 않고 새 키를 만든다. 되돌리기 전에 사용 중지한 계정마다 `set-password` 로 임의 암호를 넣고, `docker compose up -d` 바로 전에 `docker compose exec certhub rm /data/session.key` 로 그동안의 쿠키를 무효로 한다.
- DB 에 더한 칸(사용자 세대값·사용 중지 시각, 알림의 경로별 발송 기록)은 그 전 이미지도 무시하고 읽는다. 그 전 이미지는 한 경로만 실패한 알림을 두 경로로 다시 보낸다.
- 그 전 이미지는 `허브 종료로 멈춤` 상태를 모른다. 그런 배포는 상태 칸에 `interrupted` 라는 낱말 그대로 나온다.
- 스크립트 대상을 모르는 이미지(2026.12.28 까지)로 되돌리면 유형이 `script` 인 대상은 `규칙 위반` 으로 나오고, 그 대상이 든 배포는 거부된다. 되돌린 동안은 그 대상을 "배포 제외"로 둔다.
- 그 전 이미지는 대상 입력 제한이 없다. 다시 아무 설정 검사 명령(대상에서 root 로 실행)·서비스·경로나 저장할 수 있고, 배포 기록에 찍힌 개인키를 가리지 않는다. 그래서 되돌린 동안은 3단계 "역할"의 예전 위험(operator = 모든 Linux 대상의 root)이 돌아온다.
- 그 전 이미지는 `.prev` 백업을 원래 권한이 아니라 인증서 0644, 개인키 0600 으로 만들고, 실패하면 이번에 새로 만든 파일을 지우지 않고 남긴다.
- 그 전 이미지는 종료 신호를 받으면 돌던 플레이북을 기다리지 않고 끝낸다 (4단계 "허브를 멈출 때"). 되돌리는 `docker compose up -d` 와 그 뒤의 정지는 배포 중이 아닐 때 한다.
- "단계마다 승인 받기"가 없는 이미지로 되돌리기 전에 `승인 대기` 인 배포를 끝까지 진행하거나 중단한다. 그 이미지는 이 상태를 모른다: 상태 칸에 `held` 라는 낱말 그대로 나오고, 진행도 중단도 할 수 없으며, 남은 대상은 `대기` 로 남고, 그 배포가 이미 바꾼 서버는 불일치로 알릴 수 있다. DB 에 더한 칸(단계마다 승인 여부, 승인 대기 시각)은 무시하고 읽는다.
- 배포 범위(고른 서버만, 이 인증서를 쓰지 않는 서버만)가 없는 이미지는 DB 에 더한 범위 칸을 무시하고 읽는다. 그 이미지는 불일치 기준이 모든 대상에 하나(가장 최근에 끝난 배포)라서, 마지막 배포가 고른 서버만 보낸 배포였다면 나머지 서버를 모두 불일치로 알린다. 되돌린 뒤 '전체' 배포를 한 번 하면 닫힌다. 그 이미지는 인증서가 대상 이름을 덮는지 보지 않는다.

## 6. 백업과 복구

백업할 것은 세 가지다. **서로 다른 곳에, 접근을 제한해 보관한다.** 아래 명령은 `/appl/certhub` 에 파일을 만든다. 만든 뒤 바로 허브 서버 밖(접근을 제한한 보관 장소)으로 옮기고, `master.key.backup` 은 DB 백업과 다른 곳에 둔다. 허브 서버에만 두면 서버(디스크)를 잃을 때 백업도 함께 잃는다.

| 백업 | 내용 | 언제 |
|---|---|---|
| DB 백업 `certhub-db-<날짜>.tgz` | 대상(주소·경로·설정 검사 명령), 접속 계정(계정 이름은 평문, 암호만 암호화), 인증서(개인키만 암호화), 배포·감사 기록(평문. 옛 버전의 배포 기록에는 개인키가 있을 수 있다, 4단계 "사용자 접근 끊기" 5), 사용자 암호 해시 | 정기적으로, 업그레이드 전 |
| `master.key.backup` | DB의 개인키·접속 암호를 푸는 키 | 처음 한 번. 백업할 때마다 지문이 같은지 확인 |
| 허브 서버 파일 `certhub-files-<날짜>.tgz` | `secrets/`(모든 Linux 대상에 들어가는 키), `.env`, `scripts/`(직접 고친 배포 스크립트), `compose.override.yaml` | 처음 한 번, 바꿀 때마다 |

- 허브는 시작할 때 `/data/master.key` 로 DB 의 암호화된 값(인증서 개인키, 접속 계정 암호)을 모두 풀어 본다.
  - 맞으면 로그에 `master.key 확인: key id <16자리>, cert n/n credential m/m` 을 남긴다. key id 는 키에서 계산한 이름이라 키는 드러나지 않는다.
  - **키 파일이 없는데 DB 에 암호화된 값이 있거나, 키 파일이 비었거나 형식이 틀렸거나, 하나도 풀리지 않으면 시작하지 않는다.** `docker compose ps` 에 `Restarting` 이 보이고(Docker 가 거듭 다시 띄운다) `docker compose logs certhub` 에 `[중지] 허브를 시작하지 않는다:` 와 까닭이 남는다. 그동안 화면, 점검, 알림 메일이 모두 멈춘다. 아래 "키 확인"으로 맞는 키를 찾아 "키만 되돌리기"를 한다.
  - 일부만 풀리면 시작하고, 로그에 경고(`풀지 못하는 값이 있다`)와 풀리지 않는 인증서 버전·접속 계정을, 감사 기록에 `key.partial` 을 남긴다. 그 항목만 배포에 실패한다 (`InvalidTag`).
  - 새 키는 키 파일이 없고 DB 에 암호화된 값도 없을 때(새로 설치)만 만들고, 로그에 `master.key 가 없어 새로 만들었다` 를 남긴다. 그때 아래 DB 백업의 주석 줄로 `master.key.backup` 을 받아 둔다.
- `master.key` 를 백업까지 잃으면 저장된 개인키와 접속 암호를 풀 수 없고, 같은 인증서는 다시 올릴 수 없다(같은 지문은 거부). 둘 중 하나로 되살린다: 아래 "맞는 키가 없을 때"의 `accept-key` 로 허브를 띄운 뒤 새 인증서를 받아 올리고 접속 계정마다 '고치기'로 암호를 다시 넣거나, 빈 데이터 폴더로 새로 시작해 사용자·접속 계정·대상(CSV)·인증서를 다시 넣는다. 새로 시작하면 이전 배포·감사 기록은 백업 파일에만 남는다.
- `secrets/ssh_key` 를 잃으면 모든 Linux 대상의 `authorized_keys` 를 새 키로 바꿔야 한다.

DB 백업 (배포 중이 아닐 때. 허브가 잠깐 멈춘다):

```bash
cd /appl/certhub
umask 077
docker compose stop
docker compose run --rm -T certhub tar czf - -C /data --exclude=./master.key --exclude=./session.key . < /dev/null > certhub-db-$(date +%F).tgz
docker compose run --rm -T certhub sha256sum /data/master.key < /dev/null      # 보관 중인 master.key.backup 의 sha256sum 과 같아야 한다
# master.key.backup 이 아직 없을 때(설치 후 처음)만:
# docker compose run --rm -T certhub cat /data/master.key < /dev/null > master.key.backup
docker compose start && docker compose ps      # 허브가 다시 떴는지 확인
```

키 지문이 다르거나 `/data/master.key` 가 없다고 나오면:

- **`master.key.backup` 을 덮어쓰지 말고 `docker compose start` 도 하지 않는다.** 허브에는 키를 바꾸는 기능이 없으므로, 다르다는 것은 데이터 폴더의 키가 바뀌었다는 뜻이다 (빈 데이터 폴더로 새로 설치, `accept-key`, 다른 키를 넣은 복구). 덮어쓰면 지금 DB 와 그동안의 DB 백업을 풀 수 있는 유일한 키를 잃는다. 키 파일이 없을 때 `cat ... > master.key.backup` 을 실행하면 백업 파일이 빈 파일이 된다.
- 지금 데이터 폴더의 키는 다른 이름으로 받아 둔다: `docker compose run --rm -T certhub cat /data/master.key > master.key.$(date +%F).new`
- **키 확인**: 어느 키가 DB에 맞는지 확인한다. `check-key` 는 DB 의 모든 인증서 개인키와 접속 계정 암호를 넣은 키로 풀어 보고 `cert 풀린 수/전체 credential 풀린 수/전체` 를 찍는다. DB 는 읽기만 하고, 허브가 떠 있든 멈춰 있든(시작을 거부하며 다시 뜨는 중이어도) 된다.

```bash
cd /appl/certhub
docker compose run --rm -T certhub python -m app.cli check-key < master.key.backup                  # 백업한 키
docker compose run --rm -T certhub python -m app.cli check-key < master.key.2026-12-22.new          # 받아 둔 다른 후보
docker compose run --rm -T certhub python -m app.cli check-key --key-file /data/master.key          # 데이터 폴더의 키
```

- 결과 읽기: 맞는 키는 두 값이 모두 `n/n` 이고 종료 코드(`echo $?`)가 0 이다. 그 밖의 정보는 표준 오류로 나온다: 넣은 키의 key id, 데이터 폴더의 키와 같은 키인지, 풀리지 않는 인증서 버전(#번호)과 접속 계정 이름. `0/n` 이면 그 항목들에는 다른 키다. 두 키가 항목을 나눠 가지면 키가 바뀐 동안 만든 항목이 섞여 있다 (아래 "키만 되돌리기"의 마지막 문장). 모두 `0/0` 이면 암호화된 항목이 없어 어느 키든 잃을 것이 없다. 종료 코드 1 은 풀리지 않는 값이 있다, 2 는 확인하지 못했다(키 파일 형식, DB 없음 등)는 뜻이다.
- 감시 시스템에서 주기적으로 확인하려면 `docker compose exec -T certhub python -m app.cli check-key --key-file /data/master.key` 의 종료 코드를 본다 (`--key-file` 을 빼면 터미널이 아닐 때 표준 입력을 키로 읽는다). `docker compose exec -u 0` 처럼 root 로 실행하지 않는다 (DB 옆에 root 소유 임시 파일이 생겨 허브가 DB 를 열지 못할 수 있다).
- **키만 되돌리기**: `master.key.backup` 이 맞고(위 "키 확인"에서 `n/n`) DB는 멀쩡하면 DB는 복구하지 않는다. 허브는 키 파일을 시작할 때만 읽는다.
  1. 배포 중이 아닐 때 `cd /appl/certhub && umask 077 && docker compose stop` (시작을 거부하며 다시 뜨는 중이어도 먼저 멈춘다)
  2. 데이터 폴더에 키 파일이 있으면 위처럼 `master.key.$(date +%F).new` 로 받아 둔다
  3. `docker compose run --rm -T certhub sh -c 'umask 077 && cat > /data/master.key' < master.key.backup`
  4. `docker compose run --rm -T certhub python -m app.cli check-key --key-file /data/master.key` 가 `n/n` 인지 확인
  5. `docker compose start` 뒤 `docker compose logs certhub | grep master.key` 로 `master.key 확인:` 줄을 본다

  키가 바뀐 동안 올린 인증서나 만든 접속 계정은 되돌린 키로 풀 수 없다 (시작 로그의 경고와 `check-key` 가 그 항목을 알려 준다. 접속 계정은 접속 계정 화면의 '고치기'로 암호를 다시 넣으면 되지만, 같은 인증서는 다시 올릴 수 없다).
- **맞는 키가 없을 때 (`accept-key`)**: 모든 후보 키가 `0/n` 이고 맞는 키를 더 찾을 수 없으면, 풀 수 없게 된 값을 포기하고 허브를 띄운다. 배포 중이 아닐 때 `docker compose stop` 한 뒤:
  - 데이터 폴더에 키 파일이 없으면 `docker compose run --rm certhub python -m app.cli accept-key --new` (새 키를 만든다. 키 파일이 있으면 덮어쓰지 않고 거부한다)
  - 데이터 폴더에 남은 키로 시작하려면 `docker compose run --rm certhub python -m app.cli accept-key`

  두 명령 모두 풀 수 없게 되는 개수를 보여 주고 `accept` 를 입력해야 진행하며, 감사 기록에 `key.accept` 를 남긴다. 받아들인 그 키로는 그 뒤에도 경고만 남기고 시작한다. `docker compose start` 뒤 새 키를 `master.key.backup` 으로 받아 두고(옛 백업 키는 날짜를 붙여 보관), 새 인증서를 올리고 접속 계정마다 '고치기'로 암호를 다시 넣는다.
- 새 키로 새로 시작하기로 했더라도 옛 키는 지우지 말고 날짜를 붙여, 그 키로 만든 DB 백업과 함께 보관한다.

세션 키(`session.key`)는 백업하지 않는다. 이 파일이 있으면 암호 없이 사용 중지하지 않은 아무 사용자(관리자 포함)로 로그인한 쿠키를 만들 수 있기 때문이다. 복구하면 새로 만들어지고 모두 다시 로그인한다.

허브 서버 파일 백업:

```bash
cd /appl/certhub
umask 077
sudo tar czf - --numeric-owner secrets .env $(ls -d scripts compose.override.yaml 2>/dev/null) > certhub-files-$(date +%F).tgz
```

복구 (데이터 폴더가 망가졌을 때):

```bash
cd /appl/certhub
umask 077
docker compose down                                     # -v 없이
# 망가진 데이터도 보관해 둔다 (키는 따로)
docker compose run --rm -T certhub tar czf - -C /data --exclude=./master.key --exclude=./session.key . < /dev/null > broken-$(date +%F).tgz
docker compose run --rm -T certhub cat /data/master.key < /dev/null > broken-master-$(date +%F).key
docker compose run --rm -T certhub cat /data/master.key < /dev/null | cmp - master.key.backup && echo 같음
#   "같음"이 아니면 백업한 키가 오래됐을 수 있다. 위 "키 확인"으로 어느 키가 맞는지 확인하기 전에는 진행하지 않는다
#   단, /data/certhub 폴더가 아예 없으면(디스크 교체 등) 위 세 줄과 "키 확인", 아래 mv 줄은 할 수 없으니 건너뛰고 install -d 줄부터 한다.
#   폴더는 있는데 "키 확인"이 DB 를 읽지 못해 끝 코드 2 로 끝나면 그대로 아래로 진행한다. 두 경우 모두 키는 복구한 DB 로 아래 check-key 줄에서
#   확인하고, n/n 이 아니면 띄우지 않고 다른 키 후보를 "키 확인"으로 찾는다.
sudo mv /data/certhub /data/certhub.broken-$(date +%F)      # 망가진 폴더는 옆으로 옮겨 둔다. 위 보관 파일을 확인한 뒤에만
sudo install -d -m 700 -o 10001 -g 10001 /data/certhub    # 빈 데이터 폴더
# SELinux 를 켠 Docker 일 때만: sudo restorecon -Rv /data/certhub   (3단계에서 semanage 규칙을 넣었을 때.
#   chcon 으로 붙였으면 sudo chcon -R -t container_file_t /data/certhub). 확인: ls -Zd /data/certhub 에 container_file_t
docker compose run --rm -T certhub tar xzf - -C /data < certhub-db-2026-12-10.tgz
docker compose run --rm -T certhub sh -c 'umask 077 && cat > /data/master.key' < master.key.backup
docker compose run --rm -T certhub sha256sum /data/master.key < /dev/null      # master.key.backup 과 같아야 한다
docker compose run --rm -T certhub python -m app.cli check-key --key-file /data/master.key < /dev/null   # 두 값이 모두 n/n 이어야 띄운다
docker compose up -d
```

- 빈 폴더에 복구하는 이유: 남아 있는 DB 임시 파일(`-wal`)이 복구한 DB에 섞이면 DB가 깨질 수 있다.
- 허브가 떴다면 키가 DB 항목을 하나 이상 푼다는 뜻이지만, 일부만 맞아도 뜬다. `docker compose logs certhub | grep master.key` 로 `master.key 확인: ... n/n` 줄을 확인한다 (경고 줄이면 위 "결과 읽기"). 배포로 확인하려면 현재 인증서(기준 인증서) 화면의 "배포 범위"에서 '고른 서버만'을 고르고 시험 서버 한 대만 골라 "배포 시작"을 누른다. 범위를 '전체'로 두면 배포 제외가 아닌 모든 대상에 나간다 (Linux 대상은 모두 reload 되고 `.prev` 백업이 현재 인증서로 덮인다). 그 인증서의 개인키를 풀 수 없으면 대상에 접속하기 전에 `배포 실행 중 오류: InvalidTag` 로 곧바로 실패한다. 맞으면 고른 한 대만 바뀐다 (그 서버는 reload 되고 `.prev` 백업이 현재 인증서로 덮인다).
- 새 서버로 옮길 때:
  1. 옛 서버: 배포 중이 아닐 때 위 DB 백업을 마지막 `docker compose start` 없이 실행하고, 허브 서버 파일 백업도 받는다. 옛 허브는 멈춘 채로 둔다 (`stop` 한 컨테이너는 재부팅해도 다시 뜨지 않는다). 두 허브가 함께 돌면 점검·알림이 겹치고, 백업 뒤 옛 허브에서 바뀐 내용은 새 허브에 없다.
  2. 새 서버: 3단계 "준비 확인"(Docker 28 이상, `userns`·`rootless` 없음, `getent passwd 10001`, Docker 내부 대역과 `daemon.json`)을 먼저 끝낸다. 대역은 아래 첫 `docker compose` 명령이 `certhub_default` 네트워크를 만들기 전에 정한다. SSH 터널 계정과 sshd 설정, `sudo systemctl enable docker` 도 새 서버에 다시 한다.
  3. `sudo install -d -m 700 -o "$USER" /appl/certhub && cd /appl/certhub` 와 `sudo install -d -m 700 -o 10001 -g 10001 /data/certhub` 를 하고(SELinux 를 켠 Docker 면 3단계 "파일 놓기"의 SELinux 표시도), `/appl/certhub` 에 지금 쓰는 태그의 `certhub-<태그>.tar`·`.sha256` 과 같은 버전의 `compose.yaml`·`README.md` 를 놓고 `sha256sum -c`, `docker load -i`. `compose.yaml`·`README.md` 는 어느 백업에도 들어 있지 않다.
  4. `sudo tar xzpf certhub-files-<날짜>.tgz --numeric-owner -C /appl/certhub` (`secrets` 는 소유자 10001, `scripts` 는 root 와 권한 유지). `.env`·`compose.override.yaml` 은 옛 서버 운영 계정의 UID 로 풀리므로 `sudo chown "$USER" .env` (override 가 있으면 그것도).
  5. `.env` 의 `CERTHUB_BIND` 를 관리 NIC IP 로 바꿔 두었다면 새 서버 IP 로 고친다 (옛 IP 가 남아 있으면 `docker compose up -d` 가 포트를 열지 못한다). `CERTHUB_HUB_URL` 에 옛 서버 주소가 있으면 그것도 고친다.
  6. DB 백업과 `master.key.backup` 을 `/appl/certhub` 로 옮기고, `umask 077` 뒤 위 복구 절차를 `tar xzf` 줄부터 실행한다. 망가진 데이터 보관, `cmp` 비교, `mv`·`install -d` 줄은 건너뛴다 (3 에서 만든 빈 데이터 폴더에 복구한다. 옛 데이터가 없어 `cmp` 가 늘 다르게 나온다). 단 새 서버에서 허브를 시험으로 띄운 적이 있으면(`/data/certhub` 가 비어 있지 않으면) `docker compose down` 후 그 폴더를 `mv` 로 옆으로 옮기고 빈 폴더를 다시 만든다 (SELinux 를 켠 Docker 면 새 폴더에 표시도 다시 붙인다. 위 복구 절차의 SELinux 줄).
  7. 새 서버 IP 를 대상 `authorized_keys` 의 `from=`, WinRM 허용 IP, 대상과 네트워크 방화벽(22, 5986, 대상 TLS 포트), 메일 릴레이 허용 목록에 추가한다. 메일 릴레이를 빠뜨리면 알림 메일만 조용히 실패한다 (알림 화면에만 표시). 끝나면 알림 화면의 "시험 알림 보내기"와 위 키 확인으로 점검한다.

## 7. 문제 해결

| 증상 (배포 기록 또는 로그) | 원인과 조치 |
|---|---|
| `Ansible requires Python 3.9 or newer on the target`, 또는 `MODULE FAILURE` (Python 2.7 이거나 python3 가 없는 서버) | 대상 Python이 낮거나 없다. 1단계: python3.9 이상을 설치하거나 2.16 이미지로 다시 빌드 |
| `Ansible requires PowerShell v5.1`, 또는 `IISAdministration` 이 `was not loaded` | Windows 대상에 WMF 5.1, `IISAdministration` 모듈 설치 (1단계) |
| 배포가 `허브 종료로 멈춤`, 메모 `허브 종료(정지·재시작·서버 재부팅)로 N단계에서 멈췄다.` 또는 `허브 종료가 시작돼 배포를 시작하지 않았다.` | 배포 중에 허브를 멈췄다. 이미 시작한 대상은 끝까지 마쳤고 남은 대상은 손대지 않고 건너뛰었다. 허브가 다시 뜬 뒤 그 배포 화면의 "건너뛴 대상 N대 다시 배포"로 이어 간다 (4단계 "허브를 멈출 때") |
| 배포가 `허브 종료로 멈춤`, 메모 `허브 재시작으로 중단됨. 대상별 상태를 점검할 것.` (또는 `사용자가 중단을 요청한 뒤 허브 재시작으로 멈췄다`, 중단됨) | 허브가 기록하지 못하고 끝났다 (Docker 의 `stop_grace_period` 초과, 전원 차단, `docker kill`). 기록 끝에 `[허브] 허브가 배포 도중 멈춰 결과를 기록하지 못했다.` 가 붙은 실패 대상을 4단계 "허브를 멈출 때"의 점검 뒤 다시 배포 |
| 배포가 `실패`, 메모 `허브 종료: ... 플레이북을 강제로 끝냈다.` | 종료 중 기다릴 시간(`CERTHUB_SHUTDOWN_TIMEOUT`)을 넘겼거나 강제 종료 신호(`docker compose kill -s SIGINT certhub`)를 받았다. 복구 단계는 돌지 않았다. 기록이 `[허브] 허브 종료로 플레이북을 강제로 끝냈다` 로 시작하는 대상을 그 기록에 적힌 대로 점검한 뒤 다시 배포 (4단계 "허브를 멈출 때") |
| 화면 위에 `허브가 종료 중이다.`, 배포 시작·다음 단계 진행·점검이 `허브가 종료 중이라 ...`, 다시 배포가 `허브가 종료 중이다. 허브가 다시 켜진 뒤 다시 배포할 것.` 으로 거부 | 허브가 멈추는 중이다 (`docker compose stop`·`restart`·`up -d`, 재부팅). 허브가 다시 뜬 뒤 화면을 새로 고쳐 다시 한다. 이 안내가 계속 보이면 `docker compose ps`, `docker compose logs certhub`. 로그에 `허브가 종료 중이다. 돌던 배포 묶음을 ... 기다린다` 경고가 되풀이되면 기다리는 동안 stop 등을 다시 한 것이다 (계속 기다린다. 4단계 "허브를 멈출 때") |
| 배포 시작이 `승인 대기 중인 배포가 있다 (#N). 그 배포를 진행하거나 중단한 뒤 시작할 것.` 로 거부 | "단계마다 승인 받기"로 시작한 배포 #N 이 단계 사이에서 멈춰 있다 (현황 화면 위쪽에도 나온다). 그 배포 화면에서 앞 단계 서버를 확인한 뒤 "다음 단계 진행"으로 끝까지 보내거나 "배포 중단"으로 끝낸 다음 시작한다 |
| `다음 단계 진행 거부: 화면이 오래됐다. 지금 승인 대기 단계를 확인한 뒤 다시 진행할 것.` | 화면을 연 뒤 그 배포가 다음 단계를 마치고 다시 멈췄거나(다른 탭이나 다른 사람이 진행했다), 진행하지 못해 승인 대기로 되돌아갔다. 아무것도 시작하지 않았다. 화면을 새로 고쳐 지금 멈춘 단계와 대상 수를 보고, 그 앞 단계 서버를 확인한 뒤 다시 누른다 |
| `다음 단계 진행 거부: 승인 대기 중인 배포가 아니다.` | 그사이 다른 사람이 진행했거나 중단했다 (두 번 눌러도 이렇게 나오고, 다음 단계는 한 번만 시작된다). 화면을 새로 고쳐 상태를 확인한다 |
| `다음 단계 진행 거부: 이 배포를 시작한 뒤 새 인증서(버전 #N)가 올라왔다. ...` 또는 `... 인증서(버전 #N)가 이미 만료됐다` | 승인을 기다리는 사이 새 인증서를 올렸거나 이 인증서가 만료됐다. 나머지 서버에 옛 인증서를 보내지 않게 막았다. 이 배포를 "배포 중단"한 뒤 새 버전을 배포한다 (새 배포는 앞 단계 서버에도 다시 보낸다) |
| `다음 단계 진행 거부: 다음 단계를 실행하지 못했다 (...). 승인 대기로 되돌렸다.` | 허브가 배포 스레드를 띄우지 못했다 (컨테이너 프로세스 한도 등). 대상에는 손대지 않았고 배포는 승인 대기 그대로다. 잠시 뒤 다시 누른다. 되풀이되면 `docker compose logs certhub` |
| 배포 중단이 `중단할 배포가 아니다 (이미 끝났거나 중단 요청 중이다). 화면을 다시 확인할 것.` | 화면을 연 사이 배포가 끝났거나 이미 중단을 요청해 `중단 중` 이다. 아무것도 바꾸지 않았다. 화면을 새로 고쳐 상태를 확인한다 |
| `Host key verification failed` | `secrets/known_hosts` 에 그 주소가 없거나, 키가 바뀌었거나, 컨테이너(UID 10001)가 파일을 읽지 못한다. 모든 Linux 대상이 함께 실패하면 `sudo ls -ln secrets/` 로 `known_hosts` 의 소유자 10001·권한 600 을 확인하고 `sudo chown 10001:10001 secrets/known_hosts`. 키가 바뀌었으면 까닭을 확인하기 전에는 교체하지 않는다 (4단계 표) |
| `Could not resolve hostname` | 컨테이너 안에서 이름이 안 풀린다. `extra_hosts` 또는 IP (3단계) |
| `Permission denied (publickey)` | 공개키가 대상 배포 계정에 없거나, `from=` 에 허브 IP가 없거나, `secrets` 소유자·권한이 3단계와 다르다 |
| `UNPROTECTED PRIVATE KEY FILE` | `sudo chown 10001:10001 secrets/ssh_key && sudo chmod 600 secrets/ssh_key` |
| `sudo: sorry, you must have a tty to run sudo` | 대상 sudo 설정의 `requiretty`. `Defaults:certdeploy !requiretty` |
| `Incorrect sudo password` | 접속 계정의 암호 칸(sudo 암호)이 틀렸다. 접속 계정 화면의 '고치기'로 바로잡는다 |
| `Could not find certificate from <stdin>` (검증 단계) | 허브에서 대상의 TLS 포트(허브에 등록한 대상의 포트)로 접속이 안 된다 (거부, TLS 가 아닌 포트 등). 포트, 방화벽 확인. 이때는 이전 인증서로 자동 복구된다. 방화벽이 응답 없이 버리면(DROP) 이 문장 대신 `제한 시간 초과` 로 끝나고 복구는 돌지 않는다 |
| WinRM `certificate verify failed` 에 `IP address mismatch` / `Hostname mismatch` | 주소 칸을 리스너 인증서 SAN의 DNS 이름으로 바꾼다 (3단계 "Windows 대상") |
| WinRM `certificate verify failed` 에 `unable to get local issuer certificate` / `unable to get issuer certificate` / `self-signed certificate` | CA 파일이 없거나 루트 CA 가 빠졌다. 루트 CA(중간 CA 가 있으면 함께)를 이어 붙인 PEM 을 `secrets/` 에 두고 `.env` 의 `CERTHUB_WINRM_CA_FILE` 지정 (3단계 "Windows 대상", 4단계 표). 검증을 `ignore` 로 끄지 않는다 |
| `docker compose ps` 가 `Restarting`, 로그에 `[중지] 허브를 시작하지 않는다:` | 시작할 때 확인에서 멈췄다. 뒤 문장이 까닭이다. `master.key` 문제(`없다`, `비어 있다`, `형식이 아니다`, `하나도 풀지 못한다`, `읽지 못했다`)는 6단계 "키 확인", "키만 되돌리기" (먼저 `docker compose stop`). `session.key` 문제는 `docker compose stop` 뒤 `docker compose run --rm -T certhub rm /data/session.key` 하고 `docker compose start` (모두 다시 로그인). 그 밖의 까닭은 아래 |
| `[중지]` 뒤에 `CERTHUB_EXTRA_TEST_CMDS:`·`CERTHUB_EXTRA_SERVICES:`·`CERTHUB_EXTRA_CERT_DIRS:` | `.env` 의 그 항목 형식이 틀렸다 (괄호 안이 틀린 값). `.env.example` "대상 입력 제한"의 형식대로 고치고 `docker compose run --rm -T certhub python -m app.cli check-targets` 로 확인한 뒤 `docker compose up -d` |
| `[중지]` 뒤에 `CERTHUB_BATCH_SIZE 는 1~20 이어야 한다` | `.env` 의 `CERTHUB_BATCH_SIZE` 를 1~20 으로 고친 뒤 `docker compose up -d` |
| `[중지]` 뒤에 `CERTHUB_STAGE_APPROVAL 는 1 또는 0 이어야 한다` 또는 `CERTHUB_HOLD_ALERT_HOURS 는 0~87600 이어야 한다` | `.env` 의 그 항목을 고친다. `CERTHUB_STAGE_APPROVAL` 은 `1`·`0` (`true`·`false`, `yes`·`no`, `on`·`off` 도 된다), `CERTHUB_HOLD_ALERT_HOURS` 는 시간 수 0(끔)~87600. 비우면 기본값(`1`, `24`). 고친 뒤 `docker compose up -d`. 관리 명령(`python -m app.cli ...`)도 같은 문장을 찍고 끝 코드 2 로 끝난다 |
| `[중지]` 뒤에 `CERTHUB_... 는 정수여야 한다 (지금 '...')` 또는 `숫자여야 한다` | `.env` 의 그 숫자 항목(`CERTHUB_BATCH_SIZE`, `CERTHUB_RUN_TIMEOUT`, `CERTHUB_SHUTDOWN_TIMEOUT`, `CERTHUB_SMTP_PORT`, `CERTHUB_VERIFY_TIMEOUT` 등)에 숫자가 아닌 값이 있다. 숫자로 고치거나 비운 뒤(비우면 기본값) `docker compose up -d`. 관리 명령(`python -m app.cli ...`)도 같은 문장을 찍고 끝 코드 2 로 끝난다 |
| `[중지]` 뒤에 `CERTHUB_DB_URL 의 PostgreSQL 접속은 서버 인증서를 확인해야 한다` 또는 `CERTHUB_DB_URL 의 DB 드라이버(...)가 없다` | Docker 이미지는 SQLite 만 쓴다. `compose.yaml` 은 이 값을 넘기지 않으므로 `compose.override.yaml` 에 넣었을 때만 난다. 거기서 지우고 `docker compose up -d`. 관리 명령(`python -m app.cli ...`)도 서버 인증서를 확인하지 않는 PostgreSQL 주소면 DB 에 연결하기 전에 끝 코드 2 로 끝난다 |
| `docker compose up -d` 가 `bind source path does not exist: /data/certhub` | 데이터 폴더를 만들지 않았거나 `/data` 디스크가 마운트되지 않았다. 새 설치면 `sudo install -d -m 700 -o 10001 -g 10001 /data/certhub` 뒤 다시 띄운다. 이미 쓰던 허브면 폴더를 새로 만들지 말고 먼저 디스크 마운트를 확인한다 (빈 폴더로 띄우면 새 DB 와 새 키로 시작한다) |
| `[중지]` 뒤에 `CERTHUB_DB_URL 로 DB 를 열지 못했다 (...)` 또는 `데이터 폴더(...)를 만들 수 없다` | 데이터 폴더나 DB 를 열지 못했다. SQLite 면 뒤에 파일 위치와 까닭이 나온다. 허브 서버의 데이터 폴더(`/data/certhub`, `.env` 의 `CERTHUB_HOST_DATA_DIR`)의 소유자가 10001 이고 권한이 700 인지(`sudo ls -ldn /data/certhub`), 디스크 공간이 있는지 확인한다. 소유자가 다르면 `sudo chown -R 10001:10001 /data/certhub`. 소유자·권한이 맞는데도 나면 SELinux 표시를 확인한다 (`ls -Zd /data/certhub` 에 `container_file_t`, 3단계 "파일 놓기"). DB 파일이 망가졌으면 6단계의 "복구 (데이터 폴더가 망가졌을 때)". `compose.override.yaml` 에 `CERTHUB_DB_URL`·`CERTHUB_DATA_DIR` 을 넣었으면 지운다 |
| `[중지]` 뒤에 `배포 임시 폴더(...)의 소유자나 권한이 맞지 않다` 또는 `배포 임시 폴더(...)를 만들 수 없다` | 배포 때 개인키를 잠깐 푸는 폴더가 허브 계정 소유가 아니거나 다른 계정이 쓸 수 있다. Docker 에서는 컨테이너 안 `/dev/shm/certhub` 라 보통 나지 않는다. `compose.override.yaml` 에 `CERTHUB_RUNTIME_DIR` 을 넣었으면 지우거나, UID 10001 만 쓰는(권한 700) 폴더로 정한다 |
| 배포 시작·다시 배포·다음 단계 진행이 `허용 규칙에 맞지 않는 대상이 있어 배포를 시작하지 않았다: <대상 (항목)>` 로 거부 | 보낼 대상(배포 시작은 고른 범위 안의 배포 포함 대상) 가운데 설정 검사 명령·서비스·경로가 허용 규칙에 맞지 않는 것이 있다 (업그레이드 전에 저장한 대상이거나 `.env` 의 목록을 줄였다). 다음 단계 진행은 남은 대상만 다시 본다 (승인을 기다리는 사이 대상이나 `.env` 가 바뀌었다). DB 를 직접 고친 대상이면 이름·주소·포트·단계·IIS 사이트(`이름: 호스트 이름 형식이어야 한다` 등)나 읽을 수 없는 설정(`대상 설정: 형식이 잘못됐다`)일 수도 있다. 그런 대상도 목록·수정 화면에 `규칙 위반 — 배포할 수 없다` 로 보이고 배포 제외·삭제는 된다. 전체 목록은 `docker compose exec certhub python -m app.cli check-targets`. 대상 서버 화면에서 고치거나 배포 제외로 바꾸거나 삭제한다. 쓰던 명령·서비스·폴더가 맞으면 `.env` 의 `CERTHUB_EXTRA_*` 에 더하고 `docker compose up -d` (5단계 "대상 규칙") |
| 배포 기록에 `[허브] 대상 설정이 허용 규칙에 맞지 않아 대상에 접속하지 않았다:` | 배포가 도는 사이 그 대상 설정이나 규칙이 바뀌었다. 대상에는 접속하지 않았다. 적힌 까닭대로 대상 서버 화면에서 고친 뒤 다시 배포 |
| 대상 저장·CSV 가져오기가 `허용 목록에 없는 명령이다`, `허용 목록에 없는 서비스다`, `허용된 폴더 밖이다` 로 거부 | 목록에서 고른다. 다른 명령·서비스·폴더가 필요하면 허브 서버 관리자가 `.env` 의 `CERTHUB_EXTRA_TEST_CMDS`·`CERTHUB_EXTRA_SERVICES`·`CERTHUB_EXTRA_CERT_DIRS` 에 더하고 `docker compose up -d` |
| 대상 저장이 `시스템 파일·폴더라 쓸 수 없다`, `웹서버가 설정으로 읽어 들이는 폴더(...)에는 쓸 수 없다`, `'/' 나 넓은 폴더를 더해도 열리지 않는 폴더다`, `개인키 자리(private 폴더, .key 파일)에는 인증서를 쓸 수 없다`, `파일 이름 끝이 .pem, .crt, .cer 가운데 하나여야 한다` 로 거부 | 경로 규칙이다. `.env` 로는 열리지 않는 것이 있다 (시스템 파일·CA 묶음, `/etc/ssh/` 같은 시스템 폴더, `/etc/sssd/`·`/etc/openldap/`·`/etc/docker/` 처럼 다른 서비스가 믿는 CA 를 두는 폴더, `conf.d`·`sites-enabled` 처럼 웹서버가 설정으로 읽는 폴더). `/etc/ssl/certs/`·`/etc/pki/tls/certs/` 는 `CERTHUB_EXTRA_CERT_DIRS` 에 그 폴더를 이름으로 적어야 열린다. 인증서는 `/etc/nginx/ssl/` 처럼 웹서버 폴더 아래 별도 폴더에 둔다 |
| 배포 시작·다시 배포가 `인증서가 덮지 않는 대상이 있다: <이름들>. 그 대상을 배포 제외하거나 고른 대상에서 뺄 것.` 으로 거부 | 보낼 대상의 이름(접속 이름 = SNI)을 인증서의 SAN 이 덮지 않는다. 아무것도 시작하지 않았다. 버전 화면의 "이 인증서가 덮지 않는 배포 포함 대상" 목록과 대상 상세의 "기준 인증서와 이름"에서 확인한다. 와일드카드는 한 단계만 덮는다 (`*.example.com` 은 `example.com`·`a.b.example.com` 을 덮지 않는다). 이름이 IP 면 인증서의 IP SAN 에 있어야 한다 (DNS 이름 칸에 적힌 IP 는 인정하지 않는다). 대상 이름이 틀렸으면 대상 서버 화면에서 고치고, 그 서버에 다른 인증서를 쓴다면 배포 제외로 둔다. 검사를 끄는 설정은 없다 |
| 배포 시작이 `고른 대상 가운데 지금 배포할 수 없는 것이 있다`, `서버를 골랐지만 배포 범위가 '고른 서버만'이 아니다`, `이 인증서를 쓰지 않는 서버가 화면을 열 때 N대에서 지금 M대로 늘었다`, `화면이 오래됐다. 새로 고쳐 이 인증서를 쓰지 않는 서버 수를 확인한 뒤 다시 시작할 것.` 으로 거부 | 버전 화면을 연 사이 고른 대상이 삭제·이름 변경·배포 제외됐거나, 대상이 새로 들어오거나 점검이 접속 오류를 새로 남겨 '이 인증서를 쓰지 않는 서버'가 늘었거나, 서버를 골라 놓고 범위를 '고른 서버만'으로 바꾸지 않았다. 아무것도 시작하지 않았다. 버전 화면을 새로 고쳐 범위와 대수를 확인한 뒤 다시 시작한다 ([hub/README.md](hub/README.md) "화면"의 "배포 범위") |
| 대상 목록의 "배포 포함"이 `허용 규칙에 맞지 않아 배포 포함으로 바꿀 수 없다` 로 거부 | 그 대상을 대상 서버 화면에서 규칙에 맞게 고쳐 저장한다 (수정 화면의 "배포 대상에 포함"을 켜고 저장하면 함께 바뀐다). 배포 제외는 늘 된다 |
| 인증서 업로드가 `CA 인증서다 (BasicConstraints CA:TRUE)`, `X.509 v1 인증서라 CA 로 쓰일 수 있다`, `인증서 서명용이다 (KeyUsage keyCertSign)` 로 거부 | 개인키와 짝인 인증서가 CA 인증서이거나 CA 로 쓰일 수 있는 인증서다. 서버 인증서와 그 개인키를 올린다. 자체 서명 시험 인증서는 `-addext "basicConstraints=critical,CA:FALSE"` 로 다시 만든다 ([poc/README.md](poc/README.md) "시험용 인증서 만들기"). 체인 안의 중간 CA 인증서는 그대로 받는다 |
| 인증서 업로드가 `암호 반복 횟수(...)가 너무 크다` 또는 `scrypt 비용(...)이 너무 크다` 로 거부 | PFX·개인키 암호화의 반복 횟수가 1,000,000, scrypt 비용(N×r×p)이 1,048,576 을 넘는다. 보통 도구의 기본값(2,048~600,000회)으로 다시 내보낸다 |
| 인증서 업로드가 `개인키 파일에 PEM 블록이 너무 많다`, `개인키 파일의 PEM 구조를 읽을 수 없다 (BEGIN·END 줄이 짝이 맞지 않는다)`, `파일 구조가 너무 크거나 깊어 확인할 수 없다`, `파일 구조를 읽을 수 없다` 로 거부 | 개인키 파일은 개인키만 담는다 (PEM 블록 8개까지. 보통 1개, EC 매개변수와 함께면 2개). 파일을 손으로 고쳤거나 여러 파일을 이어 붙였으면 원래 도구로 다시 내보낸다 |
| 인증서 업로드가 `인증서 이름(CN)이 너무 길다` 또는 `인증서 이름(CN·SAN)에 제어 문자가 있다` 로 거부 | CN 은 255자까지이고 CN·SAN 에 제어 문자를 쓸 수 없다. 인증서를 다시 발급한다 |
| 접속 계정 추가·고치기가 `이름은 64자, 계정은 128자까지다.`(고치기는 `계정은 128자까지다.`) 또는 `SSH 계정에 ... 쓸 수 없다.` 로 거부 | 이름 64자, 계정 128자까지다. SSH 계정에는 `` $ % " \ ` `` 와 공백·제어 문자를 쓸 수 없다. Windows 도메인 계정은 `user@domain` 형식으로 적는다 |
| 화면에서 저장·로그인할 때 `요청 검증 실패 (CSRF). 화면을 새로 고친 뒤 다시 시도할 것.` (403) | 업그레이드 전에 열어 둔 화면이거나, 그 뒤 다른 탭에서 다시 로그인·로그아웃한 화면이다. 새로 고친 뒤 다시 한다. 새로 고쳐도 되풀이되면 브라우저가 `certhub_session` 쿠키를 막는지 확인한다 |
| 대상 수정·삭제·배포 제외/포함이 `대상이 바뀌었다 (화면: ..., 지금: ...). 목록을 새로 고친 뒤 다시 할 것`, 접속 계정 고치기·삭제가 `접속 계정이 바뀌었다 ...` 로 거부 | 화면을 연 사이 그 대상·접속 계정의 이름이 바뀌었거나, 지워진 뒤 다른 것이 같은 번호를 받았다. 아무것도 바꾸지 않았다. 목록을 새로 고친 뒤 다시 한다 |
| `배포 실행 중 오류: InvalidTag` | 그 인증서 버전의 개인키나 그 대상의 접속 계정 암호를 지금 `master.key` 로 풀 수 없다. 키가 통째로 틀리면 허브가 시작하지 않으므로, 이 오류는 키가 바뀐 동안 만든 항목이 섞였을 때 난다. 시작 로그의 `풀지 못하는 값이 있다` 경고와 6단계 `check-key` 가 그 항목을 알려 준다. 맞는 키가 있으면 6단계 "키만 되돌리기", 없으면 그 인증서는 새로 받아 올리고 접속 계정은 새 이름으로 만들어 대상에 다시 지정한다. 6단계 복구 전체는 DB도 망가졌을 때만 한다 (마지막 백업 뒤의 변경을 잃는다) |
| `제한 시간(600초) 초과` | 허브가 그 대상의 플레이북을 강제로 끝내고 실패로 기록한다. 플레이북 안의 복구 단계도 함께 끝나므로 **이전 인증서로 자동 복구되지 않는다.** 대상은 새 파일이 놓이기만 하고 reload 전이거나, 인증서와 개인키가 섞였거나, 새 인증서가 적용됐지만 검증되지 않은 채일 수 있다. 대상 서버에서 이미 실행 중이던 작업 하나는 끝까지 돌 수 있다 (허브의 ssh 연결 유지 프로세스는 약 60초 뒤 스스로 끝난다). 4단계 "허브를 멈출 때"의 "강제로 끝낼 때" 점검 뒤 다시 배포. 기록이 "제공 중인 인증서 지문 조회"의 재시도(`FAILED - RETRYING`)에서 끝났으면, 허브에서 대상 TLS 포트로 가는 접속을 방화벽이 응답 없이 버리는지(DROP) 확인한다 (시도마다 약 2분 기다린다) |
| `[허브 검증 실패]` | 플레이북은 성공(검증 통과)했지만 허브가 직접 확인한 제공 인증서가 없거나 달랐다. 자동 복구는 돌지 않았으므로 새 인증서가 적용돼 있다. 주소 칸에 이름을 넣었다면 그 이름이 여러 IP로 풀리는지(허브는 주소 칸으로 접속하고 이름 칸은 SNI 로만 쓴다), 부하 분산 장비 뒤인지, 일시적인 접속 실패인지 확인하고 점검 뒤 다시 배포 |
| 알림 발송 실패 `[mail]` 에 `CERTIFICATE_VERIFY_FAILED` 와 `unable to get local issuer certificate` / `self-signed certificate` | 메일 서버 인증서를 발급한 CA 를 허브가 모른다. 내부 CA 면 루트 인증서(중간 CA 가 있으면 이어 붙인 PEM)를 `secrets/` 에 두고(소유자 10001, 권한 600) `.env` 의 `CERTHUB_SMTP_CA_FILE` 을 지정한 뒤 `docker compose up -d`. 검증을 `ignore` 로 끄지 않는다 |
| 알림 발송 실패 `[mail]` 에 `Hostname mismatch` / `IP address mismatch` | `CERTHUB_SMTP_HOST` 를 메일 서버 인증서에 적힌 DNS 이름으로 바꾼다 (컨테이너 안에서 풀려야 한다) |
| `SMTPNotSupportedError: STARTTLS extension not supported by server` | 메일 서버가 그 포트에서 STARTTLS 를 내세우지 않는다. 허브는 암호화 없이 보내지 않는다. 포트와 암호화 방식(보통 587 STARTTLS, 465 SSL, 25 없음)을 메일 담당자에게 확인 |
| `TLS 없이 메일 서버에 로그인하지 않는다`, `인증서를 검증하지 않는 연결(...)로는 메일 서버에 로그인하지 않는다` | `CERTHUB_SMTP_USER` 가 있으면 TLS 를 켜고 인증서를 검증해야 로그인한다. TLS 를 켜거나, 로그인 없는 내부 릴레이를 쓰고 `CERTHUB_SMTP_USER`·`_PASSWORD` 를 비운다 |
| `SMTPRecipientsRefused` / `SMTPSenderRefused` | 메일 서버가 받는 사람이나 보내는 주소를 거부했다. 허브 IP 의 릴레이 허용, `CERTHUB_SMTP_TO`·`CERTHUB_SMTP_FROM` 확인 (주소는 로그와 화면에 남기지 않는다) |
| 화면에 `보낸 내용이 너무 크다` | 요청 크기 제한(인증서 업로드 5MB, CSV 가져오기 2MB, 배포 시작(버전 화면) 256KB, 그 밖의 화면 16KB)을 넘었다. 아무것도 저장하지 않았다. 파일은 파일마다 1MB 까지이고, 큰 CSV 는 나눠서 가져온다 |
| 메일 로그인 실패 등 `.env` 값이 이상함 | 값의 `$`, "공백 + #" 을 작은따옴표로 감쌌는지. 글자 수 확인: `docker compose exec certhub python -c "import os; print(len(os.environ['CERTHUB_SMTP_PASSWORD']))"` |
| 화면이 안 열림 | `docker compose ps` (healthy? `Restarting` 이면 위 `[중지]` 행), `docker compose logs`, SSH 터널이 열려 있는지(`AllowTcpForwarding`), `.env` 의 `CERTHUB_BIND`·`CERTHUB_PORT` |

## 검증 범위

2026-12-22, 최종 코드로 만든 이미지를 Docker Desktop(Windows, Docker 29.7)에서 시험했다. 대상은 가짜 서버 컨테이너(SSH + sudo + nginx)다. 2026-12-28 보강판(묶음 `2026.12.28.2`)은 같은 환경에서 자동 테스트 세 줄과 "12-28" 이 붙은 줄을 다시 시험했다.

| 항목 | 결과 |
|---|---|
| 이미지 빌드: Python 3.12 / Debian 13, ansible-core 2.21.7 또는 2.16.20, pywinrm 0.5.0, ansible.windows 3.9.2 | 성공 |
| 컨테이너 상태: root 아닌 계정(UID 10001), 읽기 전용 파일시스템(쓰기는 `/data`·`/tmp`·`/dev/shm` 만), 권한 모두 제거(CapEff 0, no-new-privileges), setuid·setgid 파일 0개, 임시 공간 크기 제한, 프로세스 제한, 고정 이름, 듣는 포트는 8000 하나, 이미지에 비밀·테스트 파일 없음, `StopTimeout` 75 | 확인 |
| 화면 보안: 보안 헤더(CSP `default-src 'none'`, `frame-ancestors 'none'`, nosniff, `no-store`), 화면에 인라인 스크립트·스타일 없음(브라우저 콘솔에 CSP 위반 없음), 본문 크기 제한 413, viewer 의 쓰기 화면 403, 사용 중지·`logout-user` 로 열린 세션 끊김, `http://certhub.localhost:<포트>` 로 접속 | 9/9, 브라우저 확인 |
| 대상 입력 규칙: 허용 목록 밖 설정 검사 명령, 셸 문법(`;`), 시스템 폴더(`/etc/cron.d`), 신뢰 인증서 폴더(`/etc/ssl/certs`), 설정 폴더(`conf.d`), 허용 목록 밖 서비스를 새 대상·수정 모두 거부하고 저장하지 않음. 컨테이너 안 `check-targets` | 13/13 |
| HTTP 로그인과 세션 유지, 127.0.0.1 로만 열림 | 확인 |
| 자동 테스트: 최종 이미지 안에서 (리눅스 전용 시험 포함, 네트워크 없이. 12-28 보강판) | ansible-core 2.21 이미지 1100개 통과, 1개 건너뜀 (소스 폴더 전용). 2.16 이미지 1100개 통과, 1개 건너뜀 |
| 자동 테스트: Windows 개발 PC (Python 3.11, 12-30) | 1243개 통과, 9개 건너뜀 (리눅스 전용) |
| 자동 테스트: PostgreSQL 16 (TLS `verify-full`, 최소 권한 계정, 12-28. 아래 "PostgreSQL" 줄) | 1071개 통과, 30개 건너뜀 (SQLite 전용, 리눅스 전용). 로그·출력에 암호 없음 |
| 보강 기능 종단 시험 (12-28, 2.21 이미지, 가짜 nginx 4대. 옛 이미지로 쌓은 DB 를 새 이미지로 올려서): 시작 전 `check-targets`·`check-key`, 옛 DB 에 배포 범위 칸 자동 추가, 새 인증서를 올린 직후 4대 모두 `이전 버전 #2`(불일치 아님)와 상태 거르기, 인증서가 덮지 않는 이름의 대상이 있으면 전체 배포 거부 → 배포 제외 뒤 진행, 접속 계정의 계정을 틀리게 고치면 고른 배포 실패 → 되돌린 뒤 고른 서버 1대만 성공(결과에 그 1대뿐), 그 뒤 점검에서 나머지 3대에 `배포한 인증서와 다름` 알림 없음, "이 인증서를 쓰지 않는 서버만"(화면보다 늘어난 수는 거부, 승인 받기 켬)으로 3대 성공 → 4대 `일치`, 대상 상세의 배포 이력·전체 지문, 배포 기록·인증서 버전 목록, 감사 기록 `credential.update`·`scan.start`(암호 값 없음), 브라우저 콘솔에 CSP 위반 없음 | 27/27 |
| `/appl`·`/data` 배치 (12-28, Docker Desktop VM 안의 폴더): 데이터 폴더가 없으면 `bind source path does not exist` 로 시작하지 않음, 10001 소유 700 폴더에 DB·`master.key`·`session.key`(600) 생성, `down`/`up` 뒤 데이터·로그인 유지, root 소유 폴더면 허브가 `unable to open database file` 로 시작 거부, 폴더 권한 755 면 시작 로그에 경고(700 이면 없음), Docker 볼륨(`certhub-data`)의 데이터를 새 폴더로 옮겨 `cert 2/2`, 묶음의 tar·`compose.yaml`·`.env.example` 만으로 새 폴더에 설치하고 4대 배포 | 확인 |
| 명령 묶음 통째로 붙여 넣기 (12-28, 실제 Compose v5.5.1, `bash < 묶음` 으로 흉내): 6단계 DB 백업 묶음에서 `docker compose run -T` 줄에 `< /dev/null` 이 없으면 첫 `run` 이 뒤 줄을 표준 입력으로 먹어 `sha256sum`·`docker compose start` 가 돌지 않고 허브가 멈춘 채 남음. `< /dev/null` 을 붙인 지금 묶음은 끝까지 돌고 허브가 다시 뜸. `check-key --key-file /data/master.key < /dev/null`, `check-targets < /dev/null`, `cat ... < /dev/null | cmp` 형태 확인 | 확인 |
| 인벤토리 값 `!unsafe` (12-24, ansible-core 2.21·2.16 이미지 각각): `{{`·`{%` 가 든 접속 암호는 화면이 저장 거부, `{#`(Jinja 주석)·`$`·따옴표·`` ` ``·`!` 가 든 sudo 암호는 글자 그대로 sudo 에 전달되어 배포 성공(템플릿으로 풀리지 않음), 배포 기록에 그 암호 없음. 대조로 대상의 암호를 바꾸면 그 대상만 실패 | 2.21·2.16 모두 7/7 |
| 배포 스크립트 (12-30, 허브 이미지 2.21.7·2.16.20 각각의 컨테이너 안에서 플레이북을 로컬 접속으로 실행. Tomcat·HAProxy 자리에는 시험용 TLS 서버): Tomcat 키스토어 교체와 소유자·권한 유지, 암호가 다르거나 JKS·링크면 바꾸지 않음, 다른 인증서가 나오거나 다시 시작이 실패하면 되돌림, 디스크가 차서 사본을 만들지 못하면 원래 파일을 건드리지 않음, 되돌리기도 실패하면 바꾸기 전 파일을 남김, 합친 파일 교체와 DH PARAMETERS 유지, 새 인증서를 7초 늦게 내놓는 서비스를 기다림, 문법이 틀리면 실행하지 않음, 임시 폴더와 개인키가 남지 않음 | 두 버전 모두 22/22. **실제 Tomcat·HAProxy 서버에서는 돌려 보지 않았다** |
| 인벤토리 값이 글자 그대로 가는지 (12-30, 2.21.7·2.16.20): `0123`, `yes`, `null`, `12:30`, 템플릿 글자가 든 값과 암호. 전에는 2.21 이 `0123` 을 83, `yes` 를 True 로 바꿔 그런 암호로는 로그인할 수 없었다 | 두 버전 모두 그대로 |
| 강제 종료 신호 (12-24, 2.21·2.16 이미지 각각): `docker compose stop` 으로 기다리는 중(기다림 45초) 5초 뒤 `docker compose kill -s SIGINT certhub` → tini 를 거쳐 허브가 바로 플레이북을 강제로 끝냄(로그 `강제 종료 신호(SIGINT)를 받아 ...`, 메모 `강제 종료 신호(SIGINT)를 받아 기다리지 않고`), 다시 켠 뒤 다시 배포로 복구. 2.16 이미지에서도 정상 종료(기다림)와 단계마다 승인 받기 시험이 같게 통과 | 2.21 5/5, 2.16 31/31 |
| 단계마다 승인 받기 (12-23, 최종 이미지, 대상 2대): 배포 양식의 체크 상자 기본 켜짐, 시험 단계 뒤 `승인 대기` 로 멈춤(다음 단계 서버는 옛 인증서 그대로, 풀어 둔 개인키 없음), 승인 대기 중 새 배포 거부, 현황 화면 안내, 허브 재시작 뒤에도 `승인 대기`(종료는 기다리지 않음), 오래된 화면의 "다음 단계 진행" 거부, 진행 뒤 나머지 단계 배포 성공, 승인 대기 중 "배포 중단"은 바로 `중단됨`(남은 대상 건너뜀, 옛 인증서 그대로), 감사 기록 `deploy.hold`·`deploy.continue`·`deploy.cancel` | 20/20, 브라우저 확인 |
| PostgreSQL 16 접속 보안 (Docker 밖에서 쓸 때만. 이미지는 SQLite): 맞는 CA 로만 연결, 다른 CA·`sslmode=disable` 거부, 인증서 확인 없는 주소는 허브·관리 명령이 시작 전에 거부, 틀린 암호·연결 실패 메시지와 로그에 암호 없음, libpq 암호 파일(`PGPASSFILE`) 연결 | 확인 |
| 정상 종료 (`docker compose stop`, 기다림 45초): 돌던 대상의 플레이북을 끝까지 마친 뒤 31초에 종료, 다음 단계는 건너뜀으로 기록(인증서 그대로), 배포 상태 "허브 종료로 멈춤", 다시 켠 뒤 건너뛴 대상 다시 배포 성공 | 7/7 |
| 강제 종료 (기다림 5초): 5초 뒤 플레이북을 강제로 끝내고 기록에 "[허브] 허브 종료로 플레이북을 강제로 끝냈다" 안내, 다시 켠 뒤 다시 배포로 2대 모두 새 인증서 | 4/4 |
| 종단 시험 1 (대상 1대): 화면 조작으로 배포 → 제공 인증서 지문 확인, 검증 실패 시 이전 인증서로 복구(위 OpenSSL 오류 문장), 실패한 대상 다시 배포, 제한 시간 초과 때 허브 쪽 ansible·ssh 프로세스 정리, 점검 | ansible-core 2.21·2.16 모두 10/10 |
| 종단 시험 2 (대상 6대, 2.21): 시험 1대 → 5대 동시 배포(16초), sudo 암호 계정, ed25519 해시 known_hosts. `requiretty` 대상과 sudo 암호가 틀린 대상만 실패하고(위 오류 문장) 인증서는 그대로, 기록에 sudo 암호 없음. 백업(세션 키 제외) → 새 볼륨에 복구 → 옛 세션 무효 → 복구한 DB의 개인키·sudo 암호로 6대 재배포 | 14/14 |
| 종단 시험 3 (대상 6대, 묶음 2대씩): 실패한 대상만 다시 배포, 건너뛴 대상 함께 보내기, 더 최근 배포가 생긴 옛 배포의 다시 배포 거부, 배포 제외로 바뀐 대상 빼기, 건너뛴 대상의 불일치 알림과 해소 | 23/23 |
| `master.key` 절차: 6단계 키 확인 명령(맞는 키 `n/n`, 틀린 키 `0/n`, 두 키로 만든 항목이 섞인 DB 는 두 키가 나눠 가짐. 앱 암호화 함수로 만든 시험 DB, 허브 이미지 안), 키 파일이 사라지거나 다른 키면 허브가 `[중지]` 로 시작을 거부(끝 코드 3, 새 키를 만들지 않음. 최종 이미지에서 다시 확인), 컨테이너 안 `check-key --key-file /data/master.key` 는 `3/3`, 무작위 키는 `0/3` | 확인 |
| Windows PowerShell 로 만든 `.sha256` 파일을 `sha256sum -c` 가 읽음 (2단계 명령) | 확인 |
| 소스 없이 이미지 + `compose.yaml` + `.env` 만으로 기동, 이미지 `docker save` / `docker load` | 확인 (12-10 빌드. 기반 이미지·패키지 같음) |
| IIS용 PFX 생성(일반 / `pfx_legacy`), NTLM 계산 | 컨테이너 안에서 확인 (12-10 빌드) |
| 자원 | 5대 동시 배포 때 메모리 최대 492MiB, 프로세스 58개 |

시험하지 않은 것: live-restore 를 켠 Docker, 실제 서버(배포판별), Apache, Windows IIS로의 실제 배포와 WinRM 접속·인증서 검증, PowerShell 버전 조건, Linux 허브 서버에서만 드러나는 것(`secrets` 의 chown 10001, SELinux, firewalld, Docker 28 미만), SSH 터널 접속, 사내 메일 서버. "단계마다 승인 받기"의 `승인 대기 오래됨` 알림은 자동 테스트로만 확인했다 (종단 시험에서 24시간을 기다리지 않았다). 2026-12-28 에 더한 화면(거르기·정렬·서버 고르기)을 대상 100대로 본 것은 시험 클라이언트로 저장한 화면뿐이다 (종단 시험은 4~5대). `/data/certhub` 는 Docker Desktop VM 안의 폴더로만 시험했다 (Linux 허브 서버의 디스크와 SELinux 표시는 아님).

## 알려진 한계 (프로그램 수정 예정)

Docker 설정이 아니라 허브 프로그램 쪽 문제다. 고치기 전까지는 위 운영 절차로 피한다.

- 허브를 멈출 때 기다릴 시간(`CERTHUB_SHUTDOWN_TIMEOUT`)을 넘기거나 강제 종료 신호(SIGINT)를 받으면 돌던 플레이북을 강제로 끝낸다. 그 대상은 복구 단계 없이 확인되지 않은 채 남는다. Docker 가 `stop_grace_period` 뒤 강제로 끝내거나 전원이 끊기면 결과도 기록하지 못한다 → 4단계 "허브를 멈출 때"의 점검 뒤 다시 배포
- 배포 기록은 PEM 개인키 블록(`-----BEGIN ... PRIVATE KEY-----` 등, JSON·YAML 로 이스케이프된 꼴 포함)과 그 대상의 접속 계정 암호만 가린다. PEM 머리가 없는 base64·DER 개인키와 PuTTY `.ppk` 는 가리지 못한다. 기록이 20만 자를 넘으면 앞 4만 자와 뒤 16만 자만, 한 줄이 8천 자를 넘으면 그 줄의 앞뒤만 남긴다. 옛 버전이 저장한 기록은 화면에서만 개인키를 가리고(접속 암호는 가리지 않는다) DB 와 DB 백업에는 그대로 있다 → 4단계 "사용자 접근 끊기" 5의 확인 명령
- operator 는 같은 서버를 가리키는 대상을 하나 더 만들어, 허용 폴더 안의 다른 사이트 인증서·개인키 파일을 덮어쓸 수 있다. 허브는 대상끼리 경로가 겹치는지 보지 않는다. 주소 칸이 같은 대상(대소문자는 가리지 않는다)은 한 묶음 안에서도 한 대씩 차례로 배포하지만, 같은 서버를 IP 와 이름으로 따로 적은 대상은 동시에 돌 수 있다 → 한 서버의 대상들은 주소 칸을 같은 값으로 적는다. operator 를 줄 사람은 3단계 "역할"
- Linux 대상의 복구 단계는 플레이북이 스스로 실패할 때만 돈다 (도중에 접속이 끊기거나 제한 시간 초과, 허브 종료의 강제 처리 때는 돌지 않는다). 복구는 `.prev` 의 내용과 권한을 되돌리고 이번에 새로 만든 파일을 지우지만, 복구 뒤 설정 검사나 reload 가 실패하면 그대로 멈춘다 ([poc/README.md](poc/README.md) "알려진 한계")
- 스크립트 대상은 Linux 만 된다 (Windows 용 `.ps1` 은 없다). 허브는 스크립트가 무엇을 하는지 확인하지 못한다: 머리말의 형식과 문법(`bash -n`)만 보고, 성공은 제공 인증서 지문으로 판단한다. 되돌리기도 스크립트의 `rollback` 이 한다. 도중에 접속이 끊기거나 제한 시간을 넘기거나 강제로 끝나면 `rollback` 이 불리지 않고, 대상의 `/tmp/certhub-*` 에 개인키와 암호 파일이 남을 수 있다 → 서버를 확인한 뒤 지운다
- PFX 의 암호로 묶인 영역(encryptedData) 안에 또 든 개인키는 풀기 전에는 볼 수 없어, 그 개인키의 암호 반복 횟수는 풀기 전에 막지 못한다
- 훔친 세션 쿠키는 그 사용자가 로그아웃하거나 로그인 8시간이 지날 때까지 쓸 수 있다 (CSRF 토큰은 다른 사이트가 보내는 양식만 막는다) → 의심되면 4단계 "사용자 접근 끊기"
- 대상 1대가 제한 시간을 넘기면 허브는 그 플레이북을 끝내지만 자동 복구는 돌지 않는다. 대상 서버에서 이미 실행 중이던 작업 하나는 끝까지 돌 수 있다 → 7단계 표, 4단계 점검 뒤 다시 배포
- "단계마다 승인 받기"는 단계 사이에서만 멈춘다. 가장 낮은 단계 안에서 첫 한 대 뒤에는 멈추지 않고, 단계가 하나뿐이면 멈추지 않는다 → 한 대만 먼저 보려면 배포 범위 '고른 서버만'으로 그 한 대만 보낸다 (2단계). 허브의 성공 판단은 제공 인증서 지문 비교뿐이므로 서비스가 제대로 도는지는 "다음 단계 진행" 전에 사람이 본다
- 승인 대기 동안에는 새 배포와 다시 배포가 모두 막히고, 그사이 새 인증서를 올리면 그 배포는 더 진행할 수 없다 → 중단한 뒤 새 버전을 배포한다. "다음 단계 진행"은 admin·operator 누구나(배포를 시작한 사람도) 누를 수 있다. 2인 승인은 없다
- "다음 단계 진행" 뒤 개인키를 풀거나 배포 임시 폴더를 준비하다 실패하면 배포는 `실패`(메모 `배포 실행 중 오류: ...`)로 끝나고 남은 대상은 `건너뜀` 이 된다. 승인 대기로 돌아가지 않는다 → 까닭을 고친 뒤 "건너뛴 대상 N대 다시 배포"
- 로그인 확인은 허브 전체에서 한 번에 하나씩 하고, 틀리면 0.5초 늦게 답한다 (암호 대입은 초당 2번 아래). 기다리는 시도는 접속 주소별로, 한 주소 안에서는 계정 이름별로 돌아가며 처리한다. SSH 터널로 들어온 접속은 모두 한 주소로 보이므로 계정별로만 나뉜다: 한 계정에 틀린 시도가 몰려도 다른 계정의 로그인은 거의 늦지 않지만, 그 계정의 로그인은 몰린 시도 뒤에서 기다리고 (다른 계정의 시도가 끼어들면 더 늦어진다), 계정 이름을 바꿔 가며 몰리면 다른 로그인도 그 이름 수만큼 기다린다 (이름 20개면 약 10초). 다른 화면, 이미 로그인한 사용자, 배포·점검은 영향받지 않는다
- 대상은 번호와 이름이 모두 같아야 같은 대상으로 본다. 이름을 바꾸면 대상 상세의 배포 이력에 옛 이름의 행이 나오지 않고(수만 알린다), '배포한 인증서와 다름' 알림의 기준도 가장 최근 전체 배포로 돌아간다 → 고른 서버 배포로 새 인증서를 받은 대상의 이름을 바꿨다면 '고른 서버만'으로 그 대상에 한 번 다시 보낸다 ([hub/README.md](hub/README.md) "점검과 알림")
- 요청 크기는 제한하지만(16KB, 업로드 5MB, CSV 2MB, 배포 시작 256KB) 아주 천천히 보내는 연결의 시간은 제한하지 않는다. 계정 없이도 연결을 많이 붙잡아 둘 수 있다 → 화면은 127.0.0.1 로만 열고 허브 서버 셸 계정과 SSH 터널 계정을 최소로 둔다. NIC 로 열 때는 방화벽에서 관리자 PC 만 허용한다
