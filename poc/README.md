# 인증서 배포 PoC

UI 없이 Ansible만으로 Nginx, Apache, IIS 각 1대에 인증서를 교체·검증·복구하는 시험용 구성.

**상태: 실제 서버에서 실행해 본 적 없음.** 허브 Docker 이미지 안에서 가짜 Linux 대상 컨테이너(SSH + sudo + nginx)로 교체·검증·복구를 시험했다 ([../README.md](../README.md) "검증 범위"). Apache 와 IIS 는 문법만 확인했다. 특히 IIS 바인딩 교체 스크립트는 PoC에서 동작을 확인해야 한다.

## 구성

```
deploy.yml                      전체 흐름 (사전 검사 -> Linux -> 스크립트 -> IIS)
tasks/verify_served_cert.yml    TLS 접속으로 제공 인증서 지문 확인
roles/cert_pem/                 Nginx, Apache 공용 (PEM 파일 교체 + reload)
roles/cert_iis/                 IIS (PFX 가져오기 + 바인딩 교체)
roles/cert_script/              배포 스크립트 (Tomcat 등. 허브가 부를 때만 쓴다. ../scripts/README.md)
inventory.example.yml           인벤토리 예시
requirements.yml                필요한 Ansible 컬렉션
```

## 준비 (허브 = 제어 노드, Linux)

Docker로 운영할 때는 이 절이 필요 없다. 허브 이미지에 모두 들어 있다 ([../README.md](../README.md)). 아래는 Docker 없이 PoC를 돌릴 때.

필요한 것: `ansible-core`, `pywinrm`, `openssl`, 컬렉션 `ansible.windows`.

폐쇄망이므로 인터넷이 되는 PC에서 받아 반입한다. 반입 PC와 허브의 OS·Python 버전을 맞출 것.

```bash
# 인터넷 PC
pip download ansible-core pywinrm -d wheels/
ansible-galaxy collection download -r requirements.yml -p collections/

# 허브
pip install --no-index --find-links wheels/ ansible-core pywinrm
ansible-galaxy collection install -r collections/requirements.yml -p ~/.ansible/collections
```

## 대상 서버 준비

**Linux**
- Python 3.9 이상 (허브 기본 이미지 ansible-core 2.21 기준). 3.8 이하만 있는 서버(CentOS·RHEL 7, RHEL·Rocky 8, Ubuntu 20.04 이하, Debian 10 이하)가 있으면 python3.9 이상을 따로 설치하거나 허브 이미지를 ansible-core 2.16 으로 빌드한다 ([../README.md](../README.md) 1단계)
- 배포용 계정(`certdeploy`) 생성. 허브 공개키를 `~/.ssh/authorized_keys` 에 허브 IP에서만 쓰이게 등록한다 (호스트 이름이 아니라 IP, 여러 개면 쉼표로 모두):
  `from="10.0.0.5",no-agent-forwarding,no-port-forwarding,no-X11-forwarding ssh-ed25519 AAAA... certhub`
- SSH 는 22번 포트로만 접속한다 (다른 SSH 포트는 지원하지 않는다). 허브는 이 밖에 대상의 웹 TLS 포트(허브에 등록한 대상의 포트, 기본 443)에도 허브 서버 IP에서 직접 접속해 제공 인증서를 확인한다 (배포 검증, 배포 전후 확인, 정기 점검). 허브 IP에서 두 포트를 모두 열어 둔다. TLS 포트가 거부되면 배포가 검증 단계에서 실패해 이전 인증서로 복구되고, 방화벽이 응답 없이 버리면(DROP) 검증 재시도가 제한 시간(기본 600초)을 넘겨 자동 복구 없이 실패로 끝난다. 정기 점검에서는 그 대상이 접속 불가로만 나오고 불일치·만료 알림은 판단하지 않는다
- sudo 권한 필요 (파일 배치, 설정 검사, reload). Ansible 은 모든 작업을 `sudo -u root /bin/sh -c '...'` 형태로 실행하므로 sudoers 를 명령별(cp, nginx -t, systemctl reload 등)로 줄일 수 없다. 줄이면 모든 Linux 배포가 sudo 오류로 실패하고, `/bin/sh` 만 허용해도 root 전체와 같다. 배포 계정은 사실상 root 라고 보고 `certdeploy ALL=(root) ALL` 로 두되, 아래처럼 암호를 묻는 sudo 와 `authorized_keys` 의 `from=` 제한으로 보호하고 허브 서버 접근을 통제한다. 설정 검사 명령(`cert_test_cmd`)도 root 로 실행된다. 허브는 허용 목록에 있는 명령만 보낸다 (허브 서버 관리자가 `.env` 의 `CERTHUB_EXTRA_TEST_CMDS` 로 늘린다). PoC 를 단독으로 실행하면 인벤토리의 `cert_test_cmd` 를 공백으로 나눠 셸 없이 그대로 실행한다 (따옴표나 `&&`·`|`·`>` 같은 셸 문법은 해석하지 않는다).
- 암호를 묻는 sudo 를 권장한다. 허브의 접속 계정 암호 칸에 그 sudo 암호를 넣는다. 암호 없는 sudo 면 허브의 키 파일 하나로 모든 대상의 root 가 된다.
- sudo 설정에 `requiretty` 가 있으면 실패한다 (`sudo: sorry, you must have a tty to run sudo`). `Defaults:certdeploy !requiretty` 로 푼다
- 웹서버 설정이 이미 `cert_path`, `key_path` 파일을 가리키고 있어야 한다. 이 플레이북은 설정 파일을 고치지 않는다.

**Windows**
- PowerShell 5.1 과 `IISAdministration` 모듈. Windows Server 2016 이상은 기본으로 있다. 2012·2012 R2 는 WMF 5.1 을 설치하고 `IISAdministration` 모듈을 반입해 설치한다. 확인: `$PSVersionTable.PSVersion`, `Get-Module -ListAvailable IISAdministration`
- WinRM HTTPS(5986) 리스너 활성화, 허브 IP에서만 접근 허용. 검증·점검을 위해 IIS 사이트의 https 포트(허브에 등록한 대상의 포트, 기본 443)도 허브 IP에서 접속할 수 있어야 한다
- 리스너 인증서의 SAN에 허브가 접속할 DNS 이름(보통 서버 FQDN)이 있어야 한다. 허브의 대상 주소에는 그 이름을 쓴다. 내부 CA로 발급하는 편이 낫다 (서버마다 자체 서명이면 허브에 모든 서버의 인증서를 넣어야 한다)
- 배포용 계정은 로컬 관리자 권한 필요 (인증서 저장소, IIS 구성 변경). 허브는 NTLM 으로 인증한다
- 사이트에 https 바인딩이 이미 있어야 한다. 최초 바인딩은 수동으로 만든다.
- 배포는 그 사이트의 **모든** https 바인딩을 새 인증서로 바꾼다. 와일드카드가 덮지 않는 이름의 https 바인딩이 같은 사이트에 있으면 그 이름은 인증서 오류가 나지만, 허브 검증은 대상 이름 하나(SNI)만 확인하므로 배포는 성공으로 끝난다. 그런 사이트는 대상으로 등록하지 않거나 바인딩을 먼저 정리한다. SNI 를 쓰지 않는 바인딩은 같은 IP:포트를 쓰는 다른 사이트의 인증서도 함께 바뀐다.
- 실패 시 복구는 모든 https 바인딩을 첫 번째 바인딩의 이전 인증서로 되돌린다. 그 인증서가 `LocalMachine\My` 에 있어야 한다 (Web Hosting 등 다른 저장소에 있으면 복구가 실패해 새 인증서가 걸린 채 남는다).
- Windows Server 2016 이하면 인벤토리에 `pfx_legacy: true` (허브에서는 대상의 `pfx_legacy`)

## 시험용 인증서 만들기

PoC 동안은 실제 와일드카드 인증서 대신 자체 서명 인증서를 쓴다.

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
  -keyout test.key -out test.fullchain.pem \
  -subj "/CN=*.example.internal" \
  -addext "subjectAltName=DNS:*.example.internal,DNS:example.internal" \
  -addext "basicConstraints=critical,CA:FALSE"
```

체인이 1개라는 경고가 나오는 것은 자체 서명이라 정상이다. `basicConstraints=critical,CA:FALSE` 를 빼면 OpenSSL 기본 설정이 CA 인증서(CA:TRUE)로 만든다 (OpenSSL 3.5 에서 확인). 허브는 개인키와 짝인 인증서가 CA 인증서이거나 CA 로 쓰일 수 있으면(X.509 v1, KeyUsage keyCertSign) 업로드를 거부한다.

## 실행 순서

```bash
cp inventory.example.yml inventory.yml      # 실제 값으로 수정

# 1. 문법 검사
ansible-playbook -i inventory.yml deploy.yml --syntax-check

# 2. 접속 확인
ansible -i inventory.yml nginx:apache -m ansible.builtin.ping
ansible -i inventory.yml iis -m ansible.windows.win_ping -k

# 3. 한 대만 배포
ansible-playbook -i inventory.yml deploy.yml --limit localhost,web01.example.internal \
  -e cert_fullchain_file=$PWD/test.fullchain.pem -e cert_key_file=$PWD/test.key -K

# 4. 전체 배포
ansible-playbook -i inventory.yml deploy.yml \
  -e cert_fullchain_file=$PWD/test.fullchain.pem -e cert_key_file=$PWD/test.key -k -K
```

`--limit` 을 쓸 때는 `localhost` 를 반드시 포함한다. 사전 검사에서 계산한 지문을 뒤 단계가 사용한다.

## 복구 동작 시험

검증 포트를 일부러 틀리게 주면 검증이 실패하고 복구 경로가 실행된다.

```bash
ansible-playbook -i inventory.yml deploy.yml --limit localhost,web01.example.internal \
  -e cert_fullchain_file=$PWD/test.fullchain.pem -e cert_key_file=$PWD/test.key \
  -e verify_port=1 -K
```

기대 결과: 작업이 실패로 끝나고, 서버는 이전 인증서를 계속 제공한다.

Linux 대상의 복구 단계(플레이북이 실패할 때 돈다):

- 배포 전에 있던 인증서·개인키는 `.prev` 백업에서 되돌린다. 백업과 복구 모두 원래 파일의 권한(mode)을 그대로 쓴다.
- 배포 전에 없던 파일(이번 실행이 새로 만든 것)은 지운다.
- 그 뒤 설정 검사와 reload 를 다시 하고, 작업을 실패로 끝낸다 (`배포 실패. 이전 인증서로 복구했다 (이번에 새로 만든 파일은 지웠다).`).
- `.prev` 백업은 지우지 않는다 (아래 "알려진 한계"의 수동 복구가 쓴다).
- 제한 시간 초과나 허브 종료로 플레이북이 강제로 끝나면 복구 단계는 돌지 않는다.

## PoC에서 확인할 항목

- [ ] Nginx: 교체, 검증 통과, 복구
- [ ] Apache: 교체, 검증 통과, 복구
- [ ] IIS: PFX 가져오기 성공
- [ ] IIS: 바인딩 교체 스크립트가 기존 인증서가 걸린 바인딩에서 동작하는지
- [ ] IIS: SNI 바인딩, 한 사이트에 https 바인딩 여러 개인 경우
- [ ] IIS: 중간 인증서가 함께 제공되는지 (`openssl s_client -connect 호스트:443 -showcerts`). 전체 체인이 `My` 저장소로 들어가므로, 제공되지 않으면 중간 인증서를 `중간 인증 기관` 저장소로 넣도록 수정한다.
- [ ] IIS: 복구 (이전 지문으로 재바인딩)
- [ ] 같은 인증서로 두 번 실행해도 문제없는지
- [ ] 로그와 화면 출력에 개인키, PFX 암호가 나오지 않는지
- [ ] 실패 시 다음 서버로 넘어가지 않고 멈추는지

## 알려진 한계

- (PoC 단독 실행) 개인키 파일은 제어 노드에 평문으로 있어야 한다. 허브는 개인키를 DB 에 암호화해 두고, 배포하는 동안만 `/dev/shm` 에 임시 파일로 풀었다가 지운다.
- 이전 인증서 백업은 1세대만 보관하고, 배포할 때마다 첫 단계에서 그때 디스크에 있는 파일로 덮어쓴다. 배포가 중간에 끊긴 대상(허브 종료의 강제 처리, 허브가 기록하지 못하고 끝남, 제한 시간 초과)은 다시 배포하기 전에 인증서와 개인키의 짝을 확인한다: `sudo openssl x509 -noout -pubkey -in <cert_path> | openssl sha256` 와 `sudo openssl pkey -pubout -in <key_path> | openssl sha256` 이 같아야 한다. 다르면 `.prev` 두 파일로 되돌려 설정 검사(`nginx -t` 등)가 통과하는지 확인한 뒤 다시 배포한다. 그대로 다시 배포하면 어긋난 짝이 `.prev` 로 복사되고, 그 배포가 실패하면 복구가 어긋난 짝을 되돌린 뒤 설정 검사에서 멈춘다 (웹서버는 메모리의 설정으로만 돌고 다음 재시작에 실패한다).
- IIS에서 이전 인증서는 저장소에 남는다. 정리 작업은 아직 없다.
- IIS: 사이트의 모든 https 바인딩을 바꾸고, 복구는 첫 바인딩의 이전 인증서(`LocalMachine\My` 에 있어야 함)로 모두 되돌린다. 허브 검증은 대상 이름 하나만 본다 → 한 사이트에 다른 인증서가 필요한 바인딩을 섞지 않는다 (위 "대상 서버 준비").
- (PoC 단독 실행) 한 번에 한 대씩 처리한다 (`serial: 1`). 허브는 대상마다 플레이북을 따로 실행하므로 `serial` 과 상관없고, 묶음은 대상의 단계와 `CERTHUB_BATCH_SIZE` 로 정한다.
- Tomcat, HAProxy 는 허브의 배포 스크립트(유형 `script`)로만 배포한다 ([../scripts/README.md](../scripts/README.md)). PoC 단독 실행용 인벤토리 예시는 없다.
