# SSL 인증서 자동 갱신 가이드 (혼합 환경)

작성일: 2026-12-09
예시 값 `example.com`, `admin@example.com` 은 실제 값으로 바꿔서 사용.

## 0. 공통 원칙

1. **처음에는 반드시 staging(테스트) 환경으로 발급.** 운영 환경은 발급 횟수 제한(rate limit)이 있어 실패를 반복하면 며칠간 막힌다.
2. **갱신 후 서비스 reload 훅을 반드시 설정.** 인증서 파일만 바뀌고 서버가 옛 인증서를 계속 쓰는 사고가 가장 흔하다.
3. **고정 주기 갱신 금지.** 인증서 수명이 64일(2027-02) → 45일(2028-02)로 줄어든다. 클라이언트 기본 스케줄(하루 1~2회 확인)을 그대로 쓰고, 최신 버전을 유지한다.
4. **만료 모니터링을 별도로 둔다.** Let's Encrypt 만료 알림 메일은 2025-06에 종료됐다.
5. **인증 방식 선택**
   - 서버가 인터넷에서 80 포트로 접근 가능 → HTTP-01 (가장 단순)
   - 내부망 서버, 와일드카드(`*.example.com`) 필요 → DNS-01 (DNS 제공자 API 토큰 필요)

## 1. Windows + IIS — simple-acme

win-acme의 후속작. 실행 파일 이름은 그대로 `wacs.exe`.

1. https://simple-acme.com 에서 최신 릴리스 zip 다운로드 후 `C:\tools\simple-acme` 등에 압축 해제
2. 관리자 권한 PowerShell에서 실행

대화형 (처음 사용 시 권장):

```powershell
cd C:\tools\simple-acme
.\wacs.exe --test
```

`--test` 는 staging 환경 사용. 메뉴에서 IIS 사이트 선택 → 검증 방식 선택 → 완료. 정상 동작 확인 후 `--test` 없이 다시 실행.

무인(스크립트) 실행:

```powershell
.\wacs.exe --source iis --siteid 1 --emailaddress admin@example.com --accepttos
```

- `--source iis` 를 쓰면 IIS 바인딩 설치(`--installation iis`)가 자동으로 포함된다.
- 사이트 ID 확인: `Get-IISSite` 또는 IIS 관리자.
- 갱신용 예약 작업(Task Scheduler)이 자동 등록된다. 등록 여부를 작업 스케줄러에서 확인할 것.
- 대화형으로 만든 갱신 항목의 동일 명령줄은 갱신 관리 메뉴에서 확인할 수 있다.

### 대안: Posh-ACME (PowerShell 자동화)

```powershell
Install-Module Posh-ACME, Posh-ACME.Deploy -Scope AllUsers
Set-PAServer LE_STAGE          # 테스트. 운영은 LE_PROD
New-PACertificate 'example.com','www.example.com' -AcceptTOS -Contact 'admin@example.com' -Plugin <DNS플러그인> -PluginArgs @{ ... }
```

갱신은 예약 작업으로 아래를 매일 실행:

```powershell
Submit-Renewal | Set-IISCertificate -SiteName 'Default Web Site'
```

DNS 플러그인 목록: `Get-PAPlugin`.

## 2. Linux + Nginx — Certbot

Ubuntu/Debian (snap 방식, 공식 권장):

```bash
sudo snap install --classic certbot
sudo ln -s /snap/bin/certbot /usr/bin/certbot
sudo certbot --nginx -d example.com -d www.example.com --test-cert   # staging 테스트
sudo certbot --nginx -d example.com -d www.example.com               # 운영 발급
```

RHEL/Rocky/Alma (EPEL):

```bash
sudo dnf install epel-release
sudo dnf install certbot python3-certbot-nginx
```

주의: apt 패키지와 snap을 동시에 설치하지 말 것. 갱신 타이머가 2개 생긴다.

갱신 확인:

```bash
sudo certbot renew --dry-run
systemctl list-timers | grep -i certbot
```

`--nginx` 플러그인은 갱신 시 nginx를 자동 reload 한다. `--webroot` / `--standalone` 방식은 reload 하지 않으므로 훅을 추가한다.

`/etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh`:

```bash
#!/bin/sh
nginx -t && systemctl reload nginx
```

```bash
sudo chmod +x /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh
```

## 3. Linux + Apache — Certbot

```bash
sudo certbot --apache -d example.com -d www.example.com --test-cert
sudo certbot --apache -d example.com -d www.example.com
sudo certbot renew --dry-run
```

RHEL 계열 플러그인 패키지: `python3-certbot-apache`. 서비스 이름은 Debian 계열 `apache2`, RHEL 계열 `httpd`.

## 4. 경량 대안 — acme.sh (Nginx/Apache 공통, 웹서버 설정을 건드리지 않음)

```bash
curl https://get.acme.sh | sh -s email=admin@example.com
acme.sh --set-default-ca --server letsencrypt

# HTTP-01 (webroot)
acme.sh --issue -d example.com -w /var/www/html --staging

# DNS-01 + 와일드카드 (Cloudflare 예시)
export CF_Token="..."
acme.sh --issue --dns dns_cf -d example.com -d '*.example.com'

# 설치 + reload 명령 등록
acme.sh --install-cert -d example.com \
  --key-file       /etc/ssl/private/example.com.key \
  --fullchain-file /etc/ssl/certs/example.com.fullchain.pem \
  --reloadcmd      "systemctl reload nginx"
```

cron 갱신 작업이 자동 등록된다 (`crontab -l` 로 확인). 기본 CA가 ZeroSSL이므로 Let's Encrypt를 쓰려면 위의 `--set-default-ca` 가 필요하다.

## 5. 그 외 환경

| 환경 | 방법 |
|---|---|
| Tomcat (8.5 이상) | certbot/acme.sh로 PEM 발급 → `<SSLHostConfig><Certificate certificateFile=... certificateKeyFile=... certificateChainFile=.../>` 로 PEM 직접 지정 → 갱신 훅에서 Tomcat 재시작. 개인키 파일 읽기 권한을 Tomcat 계정에 부여해야 한다. |
| Windows의 Tomcat/기타 | simple-acme 저장 플러그인으로 PEM 또는 PFX 파일 출력 + 설치 스크립트로 서비스 재시작 |
| HAProxy | fullchain + 개인키를 하나의 pem으로 합쳐서 배치, 훅에서 reload |
| Exchange, RDS 등 | simple-acme 설치 스크립트 플러그인 사용 |
| 새로 구축하는 리버스 프록시 | Caddy: 도메인만 적으면 발급·갱신 자동. Traefik도 동일 계열 |
| Docker | Caddy / Traefik, 또는 nginx-proxy + acme-companion |
| Kubernetes | cert-manager |
| 인터넷과 분리된 내부망 | step-ca(사설 ACME 서버) 구축 후 위 클라이언트들을 그 서버로 지정. 사설 루트 인증서를 모든 PC에 배포해야 한다. |

## 6. 서버가 많을 때: 구성 방식

**방식 A — 서버마다 클라이언트 설치 (권장 시작점)**
Windows는 simple-acme, Linux는 certbot. 단순하고 장애가 서버 단위로 격리된다. 서버 10대 안팎까지 적합.

**방식 B — 중앙 발급 + 배포**
한 곳에서 DNS-01로 발급(와일드카드 포함)하고 각 서버로 배포.
- Certd: 웹 대시보드 + 서버별 클라이언트가 Nginx/Apache/IIS 사이트를 찾아 배포. 문서 대부분이 중국어.
- Certimate: 웹 대시보드, Nginx/Apache/Caddy 및 클라우드 배포. IIS 지원 여부는 확인 못 함.
- 직접 구성: acme.sh 또는 lego + Ansible로 배포.

두 대시보드 도구는 저장소 설명 수준으로만 확인했다. 도입 전 라이선스, 릴리스 주기, 보안 이력을 직접 검토할 것. 개인키가 중앙 서버에 모이므로 그 서버가 단일 침해 지점이 된다.

## 7. 모니터링

- Uptime Kuma: 인증서 만료일 감시 + 알림 (설치 간단)
- Prometheus blackbox_exporter: `probe_ssl_earliest_cert_expiry` 지표
- 알림 기준 권장: 수명의 1/3 이하로 남았는데 갱신이 안 됐을 때

## 8. 도입 체크리스트

- [ ] 서버 목록 작성: OS, 웹서버, 도메인, 인터넷에서 80 포트 접근 가능 여부
- [ ] DNS 제공자와 API 토큰 발급 가능 여부 확인 (DNS-01용)
- [ ] 서버 1대에서 staging으로 발급 → 운영 발급 → 강제 갱신 테스트
- [ ] 갱신 후 reload가 실제로 되는지 확인 (브라우저에서 인증서 발급일 확인)
- [ ] 예약 작업 / 타이머 등록 확인
- [ ] 모니터링 등록
- [ ] 기존 유료 인증서 만료일 확인 후 전환 일정 수립

## 9. 내부망 전용 구성

내부망에서는 HTTP-01을 쓸 수 없다 (공인 CA가 서버에 접속하지 못함). 선택지는 세 가지.

### 9.1 선택 기준

| 조건 | 방식 |
|---|---|
| 공인 도메인 보유 + 서버가 외부로 나가는 통신(443) 가능 | **A. 공인 CA + DNS-01** |
| 공인 도메인 보유 + 내부 서버는 외부 통신 불가, 인터넷 되는 중계 서버 1대 가능 | **B. 중계 서버에서 발급 후 내부로 배포** |
| 외부 통신 전혀 불가(망분리), 또는 공인 도메인 없음, 또는 `.local` / IP 주소로 접속 | **C. 사설 CA (step-ca)** |

A, B는 브라우저가 이미 신뢰하므로 PC에 아무것도 배포할 필요가 없다. C는 루트 인증서를 모든 PC·서버에 배포해야 한다.

주의: 공인 CA로 발급한 인증서의 호스트 이름은 Certificate Transparency 로그에 공개된다. 내부 서버 이름 노출이 문제면 와일드카드(`*.example.com`)로 발급하거나 C 방식을 쓴다.

### 9.2 방식 A — 공인 CA + DNS-01

내부 DNS에서 `intra.example.com` 같은 이름이 내부 IP를 가리키면 된다. 공인 DNS에는 검증용 TXT 레코드만 잠깐 생긴다. 필요한 것은 DNS 제공자의 API 토큰.

- Windows: simple-acme에서 검증 방식으로 DNS 플러그인 선택, 또는 Posh-ACME `-Plugin`
- Linux: `certbot certonly --dns-<제공자> ...` 또는 `acme.sh --issue --dns dns_<제공자> ...`
- 방화벽 허용 대상: ACME 서버(`acme-v02.api.letsencrypt.org`)와 DNS 제공자 API, 둘 다 아웃바운드 443

API 토큰은 해당 DNS 영역의 TXT 레코드 수정 권한만 주도록 최소화한다.

### 9.3 방식 B — 중계 서버 발급 + 내부 배포

인터넷이 되는 서버 1대에서 acme.sh 또는 lego로 DNS-01 발급(와일드카드 권장) → 내부 서버로 복사 → 각 서버에서 설치·reload.

- Linux 대상: scp/rsync + `systemctl reload`, 또는 Ansible
- Windows 대상: PFX로 변환 후 복사 → `Import-PfxCertificate` → IIS 바인딩 교체 스크립트
- 망연계 솔루션을 거쳐야 하면 파일 전송 자동화 가능 여부가 관건이다. 수동 반입만 가능하면 45일 수명 인증서는 운영 부담이 커서 C 방식이 낫다.

### 9.4 방식 C — 사설 CA: step-ca

내부에 ACME 서버를 직접 운영한다. 기존 ACME 클라이언트를 그대로 쓰고 서버 주소만 바꾼다.

CA 서버 구축 (Linux 서버 1대):

```bash
step ca init --acme          # 이름, DNS 이름, 포트, 비밀번호 입력. 루트·중간 인증서 생성
step-ca $(step path)/config/ca.json
```

- 생성된 루트 인증서: `$(step path)/certs/root_ca.crt` — 이것을 전 PC·서버에 배포
- 기본 발급 수명은 24시간이다. 길게 하려면 ACME provisioner의 기본·최대 수명을 조정한다 (예: 30일).
- 실제 운영은 systemd 서비스로 등록하고, 루트 개인키는 오프라인 보관을 권장한다.
- 오픈소스판에는 대시보드와 발급 이력이 없다.

ACME 디렉터리 주소 형식: `https://ca.example.internal/acme/acme/directory`

클라이언트 지정:

```bash
# Certbot
sudo REQUESTS_CA_BUNDLE=/path/root_ca.crt certbot --nginx -d app.example.internal \
  --server https://ca.example.internal/acme/acme/directory

# acme.sh
acme.sh --issue -d app.example.internal -w /var/www/html \
  --server https://ca.example.internal/acme/acme/directory --ca-bundle /path/root_ca.crt
```

```powershell
# simple-acme (루트 인증서를 먼저 Windows 신뢰 저장소에 설치)
.\wacs.exe --baseuri https://ca.example.internal/acme/acme/directory --source iis --siteid 1 --emailaddress admin@example.com --accepttos
```

내부망에서는 step-ca가 각 서버에 직접 접속할 수 있으므로 HTTP-01을 그대로 쓸 수 있다.

### 9.5 루트 인증서 배포 (방식 C 전용)

| 대상 | 방법 |
|---|---|
| Windows (도메인 가입 PC) | 그룹 정책: 컴퓨터 구성 → 정책 → Windows 설정 → 보안 설정 → 공개 키 정책 → 신뢰할 수 있는 루트 인증 기관 |
| Windows (개별) | `certutil -addstore -f Root root_ca.crt` |
| Debian/Ubuntu | `/usr/local/share/ca-certificates/` 에 복사 후 `update-ca-certificates` |
| RHEL 계열 | `/etc/pki/ca-trust/source/anchors/` 에 복사 후 `update-ca-trust` |
| Firefox | 자체 저장소 사용. 정책 `security.enterprise_roots.enabled` 로 OS 저장소 신뢰 |
| Java 애플리케이션 | `keytool -importcert` 로 JVM truststore에 추가 |
| 모바일, 의료기기, 임베디드 장비 | 장비별 수동 설치. 설치 불가 장비가 있는지 사전 조사 필요 |

루트 인증서를 배포하면 그 CA가 발급한 모든 인증서를 해당 PC가 신뢰한다. CA 서버와 루트 개인키가 침해되면 내부 통신 전체를 위조할 수 있으므로 CA 서버 접근 통제가 가장 중요하다.

### 9.6 참고: 이미 Active Directory가 있다면

Windows Server의 AD CS(인증서 서비스)가 이미 운영 중이면 루트가 도메인 PC에 배포되어 있다. 오픈소스는 아니지만, Windows 서버는 자동 등록(auto-enrollment)으로 갱신하고 Linux만 step-ca로 처리하는 혼합 구성도 가능하다.

## 참고

- Let's Encrypt 수명 단축 계획: https://letsencrypt.org/ko/docs/cert-lifetimes/
- ACME 클라이언트 목록: https://letsencrypt.org/ko/docs/client-options/
- simple-acme 명령줄: https://simple-acme.com/reference/cli
- Certbot 설치 안내: https://certbot.eff.org/instructions
- Posh-ACME: https://github.com/rmbolger/Posh-ACME
- acme.sh: https://github.com/acmesh-official/acme.sh
- step-ca: https://smallstep.com/open-source
- Certd: https://github.com/certd/certd
